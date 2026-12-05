package action

import (
	"context"
	"testing"
	"testing/fstest"
	"time"
)

func TestDpkgVersionCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0}, {"1.0-1", "1.0-2", -1}, {"1:0.9", "2.0", 1}, {"1.0~rc1", "1.0", -1}, {"1.0+dfsg", "1.0", 1},
		{"2.39-0ubuntu8.3", "2.39-0ubuntu8.4", -1}, {"1.10", "1.9", 1}, {"1.02", "1.2", 0}, {"1.0a", "1.0", 1}, {"1.0-1ubuntu1", "1.0-1", 1},
		{"5.2.21-2ubuntu4", "5.2.21-2ubuntu4.1", -1}, {"0:1.0", "1.0", 0}, {"1.0~~", "1.0~", -1},
	} {
		if got := DpkgVersionCompare(c.a, c.b); got != c.want {
			t.Errorf("compare(%q,%q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := DpkgVersionCompare(c.b, c.a); got != -c.want {
			t.Errorf("compare(%q,%q) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}

const aptMain = `Package: bash
Version: 5.2.21-2ubuntu4
Architecture: amd64
Description: shell
 more

Package: libc6
Version: 2.39-0ubuntu8.3
Architecture: amd64

Package: libc6
Version: 2.39-0ubuntu8.4
Architecture: amd64

Package: uninstalled
Version: 9
Architecture: amd64
`

const aptSecurity = `Package: libc6
Version: 2.39-0ubuntu8.4
Architecture: amd64

Package: bash
Version: 5.2.21-2ubuntu4.1
Architecture: amd64
`

func aptFS(age time.Duration) fstest.MapFS {
	mt := statusNow.Add(-age)
	return fstest.MapFS{
		"var/lib/dpkg/status": {Data: []byte(dpkgFixture)},
		"var/lib/apt/lists/archive.ubuntu.com_ubuntu_dists_noble-updates_main_binary-amd64_Packages":   {Data: []byte(aptMain), ModTime: mt},
		"var/lib/apt/lists/security.ubuntu.com_ubuntu_dists_noble-security_main_binary-amd64_Packages": {Data: []byte(aptSecurity), ModTime: mt.Add(-time.Hour)},
		"var/lib/apt/lists/lock": {Data: nil},
	}
}

func runUpdates(t *testing.T, fsys fstest.MapFS) Outputs {
	t.Helper()
	out, err := Sources{FS: fsys}.Updates(context.Background(), nil, statusNow)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestUpdatesAptCounts(t *testing.T) {
	o := runUpdates(t, aptFS(3*time.Hour))
	// libc6 8.3 -> 8.4 (candidate also in the security list), bash 4 -> 4.1 (security only): two upgradable, both security.
	if o["updates_state"] != "ok" || o["updates_source"] != "apt" || o["upgradable_count"] != int64(2) || o["security_count"] != int64(2) ||
		o["cache_age_seconds"] != int64(3*3600) || o["status"] != "ok" {
		t.Errorf("%v", o)
	}
}

func TestUpdatesAptNonSecurityAndUpToDate(t *testing.T) {
	m := aptFS(time.Hour)
	delete(m, "var/lib/apt/lists/security.ubuntu.com_ubuntu_dists_noble-security_main_binary-amd64_Packages")
	o := runUpdates(t, m)
	if o["upgradable_count"] != int64(1) || o["security_count"] != int64(0) {
		t.Errorf("only libc6 is newer in the plain list: %v", o)
	}
	m["var/lib/apt/lists/archive.ubuntu.com_ubuntu_dists_noble-updates_main_binary-amd64_Packages"] = &fstest.MapFile{Data: []byte("Package: bash\nVersion: 5.2.21-2ubuntu4\nArchitecture: amd64\n\n"), ModTime: statusNow}
	o = runUpdates(t, m)
	if o["upgradable_count"] != int64(0) || o["updates_state"] != "ok" {
		t.Errorf("up to date: %v", o)
	}
}

func TestUpdatesStampWinsOverListMtime(t *testing.T) {
	m := aptFS(48 * time.Hour)
	m["var/lib/apt/periodic/update-success-stamp"] = &fstest.MapFile{ModTime: statusNow.Add(-90 * time.Second)}
	if o := runUpdates(t, m); o["cache_age_seconds"] != int64(90) {
		t.Errorf("%v", o)
	}
}

func TestUpdatesAptUnknownCases(t *testing.T) {
	// No lists at all.
	o := runUpdates(t, fstest.MapFS{"var/lib/dpkg/status": {Data: []byte(dpkgFixture)}})
	if o["updates_state"] != "unknown" || o["error_code"] != CodeAptListsMissing || o["status"] != "partial" {
		t.Errorf("%v", o)
	}
	if _, ok := o["upgradable_count"]; ok {
		t.Error("count must be absent when unknown")
	}
	// Only compressed lists.
	o = runUpdates(t, fstest.MapFS{"var/lib/dpkg/status": {Data: []byte(dpkgFixture)},
		"var/lib/apt/lists/x_Packages.lz4": {Data: []byte("x"), ModTime: statusNow.Add(-time.Minute)}})
	if o["error_code"] != CodeAptListsCompressed {
		t.Errorf("%v", o)
	}
	// Malformed dpkg status.
	m := aptFS(time.Hour)
	m["var/lib/dpkg/status"] = &fstest.MapFile{Data: []byte("garbage without colon\n")}
	if o = runUpdates(t, m); o["error_code"] != CodeDpkgStatusMalformed || o["updates_state"] != "unknown" {
		t.Errorf("%v", o)
	}
}

func TestUpdatesDnfCacheOnly(t *testing.T) {
	m := fstest.MapFS{"etc/redhat-release": {Data: []byte("x")},
		"var/cache/dnf/ol8_baseos_latest-abc/repodata/repomd.xml": {Data: []byte("<repomd/>"), ModTime: statusNow.Add(-26 * time.Hour)},
		"var/cache/dnf/ol8_appstream-def/repodata/repomd.xml":     {Data: []byte("<repomd/>"), ModTime: statusNow.Add(-2 * time.Hour)},
		"var/cache/dnf/ol8_appstream-def/repodata/primary.xml.gz": {Data: []byte("gz")},
	}
	o := runUpdates(t, m)
	if o["updates_source"] != "dnf" || o["updates_state"] != "unknown" || o["error_code"] != CodeRPMDBUnreadable || o["cache_age_seconds"] != int64(2*3600) {
		t.Errorf("%v", o)
	}
	if _, ok := o["upgradable_count"]; ok {
		t.Error("rpm counts must be absent")
	}
	delete(m, "var/cache/dnf/ol8_baseos_latest-abc/repodata/repomd.xml")
	delete(m, "var/cache/dnf/ol8_appstream-def/repodata/repomd.xml")
	o = runUpdates(t, m)
	if o["error_code"] != CodeDnfCacheMissing {
		t.Errorf("%v", o)
	}
	if _, ok := o["cache_age_seconds"]; ok {
		t.Error("no cache, no age")
	}
}

func TestUpdatesUnknownFamilyAndContract(t *testing.T) {
	o := runUpdates(t, fstest.MapFS{})
	if o["updates_source"] != "none" || o["error_code"] != CodePkgManagerUnknown {
		t.Errorf("%v", o)
	}
	e, _ := Default().Lookup("linux.updates.status", 1)
	declared := map[string]bool{}
	for _, s := range e.Contract.Outputs {
		declared[s.Name] = true
	}
	for _, out := range []Outputs{runUpdates(t, aptFS(time.Hour)), o} {
		for k := range out {
			if !declared[k] {
				t.Errorf("undeclared output %s", k)
			}
		}
	}
}

func TestUpdatesFutureMtimeClampsToZero(t *testing.T) {
	m := aptFS(-5 * time.Hour)
	if o := runUpdates(t, m); o["cache_age_seconds"] != int64(0) {
		t.Errorf("%v", o)
	}
}

func FuzzDpkgVersionCompare(f *testing.F) {
	f.Add("1:2.3-4", "2.3~rc1-1")
	f.Fuzz(func(t *testing.T, a, b string) {
		if len(a) > 200 || len(b) > 200 {
			return
		}
		if DpkgVersionCompare(a, b) != -DpkgVersionCompare(b, a) {
			t.Errorf("not antisymmetric: %q %q", a, b)
		}
	})
}
