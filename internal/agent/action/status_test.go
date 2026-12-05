package action

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

var statusNow = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

const dpkgFixture = `Package: bash
Status: install ok installed
Architecture: amd64
Version: 5.2.21-2ubuntu4
Description: GNU Bourne Again SHell
 Long description line.

Package: removed-pkg
Status: deinstall ok config-files
Architecture: amd64
Version: 1.0-1

Package: libc6
Status: install ok installed
Architecture: amd64
Version: 2.39-0ubuntu8.3

Package: half
Status: install ok half-configured
Architecture: amd64
Version: 2-1
`

func cgroupFS(running ...string) fstest.MapFS {
	m := fstest.MapFS{"sys/fs/cgroup/cgroup.controllers": {Data: []byte("cpu memory\n")}}
	for _, n := range running {
		m["sys/fs/cgroup/system.slice/"+n+"/cgroup.events"] = &fstest.MapFile{Data: []byte("populated 1\nfrozen 0\n")}
	}
	m["sys/fs/cgroup/system.slice/idle.service/cgroup.events"] = &fstest.MapFile{Data: []byte("populated 0\nfrozen 0\n")}
	m["sys/fs/cgroup/system.slice/notaunit.mount/cgroup.events"] = &fstest.MapFile{Data: []byte("populated 1\n")}
	return m
}

func runStatus(t *testing.T, fsys fstest.MapFS) Outputs {
	t.Helper()
	out, err := Sources{FS: fsys}.Status(context.Background(), nil, statusNow)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestStatusDebianComplete(t *testing.T) {
	m := cgroupFS("sshd.service", "cron.service")
	m["var/lib/dpkg/status"] = &fstest.MapFile{Data: []byte(dpkgFixture)}
	m["run/reboot-required"] = &fstest.MapFile{Data: []byte("*** System restart required ***\n")}
	o := runStatus(t, m)
	want := Outputs{"status": "ok", "error_code": "", "services_state": "ok", "services_running_count": int64(2), "pkg_manager": "dpkg",
		"packages_state": "ok", "packages_installed_count": int64(2), "reboot_state": "required", "changed": false, "adapter_id": "linux-status", "adapter_version": "1"}
	for k, v := range want {
		if o[k] != v {
			t.Errorf("%s = %v, want %v", k, o[k], v)
		}
	}
	if o["observed_at"] == "" {
		t.Error("observed_at missing")
	}
}

func TestStatusDebianNoRebootFile(t *testing.T) {
	m := cgroupFS()
	m["var/lib/dpkg/status"] = &fstest.MapFile{Data: []byte(dpkgFixture)}
	o := runStatus(t, m)
	if o["reboot_state"] != "not_required" || o["services_running_count"] != int64(0) || o["status"] != "ok" {
		t.Errorf("%v", o)
	}
}

func TestStatusRPMFamilyIsExplicitlyUnsupported(t *testing.T) {
	m := cgroupFS("sshd.service")
	m["etc/redhat-release"] = &fstest.MapFile{Data: []byte("Oracle Linux Server release 8.10\n")}
	o := runStatus(t, m)
	if o["pkg_manager"] != "rpm" || o["packages_state"] != "unsupported" || o["reboot_state"] != "unknown" ||
		o["status"] != "partial" || o["error_code"] != CodeRPMCountUnsupported {
		t.Errorf("%v", o)
	}
	if _, ok := o["packages_installed_count"]; ok {
		t.Error("an unsupported count must be absent, not 0")
	}
	if o["services_state"] != "ok" || o["services_running_count"] != int64(1) {
		t.Errorf("services still read on rpm hosts: %v", o)
	}
}

func TestStatusNoCgroupV2AndUnknownFamily(t *testing.T) {
	o := runStatus(t, fstest.MapFS{})
	if o["services_state"] != "unsupported" || o["pkg_manager"] != "none" || o["reboot_state"] != "unknown" || o["error_code"] != CodeCgroupV2Unavailable {
		t.Errorf("%v", o)
	}
	if _, ok := o["services_running_count"]; ok {
		t.Error("services_running_count must be absent")
	}
}

func TestStatusMalformedDpkgIsUnknownNotZero(t *testing.T) {
	for name, data := range map[string]string{
		"no colon":  "Package: a\nthis line has no colon\n\n",
		"long line": "Package: a\nDescription: " + strings.Repeat("x", maxDpkgLine+10) + "\n",
	} {
		m := cgroupFS()
		m["var/lib/dpkg/status"] = &fstest.MapFile{Data: []byte(data)}
		o := runStatus(t, m)
		if o["packages_state"] != "unknown" || o["error_code"] != CodeDpkgStatusMalformed {
			t.Errorf("%s: %v", name, o)
		}
		if _, ok := o["packages_installed_count"]; ok {
			t.Errorf("%s: count must be absent", name)
		}
	}
}

func TestStatusCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (Sources{FS: cgroupFS()}).Status(ctx, nil, statusNow); err == nil {
		t.Error("a cancelled context must fail the action")
	}
}

func TestStatusOutputsMatchContract(t *testing.T) {
	m := cgroupFS("a.service")
	m["var/lib/dpkg/status"] = &fstest.MapFile{Data: []byte(dpkgFixture)}
	e, _ := Default().Lookup("linux.status", 1)
	o := runStatus(t, m)
	declared := map[string]bool{}
	for _, s := range e.Contract.Outputs {
		declared[s.Name] = true
	}
	for k := range o {
		if !declared[k] {
			t.Errorf("undeclared output %s", k)
		}
	}
}
