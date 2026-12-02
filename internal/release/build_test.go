//go:build linux

package release

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The build tests compile the agent and run the pinned nfpm (module download on first use), so they are opt-in:
// SAKURAOPS_RELEASE_BUILD_TESTS=1 (`make release-test`, and the CI package job, which sets it).
func requireBuildTests(t *testing.T) {
	t.Helper()
	if os.Getenv("SAKURAOPS_RELEASE_BUILD_TESTS") != "1" {
		t.Skip("set SAKURAOPS_RELEASE_BUILD_TESTS=1 (make release-test) to build real packages")
	}
}

func buildOnce(t *testing.T, out string, arches []string, tmpdir string) (*Manifest, []byte) {
	t.Helper()
	pub := vectorKey().Public().(ed25519.PublicKey)
	if err := os.MkdirAll(tmpdir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", tmpdir)
	m, err := Build(context.Background(), BuildOptions{RepoDir: "../..", OutDir: out, Version: "0.2.0-alpha.1", Commit: "0123456789ab", SourceDateEpoch: 1700000000,
		Arches: arches, PublicKey: pub, MinProtocol: Protocol{Major: 1, Minor: 1}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(out, ManifestName))
	if err != nil {
		t.Fatal(err)
	}
	return m, b
}

// Two builds, different output and temporary directories, same inputs: identical bytes, hence identical digests.
func TestBuildIsReproducible(t *testing.T) {
	requireBuildTests(t)
	base := t.TempDir()
	m1, b1 := buildOnce(t, filepath.Join(base, "a"), []string{ArchAMD64, ArchARM64}, filepath.Join(base, "tmp-a"))
	m2, b2 := buildOnce(t, filepath.Join(base, "b"), []string{ArchAMD64, ArchARM64}, filepath.Join(base, "tmp-b"))
	if !bytes.Equal(b1, b2) {
		t.Fatalf("manifests differ:\n%s\n%s", b1, b2)
	}
	if len(m1.Artefacts) != 4 || len(m2.Artefacts) != 4 {
		t.Fatalf("artefacts: %d, %d", len(m1.Artefacts), len(m2.Artefacts))
	}
	for _, a := range m1.Artefacts {
		x, _ := os.ReadFile(filepath.Join(base, "a", a.File))
		y, _ := os.ReadFile(filepath.Join(base, "b", a.File))
		if !bytes.Equal(x, y) || sum(x) != a.SHA256 {
			t.Errorf("%s differs between builds", a.File)
		}
		wantMat := MaturityLab
		if a.Arch == ArchARM64 {
			wantMat = MaturityUntested
		}
		if a.Maturity != wantMat {
			t.Errorf("%s: maturity %s", a.File, a.Maturity)
		}
	}
	// A different source date epoch must change the output (so the test is not comparing constants).
	pub := vectorKey().Public().(ed25519.PublicKey)
	t.Setenv("TMPDIR", filepath.Join(base, "tmp-c"))
	os.MkdirAll(filepath.Join(base, "tmp-c"), 0o755)
	m3, err := Build(context.Background(), BuildOptions{RepoDir: "../..", OutDir: filepath.Join(base, "c"), Version: "0.2.0-alpha.1", Commit: "0123456789ab", SourceDateEpoch: 1700000001,
		Arches: []string{ArchAMD64}, PublicKey: pub, MinProtocol: Protocol{Major: 1, Minor: 1}})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range m3.Artefacts {
		for _, b := range m1.Artefacts {
			if a.File == b.File && a.SHA256 == b.SHA256 {
				t.Errorf("%s: SOURCE_DATE_EPOCH had no effect on the package", a.File)
			}
		}
	}
}

// Build, sign, verify, then look inside the deb the way a reviewer would.
func TestBuiltDebContent(t *testing.T) {
	requireBuildTests(t)
	if _, err := exec.LookPath("dpkg-deb"); err != nil {
		if os.Getenv("SAKURAOPS_REQUIRE_UNIT_CHECKS") == "1" {
			t.Fatal("dpkg-deb is required")
		}
		t.Skip("dpkg-deb not installed")
	}
	base := t.TempDir()
	out := filepath.Join(base, "dist")
	m, _ := buildOnce(t, out, []string{ArchAMD64}, base)
	if _, err := SignDir(out, vectorKey()); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(VerifyOptions{Dir: out, PublicKey: vectorKey().Public().(ed25519.PublicKey), MinVersion: "0.2.0-alpha.1", Arch: ArchAMD64}); err != nil {
		t.Fatal(err)
	}
	var deb string
	for _, a := range m.Artefacts {
		if a.Format == FormatDeb {
			deb = filepath.Join(out, a.File)
		}
	}
	run := func(args ...string) string {
		o, err := exec.Command("dpkg-deb", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("dpkg-deb %v: %v\n%s", args, err, o)
		}
		return string(o)
	}
	control := run("-f", deb)
	for _, want := range []string{"Package: sakuraops-agent", "Version: 0.2.0~alpha.1-1", "Architecture: amd64", "Depends: passwd"} {
		if !strings.Contains(control, want) {
			t.Errorf("control lacks %q:\n%s", want, control)
		}
	}
	if strings.Contains(control, "Pre-Depends") || strings.Contains(control, "Conflicts") {
		t.Errorf("unexpected relations:\n%s", control)
	}
	// Mode, owner and path of every entry; directories not owned by the package (/etc, /usr, ...) are the implicit parents.
	wantEntries := map[string]string{
		"-rwxr-xr-x root/root ./usr/lib/sakuraops/agent/sakuraops-agent":        "",
		"-rw-r--r-- root/root ./usr/lib/systemd/system/sakuraops-agent.service": "",
		"-rw-r--r-- root/root ./usr/lib/sysusers.d/sakuraops-agent.conf":        "",
		"-rw-r----- root/sakuraops-agent ./etc/sakuraops/agent.json":            "",
		"drwxr-x--- root/sakuraops-agent ./etc/sakuraops/":                      "",
		"drwx------ sakuraops-agent/sakuraops-agent ./var/lib/sakuraops-agent/": "",
		"drwxr-xr-x root/root ./usr/lib/sakuraops/agent/":                       "",
		"drwxr-xr-x root/root ./usr/lib/sakuraops/":                             "",
	}
	seen := map[string]bool{}
	re := regexp.MustCompile(`^(\S+)\s+(\S+)\s+\d+\s+\S+\s+\S+\s+(\S+)$`)
	for _, l := range strings.Split(strings.TrimSpace(run("-c", deb)), "\n") {
		m := re.FindStringSubmatch(l)
		if m == nil {
			t.Fatalf("unparsable listing line %q", l)
		}
		if strings.ContainsAny(m[1][:4], "sStT") || strings.ContainsAny(m[1][1:], "s") || m[1][8] == 'w' {
			t.Errorf("setuid, setgid, sticky or world-writable entry: %q", l)
		}
		key := m[1] + " " + m[2] + " " + m[3]
		if _, ok := wantEntries[key]; ok {
			seen[key] = true
			continue
		}
		switch m[3] {
		case "./", "./etc/", "./usr/", "./usr/lib/", "./usr/lib/systemd/", "./usr/lib/systemd/system/", "./usr/lib/sysusers.d/", "./var/", "./var/lib/":
			if key != "drwxr-xr-x root/root "+m[3] {
				t.Errorf("implicit parent with unusual mode: %q", l)
			}
		default:
			t.Errorf("unexpected package entry %q", l)
		}
	}
	for k := range wantEntries {
		if !seen[k] {
			t.Errorf("missing package entry %q", k)
		}
	}
	ctl := filepath.Join(base, "ctl")
	run("-e", deb, ctl)
	if b, _ := os.ReadFile(filepath.Join(ctl, "conffiles")); strings.TrimSpace(string(b)) != "/etc/sakuraops/agent.json" {
		t.Errorf("conffiles = %q", b)
	}
	for deb, src := range map[string]string{"preinst": "preinstall.sh", "postinst": "postinstall.sh", "prerm": "preremove.sh"} {
		got, err := os.ReadFile(filepath.Join(ctl, deb))
		if err != nil {
			t.Fatalf("%s: %v", deb, err)
		}
		want := readPkg(t, "scripts/"+src)
		if !strings.HasSuffix(string(got), strings.TrimPrefix(want, "#!/bin/sh\n")) {
			t.Errorf("%s differs from scripts/%s", deb, src)
		}
	}
	if _, err := os.Stat(filepath.Join(ctl, "postrm")); err == nil {
		t.Error("a postrm script exists: package removal must never delete state or the account")
	}
	// The packed binary reports the build's version and commit (set by -ldflags, not by VCS stamping).
	root := filepath.Join(base, "root")
	run("-x", deb, root)
	o, err := exec.Command(filepath.Join(root, "usr/lib/sakuraops/agent/sakuraops-agent"), "version").Output()
	if err != nil || !strings.HasPrefix(string(o), "sakuraops-agent 0.2.0-alpha.1 commit=0123456789ab go1.") {
		t.Errorf("agent version = %q (%v)", o, err)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "usr/lib/systemd/system/sakuraops-agent.service")); string(b) != readPkg(t, "sakuraops-agent.service") {
		t.Error("packed unit differs from the repository unit")
	}
}

func TestBuildRefusals(t *testing.T) {
	pub := vectorKey().Public().(ed25519.PublicKey)
	ok := BuildOptions{RepoDir: "../..", OutDir: filepath.Join(t.TempDir(), "o"), Version: "1.0.0", Commit: "0123456789ab", SourceDateEpoch: 1700000000, Arches: []string{ArchAMD64}, PublicKey: pub}
	mut := map[string]func(o *BuildOptions){
		"version":     func(o *BuildOptions) { o.Version = "1.0" },
		"ldflags":     func(o *BuildOptions) { o.Version = "1.0.0 -X main.x=y" },
		"commit":      func(o *BuildOptions) { o.Commit = "abc; rm -rf" },
		"epoch":       func(o *BuildOptions) { o.SourceDateEpoch = 0 },
		"no key":      func(o *BuildOptions) { o.PublicKey = nil },
		"arch":        func(o *BuildOptions) { o.Arches = []string{"riscv64"} },
		"no arch":     func(o *BuildOptions) { o.Arches = nil },
		"repeat arch": func(o *BuildOptions) { o.Arches = []string{"amd64", "amd64"} },
		"not a repo":  func(o *BuildOptions) { o.RepoDir = t.TempDir() },
		"non-empty": func(o *BuildOptions) {
			os.MkdirAll(o.OutDir, 0o755)
			os.WriteFile(filepath.Join(o.OutDir, "x"), nil, 0o644)
		},
	}
	for name, fn := range mut {
		o := ok
		o.OutDir = filepath.Join(t.TempDir(), "o")
		fn(&o)
		if _, err := Build(context.Background(), o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
