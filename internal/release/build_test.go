//go:build linux

package release

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The build tests compile the agent and build the packages (the rpm with the native rpmbuild), so they are opt-in:
// SAKURAOPS_RELEASE_BUILD_TESTS=1 (`make release-test`, and the CI package job, which sets it).
func requireBuildTests(t *testing.T) {
	t.Helper()
	if os.Getenv("SAKURAOPS_RELEASE_BUILD_TESTS") != "1" {
		t.Skip("set SAKURAOPS_RELEASE_BUILD_TESTS=1 (make release-test) to build real packages")
	}
}

const buildScript = "../../scripts/release-build.sh"

// buildFormats is the format list passed to release-build.sh: the rpm needs rpmbuild. CI installs it and sets
// SAKURAOPS_REQUIRE_UNIT_CHECKS=1, where a missing rpmbuild fails; a developer machine without it builds the deb only and the rpm
// part of the tests is NOT RUN (the test log says so).
func buildFormats(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("rpmbuild"); err == nil {
		return "deb,rpm"
	}
	if os.Getenv("SAKURAOPS_REQUIRE_UNIT_CHECKS") == "1" {
		t.Fatal("rpmbuild is required (apt-get install rpm)")
	}
	t.Log("NOT RUN: rpmbuild is not installed; building and checking the deb only")
	return "deb"
}

func pubKeyFile(t *testing.T) string {
	t.Helper()
	b, err := MarshalPublicKeyPEM(vectorKey().Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "release.pub")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// scriptBuild runs scripts/release-build.sh the way CI does, with a private TMPDIR, and returns the manifest it wrote.
func scriptBuild(t *testing.T, out string, arches string, sde string, tmpdir string) (*Manifest, []byte) {
	t.Helper()
	if err := os.MkdirAll(tmpdir, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", buildScript, "-o", out, "-v", "0.2.0-alpha.1", "-c", "0123456789ab", "-k", pubKeyFile(t), "-e", sde, "-a", arches, "-f", buildFormats(t))
	cmd.Env = append(os.Environ(), "TMPDIR="+tmpdir)
	if o, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("release-build.sh: %v\n%s", err, o)
	}
	b, err := os.ReadFile(filepath.Join(out, ManifestName))
	if err != nil {
		t.Fatal(err)
	}
	m, err := ParseManifest(b)
	if err != nil {
		t.Fatal(err)
	}
	return m, b
}

// Two builds, different output and temporary directories, same inputs: identical bytes, hence identical digests.
func TestBuildIsReproducible(t *testing.T) {
	requireBuildTests(t)
	base := t.TempDir()
	m1, b1 := scriptBuild(t, filepath.Join(base, "a"), "amd64,arm64", "1700000000", filepath.Join(base, "tmp-a"))
	m2, b2 := scriptBuild(t, filepath.Join(base, "b"), "amd64,arm64", "1700000000", filepath.Join(base, "tmp-b"))
	if !bytes.Equal(b1, b2) {
		t.Fatalf("manifests differ:\n%s\n%s", b1, b2)
	}
	wantN := 4
	if buildFormats(t) == "deb" {
		wantN = 2
	}
	if len(m1.Artefacts) != wantN || len(m2.Artefacts) != wantN {
		t.Fatalf("artefacts: %d, %d, want %d", len(m1.Artefacts), len(m2.Artefacts), wantN)
	}
	for _, a := range m1.Artefacts {
		x, _ := os.ReadFile(filepath.Join(base, "a", a.File))
		y, _ := os.ReadFile(filepath.Join(base, "b", a.File))
		if !bytes.Equal(x, y) || sum(x) != a.SHA256 {
			t.Errorf("%s differs between builds", a.File)
		}
		t.Logf("reproducible: %s sha256 %s", a.File, a.SHA256)
		wantMat := MaturityLab
		if a.Arch == ArchARM64 {
			wantMat = MaturityUntested
		}
		if a.Maturity != wantMat {
			t.Errorf("%s: maturity %s", a.File, a.Maturity)
		}
	}
	// A different source date epoch must change the output (so the test is not comparing constants).
	m3, _ := scriptBuild(t, filepath.Join(base, "c"), "amd64", "1700000001", filepath.Join(base, "tmp-c"))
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
	m, _ := scriptBuild(t, out, "amd64", "1700000000", filepath.Join(base, "tmp"))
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

// The script validates before it builds: nothing that reaches -ldflags or a file name is accepted unchecked.
func TestBuildScriptRefusals(t *testing.T) {
	pub := pubKeyFile(t)
	good := []string{"-v", "1.0.0", "-c", "0123456789ab", "-k", pub, "-e", "1700000000", "-a", "amd64", "-f", "deb"}
	repl := func(flag, val string) []string {
		a := append([]string(nil), good...)
		for i := range a {
			if a[i] == flag {
				a[i+1] = val
			}
		}
		return a
	}
	cases := map[string][]string{
		"version":      repl("-v", "1.0"),
		"ldflags":      repl("-v", "1.0.0 -X main.x=y"),
		"quote":        repl("-v", `1.0.0"`),
		"build meta":   repl("-v", "1.0.0+x"),
		"commit":       repl("-c", "abc; rm -rf"),
		"commit upper": repl("-c", "ABCDEF0"),
		"epoch":        repl("-e", "1700000000; true"),
		"arch":         repl("-a", "riscv64"),
		"arch list":    repl("-a", "amd64,amd64;x"),
		"format":       repl("-f", "deb,tar"),
		"hyphen pre":   repl("-v", "1.0.0-rc-1"),
		"no key file":  repl("-k", filepath.Join(t.TempDir(), "missing")),
	}
	for name, args := range cases {
		out := filepath.Join(t.TempDir(), "out")
		cmd := exec.Command("bash", append([]string{buildScript, "-o", out}, args...)...)
		o, err := cmd.CombinedOutput()
		ee, ok := err.(*exec.ExitError)
		if !ok || ee.ExitCode() != 2 {
			t.Errorf("%s: err = %v\n%s", name, err, o)
		}
		if _, err := os.Stat(out); err == nil {
			t.Errorf("%s: the output directory was created for a refused build", name)
		}
	}
	// A non-empty output directory is refused too.
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "x"), nil, 0o644)
	if o, err := exec.Command("bash", append([]string{buildScript, "-o", dir}, good...)...).CombinedOutput(); err == nil {
		t.Errorf("non-empty output accepted\n%s", o)
	}
}

func TestWriteManifestRefusals(t *testing.T) {
	bin, err := os.Executable() // any Go binary carries build info
	if err != nil {
		t.Fatal(err)
	}
	pub := vectorKey().Public().(ed25519.PublicKey)
	opts := func(dir string) ManifestOptions {
		return ManifestOptions{Dir: dir, Version: "1.0.0", Commit: "0123456789ab", SourceDateEpoch: 1700000000, PublicKey: pub, MinProtocol: Protocol{Major: 1}, AgentBinary: bin}
	}
	put := func(dir, name string) { os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644) }

	dir := t.TempDir()
	put(dir, "sakuraops-agent_1.0.0_amd64.deb")
	put(dir, "sakuraops-agent-1.0.0.x86_64.rpm")
	m, err := WriteManifest(opts(dir))
	if err != nil || len(m.Artefacts) != 2 {
		t.Fatalf("good directory: %v", err)
	}
	if _, err := WriteManifest(opts(dir)); err == nil {
		t.Error("an existing manifest was overwritten")
	}
	for name, mk := range map[string]func(dir string){
		"other version in a name": func(d string) { put(d, "sakuraops-agent_1.0.1_amd64.deb") },
		"stray file":              func(d string) { put(d, "notes.txt") },
		"unknown arch":            func(d string) { put(d, "sakuraops-agent_1.0.0_riscv64.deb") },
		"symlink":                 func(d string) { os.Symlink("/etc/passwd", filepath.Join(d, "sakuraops-agent_1.0.0_arm64.deb")) },
		"subdirectory":            func(d string) { os.Mkdir(filepath.Join(d, "sub"), 0o755) },
		"empty directory":         func(d string) {},
	} {
		d := t.TempDir()
		mk(d)
		if _, err := WriteManifest(opts(d)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	bad := opts(t.TempDir())
	bad.Commit = "xyz"
	if _, err := WriteManifest(bad); err == nil {
		t.Error("bad commit accepted")
	}
	bad = opts(t.TempDir())
	bad.AgentBinary = filepath.Join(t.TempDir(), "missing")
	if _, err := WriteManifest(bad); err == nil {
		t.Error("missing binary accepted")
	}
}

// Build the packages for real and run the contents check on each: the deb with dpkg-deb, the rpm with rpm -qp (needs rpmbuild and rpm).
func TestBuiltPackagesMatchExpectedContents(t *testing.T) {
	requireBuildTests(t)
	base := t.TempDir()
	out := filepath.Join(base, "dist")
	m, _ := scriptBuild(t, out, "amd64,arm64", "1700000000", filepath.Join(base, "tmp"))
	expected := filepath.Join(pkgDir, "expected-contents.txt")
	checked := 0
	for _, a := range m.Artefacts {
		tool := "dpkg-deb"
		if a.Format == FormatRPM {
			tool = "rpm"
		}
		if _, err := exec.LookPath(tool); err != nil {
			if os.Getenv("SAKURAOPS_REQUIRE_UNIT_CHECKS") == "1" {
				t.Fatalf("%s is required", tool)
			}
			t.Logf("NOT RUN: %s is not installed; %s not checked", tool, a.File)
			continue
		}
		archName := a.Arch
		if a.Format == FormatRPM {
			archName = map[string]string{ArchAMD64: "x86_64", ArchARM64: "aarch64"}[a.Arch]
		}
		o, err := exec.Command("bash", contentsCheck, a.Format, filepath.Join(out, a.File), expected, "0.2.0-alpha.1", archName).CombinedOutput()
		if err != nil {
			t.Errorf("%s: %v\n%s", a.File, err, o)
			continue
		}
		t.Logf("%s", strings.TrimSpace(string(o)))
		checked++
	}
	if checked == 0 {
		t.Error("no package was checked")
	}
}
