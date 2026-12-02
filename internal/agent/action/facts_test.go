package action

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"
	"time"
)

var factsNow = time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)

const testBootID = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"

func goodFS(t *testing.T, osr string) fstest.MapFS {
	return fstest.MapFS{
		"etc/os-release":                 {Data: fixture(t, osr)},
		"proc/uptime":                    {Data: []byte("86400.57 170000.12\n")},
		"proc/sys/kernel/random/boot_id": {Data: []byte(testBootID + "\n")},
	}
}

func unameOf(rel, machine string) func() (Utsname, error) {
	return func() (Utsname, error) { return Utsname{Release: rel, Machine: machine}, nil }
}

func runFacts(t *testing.T, s Sources) Outputs {
	t.Helper()
	out, err := s.Facts(context.Background(), nil, factsNow)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestFactsRealisticDistributions(t *testing.T) {
	for _, c := range []struct {
		file, id, ver, kernel, machine, arch string
	}{
		{"ubuntu-24.04", "ubuntu", "24.04", "6.8.0-45-generic", "x86_64", "amd64"},
		{"oracle-8", "ol", "8.10", "5.15.0-206.153.7.el8uek.aarch64", "aarch64", "arm64"},
	} {
		out := runFacts(t, Sources{FS: goodFS(t, c.file), Uname: unameOf(c.kernel, c.machine)})
		want := Outputs{"os_id": c.id, "os_version": c.ver, "kernel": c.kernel, "arch": c.arch, "uptime_seconds": int64(86400), "boot_id": testBootID,
			"status": "ok", "error_code": "", "changed": false, "observed_at": "2026-03-04T05:06:07Z", "adapter_id": "linux-common", "adapter_version": "1"}
		if len(out) != len(want) {
			t.Errorf("%s: %v", c.file, out)
		}
		for k, v := range want {
			if out[k] != v {
				t.Errorf("%s: %s = %#v, want %#v", c.file, k, out[k], v)
			}
		}
	}
}

func TestFactsEveryOutputIsDeclaredAndTyped(t *testing.T) {
	r := DefaultWith(Options{Sources: Sources{FS: goodFS(t, "ubuntu-24.04"), Uname: unameOf("6.8.0", "x86_64")}})
	for _, id := range []string{"linux.facts", "agent.ping", "agent.version"} {
		ent, ok := r.Lookup(id, 1)
		if !ok {
			t.Fatalf("%s not registered", id)
		}
		out, err := ent.Impl.Run(context.Background(), nil, factsNow)
		if err != nil {
			t.Fatal(err)
		}
		declared := map[string]string{}
		for _, o := range ent.Contract.Outputs {
			declared[o.Name] = string(o.Type)
		}
		for k, v := range out {
			ty, ok := declared[k]
			if !ok {
				t.Errorf("%s: output %q is not declared by the contract", id, k)
				continue
			}
			switch v.(type) {
			case string:
				ok = ty == "string"
			case int64:
				ok = ty == "integer"
			case bool:
				ok = ty == "boolean"
			default:
				ok = false
			}
			if !ok {
				t.Errorf("%s: output %q has Go type %T, contract says %s", id, k, v, ty)
			}
		}
	}
}

func TestFactsFallbackToUsrLib(t *testing.T) {
	fsys := goodFS(t, "oracle-8")
	fsys["usr/lib/os-release"] = fsys["etc/os-release"]
	delete(fsys, "etc/os-release")
	out := runFacts(t, Sources{FS: fsys, Uname: unameOf("5.15.0", "x86_64")})
	if out["os_id"] != "ol" || out["status"] != "ok" {
		t.Fatalf("%v", out)
	}
}

func TestFactsErrorsAreExplicitAndNothingIsGuessed(t *testing.T) {
	big := []byte("ID=ubuntu\n#" + strings.Repeat("x", maxOSReleaseBytes))
	for _, c := range []struct {
		name   string
		mutate func(fstest.MapFS)
		uname  func() (Utsname, error)
		code   string
		absent []string
	}{
		{"os-release missing in both places", func(m fstest.MapFS) { delete(m, "etc/os-release") }, nil, "os_release_missing", []string{"os_id", "os_version"}},
		{"os-release empty", func(m fstest.MapFS) { m["etc/os-release"] = &fstest.MapFile{} }, nil, "os_release_empty", []string{"os_id"}},
		{"os-release oversized", func(m fstest.MapFS) { m["etc/os-release"] = &fstest.MapFile{Data: big} }, nil, "os_release_too_large", []string{"os_id"}},
		{"os-release binary garbage", func(m fstest.MapFS) { m["etc/os-release"] = &fstest.MapFile{Data: []byte{0, 1, 2, 0xff, 0xfe}} }, nil, "os_release_malformed", []string{"os_id"}},
		{"os-release injection", func(m fstest.MapFS) {
			m["etc/os-release"] = &fstest.MapFile{Data: []byte("ID=\"$(rm -rf /)\"\nVERSION_ID=\"`id`\"\n")}
		}, nil, "os_id_invalid", []string{"os_id", "os_version"}},
		{"os-release version injection", func(m fstest.MapFS) {
			m["etc/os-release"] = &fstest.MapFile{Data: []byte("ID=ubuntu\nVERSION_ID=\"$(id)\"\n")}
		}, nil, "os_version_invalid", []string{"os_version"}},
		{"os-release is a directory", func(m fstest.MapFS) { m["etc/os-release"] = &fstest.MapFile{Mode: 0o755 | os.ModeDir} }, nil, "os_release_not_regular", []string{"os_id"}},
		{"malformed primary is not masked by the fallback", func(m fstest.MapFS) {
			m["usr/lib/os-release"] = m["etc/os-release"]
			m["etc/os-release"] = &fstest.MapFile{Data: []byte("not a file\n")}
		}, nil, "os_release_malformed", []string{"os_id"}},
		{"proc uptime missing", func(m fstest.MapFS) { delete(m, "proc/uptime") }, nil, "uptime_unavailable", []string{"uptime_seconds"}},
		{"proc uptime unparseable", func(m fstest.MapFS) { m["proc/uptime"] = &fstest.MapFile{Data: []byte("soon 1.0\n")} }, nil, "uptime_unparseable", []string{"uptime_seconds"}},
		{"proc uptime negative", func(m fstest.MapFS) { m["proc/uptime"] = &fstest.MapFile{Data: []byte("-5 1.0\n")} }, nil, "uptime_unparseable", []string{"uptime_seconds"}},
		{"proc uptime NaN", func(m fstest.MapFS) { m["proc/uptime"] = &fstest.MapFile{Data: []byte("NaN 1.0\n")} }, nil, "uptime_unparseable", []string{"uptime_seconds"}},
		{"proc uptime Inf", func(m fstest.MapFS) { m["proc/uptime"] = &fstest.MapFile{Data: []byte("+Inf 1.0\n")} }, nil, "uptime_unparseable", []string{"uptime_seconds"}},
		{"proc uptime empty", func(m fstest.MapFS) { m["proc/uptime"] = &fstest.MapFile{} }, nil, "uptime_unparseable", []string{"uptime_seconds"}},
		{"proc uptime huge", func(m fstest.MapFS) { m["proc/uptime"] = &fstest.MapFile{Data: []byte(strings.Repeat("9", 400))} }, nil, "uptime_unavailable", []string{"uptime_seconds"}},
		{"boot_id missing", func(m fstest.MapFS) { delete(m, "proc/sys/kernel/random/boot_id") }, nil, "boot_id_unavailable", []string{"boot_id"}},
		{"boot_id invalid", func(m fstest.MapFS) { m["proc/sys/kernel/random/boot_id"] = &fstest.MapFile{Data: []byte("$(id)\n")} }, nil, "boot_id_invalid", []string{"boot_id"}},
		{"uname fails", nil, func() (Utsname, error) { return Utsname{}, errors.New("EPERM") }, "uname_failed", []string{"kernel", "arch"}},
		{"unknown machine", nil, unameOf("6.8.0", "vax"), "arch_unknown", []string{"arch"}},
		{"kernel with spaces", nil, unameOf("6.8 0", "x86_64"), "kernel_invalid", []string{"kernel"}},
		{"empty kernel", nil, unameOf("", "x86_64"), "kernel_invalid", []string{"kernel"}},
	} {
		m := goodFS(t, "ubuntu-24.04")
		if c.mutate != nil {
			c.mutate(m)
		}
		u := c.uname
		if u == nil {
			u = unameOf("6.8.0-45-generic", "x86_64")
		}
		out := runFacts(t, Sources{FS: m, Uname: u})
		if out["status"] != "partial" || out["error_code"] != c.code {
			t.Errorf("%s: status %v code %v, want partial %s", c.name, out["status"], out["error_code"], c.code)
		}
		for _, k := range c.absent {
			if _, ok := out[k]; ok {
				t.Errorf("%s: %s is present (%v) although it could not be read", c.name, k, out[k])
			}
		}
		for k, v := range out {
			if s, ok := v.(string); ok && strings.Contains(s, "rm -rf") {
				t.Errorf("%s: output %s carries injected text %q", c.name, k, s)
			}
		}
	}
}

// The hub only records a boot_id in lower case; the agent normalises what the kernel printed.
func TestFactsBootIDIsLowerCased(t *testing.T) {
	m := goodFS(t, "ubuntu-24.04")
	m["proc/sys/kernel/random/boot_id"] = &fstest.MapFile{Data: []byte(strings.ToUpper(testBootID) + "\n")}
	out := runFacts(t, Sources{FS: m, Uname: unameOf("6.8.0", "x86_64")})
	if out["boot_id"] != testBootID || out["status"] != "ok" {
		t.Fatalf("%v", out)
	}
}

func TestFactsMissingProcEntirely(t *testing.T) {
	m := fstest.MapFS{"etc/os-release": {Data: fixture(t, "ubuntu-24.04")}}
	out := runFacts(t, Sources{FS: m, Uname: unameOf("6.8.0", "x86_64")})
	if out["status"] != "partial" || out["error_code"] != "uptime_unavailable" {
		t.Fatalf("%v", out)
	}
	if out["os_id"] != "ubuntu" || out["kernel"] != "6.8.0" {
		t.Fatalf("what could be read must still be reported: %v", out)
	}
	if _, ok := out["boot_id"]; ok {
		t.Fatal("boot_id guessed")
	}
}

func TestFactsRollingReleaseWithoutVersionIsExplicit(t *testing.T) {
	m := goodFS(t, "ubuntu-24.04")
	m["etc/os-release"] = &fstest.MapFile{Data: []byte("ID=arch\nNAME=\"Arch Linux\"\n")}
	out := runFacts(t, Sources{FS: m, Uname: unameOf("6.8.0", "x86_64")})
	if out["os_id"] != "arch" || out["status"] != "partial" || out["error_code"] != "os_version_missing" {
		t.Fatalf("%v", out)
	}
	if _, ok := out["os_version"]; ok {
		t.Fatal("version guessed")
	}
}

func TestFactsOnARealDirectoryTree(t *testing.T) {
	root := t.TempDir()
	write := func(p, data string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, p), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("usr/lib/os-release", string(fixture(t, "ubuntu-24.04")))
	write("proc/uptime", "5.00 9.00\n")
	write("proc/sys/kernel/random/boot_id", testBootID+"\n")
	// The usual layout: /etc/os-release is a relative symlink to ../usr/lib/os-release.
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../usr/lib/os-release", filepath.Join(root, "etc/os-release")); err != nil {
		t.Fatal(err)
	}
	s := Sources{FS: os.DirFS(root), Uname: unameOf("6.8.0", "x86_64")}
	if out := runFacts(t, s); out["status"] != "ok" || out["os_id"] != "ubuntu" {
		t.Fatalf("symlinked os-release: %v", out)
	}

	// A symlink loop is unreadable, with a code; the fallback does not hide it.
	loop := t.TempDir()
	if err := os.MkdirAll(filepath.Join(loop, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("os-release2", filepath.Join(loop, "etc/os-release")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("os-release", filepath.Join(loop, "etc/os-release2")); err != nil {
		t.Fatal(err)
	}
	out := runFacts(t, Sources{FS: os.DirFS(loop), Uname: unameOf("6.8.0", "x86_64")})
	if out["error_code"] != "os_release_unreadable" {
		t.Fatalf("loop: %v", out)
	}
}

func TestFactsRefusesAFIFOWithoutBlocking(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(root, "etc/os-release"), 0o600); err != nil {
		t.Skip("mkfifo unavailable:", err)
	}
	done := make(chan Outputs, 1)
	go func() {
		out, _ := Sources{FS: os.DirFS(root), Uname: unameOf("6.8.0", "x86_64")}.Facts(context.Background(), nil, factsNow)
		done <- out
	}()
	select {
	case out := <-done:
		if out["error_code"] != "os_release_not_regular" {
			t.Fatalf("%v", out)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("opening a FIFO blocked the adapter")
	}
}

func TestFactsHonoursContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := Sources{FS: goodFS(t, "ubuntu-24.04"), Uname: unameOf("6.8.0", "x86_64")}
	if _, err := s.Facts(ctx, nil, factsNow); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	o := Options{}
	if _, err := o.ping(ctx, nil, factsNow); !errors.Is(err, context.Canceled) {
		t.Fatalf("ping: %v", err)
	}
	if _, err := o.version(ctx, nil, factsNow); !errors.Is(err, context.Canceled) {
		t.Fatalf("version: %v", err)
	}
}

func TestNormArch(t *testing.T) {
	for in, want := range map[string]string{"x86_64": "amd64", "aarch64": "arm64", "i686": "386", "armv7l": "arm", "riscv64": "riscv64", "s390x": "s390x", "ppc64le": "ppc64le"} {
		if got, ok := normArch(in); !ok || got != want {
			t.Errorf("%s -> %q %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "AMD64 ", "x86", "sparc64", "$(id)"} {
		if _, ok := normArch(in); ok {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestRealUnameReadsThisKernel(t *testing.T) {
	u, err := RealUname()
	if err != nil || !kernelOK(u.Release) {
		t.Fatalf("%+v, %v", u, err)
	}
	if _, ok := normArch(u.Machine); !ok {
		t.Logf("machine %q is not in the normalisation table (reported as arch_unknown)", u.Machine)
	}
}
