package action

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/fstest"
	"time"
	"unicode/utf8"
)

var resNow = time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)

const (
	meminfoOK = "MemTotal:       16384000 kB\nMemFree:         1000000 kB\nMemAvailable:   12288000 kB\nBuffers:          100 kB\nSwapCached:  0 kB\nSwapTotal:       2097152 kB\nSwapFree:        1572864 kB\n"
	loadavgOK = "0.52 1.50 0.059 2/467 12345\n"
	statOK    = "cpu  1 2 3 4 5 6 7 8 9 10\ncpu0 1 2 3 4 5 6 7 8 9 10\ncpu1 1 2 3 4 5 6 7 8 9 10\ncpu2 1 2 3 4 5 6 7 8 9 10\ncpu3 1 2 3 4 5 6 7 8 9 10\nintr 1 2 3\nctxt 5\nbtime 1\n"
	cpuinfoOK = "processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: Fictional(R)   Core(TM) X1-1000   @ 3.00GHz\ncpu MHz\t\t: 3000.000\n\nprocessor\t: 1\nmodel name\t: Fictional(R) Core(TM) X1-1000 @ 3.00GHz\n"
	mountsOK  = `22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw,errors=remount-ro
23 22 0:5 / /proc rw,nosuid shared:2 - proc proc rw
24 22 0:6 / /dev rw,nosuid shared:3 - devtmpfs udev rw
25 22 0:20 / /run rw,nosuid shared:4 - tmpfs tmpfs rw,size=1600k
26 22 8:2 / /data rw,relatime shared:5 - xfs /dev/sdb1 rw
27 22 8:1 /var/lib/bind /srv/bind rw,relatime shared:1 - ext4 /dev/sda1 rw
28 22 7:0 / /snap/core/1 ro,nodev - squashfs /dev/loop0 ro
29 22 0:30 / /mnt/nas rw - nfs4 nas:/export rw
30 22 0:31 / /mnt/space\040dir rw - ext4 /dev/sdc1 rw
`
)

func resFS() fstest.MapFS {
	return fstest.MapFS{
		"proc/meminfo":        {Data: []byte(meminfoOK)},
		"proc/loadavg":        {Data: []byte(loadavgOK)},
		"proc/stat":           {Data: []byte(statOK)},
		"proc/cpuinfo":        {Data: []byte(cpuinfoOK)},
		"proc/uptime":         {Data: []byte("86400.57 170000.12\n")},
		"proc/self/mountinfo": {Data: []byte(mountsOK)},
	}
}

type statfsRec struct {
	mu    sync.Mutex
	calls []string
	by    map[string]StatfsResult
	err   map[string]error
}

func (s *statfsRec) fn(path, _ string) (StatfsResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, path)
	if e := s.err[path]; e != nil {
		return StatfsResult{}, e
	}
	if r, ok := s.by[path]; ok {
		return r, nil
	}
	return StatfsResult{}, fmt.Errorf("unexpected statfs of %q", path)
}

func goodStatfs() *statfsRec {
	return &statfsRec{by: map[string]StatfsResult{
		"/":              {Bsize: 4096, Blocks: 1000, Bfree: 400, Bavail: 350, Files: 1000, Ffree: 900}, // used 600 of 950 -> 64 (63.16 up)
		"/data":          {Bsize: 4096, Blocks: 2000, Bfree: 100, Bavail: 100, Files: 500, Ffree: 25},   // used 1900 of 2000 -> 95; inodes 475/500 -> 95
		"/mnt/space dir": {Bsize: 4096, Blocks: 100, Bfree: 100, Bavail: 100, Files: 0, Ffree: 0},       // empty, no inode table
	}, err: map[string]error{}}
}

func runRes(t *testing.T, fsys fs.FS, sf func(string, string) (StatfsResult, error)) Outputs {
	t.Helper()
	out, err := Sources{FS: fsys, Statfs: sf}.Resources(context.Background(), nil, resNow)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestResourcesNormalReading(t *testing.T) {
	sf := goodStatfs()
	out := runRes(t, resFS(), sf.fn)
	want := Outputs{
		"mem_total_bytes": int64(16384000 * 1024), "mem_available_bytes": int64(12288000 * 1024),
		"swap_total_bytes": int64(2097152 * 1024), "swap_used_bytes": int64(524288 * 1024),
		"load1_milli": int64(520), "load5_milli": int64(1500), "load15_milli": int64(59),
		"cpu_count": int64(4), "cpu_model": "Fictional(R) Core(TM) X1-1000 @ 3.00GHz", "uptime_seconds": int64(86400),
		"disk_max_used_percent": int64(95), "disk_max_used_mount": "/data", "disk_mounts_count": int64(3), "inode_max_used_percent": int64(95),
		"status": "ok", "error_code": "", "changed": false, "observed_at": "2026-03-04T05:06:07Z", "adapter_id": "linux-procfs", "adapter_version": "1",
	}
	if len(out) != len(want) {
		t.Errorf("outputs %v", out)
	}
	for k, v := range want {
		if out[k] != v {
			t.Errorf("%s = %#v, want %#v", k, out[k], v)
		}
	}
	// Only the three real filesystems were asked: the bind mount shares /dev/sda1's device, pseudo, image and network types are never touched.
	if strings.Join(sf.calls, ",") != "/,/data,/mnt/space dir" {
		t.Errorf("statfs calls %v", sf.calls)
	}
}

func TestResourcesEveryOutputIsDeclaredAndTyped(t *testing.T) {
	r := DefaultWith(Options{Sources: Sources{FS: resFS(), Statfs: goodStatfs().fn}})
	ent, ok := r.Lookup("linux.resources", 2)
	if !ok || ent.AdapterID != "linux-procfs" {
		t.Fatal("not registered")
	}
	out, err := ent.Impl.Run(context.Background(), nil, resNow)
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
			t.Errorf("output %q is not declared", k)
			continue
		}
		var got string
		switch v.(type) {
		case string:
			got = "string"
		case int64:
			got = "integer"
		case bool:
			got = "boolean"
		}
		if got != ty {
			t.Errorf("%s: Go %T, contract %s", k, v, ty)
		}
	}
	// A fully successful reading reports every declared output (nothing is left unexplained).
	for k := range declared {
		if _, ok := out[k]; !ok {
			t.Errorf("declared output %q missing from an ok reading", k)
		}
	}
}

func TestResourcesPartialReadingsAreExplicit(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(fstest.MapFS, *statfsRec)
		code   string
		absent []string
		keep   []string
	}{
		{"meminfo missing", func(m fstest.MapFS, _ *statfsRec) { delete(m, "proc/meminfo") }, "meminfo_unavailable", []string{"mem_total_bytes", "mem_available_bytes", "swap_used_bytes"}, []string{"load1_milli", "cpu_count", "disk_max_used_percent"}},
		{"meminfo without MemAvailable", func(m fstest.MapFS, _ *statfsRec) {
			m["proc/meminfo"] = &fstest.MapFile{Data: []byte("MemTotal: 1000 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n")}
		}, "mem_available_unsupported", []string{"mem_available_bytes"}, []string{"mem_total_bytes", "swap_total_bytes"}},
		{"meminfo without swap lines", func(m fstest.MapFS, _ *statfsRec) {
			m["proc/meminfo"] = &fstest.MapFile{Data: []byte("MemTotal: 1000 kB\nMemAvailable: 500 kB\n")}
		}, "swap_unsupported", []string{"swap_total_bytes", "swap_used_bytes"}, []string{"mem_total_bytes", "mem_available_bytes"}},
		{"meminfo value not a number", func(m fstest.MapFS, _ *statfsRec) {
			m["proc/meminfo"] = &fstest.MapFile{Data: []byte("MemTotal: lots kB\nMemAvailable: 1 kB\n")}
		}, "meminfo_malformed", []string{"mem_total_bytes", "mem_available_bytes"}, nil},
		{"meminfo wrong unit", func(m fstest.MapFS, _ *statfsRec) {
			m["proc/meminfo"] = &fstest.MapFile{Data: []byte("MemTotal: 1000 MB\nMemAvailable: 1 kB\n")}
		}, "meminfo_malformed", []string{"mem_total_bytes"}, nil},
		{"meminfo available larger than total", func(m fstest.MapFS, _ *statfsRec) {
			m["proc/meminfo"] = &fstest.MapFile{Data: []byte("MemTotal: 10 kB\nMemAvailable: 20 kB\n")}
		}, "meminfo_malformed", []string{"mem_available_bytes"}, nil},
		{"meminfo swap free larger than total", func(m fstest.MapFS, _ *statfsRec) {
			m["proc/meminfo"] = &fstest.MapFile{Data: []byte("MemTotal: 10 kB\nMemAvailable: 2 kB\nSwapTotal: 1 kB\nSwapFree: 2 kB\n")}
		}, "meminfo_malformed", []string{"swap_used_bytes"}, nil},
		{"meminfo duplicate key", func(m fstest.MapFS, _ *statfsRec) {
			m["proc/meminfo"] = &fstest.MapFile{Data: []byte("MemTotal: 10 kB\nMemTotal: 11 kB\n")}
		}, "meminfo_malformed", []string{"mem_total_bytes"}, nil},
		{"meminfo absurd size", func(m fstest.MapFS, _ *statfsRec) {
			m["proc/meminfo"] = &fstest.MapFile{Data: []byte("MemTotal: 99999999999999999999 kB\nMemAvailable: 1 kB\n")}
		}, "meminfo_malformed", []string{"mem_total_bytes"}, nil},
		{"meminfo oversized", func(m fstest.MapFS, _ *statfsRec) {
			m["proc/meminfo"] = &fstest.MapFile{Data: []byte(meminfoOK + strings.Repeat("x", maxMeminfoBytes))}
		}, "meminfo_unavailable", []string{"mem_total_bytes"}, nil},
		{"loadavg missing", func(m fstest.MapFS, _ *statfsRec) { delete(m, "proc/loadavg") }, "loadavg_unavailable", []string{"load1_milli", "load5_milli", "load15_milli"}, []string{"mem_total_bytes"}},
		{"loadavg garbage", func(m fstest.MapFS, _ *statfsRec) { m["proc/loadavg"] = &fstest.MapFile{Data: []byte("a b c d e\n")} }, "loadavg_malformed", []string{"load1_milli"}, nil},
		{"loadavg NaN", func(m fstest.MapFS, _ *statfsRec) {
			m["proc/loadavg"] = &fstest.MapFile{Data: []byte("NaN 1 1 1/2 3\n")}
		}, "loadavg_malformed", []string{"load1_milli"}, nil},
		{"loadavg negative", func(m fstest.MapFS, _ *statfsRec) {
			m["proc/loadavg"] = &fstest.MapFile{Data: []byte("-1 1 1 1/2 3\n")}
		}, "loadavg_malformed", []string{"load1_milli"}, nil},
		{"loadavg huge", func(m fstest.MapFS, _ *statfsRec) {
			m["proc/loadavg"] = &fstest.MapFile{Data: []byte("1e300 1 1 1/2 3\n")}
		}, "loadavg_malformed", []string{"load1_milli"}, nil},
		{"loadavg short", func(m fstest.MapFS, _ *statfsRec) { m["proc/loadavg"] = &fstest.MapFile{Data: []byte("0.1 0.2\n")} }, "loadavg_malformed", []string{"load1_milli"}, nil},
		{"proc/stat missing", func(m fstest.MapFS, _ *statfsRec) { delete(m, "proc/stat") }, "cpu_count_unavailable", []string{"cpu_count"}, []string{"cpu_model"}},
		{"proc/stat without cpu lines", func(m fstest.MapFS, _ *statfsRec) { m["proc/stat"] = &fstest.MapFile{Data: []byte("intr 1\n")} }, "cpu_count_unavailable", []string{"cpu_count"}, nil},
		{"proc/stat bad cpu name", func(m fstest.MapFS, _ *statfsRec) { m["proc/stat"] = &fstest.MapFile{Data: []byte("cpu0x 1\n")} }, "cpu_count_unavailable", []string{"cpu_count"}, nil},
		{"proc/stat oversized", func(m fstest.MapFS, _ *statfsRec) {
			m["proc/stat"] = &fstest.MapFile{Data: []byte(statOK + strings.Repeat("intr 1\n", maxProcStatBytes/7+10))}
		}, "cpu_count_unavailable", []string{"cpu_count"}, nil},
		{"uptime missing", func(m fstest.MapFS, _ *statfsRec) { delete(m, "proc/uptime") }, "uptime_unavailable", []string{"uptime_seconds"}, nil},
		{"uptime garbage", func(m fstest.MapFS, _ *statfsRec) { m["proc/uptime"] = &fstest.MapFile{Data: []byte("x y\n")} }, "uptime_unparseable", []string{"uptime_seconds"}, nil},
		{"mountinfo missing", func(m fstest.MapFS, _ *statfsRec) { delete(m, "proc/self/mountinfo") }, "mountinfo_unavailable", []string{"disk_max_used_percent", "disk_mounts_count", "inode_max_used_percent"}, []string{"mem_total_bytes"}},
		{"mountinfo is a directory", func(m fstest.MapFS, _ *statfsRec) {
			m["proc/self/mountinfo"] = &fstest.MapFile{Mode: fs.ModeDir | 0o555}
		}, "mountinfo_unavailable", []string{"disk_max_used_percent"}, nil},
		{"mountinfo without a local filesystem", func(m fstest.MapFS, _ *statfsRec) {
			m["proc/self/mountinfo"] = &fstest.MapFile{Data: []byte("1 0 0:1 / / rw - overlay overlay rw\n2 1 0:2 / /proc rw - proc proc rw\n")}
		}, "no_local_filesystems", []string{"disk_max_used_percent"}, nil},
		{"statfs permission denied on one mount", func(_ fstest.MapFS, s *statfsRec) { s.err["/data"] = syscall.EACCES }, "disk_unreadable", []string{}, []string{"disk_max_used_percent"}},
		{"statfs fails everywhere", func(_ fstest.MapFS, s *statfsRec) {
			for _, p := range []string{"/", "/data", "/mnt/space dir"} {
				s.err[p] = syscall.EIO
			}
		}, "disk_unreadable", []string{"disk_max_used_percent", "disk_max_used_mount", "disk_mounts_count"}, nil},
		{"statfs returns nonsense", func(_ fstest.MapFS, s *statfsRec) {
			s.by["/data"] = StatfsResult{Bsize: 4096, Blocks: 10, Bfree: 20, Bavail: 5, Files: 1, Ffree: 1}
		}, "disk_stat_invalid", nil, []string{"disk_max_used_percent"}},
		{"no inode table anywhere", func(_ fstest.MapFS, s *statfsRec) {
			s.by["/"] = StatfsResult{Bsize: 4096, Blocks: 1000, Bfree: 400, Bavail: 350}
			s.by["/data"] = StatfsResult{Bsize: 4096, Blocks: 2000, Bfree: 100, Bavail: 100}
		}, "inodes_unsupported", []string{"inode_max_used_percent"}, []string{"disk_max_used_percent"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, sf := resFS(), goodStatfs()
			c.mutate(m, sf)
			out := runRes(t, m, sf.fn)
			if out["status"] != "partial" || out["error_code"] != c.code {
				t.Fatalf("status %v code %v, want partial %s", out["status"], out["error_code"], c.code)
			}
			for _, k := range c.absent {
				if _, ok := out[k]; ok {
					t.Errorf("%s must be absent, not guessed: %v", k, out[k])
				}
			}
			for _, k := range c.keep {
				if _, ok := out[k]; !ok {
					t.Errorf("%s was lost with an unrelated failure", k)
				}
			}
		})
	}
}

func TestResourcesMemoryOddButValid(t *testing.T) {
	m, sf := resFS(), goodStatfs()
	m["proc/meminfo"] = &fstest.MapFile{Data: []byte("MemTotal: 4 kB\nMemAvailable: 0 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n")}
	m["proc/loadavg"] = &fstest.MapFile{Data: []byte("0.00 0.00 0.00 1/1 1\n")}
	out := runRes(t, m, sf.fn)
	if out["status"] != "ok" || out["mem_available_bytes"] != int64(0) || out["swap_total_bytes"] != int64(0) || out["swap_used_bytes"] != int64(0) || out["load1_milli"] != int64(0) {
		t.Errorf("%v", out)
	}
}

func TestResourcesCPUModelIsDataNotTrusted(t *testing.T) {
	for name, tc := range map[string]struct{ cpuinfo, want string }{
		"missing model (arm)":     {"processor\t: 0\nCPU part\t: 0xd08\n", "unknown"},
		"control characters":      {"model name\t: Evil\x1b]0;x\x07\n", "unknown"},
		"non-ASCII":               {"model name\t: Pr\u00f6zessor\n", "unknown"},
		"too long":                {"model name\t: " + strings.Repeat("A", 200) + "\n", "unknown"},
		"empty":                   {"model name\t:\n", "unknown"},
		"model name after 64 KiB": {strings.Repeat("processor\t: 0\n", 5000) + "model name\t: Late\n", "unknown"},
	} {
		m := resFS()
		m["proc/cpuinfo"] = &fstest.MapFile{Data: []byte(tc.cpuinfo)}
		out := runRes(t, m, goodStatfs().fn)
		if out["cpu_model"] != tc.want {
			t.Errorf("%s: %q", name, out["cpu_model"])
		}
	}
	m := resFS()
	delete(m, "proc/cpuinfo")
	if out := runRes(t, m, goodStatfs().fn); out["cpu_model"] != "unknown" || out["status"] != "ok" {
		t.Errorf("a missing cpuinfo is an unknown model, not a failure: %v", out)
	}
}

func TestResourcesPseudoFilesystemFilterIsAnAllowlist(t *testing.T) {
	var b strings.Builder
	types := []string{"proc", "sysfs", "tmpfs", "devtmpfs", "cgroup2", "overlay", "squashfs", "fuse.sshfs", "autofs", "nfs", "nfs4", "cifs", "ramfs", "9p", "iso9660", "ntfs", "unknownfs", "devpts", "securityfs", "bpf", "efivarfs", "fusectl"}
	for i, ty := range types {
		fmt.Fprintf(&b, "%d 1 0:%d / /m%d rw - %s src rw\n", 100+i, 100+i, i, ty)
	}
	b.WriteString("1 0 8:1 / / rw - ext4 /dev/sda1 rw\n")
	m := resFS()
	m["proc/self/mountinfo"] = &fstest.MapFile{Data: []byte(b.String())}
	sf := goodStatfs()
	out := runRes(t, m, sf.fn)
	if len(sf.calls) != 1 || sf.calls[0] != "/" || out["disk_mounts_count"] != int64(1) {
		t.Errorf("only the ext4 root may be statfs'd: %v %v", sf.calls, out["disk_mounts_count"])
	}
}

func TestResourcesMalformedMountLinesAreSkippedAndReported(t *testing.T) {
	m, sf := resFS(), goodStatfs()
	bad := []string{
		"garbage",
		"1 0 8:1 / / rw", // no separator
		"1 0 8:1 / /x rw - ",
		"1 0 81 / /x rw - ext4 /dev/x rw",             // no major:minor
		"1 0 8:9 / relative rw - ext4 /dev/x rw",      // not absolute
		"1 0 8:9 / /a\\0 rw - ext4 /dev/x rw",         // broken escape
		"1 0 8:9 / /a\\012b rw - ext4 /dev/x rw",      // newline in the path
		"1 0 8:9 / /a\\033]0;x rw - ext4 /dev/x rw",   // escape character in the path
		"1 0 8:9 / /a\\342\\200\\256b rw - ext4 x rw", // bidi override (U+202E)
		"1 0 8:9 / /a\\377 rw - ext4 /dev/x rw",       // invalid UTF-8
		"1 0 8:9 / /" + strings.Repeat("a", 300) + " rw - ext4 /dev/x rw",
	}
	m["proc/self/mountinfo"] = &fstest.MapFile{Data: []byte(strings.Join(bad, "\n") + "\n" + mountsOK)}
	out := runRes(t, m, sf.fn)
	if out["status"] != "partial" || out["error_code"] != "mountinfo_malformed" {
		t.Fatalf("%v %v", out["status"], out["error_code"])
	}
	if out["disk_mounts_count"] != int64(3) || out["disk_max_used_percent"] != int64(95) {
		t.Errorf("the well-formed mounts must still be read: %v", out)
	}
	for _, c := range sf.calls {
		if strings.ContainsAny(c, "\x1b\n") || !utf8.ValidString(c) || !strings.HasPrefix(c, "/") {
			t.Errorf("statfs of a hostile path %q", c)
		}
	}
}

func TestResourcesHugeMountTableIsBounded(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 3000; i++ {
		fmt.Fprintf(&b, "%d 1 9:%d / /mnt/d%d rw - ext4 /dev/d%d rw\n", 1000+i, i, i, i)
	}
	m := resFS()
	m["proc/self/mountinfo"] = &fstest.MapFile{Data: []byte(b.String())}
	var n int
	sf := func(path, _ string) (StatfsResult, error) {
		n++
		return StatfsResult{Bsize: 4096, Blocks: 100, Bfree: 50, Bavail: 50, Files: 10, Ffree: 5}, nil
	}
	out := runRes(t, m, sf)
	if n != maxFilesystems || out["disk_mounts_count"] != int64(maxFilesystems) {
		t.Errorf("statfs calls %d, count %v, want %d", n, out["disk_mounts_count"], maxFilesystems)
	}
	if out["status"] != "partial" || out["error_code"] != "mounts_truncated" {
		t.Errorf("a truncated table must be said: %v %v", out["status"], out["error_code"])
	}

	// Beyond the line bound and the byte bound.
	m["proc/self/mountinfo"] = &fstest.MapFile{Data: []byte(strings.Repeat("1 0 0:1 / /p rw - proc proc rw\n", 100000))}
	n = 0
	out = runRes(t, m, sf)
	if n != 0 || out["error_code"] != "mounts_truncated" {
		t.Errorf("huge table of pseudo mounts: calls %d, code %v", n, out["error_code"])
	}
}

func TestResourcesUnreadableFilesThroughTheFS(t *testing.T) {
	deny := func(names ...string) fs.FS {
		return denyFS{FS: resFS(), deny: map[string]bool{}}.with(names...)
	}
	out := runRes(t, deny("proc/meminfo", "proc/self/mountinfo"), goodStatfs().fn)
	if out["status"] != "partial" || out["error_code"] != "meminfo_unavailable" {
		t.Fatalf("%v %v", out["status"], out["error_code"])
	}
	if _, ok := out["mem_total_bytes"]; ok {
		t.Error("memory reported although unreadable")
	}
	if _, ok := out["disk_mounts_count"]; ok {
		t.Error("disks reported although mountinfo is unreadable")
	}
	if out["cpu_count"] != int64(4) {
		t.Error("the readable parts must survive")
	}
}

type denyFS struct {
	fs.FS
	deny map[string]bool
}

func (d denyFS) with(names ...string) denyFS {
	for _, n := range names {
		d.deny[n] = true
	}
	return d
}

func (d denyFS) Open(name string) (fs.File, error) {
	if d.deny[name] {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	return d.FS.Open(name)
}

func TestResourcesAreCancelable(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (Sources{FS: resFS(), Statfs: goodStatfs().fn}).Resources(ctx, nil, resNow); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
	// Cancelled between two statfs calls: no result, no partial disk reading presented as a success.
	ctx, cancel = context.WithCancel(context.Background())
	sf := func(string, string) (StatfsResult, error) {
		cancel()
		return StatfsResult{Bsize: 1, Blocks: 10, Bfree: 5, Bavail: 5, Files: 1, Ffree: 1}, nil
	}
	if _, err := (Sources{FS: resFS(), Statfs: sf}).Resources(ctx, nil, resNow); !errors.Is(err, context.Canceled) {
		t.Errorf("cancel during disks: err = %v", err)
	}
}

func TestUsedPercentRoundsUpAndNeverOverflows(t *testing.T) {
	for _, c := range []struct {
		used, avail uint64
		want        int64
	}{
		{0, 100, 0}, {1, 99, 1}, {600, 350, 64}, {95, 5, 95}, {100, 0, 100}, {1, 0, 100}, {0, 0, -1},
		{1<<63 - 1, 1<<63 - 1, 50}, {1 << 63, 1 << 63, -1}, {1<<64 - 1, 0, 100},
	} {
		if got := usedPercent(c.used, c.avail); got != c.want {
			t.Errorf("usedPercent(%d,%d) = %d, want %d", c.used, c.avail, got, c.want)
		}
	}
}

func FuzzParseMountinfo(f *testing.F) {
	f.Add([]byte(mountsOK))
	f.Add([]byte("1 0 8:1 / /a\\040b rw - ext4 /dev/x rw\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		ms, _, _ := parseMountinfo(data)
		if len(ms) > maxFilesystems {
			t.Fatal("unbounded")
		}
		for _, m := range ms {
			if !strings.HasPrefix(m.point, "/") || len(m.point) > maxMountPoint || !localFSTypes[m.fstype] {
				t.Fatalf("accepted %+v", m)
			}
			for _, r := range m.point {
				if r < 0x20 || r == 0x7f {
					t.Fatalf("control character in %q", m.point)
				}
			}
		}
	})
}

func FuzzReadMeminfo(f *testing.F) {
	f.Add([]byte(meminfoOK))
	f.Fuzz(func(t *testing.T, data []byte) {
		m, _ := readMeminfo(fstest.MapFS{"proc/meminfo": {Data: data}})
		if m.total < 0 || m.avail < 0 || m.swapTotal < 0 || m.swapUsed < 0 || m.total > 1<<53-1 {
			t.Fatalf("%+v", m)
		}
	})
}
