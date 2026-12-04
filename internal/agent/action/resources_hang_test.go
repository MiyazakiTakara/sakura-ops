package action

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"golang.org/x/sys/unix"
)

// blockingStatfs never returns until released: a hung mount.
type blockingStatfs struct {
	release chan struct{}
	calls   atomic.Int64
	mu      sync.Mutex
	paths   map[string]int
}

func newBlocking(t *testing.T) *blockingStatfs {
	b := &blockingStatfs{release: make(chan struct{}), paths: map[string]int{}}
	t.Cleanup(func() { close(b.release) })
	return b
}

func (b *blockingStatfs) fn(path, _ string) (StatfsResult, error) {
	b.calls.Add(1)
	b.mu.Lock()
	b.paths[path]++
	b.mu.Unlock()
	<-b.release
	return StatfsResult{}, nil
}

func hangRun(t *testing.T, g *StatfsGate, fsys fstest.MapFS, fn func(string, string) (StatfsResult, error)) Outputs {
	t.Helper()
	out, err := Sources{FS: fsys, Statfs: fn, Gate: g, StatfsTimeout: 20 * time.Millisecond}.Resources(context.Background(), nil, resNow)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// F1: a hung mount costs one blocked call, not one per run; the other values survive every time.
func TestHungStatfsIsBoundedAcrossRuns(t *testing.T) {
	b, g := newBlocking(t), &StatfsGate{}
	for i := 0; i < 25; i++ {
		out := hangRun(t, g, resFS(), b.fn)
		if out["status"] != "partial" || out["error_code"] != "disk_unreadable" {
			t.Fatalf("run %d: %v %v", i, out["status"], out["error_code"])
		}
		for _, k := range []string{"mem_total_bytes", "load1_milli", "cpu_count", "uptime_seconds"} {
			if _, ok := out[k]; !ok {
				t.Fatalf("run %d: %s was lost with the disk timeout", i, k)
			}
		}
		for _, k := range []string{"disk_max_used_percent", "disk_mounts_count"} {
			if _, ok := out[k]; ok {
				t.Fatalf("run %d: %s reported although every statfs hung", i, k)
			}
		}
	}
	// resFS has three allowlisted filesystems: each was called exactly once, in the first run, and never again.
	if b.calls.Load() != 3 || g.InFlight() != 3 {
		t.Errorf("statfs calls %d, in flight %d, want 3 and 3 after 25 runs", b.calls.Load(), g.InFlight())
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for p, n := range b.paths {
		if n != 1 {
			t.Errorf("%s was called %d times", p, n)
		}
	}
}

// F1: the process-wide cap, with many distinct stuck mounts.
func TestHungStatfsCapStopsAllCalls(t *testing.T) {
	b, g := newBlocking(t), &StatfsGate{}
	var tab strings.Builder
	for i := 0; i < 30; i++ {
		fmt.Fprintf(&tab, "%d 1 9:%d / /mnt/d%d rw - ext4 /dev/d%d rw\n", 100+i, i, i, i)
	}
	m := resFS()
	m["proc/self/mountinfo"] = &fstest.MapFile{Data: []byte(tab.String())}
	for i := 0; i < 5; i++ {
		out := hangRun(t, g, m, b.fn)
		if out["error_code"] != "disk_unreadable" && out["error_code"] != "mounts_truncated" {
			t.Fatalf("code %v", out["error_code"])
		}
		if _, ok := out["mem_total_bytes"]; !ok {
			t.Fatal("memory lost")
		}
	}
	if b.calls.Load() != int64(maxStatfsInFlight) || g.InFlight() != maxStatfsInFlight {
		t.Errorf("calls %d, in flight %d, cap %d", b.calls.Load(), g.InFlight(), maxStatfsInFlight)
	}
}

// A mount that recovers is measured again; a stuck one does not block the healthy ones.
func TestStuckMountDoesNotBlockHealthyOnesAndRecovers(t *testing.T) {
	g := &StatfsGate{}
	release := make(chan struct{})
	var stuck atomic.Bool
	stuck.Store(true)
	good := goodStatfs()
	fn := func(path, dev string) (StatfsResult, error) {
		if path == "/data" && stuck.Load() {
			<-release
		}
		return good.fn(path, dev)
	}
	out := hangRun(t, g, resFS(), fn)
	if out["error_code"] != "disk_unreadable" || out["disk_mounts_count"] != int64(2) {
		t.Fatalf("the two healthy mounts must be read: %v %v", out["error_code"], out["disk_mounts_count"])
	}
	stuck.Store(false)
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for g.InFlight() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	out = hangRun(t, g, resFS(), fn)
	if out["status"] != "ok" || out["disk_mounts_count"] != int64(3) {
		t.Fatalf("after recovery: %v %v", out["status"], out["error_code"])
	}
}

// F2: RealStatfs measures exactly the directory mountinfo named.
func TestRealStatfsRefusesSymlinksAndWrongDevices(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Stat(dir, &st); err != nil {
		t.Fatal(err)
	}
	dev := fmt.Sprintf("%d:%d", unix.Major(uint64(st.Dev)), unix.Minor(uint64(st.Dev)))
	r, err := RealStatfs(dir, dev)
	if err != nil || r.Blocks == 0 || r.Bsize == 0 {
		t.Fatalf("the real directory with its own device: %+v %v", r, err)
	}
	if _, err := RealStatfs(dir, "1:1"); err == nil {
		t.Error("a device that mountinfo did not name must be refused")
	}
	if _, err := RealStatfs(dir, "garbage"); err == nil {
		t.Error("a malformed device must be refused")
	}
	// A symlink as the mount point, and a symlink in the middle of the path.
	real := filepath.Join(dir, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := RealStatfs(link, dev); err == nil {
		t.Error("a symlink as the mount point must be refused")
	}
	if _, err := RealStatfs(filepath.Join(link, "."), dev); err == nil {
		t.Error("a path through a symlink must be refused")
	}
	if _, err := RealStatfs(real, dev); err != nil {
		t.Errorf("the same directory without the link: %v", err)
	}
	// A file, a missing path and a relative path.
	f := filepath.Join(dir, "file")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{f, filepath.Join(dir, "missing"), "relative/dir"} {
		if _, err := RealStatfs(p, dev); err == nil {
			t.Errorf("%q must be refused", p)
		}
	}
}

// F2 through the adapter: a refused measurement is disk_unreadable, never a value.
func TestAdapterReportsDeviceMismatchAsDiskUnreadable(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := resFS()
	// mountinfo claims a device that the directory is not on.
	m["proc/self/mountinfo"] = &fstest.MapFile{Data: []byte("1 0 1:1 / " + dir + " rw - ext4 /dev/x rw\n")}
	out, err := Sources{FS: m, Gate: &StatfsGate{}}.Resources(context.Background(), nil, resNow)
	if err != nil {
		t.Fatal(err)
	}
	if out["error_code"] != "disk_unreadable" {
		t.Fatalf("%v", out["error_code"])
	}
	if _, ok := out["disk_max_used_percent"]; ok {
		t.Error("a value from the wrong filesystem was reported")
	}
}
