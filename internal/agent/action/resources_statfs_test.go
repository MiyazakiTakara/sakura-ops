package action

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"golang.org/x/sys/unix"
)

// realMountID is an independent oracle: the mount ID that /proc/self/mountinfo gives to the topmost mount holding dir.
func realMountID(t *testing.T, dir string) string {
	t.Helper()
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Skipf("no mountinfo: %v", err)
	}
	best, id := -1, ""
	for _, l := range strings.Split(string(data), "\n") {
		f := strings.Split(l, " ")
		if len(f) < 10 {
			continue
		}
		p, ok := unescapeMount(f[4])
		if !ok {
			continue
		}
		if (dir == p || strings.HasPrefix(dir, strings.TrimSuffix(p, "/")+"/")) && len(p) >= best {
			best, id = len(p), f[0]
		}
	}
	if id == "" {
		t.Fatal("no mount holds the temp dir")
	}
	return id
}

// F1: RealStatfs pins the directory by MOUNT ID (fdinfo mnt_id), not by st_dev, and refuses symlinks.
func TestRealStatfsPinsTheMountIDAndRefusesSymlinks(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	id := realMountID(t, dir)
	// The handle's own mount ID (fdinfo) is what mountinfo names for this directory.
	fd, err := openNoSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := fdMountID(fd)
	unix.Close(fd)
	if err != nil || got != id {
		t.Fatalf("fdinfo mount id %q (%v), mountinfo %q", got, err, id)
	}
	r, err := RealStatfs(dir, id)
	if err != nil || r.Blocks == 0 || r.Bsize == 0 {
		t.Fatalf("the real directory with its own mount id: %+v %v", r, err)
	}
	other := "999999999"
	if id == other {
		other = "999999998"
	}
	for _, bad := range []string{other, "", "garbage", "-1", "1:1", "12345678901"} {
		if _, err := RealStatfs(dir, bad); err == nil {
			t.Errorf("mount id %q must be refused", bad)
		}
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
	if _, err := RealStatfs(link, id); err == nil {
		t.Error("a symlink as the mount point must be refused")
	}
	if _, err := RealStatfs(filepath.Join(link, "x"), id); err == nil {
		t.Error("a path through a symlink must be refused")
	}
	if _, err := RealStatfs(real, id); err != nil {
		t.Errorf("the same directory without the link: %v", err)
	}
	f := filepath.Join(dir, "file")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{f, filepath.Join(dir, "missing"), "relative/dir", filepath.Join(dir, ".") + "/.", filepath.Join(real, "..") + "/x"} {
		if _, err := RealStatfs(p, id); err == nil {
			t.Errorf("%q must be refused", p)
		}
	}
}

// F2: the component walk (the only way the agent opens a mount point, no openat2) tested directly.
func TestOpenNoSymlinksWalk(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a := filepath.Join(dir, "a", "b")
	if err := os.MkdirAll(a, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/", dir, a, dir + "//a///b/"} {
		fd, err := openNoSymlinks(p)
		if err != nil {
			t.Errorf("%q: %v", p, err)
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
			t.Errorf("%q: not a directory handle (%v)", p, err)
		}
		unix.Close(fd)
	}
	// The handle is the very directory asked for.
	fd, err := openNoSymlinks(a)
	if err != nil {
		t.Fatal(err)
	}
	var want, got unix.Stat_t
	if err := unix.Stat(a, &want); err != nil {
		t.Fatal(err)
	}
	if err := unix.Fstat(fd, &got); err != nil {
		t.Fatal(err)
	}
	unix.Close(fd)
	if want.Ino != got.Ino || want.Dev != got.Dev {
		t.Errorf("opened inode %d, asked %d", got.Ino, want.Ino)
	}
	// Negative: a symlink as the LAST component, in the MIDDLE, to a file, and a dangling one; plus dot components and a relative path.
	links := map[string]string{"last": a, "mid": filepath.Join(dir, "a"), "tofile": filepath.Join(dir, "file"), "dangling": filepath.Join(dir, "nowhere")}
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(dir, "last"), filepath.Join(dir, "mid", "b"), filepath.Join(dir, "tofile"),
		filepath.Join(dir, "dangling"), filepath.Join(dir, "file"), filepath.Join(dir, "a") + "/..", dir + "/./a", "", "a/b"} {
		if fd, err := openNoSymlinks(p); err == nil {
			unix.Close(fd)
			t.Errorf("%q must be refused", p)
		}
	}
}

func TestParseFdinfoMountID(t *testing.T) {
	good := "pos:\t0\nflags:\t010000000\nmnt_id:\t4711\nino:\t2\n"
	if id, err := parseFdinfoMountID([]byte(good)); err != nil || id != "4711" {
		t.Fatalf("%q %v", id, err)
	}
	if id, err := parseFdinfoMountID([]byte("mnt_id: 0042\n")); err != nil || id != "42" {
		t.Errorf("canonical form: %q %v", id, err)
	}
	for name, in := range map[string]string{
		"empty":       "",
		"missing":     "pos:\t0\nflags:\t0\n",
		"twice":       "mnt_id:\t1\nmnt_id:\t2\n",
		"not numeric": "mnt_id:\tabc\n",
		"negative":    "mnt_id:\t-3\n",
		"empty value": "mnt_id:\t\n",
		"hex":         "mnt_id:\t0x10\n",
		"too long":    "mnt_id:\t99999999999\n",
		"overflow":    "mnt_id:\t9999999999\n",
		"two numbers": "mnt_id:\t1 2\n",
		"binary":      "mnt_id:\t1\x00\n",
	} {
		if id, err := parseFdinfoMountID([]byte(in)); err == nil {
			t.Errorf("%s: accepted as %q", name, id)
		}
	}
}

// F1 through the adapter: only the mount ID decides, and a mismatch is disk_unreadable, never a value.
func TestAdapterPinsByMountIDNotByDevice(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	id := realMountID(t, dir)
	run := func(mountinfo string) Outputs {
		m := resFS()
		m["proc/self/mountinfo"] = &fstest.MapFile{Data: []byte(mountinfo)}
		out, err := Sources{FS: m, Gate: &StatfsGate{}}.Resources(context.Background(), nil, resNow)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	// The device is made up (on btrfs it never equals st_dev): the old st_dev check refused this, the mount ID check measures it.
	out := run(fmt.Sprintf("%s 0 0:77 / %s rw - btrfs /dev/x rw\n", id, dir))
	if out["disk_mounts_count"] != int64(1) {
		t.Fatalf("a matching mount id with an unrelated device must be measured: %v %v", out["status"], out["error_code"])
	}
	out = run(fmt.Sprintf("999999999 0 0:77 / %s rw - btrfs /dev/x rw\n", dir))
	if out["error_code"] != "disk_unreadable" {
		t.Fatalf("%v", out["error_code"])
	}
	if _, ok := out["disk_max_used_percent"]; ok {
		t.Error("a value from the wrong mount was reported")
	}
}

// F4: stacked mounts on one mount point measure only the topmost line; the shadowed ones are skipped, not unreadable.
func TestShadowedMountsAreSkippedNotUnreadable(t *testing.T) {
	// ProtectHome=true style: the real /home (xfs, 8:3) is covered by an inaccessible tmpfs node; a later ext4 also covers /data.
	tab := `22 1 8:1 / / rw - ext4 /dev/sda1 rw
30 22 8:3 / /home rw - xfs /dev/sda3 rw
31 22 0:50 / /home ro - tmpfs tmpfs rw
32 22 8:4 / /data rw - xfs /dev/sdb1 rw
33 22 8:5 / /data rw - ext4 /dev/sdc1 rw
34 22 8:6 / /data rw - tmpfs tmpfs rw
`
	mounts, malformed, overflow := parseMountinfo([]byte(tab))
	if malformed != 0 || overflow {
		t.Fatalf("malformed %d overflow %v", malformed, overflow)
	}
	got := []string{}
	for _, m := range mounts {
		got = append(got, m.point+"="+m.id)
	}
	if strings.Join(got, ",") != "/=22" {
		t.Fatalf("only the visible mounts are measured: %v", got)
	}
	// The last visible mount wins when it is a real filesystem.
	mounts, _, _ = parseMountinfo([]byte("30 22 8:3 / /home rw - xfs /dev/sda3 rw\n31 22 8:7 / /home rw - ext4 /dev/sda7 rw\n"))
	if len(mounts) != 1 || mounts[0].id != "31" || mounts[0].fstype != "ext4" {
		t.Fatalf("topmost line expected: %+v", mounts)
	}
	// Through the adapter: no disk_unreadable and a full reading.
	m := resFS()
	m["proc/self/mountinfo"] = &fstest.MapFile{Data: []byte("22 1 8:1 / / rw - ext4 /dev/sda1 rw\n30 22 8:3 / /home rw - xfs /dev/sda3 rw\n31 22 0:50 / /home ro - tmpfs tmpfs rw\n")}
	sf := goodStatfs()
	out := runRes(t, m, sf.fn)
	if out["status"] != "ok" || out["disk_mounts_count"] != int64(1) {
		t.Fatalf("%v %v %v", out["status"], out["error_code"], out["disk_mounts_count"])
	}
	for _, c := range sf.calls {
		if c == "/home" {
			t.Error("the shadowed /home was measured")
		}
	}
}

func TestMountinfoRefusesAMalformedMountID(t *testing.T) {
	for _, id := range []string{"x", "-1", "1a", "12345678901", ""} {
		if _, bad, _ := parseMountinfo([]byte(id + " 22 8:1 / /data rw - ext4 /dev/sda1 rw\n")); bad != 1 {
			t.Errorf("mount id %q: malformed=%d", id, bad)
		}
	}
}
