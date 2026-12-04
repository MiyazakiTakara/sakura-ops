package action

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// RealStatfs measures the filesystem mounted at path, and only that one. A path-based statfs follows symlinks and could be redirected to
// another filesystem (a symlink in the mount point's parent chain, or a mount that changed after mountinfo was read), so instead:
//
//  1. the mount point is opened O_PATH by walking its components with openat(O_NOFOLLOW|O_DIRECTORY) from "/", so no symlink is followed
//     anywhere in the path (only openat/close are used: they are in every systemd @file-system group, unlike openat2, which systemd 239
//     does not know and the agent's allow-list seccomp filter would turn into SIGSYS);
//  2. the mount ID of that open handle (/proc/self/fdinfo/<fd>, "mnt_id:", kernel 3.15 and later) must be the mount ID that mountinfo
//     named for this mount point, else the call fails. The mount ID is compared, not st_dev: on btrfs st_dev is a per-subvolume anonymous
//     device that never equals the device mountinfo prints, so a device comparison would refuse every btrfs filesystem;
//  3. fstatfs is called on the handle, not on the path.
//
// Any symlink, a mount ID mismatch, an unparsable fdinfo or an error is returned as an error, which the adapter reports as disk_unreadable.
// The call may block on a hung mount; the caller (guardedStatfs) bounds that.
func RealStatfs(path, mountID string) (StatfsResult, error) {
	if !isMountID(mountID) {
		return StatfsResult{}, errors.New("mountinfo mount id is not a number")
	}
	fd, err := openNoSymlinks(path)
	if err != nil {
		return StatfsResult{}, err
	}
	defer unix.Close(fd)
	got, err := fdMountID(fd)
	if err != nil {
		return StatfsResult{}, err
	}
	if got != mountID {
		return StatfsResult{}, fmt.Errorf("mount point is on mount %s, mountinfo says %s", got, mountID)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return StatfsResult{}, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return StatfsResult{}, errors.New("mount point is not a directory")
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return StatfsResult{}, err
	}
	return StatfsResult{Bsize: uint64(fs.Bsize), Blocks: fs.Blocks, Bfree: fs.Bfree, Bavail: fs.Bavail, Files: fs.Files, Ffree: fs.Ffree}, nil
}

const maxFdinfoBytes = 4 << 10

// fdMountID reads the "mnt_id:" line of /proc/self/fdinfo/<fd> (bounded read) and returns it in canonical decimal form.
func fdMountID(fd int) (string, error) {
	pfd, err := unix.Open("/proc/self/fdinfo/"+strconv.Itoa(fd), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", fmt.Errorf("fdinfo: %w", err)
	}
	defer unix.Close(pfd)
	buf := make([]byte, maxFdinfoBytes+1)
	n, err := unix.Read(pfd, buf)
	if err != nil {
		return "", fmt.Errorf("fdinfo: %w", err)
	}
	if n > maxFdinfoBytes {
		return "", errors.New("fdinfo too long")
	}
	return parseFdinfoMountID(buf[:n])
}

// parseFdinfoMountID is strict: exactly one "mnt_id:" line, whose value is a decimal number (kernel format: "mnt_id:\t<n>"). Anything else,
// including a missing, repeated or non numeric field, is an error (the caller then reports the disk as unreadable).
func parseFdinfoMountID(data []byte) (string, error) {
	val, found := "", false
	for _, line := range strings.Split(string(data), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok || k != "mnt_id" {
			continue
		}
		if found {
			return "", errors.New("fdinfo has several mnt_id lines")
		}
		found, val = true, strings.Trim(v, " \t")
	}
	if !found {
		return "", errors.New("fdinfo has no mnt_id")
	}
	if !isMountID(val) {
		return "", errors.New("fdinfo mnt_id is not a number")
	}
	n, err := strconv.ParseUint(val, 10, 32)
	if err != nil {
		return "", errors.New("fdinfo mnt_id is not a number")
	}
	return strconv.FormatUint(n, 10), nil
}

// openNoSymlinks opens the absolute path as an O_PATH directory handle, walking the components with openat(O_NOFOLLOW|O_DIRECTORY): a symlink at
// any component (including the last) is refused, as are "." and ".." components and a non directory.
func openNoSymlinks(path string) (int, error) {
	if !strings.HasPrefix(path, "/") {
		return -1, errors.New("mount point is not absolute")
	}
	cur, err := unix.Open("/", unix.O_PATH|unix.O_CLOEXEC|unix.O_DIRECTORY, 0)
	if err != nil {
		return -1, err
	}
	for _, c := range strings.Split(strings.Trim(path, "/"), "/") {
		if c == "" {
			continue
		}
		if c == "." || c == ".." {
			unix.Close(cur)
			return -1, errors.New("mount point has a dot component")
		}
		next, err := unix.Openat(cur, c, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_DIRECTORY, 0)
		unix.Close(cur)
		if err != nil {
			return -1, err
		}
		cur = next
	}
	return cur, nil
}
