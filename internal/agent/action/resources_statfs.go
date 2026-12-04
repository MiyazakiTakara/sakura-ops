package action

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/unix"
)

// RealStatfs measures the filesystem mounted at path, and only that one. A path-based statfs follows symlinks and could be redirected to
// another filesystem (a symlink in the mount point's parent chain, or a mount that changed after mountinfo was read), so instead:
//
//  1. the mount point is opened O_PATH with openat2(RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS), so no symlink or magic link is followed
//     anywhere in the path (kernels before 5.6 lack openat2: the same rule is applied by walking the components with O_NOFOLLOW);
//  2. fstat on that handle must report the device that mountinfo named for this mount (major:minor), else the call fails;
//  3. fstatfs is called on the handle, not on the path.
//
// Any symlink, a device mismatch or an error is returned as an error, which the adapter reports as disk_unreadable. The call may block on a
// hung mount; the caller (guardedStatfs) bounds that.
func RealStatfs(path, dev string) (StatfsResult, error) {
	fd, err := openNoSymlinks(path)
	if err != nil {
		return StatfsResult{}, err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return StatfsResult{}, err
	}
	if got := fmt.Sprintf("%d:%d", unix.Major(uint64(st.Dev)), unix.Minor(uint64(st.Dev))); got != dev {
		return StatfsResult{}, fmt.Errorf("mount point is on device %s, mountinfo says %s", got, dev)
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

func openNoSymlinks(path string) (int, error) {
	if !strings.HasPrefix(path, "/") {
		return -1, errors.New("mount point is not absolute")
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC | unix.O_DIRECTORY,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err == nil || !errors.Is(err, unix.ENOSYS) {
		return fd, err
	}
	// Fallback for kernels without openat2: walk the components, never following a link.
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
