// Package secretfile writes and reads small key and certificate files with the checks that every SakuraOps process that
// holds a private key applies: created atomically with a restrictive mode and never over an existing file, read only when
// the file is a regular file (not a symbolic link) owned by the current user and not accessible by group or others.
// It holds no key material of its own and links no network or database code (the agent links it).
package secretfile

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// Errors (messages never contain file contents).
var (
	ErrExist = errors.New("secretfile: file already exists (refusing to overwrite)")
	ErrMode  = errors.New("secretfile: must be a regular file, mode 0600 or stricter, owned by the current user")
	ErrSize  = errors.New("secretfile: file is larger than allowed")
)

// WriteNew creates path with the given mode (0600 for a private key, 0644 for a public certificate) and content,
// atomically and without ever overwriting: the data goes to a private temporary file (O_EXCL, no symlink following) in the same
// directory, is synced, and hard-linked to path (the link fails when path exists); then the temporary name is removed. The
// parent directory must exist and must not be group- or world-writable.
func WriteNew(path string, data []byte, perm os.FileMode) error {
	return write(path, data, perm, false)
}

// Replace atomically replaces the regular file at path (which must exist, and must not be a symbolic link) with data: the same private temporary
// file and sync as WriteNew, then rename(2) over the old name, so a reader sees the old or the new content and never a partial file, and a crash
// leaves the old file. It is the agent's way to install a renewed certificate (NEXT-027); never used for a key.
func Replace(path string, data []byte, perm os.FileMode) error { return write(path, data, perm, true) }

func write(path string, data []byte, perm os.FileMode, replace bool) error {
	dir := filepath.Dir(path)
	di, err := os.Stat(dir)
	if err != nil || !di.IsDir() {
		return fmt.Errorf("secretfile: directory %q is not usable", dir)
	}
	if di.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("secretfile: directory %q is group- or world-writable", dir)
	}
	if st, err := os.Lstat(path); replace {
		if err != nil || !st.Mode().IsRegular() {
			return errors.New("secretfile: the file to replace is missing or is not a regular file")
		}
	} else if err == nil {
		return ErrExist
	}
	var tmp string
	var f *os.File
	for i := 0; i < 8; i++ {
		var rnd [6]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return err
		}
		tmp = filepath.Join(dir, fmt.Sprintf(".new-%x.tmp", rnd))
		f, err = os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("secretfile: create: %w", err)
		}
	}
	if f == nil {
		return errors.New("secretfile: cannot create a temporary file")
	}
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if replace {
		if err := os.Rename(tmp, path); err != nil {
			return fmt.Errorf("secretfile: replace: %w", err)
		}
		if d, err := os.Open(dir); err == nil {
			_ = d.Sync()
			_ = d.Close()
		}
		return nil
	}
	if err := os.Link(tmp, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return ErrExist
		}
		return fmt.Errorf("secretfile: install: %w", err)
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// ReadPrivate reads a private file of at most max bytes. The checks run on the opened descriptor, the path itself must not
// be a symbolic link, and the file must be owned by the current uid with no group or world permission bits.
func ReadPrivate(path string, max int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("secretfile: open: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 || int(sys.Uid) != os.Getuid() {
		return nil, ErrMode
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, ErrSize
	}
	return b, nil
}

// ReadPublic reads a public file (a certificate) of at most max bytes: a regular file, not a symbolic link, not writable by
// group or others and owned by root or the current user (a writable trust anchor lets another user choose what is trusted).
func ReadPublic(path string, max int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("secretfile: open: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Mode().Perm()&0o022 != 0 || (int(sys.Uid) != 0 && int(sys.Uid) != os.Getuid()) {
		return nil, errors.New("secretfile: public file must be a regular file, not writable by group or others, owned by root or the current user")
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, ErrSize
	}
	return b, nil
}
