package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
)

// fakeStore records Bootstrap calls; the real store is covered by the integration tests.
type fakeStore struct {
	auth.Store
	users  int
	hashes []string
}

func (f *fakeStore) InsertBootstrapAdmin(_ context.Context, u, _, hash string, _ auth.AuditEvent) (string, error) {
	if f.users > 0 {
		return "", auth.ErrUsersExist
	}
	f.users++
	f.hashes = append(f.hashes, hash)
	return "id", nil
}

func testEnv(t *testing.T, tty bool, entries ...string) (adminEnv, *bytes.Buffer, *fakeStore) {
	t.Helper()
	in, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close() })
	out := &bytes.Buffer{}
	fs := &fakeStore{}
	i := 0
	return adminEnv{
		stdin: in, stderr: out, uid: os.Getuid(),
		isTTY: func(int) bool { return tty },
		prompt: func(int) ([]byte, error) {
			if i >= len(entries) {
				return nil, errors.New("eof")
			}
			i++
			return []byte(entries[i-1]), nil
		},
		openUser: func(context.Context, string) (auth.Store, func(), error) { return fs, func() {}, nil },
	}, out, fs
}

func TestAdminTTYPath(t *testing.T) {
	t.Parallel()
	const pw = "tty typed password 1"
	args := []string{"bootstrap", "-database-url-file", "/unused", "-username", "alice"}
	env, out, fs := testEnv(t, true, pw, pw)
	if code := runAdmin(args, env); code != exitOK || fs.users != 1 {
		t.Fatalf("code %d: %s", code, out)
	}
	if strings.Contains(out.String(), pw) || strings.Contains(fs.hashes[0], pw) || !strings.HasPrefix(fs.hashes[0], "$argon2id$") {
		t.Fatal("password leaked or stored unhashed")
	}
	env, out, fs = testEnv(t, true, pw, "something else entirely")
	if code := runAdmin(args, env); code != exitRefused || fs.users != 0 || !strings.Contains(out.String(), "differ") {
		t.Fatalf("mismatch: %d %s", code, out)
	}
	env, out, fs = testEnv(t, true, "short", "short")
	if code := runAdmin(args, env); code != exitRefused || fs.users != 0 {
		t.Fatalf("weak: %d %s", code, out)
	}
	env, out, _ = testEnv(t, true) // prompt fails
	if code := runAdmin(args, env); code != exitRefused {
		t.Fatalf("prompt error: %d %s", code, out)
	}
	env, out, fs = testEnv(t, true, pw, pw)
	fs.users = 1
	env.openUser = func(context.Context, string) (auth.Store, func(), error) { return fs, func() {}, nil }
	if code := runAdmin(args, env); code != exitUsersExist {
		t.Fatalf("second run: %d %s", code, out)
	}
}

func TestAdminRefusesNonTTYWithoutFile(t *testing.T) {
	t.Parallel()
	env, out, fs := testEnv(t, false, "x", "x")
	if code := runAdmin([]string{"bootstrap", "-database-url-file", "/u", "-username", "alice"}, env); code != exitRefused ||
		fs.users != 0 || !strings.Contains(out.String(), "not a terminal") {
		t.Fatalf("%d %s", code, out)
	}
}

func TestAdminUsage(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{nil, {"other"}, {"bootstrap"}, {"bootstrap", "-database-url-file", "/u"},
		{"bootstrap", "-database-url-file", "/u", "-username", "alice", "extra"}, {"bootstrap", "-password", "x"}} {
		env, _, _ := testEnv(t, true)
		if code := runAdmin(args, env); code != exitUsage {
			t.Errorf("%v: %d", args, code)
		}
	}
}

func TestReadPasswordFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mk := func(name, content string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(p, mode)
		return p
	}
	uid := os.Getuid()
	if b, err := readPasswordFile(mk("ok", "secret value here\n", 0o600), uid); err != nil || string(b) != "secret value here" {
		t.Fatalf("ok: %q %v", b, err)
	}
	if b, err := readPasswordFile(mk("ro", "x y z long enough", 0o400), uid); err != nil || len(b) == 0 {
		t.Fatalf("0400 should be accepted: %v", err)
	}
	for name, p := range map[string]string{
		"0640": mk("g", "x", 0o640), "0604": mk("o", "x", 0o604), "0660": mk("gw", "x", 0o660),
		"empty": mk("e", "", 0o600), "only newline": mk("n", "\n", 0o600),
		"large": mk("l", strings.Repeat("a", 2000), 0o600),
		"dir":   dir, "missing": filepath.Join(dir, "nope"),
	} {
		if _, err := readPasswordFile(p, uid); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := readPasswordFile(mk("own", "abc", 0o600), uid+1); err == nil || !strings.Contains(err.Error(), "owned") {
		t.Errorf("foreign owner accepted: %v", err)
	}
	link := filepath.Join(dir, "lnk")
	if err := os.Symlink(mk("tgt", "abc", 0o600), link); err != nil {
		t.Fatal(err)
	}
	if _, err := readPasswordFile(link, uid); err == nil {
		t.Error("symlink followed")
	}
	_ = time.Second
}
