package secretfile

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func dir(t *testing.T) string {
	d := t.TempDir()
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

// Replace (NEXT-027) swaps an existing regular file atomically, leaves no temporary file, and refuses a missing file or a symlink.
func TestReplaceSwapsAnExistingFileOnly(t *testing.T) {
	d := dir(t)
	p := filepath.Join(d, "c")
	if err := Replace(p, []byte("new"), 0o644); err == nil {
		t.Fatal("replaced a file that does not exist")
	}
	if err := WriteNew(p, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Replace(p, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "new" {
		t.Fatalf("%q", b)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	if ents, _ := os.ReadDir(d); len(ents) != 1 {
		t.Fatalf("temporary files left behind: %v", ents)
	}
	l := filepath.Join(d, "link")
	if err := os.Symlink(p, l); err != nil {
		t.Fatal(err)
	}
	if err := Replace(l, []byte("x"), 0o644); err == nil {
		t.Fatal("replaced through a symlink")
	}
	if b, _ := os.ReadFile(p); string(b) != "new" {
		t.Fatal("the target of the symlink changed")
	}
}

func TestWriteNewNeverOverwritesAndSetsTheMode(t *testing.T) {
	d := dir(t)
	p := filepath.Join(d, "k")
	if err := WriteNew(p, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(p); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", st, err)
	}
	if err := WriteNew(p, []byte("other"), 0o600); !errors.Is(err, ErrExist) {
		t.Fatalf("overwrite: %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "secret" {
		t.Fatal("the file was replaced")
	}
	if ents, _ := os.ReadDir(d); len(ents) != 1 {
		t.Fatalf("temporary files left behind: %v", ents)
	}
	// A symlink at the destination counts as existing.
	l := filepath.Join(d, "link")
	if err := os.Symlink("/nonexistent", l); err != nil {
		t.Fatal(err)
	}
	if err := WriteNew(l, []byte("x"), 0o600); !errors.Is(err, ErrExist) {
		t.Fatalf("symlink: %v", err)
	}
	// 0644 for public files, regardless of the umask.
	pub := filepath.Join(d, "pub")
	if err := WriteNew(pub, []byte("c"), 0o644); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(pub); st.Mode().Perm() != 0o644 {
		t.Fatalf("public mode %v", st.Mode().Perm())
	}
}

func TestWriteNewRefusesUnsafeDirectories(t *testing.T) {
	d := t.TempDir()
	if err := os.Chmod(d, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := WriteNew(filepath.Join(d, "k"), []byte("x"), 0o600); err == nil {
		t.Fatal("wrote into a world-writable directory")
	}
	if err := WriteNew(filepath.Join(d, "missing", "k"), []byte("x"), 0o600); err == nil {
		t.Fatal("wrote into a missing directory")
	}
}

func TestReadPrivateChecks(t *testing.T) {
	d := dir(t)
	p := filepath.Join(d, "k")
	if err := WriteNew(p, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := ReadPrivate(p, 100); err != nil || string(b) != "secret" {
		t.Fatalf("%q %v", b, err)
	}
	for _, mode := range []os.FileMode{0o640, 0o604, 0o644, 0o660, 0o666, 0o601} {
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadPrivate(p, 100); !errors.Is(err, ErrMode) {
			t.Errorf("mode %04o accepted: %v", mode, err)
		}
	}
	if err := os.Chmod(p, 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPrivate(p, 100); err != nil {
		t.Errorf("0400 refused: %v", err)
	}
	if _, err := ReadPrivate(p, 3); !errors.Is(err, ErrSize) {
		t.Errorf("size: %v", err)
	}
	// A symlink to a good file is refused (O_NOFOLLOW).
	l := filepath.Join(d, "l")
	if err := os.Symlink(p, l); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPrivate(l, 100); err == nil {
		t.Error("symlink followed")
	}
	// A directory and a missing file.
	if _, err := ReadPrivate(d, 100); err == nil {
		t.Error("directory read")
	}
	if _, err := ReadPrivate(filepath.Join(d, "nope"), 100); err == nil {
		t.Error("missing file read")
	}
}

func TestReadPublicChecks(t *testing.T) {
	d := dir(t)
	p := filepath.Join(d, "c")
	if err := WriteNew(p, []byte("cert"), 0o644); err != nil {
		t.Fatal(err)
	}
	if b, err := ReadPublic(p, 100); err != nil || !bytes.Equal(b, []byte("cert")) {
		t.Fatalf("%q %v", b, err)
	}
	for _, mode := range []os.FileMode{0o664, 0o646, 0o666} {
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadPublic(p, 100); err == nil || !strings.Contains(err.Error(), "not writable") {
			t.Errorf("writable-by-others %04o accepted: %v", mode, err)
		}
	}
}
