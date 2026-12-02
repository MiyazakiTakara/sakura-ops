package enrolltoken

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var tok = "enr_" + strings.Repeat("A", 43)

func write(t *testing.T, name, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFromFile(t *testing.T) {
	if got, err := FromFile(write(t, "t", tok+"\n", 0o600)); err != nil || got != tok {
		t.Fatalf("good: %q %v", got, err)
	}
	if got, err := FromFile(write(t, "t", tok, 0o400)); err != nil || got != tok {
		t.Fatalf("0400: %q %v", got, err)
	}
	for name, p := range map[string]string{
		"group readable": write(t, "a", tok, 0o640),
		"world readable": write(t, "b", tok, 0o644),
		"wrong shape":    write(t, "c", "enr_short", 0o600),
		"empty":          write(t, "d", "", 0o600),
		"two lines":      write(t, "e", tok+"\n"+tok, 0o600),
		"too large":      write(t, "f", strings.Repeat("x", 1000), 0o600),
		"missing":        filepath.Join(t.TempDir(), "none"),
		"a directory":    t.TempDir(),
	} {
		if got, err := FromFile(p); err == nil || strings.Contains(err.Error(), tok) {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
	good := write(t, "real", tok, 0o600)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if _, err := FromFile(link); err == nil {
		t.Error("a symlink was followed")
	}
}

func TestPromptNeedsATerminal(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := Prompt(int(f.Fd()), os.Stderr); err == nil {
		t.Error("prompted on a non-terminal")
	}
}
