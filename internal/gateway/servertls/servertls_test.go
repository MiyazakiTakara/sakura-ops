package servertls

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestGenerateAndLoad(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	if err := Generate(dir, []string{"gateway.lab.test", "127.0.0.1"}, DefaultValidity, time.Now()); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 3 {
		t.Fatalf("expected exactly the CA certificate, the server certificate and its key: %v", entries)
	}
	for name, mode := range map[string]os.FileMode{KeyFile: 0o600, CertFile: 0o644, CAFile: 0o644} {
		st, err := os.Stat(filepath.Join(dir, name))
		if err != nil || st.Mode().Perm() != mode {
			t.Fatalf("%s: %v %v", name, st, err)
		}
	}
	pair, leaf, err := Load(filepath.Join(dir, CertFile), filepath.Join(dir, KeyFile), time.Now())
	if err != nil || len(pair.Certificate) != 1 || leaf.VerifyHostname("gateway.lab.test") != nil || leaf.VerifyHostname("127.0.0.1") != nil || leaf.VerifyHostname("evil.test") == nil {
		t.Fatalf("%v", err)
	}
	// Never overwrites; refuses bad input.
	if err := Generate(dir, []string{"x.test"}, DefaultValidity, time.Now()); err == nil {
		t.Fatal("overwrote existing files")
	}
	for name, names := range map[string][]string{"none": nil, "wildcard": {"*.lab.test"}, "empty": {""}} {
		if err := Generate(filepath.Join(t.TempDir(), "x"), names, DefaultValidity, time.Now()); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := Generate(filepath.Join(t.TempDir(), "y"), []string{"a.test"}, MaxValidity+time.Hour, time.Now()); err == nil {
		t.Error("validity above the maximum accepted")
	}
	// Expired, loose key, mismatched pair.
	if _, _, err := Load(filepath.Join(dir, CertFile), filepath.Join(dir, KeyFile), time.Now().Add(365*24*time.Hour)); err == nil {
		t.Error("an expired server certificate was loaded")
	}
	if err := os.Chmod(filepath.Join(dir, KeyFile), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(filepath.Join(dir, CertFile), filepath.Join(dir, KeyFile), time.Now()); err == nil {
		t.Error("a group-readable key was loaded")
	}
	dir2 := filepath.Join(t.TempDir(), "tls2")
	if err := Generate(dir2, []string{"b.test"}, DefaultValidity, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(filepath.Join(dir, CertFile), filepath.Join(dir2, KeyFile), time.Now()); err == nil {
		t.Error("a mismatched pair was loaded")
	}
}
