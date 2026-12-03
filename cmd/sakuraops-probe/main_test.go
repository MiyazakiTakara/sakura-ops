package main

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runProbe(args ...string) (int, string) {
	var b bytes.Buffer
	code := run(args, &b)
	return code, b.String()
}

func TestHTTP(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer ok.Close()
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer bad.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, ok.URL, http.StatusFound) }))
	defer redir.Close()
	if c, out := runProbe("http", ok.URL); c != 0 {
		t.Fatalf("healthy server: %d %s", c, out)
	}
	for name, u := range map[string]string{"503": bad.URL, "redirect": redir.URL, "https": "https://127.0.0.1:1", "garbage": "::"} {
		if c, _ := runProbe("http", u); c != 1 {
			t.Errorf("%s: exit %d, want 1", name, c)
		}
	}
}

func TestTCP(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	if c, out := runProbe("tcp", addr); c != 0 {
		t.Fatalf("listening: %d %s", c, out)
	}
	_ = l.Close()
	if c, _ := runProbe("tcp", addr); c != 1 {
		t.Fatal("closed port reported healthy")
	}
	if c, _ := runProbe("tcp", "no-port"); c != 1 {
		t.Fatal("invalid address reported healthy")
	}
}

func TestSocket(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "s.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if c, out := runProbe("socket", sock); c != 0 {
		t.Fatalf("socket: %d %s", c, out)
	}
	file := filepath.Join(dir, "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]string{"regular file": file, "missing": filepath.Join(dir, "none"), "relative": "s.sock"} {
		if c, _ := runProbe("socket", p); c != 1 {
			t.Errorf("%s reported healthy", name)
		}
	}
}

func TestSignerInfoFailsClosed(t *testing.T) {
	// Nothing listens: the check must fail, not hang (the probe has its own deadline).
	if c, _ := runProbe("signer-info", filepath.Join(t.TempDir(), "none.sock")); c != 1 {
		t.Fatal("missing signer reported healthy")
	}
	if c, _ := runProbe("signer-info", "relative.sock"); c != 1 {
		t.Fatal("relative path accepted")
	}
}

func TestIssuerInfoFailsClosed(t *testing.T) {
	if c, _ := runProbe("issuer-info", filepath.Join(t.TempDir(), "none.sock")); c != 1 {
		t.Fatal("missing issuer reported healthy")
	}
	if c, _ := runProbe("issuer-info", "relative.sock"); c != 1 {
		t.Fatal("relative path accepted")
	}
}

func TestProcess(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := probeProcess(self, "/proc/self/exe"); err != nil {
		t.Fatalf("own executable refused: %v", err)
	}
	if err := probeProcess("/sakuraops-worker", "/proc/self/exe"); err == nil {
		t.Fatal("another executable accepted")
	}
	if err := probeProcess(self, "/proc/self/none"); err == nil {
		t.Fatal("unreadable link accepted")
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"http"}, {"bogus", "x"}, {"tcp", "a", "b"}} {
		c, out := runProbe(args...)
		if c != 2 || !strings.Contains(out, "usage") && !strings.Contains(out, "unknown") {
			t.Errorf("%v: exit %d %q", args, c, out)
		}
	}
}
