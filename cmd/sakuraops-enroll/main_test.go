package main

import (
	"bytes"
	"strings"
	"testing"
)

func args(extra ...string) []string {
	return append([]string{"serve", "-listen", "127.0.0.1:0", "-tls-cert-file", "/nonexistent/c", "-tls-key-file", "/nonexistent/k",
		"-database-url-file", "/nonexistent/d", "-issuer-socket", "/run/x.sock"}, extra...)
}

func runWith(euid int, a []string) (int, string) {
	var out, errb bytes.Buffer
	code := run(a, &out, &errb, func() int { return euid })
	return code, out.String() + errb.String()
}

// The process refuses to run as root, before it reads a key or opens the database.
func TestRefusesRoot(t *testing.T) {
	code, out := runWith(0, args())
	if code != exitConfig || !strings.Contains(out, "refusing to run as root") {
		t.Fatalf("exit %d: %s", code, out)
	}
	if strings.Contains(out, "database") || strings.Contains(out, "TLS") {
		t.Fatalf("the refusal must come first: %s", out)
	}
}

func TestUsageErrors(t *testing.T) {
	for name, a := range map[string][]string{
		"no command":      nil,
		"unknown command": {"nope"},
		"missing flags":   {"serve", "-listen", "127.0.0.1:0"},
		"extra argument":  args("stray"),
	} {
		if code, _ := runWith(1000, a); code != exitUsage {
			t.Errorf("%s: exit %d, want %d", name, code, exitUsage)
		}
	}
}

func TestRelativeIssuerSocketAndMissingTLSFilesAreConfigErrors(t *testing.T) {
	a := args()
	for i, v := range a {
		if v == "/run/x.sock" {
			a[i] = "x.sock"
		}
	}
	if code, out := runWith(1000, a); code != exitConfig || !strings.Contains(out, "absolute") {
		t.Fatalf("relative socket: exit %d: %s", code, out)
	}
	if code, _ := runWith(1000, args()); code != exitConfig {
		t.Fatalf("missing TLS files: exit %d", code)
	}
}

func TestVersion(t *testing.T) {
	if code, out := runWith(1000, []string{"version"}); code != exitOK || !strings.HasPrefix(out, "sakuraops-enroll ") {
		t.Fatalf("exit %d: %s", code, out)
	}
}
