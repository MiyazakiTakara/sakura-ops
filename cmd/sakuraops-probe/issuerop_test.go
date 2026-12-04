package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/MiyazakiTakara/sakura-ops/internal/issuerwire"
)

// serveOnce answers one request with reply (empty: close without a reply, as the issuer does for a uid that is not allowed).
func serveOnce(t *testing.T, reply string) string {
	t.Helper()
	d, err := os.MkdirTemp("", "pr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	sock := filepath.Join(d, "i.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if reply == "" {
			return
		}
		if _, err := issuerwire.ReadFrame(c); err == nil {
			_ = issuerwire.WriteFrame(c, []byte(reply))
		}
	}()
	return sock
}

func TestIssuerOpProbe(t *testing.T) {
	for name, tc := range map[string]struct {
		reply string
		want  int
	}{
		"admitted, refused on content": {`{"ok":false,"code":"certificate_not_found"}`, 0},
		"op not allowed":               {`{"ok":false,"code":"op_not_allowed"}`, 1},
		"no reply (uid not allowed)":   {"", 1},
	} {
		for _, op := range []string{"issuer-renew-op", "issuer-issue-op"} {
			if c, out := runProbe(op, serveOnce(t, tc.reply)); c != tc.want {
				t.Errorf("%s %s: exit %d (%s), want %d", name, op, c, out, tc.want)
			}
		}
	}
	if c, _ := runProbe("issuer-renew-op", "relative.sock"); c != 1 {
		t.Error("a relative path is unhealthy")
	}
}
