package issuer

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/issuerwire"
)

// NEXT-021: connection exhaustion and a client that says nothing must neither block the
// issuer for others nor be served past the bound.
func TestServerBoundsConnectionsAndSilentClients(t *testing.T) {
	e := newEnv(t, Config{})
	sock := filepath.Join(shortDir(t), "i.sock")
	srv, err := NewServer(e.svc, ServerConfig{Socket: sock, AllowedUIDs: []uint32{uint32(os.Getuid())}, MaxConns: 2, RequestTimeout: 800 * time.Millisecond,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(ctx) }()
	t.Cleanup(func() { cancel(); <-done })

	dial := func() net.Conn {
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	timeout := func(err error) bool { ne, ok := err.(net.Error); return ok && ne.Timeout() }
	a, b := dial(), dial()
	time.Sleep(100 * time.Millisecond)
	c := dial()
	_ = c.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	if n, err := c.Read(make([]byte, 1)); err == nil || n != 0 || timeout(err) {
		t.Fatalf("an excess connection was served or held open: n=%d err=%v", n, err)
	}
	for i, x := range []net.Conn{a, b} {
		_ = x.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := x.Read(make([]byte, 1)); err == nil || timeout(err) {
			t.Fatalf("silent connection %d was not closed at the request deadline: %v", i, err)
		}
	}
	if _, _, err := (issuerwire.Client{Socket: sock}).Info(context.Background()); err != nil {
		t.Fatalf("after the flood: %v", err)
	}
}
