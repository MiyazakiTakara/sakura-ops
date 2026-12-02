package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/httpserver"
)

func TestProbeHealth(t *testing.T) {
	t.Parallel()
	status := http.StatusOK
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" || r.Method != http.MethodGet {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(status)
	}))
	defer ts.Close()
	addr := ts.Listener.Addr().String()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := probeHealth(ctx, addr); err != nil {
		t.Fatalf("healthy server: %v", err)
	}

	// Wildcard listen address is probed through loopback.
	_, port, _ := net.SplitHostPort(addr)
	if err := probeHealth(ctx, "0.0.0.0:"+port); err != nil {
		t.Fatalf("wildcard host: %v", err)
	}
	if err := probeHealth(ctx, ":"+port); err != nil {
		t.Fatalf("empty host: %v", err)
	}

	status = http.StatusServiceUnavailable
	if err := probeHealth(ctx, addr); err == nil {
		t.Fatal("503 must be unhealthy")
	}
	status = http.StatusFound
	if err := probeHealth(ctx, addr); err == nil {
		t.Fatal("redirect must be unhealthy")
	}
}

func TestProbeHealthFailures(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := probeHealth(ctx, "not-an-address"); err == nil {
		t.Fatal("malformed address must fail")
	}
	// Closed port: listen, take the address, close.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	if err := probeHealth(ctx, addr); err == nil {
		t.Fatal("closed port must fail")
	}
}

// SIGTERM must let requests in flight finish: their contexts are not cancelled by the shutdown, and Shutdown returns once they
// are done (the review of PR #88: a cancelled BaseContext aborted every request in the middle of its transaction).
func TestShutdownLetsRequestsInFlightFinish(t *testing.T) {
	t.Parallel()
	inFlight, release := make(chan struct{}), make(chan struct{})
	var ctxErr atomic.Value
	build := func(...httpserver.Option) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(inFlight)
			<-release
			if err := r.Context().Err(); err != nil {
				ctxErr.Store(err.Error())
			}
			w.WriteHeader(http.StatusNoContent)
		})
	}
	srv := newHTTPServerWith("127.0.0.1:0", build, nil)
	if srv.BaseContext != nil {
		t.Fatal("no BaseContext: nothing may cancel every request at once")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	done := make(chan int, 1)
	go func() {
		res, err := http.Get("http://" + ln.Addr().String() + "/")
		if err != nil {
			done <- -1
			return
		}
		_ = res.Body.Close()
		done <- res.StatusCode
	}()
	<-inFlight
	shut := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		shut <- srv.Shutdown(ctx)
	}()
	select {
	case err := <-shut:
		t.Fatalf("Shutdown returned (%v) before the request finished", err)
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	if err := <-shut; err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if code := <-done; code != http.StatusNoContent {
		t.Errorf("request in flight: %d", code)
	}
	if v := ctxErr.Load(); v != nil {
		t.Errorf("request context cancelled by the shutdown: %v", v)
	}
}
