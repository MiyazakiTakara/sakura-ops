package main

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/MiyazakiTakara/sakura-ops/internal/httpserver"
)

func TestClientIPHeaderNameMatchesTheHub(t *testing.T) {
	if clientIPHeader != httpserver.ClientIPHeader {
		t.Fatalf("front %q, hub %q", clientIPHeader, httpserver.ClientIPHeader)
	}
}

// The hub receives exactly ONE client-address header and its value is the TCP peer, whatever the client sent.
func TestFrontReplacesAnyInboundClientIPWithTheRealPeer(t *testing.T) {
	var got []string
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Values(httpserver.ClientIPHeader)
		io.WriteString(w, "{}")
	}))
	defer hub.Close()
	up, _ := url.Parse(hub.URL)
	h := newHandler(up, "front.lab.test:9443", slog.New(slog.DiscardHandler), nil)
	cases := []struct{ remote, want string }{
		{"192.0.2.10:5555", "192.0.2.10"},
		{"[::ffff:192.0.2.11]:5555", "192.0.2.11"},
		{"[2001:db8::7]:5555", "2001:db8::7"},
	}
	for _, c := range cases {
		got = nil
		req := httptest.NewRequest("GET", "https://front.lab.test:9443/api/v1/status", nil)
		req.RemoteAddr = c.remote
		req.Header["X-Sakuraops-Client-Ip"] = []string{"6.6.6.6", "7.7.7.7:99", " 8.8.8.8"} // forged, several copies
		req.Header.Set("x-sakuraops-client-ip", "9.9.9.9")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 200 || len(got) != 1 || got[0] != c.want {
			t.Errorf("peer %s: code %d, hub saw %v, want exactly [%s]", c.remote, rec.Code, got, c.want)
		}
	}
	// A peer that cannot be named is refused, never forwarded without the header.
	req := httptest.NewRequest("GET", "https://front.lab.test:9443/", nil)
	req.RemoteAddr = "not-an-address"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Errorf("unparsable peer: %d", rec.Code)
	}
}
