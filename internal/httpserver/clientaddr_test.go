package httpserver

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestParseTrustedProxy(t *testing.T) {
	ok := map[string]string{"10.9.0.2": "10.9.0.2", "2001:db8::2": "2001:db8::2", "::ffff:10.9.0.2": "10.9.0.2", "": ""}
	for in, want := range ok {
		a, err := ParseTrustedProxy(in)
		if err != nil {
			t.Errorf("%q refused: %v", in, err)
			continue
		}
		got := ""
		if a.IsValid() {
			got = a.String()
		}
		if got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
	for _, in := range []string{
		"10.9.0.0/24", "10.9.0.2/32", "10.9.0.2,10.9.0.3", "10.9.0.2 10.9.0.3", "10.9.0.2;10.9.0.3", "front", "hub.example.test", "0.0.0.0", "::",
		"127.0.0.1", "127.9.9.9", "::1", "::ffff:127.0.0.1", "224.0.0.1", "ff02::1", "10.9.0.2:8080", "[::1]", "[2001:db8::2]", "fe80::1%eth0",
		" 10.9.0.2", "10.9.0.2 ", "10.9.0.2\n", "10.9.0", "10.9.0.256", "*", "any",
		"169.254.1.1", "169.254.169.254", "fe80::1", "fe80::1%eth0", "255.255.255.255", "::ffff:169.254.1.1",
	} {
		if a, err := ParseTrustedProxy(in); err == nil {
			t.Errorf("%q was accepted as %v", in, a)
		}
	}
}

// resolve runs the middleware around a handler that records clientAddr(r).
func resolve(t *testing.T, proxy, remote string, hdr map[string][]string) (code int, addr string, logged string, called bool) {
	t.Helper()
	var buf bytes.Buffer
	p, err := ParseTrustedProxy(proxy)
	if err != nil {
		t.Fatal(err)
	}
	s := &server{csp: "default-src 'none'", log: slog.New(slog.DiscardHandler), proxyLog: slog.New(slog.NewTextHandler(&buf, nil))}
	WithTrustedProxy(p, slog.New(slog.NewTextHandler(&buf, nil)))(s)
	h := s.middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		addr = clientAddr(r)
	}))
	req := httptest.NewRequest("GET", "/healthz", nil)
	req.RemoteAddr = remote
	for k, v := range hdr {
		req.Header[k] = v
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, addr, buf.String(), called
}

const proxyAddr = "10.9.0.2"
const hdrName = "X-Sakuraops-Client-Ip" // the canonical form of X-SakuraOps-Client-IP

func TestDefaultNoTrustedProxyIgnoresTheHeader(t *testing.T) {
	for _, remote := range []string{"10.9.0.2:4000", "192.0.2.5:4000", "[2001:db8::9]:4000"} {
		code, addr, _, called := resolve(t, "", remote, map[string][]string{hdrName: {"6.6.6.6"}})
		want := strings.Trim(remote[:strings.LastIndex(remote, ":")], "[]")
		if code != 200 || !called || addr != want {
			t.Errorf("remote %s: code %d addr %q called %v, want the peer %q", remote, code, addr, called, want)
		}
	}
}

func TestTrustedProxyHeaderIsHonouredOnlyFromThatPeer(t *testing.T) {
	good := map[string][]string{hdrName: {"203.0.113.7"}}
	if code, addr, _, _ := resolve(t, proxyAddr, "10.9.0.2:4000", good); code != 200 || addr != "203.0.113.7" {
		t.Errorf("trusted peer: %d %q", code, addr)
	}
	if code, addr, _, _ := resolve(t, proxyAddr, "[::ffff:10.9.0.2]:4000", good); code != 200 || addr != "203.0.113.7" {
		t.Errorf("trusted peer as IPv4-mapped IPv6: %d %q", code, addr)
	}
	if code, addr, _, _ := resolve(t, proxyAddr, "10.9.0.2:4000", map[string][]string{hdrName: {"2001:db8::55"}}); code != 200 || addr != "2001:db8::55" {
		t.Errorf("IPv6 client: %d %q", code, addr)
	}
	if code, addr, _, _ := resolve(t, proxyAddr, "10.9.0.2:4000", map[string][]string{hdrName: {"::ffff:203.0.113.8"}}); code != 200 || addr != "203.0.113.8" {
		t.Errorf("IPv4-mapped client is normalised: %d %q", code, addr)
	}
	// Anybody else: the header is ignored and the peer is the client (no spoofing), including near misses of the trusted address.
	for _, remote := range []string{"10.9.0.3:4000", "10.9.0.20:4000", "10.9.0.1:4000", "127.0.0.1:4000", "[::1]:4000", "[2001:db8::2]:4000", "192.0.2.9:1"} {
		code, addr, _, called := resolve(t, proxyAddr, remote, good)
		want := strings.Trim(remote[:strings.LastIndex(remote, ":")], "[]")
		if code != 200 || !called || addr != want {
			t.Errorf("untrusted peer %s: code %d addr %q, want the peer %q (a forged header must be ignored)", remote, code, addr, want)
		}
	}
	// An untrusted peer sending a MALFORMED header is not an error either: the header is simply not read.
	if code, addr, _, _ := resolve(t, proxyAddr, "192.0.2.9:1", map[string][]string{hdrName: {"1.1.1.1", "2.2.2.2", "x y"}}); code != 200 || addr != "192.0.2.9" {
		t.Errorf("untrusted peer with garbage: %d %q", code, addr)
	}
}

func TestTrustedProxyRequestsAreRefusedWhenTheHeaderIsNotExactlyOneIP(t *testing.T) {
	cases := map[string]map[string][]string{
		"missing":             {},
		"empty value":         {hdrName: {""}},
		"two values":          {hdrName: {"203.0.113.7", "203.0.113.8"}},
		"same value twice":    {hdrName: {"203.0.113.7", "203.0.113.7"}},
		"comma list":          {hdrName: {"203.0.113.7, 203.0.113.8"}},
		"port suffix":         {hdrName: {"203.0.113.7:4000"}},
		"ipv6 with port":      {hdrName: {"[2001:db8::1]:4000"}},
		"leading space":       {hdrName: {" 203.0.113.7"}},
		"trailing space":      {hdrName: {"203.0.113.7 "}},
		"trailing tab":        {hdrName: {"203.0.113.7\t"}},
		"extra token":         {hdrName: {"203.0.113.7 for=x"}},
		"host name":           {hdrName: {"client.example"}},
		"cidr":                {hdrName: {"203.0.113.0/24"}},
		"zone":                {hdrName: {"fe80::1%eth0"}},
		"unspecified":         {hdrName: {"0.0.0.0"}},
		"multicast":           {hdrName: {"224.0.0.1"}},
		"too few octets":      {hdrName: {"203.0.113"}},
		"octet out of range":  {hdrName: {"203.0.113.256"}},
		"semicolon":           {hdrName: {"203.0.113.7;x"}},
		"only the XFF header": {"X-Forwarded-For": {"203.0.113.7"}}, // the hub reads no other header: from the trusted peer this is a missing one
		"Forwarded header":    {"Forwarded": {"for=203.0.113.7"}},
	}
	for name, hdr := range cases {
		code, addr, logged, called := resolve(t, proxyAddr, "10.9.0.2:4000", hdr)
		if code != http.StatusBadRequest || called || addr != "" {
			t.Errorf("%s: code %d called %v addr %q, want 400 and no handler (fail closed, no fallback to the proxy address)", name, code, called, addr)
		}
		if !strings.Contains(logged, "refused") {
			t.Errorf("%s: the refusal was not logged: %q", name, logged)
		}
		if strings.Contains(logged, "203.0.113") {
			t.Errorf("%s: the log carries the header value: %q", name, logged)
		}
	}
}

// A wrong trusted address (misconfiguration): the real front is just another peer, its header is ignored and the front's own address is the
// client for everybody, which is the safe state (one shared throttle bucket) and what the hub did before the setting existed.
func TestWrongTrustedAddressFailsClosedToTheFrontAddress(t *testing.T) {
	code, addr, _, _ := resolve(t, "10.9.0.99", "10.9.0.2:4000", map[string][]string{hdrName: {"203.0.113.7"}})
	if code != 200 || addr != "10.9.0.2" {
		t.Fatalf("code %d addr %q, want the front's own address", code, addr)
	}
}

func TestTrustedProxyAddressIsComparedAfterNormalisation(t *testing.T) {
	p, _ := ParseTrustedProxy("::ffff:10.9.0.2")
	if p != netip.MustParseAddr("10.9.0.2") {
		t.Fatalf("flag value not normalised: %v", p)
	}
}
