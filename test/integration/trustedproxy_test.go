//go:build integration

package integration

import (
	"fmt"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
)

// The test server's TCP peer is 127.0.0.1; the production flag refuses loopback, so these tests set the option directly.
var testPeer = netip.MustParseAddr("127.0.0.1")

const clientHeader = "X-SakuraOps-Client-IP"

func client(ip string) reqOpt { return withHeader(clientHeader, ip) }

func values(k string, v ...string) reqOpt {
	return func(r *http.Request) { r.Header[http.CanonicalHeaderKey(k)] = v }
}

func addrTh() auth.ThrottleConfig {
	return auth.ThrottleConfig{UserThreshold: 1000, AddrThreshold: 3, Base: time.Minute, Max: time.Hour, Decay: time.Hour}
}

// Through the trusted proxy the address bucket belongs to the real client: one client is locked, another still logs in.
func TestTrustedProxyThrottlesPerRealClient(t *testing.T) {
	e := newAliceEnv(t, authOpts{throttle: addrTh(), trustedProxy: testPeer})
	for i := 0; i < 3; i++ {
		if r, _ := e.login("ghost", fmt.Sprintf("wrong password %d", i), client("198.51.100.1")); r.code != 401 {
			t.Fatalf("attempt %d: %d", i, r.code)
		}
	}
	if r, _ := e.login("ghost", "wrong again", client("198.51.100.1")); r.code != 429 || r.errCode() != "login_throttled" {
		t.Fatalf("client A should be locked: %d %s", r.code, r.body)
	}
	if r, s := e.login("alice", alicePW, client("198.51.100.2")); r.code != 200 || s.token == "" {
		t.Fatalf("client B must still log in while client A is locked: %d %s", r.code, r.body)
	}
	// An IPv6 client is bucketed per /64 and is independent of both.
	if r, _ := e.login("alice", alicePW, client("2001:db8:1:2::9")); r.code != 200 {
		t.Fatalf("IPv6 client: %d %s", r.code, r.body)
	}
}

// The audit trail records the REAL client address, not the proxy's.
func TestTrustedProxyAuditRecordsTheRealClient(t *testing.T) {
	e := newAliceEnv(t, authOpts{throttle: addrTh(), trustedProxy: testPeer})
	e.login("ghost", "wrong password", client("198.51.100.77"))
	if r, _ := e.login("alice", alicePW, client("203.0.113.5")); r.code != 200 {
		t.Fatal(r.code)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE action = 'auth.login' AND client_addr = '198.51.100.77'`); n != 1 {
		t.Errorf("failed login recorded for the real client: %d rows", n)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE action = 'auth.login' AND client_addr = '203.0.113.5'`); n != 1 {
		t.Errorf("successful login recorded for the real client: %d rows", n)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE client_addr = '127.0.0.1'`); n != 0 {
		t.Errorf("%d audit rows carry the proxy's own address", n)
	}
}

// Default configuration (no trusted proxy): the header is ignored, every request is the TCP peer, one shared bucket.
func TestDefaultConfigIgnoresTheClientAddressHeader(t *testing.T) {
	e := newAliceEnv(t, authOpts{throttle: addrTh()})
	for i := 0; i < 3; i++ {
		e.login("ghost", fmt.Sprintf("wrong password %d", i), client(fmt.Sprintf("198.51.100.%d", i+1))) // a different forged client each time
	}
	if r, _ := e.login("alice", alicePW, client("203.0.113.99")); r.code != 429 {
		t.Fatalf("forged headers must not give a fresh bucket: %d %s", r.code, r.body)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE client_addr LIKE '198.51.100.%' OR client_addr LIKE '203.0.113.%'`); n != 0 {
		t.Errorf("a forged address reached the audit trail (%d rows)", n)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE client_addr = '127.0.0.1'`); n == 0 {
		t.Error("the audit trail does not carry the TCP peer")
	}
}

// A proxy address that is not the real peer (misconfiguration, or a direct request from some other container): the header is ignored and the
// peer is the client. The effect for a wrong address configured for the real front is the pre-existing behaviour: one shared bucket and the
// front's address in the audit trail.
func TestWrongTrustedAddressIgnoresTheHeaderAndUsesThePeer(t *testing.T) {
	e := newAliceEnv(t, authOpts{throttle: addrTh(), trustedProxy: netip.MustParseAddr("10.9.0.99")})
	for i := 0; i < 3; i++ {
		e.login("ghost", fmt.Sprintf("wrong password %d", i), client(fmt.Sprintf("198.51.100.%d", i+1)))
	}
	if r, _ := e.login("alice", alicePW, client("203.0.113.99")); r.code != 429 {
		t.Fatalf("the header of an untrusted peer was honoured: %d %s", r.code, r.body)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE client_addr LIKE '198.51.100.%' OR client_addr LIKE '203.0.113.%'`); n != 0 {
		t.Errorf("a forged address reached the audit trail (%d rows)", n)
	}
}

// From the trusted peer anything but exactly one IP literal is refused (400) before the request does anything: no login, no throttle count, no audit row.
func TestTrustedProxyRefusesBadHeadersAndTouchesNothing(t *testing.T) {
	e := newAliceEnv(t, authOpts{throttle: addrTh(), trustedProxy: testPeer})
	bad := map[string]reqOpt{
		"missing":              withoutHeader(clientHeader),
		"empty":                client(""),
		"two headers":          values(clientHeader, "198.51.100.1", "198.51.100.2"),
		"duplicate":            values(clientHeader, "198.51.100.1", "198.51.100.1"),
		"list":                 client("198.51.100.1, 198.51.100.2"),
		"port":                 client("198.51.100.1:4000"),
		"extra token":          client("198.51.100.1 for=x"),
		"host name":            client("client.example"),
		"unspecified":          client("0.0.0.0"),
		"cidr":                 client("198.51.100.0/24"),
		"X-Forwarded-For only": withHeader("X-Forwarded-For", "198.51.100.1"),
	}
	before := e.count(`SELECT count(*) FROM sakuraops.audit_events`)
	for name, opt := range bad {
		r, _ := e.login("alice", alicePW, opt)
		if r.code != 400 || r.errCode() != "bad_client_address" {
			t.Errorf("%s: %d %s, want 400 bad_client_address", name, r.code, r.body)
		}
		if r.cookie(e.cookieName()) != nil {
			t.Errorf("%s: a session was issued", name)
		}
	}
	if after := e.count(`SELECT count(*) FROM sakuraops.audit_events`); after != before {
		t.Errorf("refused requests wrote %d audit rows", after-before)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.login_throttle`); n != 0 {
		t.Errorf("refused requests touched the throttle (%d rows)", n)
	}
	// And a good request still works afterwards.
	if r, _ := e.login("alice", alicePW, client("198.51.100.9")); r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
}
