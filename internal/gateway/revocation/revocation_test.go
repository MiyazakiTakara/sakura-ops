package revocation

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

const (
	issuer = "sha256:0000000000000000000000000000000000000000000000000000000000000001"
	serial = "0123456789abcdef0123456789abcdef"
	agent  = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	other  = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
	host   = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
)

type fakeSource struct {
	mu    sync.Mutex
	rows  map[[2]string]Row
	calls int
	err   error
}

func (f *fakeSource) LookupAgentCertificate(_ context.Context, i, s string) (Row, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return Row{}, false, f.err
	}
	r, ok := f.rows[[2]string{i, s}]
	return r, ok, nil
}

func (f *fakeSource) set(r Row) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rows[[2]string{issuer, serial}] = r
}

type clock struct{ t time.Time }

func (c *clock) Now() time.Time { return c.t }

func good(now time.Time) Row {
	return Row{AgentID: agent, HostID: host, KeyFingerprint: "sha256:x", NotAfter: now.Add(24 * time.Hour), IdentityState: "active", HostState: "active"}
}

func TestVerdicts(t *testing.T) {
	now := time.Now()
	revoked := now.Add(-time.Minute)
	tests := []struct {
		name string
		mut  func(*Row)
		want Status
	}{
		{"good", func(*Row) {}, Good},
		{"pending host is fine (enrollment in progress)", func(r *Row) { r.HostState = "pending" }, Good},
		{"suspended host is not a revocation", func(r *Row) { r.HostState = "suspended" }, Good},
		{"cert revoked", func(r *Row) { r.CertRevokedAt = &revoked; r.CertRevokedReason = "key_compromise" }, CertRevoked},
		{"identity revoked", func(r *Row) { r.IdentityState = "revoked" }, IdentityRevoked},
		{"host retired", func(r *Row) { r.HostState = "retired" }, HostRetired},
		{"expired", func(r *Row) { r.NotAfter = now.Add(-time.Second) }, Expired},
		{"expires exactly now", func(r *Row) { r.NotAfter = now }, Expired},
		{"another agent's certificate", func(r *Row) { r.AgentID = other }, AgentMismatch},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			src := &fakeSource{rows: map[[2]string]Row{}}
			r := good(now)
			tc.mut(&r)
			src.set(r)
			c, err := New(src, Options{Now: (&clock{now}).Now})
			if err != nil {
				t.Fatal(err)
			}
			res, err := c.Lookup(context.Background(), issuer, serial, agent)
			if err != nil || res.Status != tc.want || res.Allowed() != (tc.want == Good) {
				t.Fatalf("%+v %v", res, err)
			}
			rev, err := c.IsRevoked(context.Background(), issuer, serial, agent)
			if err != nil || rev != (tc.want != Good) {
				t.Fatalf("IsRevoked = %v %v", rev, err)
			}
			if tc.want == CertRevoked && res.Reason != "key_compromise" {
				t.Errorf("reason %q", res.Reason)
			}
		})
	}
}

func TestUnknownCertificateIsRevoked(t *testing.T) {
	src := &fakeSource{rows: map[[2]string]Row{}}
	c, _ := New(src, Options{})
	for _, tc := range [][2]string{{issuer, serial}, {"sha256:other", serial}} {
		res, err := c.Lookup(context.Background(), tc[0], tc[1], agent)
		if err != nil || res.Status != Unknown || res.Allowed() {
			t.Fatalf("%+v %v", res, err)
		}
		if rev, _ := c.IsRevoked(context.Background(), tc[0], tc[1], agent); !rev {
			t.Fatal("an unknown certificate must count as revoked")
		}
	}
	// Same serial under another issuer is another certificate.
	src.set(good(time.Now()))
	if res, _ := c.Lookup(context.Background(), "sha256:other", serial, agent); res.Status != Unknown {
		t.Fatalf("serial is only unique per issuer: %+v", res)
	}
}

func TestLookupErrorsFailClosed(t *testing.T) {
	src := &fakeSource{rows: map[[2]string]Row{}, err: errors.New("db down")}
	src.set(good(time.Now()))
	c, _ := New(src, Options{})
	rev, err := c.IsRevoked(context.Background(), issuer, serial, agent)
	if err == nil || !rev {
		t.Fatalf("a failed lookup must deny: revoked=%v err=%v", rev, err)
	}
}

func TestNoCacheByDefaultSoARevocationIsSeenAtOnce(t *testing.T) {
	now := time.Now()
	src := &fakeSource{rows: map[[2]string]Row{}}
	src.set(good(now))
	c, _ := New(src, Options{Now: (&clock{now}).Now})
	if c.MaxLatency() != 0 {
		t.Fatalf("default latency %v", c.MaxLatency())
	}
	if res, _ := c.Lookup(context.Background(), issuer, serial, agent); !res.Allowed() {
		t.Fatal("good")
	}
	r := good(now)
	r.IdentityState = "revoked"
	src.set(r)
	if res, _ := c.Lookup(context.Background(), issuer, serial, agent); res.Allowed() {
		t.Fatal("the revocation was not seen on the very next call")
	}
	if src.calls != 2 {
		t.Fatalf("calls %d: every lookup must reach the database", src.calls)
	}
}

func TestBoundedCache(t *testing.T) {
	ck := &clock{time.Now()}
	src := &fakeSource{rows: map[[2]string]Row{}}
	src.set(good(ck.t))
	c, err := New(src, Options{CacheTTL: 5 * time.Second, Now: ck.Now})
	if err != nil {
		t.Fatal(err)
	}
	if c.MaxLatency() != 5*time.Second {
		t.Fatal("MaxLatency")
	}
	for i := 0; i < 3; i++ {
		if res, _ := c.Lookup(context.Background(), issuer, serial, agent); !res.Allowed() {
			t.Fatal("good")
		}
	}
	if src.calls != 1 {
		t.Fatalf("calls %d: a good answer is remembered within the TTL", src.calls)
	}
	// Revoked in the database: unseen for at most the TTL, seen right after it.
	r := good(ck.t)
	r.IdentityState = "revoked"
	src.set(r)
	ck.t = ck.t.Add(4 * time.Second)
	if res, _ := c.Lookup(context.Background(), issuer, serial, agent); !res.Allowed() {
		t.Fatal("inside the TTL the cached answer is expected (this is the documented latency)")
	}
	ck.t = ck.t.Add(2 * time.Second)
	if res, _ := c.Lookup(context.Background(), issuer, serial, agent); res.Allowed() {
		t.Fatal("after the TTL the revocation must be seen")
	}
	// A refusal is never cached: the next call reads the database again, and a restore (not possible in reality) would show.
	before := src.calls
	_, _ = c.Lookup(context.Background(), issuer, serial, agent)
	if src.calls != before+1 {
		t.Fatal("a refusal was cached")
	}
	// A different agent id is a different key: the cached "good" of agent A is not an answer for agent B.
	src.set(good(ck.t))
	_, _ = c.Lookup(context.Background(), issuer, serial, agent)
	if res, _ := c.Lookup(context.Background(), issuer, serial, other); res.Allowed() {
		t.Fatal("the cache answered for another agent")
	}
}

func TestCacheNeverOutlivesTheCertificate(t *testing.T) {
	ck := &clock{time.Now()}
	src := &fakeSource{rows: map[[2]string]Row{}}
	r := good(ck.t)
	r.NotAfter = ck.t.Add(2 * time.Second)
	src.set(r)
	c, _ := New(src, Options{CacheTTL: 30 * time.Second, Now: ck.Now})
	if res, _ := c.Lookup(context.Background(), issuer, serial, agent); !res.Allowed() {
		t.Fatal("good")
	}
	ck.t = ck.t.Add(3 * time.Second)
	if res, _ := c.Lookup(context.Background(), issuer, serial, agent); res.Allowed() {
		t.Fatal("a cached answer outlived the certificate")
	}
}

func TestOptionsAreBounded(t *testing.T) {
	src := &fakeSource{rows: map[[2]string]Row{}}
	for _, ttl := range []time.Duration{-time.Second, 31 * time.Second, time.Hour} {
		if _, err := New(src, Options{CacheTTL: ttl}); err == nil {
			t.Errorf("TTL %v accepted", ttl)
		}
	}
	if _, err := New(src, Options{CacheTTL: MaxCacheTTL}); err != nil {
		t.Error(err)
	}
	if _, err := New(nil, Options{}); err == nil {
		t.Error("nil source accepted")
	}
}

func TestCacheIsBounded(t *testing.T) {
	ck := &clock{time.Now()}
	src := &fakeSource{rows: map[[2]string]Row{}}
	c, _ := New(src, Options{CacheTTL: time.Second, Now: ck.Now})
	for i := 0; i < maxCacheEntries+10; i++ {
		s := serialOf(i)
		src.rows[[2]string{issuer, s}] = good(ck.t)
		if _, err := c.Lookup(context.Background(), issuer, s, agent); err != nil {
			t.Fatal(err)
		}
	}
	c.mu.Lock()
	n := len(c.good)
	c.mu.Unlock()
	if n > maxCacheEntries {
		t.Fatalf("cache grew to %d", n)
	}
}

func serialOf(i int) string {
	const hex = "0123456789abcdef"
	b := []byte("00000000000000000000000000000000")
	for j := 31; i > 0 && j >= 0; j-- {
		b[j] = hex[i%16]
		i /= 16
	}
	return string(b)
}
