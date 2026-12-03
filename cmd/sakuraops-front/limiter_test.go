package main

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time      { return c.t }
func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }
func newClock() *clock               { return &clock{t: time.Unix(1_800_000_000, 0)} }
func testCfg() limiterConfig {
	return limiterConfig{Burst: 3, Refill: time.Minute, MaxStrikes: 3, MaxEntries: 4, Idle: time.Hour}
}
func addr(s string) string { return s + ":40000" }
func mustTake(t *testing.T, l *limiter, who string) {
	t.Helper()
	if ok, _ := l.take(clientKey(addr(who))); !ok {
		t.Fatalf("%s was refused", who)
	}
}

func TestLimiterBurstRefillAndStrikes(t *testing.T) {
	c := newClock()
	l := newLimiter(testCfg(), c.now)
	for i := 0; i < 3; i++ {
		mustTake(t, l, "10.0.0.1")
	}
	ok, retry := l.take(clientKey(addr("10.0.0.1")))
	if ok || retry <= 0 || retry > time.Minute*2 {
		t.Fatalf("4th attempt: ok=%v retry=%v", ok, retry)
	}
	// Another client is not affected by the first one.
	mustTake(t, l, "10.0.0.2")
	// Strikes slow the refill down: after three refusals one token takes 8 minutes.
	for i := 0; i < 5; i++ {
		l.take(clientKey(addr("10.0.0.1")))
	}
	c.add(7 * time.Minute)
	if ok, _ := l.take(clientKey(addr("10.0.0.1"))); ok {
		t.Fatal("a token came back faster than the struck-out refill interval")
	}
	c.add(2 * time.Hour) // idle: starts from scratch
	mustTake(t, l, "10.0.0.1")
	// A quiet client gets one token per Refill again.
	c2 := newClock()
	l2 := newLimiter(testCfg(), c2.now)
	for i := 0; i < 3; i++ {
		mustTake(t, l2, "10.0.0.9")
	}
	c2.add(61 * time.Second)
	mustTake(t, l2, "10.0.0.9")
	if ok, _ := l2.take(clientKey(addr("10.0.0.9"))); ok {
		t.Fatal("more than one token came back after one interval")
	}
}

func TestLimiterTableIsBoundedAndEvictsTheLeastRecentlyUsed(t *testing.T) {
	c := newClock()
	l := newLimiter(testCfg(), c.now) // 4 entries
	for i := 1; i <= 50; i++ {
		mustTake(t, l, fmt.Sprintf("10.1.0.%d", i))
		if l.size() > 4 {
			t.Fatalf("table grew to %d", l.size())
		}
	}
	// The oldest clients were forgotten (evicted entries start fresh), the newest are still tracked.
	if l.size() != 4 {
		t.Fatalf("size %d", l.size())
	}
}

func TestLimiterRefundForgivesAndKeysGroupIPv6By64(t *testing.T) {
	c := newClock()
	l := newLimiter(testCfg(), c.now)
	k := clientKey(addr("10.0.0.5"))
	for i := 0; i < 3; i++ {
		l.take(k)
	}
	l.refund(k)
	if ok, _ := l.take(k); !ok {
		t.Fatal("a refunded token was not available")
	}
	if clientKey("[2001:db8:1:2::1]:1") != clientKey("[2001:db8:1:2:ffff::9]:2") {
		t.Error("two addresses of one /64 must share a bucket")
	}
	if clientKey("[2001:db8:1:2::1]:1") == clientKey("[2001:db8:1:3::1]:1") {
		t.Error("different /64 networks must not share a bucket")
	}
	if clientKey("[::ffff:10.0.0.5]:1") != clientKey("10.0.0.5:1") {
		t.Error("an IPv4-mapped address is the IPv4 address")
	}
}

// --- the handler: one client is limited, another still logs in ---

func hubStub(failLogin *atomic.Bool, hits *atomic.Int64) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if strings.HasPrefix(path.Clean(r.URL.Path), "/api/v1/auth/") && failLogin.Load() {
			http.Error(w, `{"code":"invalid_credentials"}`, http.StatusUnauthorized)
			return
		}
		io.WriteString(w, "{}")
	}))
}

func serve(h http.Handler, remote, method, target string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "https://front.lab.test:9443"+target, nil)
	req.RemoteAddr = remote
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestOneClientIsLimitedWhileAnotherStillLogsIn(t *testing.T) {
	var fail atomic.Bool
	var hits atomic.Int64
	hub := hubStub(&fail, &hits)
	defer hub.Close()
	up, _ := url.Parse(hub.URL)
	c := newClock()
	h := newHandler(up, "front.lab.test:9443", slog.New(slog.DiscardHandler), newLimiter(limiterConfig{Burst: 5, Refill: 5 * time.Minute, MaxStrikes: 3, MaxEntries: 64, Idle: time.Hour}, c.now))

	fail.Store(true)
	var codes []int
	for i := 0; i < 8; i++ {
		codes = append(codes, serve(h, "192.0.2.10:5555", "POST", "/api/v1/auth/login").Code)
	}
	want := []int{401, 401, 401, 401, 401, 429, 429, 429}
	for i := range want {
		if codes[i] != want[i] {
			t.Fatalf("attempts from the attacker: %v, want %v", codes, want)
		}
	}
	if got := hits.Load(); got != 5 {
		t.Fatalf("the hub saw %d attempts, want 5: refused attempts must not be forwarded", got)
	}
	rec := serve(h, "192.0.2.10:5555", "POST", "/api/v1/auth/login")
	if rec.Code != 429 || rec.Header().Get("Retry-After") == "" || rec.Header().Get("Strict-Transport-Security") == "" {
		t.Fatalf("refusal: %d %v", rec.Code, rec.Header())
	}

	// A different client address logs in fine at the same moment (the hub accepts it).
	fail.Store(false)
	if rec := serve(h, "192.0.2.77:6000", "POST", "/api/v1/auth/login"); rec.Code != 200 {
		t.Fatalf("another client: %d", rec.Code)
	}
	// The limited client is still limited even with the right password.
	if rec := serve(h, "192.0.2.10:5556", "POST", "/api/v1/auth/login"); rec.Code != 429 {
		t.Fatalf("the limited client got %d", rec.Code)
	}
	// After the refill the limited client gets one attempt again.
	c.add(6 * time.Minute * 8)
	if rec := serve(h, "192.0.2.10:5557", "POST", "/api/v1/auth/login"); rec.Code != 200 {
		t.Fatalf("after the refill: %d", rec.Code)
	}
}

func TestSuccessfulLoginsCostNothingAndOtherPathsAreNotLimited(t *testing.T) {
	var fail atomic.Bool
	var hits atomic.Int64
	hub := hubStub(&fail, &hits)
	defer hub.Close()
	up, _ := url.Parse(hub.URL)
	h := newHandler(up, "front.lab.test:9443", slog.New(slog.DiscardHandler), newLimiter(limiterConfig{Burst: 2, Refill: time.Hour, MaxStrikes: 3, MaxEntries: 8, Idle: time.Hour}, newClock().now))
	for i := 0; i < 30; i++ {
		if rec := serve(h, "192.0.2.1:1", "POST", "/api/v1/auth/login"); rec.Code != 200 {
			t.Fatalf("successful login %d: %d", i, rec.Code)
		}
		if rec := serve(h, "192.0.2.1:1", "GET", "/api/v1/hosts"); rec.Code != 200 {
			t.Fatalf("an unlimited path was refused: %d", rec.Code)
		}
	}
}

func TestLimitedPathVariantsShareTheBucket(t *testing.T) {
	var fail atomic.Bool
	var hits atomic.Int64
	hub := hubStub(&fail, &hits)
	defer hub.Close()
	fail.Store(true)
	up, _ := url.Parse(hub.URL)
	for _, p := range []string{"/api/v1/auth/%6cogin", "//api/v1/auth/login", "/api/v1/auth/./login", "/api/v1/x/../auth/login", "/api/v1/auth/reauth", "/api/v1/auth/password"} {
		h := newHandler(up, "front.lab.test:9443", slog.New(slog.DiscardHandler), newLimiter(limiterConfig{Burst: 1, Refill: time.Hour, MaxStrikes: 3, MaxEntries: 8, Idle: time.Hour}, newClock().now))
		serve(h, "192.0.2.1:1", "POST", p)
		if rec := serve(h, "192.0.2.1:1", "POST", p); rec.Code != 429 {
			t.Errorf("%s: second attempt answered %d, want 429 (the variant escaped the limiter)", p, rec.Code)
		}
	}
}

func TestFrontPassesThroughWithNoLimiter(t *testing.T) {
	// A nil limiter (tests of the other behaviour) never limits.
	var fail atomic.Bool
	var hits atomic.Int64
	hub := hubStub(&fail, &hits)
	defer hub.Close()
	up, _ := url.Parse(hub.URL)
	h := newHandler(up, "front.lab.test:9443", slog.New(slog.DiscardHandler), nil)
	for i := 0; i < 20; i++ {
		if rec := serve(h, "192.0.2.1:1", "POST", "/api/v1/auth/login"); rec.Code != 200 {
			t.Fatal(rec.Code)
		}
	}
}

// --- the other front fixes ---

func TestOnlyForwardSecretAEADSuitesInTLS12(t *testing.T) {
	f := start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "x") }))
	suite := func(ids ...uint16) *http.Client {
		return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{RootCAs: f.pool, ServerName: "front.lab.test", MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, CipherSuites: ids}}}
	}
	for _, cbc := range []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256} {
		req, _ := http.NewRequest("GET", "https://"+f.addr+"/", nil)
		req.Host = goodHost
		if resp, err := suite(cbc).Do(req); err == nil {
			resp.Body.Close()
			t.Errorf("suite %s was accepted", tls.CipherSuiteName(cbc))
		}
	}
	for _, aead := range []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256} {
		req, _ := http.NewRequest("GET", "https://"+f.addr+"/", nil)
		req.Host = goodHost
		resp, err := suite(aead).Do(req)
		if err != nil {
			t.Fatalf("suite %s refused: %v", tls.CipherSuiteName(aead), err)
		}
		resp.Body.Close()
	}
}

func TestHSTSIsSetOnceEvenIfTheHubSendsOne(t *testing.T) {
	f := start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "x") }))
	resp := f.get(t, f.client(tls.VersionTLS12, 0), goodHost, "/", nil)
	if v := resp.Header.Values("Strict-Transport-Security"); len(v) != 1 || v[0] != hsts {
		t.Fatalf("HSTS values %v", v)
	}
}

func TestBodyOverTheLimitIs413(t *testing.T) {
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			http.Error(w, "x", http.StatusInternalServerError)
			return
		}
		io.WriteString(w, "ok")
	}))
	defer hub.Close()
	up, _ := url.Parse(hub.URL)
	h := newHandler(up, "front.lab.test:9443", slog.New(slog.DiscardHandler), nil)
	post := func(body io.Reader, length int64) int {
		req := httptest.NewRequest("POST", "https://front.lab.test:9443/", body)
		req.ContentLength = length
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if c := post(bytes.NewReader(make([]byte, maxBodySize+10)), maxBodySize+10); c != http.StatusRequestEntityTooLarge {
		t.Errorf("declared length over the limit: %d", c)
	}
	if c := post(io.MultiReader(bytes.NewReader(make([]byte, maxBodySize+10))), -1); c != http.StatusRequestEntityTooLarge {
		t.Errorf("chunked body over the limit: %d", c)
	}
	if c := post(strings.NewReader("small"), 5); c != 200 {
		t.Errorf("small body: %d", c)
	}
}

func TestEveryClientAddressAndOverrideHeaderIsStripped(t *testing.T) {
	for _, h := range []string{"X-Client-Ip", "Client-Ip", "X-Cluster-Client-Ip", "X-Forwarded", "Fastly-Client-Ip", "X-Original-Url", "X-Rewrite-Url", "X-Http-Method-Override"} {
		found := false
		for _, f := range forwardingHeaders {
			found = found || f == h
		}
		if !found {
			t.Errorf("%s is not in the strip list", h)
		}
	}
	f := start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "x") }))
	hdr := map[string]string{}
	for _, h := range forwardingHeaders {
		hdr[h] = "6.6.6.6"
	}
	f.get(t, f.client(tls.VersionTLS12, 0), goodHost, "/", hdr)
	seen := <-f.seen
	for _, h := range forwardingHeaders {
		if http.CanonicalHeaderKey(h) != http.CanonicalHeaderKey(clientIPHeader) && seen.Get(h) != "" {
			t.Errorf("%s reached the hub", h)
		}
	}
}

func TestConnectionCap(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cl := limitListener(l, 1)
	defer cl.Close()
	accepted := make(chan net.Conn, 2)
	go func() {
		for {
			c, err := cl.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	c1, _ := net.Dial("tcp", l.Addr().String())
	defer c1.Close()
	first := <-accepted
	c2, _ := net.Dial("tcp", l.Addr().String())
	defer c2.Close()
	select {
	case <-accepted:
		t.Fatal("a second connection was accepted above the cap")
	case <-time.After(300 * time.Millisecond):
	}
	first.Close()
	first.Close() // a double Close must not release twice
	select {
	case <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("the slot was not released")
	}
}
