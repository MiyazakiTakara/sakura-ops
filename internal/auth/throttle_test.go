package auth

import (
	"bytes"
	"testing"
	"time"
)

func TestReserveEscalatesAndCaps(t *testing.T) {
	t.Parallel()
	c := DefaultThrottle()
	now := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	var st ThrottleState
	var retry time.Duration
	for i := 1; i < c.UserThreshold; i++ {
		st, retry = c.Reserve(st, c.UserThreshold, now)
		if retry != 0 || !st.LockedUntil.IsZero() {
			t.Fatalf("attempt %d locked early: %+v %v", i, st, retry)
		}
	}
	// The threshold-th attempt is still allowed but locks the subject afterwards.
	st, retry = c.Reserve(st, c.UserThreshold, now)
	if retry != 0 || st.LockedUntil != now.Add(c.Base) {
		t.Fatalf("threshold attempt: %+v %v", st, retry)
	}
	// While locked: unchanged state, remaining time returned, no extension.
	later := now.Add(10 * time.Second)
	st2, retry := c.Reserve(st, c.UserThreshold, later)
	if st2 != st || retry != 20*time.Second {
		t.Fatalf("locked attempt changed state or wrong retry: %+v %v", st2, retry)
	}
	// After the lock: next failure doubles.
	t1 := now.Add(c.Base + time.Second)
	st, retry = c.Reserve(st, c.UserThreshold, t1)
	if retry != 0 || st.LockedUntil != t1.Add(2*c.Base) {
		t.Fatalf("second lock not doubled: %+v", st)
	}
	// Cap.
	for i := 0; i < 30; i++ {
		t1 = st.LockedUntil.Add(time.Second)
		st, _ = c.Reserve(st, c.UserThreshold, t1)
	}
	if st.LockedUntil.Sub(t1) != c.Max {
		t.Fatalf("lock not capped at Max: %v", st.LockedUntil.Sub(t1))
	}
}

func TestReserveDecay(t *testing.T) {
	t.Parallel()
	c := DefaultThrottle()
	now := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	st := ThrottleState{Failures: 9, LastFailure: now}
	st, _ = c.Reserve(st, c.UserThreshold, now.Add(c.Decay+time.Second))
	if st.Failures != 1 || !st.LockedUntil.IsZero() {
		t.Fatalf("stale count not reset: %+v", st)
	}
}

func TestRefund(t *testing.T) {
	t.Parallel()
	st := Refund(ThrottleState{Failures: 3, LockedUntil: time.Now()})
	if st.Failures != 2 || !st.LockedUntil.IsZero() {
		t.Fatalf("%+v", st)
	}
	if Refund(ThrottleState{}).Failures != 0 {
		t.Fatal("refund below zero")
	}
}

func TestKeys(t *testing.T) {
	t.Parallel()
	if !bytes.Equal(UserKey("Alice"), UserKey("alice")) || bytes.Equal(UserKey("alice"), UserKey("bob")) {
		t.Fatal("user key must be case-insensitive and distinct per name")
	}
	if bytes.Equal(UserKey("x"), AddrKey("x")) {
		t.Fatal("scopes must not collide")
	}
	// IPv6 per /64, v4-mapped treated as v4, junk shares one bucket.
	if !bytes.Equal(AddrKey("2001:db8::1"), AddrKey("2001:db8::ffff")) || bytes.Equal(AddrKey("2001:db8::1"), AddrKey("2001:db8:0:1::1")) {
		t.Fatal("ipv6 /64 bucketing wrong")
	}
	if !bytes.Equal(AddrKey("::ffff:192.0.2.7"), AddrKey("192.0.2.7")) || bytes.Equal(AddrKey("192.0.2.7"), AddrKey("192.0.2.8")) {
		t.Fatal("ipv4 bucketing wrong")
	}
	if !bytes.Equal(AddrKey("junk"), AddrKey("")) {
		t.Fatal("invalid addresses must share a bucket")
	}
}

func TestNormalizeUsername(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{"Alice": "alice", "a": "a", "a.b_c-d": "a.b_c-d", "U1": "u1"} {
		if got, ok := NormalizeUsername(in); !ok || got != want {
			t.Errorf("%q -> %q %v", in, got, ok)
		}
	}
	for _, in := range []string{"", ".a", "-a", "_a", "a b", "a\x00", "ålice", "a@b", string(make([]byte, 65)), "a/b", "alice\n"} {
		if _, ok := NormalizeUsername(in); ok {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestCSRFBoundToSession(t *testing.T) {
	t.Parallel()
	a, b := NewToken(), NewToken()
	if !VerifyCSRF(a, CSRFToken(a)) || VerifyCSRF(a, CSRFToken(b)) || VerifyCSRF(a, "") || VerifyCSRF(a, a) {
		t.Fatal("CSRF binding wrong")
	}
	if !validTokenShape(a) || validTokenShape(a+"x") || validTokenShape("") || validTokenShape(a[:42]+"!") {
		t.Fatal("token shape check wrong")
	}
	if len(a) != 43 {
		t.Fatalf("token length %d", len(a))
	}
}

func TestConfigValidation(t *testing.T) {
	t.Parallel()
	if _, err := (Config{}).withDefaults(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []Config{
		{IdleTTL: 10 * time.Second},
		{IdleTTL: 2 * time.Hour, AbsoluteTTL: time.Hour},
		{AbsoluteTTL: 90 * 24 * time.Hour},
		{Throttle: ThrottleConfig{UserThreshold: 0, AddrThreshold: 1, Base: 1, Max: 1, Decay: 1}},
	} {
		if _, err := c.withDefaults(); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
}
