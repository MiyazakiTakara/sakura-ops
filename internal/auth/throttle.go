package auth

import (
	"crypto/sha256"
	"net/netip"
	"strings"
	"time"
)

// Throttle scopes stored in login_throttle.scope.
const (
	ScopeUser = "user"
	ScopeAddr = "addr"
)

// ThrottleConfig controls the login backoff. Every attempt on a subject is counted
// when it starts (so parallel guesses cannot all slip past a check) and a
// successful login gives the count back. From UserThreshold (or AddrThreshold)
// failures on, the subject is locked for Base * 2^(failures-threshold), capped at Max.
// The address threshold is higher because one address may be a NAT of many users.
// Counts older than Decay without a new attempt start from zero.
type ThrottleConfig struct {
	UserThreshold int
	AddrThreshold int
	Base          time.Duration
	Max           time.Duration
	Decay         time.Duration
}

// DefaultThrottle: 5 failures per username, 20 per address, 30 s doubling to 15 min.
func DefaultThrottle() ThrottleConfig {
	return ThrottleConfig{UserThreshold: 5, AddrThreshold: 20, Base: 30 * time.Second, Max: 15 * time.Minute, Decay: time.Hour}
}

// ThrottleState is the persisted state of one subject.
type ThrottleState struct {
	Failures    int
	LastFailure time.Time // zero when never
	LockedUntil time.Time // zero when not locked
}

// Reserve decides whether an attempt may proceed and returns the state to persist.
// A locked subject is returned unchanged with the remaining time, so attempts made
// while locked do not extend the lock (an attacker cannot keep a victim locked
// for longer than Max by hammering).
func (c ThrottleConfig) Reserve(st ThrottleState, threshold int, now time.Time) (next ThrottleState, retryAfter time.Duration) {
	if st.LockedUntil.After(now) {
		return st, st.LockedUntil.Sub(now)
	}
	if !st.LastFailure.IsZero() && now.Sub(st.LastFailure) > c.Decay {
		st = ThrottleState{}
	}
	st.Failures++
	st.LastFailure = now
	st.LockedUntil = time.Time{}
	if st.Failures >= threshold {
		st.LockedUntil = now.Add(c.backoff(st.Failures - threshold))
	}
	return st, 0
}

func (c ThrottleConfig) backoff(exp int) time.Duration {
	d := c.Base
	for i := 0; i < exp && d < c.Max; i++ {
		d *= 2
	}
	return min(d, c.Max)
}

// Refund gives back the count taken by Reserve (the attempt turned out to be a
// success). For the user scope the whole state is cleared by the caller instead.
func Refund(st ThrottleState) ThrottleState {
	if st.Failures > 0 {
		st.Failures--
	}
	st.LockedUntil = time.Time{}
	return st
}

// UserKey is the throttle key of a username: SHA-256 of the lower-cased input, so
// unknown, malformed and disabled names are throttled the same way and the table
// never holds an attacker-chosen string.
func UserKey(username string) []byte {
	sum := sha256.Sum256([]byte("user\x00" + strings.ToLower(username)))
	return sum[:]
}

// AddrKey is the throttle key of a client address: IPv4 per address, IPv6 per /64.
// An unparsable address falls into one shared bucket (fail towards more throttling).
func AddrKey(addr string) []byte {
	bucket := "invalid"
	if ip, err := netip.ParseAddr(strings.TrimSpace(addr)); err == nil {
		ip = ip.Unmap()
		if ip.Is6() {
			if p, err := ip.Prefix(64); err == nil {
				bucket = p.String()
			}
		} else {
			bucket = ip.String()
		}
	}
	sum := sha256.Sum256([]byte("addr\x00" + bucket))
	return sum[:]
}
