package enrollment

import (
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Limiter is a fixed-window request counter per key, bounded in memory. It is per process (a hub replica counts its own
// requests): the documented limit of a replica, not a cluster-wide quota. At the key cap it first drops expired windows and, if
// the table is still full, refuses new keys (fail closed) instead of growing without bound.
type Limiter struct {
	mu      sync.Mutex
	window  time.Duration
	limit   int
	maxKeys int
	m       map[string]*window
}

type window struct {
	start time.Time
	n     int
}

// NewLimiter allows limit events per window per key and tracks at most maxKeys keys.
func NewLimiter(limit int, w time.Duration, maxKeys int) *Limiter {
	return &Limiter{window: w, limit: limit, maxKeys: maxKeys, m: map[string]*window{}}
}

// Allow counts one event for key and reports whether it is within the limit; otherwise the time until the window ends.
func (l *Limiter) Allow(key string, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.m[key]
	if w != nil && now.Sub(w.start) >= l.window {
		delete(l.m, key)
		w = nil
	}
	if w == nil {
		if len(l.m) >= l.maxKeys {
			for k, v := range l.m {
				if now.Sub(v.start) >= l.window {
					delete(l.m, k)
				}
			}
			if len(l.m) >= l.maxKeys {
				return false, l.window
			}
		}
		w = &window{start: now}
		l.m[key] = w
	}
	w.n++
	if w.n > l.limit {
		return false, w.start.Add(l.window).Sub(now)
	}
	return true, 0
}

// SourceKey is the key a source address is limited by: an IPv4 address as is, an IPv6 address by its /64 (one subscriber holds
// a whole /64, so per-address counting would let it multiply its budget at will). An IPv4-mapped IPv6 address is the IPv4 one.
func SourceKey(addr string) string {
	if i := strings.IndexByte(addr, '%'); i >= 0 {
		addr = addr[:i]
	}
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return addr
	}
	a = a.Unmap()
	if a.Is6() {
		return netip.PrefixFrom(a, 64).Masked().String()
	}
	return a.String()
}
