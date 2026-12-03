package main

import (
	"container/list"
	"net"
	"net/netip"
	"sync"
	"time"
)

// The hub sees ONE address for every browser (the front's), and it trusts no forwarding header (docs/dev/auth.md), so its per-address
// login throttle (20 failures, then a lock of 30 s doubling to 15 min) is shared by everybody: without a limiter in front, one client
// could lock every login out. This limiter works on the TCP peer address of the client as the front sees it and answers 429 itself,
// without forwarding to the hub, so a single client cannot spend the shared bucket.
//
// A token bucket per client: every attempt on a limited endpoint takes one token; a token is given back when the hub answers 2xx (a
// successful login costs nothing). With no token the request is refused (429, Retry-After). Each refusal adds a strike, and every strike
// doubles the time a token takes to come back (up to 8x), so a client that keeps hammering gets slower, not faster. State is a fixed-size
// table: the least recently used client is evicted when it is full, so memory is bounded whatever the number of clients.
type limiterConfig struct {
	Burst      int           // attempts a quiet client may make at once
	Refill     time.Duration // time for one token to come back, before strikes
	MaxStrikes int           // refill is Refill << strikes, strikes capped here
	MaxEntries int           // table size
	Idle       time.Duration // an entry unused for this long starts from scratch
}

// defaultLimiter: 5 attempts, then one more per 5 minutes (so a single client can add about 5+12 failures per hour at most, below the hub's
// per-address threshold of 20), slowing down to one per 40 minutes under continued hammering; 4096 clients.
func defaultLimiter() limiterConfig {
	return limiterConfig{Burst: 5, Refill: 5 * time.Minute, MaxStrikes: 3, MaxEntries: 4096, Idle: time.Hour}
}

type limiterEntry struct {
	key    netip.Addr
	tokens float64
	last   time.Time
	strike int
	elem   *list.Element
}

type limiter struct {
	cfg limiterConfig
	now func() time.Time

	mu    sync.Mutex
	table map[netip.Addr]*limiterEntry
	lru   *list.List // front = most recently used
}

func newLimiter(cfg limiterConfig, now func() time.Time) *limiter {
	return &limiter{cfg: cfg, now: now, table: make(map[netip.Addr]*limiterEntry, cfg.MaxEntries), lru: list.New()}
}

// clientKey is the client of a connection: the TCP peer, IPv4 per address, IPv6 per /64 (the same grouping as the hub's throttle).
func clientKey(remoteAddr string) netip.Addr {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{} // unparsable: one shared bucket, fail towards more limiting
	}
	ip = ip.Unmap().WithZone("")
	if ip.Is6() {
		if p, err := ip.Prefix(64); err == nil {
			return p.Addr()
		}
	}
	return ip
}

func (l *limiter) interval(strikes int) time.Duration { return l.cfg.Refill << strikes }

// take spends one token of the client. ok=false means refused; retry is when a token will be there.
func (l *limiter) take(key netip.Addr) (ok bool, retry time.Duration) {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.table[key]
	if e == nil {
		if len(l.table) >= l.cfg.MaxEntries {
			if back := l.lru.Back(); back != nil {
				old := back.Value.(*limiterEntry)
				l.lru.Remove(back)
				delete(l.table, old.key)
			}
		}
		e = &limiterEntry{key: key, tokens: float64(l.cfg.Burst), last: now}
		e.elem = l.lru.PushFront(e)
		l.table[key] = e
	} else {
		l.lru.MoveToFront(e.elem)
		if now.Sub(e.last) >= l.cfg.Idle {
			e.tokens, e.strike = float64(l.cfg.Burst), 0
		} else if el := now.Sub(e.last); el > 0 {
			e.tokens += float64(el) / float64(l.interval(e.strike))
			if e.tokens > float64(l.cfg.Burst) {
				e.tokens = float64(l.cfg.Burst)
			}
		}
		e.last = now
	}
	if e.tokens >= 1 {
		e.tokens--
		return true, 0
	}
	if e.strike < l.cfg.MaxStrikes {
		e.strike++
	}
	return false, time.Duration((1 - e.tokens) * float64(l.interval(e.strike)))
}

// refund gives the token back (the hub answered 2xx) and forgives the strikes.
func (l *limiter) refund(key netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e := l.table[key]; e != nil {
		e.tokens += 1
		if e.tokens > float64(l.cfg.Burst) {
			e.tokens = float64(l.cfg.Burst)
		}
		e.strike = 0
	}
}

func (l *limiter) size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.table)
}
