package transport

import (
	"math/rand/v2"
	"time"
)

// Production reconnect parameters (docs/13: reconnect 2-60 s with jitter).
const (
	MinBackoff = 2 * time.Second
	MaxBackoff = 60 * time.Second
	// FirstCap is the upper end of the window of the first retry; it doubles per failed attempt up to MaxBackoff. A first window of
	// 8 s (not zero width) is what spreads a fleet that lost its gateway at the same moment.
	FirstCap = 10 * time.Second
	// StableAfter: a stream that stayed established this long resets the backoff.
	StableAfter = 60 * time.Second
)

// Backoff computes retry delays: uniformly random in [Min, cap(attempt)] where cap = min(Max, FirstCap * 2^attempt).
type Backoff struct {
	Min, Max, FirstCap time.Duration
	Rand               func() float64 // [0,1); nil: math/rand/v2
}

// DefaultBackoff is the production policy.
func DefaultBackoff() Backoff { return Backoff{Min: MinBackoff, Max: MaxBackoff, FirstCap: FirstCap} }

// Cap is the upper end of the window for the given attempt (0 = first retry).
func (b Backoff) Cap(attempt int) time.Duration {
	c := b.FirstCap
	for i := 0; i < attempt && c < b.Max; i++ {
		c *= 2
	}
	if c > b.Max {
		c = b.Max
	}
	if c < b.Min {
		c = b.Min
	}
	return c
}

// Delay is the wait before the retry after attempt failed connection attempts.
func (b Backoff) Delay(attempt int) time.Duration {
	r := rand.Float64
	if b.Rand != nil {
		r = b.Rand
	}
	c := b.Cap(attempt)
	return b.Min + time.Duration(r()*float64(c-b.Min))
}
