package transport_test

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agent/core"
	"github.com/MiyazakiTakara/sakura-ops/internal/agent/transport"
)

// idleCore is a Core with nothing to do: the storm test is about connections, not commands.
type idleCore struct{}

func (idleCore) Offer(context.Context, []byte, []byte) core.Ack {
	return core.Ack{Status: core.AckRejected, Code: "idle"}
}
func (idleCore) Cancel(context.Context, []byte, []byte) core.Ack {
	return core.Ack{Status: core.AckRejected, Code: "idle"}
}
func (idleCore) Pending(int) []core.OutboxItem   { return nil }
func (idleCore) AckResult(string, uint64) error  { return nil }
func (idleCore) Active() []string                { return nil }
func (idleCore) Capabilities() []core.Capability { return nil }
func (idleCore) Drain()                          {}

// Gate 3e: a gateway restart makes every agent reconnect at once. With jittered backoff the attempts must spread over the
// window (no thundering herd), and the gateway's resource use stays bounded (connections, streams, handshakes in flight).
// The backoff here is the production policy scaled by 1/10 in time (min 200 ms, first window to 1 s, max 6 s) so the test is quick; the
// production values and their distribution are asserted in TestBackoffProductionDefaultsAndBounds and TestBackoffSpreadsAFleet.
func TestReconnectStormIsSpreadAndBounded(t *testing.T) {
	const n = 50
	ids := make([]string, n)
	hosts := map[string]string{}
	for i := range ids {
		ids[i] = fmt.Sprintf("a0000000-0000-4000-8000-%012d", i)
		hosts[ids[i]] = fmt.Sprintf("b0000000-0000-4000-8000-%012d", i)
	}
	e := newEnvFor(t, hosts)
	e.start()

	b := transport.Backoff{Min: 200 * time.Millisecond, Max: 6 * time.Second, FirstCap: time.Second}
	type rec struct {
		mu   sync.Mutex
		when []time.Time
	}
	r := &rec{}
	var clients []*transport.Client
	for i := range ids {
		a := e.ca.Issue(t, ids[i], hosts[ids[i]], time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
		cfg := e.clientCfg(idleCore{})
		cfg.Credentials = e.creds(a)
		cfg.AgentID, cfg.HostID = ids[i], hosts[ids[i]]
		cfg.Backoff = b
		cfg.Logger = slog.New(slog.DiscardHandler)
		cl, _ := e.run(cfg)
		clients = append(clients, cl)
	}
	eventually(t, 20*time.Second, "all connected", func() bool {
		for _, c := range clients {
			if c.Stats().Established.Load() < 1 {
				return false
			}
		}
		return true
	})
	if got := e.srv.PeakStreams(); got > n {
		t.Fatalf("peak streams %d for %d agents", got, n)
	}
	// Restart the gateway: all 50 streams drop at the same instant.
	e.stop()
	t0 := time.Now()
	e.start()
	var wg sync.WaitGroup
	for _, c := range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c.Stats().Established.Load() < 2 {
				if time.Since(t0) > 30*time.Second {
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
			r.mu.Lock()
			r.when = append(r.when, time.Now())
			r.mu.Unlock()
		}()
	}
	wg.Wait()
	if len(r.when) != n {
		t.Fatalf("only %d of %d agents reconnected within 30 s", len(r.when), n)
	}
	var d []time.Duration
	for _, w := range r.when {
		d = append(d, w.Sub(t0))
	}
	sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
	buckets := map[int]int{}
	for _, x := range d {
		buckets[int(x/(100*time.Millisecond))]++
	}
	worst := 0
	for _, c := range buckets {
		worst = max(worst, c)
	}
	t.Logf("GATE 3e storm: %d agents reconnected between %s and %s after the restart (window 200ms-1s plus connect time); busiest 100 ms bucket holds %d of %d; peak connections %d, peak streams %d",
		n, d[0].Round(time.Millisecond), d[n-1].Round(time.Millisecond), worst, n, e.srv.PeakConns(), e.srv.PeakStreams())
	if d[0] < 150*time.Millisecond {
		t.Fatalf("an agent came back after %s, before its minimum delay", d[0])
	}
	if span := d[n-1] - d[0]; span < 400*time.Millisecond {
		t.Fatalf("reconnects span only %s: no jitter", span)
	}
	if worst > n*2/5 {
		t.Fatalf("%d of %d reconnects in one 100 ms bucket: a thundering herd", worst, n)
	}
	if e.srv.PeakConns() > n+2 || e.srv.PeakStreams() > n {
		t.Fatalf("resources: peak connections %d, peak streams %d for %d agents", e.srv.PeakConns(), e.srv.PeakStreams(), n)
	}
	e.stop()
}
