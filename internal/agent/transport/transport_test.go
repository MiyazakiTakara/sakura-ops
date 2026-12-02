package transport_test

import (
	"context"
	"errors"
	"github.com/MiyazakiTakara/sakura-ops/internal/agent/action"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agent/transport"
	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/server"
)

func TestBackoffProductionDefaultsAndBounds(t *testing.T) {
	b := transport.DefaultBackoff()
	if b.Min != 2*time.Second || b.Max != 60*time.Second || b.FirstCap != 10*time.Second || transport.StableAfter != 60*time.Second {
		t.Fatalf("production reconnect parameters changed (docs/13: 2-60 s with jitter): %+v", b)
	}
	wantCap := []time.Duration{10, 20, 40, 60, 60, 60}
	for i, w := range wantCap {
		if got := b.Cap(i); got != w*time.Second {
			t.Errorf("Cap(%d) = %s, want %s", i, got, w*time.Second)
		}
	}
	// Edges of the random draw: 0 gives the minimum, just below 1 gives just below the cap, always inside [2s, 60s].
	for attempt := 0; attempt < 12; attempt++ {
		lo := transport.Backoff{Min: b.Min, Max: b.Max, FirstCap: b.FirstCap, Rand: func() float64 { return 0 }}.Delay(attempt)
		hi := transport.Backoff{Min: b.Min, Max: b.Max, FirstCap: b.FirstCap, Rand: func() float64 { return 0.999999999 }}.Delay(attempt)
		if lo != 2*time.Second || hi > b.Cap(attempt) || hi < lo {
			t.Errorf("attempt %d: lo=%s hi=%s", attempt, lo, hi)
		}
	}
	for i := 0; i < 20000; i++ {
		d := b.Delay(i % 9)
		if d < 2*time.Second || d > 60*time.Second {
			t.Fatalf("delay %s outside [2s, 60s]", d)
		}
	}
}

func TestBackoffSpreadsAFleet(t *testing.T) {
	// 1000 agents that lost the gateway at the same instant: their first retries must not coincide.
	b := transport.DefaultBackoff()
	const n = 1000
	buckets := map[int]int{} // 500 ms buckets over the 2..10 s window
	for i := 0; i < n; i++ {
		d := b.Delay(0)
		if d < 2*time.Second || d > 10*time.Second {
			t.Fatalf("first retry %s outside [2s, 10s]", d)
		}
		buckets[int(d/(500*time.Millisecond))]++
	}
	if len(buckets) < 14 {
		t.Fatalf("first retries cover only %d of 16 half-second buckets: no spread", len(buckets))
	}
	for k, c := range buckets {
		if c > n/4 {
			t.Fatalf("bucket %d holds %d of %d retries: a thundering herd", k, c, n)
		}
	}
}

func TestConfigRequiresEverythingAndNoInsecureMode(t *testing.T) {
	e := newEnv(t)
	e.start()
	defer e.stop()
	base := e.clientCfg(e.newCore())
	for name, mod := range map[string]func(*transport.Config){
		"no address":     func(c *transport.Config) { c.Address = "" },
		"no server name": func(c *transport.Config) { c.ServerName = "" },
		"no server CAs":  func(c *transport.Config) { c.ServerCAs = nil },
		"no credentials": func(c *transport.Config) { c.Credentials = nil },
		"no core":        func(c *transport.Config) { c.Core = nil },
		"bad backoff": func(c *transport.Config) {
			c.Backoff = transport.Backoff{Min: time.Second, Max: time.Millisecond, FirstCap: time.Second}
		},
	} {
		c := base
		mod(&c)
		if _, err := transport.New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestConnectsSendsHelloAndHeartbeats(t *testing.T) {
	e := newEnv(t)
	e.start()
	defer e.stop()
	c := e.newCore()
	cl, _ := e.run(e.clientCfg(c))
	eventually(t, 5*time.Second, "established", func() bool { return cl.Stats().Established.Load() == 1 })
	if cl.Stats().LastEpoch.Load() != 1 {
		t.Fatalf("epoch %d", cl.Stats().LastEpoch.Load())
	}
	// ServerHello advertises 1 s; the agent heartbeats at 0.8-1.2 s; the gateway records them.
	eventually(t, 6*time.Second, "heartbeats recorded", func() bool { return e.st.Snapshot(agentID).Heartbeats >= 2 })
	if got := e.st.Snapshot(agentID); got.Boot != cl.BootID() || !got.Open {
		t.Fatalf("%+v", got)
	}
}

func TestRefusesToConnectWithAnInvalidCertificate(t *testing.T) {
	e := newEnv(t)
	e.start()
	defer e.stop()
	c := e.newCore()
	for name, a := range map[string]*struct {
		nb, na time.Duration
	}{"expired": {-2 * time.Hour, -time.Hour}, "not yet valid": {time.Hour, 2 * time.Hour}} {
		t.Run(name, func(t *testing.T) {
			bad := e.ca.Issue(t, agentID, hostID, time.Now().Add(a.nb), time.Now().Add(a.na))
			cfg := e.clientCfg(c)
			cfg.Credentials = e.creds(bad)
			cl, _ := e.run(cfg)
			eventually(t, 3*time.Second, "credential refusals", func() bool { return cl.Stats().CredentialFails.Load() >= 2 })
			if cl.Stats().Established.Load() != 0 || e.srv.Stats().Accepted.Load() != 0 {
				t.Fatal("the agent connected with a certificate it must not present")
			}
			if e.st.Snapshot(agentID).Epoch != 0 {
				t.Fatal("the gateway saw the agent")
			}
		})
	}
	t.Run("another agent's certificate", func(t *testing.T) {
		other := e.ca.Issue(t, "cccccccc-cccc-4ccc-8ccc-cccccccccccc", hostID, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
		cfg := e.clientCfg(c)
		cfg.Credentials = e.creds(other)
		cl, _ := e.run(cfg)
		eventually(t, 3*time.Second, "credential refusals", func() bool { return cl.Stats().CredentialFails.Load() >= 1 })
		if cl.Stats().Established.Load() != 0 {
			t.Fatal("connected with another agent's certificate")
		}
	})
}

func TestServerIdentityIsVerified(t *testing.T) {
	e := newEnv(t)
	e.start()
	defer e.stop()
	c := e.newCore()
	for name, mod := range map[string]func(*transport.Config){
		"wrong server name": func(cfg *transport.Config) { cfg.ServerName = "other.lab.test" },
		"unpinned CA":       func(cfg *transport.Config) { cfg.ServerCAs = newEnv(t).ssl.Pool },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := e.clientCfg(c)
			mod(&cfg)
			cl, _ := e.run(cfg)
			eventually(t, 3*time.Second, "attempts", func() bool { return cl.Stats().Attempts.Load() >= 3 })
			if cl.Stats().Established.Load() != 0 || e.srv.Stats().Accepted.Load() != 0 {
				t.Fatal("the agent talked to a server it could not verify")
			}
		})
	}
}

func TestReconnectsAfterGatewayRestart(t *testing.T) {
	e := newEnv(t)
	e.start()
	cl, _ := e.run(e.clientCfg(e.newCore()))
	eventually(t, 5*time.Second, "established", func() bool { return cl.Stats().Established.Load() == 1 })
	e.stop()
	time.Sleep(300 * time.Millisecond) // down for a moment: attempts fail
	e.start()
	eventually(t, 10*time.Second, "re-established", func() bool { return cl.Stats().Established.Load() == 2 })
	if cl.Stats().LastEpoch.Load() != 1 {
		// A new gateway process has a new (empty) state here; the epoch restarts only because the fake state is new per env.
		t.Logf("epoch after restart: %d", cl.Stats().LastEpoch.Load())
	}
	e.stop()
}

// recorder replaces the sleep between attempts: it records the delay and returns at once.
type recorder struct {
	mu sync.Mutex
	d  []time.Duration
}

func (r *recorder) sleep(ctx context.Context, d time.Duration) {
	r.mu.Lock()
	r.d = append(r.d, d)
	r.mu.Unlock()
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Millisecond):
	}
}

func (r *recorder) delays() []time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]time.Duration(nil), r.d...)
}

func TestProductionBackoffBetweenRealAttempts(t *testing.T) {
	e := newEnv(t)
	e.addr = "127.0.0.1:1" // nothing listens: every attempt fails
	cfg := e.clientCfg(e.newCore())
	cfg.Address = e.addr
	cfg.Backoff = transport.DefaultBackoff() // the production policy
	rec := &recorder{}
	cfg.Sleep = rec.sleep
	e.run(cfg)
	eventually(t, 20*time.Second, "eight failed attempts", func() bool { return len(rec.delays()) >= 8 })
	for i, d := range rec.delays()[:8] {
		hi := transport.DefaultBackoff().Cap(i)
		if d < 2*time.Second || d > hi {
			t.Errorf("delay %d = %s outside [2s, %s]", i, d, hi)
		}
	}
}

func TestBackoffResetsOnlyAfterAStableConnection(t *testing.T) {
	e := newEnv(t)
	cfg := e.clientCfg(e.newCore())
	b := transport.Backoff{Min: 10 * time.Millisecond, Max: 5 * time.Second, FirstCap: 20 * time.Millisecond, Rand: func() float64 { return 0.999999 }}
	cfg.Backoff = b
	cfg.StableAfter = 700 * time.Millisecond
	rec := &recorder{}
	cfg.Sleep = rec.sleep
	e.addr = "127.0.0.1:0"
	// Reserve a port, then leave it unused so the first attempts are refused.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e.addr = l.Addr().String()
	l.Close()
	cfg.Address = e.addr
	cl, _ := e.run(cfg)
	near := func(got, want time.Duration) bool { return got <= want && got >= want-time.Millisecond }

	eventually(t, 10*time.Second, "four refused attempts", func() bool { return len(rec.delays()) >= 4 })
	for i, d := range rec.delays()[:4] {
		if !near(d, b.Cap(i)) {
			t.Fatalf("delay %d = %s, want about %s", i, d, b.Cap(i))
		}
	}
	// A stream that is dropped quickly does NOT reset the counter: the next delay continues the sequence.
	e.start()
	eventually(t, 10*time.Second, "established", func() bool { return cl.Stats().Established.Load() == 1 })
	n := len(rec.delays())
	e.stop()
	eventually(t, 10*time.Second, "a delay after the short stream", func() bool { return len(rec.delays()) > n })
	if d := rec.delays()[n]; d < b.Cap(4)-time.Millisecond {
		t.Fatalf("a short-lived stream reset the backoff: next delay %s, expected the continued window (about %s)", d, b.Cap(4))
	}
	// A stream that stayed up for StableAfter does: the next delay is the first window again.
	e.start()
	eventually(t, 15*time.Second, "established again", func() bool { return cl.Stats().Established.Load() == 2 })
	time.Sleep(900 * time.Millisecond)
	n = len(rec.delays())
	e.stop()
	eventually(t, 10*time.Second, "a delay after the stable stream", func() bool { return len(rec.delays()) > n })
	if d := rec.delays()[n]; !near(d, b.Cap(0)) {
		t.Fatalf("a stable stream must reset the backoff: next delay %s, want about %s", d, b.Cap(0))
	}
}

func TestExpiredCertificateIsNotPresentedAfterTheGatewayClosesAtNotAfter(t *testing.T) {
	e := newEnv(t, func(c *server.Config) { c.RecheckInterval = 30 * time.Second })
	e.agent = e.ca.Issue(t, agentID, hostID, time.Now().Add(-time.Minute), time.Now().Add(2*time.Second))
	e.start()
	defer e.stop()
	cl, _ := e.run(e.clientCfg(e.newCore()))
	eventually(t, 5*time.Second, "established", func() bool { return cl.Stats().Established.Load() == 1 })
	eventually(t, 8*time.Second, "closed at expiry", func() bool { return e.st.Snapshot(agentID).CloseReason == "certificate_expired" })
	// The agent retries, but its own pre-connect verification refuses the expired certificate.
	eventually(t, 5*time.Second, "refusal", func() bool { return cl.Stats().CredentialFails.Load() >= 1 })
	if cl.Stats().Established.Load() != 1 {
		t.Fatal("reconnected with an expired certificate")
	}
}

var _ = errors.New
var _ = agentident.CodeChain

// agent.version reports the protocol check of the session: unknown before any session, compatible while one is established, unknown
// again when it ends.
func TestProtocolCheckFollowsTheSession(t *testing.T) {
	e := newEnv(t)
	e.start()
	c := e.newCore()
	var p action.Protocol
	if _, known := p.Compatible(); known {
		t.Fatal("known before any session")
	}
	cfg := e.clientCfg(c)
	cfg.Protocol = &p
	cl, _ := e.run(cfg)
	eventually(t, 5*time.Second, "established", func() bool { return cl.Stats().Established.Load() == 1 })
	if ok, known := p.Compatible(); !known || !ok {
		t.Fatalf("compatible=%v known=%v during a session", ok, known)
	}
	e.stop()
	eventually(t, 5*time.Second, "reset after the session ended", func() bool { _, known := p.Compatible(); return !known })
}
