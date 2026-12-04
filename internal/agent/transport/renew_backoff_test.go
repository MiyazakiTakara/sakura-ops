package transport_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agent/transport"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/server"
)

// Review L1: renewal_not_extending cannot be fixed by retrying; the agent waits the normal check interval, not the 1-minute retry of an error.
func TestRenewalNotExtendingBacksOffLong(t *testing.T) {
	rn := &scriptedRenewer{err: &server.RenewRefused{Code: "renewal_not_extending"}}
	e := newEnv(t, func(c *server.Config) { c.Renewer = rn })
	e.start()
	t.Cleanup(e.stop)
	const check = 7 * time.Hour
	var mu sync.Mutex
	var long []time.Duration
	cfg := e.clientCfg(e.newCore())
	cfg.Renewal = &transport.Renewal{Check: check, CSR: func() ([]byte, error) { return []byte("csr"), nil }, Install: func([]byte, time.Time) error { return nil }}
	// The test certificate runs from a minute ago to an hour ahead: at +50 minutes it is due and still valid.
	cfg.Now = func() time.Time { return time.Now().Add(50 * time.Minute) }
	cfg.Sleep = func(ctx context.Context, d time.Duration) {
		if d < time.Minute {
			return // the first jittered wait and the connection backoff
		}
		mu.Lock()
		long = append(long, d)
		mu.Unlock()
		<-ctx.Done()
	}
	_, cancel := e.run(cfg)
	defer cancel()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(long)
		mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(long) != 1 || long[0] != check {
		t.Fatalf("waits after the refusal: %v (want exactly [%v])", long, check)
	}
}
