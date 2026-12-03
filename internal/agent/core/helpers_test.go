package core

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agent/action"
	"github.com/MiyazakiTakara/sakura-ops/internal/signing"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// TEST KEYS ONLY: derived from a published label, never configured anywhere (as in internal/signing's vectors).
func testKey(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("sakuraops/test-vector/agent-core/v1/" + label + "/never-use"))
	return ed25519.NewKeyFromSeed(seed[:])
}

var (
	keyA = testKey("A")
	keyB = testKey("B") // not trusted
)

const (
	hostID  = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	agentID = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
	echoID  = "sakura.simulator.echo"
)

func pub(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

var t0 = time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)

// counting wraps the simulator and counts executions.
type counting struct {
	runs  atomic.Int32
	block chan struct{} // when non-nil, Run waits for it or ctx
	inner action.Impl
}

func (c *counting) Run(ctx context.Context, p map[string]any, now time.Time) (action.Outputs, error) {
	c.runs.Add(1)
	if c.block != nil {
		select {
		case <-c.block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return c.inner.Run(ctx, p, now)
}

func registry(t testing.TB, impl action.Impl) action.Registry {
	t.Helper()
	cn, _ := task.BuiltinRegistry().Lookup(echoID, 1)
	r, err := action.New(action.Entry{Contract: cn, AdapterID: "simulator", AdapterVersion: "1", Impl: impl})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

type fixture struct {
	t     *testing.T
	dir   string
	clk   *clock
	cnt   *counting
	cfg   Config
	core  *Core
	seqNo int
}

func newFixture(t *testing.T, mod func(*Config)) *fixture {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ts, err := signing.NewTrustSet(pub(keyA))
	if err != nil {
		t.Fatal(err)
	}
	clk := &clock{t: t0}
	sim, _ := action.DefaultWith(action.Options{Simulator: true}).Lookup(echoID, 1)
	cnt := &counting{inner: sim.Impl}
	cfg := Config{Trust: ts, HostID: hostID, AgentID: agentID, Allow: []AllowedAction{{echoID, 1}},
		Actions: registry(t, cnt), Clock: clk.Now}
	if mod != nil {
		mod(&cfg)
	}
	f := &fixture{t: t, dir: dir, clk: clk, cnt: cnt, cfg: cfg}
	f.open()
	t.Cleanup(func() { f.core.Close() })
	return f
}

func (f *fixture) open() {
	f.t.Helper()
	c, err := Open(f.dir, f.cfg)
	if err != nil {
		f.t.Fatalf("open: %v", err)
	}
	f.core = c
}

// reopen simulates a process restart: the old core is dropped without graceful shutdown semantics for entries whose
// executor already stopped (crash hooks), then the journal is replayed.
func (f *fixture) reopen() {
	f.t.Helper()
	f.core.Close()
	f.open()
}

func nonceOf(i int) string { return fmt.Sprintf("%032x", i+1) }
func uuidOf(i int) string  { return fmt.Sprintf("aaaaaaaa-aaaa-4aaa-8aaa-%012x", i+1) }

// command returns a valid, signed command envelope; edit may change it before signing.
func (f *fixture) command(edit func(*signing.Command)) ([]byte, []byte) {
	f.t.Helper()
	f.seqNo++
	params := map[string]any{"message": "hello"}
	d, _ := signing.ParamsDigestOf(params)
	c := signing.Command{
		ProtocolVersion: 1, CommandID: uuidOf(f.seqNo), StepID: "one", AgentID: sp(agentID), HostID: hostID,
		ActionID: echoID, ActionVersion: 1, Params: params, ParamsDigest: d,
		PlanID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", PlanDigest: "sha256:" + strings.Repeat("ab", 32), PolicyRevision: 2,
		IssuedAt: f.clk.Now().Truncate(time.Second), ExpiresAt: f.clk.Now().Truncate(time.Second).Add(120 * time.Second),
		Nonce: nonceOf(f.seqNo), ApprovalClass: "D0", TimeoutSeconds: 10, KeyID: signing.KeyID(pub(keyA)),
	}
	if edit != nil {
		edit(&c)
		if c.Params != nil && c.ParamsDigest == d {
			c.ParamsDigest, _ = signing.ParamsDigestOf(c.Params)
		}
	}
	env, err := c.Canonical()
	if err != nil {
		f.t.Fatal(err)
	}
	return env, ed25519.Sign(keyA, signing.SignedBytes(signing.DomainCommand, env))
}

func (f *fixture) cancel(id string, edit func(*signing.Cancel)) ([]byte, []byte) {
	f.seqNo++
	c := signing.Cancel{ProtocolVersion: 1, CommandID: id, HostID: hostID, AgentID: sp(agentID), ReasonCode: "operator_cancel",
		IssuedAt: f.clk.Now().Truncate(time.Second), ExpiresAt: f.clk.Now().Truncate(time.Second).Add(60 * time.Second),
		Nonce: nonceOf(f.seqNo + 5000), KeyID: signing.KeyID(pub(keyA))}
	if edit != nil {
		edit(&c)
	}
	env, _ := c.Canonical()
	return env, ed25519.Sign(keyA, signing.SignedBytes(signing.DomainCancel, env))
}

func (f *fixture) offer(edit func(*signing.Command)) (Ack, []byte, []byte) {
	env, sig := f.command(edit)
	return f.core.Offer(context.Background(), env, sig), env, sig
}

func sp(s string) *string { return &s }

func (a Ack) String() string { return fmt.Sprintf("%s/%s/%s", a.Status, a.Code, a.State) }
