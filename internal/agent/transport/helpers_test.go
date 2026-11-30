package transport_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agent/action"
	"github.com/MiyazakiTakara/sakura-ops/internal/agent/core"
	"github.com/MiyazakiTakara/sakura-ops/internal/agent/transport"
	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/gwtest"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/server"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/testpki"
	"github.com/MiyazakiTakara/sakura-ops/internal/signing"
)

const (
	agentID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	hostID  = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	srvDNS  = "gateway.lab.test"
	echoID  = "sakura.simulator.echo"
)

// TEST KEY ONLY: derived from a published label, never configured anywhere.
func testKey() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("sakuraops/test-vector/agent-transport/v1/never-use"))
	return ed25519.NewKeyFromSeed(seed[:])
}

type env struct {
	t     *testing.T
	ca    *testpki.CA
	ssl   *testpki.Server
	st    *gwtest.FakeState
	chk   *gwtest.FakeChecker
	srv   *server.Server
	addr  string
	done  chan struct{}
	cfg   server.Config
	agent *testpki.Agent
	key   ed25519.PrivateKey
}

type envOpt func(*server.Config)

func newEnv(t *testing.T, opts ...envOpt) *env {
	t.Helper()
	e := &env{t: t, ca: testpki.NewCA(t), ssl: testpki.NewServer(t, srvDNS, net.ParseIP("127.0.0.1")), st: gwtest.NewState(),
		chk: gwtest.NewChecker(map[string]string{agentID: hostID}), key: testKey()}
	e.cfg = server.Config{Roots: e.ca.Roots(t), Checker: e.chk, State: e.st, ServerCert: e.ssl.Cert, InstanceID: "gw-test",
		HelloTimeout: time.Second, HeartbeatInterval: time.Second, OfflineAfter: 3 * time.Second, RecheckInterval: 200 * time.Millisecond, LookupTimeout: 2 * time.Second}
	for _, o := range opts {
		o(&e.cfg)
	}
	e.agent = e.ca.Issue(t, agentID, hostID, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
	return e
}

// start launches (or relaunches, on the same address) the gateway.
func (e *env) start() {
	e.t.Helper()
	srv, err := server.New(e.cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	addr := e.addr
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	var lis net.Listener
	for i := 0; i < 50; i++ {
		if lis, err = net.Listen("tcp", addr); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		e.t.Fatal(err)
	}
	e.addr = lis.Addr().String()
	e.srv = srv
	e.done = make(chan struct{})
	go func() { defer close(e.done); _ = srv.Serve(lis) }()
}

func (e *env) stop() {
	e.srv.Shutdown(time.Second)
	<-e.done
}

func (e *env) newCore() *core.Core {
	e.t.Helper()
	dir := e.t.TempDir()
	ts, err := signing.NewTrustSet(e.key.Public().(ed25519.PublicKey))
	if err != nil {
		e.t.Fatal(err)
	}
	c, err := core.Open(dir, core.Config{Trust: ts, HostID: hostID, AgentID: agentID, Allow: []core.AllowedAction{{ID: echoID, Version: 1}}, Actions: action.Default()})
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { c.Close() })
	return c
}

// creds is the per-attempt credential check: the real verification of the real certificate at the attempt's time.
func (e *env) creds(a *testpki.Agent) transport.Credentials {
	roots := e.ca.Roots(e.t)
	return func(now time.Time) (tls.Certificate, agentident.Identity, error) {
		id, err := roots.Verify(a.Cert, now)
		if err != nil {
			return tls.Certificate{}, agentident.Identity{}, err
		}
		return a.TLS(), id, nil
	}
}

func (e *env) clientCfg(c transport.Core) transport.Config {
	return transport.Config{Address: e.addr, ServerName: srvDNS, ServerCAs: e.ssl.Pool, Credentials: e.creds(e.agent), Core: c, AgentID: agentID, HostID: hostID,
		AgentVersion: "test", Logger: slog.New(slog.NewTextHandler(testWriter{e.t}, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Backoff: transport.Backoff{Min: 50 * time.Millisecond, Max: 400 * time.Millisecond, FirstCap: 150 * time.Millisecond}, PollOutbox: 50 * time.Millisecond}
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	defer func() { _ = recover() }() // a log line after the test ended
	w.t.Log(strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

// run starts a client in the background and stops it with the test.
func (e *env) run(cfg transport.Config) (*transport.Client, context.CancelFunc) {
	e.t.Helper()
	cl, err := transport.New(cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); _ = cl.Run(ctx) }()
	e.t.Cleanup(func() { cancel(); wg.Wait() })
	return cl, cancel
}

func eventually(t *testing.T, d time.Duration, what string, f func() bool) {
	t.Helper()
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func nonceOf(i int) string { return fmt.Sprintf("%032x", i+1) }
func uuidOf(i int) string  { return fmt.Sprintf("eeeeeeee-eeee-4eee-8eee-%012x", i+1) }

// signedOffer builds a valid signed command for the agent (test key only).
func (e *env) signedOffer(n int, message string, edit func(*signing.Command)) (envelope, sig []byte, id string) {
	e.t.Helper()
	params := map[string]any{"message": message}
	d, _ := signing.ParamsDigestOf(params)
	aid := agentID
	now := time.Now().Truncate(time.Second)
	c := signing.Command{ProtocolVersion: 1, CommandID: uuidOf(n), StepID: "one", AgentID: &aid, HostID: hostID, ActionID: echoID, ActionVersion: 1,
		Params: params, ParamsDigest: d, PlanID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", PlanDigest: "sha256:" + strings.Repeat("ab", 32), PolicyRevision: 2,
		IssuedAt: now, ExpiresAt: now.Add(120 * time.Second), Nonce: nonceOf(n), ApprovalClass: "D0", TimeoutSeconds: 10,
		KeyID: signing.KeyID(e.key.Public().(ed25519.PublicKey))}
	if edit != nil {
		edit(&c)
	}
	env, err := c.Canonical()
	if err != nil {
		e.t.Fatal(err)
	}
	return env, ed25519.Sign(e.key, signing.SignedBytes(signing.DomainCommand, env)), c.CommandID
}

// cloneAgent starts a second client process image with the same certificate (its own core and boot id): the "stolen
// certificate" case.
func (e *env) cloneAgent() *transport.Client {
	e.t.Helper()
	cl, _ := e.run(e.clientCfg(e.newCore()))
	return cl
}

// newEnvFor is newEnv with a registry that knows the given agents (agent id -> host id).
func newEnvFor(t *testing.T, hosts map[string]string) *env {
	t.Helper()
	e := newEnv(t)
	e.chk = gwtest.NewChecker(hosts)
	e.cfg.Checker = e.chk
	return e
}
