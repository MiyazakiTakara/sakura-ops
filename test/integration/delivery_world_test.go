//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/revocation"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/server"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/servertls"
	gwsql "github.com/MiyazakiTakara/sakura-ops/internal/gateway/sqlstore"
	"github.com/MiyazakiTakara/sakura-ops/internal/signerclient"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
	"github.com/MiyazakiTakara/sakura-ops/internal/worker"
	wsql "github.com/MiyazakiTakara/sakura-ops/internal/worker/sqlstore"
)

// delWorld is the whole NEXT-018b chain with real processes where they exist: the hub API (in-process handler over the real
// database), the REAL signer process, the REAL gateway and agent processes (or an in-process gateway when a test must wrap the
// queue to lose messages), and a worker (the real binary in the end-to-end test, an in-process one elsewhere).
type delWorld struct {
	*gwWorld
	bob session
	sg  signerclient.Client
	wst *store.Store
	gst *store.Store

	suOnce sync.Once
	suMu   sync.Mutex
	suConn *pgx.Conn
}

func newDelWorld(t *testing.T, signerArgs ...string) *delWorld {
	t.Helper()
	w := newGWWorld(t)
	e := w.e
	e.give("bob", "operator", "allow", "")
	bob := e.mustLogin("bob", bobPW)
	sg, pub, _ := startSignerProcessArgs(t, e, signerArgs...)
	w.trustPub = pub
	wst, _, err := store.OpenFromFile(context.Background(), writeDSNFile(t, e.c.workerDSN(e.db)), store.Options{ApplicationName: "sakuraops-it-worker"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wst.Close)
	gst := openGateway(t, e.c, e.db)
	return &delWorld{gwWorld: w, bob: bob, sg: sg, wst: wst, gst: gst}
}

// plan publishes a two-step task (once per slug) and makes a plan for the hosts.
func (d *delWorld) plan(slug string, hosts ...string) apitypes.Plan {
	d.e.t.Helper()
	if d.count(`SELECT count(*) FROM sakuraops.tasks WHERE slug = $1`, slug) == 0 {
		d.e.mustPublish(d.a, twoStepDoc(slug))
	}
	return d.e.mustPlan(d.bob, planBody(slug, nil, hosts...))
}

func (d *delWorld) run(planID string) apitypes.Run {
	d.e.t.Helper()
	k, _ := newUUID()
	r := d.e.as(d.bob, "POST", "/api/v1/plans/"+planID+"/runs", nil, withHeader("Idempotency-Key", "key-"+k))
	if r.code != 201 {
		d.e.t.Fatalf("create run: %d %s", r.code, r.body)
	}
	return decode[apitypes.Run](d.e.t, r)
}

func (d *delWorld) getRun(id string) apitypes.Run {
	d.e.t.Helper()
	r := d.e.as(d.bob, "GET", "/api/v1/runs/"+id, nil)
	if r.code != 200 {
		d.e.t.Fatalf("get run: %d %s", r.code, r.body)
	}
	return decode[apitypes.Run](d.e.t, r)
}

func (d *delWorld) waitRun(t *testing.T, id string, dur time.Duration, want ...string) apitypes.Run {
	t.Helper()
	end := time.Now().Add(dur)
	var last apitypes.Run
	for time.Now().Before(end) {
		last = d.getRun(id)
		for _, w := range want {
			if string(last.State) == w {
				return last
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	b, _ := json.Marshal(last)
	t.Fatalf("run %s did not reach %v: %s", id, want, b)
	return last
}

// startWorker runs an in-process worker (polling 100 ms) until the test ends or the returned stop is called.
func (d *delWorld) startWorker(t *testing.T, instance string, mut func(*worker.Config)) (stop func()) {
	t.Helper()
	cfg := worker.Config{Simulator: task.SimulatorLab, InstanceID: instance, Concurrency: 2, Lease: 30 * time.Second, Poll: 100 * time.Millisecond, Grace: time.Second}
	if mut != nil {
		mut(&cfg)
	}
	wk, err := worker.New(wsql.New(d.wst, wsql.WithSimulator(task.SimulatorLab)), d.sg, cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = wk.Run(ctx) }()
	var once sync.Once
	stop = func() { once.Do(func() { cancel(); <-done }) }
	t.Cleanup(stop)
	return stop
}

// lossy wraps the gateway's queue so a test can lose what an agent reports, exactly as a crash or a dropped message would.
type lossy struct {
	server.Commands
	mu          sync.Mutex
	swallowAck  bool // acknowledgements are not recorded
	swallowAll  bool // events and results are not recorded and not acknowledged (as if the gateway died before the commit)
	noResultAck bool // events are recorded but the ResultAck is not sent (ResultAck lost)
	events      int

	// holdEventsUntilOffer makes ApplyEvent wait until this gateway has successfully offered a command (MarkOffered true).
	// After a gateway restart the agent's resent `started` event and the new gateway's re-offer race; the protocol allows either
	// order (a `started` first moves offered -> running and the re-offer is correctly skipped). A test that asserts the re-offer
	// fixes the order with this instead of depending on scheduling.
	holdEventsUntilOffer bool
	offeredOnce          sync.Once
	offered              chan struct{}
}

func (l *lossy) MarkOffered(ctx context.Context, agentID, instanceID string, epoch uint64, commandID string, margin time.Duration) (bool, error) {
	ok, err := l.Commands.MarkOffered(ctx, agentID, instanceID, epoch, commandID, margin)
	l.mu.Lock()
	ch := l.offered
	l.mu.Unlock()
	if ok && err == nil && ch != nil {
		l.offeredOnce.Do(func() { close(ch) })
	}
	return ok, err
}

func (l *lossy) set(f func(*lossy)) { l.mu.Lock(); f(l); l.mu.Unlock() }

func (l *lossy) ApplyAck(ctx context.Context, agentID string, a server.AckReport) error {
	l.mu.Lock()
	sw := l.swallowAck
	l.mu.Unlock()
	if sw {
		return nil
	}
	return l.Commands.ApplyAck(ctx, agentID, a)
}

func (l *lossy) ApplyEvent(ctx context.Context, agentID string, e server.EventReport) (server.EventOutcome, error) {
	l.mu.Lock()
	all, noAck, hold, ch := l.swallowAll, l.noResultAck, l.holdEventsUntilOffer, l.offered
	l.events++
	l.mu.Unlock()
	if hold && ch != nil {
		select {
		case <-ch:
		case <-ctx.Done():
			return server.EventOutcome{}, ctx.Err()
		}
	}
	if all {
		return server.EventOutcome{}, fmt.Errorf("lab: the gateway died before the commit")
	}
	out, err := l.Commands.ApplyEvent(ctx, agentID, e)
	if err == nil && noAck && e.Final != nil {
		out.Highest = 0 // committed, but the ResultAck is not sent
	}
	return out, err
}

// inProcGateway is a gateway in this process on the world's port (so a test can stop and restart it, or wrap its queue).
type inProcGateway struct {
	srv  *server.Server
	stop func()
}

func (d *delWorld) startInProcGateway(t *testing.T, instance string, wrap func(server.Commands) server.Commands) *inProcGateway {
	t.Helper()
	roots, err := agentident.ParseRootsPEM([]byte(mustRead(t, d.caFile)))
	if err != nil {
		t.Fatal(err)
	}
	checker, _ := revocation.New(d.gst, revocation.Options{})
	cert, _, err := servertls.Load(filepath.Join(d.tlsDir, "server.crt"), filepath.Join(d.tlsDir, "server.key"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var cmds server.Commands = gwsql.NewCommands(d.gst, gwsql.WithSimulator(task.SimulatorLab))
	if wrap != nil {
		cmds = wrap(cmds)
	}
	srv, err := server.New(server.Config{Roots: roots, Checker: checker, State: gwsql.New(d.gst), Commands: cmds, ServerCert: cert, InstanceID: instance,
		HeartbeatInterval: time.Second, OfflineAfter: 3 * time.Second, RecheckInterval: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	var lis net.Listener
	for i := 0; i < 50; i++ {
		if lis, err = net.Listen("tcp", "127.0.0.1:"+d.port); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(lis) }()
	g := &inProcGateway{srv: srv}
	var once sync.Once
	g.stop = func() { once.Do(func() { srv.Shutdown(2 * time.Second); <-done }) }
	t.Cleanup(g.stop)
	return g
}

// su is ONE owner connection for the assertions of a test (superConn opens a new one per call, which a polling loop would
// leak until the cluster refuses connections).
func (d *delWorld) su() *pgx.Conn {
	d.suOnce.Do(func() { d.suConn = d.e.c.superConn(d.e.t, d.e.db) })
	return d.suConn
}

// q reads one value with the owner connection (assertions only).
func (d *delWorld) q(sql string, args ...any) string {
	d.e.t.Helper()
	d.suMu.Lock()
	defer d.suMu.Unlock()
	var v *string
	if err := d.su().QueryRow(context.Background(), sql, args...).Scan(&v); err != nil {
		d.e.t.Fatalf("query %q: %s", sql, describe(err))
	}
	if v == nil {
		return ""
	}
	return *v
}

func (d *delWorld) count(sql string, args ...any) int {
	d.e.t.Helper()
	d.suMu.Lock()
	defer d.suMu.Unlock()
	var n int
	if err := d.su().QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		d.e.t.Fatalf("query %q: %s", sql, describe(err))
	}
	return n
}

func (d *delWorld) exec(sql string, args ...any) {
	d.e.t.Helper()
	d.suMu.Lock()
	defer d.suMu.Unlock()
	if _, err := d.su().Exec(context.Background(), sql, args...); err != nil {
		d.e.t.Fatalf("exec %q: %s", sql, describe(err))
	}
}

func (d *delWorld) eventually(t *testing.T, dur time.Duration, what string, f func() bool) {
	t.Helper()
	end := time.Now().Add(dur)
	for time.Now().Before(end) {
		if f() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

// cmdStatus is the status of the n-th (1-based) step's command of a run's first host run.
func (d *delWorld) cmdStatus(runID string, step int) string {
	return d.q(`SELECT COALESCE((SELECT c.status FROM sakuraops.commands c JOIN sakuraops.step_runs s ON s.id = c.step_run_id
		JOIN sakuraops.host_runs h ON h.id = s.host_run_id WHERE h.run_id = $1 AND s.step_index = $2), '-')`, runID, step-1)
}

// patchAgentConfig rewrites the agent.json (tests: an allow-list that refuses everything).
func patchAgentConfig(t *testing.T, cfg string, f func(map[string]any)) {
	t.Helper()
	b, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	f(m)
	out, _ := json.Marshal(m)
	if err := os.WriteFile(cfg, out, 0o600); err != nil {
		t.Fatal(err)
	}
}
