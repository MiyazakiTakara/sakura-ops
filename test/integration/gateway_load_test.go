//go:build integration

package integration

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/MiyazakiTakara/sakura-ops/db/migrations"
	pb "github.com/MiyazakiTakara/sakura-ops/internal/agentproto/agentv1"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/revocation"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/server"
	gwsql "github.com/MiyazakiTakara/sakura-ops/internal/gateway/sqlstore"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/testpki"
)

// Lab measurement of the gateway's revocation recheck (owner decision 2026-11-30, ADR 0003, docs/dev/gateway.md "Revocation recheck:
// measurement"). N real gRPC/mTLS streams on loopback through the REAL gateway server and the REAL sqlstore and revocation checker against a
// real local PostgreSQL; counting wrappers around the two database seams give queries/s and the lookup latency distribution; a
// sample of the agents is revoked in one transaction and the time until each stream is closed is recorded.
//
// OPT-IN: SAKURAOPS_GATEWAY_LOAD=1 (or `make gateway-load`). It runs for minutes and its numbers are a lab measurement on whatever
// machine runs it, not a production SLA, so it is not part of `make test-integration`. Tracking: issue #28 (decision comment 2026-11-30).
// SAKURAOPS_GATEWAY_LOAD_WINDOW (default 60s) is the steady-state window; SAKURAOPS_GATEWAY_LOAD_N (default "200,500") the fleet sizes;
// SAKURAOPS_GATEWAY_LOAD_RECHECKS (default "15s,5s") the recheck intervals.

type countingChecker struct {
	inner server.Checker
	n     atomic.Int64
	mu    sync.Mutex
	lat   []time.Duration
}

func (c *countingChecker) Lookup(ctx context.Context, issuer, serial, agent string) (revocation.Result, error) {
	t := time.Now()
	r, err := c.inner.Lookup(ctx, issuer, serial, agent)
	d := time.Since(t)
	c.n.Add(1)
	c.mu.Lock()
	c.lat = append(c.lat, d)
	c.mu.Unlock()
	return r, err
}

func (c *countingChecker) reset() {
	c.mu.Lock()
	c.lat = nil
	c.mu.Unlock()
	c.n.Store(0)
}

type countingState struct {
	server.State
	checks, heartbeats, opens atomic.Int64
}

func (s *countingState) Check(ctx context.Context, a string, e uint64, i string) (bool, error) {
	s.checks.Add(1)
	return s.State.Check(ctx, a, e, i)
}
func (s *countingState) Heartbeat(ctx context.Context, a string, e uint64, i string) (bool, error) {
	s.heartbeats.Add(1)
	return s.State.Heartbeat(ctx, a, e, i)
}
func (s *countingState) Open(ctx context.Context, p server.OpenParams) (server.OpenResult, error) {
	s.opens.Add(1)
	return s.State.Open(ctx, p)
}

func pct(d []time.Duration, p float64) time.Duration {
	if len(d) == 0 {
		return 0
	}
	s := slices.Clone(d)
	slices.Sort(s)
	i := int(float64(len(s)-1) * p)
	return s[i]
}

func loadUUID(t testing.TB) string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// fleet is n certified lab agents (rows in the registry) and the CA that signed them.
type fleet struct {
	ca     *testpki.CA
	agents []*testpki.Agent
}

// seedFleet inserts n hosts, identities and certificates directly (superuser; the issuer process is not under test here).
func seedFleet(t testing.TB, c *cluster, db string, n int) *fleet {
	t.Helper()
	ca := testpki.NewCA(t)
	f := &fleet{ca: ca}
	conn := c.superConn(t, db)
	ctx := context.Background()
	b := &pgx.Batch{}
	for i := 0; i < n; i++ {
		a := ca.Issue(t, loadUUID(t), loadUUID(t), time.Now().Add(-time.Minute), time.Now().Add(24*time.Hour))
		f.agents = append(f.agents, a)
		alias := fmt.Sprintf("load-%d", i)
		b.Queue(`INSERT INTO sakuraops.hosts (id, alias, alias_norm, env, state) VALUES ($1, $2, $2, 'lab', 'active')`, a.HostID, alias)
		b.Queue(`INSERT INTO sakuraops.agent_identities (id, host_id) VALUES ($1, $2)`, a.AgentID, a.HostID)
		b.Queue(`INSERT INTO sakuraops.agent_certificates (issuer_key_id, serial, agent_id, host_id, key_fingerprint, not_before, not_after, cert_der)
		         VALUES ($1, $2, $3, $4, $5, now() - interval '1 minute', now() + interval '1 day', $6)`,
			a.Issuer, a.Serial, a.AgentID, a.HostID, a.Fingerprint(), a.Cert.Raw)
	}
	res := conn.SendBatch(ctx, b)
	for i := 0; i < n*3; i++ {
		if _, err := res.Exec(); err != nil {
			t.Fatalf("seed: %v", describe(err))
		}
	}
	if err := res.Close(); err != nil {
		t.Fatal(err)
	}
	return f
}

type loadClient struct {
	cc     *grpc.ClientConn
	st     pb.AgentHub_ConnectClient
	cancel context.CancelFunc
	closed atomic.Int64 // unix nanos when Recv failed
	epoch  uint64
}

func ver1() *pb.ProtocolVersion { return &pb.ProtocolVersion{Major: 1, Minor: 1} }

func (f *fleet) connect(t testing.TB, i int, addr string, pool *x509.CertPool) (*loadClient, error) {
	a := f.agents[i]
	tc := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: srvName, NextProtos: []string{"h2"}, Certificates: []tls.Certificate{a.TLS()}}
	cc, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(tc)))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	st, err := pb.NewAgentHubClient(cc).Connect(ctx)
	if err != nil {
		cancel()
		_ = cc.Close()
		return nil, err
	}
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	if err := st.Send(&pb.AgentMessage{Version: ver1(), Body: &pb.AgentMessage_Hello{Hello: &pb.Hello{AgentId: a.AgentID, HostId: a.HostID, AgentVersion: "load",
		BootId: "boot-" + strconv.Itoa(i), ConnectionNonce: nonce}}}); err != nil {
		cancel()
		_ = cc.Close()
		return nil, err
	}
	m, err := st.Recv()
	if err != nil || m.GetServerHello() == nil || m.GetServerHello().Status != pb.ServerHello_STATUS_OK {
		cancel()
		_ = cc.Close()
		return nil, fmt.Errorf("hello %d: %v %v", i, m, err)
	}
	return &loadClient{cc: cc, st: st, cancel: cancel, epoch: m.GetServerHello().ConnectionEpoch}, nil
}

// run reads until the stream ends and answers probes; it heartbeats every 30 s (jittered like a real agent).
func (lc *loadClient) run(boot string) {
	go func() {
		seq := uint64(0)
		for {
			time.Sleep(time.Duration(24+time.Now().UnixNano()%12) * time.Second)
			if lc.closed.Load() != 0 {
				return
			}
			seq++
			if lc.st.Send(&pb.AgentMessage{Version: ver1(), Body: &pb.AgentMessage_Heartbeat{Heartbeat: &pb.Heartbeat{Epoch: lc.epoch, Seq: seq, BootId: boot}}}) != nil {
				return
			}
		}
	}()
	go func() {
		for {
			if _, err := lc.st.Recv(); err != nil {
				lc.closed.CompareAndSwap(0, time.Now().UnixNano())
				return
			}
		}
	}()
}

const srvName = "gateway.lab.test"

func cpuTime() time.Duration {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

func envDur(k string, def time.Duration) time.Duration {
	if v := os.Getenv(k); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

func xacts(t testing.TB, conn *pgx.Conn, db string) int64 {
	var n int64
	if err := conn.QueryRow(context.Background(), `SELECT xact_commit + xact_rollback FROM pg_stat_database WHERE datname = $1`, db).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

type gwRun struct {
	srv   *server.Server
	chk   *countingChecker
	state *countingState
	addr  string
	pool  *x509.CertPool
}

func startLoadGateway(t *testing.T, c *cluster, db string, f *fleet, recheck, lookupTimeout time.Duration) *gwRun {
	t.Helper()
	st := openGateway(t, c, db)
	chk, err := revocation.New(st, revocation.Options{})
	if err != nil {
		t.Fatal(err)
	}
	cc := &countingChecker{inner: chk}
	state := &countingState{State: gwsql.New(st)}
	ssl := testpki.NewServer(t, srvName, net.ParseIP("127.0.0.1"))
	cfg := server.Config{Roots: f.ca.Roots(t), Checker: cc, State: state, ServerCert: ssl.Cert, InstanceID: "gw-load", RecheckInterval: recheck, MaxStreams: 4096}
	if lookupTimeout > 0 {
		cfg.LookupTimeout = lookupTimeout
	}
	srv, err := server.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(lis) }()
	t.Cleanup(func() { srv.Shutdown(3 * time.Second); <-done })
	return &gwRun{srv: srv, chk: cc, state: state, addr: lis.Addr().String(), pool: ssl.Pool}
}

// connectAll opens the streams with bounded concurrency (the handshake lookups are limited to 64 in flight).
func (g *gwRun) connectAll(t *testing.T, f *fleet, n int) []*loadClient {
	t.Helper()
	cs := make([]*loadClient, n)
	sem := make(chan struct{}, 32)
	var wg sync.WaitGroup
	var firstErr atomic.Value
	for i := 0; i < n; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			lc, err := f.connect(t, i, g.addr, g.pool)
			if err != nil {
				firstErr.Store(err)
				return
			}
			lc.run("boot-" + strconv.Itoa(i))
			cs[i] = lc
		}(i)
	}
	wg.Wait()
	if e := firstErr.Load(); e != nil {
		t.Fatalf("connecting %d streams: %v", n, e)
	}
	t.Cleanup(func() {
		for _, lc := range cs {
			if lc != nil {
				lc.cancel()
				_ = lc.cc.Close()
			}
		}
	})
	return cs
}

func TestGatewayRecheckLoad(t *testing.T) {
	// Opt-in lab measurement, see the comment at the top of this file (tracking: issue #28). Not a pass/fail performance gate except
	// for the sanity checks below (every revoked stream closes within the recheck bound).
	if os.Getenv("SAKURAOPS_GATEWAY_LOAD") != "1" {
		t.Skip("opt-in lab measurement: set SAKURAOPS_GATEWAY_LOAD=1 or run `make gateway-load`")
	}
	window := envDur("SAKURAOPS_GATEWAY_LOAD_WINDOW", 60*time.Second)
	sizes := []int{200, 500}
	if v := os.Getenv("SAKURAOPS_GATEWAY_LOAD_N"); v != "" {
		sizes = nil
		for _, f := range splitComma(v) {
			n, err := strconv.Atoi(f)
			if err != nil || n < 1 || n > 4000 {
				t.Fatalf("SAKURAOPS_GATEWAY_LOAD_N: %q", f)
			}
			sizes = append(sizes, n)
		}
	}
	rechecks := []time.Duration{15 * time.Second, 5 * time.Second}
	if v := os.Getenv("SAKURAOPS_GATEWAY_LOAD_RECHECKS"); v != "" {
		rechecks = nil
		for _, f := range splitComma(v) {
			d, err := time.ParseDuration(f)
			if err != nil {
				t.Fatalf("SAKURAOPS_GATEWAY_LOAD_RECHECKS: %q", f)
			}
			rechecks = append(rechecks, d)
		}
	}
	for _, n := range sizes {
		for _, rc := range rechecks {
			t.Run(fmt.Sprintf("n=%d/recheck=%s", n, rc), func(t *testing.T) {
				c := sharedPG
				db := c.newDB(t)
				if _, err := newRunner(t, c, db, migrations.FS()).Up(context.Background()); err != nil {
					t.Fatal(err)
				}
				f := seedFleet(t, c, db, n)
				g := startLoadGateway(t, c, db, f, rc, 0)
				cs := g.connectAll(t, f, n)
				time.Sleep(2 * rc) // settle: every stream has been rechecked at least once
				super := c.superConn(t, db)

				g.chk.reset()
				ch0, hb0 := g.state.checks.Load(), g.state.heartbeats.Load()
				x0, cpu0, t0 := xacts(t, super, db), cpuTime(), time.Now()
				time.Sleep(window)
				el := time.Since(t0).Seconds()
				x1, cpu1 := xacts(t, super, db), cpuTime()
				g.chk.mu.Lock()
				lat := slices.Clone(g.chk.lat)
				g.chk.mu.Unlock()
				lookups, checks, hbs := int64(len(lat)), g.state.checks.Load()-ch0, g.state.heartbeats.Load()-hb0
				stmts := lookups + checks + hbs

				// Revoke a sample in ONE transaction and time every stream's close.
				sample := min(50, n)
				ids := make([]string, 0, sample)
				for i := 0; i < sample; i++ {
					ids = append(ids, f.agents[i*n/sample].AgentID)
				}
				if _, err := super.Exec(context.Background(), `UPDATE sakuraops.agent_identities SET state = 'revoked', revoked_at = now(), revoked_reason = 'other' WHERE id = ANY($1::uuid[])`, ids); err != nil {
					t.Fatal(describe(err))
				}
				tRev := time.Now()
				var lats []time.Duration
				for _, id := range ids {
					for i, a := range f.agents {
						if a.AgentID != id {
							continue
						}
						deadline := time.Now().Add(rc + 10*time.Second)
						for cs[i].closed.Load() == 0 && time.Now().Before(deadline) {
							time.Sleep(5 * time.Millisecond)
						}
						if cs[i].closed.Load() == 0 {
							t.Errorf("stream %d was not closed %s after the revocation (recheck %s)", i, time.Since(tRev), rc)
							continue
						}
						lats = append(lats, max(0, time.Duration(cs[i].closed.Load()-tRev.UnixNano())))
					}
				}
				if got := g.srv.ActiveStreams(); got < n-sample-2 || got > n-sample+2 {
					t.Errorf("active streams after the revocation: %d, want about %d", got, n-sample)
				}
				for _, l := range lats {
					if l > rc+2*time.Second {
						t.Errorf("a stream outlived the revocation by %s with recheck %s", l, rc)
					}
				}
				t.Logf("LOAD n=%d recheck=%s window=%s | gateway statements/s: %.1f (lookup %.1f, fence-check %.1f, heartbeat-write %.1f) | pg xacts/s: %.1f | "+
					"lookup latency p50/p95/p99/max: %s/%s/%s/%s | process CPU (gateway + %d in-process clients): %.1f%% of one core | revoke->closed p50/p95/max: %s/%s/%s (%d streams)",
					n, rc, window, float64(stmts)/el, float64(lookups)/el, float64(checks)/el, float64(hbs)/el, float64(x1-x0)/el,
					pct(lat, 0.5).Round(10*time.Microsecond), pct(lat, 0.95).Round(10*time.Microsecond), pct(lat, 0.99).Round(10*time.Microsecond), pct(lat, 1).Round(10*time.Microsecond),
					n, 100*(cpu1-cpu0).Seconds()/el, pct(lats, 0.5).Round(time.Millisecond), pct(lats, 0.95).Round(time.Millisecond), pct(lats, 1).Round(time.Millisecond), len(lats))
			})
		}
	}
}

func splitComma(s string) []string {
	var out []string
	cur := ""
	for _, r := range s {
		if r == ',' {
			out = append(out, cur)
			cur = ""
			continue
		}
		cur += string(r)
	}
	return append(out, cur)
}

// DB outage at the 5 s recheck: every open stream is closed within the bound and nothing is accepted meanwhile (fail closed), and
// service resumes when the database is back. The outage is real: connections to this test database are refused and the gateway's backends terminated.
func TestGatewayDBOutageFailsClosedAtFiveSeconds(t *testing.T) {
	c := sharedPG
	db := c.newDB(t)
	if _, err := newRunner(t, c, db, migrations.FS()).Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	const n = 20
	f := seedFleet(t, c, db, n+1)
	const recheck = 5 * time.Second
	g := startLoadGateway(t, c, db, f, recheck, 2*time.Second)
	cs := g.connectAll(t, f, n)
	time.Sleep(time.Second)
	super := c.superConn(t, "postgres")
	ctx := context.Background()
	if _, err := super.Exec(ctx, `ALTER DATABASE `+db+` ALLOW_CONNECTIONS false`); err != nil {
		t.Fatal(describe(err))
	}
	t.Cleanup(func() { _, _ = c.superConn(t, "postgres").Exec(ctx, `ALTER DATABASE `+db+` ALLOW_CONNECTIONS true`) })
	if _, err := super.Exec(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND usename = 'sakuraops_gateway'`, db); err != nil {
		t.Fatal(describe(err))
	}
	t0 := time.Now()
	accepted0 := g.srv.Stats().Accepted.Load()
	// While the database is down, a new connection is refused (the handshake lookup fails: deny).
	if _, err := f.connect(t, n, g.addr, g.pool); err == nil {
		t.Fatal("a stream was accepted while the registry was down")
	}
	bound := recheck + 2*time.Second + time.Second // one recheck period (jitter only shortens it) + the lookup timeout + scheduling
	for i, lc := range cs {
		for lc.closed.Load() == 0 && time.Since(t0) < bound+5*time.Second {
			time.Sleep(10 * time.Millisecond)
		}
		if lc.closed.Load() == 0 {
			t.Fatalf("stream %d still open %s after the outage began", i, time.Since(t0))
		}
		if d := time.Duration(lc.closed.Load() - t0.UnixNano()); d > bound {
			t.Errorf("stream %d closed %s after the outage began, bound %s", i, d, bound)
		}
	}
	if g.srv.Stats().Accepted.Load() != accepted0 {
		t.Fatal("a Hello was accepted during the outage")
	}
	t.Logf("DB outage with recheck %s: all %d streams closed within %s (bound %s), no accept during the outage", recheck, n, time.Since(t0).Round(10*time.Millisecond), bound)
	// Recovery: the registry is back, a new stream is accepted again.
	if _, err := c.superConn(t, "postgres").Exec(ctx, `ALTER DATABASE `+db+` ALLOW_CONNECTIONS true`); err != nil {
		t.Fatal(describe(err))
	}
	var lc *loadClient
	var err error
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
		if lc, err = f.connect(t, n, g.addr, g.pool); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatalf("no recovery after the database came back: %v", err)
	}
	lc.cancel()
	_ = lc.cc.Close()
}
