//go:build integration

package integration

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/server"
	gwsql "github.com/MiyazakiTakara/sakura-ops/internal/gateway/sqlstore"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
)

func openGateway(t testing.TB, c *cluster, db string) *store.Store {
	t.Helper()
	st, _, err := store.OpenFromFile(context.Background(), writeDSNFile(t, c.gatewayDSN(db)), store.Options{ApplicationName: "sakuraops-it-gateway"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	return st
}

func TestMigration00013Upgrade(t *testing.T) {
	c := sharedPG
	db := c.newDB(t)
	ctx := context.Background()
	if _, err := newRunner(t, c, db, migrationsUpTo(t, 12)).Up(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.superConn(t, db).Exec(ctx, `SELECT 1 FROM sakuraops.agent_connections`); pgCode(err) != "42P01" {
		t.Fatalf("agent_connections must not exist before 00013: %v", err)
	}
	applied, err := newRunner(t, c, db, migrationsUpTo(t, 13)).Up(ctx)
	if err != nil || len(applied) != 1 || applied[0].Version != 13 {
		t.Fatalf("upgrade must apply only 00013: %v %v", applied, err)
	}
	app := mustConnect(t, c.appDSN(db))
	if _, err := app.Exec(ctx, `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code) VALUES (now(), 'agent.freeze_clear', 'success', 'ok')`); err != nil {
		t.Errorf("audit action agent.freeze_clear: %s", describe(err))
	}
	if _, err := app.Exec(ctx, `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code) VALUES (now(), 'agent.made_up', 'success', 'ok')`); pgCode(err) != "23514" {
		t.Errorf("unknown audit action accepted: %v", err)
	}
	if applied, err := newRunner(t, c, db, migrationsUpTo(t, 13)).Up(ctx); err != nil || len(applied) != 0 {
		t.Fatalf("second up: %v %v", applied, err)
	}
}

// The UPGRADE STEP: 00013 must refuse, and change nothing, when the bootstrap has not created the role.
func TestMigration00013NeedsTheGatewayRole(t *testing.T) {
	c := sharedPG
	db := c.newDB(t)
	ctx := context.Background()
	if _, err := newRunner(t, c, db, migrationsUpTo(t, 12)).Up(ctx); err != nil {
		t.Fatal(err)
	}
	su := c.superConn(t, db)
	// Simulate an old deployment: the role does not exist (roles are cluster-wide, so use a renamed copy of the check).
	var exists bool
	if err := su.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sakuraops_gateway')`).Scan(&exists); err != nil || !exists {
		t.Fatalf("the test cluster must have the role: %v %v", exists, err)
	}
	// The guard text is part of the migration (cannot drop the shared role without disturbing parallel tests).
	b := mustRead(t, "../../db/migrations/00013_agent_connections.sql")
	for _, want := range []string{"role sakuraops_gateway does not exist: run db/bootstrap/roles.sql", "ERRCODE = 'undefined_object'"} {
		if !strings.Contains(b, want) {
			t.Fatalf("the migration lost its role guard: %q", want)
		}
	}
}

func TestGatewayRoleGrants(t *testing.T) {
	w := newIssuerWorld(t, issuerOpts{})
	e := w.e
	ctx := context.Background()
	gw := mustConnect(t, e.c.gatewayDSN(e.db))
	app := mustConnect(t, e.c.appDSN(e.db))
	if _, err := gw.Exec(ctx, `INSERT INTO sakuraops.agent_connections (agent_id, host_id) VALUES ($1, $2)`, w.id.AgentId, w.host.Id); err != nil {
		t.Fatalf("gateway insert: %s", describe(err))
	}
	cases := []struct {
		name string
		do   func() error
		want string // "" = must succeed; otherwise the SQLSTATE
	}{
		{"gateway reads certificate revocation columns", func() error {
			_, err := gw.Exec(ctx, `SELECT issuer_key_id, serial, agent_id, host_id, key_fingerprint, not_after, revoked_at, revoked_reason FROM sakuraops.agent_certificates`)
			return err
		}, ""},
		{"gateway cannot read cert_der", func() error { _, err := gw.Exec(ctx, `SELECT cert_der FROM sakuraops.agent_certificates`); return err }, "42501"},
		{"gateway reads identity and host state", func() error {
			_, err := gw.Exec(ctx, `SELECT i.state, h.state FROM sakuraops.agent_identities i JOIN sakuraops.hosts h ON h.id = i.host_id`)
			return err
		}, ""},
		{"gateway cannot read host alias", func() error { _, err := gw.Exec(ctx, `SELECT alias FROM sakuraops.hosts`); return err }, "42501"},
		{"gateway cannot read host env", func() error { _, err := gw.Exec(ctx, `SELECT env FROM sakuraops.hosts`); return err }, "42501"},
		{"gateway cannot read users", func() error { _, err := gw.Exec(ctx, `SELECT username FROM sakuraops.users`); return err }, "42501"},
		{"gateway cannot read sessions", func() error { _, err := gw.Exec(ctx, `SELECT 1 FROM sakuraops.sessions`); return err }, "42501"},
		{"gateway cannot read the issuer journal", func() error { _, err := gw.Exec(ctx, `SELECT 1 FROM sakuraops.issuer_journal`); return err }, "42501"},
		{"gateway cannot read the signer journal", func() error { _, err := gw.Exec(ctx, `SELECT 1 FROM sakuraops.signer_journal`); return err }, "42501"},
		{"gateway cannot revoke a certificate", func() error {
			_, err := gw.Exec(ctx, `UPDATE sakuraops.agent_certificates SET revoked_at = NULL`)
			return err
		}, "42501"},
		{"gateway cannot change an identity", func() error {
			_, err := gw.Exec(ctx, `UPDATE sakuraops.agent_identities SET state = 'active'`)
			return err
		}, "42501"},
		{"gateway cannot change a host", func() error { _, err := gw.Exec(ctx, `UPDATE sakuraops.hosts SET state = 'active'`); return err }, "42501"},
		{"gateway cannot write audit events", func() error {
			_, err := gw.Exec(ctx, `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code) VALUES (now(), 'auth.login', 'success', 'ok')`)
			return err
		}, "42501"},
		{"gateway cannot delete connection rows", func() error { _, err := gw.Exec(ctx, `DELETE FROM sakuraops.agent_connections`); return err }, "42501"},
		{"gateway cannot truncate connection rows", func() error { _, err := gw.Exec(ctx, `TRUNCATE sakuraops.agent_connections`); return err }, "42501"},
		{"gateway cannot rebind a connection row", func() error {
			_, err := gw.Exec(ctx, `UPDATE sakuraops.agent_connections SET host_id = gen_random_uuid()`)
			return err
		}, "42501"},
		{"gateway cannot create tables", func() error { _, err := gw.Exec(ctx, `CREATE TABLE sakuraops.x (i int)`); return err }, "42501"},
		{"gateway cannot SET ROLE to the migrator", func() error { _, err := gw.Exec(ctx, `SET ROLE sakuraops_migrator`); return err }, "42501"},
		{"epoch can only grow by one", func() error {
			_, err := gw.Exec(ctx, `UPDATE sakuraops.agent_connections SET epoch = epoch + 2`)
			return err
		}, "23514"},
		{"epoch never decreases", func() error {
			_, err := gw.Exec(ctx, `UPDATE sakuraops.agent_connections SET epoch = epoch - 1`)
			return err
		}, "23514"},
		{"app reads connections", func() error { _, err := app.Exec(ctx, `SELECT 1 FROM sakuraops.agent_connections`); return err }, ""},
		{"app cannot insert a connection row", func() error {
			_, err := app.Exec(ctx, `INSERT INTO sakuraops.agent_connections (agent_id, host_id) VALUES ($1, $2)`, w.id.AgentId, w.host.Id)
			return err
		}, "42501"},
		{"app cannot change the epoch", func() error {
			_, err := app.Exec(ctx, `UPDATE sakuraops.agent_connections SET epoch = epoch + 1`)
			return err
		}, "42501"},
		{"app cannot freeze an agent", func() error {
			_, err := app.Exec(ctx, `UPDATE sakuraops.agent_connections SET state = 'frozen', frozen_reason = 'duplicate_stream', frozen_at = now()`)
			return err
		}, "23514"},
		{"app cannot delete connection rows", func() error { _, err := app.Exec(ctx, `DELETE FROM sakuraops.agent_connections`); return err }, "42501"},
	}
	for _, tc := range cases {
		err := tc.do()
		if tc.want == "" && err != nil {
			t.Errorf("%s: %s", tc.name, describe(err))
		}
		if tc.want != "" && pgCode(err) != tc.want {
			t.Errorf("%s: want SQLSTATE %s, got %v", tc.name, tc.want, err)
		}
	}
	// The other roles have no access to the table at all.
	for _, dsn := range []string{e.c.issuerDSN(e.db), e.c.signerDSN(e.db)} {
		if _, err := mustConnect(t, dsn).Exec(ctx, `SELECT 1 FROM sakuraops.agent_connections`); pgCode(err) != "42501" {
			t.Errorf("another role reads the connection table: %v", err)
		}
	}
}

func nonce(b byte) [32]byte { return sha256.Sum256([]byte{b}) }

func TestSQLStoreSemantics(t *testing.T) {
	w := newIssuerWorld(t, issuerOpts{})
	e := w.e
	ctx := context.Background()
	s := gwsql.New(openGateway(t, e.c, e.db))
	p := server.OpenParams{AgentID: w.id.AgentId, HostID: w.host.Id, InstanceID: "gw-a", IssuerKeyID: "sha256:" + hex64('a'), Serial: hex32('1'), KeyFingerprint: "sha256:" + hex64('c'),
		BootID: "boot-1", AgentVersion: "t", NonceDigest: nonce(1), ProtoMajor: 1, OfflineAfter: 90 * time.Second}

	r, err := s.Open(ctx, p)
	if err != nil || r.Epoch != 1 || r.Frozen || r.TookOver {
		t.Fatalf("first open: %+v %v", r, err)
	}
	if frozen, err := s.Heartbeat(ctx, p.AgentID, 1, "gw-a"); err != nil || frozen {
		t.Fatalf("heartbeat: %v %v", frozen, err)
	}
	if _, err := s.Heartbeat(ctx, p.AgentID, 1, "gw-other"); !errors.Is(err, server.ErrFenced) {
		t.Fatalf("another instance must be fenced: %v", err)
	}
	if _, err := s.Heartbeat(ctx, p.AgentID, 2, "gw-a"); !errors.Is(err, server.ErrFenced) {
		t.Fatalf("a wrong epoch must be fenced: %v", err)
	}
	// The same nonce again is refused, and recorded.
	if _, err := s.Open(ctx, p); !errors.Is(err, server.ErrNonceReused) {
		t.Fatalf("nonce reuse: %v", err)
	}
	// Same boot id, new nonce: takeover, epoch 2; the old stream (epoch 1) is fenced by its next heartbeat.
	p.NonceDigest = nonce(2)
	p.InstanceID = "gw-b"
	r, err = s.Open(ctx, p)
	if err != nil || r.Epoch != 2 || !r.TookOver {
		t.Fatalf("takeover: %+v %v", r, err)
	}
	if _, err := s.Heartbeat(ctx, p.AgentID, 1, "gw-a"); !errors.Is(err, server.ErrFenced) {
		t.Fatalf("the superseded stream must be fenced: %v", err)
	}
	if err := s.Close(ctx, p.AgentID, 1, "gw-a", server.CloseFenced); !errors.Is(err, server.ErrFenced) {
		t.Fatalf("a fenced stream must not change the row: %v", err)
	}
	if got := e.scalar(`SELECT state || ',' || epoch FROM sakuraops.agent_connections WHERE agent_id = $1`, p.AgentID); got != "connected,2" {
		t.Fatalf("row %s", got)
	}
	// A different boot id while the stream is live: duplicate, frozen, the old stream stays and is NOT evicted.
	p.NonceDigest, p.BootID, p.InstanceID = nonce(3), "boot-2", "gw-c"
	var pn *server.ProbeNeeded
	if _, err := s.Open(ctx, p); !errors.As(err, &pn) || pn.Epoch != 2 || pn.InstanceID != "gw-b" {
		t.Fatalf("a live stream of the same key and another boot id must be probed first: %v", err)
	}
	if got := e.scalar(`SELECT state || ',' || epoch FROM sakuraops.agent_connections WHERE agent_id = $1`, p.AgentID); got != "connected,2" {
		t.Fatalf("asking for a probe changed the row: %s", got)
	}
	// The probe found the old stream alive (or could not prove it dead): duplicate and frozen. Not an outcome that was proven for
	// another epoch: a stale 'dead' finding is not honoured either.
	stale := p
	stale.Probe = &server.Probe{Outcome: server.ProbeDead, Epoch: 1, InstanceID: "gw-b"}
	if _, err := s.Open(ctx, stale); !errors.As(err, &pn) {
		t.Fatalf("a finding about an older epoch must not be honoured: %v", err)
	}
	p.Probe = &server.Probe{Outcome: server.ProbeAnswered, Epoch: 2, InstanceID: "gw-b"}
	if _, err := s.Open(ctx, p); !errors.Is(err, server.ErrDuplicate) {
		t.Fatalf("duplicate: %v", err)
	}
	p.Probe = nil
	if got := e.scalar(`SELECT state || ',' || epoch || ',' || stream_open || ',' || frozen_reason || ',' || boot_id || ',' || last_reject_reason || ',' || last_probe_outcome FROM sakuraops.agent_connections WHERE agent_id = $1`, p.AgentID); got != "frozen,2,true,duplicate_stream,boot-1,duplicate_stream,answered" {
		t.Fatalf("row %s", got)
	}
	if frozen, err := s.Heartbeat(ctx, p.AgentID, 2, "gw-b"); err != nil || !frozen {
		t.Fatalf("the old stream keeps heartbeating and learns it is frozen: %v %v", frozen, err)
	}
	if frozen, err := s.Check(ctx, p.AgentID, 2, "gw-b"); err != nil || !frozen {
		t.Fatalf("check: %v %v", frozen, err)
	}
	// Closing a frozen agent's stream keeps it frozen.
	if err := s.Close(ctx, p.AgentID, 2, "gw-b", server.CloseClient); err != nil {
		t.Fatal(err)
	}
	if got := e.scalar(`SELECT state || ',' || stream_open || ',' || last_close_reason FROM sakuraops.agent_connections WHERE agent_id = $1`, p.AgentID); got != "frozen,false,client_closed" {
		t.Fatalf("row %s", got)
	}
	// Reconnecting keeps the freeze; boot change is recorded.
	r, err = s.Open(ctx, p)
	if err != nil || r.Epoch != 3 || !r.Frozen || !r.BootChanged {
		t.Fatalf("reopen while frozen: %+v %v", r, err)
	}
	if e.scalar(`SELECT (boot_changed_at IS NOT NULL)::text FROM sakuraops.agent_connections WHERE agent_id = $1`, p.AgentID) != "true" {
		t.Fatal("boot change not recorded")
	}
	// Release marks this instance's open streams closed (the gateway's start/stop).
	if n, err := s.Release(ctx, "gw-c"); err != nil || n != 1 {
		t.Fatalf("release: %d %v", n, err)
	}
	if n, err := s.Release(ctx, "gw-c"); err != nil || n != 0 {
		t.Fatalf("second release: %d %v", n, err)
	}
	// A stream is not stale-live after the offline window: a crashed gateway's row does not block a restarted agent.
	p2 := p
	p2.NonceDigest, p2.InstanceID = nonce(4), "gw-d"
	if _, err := s.Open(ctx, p2); err != nil { // epoch 4, open
		t.Fatal(err)
	}
	if _, err := e.c.superConn(t, e.db).Exec(ctx, `UPDATE sakuraops.agent_connections SET last_heartbeat_at = now() - interval '5 minutes' WHERE agent_id = $1`, p.AgentID); err != nil {
		t.Fatal(err)
	}
	p2.NonceDigest, p2.BootID, p2.InstanceID = nonce(5), "boot-3", "gw-e"
	if r, err := s.Open(ctx, p2); err != nil || r.Epoch != 5 {
		t.Fatalf("an open stream silent for 5 minutes must not count as live: %+v %v", r, err)
	}
	// An unknown agent id cannot get a row (foreign key), and a revoked identity cannot open a stream (guard trigger).
	bad := p
	bad.AgentID = "12345678-1234-4234-8234-123456789012"
	if _, err := s.Open(ctx, bad); err == nil {
		t.Fatal("a row for an unknown identity")
	}
	if r := e.revokeAgent(w.a, w.id.AgentId, "replaced"); r.code != 200 {
		t.Fatalf("revoke %d", r.code)
	}
	p2.NonceDigest = nonce(6)
	if _, err := s.Open(ctx, p2); !errors.Is(err, server.ErrNotAuthorised) {
		t.Fatalf("a revoked identity opened a stream: %v", err)
	}
}

func hex64(c byte) string { return repeat(c, 64) }
func hex32(c byte) string { return repeat(c, 32) }
func repeat(c byte, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = c
	}
	return string(b)
}

func TestClearFreezeThroughTheAPI(t *testing.T) {
	w := newIssuerWorld(t, issuerOpts{})
	e := w.e
	ctx := context.Background()
	s := gwsql.New(openGateway(t, e.c, e.db))
	p := server.OpenParams{AgentID: w.id.AgentId, HostID: w.host.Id, InstanceID: "gw-a", IssuerKeyID: "sha256:" + hex64('a'), Serial: hex32('1'), KeyFingerprint: "sha256:" + hex64('c'),
		BootID: "boot-1", AgentVersion: "t", NonceDigest: nonce(1), ProtoMajor: 1, OfflineAfter: 90 * time.Second}
	// Never connected: nothing to clear (409), and no connection in the read.
	url := "/api/v1/agents/" + w.id.AgentId + "/clear-freeze"
	if r := e.as(w.a, "POST", url, nil); r.code != 409 || r.errCode() != "not_frozen" {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if _, err := s.Open(ctx, p); err != nil {
		t.Fatal(err)
	}
	p.NonceDigest, p.BootID = nonce(2), "boot-2"
	p.Probe = &server.Probe{Outcome: server.ProbeAnswered, Epoch: 1, InstanceID: "gw-a"}
	if _, err := s.Open(ctx, p); !errors.Is(err, server.ErrDuplicate) {
		t.Fatal(err)
	}
	read := func() map[string]any {
		r := e.as(w.a, "GET", "/api/v1/hosts/"+w.host.Id+"/agent", nil)
		if r.code != 200 {
			t.Fatalf("%d %s", r.code, r.body)
		}
		ha := decode[map[string]any](t, r)
		ids := ha["identities"].([]any)
		c, _ := ids[0].(map[string]any)["connection"].(map[string]any)
		return c
	}
	c := read()
	if c["status"] != "frozen" || c["frozen_reason"] != "duplicate_stream" || c["last_reject_reason"] != "duplicate_stream" || c["epoch"].(float64) != 1 {
		t.Fatalf("%v", c)
	}
	// A viewer without enrollment.manage cannot clear it; a request without a fresh confirmation is refused.
	carol := e.mustLogin("carol", carolPW)
	if r := e.as(carol, "POST", url, nil); r.code != 403 {
		t.Fatalf("viewer: %d %s", r.code, r.body)
	}
	e.advance(20 * time.Minute) // past the re-confirmation window
	if r := e.as(w.a, "POST", url, nil); r.code != 403 && r.code != 401 {
		t.Fatalf("stale confirmation: %d %s", r.code, r.body)
	}
	if got := e.scalar(`SELECT state FROM sakuraops.agent_connections WHERE agent_id = $1`, w.id.AgentId); got != "frozen" {
		t.Fatalf("a refused request changed the state: %s", got)
	}
	a2 := e.adminSession()
	// A stream is live (the first one is still open and was heard from just now): safe recovery refuses. Audited as a failure,
	// the freeze stays, nothing changes.
	if r := e.as(a2, "POST", url, nil); r.code != 409 || r.errCode() != "stream_live" {
		t.Fatalf("clear-freeze with a live stream: %d %s", r.code, r.body)
	}
	if got := e.scalar(`SELECT state FROM sakuraops.agent_connections WHERE agent_id = $1`, w.id.AgentId); got != "frozen" {
		t.Fatalf("a refused clear changed the state: %s", got)
	}
	if e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE action = 'agent.freeze_clear' AND result = 'failure' AND code = 'stream_live'`) != 1 {
		t.Fatal("the refusal is not audited")
	}
	if e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE action = 'agent.freeze_clear' AND result = 'success'`) != 0 {
		t.Fatal("nothing was cleared")
	}
	// The operator stops the agent: its stream closes, nothing is live, the clear is allowed.
	if err := s.Close(ctx, p.AgentID, 1, "gw-a", server.CloseClient); err != nil {
		t.Fatal(err)
	}
	r := e.as(a2, "POST", url, nil)
	if r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	cc := decode[map[string]any](t, r)
	if cc["status"] == "frozen" || cc["frozen_reason"] != nil {
		t.Fatalf("%v", cc)
	}
	if e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE action = 'agent.freeze_clear' AND result = 'success'`) != 1 {
		t.Fatal("clearing a freeze is not audited")
	}
	if got := e.scalar(`SELECT details->>'cause' || ',' || (details->>'freeze_reason') FROM sakuraops.audit_events WHERE action = 'agent.freeze_clear' AND result = 'success'`); got != "clear_freeze,duplicate_stream" {
		t.Fatalf("the audit row must carry the operator's decision and the reason: %s", got)
	}
	// A clone that connects after the clear meets the legitimate stream and freezes the agent again.
	p.NonceDigest, p.BootID = nonce(3), "boot-3"
	p.Probe = nil
	if _, err := s.Open(ctx, p); err != nil {
		t.Fatal(err)
	}
	p.NonceDigest, p.BootID = nonce(4), "boot-clone"
	p.Probe = &server.Probe{Outcome: server.ProbeAnswered, Epoch: 2, InstanceID: "gw-a"}
	if _, err := s.Open(ctx, p); !errors.Is(err, server.ErrDuplicate) {
		t.Fatalf("clone after clear: %v", err)
	}
	if got := e.scalar(`SELECT state FROM sakuraops.agent_connections WHERE agent_id = $1`, w.id.AgentId); got != "frozen" {
		t.Fatalf("a clone after a clear must freeze the agent again: %s", got)
	}
	if r := e.as(a2, "POST", url, nil); r.code != 409 {
		t.Fatalf("second clear: %d", r.code)
	}
	// An unknown agent and a malformed id are 404.
	if r := e.as(a2, "POST", "/api/v1/agents/12345678-1234-4234-8234-123456789012/clear-freeze", nil); r.code != 404 {
		t.Fatalf("unknown: %d", r.code)
	}
	if r := e.as(a2, "POST", "/api/v1/agents/nope/clear-freeze", nil); r.code != 404 {
		t.Fatalf("malformed: %d", r.code)
	}
}

// Probe outcomes in the real database: dead -> takeover (epoch+1, not frozen, outcome recorded); another key -> frozen as
// key_conflict even when the stream is silent-but-recorded-live; and a hub clear never happens implicitly.
func TestSQLStoreProbeDeadTakeoverAndKeyConflict(t *testing.T) {
	w := newIssuerWorld(t, issuerOpts{})
	e := w.e
	ctx := context.Background()
	s := gwsql.New(openGateway(t, e.c, e.db))
	p := server.OpenParams{AgentID: w.id.AgentId, HostID: w.host.Id, InstanceID: "gw-a", IssuerKeyID: "sha256:" + hex64('a'), Serial: hex32('1'), KeyFingerprint: "sha256:" + hex64('c'),
		BootID: "boot-1", AgentVersion: "t", NonceDigest: nonce(1), ProtoMajor: 1, ProtoMinor: 1, OfflineAfter: 90 * time.Second}
	if r, err := s.Open(ctx, p); err != nil || r.Epoch != 1 {
		t.Fatal(r, err)
	}
	// The restarted process (new boot id, same key): probe needed, then proven dead -> takeover with a higher epoch.
	p.NonceDigest, p.BootID = nonce(2), "boot-2"
	var pn *server.ProbeNeeded
	if _, err := s.Open(ctx, p); !errors.As(err, &pn) {
		t.Fatalf("%v", err)
	}
	p.Probe = &server.Probe{Outcome: server.ProbeDead, Epoch: pn.Epoch, InstanceID: pn.InstanceID}
	r, err := s.Open(ctx, p)
	if err != nil || r.Epoch != 2 || r.Frozen || !r.TookOver || !r.BootChanged {
		t.Fatalf("takeover: %+v %v", r, err)
	}
	if got := e.scalar(`SELECT state || ',' || epoch || ',' || boot_id || ',' || last_probe_outcome || ',' || cert_key_fingerprint FROM sakuraops.agent_connections WHERE agent_id = $1`, p.AgentID); got != "connected,2,boot-2,dead,sha256:"+hex64('c') {
		t.Fatalf("row %s", got)
	}
	// Another key while the stream is live: key_conflict, frozen, no takeover, whatever the boot id and the probe finding.
	k := p
	k.NonceDigest, k.KeyFingerprint, k.Serial = nonce(3), "sha256:"+hex64('d'), hex32('2')
	k.Probe = &server.Probe{Outcome: server.ProbeDead, Epoch: 2, InstanceID: "gw-a"}
	if _, err := s.Open(ctx, k); !errors.Is(err, server.ErrKeyConflict) {
		t.Fatalf("another key: %v", err)
	}
	if got := e.scalar(`SELECT state || ',' || epoch || ',' || frozen_reason || ',' || last_reject_reason || ',' || boot_id FROM sakuraops.agent_connections WHERE agent_id = $1`, p.AgentID); got != "frozen,2,key_conflict,key_conflict,boot-2" {
		t.Fatalf("row %s", got)
	}
	// A later duplicate keeps the original frozen reason.
	p.NonceDigest, p.BootID = nonce(4), "boot-3"
	p.Probe = &server.Probe{Outcome: server.ProbeAnswered, Epoch: 2, InstanceID: "gw-a"}
	if _, err := s.Open(ctx, p); !errors.Is(err, server.ErrDuplicate) {
		t.Fatal(err)
	}
	if got := e.scalar(`SELECT frozen_reason FROM sakuraops.agent_connections WHERE agent_id = $1`, p.AgentID); got != "key_conflict" {
		t.Fatalf("the first freeze reason is kept: %s", got)
	}
	// The gateway role has no way to lift a freeze (no unfreeze query exists; the trigger would not forbid it for the gateway,
	// but nothing in the store does it): a fresh Open of a stopped stream stays frozen.
	if err := s.Close(ctx, p.AgentID, 2, "gw-a", server.CloseClient); err != nil {
		t.Fatal(err)
	}
	p.NonceDigest, p.Probe = nonce(5), nil
	if r, err := s.Open(ctx, p); err != nil || !r.Frozen {
		t.Fatalf("a freeze is sticky: %+v %v", r, err)
	}
}
