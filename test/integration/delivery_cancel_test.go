//go:build integration

package integration

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/server"
	gwsql "github.com/MiyazakiTakara/sakura-ops/internal/gateway/sqlstore"
	"github.com/MiyazakiTakara/sakura-ops/internal/plans"
	"github.com/MiyazakiTakara/sakura-ops/internal/signer"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
	"github.com/MiyazakiTakara/sakura-ops/internal/worker"
)

func (d *delWorld) cancel(s session, runID string) resp {
	d.e.t.Helper()
	return d.e.as(s, "POST", "/api/v1/runs/"+runID+"/cancel", nil)
}

// A queued host run and a command that was never offered are cancelled at once and never delivered; the request is idempotent,
// audited once, and only the creator (run.cancel.own) or run.cancel.any may make it.
func TestDeliveryCancelQueuedAndReadyNeverOffered(t *testing.T) {
	d := newDelWorld(t)
	p1, p2 := d.plan("two-steps", d.host.Id), d.plan("two-steps", d.host.Id)
	r1 := d.run(p1.Id)
	d.startWorker(t, "w-1", nil) // no gateway: r1's command stays ready; r2 waits for the host
	d.eventually(t, 30*time.Second, "the first command to be ready", func() bool { return d.cmdStatus(r1.Id, 1) == "ready" })
	r2 := d.run(p2.Id)
	d.waitRun(t, r2.Id, 30*time.Second, "running")
	time.Sleep(time.Second)
	if d.count(`SELECT count(*) FROM sakuraops.signer_journal`) != 1 {
		t.Fatal("the second run must be waiting on the host lock, unsigned")
	}

	// Permissions: another operator cannot see the run (404); a refusal is audited as authz denial of run.cancel.
	d.e.give("carol", "operator", "allow", "")
	eve := d.e.mustLogin("carol", carolPW)
	if r := d.cancel(eve, r2.Id); r.code != 404 {
		t.Fatalf("a stranger: %d %s", r.code, r.body)
	}
	if r := d.e.as(d.bob, "POST", "/api/v1/runs/not-a-uuid/cancel", nil); r.code != 404 {
		t.Fatalf("bad id: %d", r.code)
	}

	// The queued run: cancelled by its creator.
	r := d.cancel(d.bob, r2.Id)
	if r.code != 202 {
		t.Fatalf("cancel queued: %d %s", r.code, r.body)
	}
	if got := decode[apitypes.Run](t, r); got.CancelRequestedAt == nil {
		t.Fatal("the response must show the request")
	}
	d.waitRun(t, r2.Id, 30*time.Second, "cancelled")
	if got := d.q(`SELECT string_agg(h.state || ':' || COALESCE(h.reason,''), ',') FROM sakuraops.host_runs h WHERE run_id = $1`, r2.Id); got != "cancelled:run_cancelled" {
		t.Fatalf("host run %s", got)
	}
	if d.count(`SELECT count(*) FROM sakuraops.commands c JOIN sakuraops.host_runs h ON h.id = c.host_run_id WHERE h.run_id = $1`, r2.Id) != 0 {
		t.Fatal("a cancelled queued run was signed")
	}
	// Idempotent: 200, one audit row, one request.
	if r := d.cancel(d.bob, r2.Id); r.code != 200 {
		t.Fatalf("repeat: %d %s", r.code, r.body)
	}
	if n := d.count(`SELECT count(*) FROM sakuraops.audit_events WHERE action = 'run.cancel' AND result = 'success'`); n != 1 {
		t.Fatalf("%d run.cancel audit rows", n)
	}

	// The ready run: an admin (run.cancel.any) cancels the creator's run; its command is never offered.
	if r := d.cancel(d.a, r1.Id); r.code != 202 {
		t.Fatalf("admin cancel: %d %s", r.code, r.body)
	}
	d.waitRun(t, r1.Id, 30*time.Second, "cancelled")
	if got := d.q(`SELECT c.status || '/' || c.reason || '/' || c.offer_attempts FROM sakuraops.commands c JOIN sakuraops.host_runs h ON h.id = c.host_run_id WHERE h.run_id = $1`, r1.Id); got != "cancelled/run_cancelled/0" {
		t.Fatalf("command %s", got)
	}
	if got := d.q(`SELECT string_agg(s.state, ',' ORDER BY s.step_index) FROM sakuraops.step_runs s JOIN sakuraops.host_runs h ON h.id = s.host_run_id WHERE h.run_id = $1`, r1.Id); got != "cancelled,cancelled" {
		t.Fatalf("steps %s", got)
	}
	// Even with an agent online afterwards, nothing is offered.
	_, cfg := d.agentDir(t, nil)
	g := d.startInProcGateway(t, "gw-1", nil)
	ag := d.startAgent(t, cfg)
	d.waitConn(t, 30*time.Second, "online", status("online"))
	time.Sleep(4 * time.Second)
	if g.srv.Stats().OffersSent.Load() != 0 {
		t.Fatal("a cancelled command was offered")
	}
	// A finished run: 200, nothing recorded.
	if r := d.cancel(d.bob, r1.Id); r.code != 200 {
		t.Fatalf("finished: %d", r.code)
	}
	ag.stop()
}

// The agent holds the command (it executed it) when the cancel is requested; the hub does not know yet (the report was lost). The
// worker obtains a signed cancel from the signer, the gateway delivers it, and the FINAL state is what the agent reported: here
// the command had already succeeded, so the step succeeded and the rest of the host run is cancelled (the documented race).
func TestDeliveryCancelOfACommandTheAgentHoldsDeliversASignedCancelAndTheResultWins(t *testing.T) {
	d := newDelWorld(t)
	_, cfg := d.agentDir(t, nil)
	p := d.plan("two-steps", d.host.Id)
	g1, l := d.lossyGateway(t, "gw-1", func(l *lossy) { l.swallowAck, l.swallowAll = true, true })
	ag := d.startAgent(t, cfg)
	d.waitConn(t, 30*time.Second, "online", status("online"))
	d.startWorker(t, "w-1", nil)
	run := d.run(p.Id)
	d.eventually(t, 30*time.Second, "the lost report", func() bool { l.mu.Lock(); defer l.mu.Unlock(); return l.events >= 2 })
	if r := d.cancel(d.bob, run.Id); r.code != 202 {
		t.Fatalf("cancel: %d %s", r.code, r.body)
	}
	d.eventually(t, 30*time.Second, "a signed cancel to be stored", func() bool {
		return d.count(`SELECT count(*) FROM sakuraops.commands WHERE cancel_envelope IS NOT NULL AND status = 'offered'`) == 1
	})
	d.eventually(t, 30*time.Second, "the gateway to deliver it", func() bool { return g1.srv.Stats().CancelsSent.Load() >= 1 })
	if d.count(`SELECT count(*) FROM sakuraops.signer_cancels`) < 1 {
		t.Fatal("the cancel is not in the signer's journal")
	}
	g1.stop()
	d.lossyGateway(t, "gw-2", func(*lossy) {})
	done := d.waitRun(t, run.Id, 90*time.Second, "cancelled")
	if got := d.q(`SELECT string_agg(s.state || ':' || COALESCE(s.reason, ''), ',' ORDER BY s.step_index) FROM sakuraops.step_runs s`); got != "succeeded:,cancelled:host_run_cancelled" {
		t.Fatalf("steps %s", got)
	}
	if got := d.q(`SELECT status FROM sakuraops.commands`); got != "succeeded" {
		t.Fatalf("command %s", got)
	}
	if d.count(`SELECT count(*) FROM sakuraops.commands`) != 1 {
		t.Fatal("a second step was signed after the cancel")
	}
	_ = done
	ag.stop()
}

// --- unknown, timeout, late results, stale epoch, ingestion --------------------------------------------------------------

// craft moves the only command through its legal transitions to `running` with a deadline in the past, as a gateway that saw
// `started` and then lost the agent would have left it.
func (d *delWorld) craftRunningPastDeadline(t *testing.T, runID string) (commandID string) {
	t.Helper()
	d.eventually(t, 30*time.Second, "a ready command", func() bool { return d.cmdStatus(runID, 1) == "ready" })
	commandID = d.q(`SELECT command_id::text FROM sakuraops.commands`)
	d.exec(`UPDATE sakuraops.commands SET status = 'offered', offer_epoch = 1, offer_attempts = 1, offered_at = now()`)
	d.exec(`UPDATE sakuraops.commands SET status = 'acked', acked_at = now()`)
	d.exec(`UPDATE sakuraops.commands SET status = 'running', started_at = now() - interval '2 minutes', deadline_at = now() - interval '1 minute'`)
	return commandID
}

func TestDeliveryStartedCommandPastItsDeadlineBecomesUnknownAndALateResultChangesNothing(t *testing.T) {
	d := newDelWorld(t)
	p := d.plan("two-steps", d.host.Id)
	run := d.run(p.Id)
	stop := d.startWorker(t, "w-1", func(c *worker.Config) { c.Grace = time.Second })
	cmd := d.craftRunningPastDeadline(t, run.Id)
	d.waitRun(t, run.Id, 30*time.Second, "failed")
	if got := d.q(`SELECT c.status || '/' || c.reason FROM sakuraops.commands c`); got != "unknown/result_timeout" {
		t.Fatalf("command %s", got)
	}
	if got := d.q(`SELECT string_agg(s.state || ':' || COALESCE(s.reason, ''), ',' ORDER BY s.step_index) FROM sakuraops.step_runs s`); got != "unknown:result_timeout,cancelled:host_run_unknown" {
		t.Fatalf("steps %s", got)
	}
	if got := d.q(`SELECT state || '/' || reason FROM sakuraops.host_runs`); got != "unknown/result_timeout" {
		t.Fatalf("host run %s (unknown never becomes success)", got)
	}
	stop()

	// A late result from the agent is stored as an event; nothing moves, and nothing can make it a success.
	cs := gwsql.NewCommands(d.gst, gwsql.WithSimulator(task.SimulatorLab))
	ctx := context.Background()
	out, err := cs.ApplyEvent(ctx, d.id.AgentId, server.EventReport{CommandID: cmd, Seq: 1, Kind: "started", Payload: []byte(`{}`)})
	if err != nil || !out.Known || out.Highest != 1 {
		t.Fatalf("late started: %+v %v", out, err)
	}
	out, err = cs.ApplyEvent(ctx, d.id.AgentId, server.EventReport{CommandID: cmd, Seq: 2, Kind: "result", Payload: []byte(`{"outcome":"succeeded"}`), Final: &server.Final{Status: "succeeded"}})
	if err != nil || !out.Known || out.Highest != 2 {
		t.Fatalf("late result: %+v %v", out, err)
	}
	if got := d.q(`SELECT c.status FROM sakuraops.commands c`); got != "unknown" {
		t.Fatalf("a late result moved the command to %s", got)
	}
	if got := d.q(`SELECT state FROM sakuraops.host_runs`); got != "unknown" {
		t.Fatalf("host run %s", got)
	}
	if d.count(`SELECT count(*) FROM sakuraops.command_events`) != 2 {
		t.Fatal("the late events must be stored")
	}
}

func TestDeliveryStaleEpochCannotOfferAndForeignAgentsCannotReport(t *testing.T) {
	d := newDelWorld(t)
	p := d.plan("two-steps", d.host.Id)
	run := d.run(p.Id)
	d.startWorker(t, "w-1", nil)
	d.eventually(t, 30*time.Second, "a ready command", func() bool { return d.cmdStatus(run.Id, 1) == "ready" })
	cmd := d.q(`SELECT command_id::text FROM sakuraops.commands`)
	ctx := context.Background()
	st := gwsql.New(d.gst)
	cs := gwsql.NewCommands(d.gst, gwsql.WithSimulator(task.SimulatorLab))
	op := server.OpenParams{AgentID: d.id.AgentId, HostID: d.host.Id, InstanceID: "gw-a", IssuerKeyID: "sha256:" + hex64('a'), Serial: hex32('1'), KeyFingerprint: "sha256:" + hex64('c'),
		BootID: "boot-1", AgentVersion: "t", NonceDigest: nonce(1), ProtoMajor: 1, OfflineAfter: 90 * time.Second,
		ActionCapabilities: []string{"sakura.simulator.echo@1"}} // the Hello reports the action (issue #106: delivery checks it)
	if r, err := st.Open(ctx, op); err != nil || r.Epoch != 1 {
		t.Fatalf("open: %+v %v", r, err)
	}
	op.NonceDigest = nonce(2)
	if r, err := st.Open(ctx, op); err != nil || r.Epoch != 2 {
		t.Fatalf("takeover: %+v %v", r, err)
	}
	// The old stream (epoch 1) cannot mark anything offered; nor can another gateway instance; the current one can.
	if ok, err := cs.MarkOffered(ctx, d.id.AgentId, "gw-a", 1, cmd, 5*time.Second); err != nil || ok {
		t.Fatalf("a stale epoch offered: %v %v", ok, err)
	}
	if ok, err := cs.MarkOffered(ctx, d.id.AgentId, "gw-other", 2, cmd, 5*time.Second); err != nil || ok {
		t.Fatalf("another instance offered: %v %v", ok, err)
	}
	if got := d.cmdStatus(run.Id, 1); got != "ready" {
		t.Fatalf("the fence let the status move: %s", got)
	}
	if ok, err := cs.MarkOffered(ctx, d.id.AgentId, "gw-a", 2, cmd, 5*time.Second); err != nil || !ok {
		t.Fatalf("the current epoch must offer: %v %v", ok, err)
	}
	if got := d.q(`SELECT status || '/' || offer_epoch || '/' || offer_attempts FROM sakuraops.commands`); got != "offered/2/1" {
		t.Fatalf("command %s", got)
	}
	// A closed stream cannot offer either.
	if err := st.Close(ctx, d.id.AgentId, 2, "gw-a", server.CloseClient); err != nil {
		t.Fatal(err)
	}
	if ok, _ := cs.MarkOffered(ctx, d.id.AgentId, "gw-a", 2, cmd, 5*time.Second); ok {
		t.Fatal("a closed stream offered")
	}

	// Ingestion rules: dedup on (command, seq); the highest committed seq has no gap; another agent's report is not stored.
	out, err := cs.ApplyEvent(ctx, d.id.AgentId, server.EventReport{CommandID: cmd, Seq: 2, Kind: "result", Payload: []byte(`{"outcome":"succeeded"}`), Final: &server.Final{Status: "succeeded"}})
	if err != nil || !out.Known || out.Highest != 0 {
		t.Fatalf("result before started: %+v %v (a gap is never acknowledged)", out, err)
	}
	out, _ = cs.ApplyEvent(ctx, d.id.AgentId, server.EventReport{CommandID: cmd, Seq: 1, Kind: "started", Payload: []byte(`{}`)})
	if out.Highest != 2 {
		t.Fatalf("after the gap is filled: %+v", out)
	}
	out, _ = cs.ApplyEvent(ctx, d.id.AgentId, server.EventReport{CommandID: cmd, Seq: 2, Kind: "result", Payload: []byte(`{"outcome":"succeeded"}`), Final: &server.Final{Status: "succeeded"}})
	if out.Highest != 2 || d.count(`SELECT count(*) FROM sakuraops.command_events`) != 2 {
		t.Fatalf("a resent result: %+v", out)
	}
	other, _ := plans.NewID()
	if out, err := cs.ApplyEvent(ctx, other, server.EventReport{CommandID: cmd, Seq: 3, Kind: "x", Payload: []byte(`{}`)}); err != nil || out.Known {
		t.Fatalf("another agent's report: %+v %v", out, err)
	}
	if d.count(`SELECT count(*) FROM sakuraops.command_events`) != 2 {
		t.Fatal("a foreign report was stored")
	}
	if got := d.q(`SELECT status FROM sakuraops.commands`); got != "succeeded" {
		t.Fatalf("command %s", got)
	}
}

func TestDeliveryRoleGrants(t *testing.T) {
	d := newDelWorld(t)
	p := d.plan("two-steps", d.host.Id)
	run := d.run(p.Id)
	d.startWorker(t, "w-1", nil)
	d.eventually(t, 30*time.Second, "a ready command", func() bool { return d.cmdStatus(run.Id, 1) == "ready" })
	ctx := context.Background()
	gw := mustConnect(t, d.e.c.gatewayDSN(d.e.db))
	wk := mustConnect(t, d.e.c.workerDSN(d.e.db))
	app := mustConnect(t, d.e.c.appDSN(d.e.db))
	sg := mustConnect(t, d.e.c.signerDSN(d.e.db))
	denied := func(who string, sql string, c *pgx.Conn) {
		t.Helper()
		if _, err := c.Exec(ctx, sql); pgCode(err) != "42501" {
			t.Errorf("%s: %q must be a permission error, got %v", who, sql, err)
		}
	}
	allowed := func(who string, sql string, c *pgx.Conn) {
		t.Helper()
		if _, err := c.Exec(ctx, sql); err != nil {
			t.Errorf("%s: %q: %s", who, sql, describe(err))
		}
	}
	// The gateway: the columns of the commands it delivers (the signed bytes included), delivery updates, events; nothing else.
	for _, sql := range []string{`SELECT envelope, signature, key_id, status, offer_epoch, cancel_envelope FROM sakuraops.commands`,
		`SELECT count(*) FROM sakuraops.command_events`, `SELECT pg_notify('sakuraops_work', '')`} {
		allowed("gateway", sql, gw)
	}
	for _, sql := range []string{`SELECT plan_id FROM sakuraops.commands`, `SELECT step_run_id FROM sakuraops.commands`, `SELECT fence FROM sakuraops.commands`,
		`UPDATE sakuraops.commands SET envelope = envelope`, `UPDATE sakuraops.commands SET signature = signature`, `UPDATE sakuraops.commands SET cancel_envelope = envelope`,
		`UPDATE sakuraops.commands SET expires_at = expires_at`, `UPDATE sakuraops.commands SET agent_id = agent_id`, `UPDATE sakuraops.commands SET cancel_requested_at = now()`,
		`DELETE FROM sakuraops.commands`, `DELETE FROM sakuraops.command_events`, `UPDATE sakuraops.command_events SET kind = kind`,
		`SELECT count(*) FROM sakuraops.runs`, `SELECT count(*) FROM sakuraops.host_runs`, `SELECT count(*) FROM sakuraops.step_runs`, `SELECT count(*) FROM sakuraops.run_cancels`,
		`UPDATE sakuraops.step_runs SET state = 'failed'`, `UPDATE sakuraops.host_runs SET state = 'failed'`, `UPDATE sakuraops.runs SET state = 'failed'`,
		`INSERT INTO sakuraops.commands (command_id) VALUES (gen_random_uuid())`, `SELECT count(*) FROM sakuraops.signer_journal`, `SELECT count(*) FROM sakuraops.audit_events`,
		`SELECT count(*) FROM sakuraops.plans`} {
		denied("gateway", sql, gw)
	}
	// The worker: expiry, unknown and cancel columns of commands; no delivery columns, no events, no envelopes rewritten.
	for _, sql := range []string{`UPDATE sakuraops.commands SET reason = reason`, `UPDATE sakuraops.commands SET cancel_requested_at = cancel_requested_at`, `SELECT count(*) FROM sakuraops.run_cancels`} {
		allowed("worker", sql, wk)
	}
	for _, sql := range []string{`UPDATE sakuraops.commands SET offer_epoch = 5`, `UPDATE sakuraops.commands SET offer_attempts = 5`, `UPDATE sakuraops.commands SET offered_at = now()`,
		`UPDATE sakuraops.commands SET started_at = now()`, `UPDATE sakuraops.commands SET deadline_at = now()`, `UPDATE sakuraops.commands SET next_offer_at = now()`,
		`SELECT count(*) FROM sakuraops.command_events`, `INSERT INTO sakuraops.run_cancels (run_id, requested_by, requested_at) VALUES (gen_random_uuid(), gen_random_uuid(), now())`,
		`UPDATE sakuraops.run_cancels SET reason_code = reason_code`} {
		denied("worker", sql, wk)
	}
	// The hub records a cancel request and reads two more columns; it still cannot read the signed bytes or write the queue.
	allowed("hub", `SELECT reason, started_at FROM sakuraops.commands`, app)
	allowed("hub", `SELECT count(*) FROM sakuraops.run_cancels`, app)
	for _, sql := range []string{`SELECT cancel_envelope FROM sakuraops.commands`, `SELECT cancel_signature FROM sakuraops.commands`, `SELECT offer_epoch FROM sakuraops.commands`,
		`UPDATE sakuraops.commands SET status = 'cancelled'`, `UPDATE sakuraops.run_cancels SET reason_code = reason_code`, `DELETE FROM sakuraops.run_cancels`} {
		denied("hub", sql, app)
	}
	// The signer: the run of a plan (id, plan_id, state) and nothing else of the queue.
	allowed("signer", `SELECT id, plan_id, state FROM sakuraops.runs`, sg)
	for _, sql := range []string{`SELECT created_by FROM sakuraops.runs`, `SELECT idempotency_key FROM sakuraops.runs`, `UPDATE sakuraops.runs SET state = 'failed'`,
		`SELECT count(*) FROM sakuraops.commands`, `SELECT count(*) FROM sakuraops.host_runs`} {
		denied("signer", sql, sg)
	}
	// The cancel request is append only and refused for a finished run, whoever writes.
	su := d.su()
	if _, err := su.Exec(ctx, `INSERT INTO sakuraops.run_cancels (run_id, requested_by, requested_at) SELECT id, created_by, now() FROM sakuraops.runs`); err != nil {
		t.Fatalf("a cancel request for a running run: %s", describe(err))
	}
	for name, sql := range map[string]string{"update": `UPDATE sakuraops.run_cancels SET requested_at = now()`, "delete": `DELETE FROM sakuraops.run_cancels`, "truncate": `TRUNCATE sakuraops.run_cancels`} {
		if _, err := su.Exec(ctx, sql); err == nil {
			t.Errorf("run_cancels %s must be refused even for the owner", name)
		}
	}
}

// run_id comes from the database: a plan whose run is not running (here: queued, the worker has not started it) is not signed,
// whatever the caller says; the command of a running run carries the run's id (checked end to end in the two-step test).
func TestSignerRefusesACommandWhoseRunIsNotRunning(t *testing.T) {
	d := newDelWorld(t)
	p := d.plan("two-steps", d.host.Id)
	run := d.run(p.Id)
	_, err := d.sg.SignCommand(context.Background(), newCommandID(t), p.Id, d.host.Id, "one")
	var ref *signer.Refusal
	if !errors.As(err, &ref) || ref.Code != signer.CodeRunNotActive {
		t.Fatalf("a queued run: %v", err)
	}
	if d.count(`SELECT count(*) FROM sakuraops.signer_journal`) != 0 {
		t.Fatal("a refused command was journalled")
	}
	_ = run
}

// NEXT-021 F1: the agent chooses event_seq. The gateway server refuses what no real command produces, and the store, which
// is the last line before the 32-bit column and the generate_series scan of the highest contiguous sequence, bounds it too:
// 0, one past the bound and the int32 sign bit are errors and leave no row.
func TestEventSeqIsBoundedByTheStore(t *testing.T) {
	d := newDelWorld(t)
	p := d.plan("two-steps", d.host.Id)
	run := d.run(p.Id)
	stop := d.startWorker(t, "w-1", func(c *worker.Config) { c.Grace = time.Second })
	cmd := d.craftRunningPastDeadline(t, run.Id)
	d.waitRun(t, run.Id, 30*time.Second, "failed")
	stop()
	cs := gwsql.NewCommands(d.gst, gwsql.WithSimulator(task.SimulatorLab))
	ctx := context.Background()
	for _, seq := range []uint64{0, server.MaxEventSeq + 1, 1 << 31, 1<<32 + 1, ^uint64(0)} {
		for _, final := range []*server.Final{nil, {Status: "succeeded"}} {
			kind := "progress"
			if final != nil {
				kind = "result"
			}
			if out, err := cs.ApplyEvent(ctx, d.id.AgentId, server.EventReport{CommandID: cmd, Seq: seq, Kind: kind, Payload: []byte(`{}`), Final: final}); err == nil {
				t.Errorf("seq %d (%s) accepted: %+v", seq, kind, out)
			}
		}
	}
	if n := d.count(`SELECT count(*) FROM sakuraops.command_events`); n != 0 {
		t.Fatalf("%d rows stored for refused sequence numbers", n)
	}
	// The control: the bound itself is accepted.
	if _, err := cs.ApplyEvent(ctx, d.id.AgentId, server.EventReport{CommandID: cmd, Seq: server.MaxEventSeq, Kind: "progress", Payload: []byte(`{}`)}); err != nil {
		t.Fatalf("seq at the bound refused: %v", err)
	}
	if n := d.count(`SELECT count(*) FROM sakuraops.command_events`); n != 1 {
		t.Fatalf("%d rows after the control", n)
	}
}
