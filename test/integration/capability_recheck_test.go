//go:build integration

package integration

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/server"
	gwsql "github.com/MiyazakiTakara/sakura-ops/internal/gateway/sqlstore"
	"github.com/MiyazakiTakara/sakura-ops/internal/signerclient"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
	"github.com/MiyazakiTakara/sakura-ops/internal/worker"
	wsql "github.com/MiyazakiTakara/sakura-ops/internal/worker/sqlstore"
)

// Issue #106 (part of #97): the capability set of the host's ACTIVE agent identity is rechecked at run start, before each command is
// signed (worker) and before each command is offered (gateway). docs/dev/capabilities.md "Execution time".

const echoCap = "sakura.simulator.echo@1"

// capSigner counts the calls the worker makes to the real signer.
type capSigner struct {
	c signerclient.Client
	n atomic.Int64
}

func (s *capSigner) SignCommand(ctx context.Context, cmd, plan, host, step string) (signerclient.Signed, error) {
	s.n.Add(1)
	return s.c.SignCommand(ctx, cmd, plan, host, step)
}

func (s *capSigner) SignCancel(ctx context.Context, cmd, reason string) (signerclient.Signed, error) {
	return s.c.SignCancel(ctx, cmd, reason)
}

// capWorker is an in-process worker (stepped by drain) over the worker role's own connection.
func (d *delWorld) capWorker(t *testing.T) (*worker.Worker, *capSigner) {
	t.Helper()
	sg := &capSigner{c: d.sg}
	w, err := worker.New(wsql.New(d.wst, wsql.WithSimulator(task.SimulatorLab)), sg, worker.Config{Simulator: task.SimulatorLab, InstanceID: "w-cap", Concurrency: 1, Lease: 30 * time.Second, Poll: 50 * time.Millisecond, Grace: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return w, sg
}

func (d *delWorld) postRun(planID string) resp {
	d.e.t.Helper()
	k, _ := newUUID()
	return d.e.as(d.bob, "POST", "/api/v1/plans/"+planID+"/runs", nil, withHeader("Idempotency-Key", "key-"+k))
}

// replaceIdentity revokes the host's active identity and enrols a new one WITHOUT the hub's policy_rev bump of the revoke endpoint (which
// would make the plan stale first), so that the capability rule is what decides. The new identity has no connection row: never reported.
func (d *delWorld) replaceIdentity() (oldID, newID string) {
	d.e.t.Helper()
	oldID = d.q(`SELECT id::text FROM sakuraops.agent_identities WHERE host_id = $1 AND state = 'active'`, d.host.Id)
	d.exec(`UPDATE sakuraops.agent_identities SET state = 'revoked', revoked_at = now(), revoked_reason = 'replaced' WHERE id = $1`, oldID)
	newID = d.q(`INSERT INTO sakuraops.agent_identities (host_id) VALUES ($1) RETURNING id::text`, d.host.Id)
	return oldID, newID
}

func (d *delWorld) hostRunOf(runID string) (state, reason string) {
	d.e.t.Helper()
	r := d.getRun(runID)
	hr := (*r.HostRuns)[0]
	if hr.Reason != nil {
		reason = *hr.Reason
	}
	return string(hr.State), reason
}

func (d *delWorld) stepOf(runID string, i int) apitypes.RunStep {
	d.e.t.Helper()
	return (*d.getRun(runID).HostRuns)[0].Steps[i]
}

// staleHubSet simulates a hub set that is out of date (the operator narrowed the agent's allow-list and the agent has not said Hello
// again) in the throwaway database: the set can only change with an epoch increase, which would fence the live stream, so the owner role
// switches the guard off for this one statement and back on (the same seam as TestFactsNegative..., facts_test.go). The agent's own
// allow-list refusal is then what ends the command.
func (d *delWorld) staleHubSet(t *testing.T, actions ...string) {
	t.Helper()
	su, ctx := d.e.c.superConn(t, d.e.db), context.Background()
	// One transaction: a failure rolls back, so the guard is never left disabled.
	if _, err := su.Exec(ctx, `BEGIN; ALTER TABLE sakuraops.agent_connections DISABLE TRIGGER agent_connections_caps_guard; `+`UPDATE sakuraops.agent_connections SET action_capabilities = '{`+strings.Join(actions, ",")+`}' WHERE host_id = '`+d.host.Id+`'`+`; ALTER TABLE sakuraops.agent_connections ENABLE TRIGGER agent_connections_caps_guard; COMMIT`); err != nil {
		t.Fatal(describe(err))
	}
}

// capRefusal is the 424 body.
func capRefusal(t *testing.T, r resp) refusalBody {
	t.Helper()
	if r.code != 424 {
		t.Fatalf("want 424, got %d %s", r.code, r.body)
	}
	return r.refusal(t)
}

// --- run start ----------------------------------------------------------------------------------

// TestRunStartRefusesACapabilityDroppedAfterPlanning: a plan made while the agent listed the action is refused at run start (424
// capability_missing, nothing created, audited) once a later Hello dropped it; listing it again lets the same plan run.
func TestRunStartRefusesACapabilityDroppedAfterPlanning(t *testing.T) {
	d := newDelWorld(t)
	d.e.reportCaps(d.host.Id, echoCap)
	p := d.plan("cap-two", d.host.Id)

	d.e.reportCaps(d.host.Id) // a later Hello: the agent now supports nothing
	b := capRefusal(t, d.postRun(p.Id))
	if b.Code != "capability_missing" || b.HostID != d.host.Id || b.Action != echoCap {
		t.Fatalf("refusal: %+v", b)
	}
	if n := d.count(`SELECT count(*) FROM sakuraops.runs`); n != 0 {
		t.Fatalf("a refused run start must create nothing: %d runs", n)
	}
	if n := d.count(`SELECT count(*) FROM sakuraops.audit_events WHERE action = 'run.create' AND result = 'failure' AND code = 'capability_missing'`); n != 1 {
		t.Fatalf("the refusal must be audited once: %d", n)
	}
	if strings.Contains(string(d.e.as(d.bob, "GET", "/api/v1/plans/"+p.Id, nil).body), "capability") {
		t.Fatal("the plan itself carries no capability state")
	}

	d.e.reportCaps(d.host.Id, echoCap) // back
	if r := d.postRun(p.Id); r.code != 201 {
		t.Fatalf("the plan must run once the action is reported again: %d %s", r.code, r.body)
	}
}

// TestRunStartIdentityReplacedAfterPlanning: the NEW identity's set applies; it starts with none (unknown for a real action), and
// nothing the revoked identity reported carries over.
func TestRunStartIdentityReplacedAfterPlanning(t *testing.T) {
	d := newDelWorld(t)
	d.e.reportCaps(d.host.Id, "linux.facts@1")
	p := d.mustPlanBuiltin("linux-facts")

	d.replaceIdentity()
	b := capRefusal(t, d.postRun(p.Id))
	if b.Code != "capability_unknown" || b.HostID != d.host.Id || b.Action != "linux.facts@1" {
		t.Fatalf("a replacement identity that never said Hello is unknown: %+v", b)
	}
	d.e.reportCaps(d.host.Id, "agent.ping@1") // the new identity says Hello, without the action
	if b := capRefusal(t, d.postRun(p.Id)); b.Code != "capability_missing" {
		t.Fatalf("the set of the new identity applies: %+v", b)
	}
	d.e.reportCaps(d.host.Id, "linux.facts@1")
	if r := d.postRun(p.Id); r.code != 201 {
		t.Fatalf("the new identity supports the action: %d %s", r.code, r.body)
	}
}

// TestRunStartUnknownSetRealActionRefusedSimulatorOnLabExempt: unknown is fail closed for a real action; the simulator exemption is the
// narrow one of plan time (a lab host, capability_unknown only).
func TestRunStartUnknownSetRealActionRefusedSimulatorOnLabExempt(t *testing.T) {
	d := newDelWorld(t)
	// The identity has no connection row yet: never reported. A simulator plan on the lab host is exempt, at plan time and at run start.
	if r := d.postRun(d.plan("cap-two", d.host.Id).Id); r.code != 201 {
		t.Fatalf("simulator on a lab host with an unknown set: %d %s", r.code, r.body)
	}
	d.e.reportCaps(d.host.Id, "linux.facts@1")
	real := d.mustPlanBuiltin("linux-facts")
	// A connection row that is "never reported" (an identity from before capabilities existed): both columns NULL.
	d.exec(`UPDATE sakuraops.agent_connections SET epoch = epoch + 1, action_capabilities = NULL, capabilities_reported_at = NULL WHERE host_id = $1`, d.host.Id)
	if b := capRefusal(t, d.postRun(real.Id)); b.Code != "capability_unknown" {
		t.Fatalf("real action, unknown set: %+v", b)
	}
}

// TestRunStartNonLabHostGetsNoSimulatorExemption: the lab-only gate is enforced on the run path. A simulator plan made on a lab host (unknown
// set, exempt) does not start once the host is no longer lab: the plan recheck says host_policy_changed, and the capability rule itself
// (plans.CheckCapabilities, unit-tested for every environment) would answer capability_unknown, never "exempt".
func TestRunStartNonLabHostGetsNoSimulatorExemption(t *testing.T) {
	d := newDelWorld(t)
	p := d.plan("cap-two", d.host.Id)
	d.exec(`UPDATE sakuraops.hosts SET env = 'prod', policy_rev = policy_rev + 1 WHERE id = $1`, d.host.Id)
	r := d.postRun(p.Id)
	if r.code != 409 || !strings.Contains(string(r.body), "host_policy_changed") {
		t.Fatalf("a simulator run on a host that is no longer lab must not start: %d %s", r.code, r.body)
	}
	if n := d.count(`SELECT count(*) FROM sakuraops.runs`); n != 0 {
		t.Fatalf("%d runs", n)
	}
}

// --- worker: before each command is signed -------------------------------------------------------

// TestWorkerBlocksTheFirstStepWhenTheCapabilityWasDroppedAfterRunStart: run created while the set held the action; a Hello drops it before
// the worker claims the host run. The host run is blocked with capability_missing, nothing is signed.
func TestWorkerBlocksTheFirstStepWhenTheCapabilityWasDroppedAfterRunStart(t *testing.T) {
	d := newDelWorld(t)
	d.e.reportCaps(d.host.Id, echoCap)
	run := d.run(d.plan("cap-two", d.host.Id).Id)
	d.e.reportCaps(d.host.Id)

	w, sg := d.capWorker(t)
	drain(t, w)
	if st, why := d.hostRunOf(run.Id); st != "blocked" || why != "capability_missing" {
		t.Fatalf("host run: %s %s", st, why)
	}
	if s := d.stepOf(run.Id, 0); s.State != "blocked" || s.Reason == nil || *s.Reason != "capability_missing" || s.Command != nil {
		t.Fatalf("step one: %+v", s)
	}
	if n := d.count(`SELECT count(*) FROM sakuraops.commands`); n != 0 || sg.n.Load() != 0 {
		t.Fatalf("nothing may be signed: %d commands, %d signer calls", n, sg.n.Load())
	}
	if got := d.getRun(run.Id).State; got != apitypes.RunStateFailed {
		t.Fatalf("run: %s", got)
	}
	if w.Stats().CapabilityBlocked != 1 {
		t.Fatalf("stats: %+v", w.Stats())
	}
}

// finishCommand plays the gateway and the agent for a command that succeeded.
func (d *delWorld) finishCommand(cmd string) {
	d.e.t.Helper()
	d.exec(`UPDATE sakuraops.commands SET status = 'offered', offer_epoch = 1, offer_attempts = 1, offered_at = now() WHERE command_id = $1`, cmd)
	d.exec(`UPDATE sakuraops.commands SET status = 'acked', acked_at = now() WHERE command_id = $1`, cmd)
	d.exec(`UPDATE sakuraops.commands SET status = 'succeeded', finished_at = now() WHERE command_id = $1`, cmd)
}

// TestWorkerBlocksALaterStepWhenTheCapabilityWasDroppedBetweenSteps: step one is signed and succeeds under a set that has the action; a Hello
// drops it; step two is never signed (blocked, capability_missing), and exactly one signer call was made in total.
func TestWorkerBlocksALaterStepWhenTheCapabilityWasDroppedBetweenSteps(t *testing.T) {
	d := newDelWorld(t)
	d.e.reportCaps(d.host.Id, echoCap)
	run := d.run(d.plan("cap-two", d.host.Id).Id)
	w, sg := d.capWorker(t)
	drain(t, w)
	cmd := d.q(`SELECT command_id::text FROM sakuraops.commands`)
	if cmd == "" || sg.n.Load() != 1 {
		t.Fatalf("step one must be signed: %q, %d", cmd, sg.n.Load())
	}
	d.finishCommand(cmd)

	d.e.reportCaps(d.host.Id, "agent.ping@1") // the agent restarts with a smaller allow-list
	drain(t, w)
	if s := d.stepOf(run.Id, 0); s.State != "succeeded" {
		t.Fatalf("step one: %+v", s)
	}
	if s := d.stepOf(run.Id, 1); s.State != "blocked" || s.Reason == nil || *s.Reason != "capability_missing" || s.Command != nil {
		t.Fatalf("step two must be blocked with the capability reason: %+v", s)
	}
	if st, why := d.hostRunOf(run.Id); st != "blocked" || why != "capability_missing" {
		t.Fatalf("host run: %s %s", st, why)
	}
	if sg.n.Load() != 1 || d.count(`SELECT count(*) FROM sakuraops.commands`) != 1 {
		t.Fatalf("step two must not be signed: %d signer calls", sg.n.Load())
	}
}

// TestWorkerIdentityReplacedAndUnknownSet: after run start the identity is replaced; the new one has no set (real action: unknown, blocked).
func TestWorkerIdentityReplacedAndUnknownSet(t *testing.T) {
	d := newDelWorld(t)
	d.e.reportCaps(d.host.Id, "linux.facts@1")
	run := d.run(d.mustPlanBuiltin("linux-facts").Id)
	d.replaceIdentity()

	w, sg := d.capWorker(t)
	drain(t, w)
	if st, why := d.hostRunOf(run.Id); st != "blocked" || why != "capability_unknown" {
		t.Fatalf("host run: %s %s", st, why)
	}
	if sg.n.Load() != 0 || d.count(`SELECT count(*) FROM sakuraops.commands`) != 0 {
		t.Fatal("nothing may be signed")
	}
}

// TestWorkerSimulatorExemptionIsNarrow: on a lab host an identity that never reported may still run the simulator (capability_unknown
// only); a REPORTED set without the action is enforced for the simulator too.
func TestWorkerSimulatorExemptionIsNarrow(t *testing.T) {
	d := newDelWorld(t)
	run := d.run(d.plan("cap-two", d.host.Id).Id) // identity without any connection row: never reported, lab host
	w, sg := d.capWorker(t)
	drain(t, w)
	if sg.n.Load() != 1 || d.count(`SELECT count(*) FROM sakuraops.commands WHERE status = 'ready'`) != 1 {
		t.Fatalf("a lab simulator step with an unknown set is exempt and signed: %d", sg.n.Load())
	}
	d.finishCommand(d.q(`SELECT command_id::text FROM sakuraops.commands`))
	d.e.reportCaps(d.host.Id, "agent.ping@1") // now REPORTED, without the simulator action
	drain(t, w)
	if s := d.stepOf(run.Id, 1); s.State != "blocked" || s.Reason == nil || *s.Reason != "capability_missing" {
		t.Fatalf("a reported set is enforced for the simulator: %+v", s)
	}
}

// --- gateway: before each command is offered ------------------------------------------------------

// readyCommand makes a run of the two-step simulator task and lets the worker sign step one (the host is a lab host with no reported
// set, the simulator exemption). It returns the run, the command and the agent identity (with a connection row, epoch 1, stream open).
func (d *delWorld) readyCommand(t *testing.T) (runID, cmd, agent string) {
	t.Helper()
	runID = d.run(d.plan("cap-two", d.host.Id).Id).Id
	w, _ := d.capWorker(t)
	drain(t, w)
	cmd = d.q(`SELECT command_id::text FROM sakuraops.commands`)
	if cmd == "" {
		t.Fatal("no command was signed")
	}
	agent = d.e.reportCaps(d.host.Id, echoCap)
	d.openStream(agent)
	return runID, cmd, agent
}

func (d *delWorld) openStream(agent string) {
	d.exec(`UPDATE sakuraops.agent_connections SET state = 'connected', stream_open = true, gateway_instance_id = 'gw-cap', connected_at = now(), last_heartbeat_at = now() WHERE agent_id = $1`, agent)
}

func (d *delWorld) epoch(agent string) uint64 {
	var n uint64
	d.suMu.Lock()
	defer d.suMu.Unlock()
	if err := d.su().QueryRow(context.Background(), `SELECT epoch FROM sakuraops.agent_connections WHERE agent_id = $1`, agent).Scan(&n); err != nil {
		d.e.t.Fatal(describe(err))
	}
	return n
}

func (d *delWorld) cmdRow(cmd string) string {
	return d.q(`SELECT status || '/' || COALESCE(reason, '-') || '/' || offer_attempts || '/' || (offered_at IS NOT NULL)::text FROM sakuraops.commands WHERE command_id = $1`, cmd)
}

func (d *delWorld) markOffered(agent, cmd string, epoch uint64) (bool, error) {
	return gwsql.NewCommands(d.gst, gwsql.WithSimulator(task.SimulatorLab)).MarkOffered(context.Background(), agent, "gw-cap", epoch, cmd, time.Second)
}

func refusedErr(t *testing.T, err error) *server.OfferRefusedError {
	t.Helper()
	var ref *server.OfferRefusedError
	if !errors.As(err, &ref) {
		t.Fatalf("want an *OfferRefusedError, got %v", err)
	}
	return ref
}

// TestGatewayOffersACommandOnlyWhileTheAgentReportsItsAction: the positive path and every negative one of the delivery check.
func TestGatewayOffersACommandOnlyWhileTheAgentReportsItsAction(t *testing.T) {
	t.Run("supported: offered", func(t *testing.T) {
		d := newDelWorld(t)
		_, cmd, agent := d.readyCommand(t)
		ok, err := d.markOffered(agent, cmd, d.epoch(agent))
		if err != nil || !ok {
			t.Fatalf("%v %v", ok, err)
		}
		if got := d.cmdRow(cmd); got != "offered/-/1/true" {
			t.Fatalf("command: %s", got)
		}
	})

	t.Run("dropped between signing and delivery: rejected, never offered, the step fails closed with the reason", func(t *testing.T) {
		d := newDelWorld(t)
		runID, cmd, agent := d.readyCommand(t)
		d.e.reportCaps(d.host.Id) // a Hello after signing: the agent supports nothing
		ok, err := d.markOffered(agent, cmd, d.epoch(agent))
		ref := refusedErr(t, err)
		if ok || ref.Code != "capability_missing" || !ref.Rejected || ref.Action != echoCap {
			t.Fatalf("%v %+v", ok, ref)
		}
		if got := d.cmdRow(cmd); got != "rejected/capability_missing/0/false" {
			t.Fatalf("command: %s", got)
		}
		w, _ := d.capWorker(t)
		drain(t, w)
		s := d.stepOf(runID, 0)
		if s.State != "failed" || s.Reason == nil || *s.Reason != "capability_missing" || s.Command == nil || s.Command.Reason == nil || *s.Command.Reason != "capability_missing" || s.Command.Status != apitypes.CommandStatusRejected {
			t.Fatalf("the run view must show the reason on the step and the command: %+v", s)
		}
		if st, why := d.hostRunOf(runID); st != "failed" || why != "capability_missing" {
			t.Fatalf("host run: %s %s", st, why)
		}
	})

	t.Run("unknown set: refused even for a simulator on a lab host (no exemption at delivery)", func(t *testing.T) {
		d := newDelWorld(t)
		_, cmd, agent := d.readyCommand(t)
		d.exec(`UPDATE sakuraops.agent_connections SET epoch = epoch + 1, action_capabilities = NULL, capabilities_reported_at = NULL WHERE agent_id = $1`, agent)
		ok, err := d.markOffered(agent, cmd, d.epoch(agent))
		if ref := refusedErr(t, err); ok || ref.Code != "capability_unknown" || !ref.Rejected {
			t.Fatalf("%v %+v", ok, ref)
		}
		if got := d.cmdRow(cmd); got != "rejected/capability_unknown/0/false" {
			t.Fatalf("command: %s", got)
		}
	})

	t.Run("identity no longer active: unknown", func(t *testing.T) {
		d := newDelWorld(t)
		_, cmd, agent := d.readyCommand(t)
		d.exec(`UPDATE sakuraops.agent_identities SET state = 'revoked', revoked_at = now(), revoked_reason = 'replaced' WHERE id = $1`, agent)
		// The revocation already closes the stream (the old fence); reopen it to show the capability rule alone refuses.
		d.openStream(agent)
		ok, err := d.markOffered(agent, cmd, d.epoch(agent))
		if ref := refusedErr(t, err); ok || ref.Code != "capability_unknown" {
			t.Fatalf("%v %+v", ok, ref)
		}
	})

	t.Run("a stale stream (old epoch) is fenced first and decides nothing", func(t *testing.T) {
		d := newDelWorld(t)
		_, cmd, agent := d.readyCommand(t)
		old := d.epoch(agent)
		d.e.reportCaps(d.host.Id) // Hello: epoch + 1, nothing supported
		ok, err := d.markOffered(agent, cmd, old)
		if ok || err != nil {
			t.Fatalf("a stale epoch is the old fence (false, nil): %v %v", ok, err)
		}
		if got := d.cmdRow(cmd); got != "ready/-/0/false" {
			t.Fatalf("the stale stream must not reject the command: %s", got)
		}
		if _, err := d.markOffered(agent, cmd, d.epoch(agent)); refusedErr(t, err).Code != "capability_missing" {
			t.Fatal("the stream of the new epoch is refused")
		}
	})

	t.Run("an already offered command is left alone and not offered again", func(t *testing.T) {
		d := newDelWorld(t)
		_, cmd, agent := d.readyCommand(t)
		if ok, err := d.markOffered(agent, cmd, d.epoch(agent)); err != nil || !ok {
			t.Fatalf("%v %v", ok, err)
		}
		d.e.reportCaps(d.host.Id)
		ok, err := d.markOffered(agent, cmd, d.epoch(agent))
		if ref := refusedErr(t, err); ok || ref.Rejected || ref.Code != "capability_missing" {
			t.Fatalf("%v %+v", ok, ref)
		}
		if got := d.cmdRow(cmd); got != "offered/-/1/true" {
			t.Fatalf("an offered command may be held by the agent: it is neither rejected nor re-offered: %s", got)
		}
	})
}

// TestGatewayCheckAndHelloAreOrderedByTheConnectionRowLock: the delivery decision reads the epoch, the stream owner and the set under a
// FOR SHARE lock of the connection row, the row an accepted Hello updates. A Hello in flight (uncommitted) therefore makes the delivery
// wait; after the Hello commits the stream of the old epoch is fenced and the new epoch sees the new set. No offer can be marked on a set a
// concurrent Hello is replacing.
func TestGatewayCheckAndHelloAreOrderedByTheConnectionRowLock(t *testing.T) {
	d := newDelWorld(t)
	_, cmd, agent := d.readyCommand(t)
	old := d.epoch(agent)

	ctx := context.Background()
	hello := d.e.c.superConn(t, d.e.db)
	tx, err := hello.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE sakuraops.agent_connections SET epoch = epoch + 1, action_capabilities = '{}', capabilities_reported_at = now() WHERE agent_id = $1`, agent); err != nil {
		t.Fatal(describe(err))
	}
	type out struct {
		ok  bool
		err error
	}
	done := make(chan out, 1)
	go func() {
		ok, err := d.markOffered(agent, cmd, old)
		done <- out{ok, err}
	}()
	select {
	case o := <-done:
		t.Fatalf("the delivery must wait for the Hello in flight, it returned %+v", o)
	case <-time.After(500 * time.Millisecond):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case o := <-done:
		if o.ok || o.err != nil {
			t.Fatalf("after the Hello the old epoch is fenced: %+v", o)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the delivery never finished")
	}
	if got := d.cmdRow(cmd); got != "ready/-/0/false" {
		t.Fatalf("command: %s", got)
	}
	if _, err := d.markOffered(agent, cmd, d.epoch(agent)); refusedErr(t, err).Code != "capability_missing" {
		t.Fatal("the new epoch sees the new set")
	}
}

// TestGatewayNeverOffersOnASetThatAHelloHasReplaced: Hellos flip the set (supports / supports nothing) while the delivery runs in a loop
// on an already offered command (so a refusal does not end the loop). Every successful offer carries an epoch whose set contained the action.
func TestGatewayNeverOffersOnASetThatAHelloHasReplaced(t *testing.T) {
	d := newDelWorld(t)
	_, cmd, agent := d.readyCommand(t)
	if ok, err := d.markOffered(agent, cmd, d.epoch(agent)); err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	ctx := context.Background()
	hello := d.e.c.superConn(t, d.e.db)

	var mu sync.Mutex
	has := map[uint64]bool{d.epoch(agent): true} // epoch -> the set contained the action; written BEFORE the Hello's UPDATE
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		next, with := d.epoch(agent)+1, false
		for {
			select {
			case <-stop:
				return
			default:
			}
			mu.Lock()
			has[next] = with
			mu.Unlock()
			set := "{}"
			if with {
				set = "{" + echoCap + "}"
			}
			if _, err := hello.Exec(ctx, `UPDATE sakuraops.agent_connections SET epoch = epoch + 1, action_capabilities = $2::text[], capabilities_reported_at = now() WHERE agent_id = $1`, agent, set); err != nil {
				t.Error(describe(err))
				return
			}
			next, with = next+1, !with
			time.Sleep(3 * time.Millisecond)
		}
	}()

	offered, refused, fenced := 0, 0, 0
	end := time.Now().Add(4 * time.Second)
	for time.Now().Before(end) {
		e := d.epoch(agent)
		ok, err := d.markOffered(agent, cmd, e)
		var ref *server.OfferRefusedError
		switch {
		case errors.As(err, &ref):
			refused++
		case err != nil:
			t.Fatal(describe(err))
		case ok:
			offered++
			mu.Lock()
			good := has[e]
			mu.Unlock()
			if !good {
				t.Fatalf("offered on epoch %d whose set did not contain the action", e)
			}
			// the stored offer epoch is the one checked
			if got := d.q(`SELECT offer_epoch::text FROM sakuraops.commands WHERE command_id = $1`, cmd); got == "" {
				t.Fatal("offer epoch missing")
			}
		default:
			fenced++
		}
	}
	close(stop)
	wg.Wait()
	t.Logf("offered %d, refused %d, fenced %d", offered, refused, fenced)
	if offered == 0 || refused == 0 {
		t.Fatalf("the race did not exercise both outcomes: offered %d refused %d", offered, refused)
	}
}
