//go:build integration

package integration

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/plans"
	"github.com/MiyazakiTakara/sakura-ops/internal/signerclient"
	"github.com/MiyazakiTakara/sakura-ops/internal/signing"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
	"github.com/MiyazakiTakara/sakura-ops/internal/worker"
	wsql "github.com/MiyazakiTakara/sakura-ops/internal/worker/sqlstore"
)

// --- helpers -----------------------------------------------------------------------------------

// twoStepDoc: two plain steps (no `when`, no output references): signable, but only the first is signed by NEXT-018a.
func twoStepDoc(slug string) string {
	return fmt.Sprintf(`{"apiVersion":"sakuraops/v1","kind":"Task","metadata":{"id":%q,"version":1,"name":"Two steps"},`+
		`"steps":[{"id":"one","action":"sakura.simulator.echo","version":1,"with":{"message":"first"}},`+
		`{"id":"two","action":"sakura.simulator.echo","version":1,"with":{"message":"second"}}]}`, slug)
}

type runWorld struct {
	*planWorld
	sg     signerclient.Client
	pub    []byte
	slogs  *syncBuffer
	wst    *store.Store
	signed atomic.Int64 // calls the counting signer saw
}

func newRunWorld(t *testing.T) *runWorld { return newRunWorldOpts(t, authOpts{}) }

func newRunWorldOpts(t *testing.T, o authOpts) *runWorld {
	t.Helper()
	w := newPlanWorld(t, o)
	cl, pub, logs := startSignerProcess(t, w.e)
	st, _, err := store.OpenFromFile(context.Background(), writeDSNFile(t, w.e.c.workerDSN(w.e.db)), store.Options{ApplicationName: "sakuraops-it-worker"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	rw := &runWorld{planWorld: w, sg: cl, pub: pub, slogs: logs, wst: st}
	rw.identity(w.host.Id)
	return rw
}

// identity gives the host its active agent identity through the hub API.
func (rw *runWorld) identity(host string) string {
	rw.e.t.Helper()
	if r := rw.e.as(rw.a, "POST", "/api/v1/hosts/"+host+"/agent-identity", nil); r.code != 201 && r.code != 200 {
		rw.e.t.Fatalf("agent identity: %d %s", r.code, r.body)
	}
	return rw.val(`SELECT id::text FROM sakuraops.agent_identities WHERE host_id = $1 AND state = 'active'`, host)
}

func (rw *runWorld) val(sql string, args ...any) string {
	rw.e.t.Helper()
	var v *string
	if err := rw.e.c.superConn(rw.e.t, rw.e.db).QueryRow(context.Background(), sql, args...).Scan(&v); err != nil {
		rw.e.t.Fatalf("query %q: %s", sql, describe(err))
	}
	if v == nil {
		return ""
	}
	return *v
}

func (rw *runWorld) exec(sql string, args ...any) {
	rw.e.t.Helper()
	if _, err := rw.e.c.superConn(rw.e.t, rw.e.db).Exec(context.Background(), sql, args...); err != nil {
		rw.e.t.Fatalf("exec %q: %s", sql, describe(err))
	}
}

func (rw *runWorld) postRun(s session, plan, key string) resp {
	rw.e.t.Helper()
	return rw.e.as(s, "POST", "/api/v1/plans/"+plan+"/runs", nil, withHeader("Idempotency-Key", key))
}

func (rw *runWorld) mustRun(s session, plan string) apitypes.Run {
	rw.e.t.Helper()
	k, _ := newUUID()
	r := rw.postRun(s, plan, "key-"+k)
	if r.code != 201 {
		rw.e.t.Fatalf("create run: %d %s", r.code, r.body)
	}
	return decode[apitypes.Run](rw.e.t, r)
}

func (rw *runWorld) getRun(s session, id string) resp {
	return rw.e.as(s, "GET", "/api/v1/runs/"+id, nil)
}

type countSigner struct {
	rw *runWorld
	c  signerclient.Client
}

func (c countSigner) SignCommand(ctx context.Context, cmd, plan, host, step string) (signerclient.Signed, error) {
	c.rw.signed.Add(1)
	return c.c.SignCommand(ctx, cmd, plan, host, step)
}

func (rw *runWorld) worker(instance string, mut func(*worker.Config)) *worker.Worker {
	rw.e.t.Helper()
	cfg := worker.Config{Simulator: task.SimulatorLab, InstanceID: instance, Concurrency: 2, Lease: 30 * time.Second, Poll: 50 * time.Millisecond}
	if mut != nil {
		mut(&cfg)
	}
	w, err := worker.New(wsql.New(rw.wst, wsql.WithSimulator(task.SimulatorLab)), countSigner{rw, rw.sg}, cfg)
	if err != nil {
		rw.e.t.Fatal(err)
	}
	return w
}

// drain steps a worker until it finds nothing to do.
func drain(t *testing.T, w *worker.Worker) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if !w.Step(context.Background()) {
			return
		}
	}
	t.Fatal("the worker never ran out of work")
}

func (rw *runWorld) expireLeases() {
	rw.exec(`UPDATE sakuraops.host_runs SET lease_until = now() - interval '1 second' WHERE lease_until IS NOT NULL`)
}

// --- migration -------------------------------------------------------------------------------

func TestMigration00015Upgrade(t *testing.T) {
	c := sharedPG
	db := c.newDB(t)
	ctx := context.Background()
	if _, err := newRunner(t, c, db, migrationsUpTo(t, 14)).Up(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.superConn(t, db).Exec(ctx, `SELECT 1 FROM sakuraops.runs`); pgCode(err) != "42P01" {
		t.Fatalf("runs must not exist before 00015: %v", err)
	}
	applied, err := newRunner(t, c, db, migrationsUpTo(t, 15)).Up(ctx)
	if err != nil || len(applied) != 1 || applied[0].Version != 15 {
		t.Fatalf("upgrade must apply only 00015: %v %v", applied, err)
	}
	for _, tbl := range []string{"runs", "host_runs", "step_runs", "commands", "command_events", "outbox"} {
		if _, err := c.superConn(t, db).Exec(ctx, `SELECT 1 FROM sakuraops.`+tbl); err != nil {
			t.Fatal(err)
		}
	}
	app := mustConnect(t, c.appDSN(db))
	for _, a := range []string{"run.create", "run.cancel", "plan.create", "agent.freeze_clear"} {
		if _, err := app.Exec(ctx, `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code) VALUES (now(), $1, 'success', 'ok')`, a); err != nil {
			t.Errorf("audit action %s: %s", a, describe(err))
		}
	}
	if _, err := app.Exec(ctx, `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code) VALUES (now(), 'run.made_up', 'success', 'ok')`); pgCode(err) != "23514" {
		t.Errorf("unknown audit action accepted: %v", err)
	}
	if applied, err := newRunner(t, c, db, migrationsUpTo(t, 15)).Up(ctx); err != nil || len(applied) != 0 {
		t.Fatalf("second up: %v %v", applied, err)
	}
}

// --- creation --------------------------------------------------------------------------------

func TestRunCreateAndTheWorkerSignsTheFirstCommand(t *testing.T) {
	rw := newRunWorld(t)
	e := rw.e
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(map[string]any{"message": "hi"}), rw.host.Id))
	agent := rw.val(`SELECT id::text FROM sakuraops.agent_identities WHERE host_id = $1 AND state = 'active'`, rw.host.Id)

	r := rw.postRun(rw.bob, p.Id, "happy-path-key-1")
	if r.code != 201 || r.hdr.Get("Location") == "" {
		t.Fatalf("create run: %d %s", r.code, r.body)
	}
	run := decode[apitypes.Run](t, r)
	if run.State != apitypes.RunStateQueued || run.PlanId != p.Id || run.CreatedBy != p.CreatedBy || run.StartedAt != nil {
		t.Fatalf("run: %+v", run)
	}
	hrs := *run.HostRuns
	if len(hrs) != 1 || hrs[0].State != apitypes.HostRunStateQueued || hrs[0].StepCount != 1 || len(hrs[0].Steps) != 1 || hrs[0].Steps[0].State != apitypes.StepRunStatePending || hrs[0].Steps[0].Command != nil {
		t.Fatalf("host runs: %+v", hrs)
	}
	// One transaction: run, host run, step run, outbox row and audit row exist together; nothing has executed.
	if e.count(`SELECT count(*) FROM sakuraops.outbox WHERE kind = 'run.start' AND state = 'pending' AND ref = $1`, run.Id) != 1 ||
		e.count(`SELECT count(*) FROM sakuraops.commands`) != 0 || rw.signed.Load() != 0 {
		t.Fatal("creation must queue exactly one outbox row and sign nothing")
	}
	if !hasAudit(e.audit("run.create"), "run.create", "success", "ok") {
		t.Fatal("run.create is not audited")
	}

	w := rw.worker("w-1", nil)
	drain(t, w)

	got := decode[apitypes.Run](t, rw.getRun(rw.bob, run.Id))
	if got.State != apitypes.RunStateRunning || got.StartedAt == nil {
		t.Fatalf("run after the worker: %+v", got)
	}
	h := (*got.HostRuns)[0]
	if h.State != apitypes.HostRunStateRunning || h.Steps[0].State != apitypes.StepRunStateReady || h.Steps[0].Command == nil || h.Steps[0].Command.Status != apitypes.CommandStatusReady {
		t.Fatalf("host run after the worker: %+v", h)
	}
	// The stored command is the signer's own envelope, bound to the host's active agent identity and to this plan; it verifies.
	var env, sig []byte
	var cmdAgent, key string
	if err := e.c.superConn(t, e.db).QueryRow(context.Background(), `SELECT envelope, signature, agent_id::text, key_id FROM sakuraops.commands WHERE command_id = $1`, h.Steps[0].Command.CommandId).Scan(&env, &sig, &cmdAgent, &key); err != nil {
		t.Fatal(err)
	}
	trust, _ := signing.NewTrustSet(rw.pub)
	cmd, err := signing.VerifyCommand(env, sig, trust, time.Now(), signing.Options{ExpectHostID: rw.host.Id, ExpectAgentID: agent, RequireAgentID: true})
	if err != nil || cmd.PlanDigest != p.Digest || cmd.CommandID != h.Steps[0].Command.CommandId || cmdAgent != agent || key != cmd.KeyID {
		t.Fatalf("stored command does not verify or is bound wrongly: %v %+v", err, cmd)
	}
	if e.count(`SELECT count(*) FROM sakuraops.signer_journal`) != 1 || rw.signed.Load() != 1 {
		t.Fatal("exactly one command must have been signed")
	}
	// The API never returns the signed bytes.
	if body := string(rw.getRun(rw.bob, run.Id).body); strings.Contains(body, "envelope") || strings.Contains(body, "signature") || strings.Contains(body, string(env[:20])) {
		t.Fatalf("the run view leaks signed bytes: %s", body)
	}
	if w.Stats().FenceLost != 0 || w.Stats().Signed != 1 {
		t.Fatalf("stats: %+v", w.Stats())
	}
	// A second pass does nothing: the step is ready and waits for delivery (NEXT-018b).
	drain(t, w)
	if e.count(`SELECT count(*) FROM sakuraops.commands`) != 1 || rw.signed.Load() != 1 {
		t.Fatal("a ready step must not be signed again")
	}
}

func TestRunIdempotency(t *testing.T) {
	rw := newRunWorld(t)
	e := rw.e
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	p2 := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))

	first := rw.postRun(rw.bob, p.Id, "idempotent-key-1")
	if first.code != 201 {
		t.Fatalf("%d %s", first.code, first.body)
	}
	a := decode[apitypes.Run](t, first)
	again := rw.postRun(rw.bob, p.Id, "idempotent-key-1")
	if again.code != 200 || decode[apitypes.Run](t, again).Id != a.Id {
		t.Fatalf("replay: %d %s", again.code, again.body)
	}
	if e.count(`SELECT count(*) FROM sakuraops.runs`) != 1 || e.count(`SELECT count(*) FROM sakuraops.outbox`) != 1 {
		t.Fatal("a replay must not create anything")
	}
	// Same key, different request: 409, nothing created, audited.
	if r := rw.postRun(rw.bob, p2.Id, "idempotent-key-1"); r.code != 409 || r.errCode() != "idempotency_conflict" {
		t.Fatalf("same key, other plan: %d %s", r.code, r.body)
	}
	// Another key for a plan that already has a run: 409 plan_already_run.
	if r := rw.postRun(rw.bob, p.Id, "idempotent-key-2"); r.code != 409 || r.errCode() != "plan_already_run" {
		t.Fatalf("second run of a plan: %d %s", r.code, r.body)
	}
	if e.count(`SELECT count(*) FROM sakuraops.runs`) != 1 {
		t.Fatal("no extra run")
	}
	// A replay is returned even after the plan went stale (the key names the run that exists).
	if r := e.as(rw.a, "POST", "/api/v1/hosts/"+rw.host.Id+"/suspend", map[string]string{"reason": "other"}); r.code != 200 {
		t.Fatalf("suspend: %d %s", r.code, r.body)
	}
	if r := rw.postRun(rw.bob, p.Id, "idempotent-key-1"); r.code != 200 {
		t.Fatalf("replay after the plan went stale: %d %s", r.code, r.body)
	}
	// Header shape.
	for name, opt := range map[string]reqOpt{"missing": withoutHeader("Idempotency-Key"), "short": withHeader("Idempotency-Key", "abc"),
		"bad characters": withHeader("Idempotency-Key", "key with spaces!!"), "long": withHeader("Idempotency-Key", strings.Repeat("k", 129))} {
		if r := e.as(rw.bob, "POST", "/api/v1/plans/"+p2.Id+"/runs", nil, opt); r.code != 400 {
			t.Errorf("%s key: %d %s", name, r.code, r.body)
		}
	}
	if r := e.as(rw.bob, "POST", "/api/v1/plans/"+p2.Id+"/runs", `{"x":1}`, withHeader("Idempotency-Key", "valid-key-xyz")); r.code != 400 {
		t.Errorf("a body with members must be refused: %d %s", r.code, r.body)
	}
	if !hasAudit(e.audit("run.create"), "run.create", "failure", "idempotency_conflict") {
		t.Error("the idempotency conflict is not audited")
	}
}

func TestRunConcurrentCreateWithTheSameKeyCreatesOne(t *testing.T) {
	rw := newRunWorld(t)
	p := rw.e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	var wg sync.WaitGroup
	codes := make([]int, 8)
	ids := make([]string, 8)
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := rw.postRun(rw.bob, p.Id, "concurrent-key-1")
			codes[i] = r.code
			if r.code == 200 || r.code == 201 {
				ids[i] = decode[apitypes.Run](t, r).Id
			}
		}()
	}
	wg.Wait()
	created := 0
	for i, c := range codes {
		if c == 201 {
			created++
		} else if c != 200 {
			t.Errorf("request %d: %d", i, c)
		}
		if ids[i] != ids[0] {
			t.Errorf("different run ids: %v", ids)
		}
	}
	if created != 1 || rw.e.count(`SELECT count(*) FROM sakuraops.runs`) != 1 {
		t.Fatalf("created %d, rows %d", created, rw.e.count(`SELECT count(*) FROM sakuraops.runs`))
	}
	// Different keys racing for one plan: exactly one wins.
	p2 := rw.e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	codes = make([]int, 6)
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = rw.postRun(rw.bob, p2.Id, fmt.Sprintf("racing-key-%d", i)).code
		}()
	}
	wg.Wait()
	wins := 0
	for _, c := range codes {
		if c == 201 {
			wins++
		} else if c != 409 {
			t.Errorf("unexpected %d", c)
		}
	}
	if wins != 1 {
		t.Fatalf("a plan must start exactly one run, got %d", wins)
	}
}

func TestRunRefusesAStalePlan(t *testing.T) {
	rw := newRunWorld(t)
	e := rw.e
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	if r := e.as(rw.a, "POST", "/api/v1/hosts/"+rw.host.Id+"/suspend", map[string]string{"reason": "other"}); r.code != 200 {
		t.Fatalf("suspend: %d %s", r.code, r.body)
	}
	r := rw.postRun(rw.bob, p.Id, "stale-plan-key-1")
	if r.code != 409 || r.errCode() != "plan_stale" {
		t.Fatalf("%d %s", r.code, r.body)
	}
	c := decode[apitypes.RunConflictError](t, r)
	if c.Reasons == nil || len(*c.Reasons) == 0 || (*c.Reasons)[0] != apitypes.PlanReasonHostStateChanged {
		t.Fatalf("reasons: %+v", c.Reasons)
	}
	if e.count(`SELECT count(*) FROM sakuraops.runs`) != 0 || e.count(`SELECT count(*) FROM sakuraops.outbox`) != 0 {
		t.Fatal("a stale plan creates nothing")
	}
	// Cancelled and expired plans are stale too.
	rw2 := newRunWorld(t)
	p2 := rw2.e.mustPlan(rw2.bob, planBody("echo-plan", inputs(nil), rw2.host.Id))
	if r := rw2.e.as(rw2.bob, "POST", "/api/v1/plans/"+p2.Id+"/cancel", nil); r.code != 200 {
		t.Fatal(r.code)
	}
	if r := rw2.postRun(rw2.bob, p2.Id, "cancelled-plan-1"); r.code != 409 || r.errCode() != "plan_stale" {
		t.Fatalf("cancelled: %d %s", r.code, r.body)
	}
	short := planBody("echo-plan", inputs(nil), rw2.host.Id)
	short["ttl_seconds"] = 60
	p3 := rw2.e.mustPlan(rw2.bob, short)
	rw2.e.advance(2 * time.Minute)
	if r := rw2.postRun(rw2.bob, p3.Id, "expired-plan-1"); r.code != 409 || r.errCode() != "plan_stale" {
		t.Fatalf("expired: %d %s", r.code, r.body)
	}
}

func TestRunRefusesRuntimeParams(t *testing.T) {
	rw := newRunWorld(t)
	e := rw.e
	e.mustPublish(rw.a, multiStepDoc("multi"))
	p := e.mustPlan(rw.bob, planBody("multi", nil, rw.host.Id))
	r := rw.postRun(rw.bob, p.Id, "runtime-params-1")
	if r.code != 422 || r.errCode() != "runtime_params_unsupported" {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if e := decode[apitypes.RunRefusedError](t, r); e.StepId == nil || *e.StepId != "two" {
		t.Fatalf("step: %+v", e.StepId)
	}
	if e.count(`SELECT count(*) FROM sakuraops.runs`) != 0 {
		t.Fatal("nothing is created")
	}
	if !hasAudit(e.audit("run.create"), "run.create", "failure", "runtime_params_unsupported") {
		t.Fatal("the refusal is not audited")
	}
}

func TestRunPermissionsVisibilityAndTokens(t *testing.T) {
	rw := newRunWorld(t)
	e := rw.e
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	// carol is a viewer: host.read but no run.plan.
	if r := rw.postRun(rw.ca, p.Id, "carol-key-0001"); r.code != 403 {
		t.Fatalf("viewer: %d %s", r.code, r.body)
	}
	// dave is an operator but not the plan's creator: the plan is invisible to him (no run.cancel.any).
	e.addUser("dave", "dave correct horse battery", false)
	e.give("dave", "operator", "allow", "")
	dave := e.mustLogin("dave", "dave correct horse battery")
	if r := rw.postRun(dave, p.Id, "dave-key-0001"); r.code != 404 {
		t.Fatalf("another operator: %d %s", r.code, r.body)
	}
	if r := rw.postRun(rw.bob, "00000000-0000-4000-8000-000000000000", "unknown-plan-1"); r.code != 404 {
		t.Fatalf("unknown plan: %d", r.code)
	}
	run := rw.mustRun(rw.bob, p.Id)

	// Reads: the creator, and run.cancel.any on every target (alice, the administrator); nobody else.
	if r := rw.getRun(rw.bob, run.Id); r.code != 200 {
		t.Fatalf("creator: %d", r.code)
	}
	if r := rw.getRun(rw.a, run.Id); r.code != 200 {
		t.Fatalf("admin: %d", r.code)
	}
	for name, s := range map[string]session{"viewer": rw.ca, "other operator": dave} {
		if r := rw.getRun(s, run.Id); r.code != 404 {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
	}
	if r := rw.getRun(rw.bob, "not-a-uuid"); r.code != 404 {
		t.Errorf("malformed id: %d", r.code)
	}
	list := decode[apitypes.RunPage](t, e.as(rw.bob, "GET", "/api/v1/runs", nil))
	if len(list.Items) != 1 || list.Items[0].Id != run.Id || list.Items[0].HostRuns != nil {
		t.Fatalf("list: %+v", list)
	}
	if l := decode[apitypes.RunPage](t, e.as(rw.ca, "GET", "/api/v1/runs", nil)); len(l.Items) != 0 {
		t.Fatalf("a viewer lists nothing: %+v", l)
	}
	// Losing read access to the target hides the run.
	g := e.superGroup("g")
	e.give("bob", "operator", "deny", g)
	rw.exec(`INSERT INTO sakuraops.host_group_members (host_id, group_id) VALUES ($1, $2)`, rw.host.Id, g)
	bob2 := e.mustLogin("bob", bobPW)
	if r := rw.getRun(bob2, run.Id); r.code != 404 {
		t.Fatalf("a denied target hides the run: %d", r.code)
	}

	// Tokens are refused on every run route; so is no session.
	for _, c := range []struct{ m, path string }{{"POST", "/api/v1/plans/" + p.Id + "/runs"}, {"GET", "/api/v1/runs"}, {"GET", "/api/v1/runs/" + run.Id}} {
		if r := e.do(c.m, c.path, nil, withHeader("Authorization", "Bearer abc"), withHeader("Idempotency-Key", "token-key-0001")); r.code != 403 || r.errCode() != "token_not_allowed" {
			t.Errorf("%s %s with a token: %d %s", c.m, c.path, r.code, r.body)
		}
		if r := e.do(c.m, c.path, nil, withHeader("Idempotency-Key", "nosession-key1")); r.code != 401 {
			t.Errorf("%s %s without a session: %d", c.m, c.path, r.code)
		}
	}
}

// --- the worker ----------------------------------------------------------------------------------

func TestWorkerBlocksAHostThatWentStaleAfterCreation(t *testing.T) {
	rw := newRunWorld(t)
	e := rw.e
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	run := rw.mustRun(rw.bob, p.Id)
	// The host is suspended after the run was queued and before the worker looks at it.
	if r := e.as(rw.a, "POST", "/api/v1/hosts/"+rw.host.Id+"/suspend", map[string]string{"reason": "other"}); r.code != 200 {
		t.Fatalf("suspend: %d %s", r.code, r.body)
	}
	w := rw.worker("w-1", nil)
	drain(t, w)
	if rw.signed.Load() != 0 || e.count(`SELECT count(*) FROM sakuraops.signer_journal`) != 0 || e.count(`SELECT count(*) FROM sakuraops.commands`) != 0 {
		t.Fatal("a stale host must never reach the signer")
	}
	got := decode[apitypes.Run](t, rw.getRun(rw.bob, run.Id))
	h := (*got.HostRuns)[0]
	if h.State != apitypes.HostRunStateBlocked || h.Reason == nil || *h.Reason != "host_state_changed" || h.Steps[0].State != apitypes.StepRunStateBlocked || got.State != apitypes.RunStateFailed || got.FinishedAt == nil {
		t.Fatalf("run: %+v host: %+v", got, h)
	}
	if w.Stats().Stale != 1 {
		t.Fatalf("stats: %+v", w.Stats())
	}
	// Terminal states are final: resuming the host does not revive the run.
	drain(t, w)
	if rw.val(`SELECT state FROM sakuraops.host_runs`) != "blocked" {
		t.Fatal("a blocked host run stays blocked")
	}
}

func TestWorkerBlocksWhenThePlanIsCancelled(t *testing.T) {
	rw := newRunWorld(t)
	p := rw.e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	run := rw.mustRun(rw.bob, p.Id)
	if r := rw.e.as(rw.bob, "POST", "/api/v1/plans/"+p.Id+"/cancel", nil); r.code != 200 {
		t.Fatal(r.code)
	}
	drain(t, rw.worker("w-1", nil))
	if rw.val(`SELECT reason FROM sakuraops.host_runs WHERE run_id = $1`, run.Id) != "cancelled" || rw.signed.Load() != 0 {
		t.Fatal("a cancelled plan blocks the host run without a signer call")
	}
}

func TestWorkerBlocksAHostWithoutAnAgentIdentity(t *testing.T) {
	rw := newRunWorld(t)
	h2 := rw.e.activeHost(rw.a, "lab-02", "lab") // no identity
	p := rw.e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), h2.Id))
	rw.mustRun(rw.bob, p.Id)
	drain(t, rw.worker("w-1", nil))
	if rw.val(`SELECT state || '/' || reason FROM sakuraops.host_runs`) != "blocked/agent_not_enrolled" || rw.e.count(`SELECT count(*) FROM sakuraops.commands`) != 0 {
		t.Fatalf("host run: %s", rw.val(`SELECT state || '/' || coalesce(reason, '') FROM sakuraops.host_runs`))
	}
}

func TestWorkerPerHostLockQueuesTheSecondRun(t *testing.T) {
	rw := newRunWorld(t)
	e := rw.e
	pa := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	pb := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	ra, rb := rw.mustRun(rw.bob, pa.Id), rw.mustRun(rw.bob, pb.Id)
	w := rw.worker("w-1", nil)
	drain(t, w)
	// Both runs are started; exactly one host run holds the host (which one is a matter of queue order: both were created in the
	// same instant of the fake clock), the other waits queued.
	first, second := ra, rb
	if rw.val(`SELECT state FROM sakuraops.host_runs WHERE run_id = $1`, ra.Id) != "running" {
		first, second = rb, ra
	}
	if rw.val(`SELECT state FROM sakuraops.host_runs WHERE run_id = $1`, first.Id) != "running" || rw.val(`SELECT state FROM sakuraops.host_runs WHERE run_id = $1`, second.Id) != "queued" {
		t.Fatal("the second run must wait queued while the first holds the host")
	}
	if rw.val(`SELECT state FROM sakuraops.runs WHERE id = $1`, second.Id) != "running" || e.count(`SELECT count(*) FROM sakuraops.commands`) != 1 {
		t.Fatal("the second run is started but its host run is not claimed; only one command exists")
	}
	ra, rb = first, second
	// The database refuses two running host runs on one host, whoever asks.
	if _, err := e.c.superConn(t, e.db).Exec(context.Background(), `UPDATE sakuraops.host_runs SET state = 'running', started_at = now(), fence = fence + 1, lease_owner = 'x', lease_until = now() + interval '1 minute' WHERE run_id = $1`, rb.Id); pgCode(err) != "23505" {
		t.Fatalf("the partial unique index must refuse: %v", err)
	}
	// The first run finishes (018b will do it from results; here the owner role simulates it).
	rw.exec(`UPDATE sakuraops.step_runs SET state = 'running' WHERE host_run_id IN (SELECT id FROM sakuraops.host_runs WHERE run_id = $1)`, ra.Id)
	rw.exec(`UPDATE sakuraops.step_runs SET state = 'succeeded' WHERE host_run_id IN (SELECT id FROM sakuraops.host_runs WHERE run_id = $1)`, ra.Id)
	rw.exec(`UPDATE sakuraops.host_runs SET state = 'succeeded', finished_at = now() WHERE run_id = $1`, ra.Id)
	rw.exec(`UPDATE sakuraops.runs SET state = 'succeeded', finished_at = now() WHERE id = $1`, ra.Id)
	drain(t, w)
	if rw.val(`SELECT state FROM sakuraops.host_runs WHERE run_id = $1`, rb.Id) != "running" || e.count(`SELECT count(*) FROM sakuraops.commands`) != 2 {
		t.Fatal("the queued run must go on once the host is free")
	}
}

func TestWorkerFencingLateWorkerIsANoOp(t *testing.T) {
	rw := newRunWorld(t)
	e := rw.e
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	rw.mustRun(rw.bob, p.Id)
	ctx := context.Background()
	a := wsql.New(rw.wst, wsql.WithSimulator(task.SimulatorLab))
	if n, err := a.StartRuns(ctx, time.Now()); err != nil || n != 1 {
		t.Fatalf("start: %d %v", n, err)
	}
	c1, ok, err := a.Claim(ctx, "worker-a", 30*time.Second, time.Now())
	if err != nil || !ok || c1.Fence != 1 {
		t.Fatalf("claim a: %+v %v %v", c1, ok, err)
	}
	// Nobody else can take a live claim.
	if _, ok, _ := a.Claim(ctx, "worker-b", 30*time.Second, time.Now()); ok {
		t.Fatal("a claimed host run must not be claimed twice")
	}
	prep, err := a.Prepare(ctx, c1, time.Now(), task.AvailabilityFor(task.SimulatorLab))
	if err != nil || prep.Kind != worker.PrepareSign || prep.CommandID == "" {
		t.Fatalf("prepare: %+v %v", prep, err)
	}
	// A's lease runs out (it is stuck); B takes over with a higher fence and the same reserved command id.
	rw.expireLeases()
	c2, ok, err := a.Claim(ctx, "worker-b", 30*time.Second, time.Now())
	if err != nil || !ok || c2.Fence != 2 || c2.Owner != "worker-b" {
		t.Fatalf("takeover: %+v %v %v", c2, ok, err)
	}
	prep2, err := a.Prepare(ctx, c2, time.Now(), task.AvailabilityFor(task.SimulatorLab))
	if err != nil || prep2.CommandID != prep.CommandID {
		t.Fatalf("takeover must reuse the command id: %+v %v", prep2, err)
	}
	// The late worker A wakes up. Every one of its writes is a no-op.
	sg, err := rw.sg.SignCommand(ctx, prep.CommandID, prep.PlanID, c1.HostID, prep.StepID)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := signing.ParseCommand(sg.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	cmd := worker.StoredCommand{AgentID: *parsed.AgentID, Envelope: sg.Envelope, Signature: sg.Signature, KeyID: sg.KeyID, Digest: signing.Digest(sg.Envelope), ExpiresAt: parsed.ExpiresAt}
	before := rw.val(`SELECT state || '/' || fence || '/' || lease_owner FROM sakuraops.host_runs`)
	for name, err := range map[string]error{
		"complete": a.Complete(ctx, c1, prep, cmd, time.Now()),
		"refuse":   a.Refuse(ctx, c1, prep, "blocked", "host_state_changed", time.Now()),
		"retry":    a.Retry(ctx, c1, 3, time.Now().Add(time.Hour), time.Now()),
		"release":  a.Release(ctx, c1),
	} {
		if !errors.Is(err, worker.ErrFenceLost) {
			t.Errorf("late %s: %v", name, err)
		}
	}
	if _, err := a.Prepare(ctx, c1, time.Now(), task.AvailabilityFor(task.SimulatorLab)); !errors.Is(err, worker.ErrFenceLost) {
		t.Errorf("late prepare: %v", err)
	}
	if after := rw.val(`SELECT state || '/' || fence || '/' || lease_owner FROM sakuraops.host_runs`); after != before || before != "running/2/worker-b" {
		t.Fatalf("the late worker changed state: %s -> %s", before, after)
	}
	if e.count(`SELECT count(*) FROM sakuraops.commands`) != 0 {
		t.Fatal("the late worker stored a command")
	}
	// The database refuses a stale fence even when the application would not: a command with the old fence.
	_, err = e.c.superConn(t, e.db).Exec(ctx, `INSERT INTO sakuraops.commands (command_id, step_run_id, host_run_id, plan_id, host_id, agent_id, fence, envelope, signature, key_id, envelope_digest, expires_at, created_at)
		SELECT $1, s.id, h.id, $2, h.host_id, $3, 1, $4, $5, $6, $7, now() + interval '1 minute', now() FROM sakuraops.host_runs h JOIN sakuraops.step_runs s ON s.host_run_id = h.id`,
		prep.CommandID, prep.PlanID, cmd.AgentID, cmd.Envelope, cmd.Signature, cmd.KeyID, cmd.Digest)
	if pgCode(err) != "23000" {
		t.Fatalf("a stale fence on a command must be refused by the trigger: %v", err)
	}
	// B finishes normally.
	if err := a.Complete(ctx, c2, prep2, cmd, time.Now()); err != nil {
		t.Fatalf("the current holder completes: %v", err)
	}
	if rw.val(`SELECT status FROM sakuraops.commands`) != "ready" || rw.val(`SELECT state FROM sakuraops.step_runs`) != "ready" || rw.val(`SELECT lease_owner FROM sakuraops.host_runs`) != "" {
		t.Fatal("the current holder's completion is not stored")
	}
}

func TestWorkerCrashAfterSigningReusesTheCommandID(t *testing.T) {
	rw := newRunWorld(t)
	e := rw.e
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	rw.mustRun(rw.bob, p.Id)
	// Worker A is killed after the signer answered and before it stored the answer.
	crash := rw.worker("w-crash", func(c *worker.Config) {
		c.Hooks.AfterSign = func(worker.Claim, worker.Prepared) error { return worker.ErrSimulatedCrash }
	})
	drain(t, crash)
	cmdID := rw.val(`SELECT command_id::text FROM sakuraops.step_runs`)
	if cmdID == "" || rw.val(`SELECT state FROM sakuraops.step_runs`) != "signing" || e.count(`SELECT count(*) FROM sakuraops.commands`) != 0 {
		t.Fatal("the command id must be persisted before the signer is called, and nothing else stored")
	}
	if rw.val(`SELECT command_id::text FROM sakuraops.signer_journal`) != cmdID {
		t.Fatal("the signer journalled the persisted command id")
	}
	journalEnv := rw.val(`SELECT encode(envelope, 'hex') FROM sakuraops.signer_journal`)
	// While the lease is alive nobody takes it over.
	other := rw.worker("w-b", nil)
	drain(t, other)
	if e.count(`SELECT count(*) FROM sakuraops.commands`) != 0 {
		t.Fatal("a live lease must be respected")
	}
	// The lease expires; another worker takes over with a higher fence.
	rw.expireLeases()
	drain(t, other)
	if rw.val(`SELECT command_id::text FROM sakuraops.commands`) != cmdID || e.count(`SELECT count(*) FROM sakuraops.commands`) != 1 {
		t.Fatal("the takeover must store the same command, not a second one")
	}
	if rw.val(`SELECT encode(envelope, 'hex') FROM sakuraops.commands`) != journalEnv || rw.val(`SELECT encode(envelope, 'hex') FROM sakuraops.signer_journal`) != journalEnv {
		t.Fatal("the signer must return the identical envelope for the same command id")
	}
	if e.count(`SELECT count(*) FROM sakuraops.signer_journal`) != 1 || rw.val(`SELECT fence::text FROM sakuraops.host_runs`) != "2" || rw.val(`SELECT state FROM sakuraops.step_runs`) != "ready" {
		t.Fatal("one journal row, fence 2, step ready")
	}
}

// A signed command whose validity ran out before the takeover stored it was never delivered: the step fails, it is not signed
// again and never treated as success.
func TestWorkerTakeoverAfterTheSignedCommandExpired(t *testing.T) {
	rw := newRunWorld(t)
	p := rw.e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	rw.mustRun(rw.bob, p.Id)
	drain(t, rw.worker("w-crash", func(c *worker.Config) {
		c.Hooks.AfterSign = func(worker.Claim, worker.Prepared) error { return worker.ErrSimulatedCrash }
	}))
	rw.expireLeases()
	// The takeover happens "later": the worker's clock is past the command's validity (the signer judges by its own clock, so move
	// the journal row's expiry into the past with the owner role, which is what time passing does).
	rw.exec(`ALTER TABLE sakuraops.signer_journal DISABLE TRIGGER ALL`)
	rw.exec(`UPDATE sakuraops.signer_journal SET expires_at = now() - interval '1 second', issued_at = now() - interval '2 minutes'`)
	rw.exec(`ALTER TABLE sakuraops.signer_journal ENABLE TRIGGER ALL`)
	drain(t, rw.worker("w-b", nil))
	if rw.val(`SELECT state || '/' || reason FROM sakuraops.step_runs`) != "failed/command_expired_unstored" ||
		rw.val(`SELECT state FROM sakuraops.host_runs`) != "failed" || rw.val(`SELECT state FROM sakuraops.runs`) != "failed" ||
		rw.e.count(`SELECT count(*) FROM sakuraops.commands`) != 0 {
		t.Fatal("an unstored, expired command fails the step and the run")
	}
}

type failingSigner struct{ calls atomic.Int64 }

func (f *failingSigner) SignCommand(context.Context, string, string, string, string) (signerclient.Signed, error) {
	f.calls.Add(1)
	return signerclient.Signed{}, errors.New("connection refused")
}

func TestWorkerRetriesWhenTheSignerIsDownThenFails(t *testing.T) {
	rw := newRunWorld(t)
	e := rw.e
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	rw.mustRun(rw.bob, p.Id)
	fs := &failingSigner{}
	w, err := worker.New(wsql.New(rw.wst, wsql.WithSimulator(task.SimulatorLab)), fs, worker.Config{Simulator: task.SimulatorLab, InstanceID: "w-1", Poll: 50 * time.Millisecond, MaxAttempts: 2})
	if err != nil {
		t.Fatal(err)
	}
	drain(t, w)
	if fs.calls.Load() != 1 || rw.val(`SELECT attempts::text FROM sakuraops.host_runs`) != "1" || rw.val(`SELECT state FROM sakuraops.host_runs`) != "running" ||
		rw.val(`SELECT next_attempt_at::text FROM sakuraops.host_runs`) == "" || rw.val(`SELECT lease_owner FROM sakuraops.host_runs`) != "" {
		t.Fatal("the first failure releases the claim and delays the retry")
	}
	drain(t, w) // the back-off has not passed
	if fs.calls.Load() != 1 {
		t.Fatal("the back-off must be respected")
	}
	rw.exec(`UPDATE sakuraops.host_runs SET next_attempt_at = now() - interval '1 second'`)
	drain(t, w)
	if rw.val(`SELECT state || '/' || reason FROM sakuraops.host_runs`) != "failed/signer_unavailable" || rw.val(`SELECT command_id::text FROM sakuraops.step_runs`) == "" || e.count(`SELECT count(*) FROM sakuraops.commands`) != 0 {
		t.Fatalf("after the last attempt the host run fails: %s", rw.val(`SELECT state || '/' || coalesce(reason, '') FROM sakuraops.host_runs`))
	}
}

func TestWorkersDrainManyHostsExactlyOnce(t *testing.T) {
	rw := newRunWorld(t)
	e := rw.e
	hosts := []string{rw.host.Id}
	for i := 0; i < 11; i++ {
		h := e.activeHost(rw.a, fmt.Sprintf("lab-x%02d", i), "lab")
		rw.identity(h.Id)
		hosts = append(hosts, h.Id)
	}
	e.mustPublish(rw.a, twoStepDoc("two-steps"))
	p := e.mustPlan(rw.bob, planBody("two-steps", nil, hosts...))
	run := rw.mustRun(rw.bob, p.Id)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		w := rw.worker(fmt.Sprintf("w-%d", i), func(c *worker.Config) { c.Concurrency = 3 })
		wg.Add(1)
		go func() { defer wg.Done(); _ = w.Run(ctx) }()
	}
	deadline := time.Now().Add(60 * time.Second)
	for e.count(`SELECT count(*) FROM sakuraops.commands`) < 12 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond) // anything that would sign twice has had time to
	cancel()
	wg.Wait()
	if n := e.count(`SELECT count(*) FROM sakuraops.commands`); n != 12 || e.count(`SELECT count(*) FROM sakuraops.signer_journal`) != 12 || rw.signed.Load() != 12 {
		t.Fatalf("commands %d journal %d signer calls %d", n, e.count(`SELECT count(*) FROM sakuraops.signer_journal`), rw.signed.Load())
	}
	// Only the first step of each host was signed; the second waits for the first result (NEXT-018b).
	if e.count(`SELECT count(*) FROM sakuraops.step_runs WHERE step_index = 0 AND state = 'ready'`) != 12 || e.count(`SELECT count(*) FROM sakuraops.step_runs WHERE step_index = 1 AND state = 'pending'`) != 12 {
		t.Fatal("step 0 ready, step 1 pending on every host")
	}
	if e.count(`SELECT count(*) FROM sakuraops.host_runs WHERE fence <> 1 OR lease_owner IS NOT NULL`) != 0 || rw.val(`SELECT state FROM sakuraops.runs WHERE id = $1`, run.Id) != "running" {
		t.Fatal("every host run was claimed once and released")
	}
}

func TestWorkerGracefulShutdownReleasesTheClaim(t *testing.T) {
	rw := newRunWorld(t)
	p := rw.e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	rw.mustRun(rw.bob, p.Id)
	entered := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	w, err := worker.New(wsql.New(rw.wst, wsql.WithSimulator(task.SimulatorLab)), blockingSigner{entered}, worker.Config{Simulator: task.SimulatorLab, InstanceID: "w-1", Concurrency: 1, Poll: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = w.Run(ctx) }()
	select {
	case <-entered:
	case <-time.After(30 * time.Second):
		t.Fatal("the worker never reached the signer")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the worker did not stop")
	}
	if rw.val(`SELECT coalesce(lease_owner, '-') FROM sakuraops.host_runs`) != "-" || rw.val(`SELECT state FROM sakuraops.host_runs`) != "running" || rw.val(`SELECT attempts::text FROM sakuraops.host_runs`) != "0" {
		t.Fatal("a graceful stop releases the lease without counting an attempt")
	}
	// Another worker continues at once, with the same reserved command id.
	id := rw.val(`SELECT command_id::text FROM sakuraops.step_runs`)
	drain(t, rw.worker("w-2", nil))
	if rw.val(`SELECT command_id::text FROM sakuraops.commands`) != id {
		t.Fatal("same command id after a graceful stop")
	}
}

type blockingSigner struct{ entered chan struct{} }

func (b blockingSigner) SignCommand(ctx context.Context, _, _, _, _ string) (signerclient.Signed, error) {
	close(b.entered)
	<-ctx.Done()
	return signerclient.Signed{}, ctx.Err()
}

// --- grants and triggers ---------------------------------------------------------------------------

func TestWorkerAndHubRoleGrantsOnTheRunTables(t *testing.T) {
	rw := newRunWorld(t)
	e := rw.e
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	rw.mustRun(rw.bob, p.Id)
	drain(t, rw.worker("w-1", nil))
	ctx := context.Background()
	wk := mustConnect(t, e.c.workerDSN(e.db))
	app := mustConnect(t, e.c.appDSN(e.db))
	sg := mustConnect(t, e.c.signerDSN(e.db))
	gw := mustConnect(t, e.c.gatewayDSN(e.db))
	denied := func(who string, c *pgx.Conn, sql string, args ...any) {
		t.Helper()
		if _, err := c.Exec(ctx, sql, args...); pgCode(err) != "42501" {
			t.Errorf("%s: %q must be a permission error, got %v", who, sql, err)
		}
	}
	allowed := func(who string, c *pgx.Conn, sql string, args ...any) {
		t.Helper()
		if _, err := c.Exec(ctx, sql, args...); err != nil {
			t.Errorf("%s: %q: %s", who, sql, describe(err))
		}
	}
	for _, sql := range []string{
		`SELECT count(*) FROM sakuraops.signer_journal`, `SELECT count(*) FROM sakuraops.signer_cancels`,
		`SELECT password_hash FROM sakuraops.users`, `SELECT alias FROM sakuraops.hosts`, `SELECT count(*) FROM sakuraops.audit_events`,
		// Migration 00025 grants only id, host_id and state of the identity and four columns of the connection row (the reported set).
		`SELECT revoked_reason FROM sakuraops.agent_identities`, `SELECT epoch FROM sakuraops.agent_connections`, `SELECT nonce_digest FROM sakuraops.agent_connections`,
		`UPDATE sakuraops.agent_connections SET action_capabilities = '{}'`, `UPDATE sakuraops.agent_identities SET state = 'revoked'`,
		`SELECT count(*) FROM sakuraops.command_events`,
		`INSERT INTO sakuraops.audit_events (occurred_at, action, result, code) VALUES (now(), 'run.create', 'success', 'ok')`,
		`UPDATE sakuraops.plans SET status = 'cancelled'`, `UPDATE sakuraops.hosts SET state = 'active'`, `UPDATE sakuraops.plan_targets SET host_env = 'prod'`,
		`INSERT INTO sakuraops.runs (id) VALUES (gen_random_uuid())`, `INSERT INTO sakuraops.host_runs (id) VALUES (gen_random_uuid())`,
		`INSERT INTO sakuraops.outbox (kind, ref, next_attempt_at, created_at) VALUES ('run.start', gen_random_uuid(), now(), now())`,
		`UPDATE sakuraops.runs SET plan_id = gen_random_uuid()`, `UPDATE sakuraops.runs SET created_by = created_by`,
		`UPDATE sakuraops.host_runs SET host_id = host_id`, `UPDATE sakuraops.host_runs SET run_id = run_id`, `UPDATE sakuraops.step_runs SET step_id = step_id`,
		`UPDATE sakuraops.commands SET offer_epoch = 1`, `UPDATE sakuraops.commands SET offered_at = now()`, `UPDATE sakuraops.commands SET envelope = envelope`,
		`INSERT INTO sakuraops.command_events (command_id, seq, kind, received_at) VALUES (gen_random_uuid(), 1, 'x', now())`,
		`DELETE FROM sakuraops.host_runs`, `DELETE FROM sakuraops.commands`, `TRUNCATE sakuraops.runs`,
		`CREATE TABLE sakuraops.x (i int)`, `SET ROLE sakuraops_migrator`, `SELECT sakuraops.schema_version() FROM sakuraops.agent_certificates`,
	} {
		denied("worker", wk, sql)
	}
	for _, sql := range []string{`SELECT count(*) FROM sakuraops.host_runs`, `SELECT count(*) FROM sakuraops.commands`, `SELECT envelope FROM sakuraops.commands`,
		`SELECT count(*) FROM sakuraops.plans`, `SELECT state FROM sakuraops.hosts`, `SELECT sakuraops.run_aggregate(gen_random_uuid())`,
		`SELECT id, host_id, state FROM sakuraops.agent_identities`, `SELECT agent_id, host_id, action_capabilities, capabilities_reported_at FROM sakuraops.agent_connections`} {
		allowed("worker", wk, sql)
	}
	// The hub reads commands without the signed bytes and never writes the queue state.
	for _, sql := range []string{`SELECT envelope FROM sakuraops.commands`, `SELECT signature FROM sakuraops.commands`, `SELECT * FROM sakuraops.commands`,
		`UPDATE sakuraops.host_runs SET state = 'cancelled'`, `UPDATE sakuraops.runs SET state = 'cancelled'`, `UPDATE sakuraops.step_runs SET state = 'cancelled'`,
		`UPDATE sakuraops.outbox SET state = 'done'`, `INSERT INTO sakuraops.commands (command_id) VALUES (gen_random_uuid())`,
		`DELETE FROM sakuraops.runs`, `INSERT INTO sakuraops.command_events (command_id, seq, kind, received_at) VALUES (gen_random_uuid(), 1, 'x', now())`,
		`UPDATE sakuraops.command_events SET kind = 'x'`, `DELETE FROM sakuraops.command_events`, `SELECT payload FROM sakuraops.command_events`, `INSERT INTO sakuraops.host_facts (host_id) VALUES (gen_random_uuid())`} {
		denied("hub", app, sql)
	}
	// NEXT-022 (migration 00019): the hub reads the result events of commands (never writes them) to show typed results.
	for _, sql := range []string{`SELECT command_id, status, key_id, expires_at, envelope_digest FROM sakuraops.commands`, `SELECT command_id, seq, payload, received_at FROM sakuraops.command_results`,
		`SELECT count(*) FROM sakuraops.host_facts`, `SELECT count(*) FROM sakuraops.runs`, `SELECT count(*) FROM sakuraops.outbox`} {
		allowed("hub", app, sql)
	}
	// Nobody else gets the queue.
	// (NEXT-018b: the signer reads id, plan_id, state of runs; the gateway reads what it delivers: see TestDeliveryRoleGrants.)
	for _, tbl := range []string{"runs", "host_runs", "step_runs", "commands", "outbox", "command_events"} {
		if tbl != "runs" {
			denied("signer", sg, `SELECT count(*) FROM sakuraops.`+tbl)
		}
		if tbl != "commands" && tbl != "command_events" {
			denied("gateway", gw, `SELECT count(*) FROM sakuraops.`+tbl)
		}
	}
}

func TestRunStateMachineTriggers(t *testing.T) {
	rw := newRunWorld(t)
	e := rw.e
	e.mustPublish(rw.a, twoStepDoc("two-steps"))
	p := e.mustPlan(rw.bob, planBody("two-steps", nil, rw.host.Id))
	run := rw.mustRun(rw.bob, p.Id)
	ctx := context.Background()
	su := e.c.superConn(t, e.db)
	refused := func(name, sql string, args ...any) {
		t.Helper()
		if _, err := su.Exec(ctx, sql, args...); pgCode(err) != "23000" && pgCode(err) != "23514" && pgCode(err) != "23505" {
			t.Errorf("%s: want an integrity error, got %v", name, err)
		}
	}
	ok := func(name, sql string, args ...any) {
		t.Helper()
		if _, err := su.Exec(ctx, sql, args...); err != nil {
			t.Errorf("%s: %s", name, describe(err))
		}
	}
	hr := rw.val(`SELECT id::text FROM sakuraops.host_runs WHERE run_id = $1`, run.Id)
	// Creation shape.
	e.mustPlan(rw.bob, planBody("two-steps", nil, rw.host.Id))
	refused("run without outbox row/hosts", `INSERT INTO sakuraops.runs (id, plan_id, created_by, idempotency_key, request_digest, created_at)
		SELECT gen_random_uuid(), p.id, p.created_by, 'trigger-key-1', 'sha256:' || repeat('0', 64), now() FROM sakuraops.plans p WHERE p.id <> $1 LIMIT 1`, p.Id)
	refused("delete", `DELETE FROM sakuraops.runs`)
	refused("truncate", `TRUNCATE sakuraops.host_runs CASCADE`)
	refused("host run inserted running", `INSERT INTO sakuraops.host_runs (id, run_id, host_id, state, step_count, created_at, started_at, fence) SELECT gen_random_uuid(), run_id, host_id, 'running', 2, now(), now(), 3 FROM sakuraops.host_runs`)
	// Illegal transitions.
	refused("queued -> succeeded", `UPDATE sakuraops.host_runs SET state = 'succeeded', finished_at = now() WHERE id = $1`, hr)
	refused("queued -> blocked", `UPDATE sakuraops.host_runs SET state = 'blocked', reason = 'x', finished_at = now() WHERE id = $1`, hr)
	refused("run queued -> succeeded", `UPDATE sakuraops.runs SET state = 'succeeded', started_at = now(), finished_at = now() WHERE id = $1`, run.Id)
	refused("step pending -> ready", `UPDATE sakuraops.step_runs SET state = 'ready' WHERE host_run_id = $1`, hr)
	// Claim: fence moves by one, with a lease.
	refused("fence jump", `UPDATE sakuraops.host_runs SET state = 'running', started_at = now(), fence = 5, lease_owner = 'x', lease_until = now() WHERE id = $1`, hr)
	refused("claim without lease", `UPDATE sakuraops.host_runs SET state = 'running', started_at = now(), fence = 1 WHERE id = $1`, hr)
	ok("run starts", `UPDATE sakuraops.runs SET state = 'running', started_at = now() WHERE id = $1`, run.Id)
	ok("claim", `UPDATE sakuraops.host_runs SET state = 'running', started_at = now(), fence = 1, lease_owner = 'x', lease_until = now() + interval '1 minute' WHERE id = $1`, hr)
	refused("fence goes down", `UPDATE sakuraops.host_runs SET fence = 0 WHERE id = $1`, hr)
	refused("immutable host", `UPDATE sakuraops.host_runs SET host_id = gen_random_uuid() WHERE id = $1`, hr)
	refused("run finishes with a running host run", `UPDATE sakuraops.runs SET state = 'failed', finished_at = now() WHERE id = $1`, run.Id)
	// Steps run in order.
	refused("step two before step one", `UPDATE sakuraops.step_runs SET state = 'signing', command_id = gen_random_uuid() WHERE host_run_id = $1 AND step_index = 1`, hr)
	refused("signing without a command id", `UPDATE sakuraops.step_runs SET state = 'signing' WHERE host_run_id = $1 AND step_index = 0`, hr)
	ok("step one signing", `UPDATE sakuraops.step_runs SET state = 'signing', command_id = gen_random_uuid() WHERE host_run_id = $1 AND step_index = 0`, hr)
	refused("command id changes", `UPDATE sakuraops.step_runs SET command_id = gen_random_uuid() WHERE host_run_id = $1 AND step_index = 0`, hr)
	refused("step two while one is signing", `UPDATE sakuraops.step_runs SET state = 'signing', command_id = gen_random_uuid() WHERE host_run_id = $1 AND step_index = 1`, hr)
	// Unknown never becomes success; terminal states are final.
	ok("host unknown", `UPDATE sakuraops.host_runs SET state = 'unknown', reason = 'lost', finished_at = now(), lease_owner = NULL, lease_until = NULL WHERE id = $1`, hr)
	refused("unknown -> succeeded", `UPDATE sakuraops.host_runs SET state = 'succeeded' WHERE id = $1`, hr)
	refused("unknown -> running", `UPDATE sakuraops.host_runs SET state = 'running' WHERE id = $1`, hr)
	refused("unknown host: reason changes", `UPDATE sakuraops.host_runs SET reason = 'other' WHERE id = $1`, hr)
	refused("run succeeded with an unknown host", `UPDATE sakuraops.runs SET state = 'succeeded', finished_at = now() WHERE id = $1`, run.Id)
	ok("run failed (aggregate of an unknown host)", `UPDATE sakuraops.runs SET state = 'failed', finished_at = now() WHERE id = $1`, run.Id)
	refused("finished run: state", `UPDATE sakuraops.runs SET state = 'running' WHERE id = $1`, run.Id)
	refused("finished run: time", `UPDATE sakuraops.runs SET finished_at = now() WHERE id = $1`, run.Id)
}

func TestRunAggregation(t *testing.T) {
	rw := newRunWorld(t)
	e := rw.e
	h2 := e.activeHost(rw.a, "lab-02", "lab")
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id, h2.Id))
	run := rw.mustRun(rw.bob, p.Id)
	ctx := context.Background()
	for _, c := range []struct{ a, b, want string }{
		{"succeeded", "succeeded", "succeeded"}, {"cancelled", "cancelled", "cancelled"}, {"succeeded", "failed", "partial"}, {"succeeded", "cancelled", "partial"},
		{"failed", "blocked", "failed"}, {"unknown", "cancelled", "failed"}, {"succeeded", "unknown", "partial"}, {"blocked", "blocked", "failed"},
		{"succeeded", "running", ""}, {"blocked", "queued", ""}, {"running", "running", ""},
	} {
		tx, err := e.c.superConn(t, e.db).Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		// The owner role with triggers off sets arbitrary states; only the aggregation function is under test here.
		if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
			t.Fatal(err)
		}
		for i, st := range []string{c.a, c.b} {
			terminal := st != "running" && st != "queued"
			if _, err := tx.Exec(ctx, `UPDATE sakuraops.host_runs SET state = $2, reason = 'x', started_at = CASE WHEN $2 = 'queued' THEN NULL ELSE now() END,
				finished_at = CASE WHEN $3 THEN now() END, lease_owner = CASE WHEN $2 = 'running' THEN 'x' END, lease_until = CASE WHEN $2 = 'running' THEN now() END
				WHERE id = (SELECT id FROM sakuraops.host_runs WHERE run_id = $1 ORDER BY host_id OFFSET $4 LIMIT 1)`, run.Id, st, terminal, i); err != nil {
				t.Fatalf("%s/%s: %s", c.a, c.b, describe(err))
			}
		}
		var got *string
		if err := tx.QueryRow(ctx, `SELECT sakuraops.run_aggregate($1)`, run.Id).Scan(&got); err != nil {
			t.Fatal(err)
		}
		_ = tx.Rollback(ctx)
		g := ""
		if got != nil {
			g = *got
		}
		if g != c.want {
			t.Errorf("%s + %s: aggregate %q, want %q", c.a, c.b, g, c.want)
		}
	}
}

func TestOutboxIsAppendOnlyAndCommandsAreImmutable(t *testing.T) {
	rw := newRunWorld(t)
	e := rw.e
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	run := rw.mustRun(rw.bob, p.Id)
	drain(t, rw.worker("w-1", nil))
	su := e.c.superConn(t, e.db)
	ctx := context.Background()
	for name, sql := range map[string]string{
		"outbox delete":         `DELETE FROM sakuraops.outbox`,
		"outbox done -> pend":   `UPDATE sakuraops.outbox SET state = 'pending', done_at = NULL`,
		"outbox ref":            `UPDATE sakuraops.outbox SET ref = gen_random_uuid()`,
		"command envelope":      `UPDATE sakuraops.commands SET envelope = '{}'::bytea`,
		"command agent":         `UPDATE sakuraops.commands SET agent_id = gen_random_uuid()`,
		"command ready -> run":  `UPDATE sakuraops.commands SET status = 'running'`,
		"command delete":        `DELETE FROM sakuraops.commands`,
		"events insert w/o cmd": `INSERT INTO sakuraops.command_events (command_id, seq, kind, received_at) VALUES (gen_random_uuid(), 0, 'x', now())`,
	} {
		if _, err := su.Exec(ctx, sql); err == nil {
			t.Errorf("%s must be refused", name)
		}
	}
	if _, err := su.Exec(ctx, `UPDATE sakuraops.commands SET status = 'offered', offered_at = now(), offer_epoch = 1, offer_attempts = 1`); err != nil {
		t.Errorf("ready -> offered is legal (018b): %s", describe(err))
	}
	if _, err := su.Exec(ctx, `UPDATE sakuraops.commands SET status = 'ready'`); err == nil {
		t.Error("offered -> ready is not legal")
	}
	// A command whose columns do not match its envelope cannot be inserted.
	_, err := su.Exec(ctx, `UPDATE sakuraops.commands SET key_id = 'ed25519:' || repeat('0', 32)`)
	if err == nil {
		t.Error("key id is immutable")
	}
	_ = run
}

// --- the process --------------------------------------------------------------------------------

func startWorkerProcess(t *testing.T, rw *runWorld, dsn string, extra ...string) (*exec.Cmd, *syncBuffer, chan error) {
	t.Helper()
	args := append([]string{"run", "-database-url-file", writeDSNFile(t, dsn), "-signer-socket", rw.sg.Socket, "-instance-id", "w-proc", "-poll", "1m", "-lease", "30s", "-simulator", "lab"}, extra...)
	cmd := exec.Command(workerBin, args...)
	cmd.Env = []string{}
	logs := &syncBuffer{}
	cmd.Stdout, cmd.Stderr = logs, logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	return cmd, logs, exited
}

func TestWorkerProcessWakesOnNotifyAndStopsOnSIGTERM(t *testing.T) {
	rw := newRunWorld(t)
	e := rw.e
	cmd, logs, exited := startWorkerProcess(t, rw, e.c.workerDSN(e.db))
	// Give it time to LISTEN; the polling interval is a minute, so only NOTIFY can wake it in time.
	deadline := time.Now().Add(20 * time.Second)
	for !strings.Contains(logs.String(), "worker started") && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	time.Sleep(500 * time.Millisecond)
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	rw.mustRun(rw.bob, p.Id)
	deadline = time.Now().Add(20 * time.Second)
	for e.count(`SELECT count(*) FROM sakuraops.commands WHERE status = 'ready'`) < 1 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if e.count(`SELECT count(*) FROM sakuraops.commands WHERE status = 'ready'`) != 1 {
		t.Fatalf("the worker did not pick the run up: %s", logs.String())
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-exited:
		if err != nil {
			t.Fatalf("exit after SIGTERM: %v %s", err, logs.String())
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("the worker did not stop: %s", logs.String())
	}
	if !strings.Contains(logs.String(), "worker stopped") {
		t.Fatal(logs.String())
	}
	for _, secret := range []string{e.c.wkPW, e.c.appPW, e.c.signPW, e.c.migPW} {
		if strings.Contains(logs.String(), secret) {
			t.Fatal("the worker log leaks a password")
		}
	}
}

func TestWorkerProcessRefusesTheWrongRoleAndBadConfig(t *testing.T) {
	rw := newRunWorld(t)
	e := rw.e
	for name, c := range map[string]struct {
		dsn  string
		args []string
		want int
	}{
		"hub role":      {e.c.appDSN(e.db), nil, 3},
		"signer role":   {e.c.signerDSN(e.db), nil, 3},
		"migrator role": {e.c.migratorDSN(e.db), nil, 3},
		"bad lease":     {e.c.workerDSN(e.db), []string{"-lease", "1s"}, 3},
		"concurrency":   {e.c.workerDSN(e.db), []string{"-concurrency", "999"}, 3},
	} {
		_, logs, exited := startWorkerProcess(t, rw, c.dsn, c.args...)
		select {
		case err := <-exited:
			var ee *exec.ExitError
			if !errors.As(err, &ee) || ee.ExitCode() != c.want {
				t.Errorf("%s: exit %v, want %d: %s", name, err, c.want, logs.String())
			}
		case <-time.After(20 * time.Second):
			t.Errorf("%s: still running", name)
		}
	}
	// A DSN file readable by others is refused like for every other process.
	loose := writeDSNFile(t, e.c.workerDSN(e.db))
	if err := os.Chmod(loose, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out := runCmd(t, 20*time.Second, workerBin, "run", "-database-url-file", loose, "-signer-socket", rw.sg.Socket, "-instance-id", "x"); code == 0 || bytes.Contains([]byte(out), []byte(e.c.wkPW)) {
		t.Errorf("a loose DSN file must be refused: %d", code)
	}
	if code, _ := runCmd(t, 20*time.Second, workerBin); code != 2 {
		t.Errorf("no arguments: %d", code)
	}
	_ = plans.IsUUID
}

func (c countSigner) SignCancel(ctx context.Context, cmd, reason string) (signerclient.Signed, error) {
	return c.c.SignCancel(ctx, cmd, reason)
}

func (f *failingSigner) SignCancel(context.Context, string, string) (signerclient.Signed, error) {
	return signerclient.Signed{}, errors.New("connection refused")
}

func (b blockingSigner) SignCancel(ctx context.Context, _, _ string) (signerclient.Signed, error) {
	<-ctx.Done()
	return signerclient.Signed{}, ctx.Err()
}
