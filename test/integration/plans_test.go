//go:build integration

package integration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/plans"
)

// --- helpers -----------------------------------------------------------------------------------

// planTaskDoc: a lab-only simulator task with inputs of every type and one required input ("need").
func planTaskDoc(slug string) string {
	return fmt.Sprintf(`{"apiVersion":"sakuraops/v1","kind":"Task","metadata":{"id":%q,"version":1,"name":"Echo plan"},`+
		`"inputs":{"message":{"type":"string","label":"Message","default":"hello"},`+
		`"mode":{"type":"string","label":"Mode","enum":["quick","full"],"default":"quick"},`+
		`"count":{"type":"integer","label":"Count","default":3},`+
		`"loud":{"type":"boolean","label":"Loud","default":false},`+
		`"tags":{"type":"string_list","label":"Tags","default":["a"]},`+
		`"need":{"type":"string","label":"Needed"}},`+
		`"steps":[{"id":"one","action":"sakura.simulator.echo","version":1,"with":{"message":{"input":"message"}}}]}`, slug)
}

// customActionDoc: a task with one non-simulator action (not runnable today).
func customActionDoc(slug, action string) string {
	return fmt.Sprintf(`{"apiVersion":"sakuraops/v1","kind":"Task","metadata":{"id":%q,"version":1,"name":"Custom"},`+
		`"steps":[{"id":"one","action":%q,"version":1}]}`, slug, action)
}

// activate simulates enrollment (a later gate): the only way a host becomes active today is the owner role.
func (e *authEnv) activate(hostID string) {
	e.t.Helper()
	if _, err := e.c.superConn(e.t, e.db).Exec(context.Background(),
		`UPDATE sakuraops.hosts SET state = 'active', policy_rev = policy_rev + 1 WHERE id = $1`, hostID); err != nil {
		e.t.Fatal(describe(err))
	}
}

func (e *authEnv) activeHost(a session, alias, env string) apitypes.Host {
	e.t.Helper()
	h, _ := e.newHost(a, alias, env)
	e.activate(h.Id)
	return h
}

func inputs(extra map[string]any) map[string]any {
	in := map[string]any{"need": "x"}
	for k, v := range extra {
		in[k] = v
	}
	return in
}

func planBody(slug string, in map[string]any, hosts ...string) map[string]any {
	return map[string]any{"task_slug": slug, "task_version": 1, "inputs": in, "targets": map[string]any{"host_ids": hosts}}
}

func (e *authEnv) postPlan(s session, body any) resp {
	e.t.Helper()
	return e.as(s, "POST", "/api/v1/plans", body)
}

func (e *authEnv) mustPlan(s session, body any) apitypes.Plan {
	e.t.Helper()
	r := e.postPlan(s, body)
	if r.code != 201 {
		e.t.Fatalf("create plan: %d %s", r.code, r.body)
	}
	return decode[apitypes.Plan](e.t, r)
}

func (e *authEnv) checkPlan(s session, id string) apitypes.PlanCheck {
	e.t.Helper()
	r := e.as(s, "GET", "/api/v1/plans/"+id+"/check", nil)
	if r.code != 200 {
		e.t.Fatalf("check plan: %d %s", r.code, r.body)
	}
	return decode[apitypes.PlanCheck](e.t, r)
}

func (e *authEnv) planRows() int { return e.count(`SELECT count(*) FROM sakuraops.plans`) }

func hasReason(c apitypes.PlanCheck, r apitypes.PlanReason) bool {
	for _, x := range c.Reasons {
		if x == r {
			return true
		}
	}
	return false
}

// planWorld: alice (admin), bob (global operator), carol (global viewer), a published echo task and one active lab host.
type planWorld struct {
	e          *authEnv
	a, bob, ca session
	host       apitypes.Host
}

func newPlanWorld(t *testing.T, o authOpts) *planWorld {
	t.Helper()
	e := newRBACEnv(t, o)
	a := e.adminSession()
	e.give("bob", "operator", "allow", "")
	e.give("carol", "viewer", "allow", "")
	w := &planWorld{e: e, a: a, bob: e.mustLogin("bob", bobPW), ca: e.mustLogin("carol", carolPW)}
	e.mustPublish(a, planTaskDoc("echo-plan"))
	w.host = e.activeHost(a, "lab-01", "lab")
	return w
}

// --- migration -------------------------------------------------------------------------------

func TestMigration00010Upgrade(t *testing.T) {
	c := sharedPG
	db := c.newDB(t)
	ctx := context.Background()
	if _, err := newRunner(t, c, db, migrationsUpTo(t, 9)).Up(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.superConn(t, db).Exec(ctx, `SELECT 1 FROM sakuraops.plans`); pgCode(err) != "42P01" {
		t.Fatalf("plans must not exist before 00010: %v", err)
	}
	applied, err := newRunner(t, c, db, migrationsUpTo(t, 10)).Up(ctx)
	if err != nil || len(applied) != 1 || applied[0].Version != 10 {
		t.Fatalf("upgrade must apply only 00010: %v %v", applied, err)
	}
	app := mustConnect(t, c.appDSN(db))
	for _, a := range []string{"plan.create", "plan.cancel", "task.publish", "host.profile_assign", "token.create"} {
		if _, err := app.Exec(ctx, `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code) VALUES (now(), $1, 'success', 'ok')`, a); err != nil {
			t.Errorf("audit action %s: %s", a, describe(err))
		}
	}
	if _, err := app.Exec(ctx, `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code) VALUES (now(), 'plan.made_up', 'success', 'ok')`); pgCode(err) != "23514" {
		t.Errorf("unknown audit action accepted: %v", err)
	}
	// Idempotent: a second run applies nothing.
	if applied, err := newRunner(t, c, db, migrationsUpTo(t, 10)).Up(ctx); err != nil || len(applied) != 0 {
		t.Fatalf("second up: %v %v", applied, err)
	}
}

// --- creation ------------------------------------------------------------------------------------

func TestPlanCreateFreezesAVerifiableDocument(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	e := w.e
	// Put the host in a group so the membership digest is not the empty one.
	g := e.superGroup("web")
	if r := e.joinGroup(w.a, w.host.Id, g); r.code != 200 {
		t.Fatal(r.code)
	}
	var policyRev int64
	if err := e.c.superConn(t, e.db).QueryRow(context.Background(), `SELECT policy_rev FROM sakuraops.hosts WHERE id = $1`, w.host.Id).Scan(&policyRev); err != nil {
		t.Fatal(err)
	}

	before := e.clock.Now()
	p := e.mustPlan(w.bob, planBody("echo-plan", inputs(map[string]any{"mode": "full"}), w.host.Id))
	if p.Status != "ready" || p.Risk != "D0" || p.Task.Id != "echo-plan" || p.Task.Version != 1 || p.Task.Digest != e.taskDigest("echo-plan", 1) ||
		p.CreatedBy != e.userID("bob") || len(p.Targets) != 1 {
		t.Fatalf("plan: %+v", p)
	}
	if !p.CreatedAt.Equal(before.Truncate(time.Second)) || p.ExpiresAt.Sub(p.CreatedAt) != 15*time.Minute {
		t.Fatalf("ttl: %v .. %v", p.CreatedAt, p.ExpiresAt)
	}
	// Defaults are applied here, once; supplied values win.
	wantIn := map[string]any{"message": "hello", "mode": "full", "count": float64(3), "loud": false, "tags": []any{"a"}, "need": "x"}
	if fmt.Sprint(p.Inputs) != fmt.Sprint(wantIn) {
		t.Fatalf("inputs = %v", p.Inputs)
	}
	tg := p.Targets[0]
	if tg.HostId != w.host.Id || tg.Env != "lab" || tg.State != "active" || tg.PolicyRev != policyRev || tg.Adapter != nil ||
		tg.Profile == nil || tg.Profile.Digest == "" || !strings.HasPrefix(tg.MembershipDigest, "sha256:") {
		t.Fatalf("target snapshot: %+v", tg)
	}
	emptyMembership, _ := plans.MembershipDigest(nil)
	if tg.MembershipDigest == emptyMembership {
		t.Fatal("membership digest ignores the group")
	}

	// The digest is re-verifiable from the stored bytes without trusting the server.
	var canon, inputsBytes []byte
	var dig, idig, status string
	if err := e.c.superConn(t, e.db).QueryRow(context.Background(),
		`SELECT canonical, digest, inputs, inputs_digest, status FROM sakuraops.plans WHERE id = $1`, p.Id).Scan(&canon, &dig, &inputsBytes, &idig, &status); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(canon)
	isum := sha256.Sum256(inputsBytes)
	if dig != "sha256:"+hex.EncodeToString(sum[:]) || dig != p.Digest || idig != "sha256:"+hex.EncodeToString(isum[:]) || idig != p.InputsDigest || status != "ready" {
		t.Fatalf("digests: %s %s", dig, p.Digest)
	}
	doc, err := plans.ParseDocument(canon)
	if err != nil || doc.ID != p.Id || doc.TaskDigest != p.Task.Digest || len(doc.Targets) != 1 || doc.Targets[0].MembershipDigest != tg.MembershipDigest ||
		doc.Targets[0].ProfileDigest != tg.Profile.Digest || doc.Targets[0].PolicyRev != policyRev {
		t.Fatalf("document: %+v %v", doc, err)
	}

	// Reading it again gives the same digest, ETag and body; the plan does not change.
	r := e.as(w.bob, "GET", "/api/v1/plans/"+p.Id, nil)
	if r.code != 200 || etag(r) != `"`+p.Digest+`"` {
		t.Fatalf("get: %d %s", r.code, etag(r))
	}
	if g2 := decode[apitypes.Plan](t, r); g2.Digest != p.Digest || fmt.Sprint(g2.Inputs) != fmt.Sprint(p.Inputs) || !reflect.DeepEqual(g2.Targets, p.Targets) {
		t.Fatalf("read back differs: %+v", g2)
	}
	if c := e.checkPlan(w.bob, p.Id); !c.Ok || c.Reason != nil || len(c.Reasons) != 0 || len(c.Targets) != 1 || !c.Targets[0].Ok || c.PlanDigest != p.Digest {
		t.Fatalf("fresh plan must be ok: %+v", c)
	}

	// Audit: one success row with typed details, no inputs.
	rows := e.audit("plan.create")
	if len(rows) != 1 || rows[0].Result != "success" || !hasAll(rows[0].Details, p.Id, "echo-plan@1", p.Digest, `"targets": "1"`) || strings.Contains(rows[0].Details, "hello") {
		t.Fatalf("audit: %+v", rows)
	}

	// Two plans with the same request are two plans (distinct ids and digests): there is no dedup that could hand out a stale one.
	p2 := e.mustPlan(w.bob, planBody("echo-plan", inputs(map[string]any{"mode": "full"}), w.host.Id))
	if p2.Id == p.Id || p2.Digest == p.Digest {
		t.Fatal("identical requests produced the same plan")
	}
	if p2.ExpiresAt.Sub(p2.CreatedAt) != 15*time.Minute {
		t.Fatal("ttl")
	}
	// Explicit ttl.
	b := planBody("echo-plan", inputs(nil), w.host.Id)
	b["ttl_seconds"] = 120
	if p3 := e.mustPlan(w.bob, b); p3.ExpiresAt.Sub(p3.CreatedAt) != 2*time.Minute {
		t.Fatalf("ttl 120: %v", p3.ExpiresAt.Sub(p3.CreatedAt))
	}
}

func TestPlanInputBindingIsFrozenAtCreation(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	e := w.e
	// Defaults only.
	p := e.mustPlan(w.bob, planBody("echo-plan", map[string]any{"need": "y"}, w.host.Id))
	if p.Inputs["message"] != "hello" || p.Inputs["count"] != float64(3) {
		t.Fatalf("defaults: %v", p.Inputs)
	}
	// A new task version with other defaults does not touch the existing plan (versions are immutable, plans bind one).
	doc2 := strings.Replace(strings.Replace(planTaskDoc("echo-plan"), `"version":1,"name"`, `"version":2,"name"`, 1), `"default":"hello"`, `"default":"changed"`, 1)
	e.mustPublish(w.a, doc2)
	g := decode[apitypes.Plan](t, e.as(w.bob, "GET", "/api/v1/plans/"+p.Id, nil))
	if g.Inputs["message"] != "hello" || g.Task.Version != 1 || g.Digest != p.Digest {
		t.Fatalf("plan moved with the task: %+v", g)
	}
	b := planBody("echo-plan", map[string]any{"need": "y"}, w.host.Id)
	b["task_version"] = 2
	if p2 := e.mustPlan(w.bob, b); p2.Inputs["message"] != "changed" || p2.Task.Version != 2 {
		t.Fatalf("v2: %+v", p2)
	}
}

func TestPlanRefusals(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	e := w.e
	a := w.a
	e.mustPublish(a, customActionDoc("custom-reboot-status", "linux.reboot.status")) // D1
	// D0, no adapter yet (linux.resources got one in NEXT-030; linux.services.status has a required list parameter)
	e.mustPublish(a, `{"apiVersion":"sakuraops/v1","kind":"Task","metadata":{"id":"custom-facts","version":1,"name":"Custom"},`+
		`"steps":[{"id":"one","action":"linux.services.status","version":1,"with":{"service_ids":["ssh"]}}]}`)
	retired := strings.Replace(planTaskDoc("echo-plan"), `"id":"echo-plan"`, `"id":"echo-gone"`, 1)
	e.mustPublish(a, retired)
	e.reauth(a, alicePW)
	if r := e.as(a, "POST", "/api/v1/tasks/echo-gone/retire", nil); r.code != 200 {
		t.Fatalf("retire: %d %s", r.code, r.body)
	}
	prod := e.activeHost(a, "prod-01", "prod")
	pending, _ := e.newHost(a, "pending-01", "lab")
	susp := e.activeHost(a, "susp-01", "lab")
	e.reauth(a, alicePW)
	if r := e.as(a, "POST", "/api/v1/hosts/"+susp.Id+"/suspend", map[string]string{"reason": "maintenance"}); r.code != 200 {
		t.Fatalf("suspend: %d %s", r.code, r.body)
	}
	gone := e.activeHost(a, "gone-01", "lab")
	e.reauth(a, alicePW)
	if r := e.as(a, "POST", "/api/v1/hosts/"+gone.Id+"/retire", map[string]string{"reason": "decommissioned"}); r.code != 200 {
		t.Fatalf("retire host: %d %s", r.code, r.body)
	}
	h := w.host.Id
	long := strings.Repeat("m", 300)
	tooMany := make([]string, 101)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("00000000-0000-4000-8000-%012d", i)
	}
	two := func(a, b string) map[string]any { return planBody("echo-plan", inputs(nil), a, b) }
	with := func(m map[string]any) map[string]any { return planBody("echo-plan", inputs(m), h) }
	ttl := func(n int) map[string]any { b := planBody("echo-plan", inputs(nil), h); b["ttl_seconds"] = n; return b }

	cases := []struct {
		name   string
		body   map[string]any
		status int
		code   string
	}{
		{"unknown input", with(map[string]any{"bogus": 1}), 422, "invalid_inputs"},
		{"wrong type", with(map[string]any{"count": "three"}), 422, "invalid_inputs"},
		{"enum", with(map[string]any{"mode": "slow"}), 422, "invalid_inputs"},
		{"missing required", planBody("echo-plan", map[string]any{}, h), 422, "invalid_inputs"},
		{"secret-like value", with(map[string]any{"message": "-----BEGIN " + "PRIVATE KEY-----"}), 422, "invalid_inputs"},
		{"contract bound on the bound value", with(map[string]any{"message": long}), 422, "invalid_inputs"},
		{"non-D0 task", planBody("custom-reboot-status", nil, h), 422, "risk_not_allowed"},
		{"action without an adapter", planBody("custom-facts", nil, h), 422, "action_unavailable"},
		{"builtin real task without an adapter", planBody("linux-updates-audit", nil, h), 422, "action_unavailable"},
		{"simulator on a prod host", planBody("echo-plan", inputs(nil), prod.Id), 422, "simulator_lab_only"},
		{"pending host", planBody("echo-plan", inputs(nil), pending.Id), 422, "host_not_active"},
		{"suspended host", planBody("echo-plan", inputs(nil), susp.Id), 422, "host_not_active"},
		{"retired host", planBody("echo-plan", inputs(nil), gone.Id), 422, "host_not_active"},
		{"retired task", planBody("echo-gone", inputs(nil), h), 409, "task_retired"},
		{"unknown task", planBody("no-such-task", nil, h), 404, "task_not_found"},
		{"unknown version", map[string]any{"task_slug": "echo-plan", "task_version": 9, "inputs": inputs(nil), "targets": map[string]any{"host_ids": []string{h}}}, 404, "task_not_found"},
		{"hidden or missing host", planBody("echo-plan", inputs(nil), uuid0), 404, "not_found"},
		{"one missing host spoils the request", two(h, uuid0), 404, "not_found"},
		{"no targets", planBody("echo-plan", inputs(nil)), 422, "no_targets"},
		{"too many targets", planBody("echo-plan", inputs(nil), tooMany...), 422, "too_many_targets"},
		{"duplicate target", two(h, h), 422, "duplicate_target"},
		{"malformed host id", planBody("echo-plan", inputs(nil), "not-a-uuid"), 422, "invalid_target"},
		{"ttl too short", ttl(59), 422, "invalid_ttl"},
		{"ttl too long", ttl(86401), 422, "invalid_ttl"},
	}
	for _, c := range cases {
		r := e.postPlan(w.bob, c.body)
		if r.code != c.status || r.errCode() != c.code {
			t.Errorf("%s: %d %s, want %d %s", c.name, r.code, r.body, c.status, c.code)
		}
	}
	if n := e.planRows(); n != 0 {
		t.Fatalf("a refused request left %d plans", n)
	}
	// Refusals name the host only after authorization, and the code/action are stable.
	r := e.postPlan(w.bob, planBody("echo-plan", inputs(nil), prod.Id))
	if ref := decode[apitypes.PlanRefusedError](t, r); ref.HostId == nil || *ref.HostId != prod.Id {
		t.Fatalf("simulator refusal must name the host: %s", r.body)
	}
	if ref := decode[apitypes.PlanRefusedError](t, e.postPlan(w.bob, planBody("custom-facts", nil, h))); ref.Action == nil || *ref.Action != "linux.services.status" {
		t.Fatal("action_unavailable must name the action")
	}
	inv := decode[apitypes.PlanRefusedError](t, e.postPlan(w.bob, with(map[string]any{"bogus": 1, "count": "x"})))
	if inv.Issues == nil || len(*inv.Issues) < 2 {
		t.Fatalf("invalid_inputs must list the issues: %+v", inv)
	}
	// Refusals are audited with the fixed code and no request values.
	rows := e.audit("plan.create")
	if len(rows) == 0 {
		t.Fatal("no audit of refusals")
	}
	for _, row := range rows {
		if row.Result != "failure" || strings.Contains(row.Details, "-----BEGIN") || strings.Contains(row.Details, long[:20]) {
			t.Errorf("audit row: %+v", row)
		}
	}
	if !hasAudit(rows, "plan.create", "failure", "risk_not_allowed") || !hasAudit(rows, "plan.create", "failure", "host_not_active") || !hasAudit(rows, "plan.create", "failure", "invalid_inputs") {
		t.Errorf("audit codes: %+v", rows)
	}
}

func TestPlanNeedsRunPlanOnEveryTarget(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	e.mustPublish(a, planTaskDoc("echo-plan"))
	ga, gb, gc := e.superGroup("a"), e.superGroup("b"), e.superGroup("c")
	ha, hb, hc := e.activeHost(a, "lab-a", "lab"), e.activeHost(a, "lab-b", "lab"), e.activeHost(a, "lab-c", "lab")
	for _, j := range [][2]string{{ha.Id, ga}, {hb.Id, gb}, {hc.Id, gc}} {
		if r := e.joinGroup(a, j[0], j[1]); r.code != 200 {
			t.Fatal(r.code)
		}
	}
	// bob: operator in group a only (sees and plans a), viewer in group b (sees b, cannot plan it), nothing in c.
	e.give("bob", "operator", "allow", ga)
	e.give("bob", "viewer", "allow", gb)
	b := e.mustLogin("bob", bobPW)
	// carol: global operator but denied operator on group c (c is invisible to her), and has no grant on others... global covers a and b.
	e.give("carol", "operator", "allow", "")
	e.give("carol", "operator", "deny", gc)
	ca := e.mustLogin("carol", carolPW)

	body := func(hosts ...string) map[string]any { return planBody("echo-plan", inputs(nil), hosts...) }
	if p := e.mustPlan(b, body(ha.Id)); p.Targets[0].HostId != ha.Id {
		t.Fatal("bob must plan on his own group")
	}
	before := e.planRows()
	// Visible target without run.plan: 403, whole request refused, even when another target is fine.
	for _, hs := range [][]string{{hb.Id}, {ha.Id, hb.Id}, {hb.Id, ha.Id}} {
		if r := e.postPlan(b, body(hs...)); r.code != 403 || r.errCode() != "forbidden" {
			t.Errorf("targets %v: %d %s", hs, r.code, r.body)
		}
	}
	// A target outside every read scope: 404, same bytes as a host that does not exist, whatever else is in the request.
	missing := e.postPlan(b, body(uuid0))
	for _, hs := range [][]string{{hc.Id}, {ha.Id, hc.Id}, {hc.Id, hb.Id}} {
		r := e.postPlan(b, body(hs...))
		if r.code != 404 || r.errCode() != "not_found" || string(stripRequestID(r.body)) != string(stripRequestID(missing.body)) {
			t.Errorf("hidden %v: %d %s vs %s", hs, r.code, r.body, missing.body)
		}
	}
	// A deny of the operator role on a group hides its hosts from carol, though she holds a global operator grant.
	if r := e.postPlan(ca, body(hc.Id)); r.code != 404 {
		t.Errorf("deny: %d %s", r.code, r.body)
	}
	if r := e.postPlan(ca, body(ha.Id, hb.Id)); r.code != 201 {
		t.Errorf("carol global: %d %s", r.code, r.body)
	}
	if e.planRows() != before+1 {
		t.Fatalf("a refused request created a plan: %d -> %d", before, e.planRows())
	}
	// Roles without run.plan are refused at the gate: viewer, and admin (admin does not include run.plan).
	b = e.mustLogin("bob", bobPW) // (grants changed: the old session is stale)
	dora := "dora correct horse battery"
	e.addUser("dora", dora, false)
	e.give("dora", "viewer", "allow", "")
	if r := e.postPlan(e.mustLogin("dora", dora), body(ha.Id)); r.code != 403 || r.errCode() != "forbidden" {
		t.Errorf("viewer: %d %s", r.code, r.body)
	}
	if r := e.postPlan(a, body(ha.Id)); r.code != 403 {
		t.Errorf("admin without run.plan: %d %s", r.code, r.body)
	}
	if r := e.do("POST", "/api/v1/plans", body(ha.Id)); r.code != 401 {
		t.Errorf("anonymous: %d", r.code)
	}
	// CSRF.
	if r := e.do("POST", "/api/v1/plans", body(ha.Id), withToken(e.cookieName(), b.token)); r.code != 403 || r.errCode() != "csrf_invalid" {
		t.Errorf("csrf: %d %s", r.code, r.body)
	}
	// Failures are audited.
	// no_grant is counted (audit_denied_buckets), explicit_deny is an individual row.
	if rows := e.audit("plan.create"); e.countedDenial("plan.create", "no_grant") == 0 && !hasAudit(rows, "plan.create", "failure", "explicit_deny") {
		t.Errorf("denial not audited: %+v", rows)
	}
}

func TestPlanRoutesRefuseTokens(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	e := w.e
	tok, _ := e.mkToken(w.bob, bobPW, "ci", 7, "host.read", "run.plan", "run.cancel.own")
	p := e.mustPlan(w.bob, planBody("echo-plan", inputs(nil), w.host.Id))
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{"POST", "/api/v1/plans", planBody("echo-plan", inputs(nil), w.host.Id)},
		{"GET", "/api/v1/plans", nil},
		{"GET", "/api/v1/plans/" + p.Id, nil},
		{"GET", "/api/v1/plans/" + p.Id + "/check", nil},
		{"POST", "/api/v1/plans/" + p.Id + "/cancel", nil},
	} {
		if r := e.cli(tok, c.method, c.path, c.body); r.code != 403 || r.errCode() != "token_not_allowed" {
			t.Errorf("%s %s with a token: %d %s", c.method, c.path, r.code, r.body)
		}
	}
	if n := e.planRows(); n != 1 {
		t.Fatalf("plans = %d", n)
	}
}

func stripRequestID(b []byte) []byte {
	s := string(b)
	if i := strings.Index(s, `"request_id"`); i >= 0 {
		return []byte(s[:i])
	}
	return b
}

func TestPlanReadyCapAndExpiryFreesIt(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	e := w.e
	b := planBody("echo-plan", inputs(nil), w.host.Id)
	b["ttl_seconds"] = 60
	for i := 0; i < plans.MaxReadyPerUser; i++ {
		if r := e.postPlan(w.bob, b); r.code != 201 {
			t.Fatalf("plan %d: %d %s", i, r.code, r.body)
		}
	}
	if r := e.postPlan(w.bob, b); r.code != 409 || r.errCode() != "plan_limit" {
		t.Fatalf("51st plan: %d %s", r.code, r.body)
	}
	// Another user has an own budget.
	e.give("carol", "operator", "allow", "")
	if r := e.postPlan(e.mustLogin("carol", carolPW), b); r.code != 201 {
		t.Fatalf("carol: %d %s", r.code, r.body)
	}
	// Cancelling one frees a slot.
	page := decode[apitypes.PlanPage](t, e.as(w.bob, "GET", "/api/v1/plans?limit=1", nil))
	if r := e.as(w.bob, "POST", "/api/v1/plans/"+page.Items[0].Id+"/cancel", nil); r.code != 200 {
		t.Fatal(r.code)
	}
	if r := e.postPlan(w.bob, b); r.code != 201 {
		t.Fatalf("after cancel: %d %s", r.code, r.body)
	}
	if r := e.postPlan(w.bob, b); r.code != 409 {
		t.Fatalf("cap again: %d", r.code)
	}
	// Expiry frees the budget without any job running.
	e.advance(61 * time.Second)
	if r := e.postPlan(w.bob, b); r.code != 201 {
		t.Fatalf("after expiry: %d %s", r.code, r.body)
	}
}

func TestPlanCapHoldsUnderConcurrency(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	e := w.e
	b := planBody("echo-plan", inputs(nil), w.host.Id)
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	for i := 0; i < plans.MaxReadyPerUser+10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := e.postPlan(w.bob, b)
			mu.Lock()
			codes[r.code]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	if codes[201] != plans.MaxReadyPerUser || codes[409] != 10 || e.planRows() != plans.MaxReadyPerUser {
		t.Fatalf("codes = %v rows = %d", codes, e.planRows())
	}
}

// A host suspended while plans are being created: every plan that exists was made against an active host, and
// once the suspension committed nothing new is accepted.
func TestPlanCreationAgainstConcurrentSuspend(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	e := w.e
	e.reauth(w.a, alicePW)
	b := planBody("echo-plan", inputs(nil), w.host.Id)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			e.postPlan(w.bob, b)
		}
	}()
	if r := e.as(w.a, "POST", "/api/v1/hosts/"+w.host.Id+"/suspend", map[string]string{"reason": "investigation"}); r.code != 200 {
		t.Fatalf("suspend: %d %s", r.code, r.body)
	}
	wg.Wait()
	if r := e.postPlan(w.bob, b); r.code != 422 || r.errCode() != "host_not_active" {
		t.Fatalf("after suspend: %d %s", r.code, r.body)
	}
	// Plans made before the suspension are stale now.
	page := decode[apitypes.PlanPage](t, e.as(w.bob, "GET", "/api/v1/plans?limit=200", nil))
	for _, p := range page.Items {
		if c := e.checkPlan(w.bob, p.Id); c.Ok || !hasReason(c, apitypes.PlanReasonHostStateChanged) {
			t.Fatalf("plan %s survived the suspension: %+v", p.Id, c)
		}
	}
}

// --- immutability --------------------------------------------------------------------------------

func TestPlanImmutability(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	e := w.e
	p := e.mustPlan(w.bob, planBody("echo-plan", inputs(nil), w.host.Id))
	ctx := context.Background()
	app := mustConnect(t, e.c.appDSN(e.db))
	mig := mustConnect(t, e.c.migratorDSN(e.db))
	su := e.c.superConn(t, e.db)

	// The application role holds no UPDATE on the frozen columns, no DELETE and no TRUNCATE.
	for _, q := range []string{
		`UPDATE sakuraops.plans SET expires_at = expires_at + interval '1 hour' WHERE id = $1`,
		`UPDATE sakuraops.plans SET canonical = '{}'::bytea WHERE id = $1`,
		`UPDATE sakuraops.plans SET inputs = '{}'::bytea WHERE id = $1`,
		`UPDATE sakuraops.plans SET risk = 'D1' WHERE id = $1`,
		`DELETE FROM sakuraops.plans WHERE id = $1`,
		`UPDATE sakuraops.plan_targets SET host_env = 'prod' WHERE plan_id = $1`,
		`DELETE FROM sakuraops.plan_targets WHERE plan_id = $1`,
	} {
		if _, err := app.Exec(ctx, q, p.Id); pgCode(err) != "42501" {
			t.Errorf("app role: %q = %v", q, err)
		}
	}
	if _, err := app.Exec(ctx, `TRUNCATE sakuraops.plans CASCADE`); pgCode(err) != "42501" {
		t.Errorf("app truncate: %v", err)
	}
	// Even the owner and the superuser are stopped by the triggers.
	for _, c := range []struct{ who, q string }{
		{"owner", `UPDATE sakuraops.plans SET expires_at = expires_at + interval '1 minute' WHERE id = $1`},
		{"owner", `UPDATE sakuraops.plans SET canonical = canonical WHERE id = $1`},
		{"owner", `UPDATE sakuraops.plans SET status = 'cancelled', cancelled_at = now(), cancelled_by = created_by, risk = 'D0', digest = digest || '' , inputs = '{"a":1}'::bytea WHERE id = $1`},
		{"owner", `DELETE FROM sakuraops.plans WHERE id = $1`},
		{"owner", `UPDATE sakuraops.plan_targets SET adapter = 'x' WHERE plan_id = $1`},
		{"owner", `DELETE FROM sakuraops.plan_targets WHERE plan_id = $1`},
		{"super", `UPDATE sakuraops.plans SET expires_at = expires_at WHERE id = $1`},
		{"super", `DELETE FROM sakuraops.plan_targets WHERE plan_id = $1`},
	} {
		conn := mig
		if c.who == "super" {
			conn = su
		}
		if _, err := conn.Exec(ctx, c.q, p.Id); pgCode(err) != "23000" {
			t.Errorf("%s: %q = %v", c.who, c.q, err)
		}
	}
	for _, q := range []string{`TRUNCATE sakuraops.plan_targets`, `TRUNCATE sakuraops.plans CASCADE`} {
		// 23000: the trigger. 0A000: since 00011 the signer journal references plan_targets, and PostgreSQL refuses a
		// TRUNCATE of a referenced table before any trigger runs. Either way the table is untouched (checked below).
		if _, err := mig.Exec(ctx, q); pgCode(err) != "23000" && pgCode(err) != "0A000" {
			t.Errorf("owner: %q = %v", q, err)
		}
	}
	var n int
	if err := su.QueryRow(ctx, `SELECT count(*) FROM sakuraops.plans WHERE id = $1 AND status = 'ready'`, p.Id).Scan(&n); err != nil || n != 1 {
		t.Fatalf("the plan changed: %d %v", n, err)
	}
	// Cancellation through the application role: allowed once with the full triple, never undone.
	if _, err := app.Exec(ctx, `UPDATE sakuraops.plans SET status = 'cancelled' WHERE id = $1`, p.Id); pgCode(err) != "23000" {
		t.Errorf("cancel without who/when: %v", err)
	}
	if _, err := app.Exec(ctx, `UPDATE sakuraops.plans SET status = 'cancelled', cancelled_at = now(), cancelled_by = $2 WHERE id = $1`, p.Id, e.userID("bob")); err != nil {
		t.Fatalf("cancel: %s", describe(err))
	}
	for _, q := range []string{
		`UPDATE sakuraops.plans SET status = 'ready', cancelled_at = NULL, cancelled_by = NULL WHERE id = $1`,
		`UPDATE sakuraops.plans SET cancelled_at = now() WHERE id = $1`,
	} {
		if _, err := app.Exec(ctx, q, p.Id); pgCode(err) != "23000" {
			t.Errorf("revive: %q = %v", q, err)
		}
	}
}

// The insert triggers: a plan row that does not match its own document cannot exist, whoever inserts it.
func TestPlanInsertIsCrossChecked(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	e := w.e
	p := e.mustPlan(w.bob, planBody("echo-plan", inputs(nil), w.host.Id))
	ctx := context.Background()
	su := e.c.superConn(t, e.db)
	var canon []byte
	if err := su.QueryRow(ctx, `SELECT canonical FROM sakuraops.plans WHERE id = $1`, p.Id).Scan(&canon); err != nil {
		t.Fatal(err)
	}
	digestOf := func(b []byte) string { s := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(s[:]) }
	newID := func() string { id, _ := plans.NewID(); return id }
	insert := func(id string, doc []byte, digest string, risk string, mutate func(string) string) error {
		d := strings.Replace(string(doc), p.Id, id, 1)
		if mutate != nil {
			d = mutate(d)
		}
		tx, err := su.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if digest == "" {
			digest = digestOf([]byte(d))
		}
		if _, err := tx.Exec(ctx, `INSERT INTO sakuraops.plans (id, task_version_id, task_digest, inputs, inputs_digest, risk, created_by, created_at, expires_at, canonical, digest)
			SELECT $1, task_version_id, task_digest, inputs, inputs_digest, $5, created_by, created_at, expires_at, $2::bytea, $3 FROM sakuraops.plans WHERE id = $4`,
			id, []byte(d), digest, p.Id, risk); err != nil {
			return err
		}
		return tx.Commit(ctx) // the deferred trigger runs here
	}
	// Sanity: the same insert with a consistent document and its targets would work; here the targets are missing, so the commit fails.
	if err := insert(newID(), canon, "", "D0", nil); pgCode(err) != "23000" {
		t.Errorf("plan without target rows committed: %v", err)
	}
	if err := insert(newID(), canon, "sha256:"+strings.Repeat("0", 64), "D0", nil); pgCode(err) != "23000" {
		t.Errorf("wrong digest accepted: %v", err)
	}
	if err := insert(newID(), canon, "", "D1", nil); pgCode(err) != "23000" && pgCode(err) != "23514" {
		t.Errorf("risk D1 accepted: %v", err)
	}
	if err := insert(newID(), canon, "", "D0", func(s string) string { return strings.Replace(s, `"risk":"D0"`, `"risk":"D1"`, 1) }); pgCode(err) != "23000" {
		t.Errorf("document with another risk accepted: %v", err)
	}
	if err := insert(newID(), canon, "", "D0", func(s string) string { return strings.Replace(s, `"kind":"Plan"`, `"kind":"Task"`, 1) }); pgCode(err) != "23000" {
		t.Errorf("document of another kind accepted: %v", err)
	}
	if err := insert(newID(), canon, "", "D0", func(s string) string {
		return strings.Replace(s, `"digest":"`+p.Task.Digest[:10], `"digest":"sha256:ffff`, 1)
	}); pgCode(err) != "23000" {
		t.Errorf("document with another task digest accepted: %v", err)
	}
	// A target row that is not part of the document is refused.
	if _, err := su.Exec(ctx, `INSERT INTO sakuraops.plan_targets (plan_id, host_id, host_env, host_state, host_policy_rev, membership_digest)
		SELECT $1, id, env, 'active', policy_rev, $2 FROM sakuraops.hosts WHERE id <> $3 LIMIT 1`, p.Id, digestOf([]byte("x")), w.host.Id); err != nil && pgCode(err) != "23000" && pgCode(err) != "23503" {
		t.Errorf("foreign target: %v", err)
	}
	var cnt int
	if err := su.QueryRow(ctx, `SELECT count(*) FROM sakuraops.plan_targets WHERE plan_id = $1`, p.Id).Scan(&cnt); err != nil || cnt != 1 {
		t.Fatalf("targets of the plan: %d %v", cnt, err)
	}
	// An active-only snapshot: a pending host can never be a target row.
	pend, _ := e.newHost(w.a, "pend-x", "lab")
	if _, err := su.Exec(ctx, `INSERT INTO sakuraops.plan_targets (plan_id, host_id, host_env, host_state, host_policy_rev, membership_digest) VALUES ($1, $2, 'lab', 'pending', 1, $3)`,
		p.Id, pend.Id, digestOf([]byte("x"))); pgCode(err) != "23000" && pgCode(err) != "23514" {
		t.Errorf("pending target row: %v", err)
	}
}

// --- recheck ---------------------------------------------------------------------------------------

func TestPlanRecheckEveryReason(t *testing.T) {
	type tc struct {
		name string
		want apitypes.PlanReason
		do   func(w *planWorld, p apitypes.Plan)
	}
	cases := []tc{
		{"expired by the clock", apitypes.PlanReasonExpired, func(w *planWorld, p apitypes.Plan) { w.e.advance(15 * time.Minute) }},
		{"cancelled", apitypes.PlanReasonCancelled, func(w *planWorld, p apitypes.Plan) {
			if r := w.e.as(w.bob, "POST", "/api/v1/plans/"+p.Id+"/cancel", nil); r.code != 200 {
				w.e.t.Fatalf("cancel: %d", r.code)
			}
		}},
		{"host suspended", apitypes.PlanReasonHostStateChanged, func(w *planWorld, p apitypes.Plan) {
			w.e.reauth(w.a, alicePW)
			if r := w.e.as(w.a, "POST", "/api/v1/hosts/"+w.host.Id+"/suspend", map[string]string{"reason": "maintenance"}); r.code != 200 {
				w.e.t.Fatalf("suspend: %d %s", r.code, r.body)
			}
		}},
		{"host retired", apitypes.PlanReasonHostStateChanged, func(w *planWorld, p apitypes.Plan) {
			w.e.reauth(w.a, alicePW)
			if r := w.e.as(w.a, "POST", "/api/v1/hosts/"+w.host.Id+"/retire", map[string]string{"reason": "decommissioned"}); r.code != 200 {
				w.e.t.Fatalf("retire: %d %s", r.code, r.body)
			}
		}},
		{"suspend and resume (policy revision moved)", apitypes.PlanReasonHostPolicyChanged, func(w *planWorld, p apitypes.Plan) {
			w.e.reauth(w.a, alicePW)
			if r := w.e.as(w.a, "POST", "/api/v1/hosts/"+w.host.Id+"/suspend", map[string]string{"reason": "maintenance"}); r.code != 200 {
				w.e.t.Fatalf("suspend: %d", r.code)
			}
			if r := w.e.as(w.a, "POST", "/api/v1/hosts/"+w.host.Id+"/resume", nil); r.code != 200 {
				w.e.t.Fatalf("resume: %d", r.code)
			}
		}},
		{"environment changed", apitypes.PlanReasonHostPolicyChanged, func(w *planWorld, p apitypes.Plan) {
			w.e.reauth(w.a, alicePW)
			r := w.e.getHost(w.a, w.host.Id)
			if r := w.e.as(w.a, "PUT", "/api/v1/hosts/"+w.host.Id+"/env", map[string]string{"env": "prod"}, ifMatch(etag(r))); r.code != 200 {
				w.e.t.Fatalf("env: %d %s", r.code, r.body)
			}
		}},
		{"profile reassigned", apitypes.PlanReasonProfileChanged, func(w *planWorld, p apitypes.Plan) {
			v := w.e.customProfile("team-base", 1, `{"observation_ttl_minutes":15}`, false)
			w.e.reauth(w.a, alicePW)
			r := w.e.getHost(w.a, w.host.Id)
			if r := w.e.assign(w.a, w.host.Id, etag(r), v); r.code != 200 {
				w.e.t.Fatalf("assign: %d %s", r.code, r.body)
			}
		}},
		{"group membership added", apitypes.PlanReasonMembershipChanged, func(w *planWorld, p apitypes.Plan) {
			w.e.reauth(w.a, alicePW)
			if r := w.e.joinGroup(w.a, w.host.Id, w.e.superGroup("late")); r.code != 200 {
				w.e.t.Fatalf("join: %d", r.code)
			}
		}},
		{"group revision bumped", apitypes.PlanReasonMembershipChanged, nil}, // special-cased below
		{"task retired", apitypes.PlanReasonTaskRetired, func(w *planWorld, p apitypes.Plan) {
			w.e.reauth(w.a, alicePW)
			if r := w.e.as(w.a, "POST", "/api/v1/tasks/echo-plan/retire", nil); r.code != 200 {
				w.e.t.Fatalf("retire task: %d %s", r.code, r.body)
			}
		}},
		{"actor lost run.plan", apitypes.PlanReasonActorLostPermission, func(w *planWorld, p apitypes.Plan) {
			w.e.give("bob", "viewer", "allow", "") // keeps host.read so the plan stays visible to bob
			if _, err := w.e.c.superConn(w.e.t, w.e.db).Exec(context.Background(),
				`UPDATE sakuraops.user_role_grants SET revoked_at = now() WHERE role = 'operator' AND user_id = $1`, w.e.userID("bob")); err != nil {
				w.e.t.Fatal(err)
			}
		}},
		{"actor deny on the host's group", apitypes.PlanReasonActorLostPermission, func(w *planWorld, p apitypes.Plan) {
			g := w.e.superGroup("denied")
			w.e.give("bob", "viewer", "allow", "")
			w.e.give("bob", "operator", "deny", g)
			w.e.reauth(w.a, alicePW)
			w.e.joinGroup(w.a, w.host.Id, g)
		}},
		{"actor disabled", apitypes.PlanReasonActorLostPermission, func(w *planWorld, p apitypes.Plan) {
			if _, err := w.e.c.superConn(w.e.t, w.e.db).Exec(context.Background(), `UPDATE sakuraops.users SET disabled = true WHERE username_norm = 'bob'`); err != nil {
				w.e.t.Fatal(err)
			}
		}},
		{"task digest no longer matches", apitypes.PlanReasonTaskDigestMismatch, func(w *planWorld, p apitypes.Plan) {
			// Corruption simulation: the append-only trigger is disabled by the owner for one statement.
			su := w.e.c.superConn(w.e.t, w.e.db)
			ctx := context.Background()
			for _, q := range []string{
				`ALTER TABLE sakuraops.task_versions DISABLE TRIGGER task_versions_guard`,
				`UPDATE sakuraops.task_versions SET digest = 'sha256:` + strings.Repeat("9", 64) + `' WHERE digest = '` + p.Task.Digest + `'`,
				`ALTER TABLE sakuraops.task_versions ENABLE TRIGGER task_versions_guard`,
			} {
				if _, err := su.Exec(ctx, q); err != nil {
					w.e.t.Fatal(describe(err))
				}
			}
		}},
		{"stored plan tampered with", apitypes.PlanReasonPlanIntegrityFailed, func(w *planWorld, p apitypes.Plan) {
			su := w.e.c.superConn(w.e.t, w.e.db)
			ctx := context.Background()
			for _, q := range []string{
				`ALTER TABLE sakuraops.plans DISABLE TRIGGER plans_guard`,
				`UPDATE sakuraops.plans SET canonical = replace(convert_from(canonical, 'UTF8'), '"policy_rev":', '"policy_rev":1')::bytea WHERE id = '` + p.Id + `'`,
				`ALTER TABLE sakuraops.plans ENABLE TRIGGER plans_guard`,
			} {
				if _, err := su.Exec(ctx, q); err != nil {
					w.e.t.Fatal(describe(err))
				}
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newPlanWorld(t, authOpts{})
			e := w.e
			if c.name == "group revision bumped" {
				// Join first, plan, then bump the group's revision through a second membership change.
				g := e.superGroup("g2")
				e.joinGroup(w.a, w.host.Id, g)
				p := e.mustPlan(w.bob, planBody("echo-plan", inputs(nil), w.host.Id))
				if c := e.checkPlan(w.bob, p.Id); !c.Ok {
					t.Fatalf("fresh: %+v", c)
				}
				if _, err := e.c.superConn(t, e.db).Exec(context.Background(), `UPDATE sakuraops.host_groups SET revision = revision + 1 WHERE id = $1`, g); err != nil {
					t.Fatal(err)
				}
				if ck := e.checkPlan(w.bob, p.Id); ck.Ok || !hasReason(ck, apitypes.PlanReasonMembershipChanged) || ck.Reason == nil {
					t.Fatalf("group revision bump not detected: %+v", ck)
				}
				return
			}
			p := e.mustPlan(w.bob, planBody("echo-plan", inputs(nil), w.host.Id))
			if ck := e.checkPlan(w.bob, p.Id); !ck.Ok {
				t.Fatalf("a fresh plan must be ok: %+v", ck)
			}
			c.do(w, p)
			viewer := e.mustLoginOrAdmin(w, c.name)
			r := e.as(viewer, "GET", "/api/v1/plans/"+p.Id+"/check", nil)
			if r.code != 200 {
				t.Fatalf("check: %d %s", r.code, r.body)
			}
			ck := decode[apitypes.PlanCheck](t, r)
			if ck.Ok || ck.Reason == nil || !hasReason(ck, c.want) {
				t.Fatalf("reasons = %v, want %s (%+v)", ck.Reasons, c.want, ck)
			}
			if len(ck.Targets) != 1 {
				t.Fatalf("targets: %+v", ck.Targets)
			}
			// Per-target reasons for host-level causes.
			switch c.want {
			case apitypes.PlanReasonHostStateChanged, apitypes.PlanReasonHostPolicyChanged, apitypes.PlanReasonProfileChanged, apitypes.PlanReasonMembershipChanged, apitypes.PlanReasonActorLostPermission:
				if ck.Targets[0].Ok || len(ck.Targets[0].Reasons) == 0 {
					t.Fatalf("target must carry the reason: %+v", ck.Targets[0])
				}
			}
			// The dry run changes nothing.
			if n := e.count(`SELECT count(*) FROM sakuraops.plans WHERE id = $1 AND status = 'ready'`, p.Id); n != 1 && c.want != apitypes.PlanReasonCancelled {
				t.Fatalf("check changed the plan")
			}
			if c.want == apitypes.PlanReasonPlanIntegrityFailed {
				if r := e.as(w.a, "GET", "/api/v1/plans/"+p.Id, nil); r.code != 503 || r.errCode() != "integrity_error" {
					t.Fatalf("tampered plan served: %d %s", r.code, r.body)
				}
			}
		})
	}
}

// mustLoginOrAdmin returns the session that inspects a plan after the change: bob with a fresh login (his grants changed, so the
// old session is stale) while he can still log in, alice (run.cancel.any and host.read on everything) once he is disabled or denied.
func (e *authEnv) mustLoginOrAdmin(w *planWorld, name string) session {
	if name == "actor disabled" || name == "actor deny on the host's group" { // bob cannot see the plan any more (deny hides the host)
		return w.a
	}
	return e.mustLogin("bob", bobPW)
}

// action_unavailable: the availability of the actions can only worsen between planning and use; a "restarted
// hub" whose release no longer accepts the simulator sees the plan as stale.
func TestPlanRecheckActionUnavailable(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	e := w.e
	p := e.mustPlan(w.bob, planBody("echo-plan", inputs(nil), w.host.Id))
	e2 := startAuthEnv(t, e.c, e.db, e.clock, authOpts{planAvail: func([]string) (bool, string) { return false, "adapter_not_accepted" }})
	ck := e2.checkPlan(w.bob, p.Id)
	if ck.Ok || !hasReason(ck, apitypes.PlanReasonActionUnavailable) {
		t.Fatalf("%+v", ck)
	}
	// And the new release refuses to create one.
	if r := e2.postPlan(w.bob, planBody("echo-plan", inputs(nil), w.host.Id)); r.code != 422 || r.errCode() != "action_unavailable" {
		t.Fatalf("%d %s", r.code, r.body)
	}
}

// Real (non-simulator) actions: allowed only on a host whose profile pins exactly this task version. Since NEXT-022 linux.facts has an
// accepted adapter, so this runs against the real availability table (no seam).
func TestPlanRealActionNeedsProfileMembership(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	e := w.e
	a := w.a
	e.mustPublish(a, customActionDoc("custom-facts", "linux.facts"))
	prod := e.activeHost(a, "prod-01", "prod")
	bare := e.activeHost(a, "bare-01", "lab")
	if _, err := e.c.superConn(t, e.db).Exec(context.Background(), `UPDATE sakuraops.hosts SET profile_version_id = NULL, policy_rev = policy_rev + 1 WHERE id = $1`, bare.Id); err != nil {
		t.Fatal(err)
	}
	facts := func(hosts ...string) map[string]any {
		return map[string]any{"task_slug": "linux-facts", "task_version": 1, "targets": map[string]any{"host_ids": hosts}}
	}
	// Planning also needs the agents to have reported the action (issue #97, capabilities_test.go).
	e.reportCaps(w.host.Id, "linux.facts@1")
	e.reportCaps(prod.Id, "linux.facts@1")
	// Pinned by linux-basic: lab and prod (a D0 read may run on prod), the snapshot records the profile.
	p := e.mustPlan(w.bob, facts(w.host.Id, prod.Id))
	if len(p.Targets) != 2 || p.Targets[0].Profile == nil || p.Targets[1].Profile == nil {
		t.Fatalf("plan: %+v", p)
	}
	envs := map[string]string{}
	for _, tg := range p.Targets {
		envs[tg.HostId] = string(tg.Env)
	}
	if envs[w.host.Id] != "lab" || envs[prod.Id] != "prod" {
		t.Fatalf("env snapshot: %v", envs)
	}
	if ck := e.checkPlan(w.bob, p.Id); !ck.Ok {
		t.Fatalf("%+v", ck)
	}
	// No profile.
	if r := e.postPlan(w.bob, facts(bare.Id)); r.code != 422 || r.errCode() != "host_without_profile" {
		t.Fatalf("bare: %d %s", r.code, r.body)
	}
	// A custom task is not in the profile.
	if r := e.postPlan(w.bob, planBody("custom-facts", nil, w.host.Id)); r.code != 422 || r.errCode() != "task_not_in_profile" {
		t.Fatalf("custom: %d %s", r.code, r.body)
	}
	// The simulator rule still holds next to it.
	if r := e.postPlan(w.bob, planBody("echo-plan", inputs(nil), prod.Id)); r.code != 422 || r.errCode() != "simulator_lab_only" {
		t.Fatalf("simulator on prod: %d %s", r.code, r.body)
	}
	// A profile that no longer pins the task: stale after reassignment, and a new plan is refused.
	v := e.customProfile("team-base", 1, `{}`, false)
	e.reauth(a, alicePW)
	hr := e.getHost(a, w.host.Id)
	if r := e.assign(a, w.host.Id, etag(hr), v); r.code != 200 {
		t.Fatalf("assign: %d %s", r.code, r.body)
	}
	if r := e.postPlan(w.bob, facts(w.host.Id)); r.code != 422 || r.errCode() != "task_not_in_profile" {
		t.Fatalf("after reassignment: %d %s", r.code, r.body)
	}
	if ck := e.checkPlan(w.bob, p.Id); ck.Ok || !hasReason(ck, apitypes.PlanReasonProfileChanged) {
		t.Fatalf("%+v", ck)
	}
}

// --- visibility, listing, cancel ---------------------------------------------------------------

func TestPlanVisibilityListAndCancel(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	e.mustPublish(a, planTaskDoc("echo-plan"))
	ga, gb := e.superGroup("a"), e.superGroup("b")
	ha, hb := e.activeHost(a, "lab-a", "lab"), e.activeHost(a, "lab-b", "lab")
	e.joinGroup(a, ha.Id, ga)
	e.joinGroup(a, hb.Id, gb)
	e.give("bob", "operator", "allow", "")
	e.give("carol", "viewer", "allow", "")
	b, c := e.mustLogin("bob", bobPW), e.mustLogin("carol", carolPW)
	erin := "erin correct horse battery"
	e.addUser("erin", erin, false)
	e.give("erin", "operator", "allow", "")
	er := e.mustLogin("erin", erin)
	nobody := "nobody correct horse battery"
	e.addUser("nobody", nobody, false)
	nb := e.mustLogin("nobody", nobody)

	var ids []string
	for i := 0; i < 3; i++ {
		e.advance(time.Second) // distinct creation times: the listing is newest first
		ids = append(ids, e.mustPlan(b, planBody("echo-plan", inputs(nil), ha.Id)).Id)
	}
	e.advance(time.Second)
	onBoth := e.mustPlan(b, planBody("echo-plan", inputs(nil), ha.Id, hb.Id))
	if r := e.as(er, "GET", "/api/v1/plans", nil); r.code != 200 || len(decode[apitypes.PlanPage](t, r).Items) != 0 {
		t.Fatalf("erin sees bob's plans in her list: %s", r.body)
	}

	// Listing: own plans only, newest first, paged by keyset.
	var got []string
	cursor := ""
	for i := 0; i < 10; i++ {
		q := "?limit=2"
		if cursor != "" {
			q += "&cursor=" + url.QueryEscape(cursor)
		}
		r := e.as(b, "GET", "/api/v1/plans"+q, nil)
		if r.code != 200 {
			t.Fatalf("list: %d %s", r.code, r.body)
		}
		pg := decode[apitypes.PlanPage](t, r)
		for _, p := range pg.Items {
			got = append(got, p.Id)
		}
		if pg.NextCursor == nil {
			break
		}
		cursor = *pg.NextCursor
	}
	want := []string{onBoth.Id, ids[2], ids[1], ids[0]}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("order: %v want %v", got, want)
	}
	if r := e.as(b, "GET", "/api/v1/plans?cursor=bogus", nil); r.code != 400 || r.errCode() != "bad_cursor" {
		t.Fatalf("bad cursor: %d %s", r.code, r.body)
	}
	if r := e.as(b, "GET", "/api/v1/plans?limit=0", nil); r.code != 400 {
		t.Fatalf("limit: %d", r.code)
	}
	if r := e.as(nb, "GET", "/api/v1/plans", nil); r.code != 403 {
		t.Fatalf("no host.read anywhere: %d", r.code)
	}

	// Reading: the creator and an administrator (run.cancel.any + host.read); anyone else, a no-grant user and a
	// malformed id look the same as a missing plan.
	missing := e.as(b, "GET", "/api/v1/plans/"+uuid0, nil)
	for who, s := range map[string]session{"bob": b, "alice": a} {
		if r := e.as(s, "GET", "/api/v1/plans/"+ids[0], nil); r.code != 200 {
			t.Errorf("%s get: %d %s", who, r.code, r.body)
		}
		if r := e.as(s, "GET", "/api/v1/plans/"+ids[0]+"/check", nil); r.code != 200 {
			t.Errorf("%s check: %d", who, r.code)
		}
	}
	for who, s := range map[string]session{"carol (viewer)": c, "erin (other operator)": er, "nobody": nb} {
		for _, path := range []string{"/api/v1/plans/" + ids[0], "/api/v1/plans/" + ids[0] + "/check"} {
			r := e.as(s, "GET", path, nil)
			if r.code != 404 || string(stripRequestID(r.body)) != string(stripRequestID(missing.body)) {
				t.Errorf("%s %s: %d %s", who, path, r.code, r.body)
			}
		}
		if r := e.as(s, "POST", "/api/v1/plans/"+ids[0]+"/cancel", nil); r.code != 404 {
			t.Errorf("%s cancel: %d %s", who, r.code, r.body)
		}
	}
	if r := e.as(b, "GET", "/api/v1/plans/not-a-uuid", nil); r.code != 404 {
		t.Errorf("malformed: %d", r.code)
	}

	// Losing the read scope of one target hides the whole plan from its creator (it would leak the host).
	e.give("bob", "viewer", "deny", gb)
	b = e.mustLogin("bob", bobPW)
	if r := e.as(b, "GET", "/api/v1/plans/"+onBoth.Id, nil); r.code != 404 {
		t.Errorf("plan with a hidden target: %d %s", r.code, r.body)
	}
	if r := e.as(b, "POST", "/api/v1/plans/"+onBoth.Id+"/cancel", nil); r.code != 404 {
		t.Errorf("cancel with a hidden target: %d", r.code)
	}
	pg := decode[apitypes.PlanPage](t, e.as(b, "GET", "/api/v1/plans?limit=200", nil))
	if len(pg.Items) != 3 {
		t.Errorf("list must drop the plan with a hidden target: %d", len(pg.Items))
	}
	if r := e.as(a, "GET", "/api/v1/plans/"+onBoth.Id, nil); r.code != 200 {
		t.Errorf("admin: %d", r.code)
	}

	// Cancel: the creator (run.cancel.own), idempotent and audited once; an administrator (run.cancel.any) too.
	r1 := e.as(b, "POST", "/api/v1/plans/"+ids[0]+"/cancel", nil)
	if r1.code != 200 {
		t.Fatalf("cancel: %d %s", r1.code, r1.body)
	}
	cp := decode[apitypes.Plan](t, r1)
	if cp.Status != "cancelled" || cp.CancelledAt == nil || cp.CancelledBy == nil || *cp.CancelledBy != e.userID("bob") || cp.Digest == "" {
		t.Fatalf("cancelled plan: %+v", cp)
	}
	r2 := e.as(b, "POST", "/api/v1/plans/"+ids[0]+"/cancel", nil)
	if r2.code != 200 || decode[apitypes.Plan](t, r2).CancelledAt == nil || !decode[apitypes.Plan](t, r2).CancelledAt.Equal(*cp.CancelledAt) {
		t.Fatalf("second cancel: %d %s", r2.code, r2.body)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE action = 'plan.cancel' AND result = 'success'`); n != 1 {
		t.Fatalf("successful plan.cancel audit rows = %d (the idempotent repeat must write none)", n)
	}
	if ck := e.checkPlan(b, ids[0]); ck.Ok || !hasReason(ck, apitypes.PlanReasonCancelled) {
		t.Fatalf("%+v", ck)
	}
	if r := e.as(a, "POST", "/api/v1/plans/"+ids[1]+"/cancel", nil); r.code != 200 {
		t.Fatalf("admin cancel: %d %s", r.code, r.body)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE action = 'plan.cancel' AND result = 'success'`); n != 2 {
		t.Fatalf("successful plan.cancel audit rows = %d", n)
	}
	// Cancelled plans stay readable and keep the same digest.
	if g := decode[apitypes.Plan](t, e.as(b, "GET", "/api/v1/plans/"+ids[1], nil)); g.Status != "cancelled" || g.Digest == "" {
		t.Fatalf("%+v", g)
	}

	// An expired plan reads as expired without any job; cancelling it is still allowed and harmless.
	e.advance(16 * time.Minute)
	if g := decode[apitypes.Plan](t, e.as(b, "GET", "/api/v1/plans/"+ids[2], nil)); g.Status != "expired" {
		t.Fatalf("status = %s", g.Status)
	}
	if g := decode[apitypes.Plan](t, e.as(b, "GET", "/api/v1/plans/"+ids[1], nil)); g.Status != "cancelled" {
		t.Fatalf("cancelled must stay cancelled once expired: %s", g.Status)
	}
	if ck := e.checkPlan(b, ids[2]); ck.Ok || !hasReason(ck, apitypes.PlanReasonExpired) {
		t.Fatalf("%+v", ck)
	}
}

// A user whose run.cancel.own grant is limited to one group cannot cancel a plan that reaches another group.
func TestPlanCancelNeedsPermissionOnEveryTarget(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	e.mustPublish(a, planTaskDoc("echo-plan"))
	ga, gb := e.superGroup("a"), e.superGroup("b")
	ha, hb := e.activeHost(a, "lab-a", "lab"), e.activeHost(a, "lab-b", "lab")
	e.joinGroup(a, ha.Id, ga)
	e.joinGroup(a, hb.Id, gb)
	e.give("bob", "operator", "allow", "")
	b := e.mustLogin("bob", bobPW)
	p := e.mustPlan(b, planBody("echo-plan", inputs(nil), ha.Id, hb.Id))
	// bob's operator grant becomes group-scoped to a, plus read on b: he still sees the plan (host.read on both)
	// but may cancel only what he may cancel on every target.
	if _, err := e.c.superConn(t, e.db).Exec(context.Background(), `UPDATE sakuraops.user_role_grants SET revoked_at = now() WHERE user_id = $1`, e.userID("bob")); err != nil {
		t.Fatal(err)
	}
	e.give("bob", "operator", "allow", ga)
	e.give("bob", "viewer", "allow", gb)
	b = e.mustLogin("bob", bobPW)
	if r := e.as(b, "GET", "/api/v1/plans/"+p.Id, nil); r.code != 200 {
		t.Fatalf("get: %d %s", r.code, r.body)
	}
	if r := e.as(b, "POST", "/api/v1/plans/"+p.Id+"/cancel", nil); r.code != 403 || r.errCode() != "forbidden" {
		t.Fatalf("cancel: %d %s", r.code, r.body)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.plans WHERE id = $1 AND status = 'cancelled'`, p.Id); n != 0 {
		t.Fatal("a refused cancel changed the plan")
	}
	if e.countedDenial("plan.cancel", "no_grant") != 1 {
		t.Fatalf("denied cancel not counted: %d", e.countedDenial("plan.cancel", "no_grant"))
	}
}

func TestPlanRoutesRequireASession(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	e := w.e
	p := e.mustPlan(w.bob, planBody("echo-plan", inputs(nil), w.host.Id))
	for _, c := range []struct{ m, path string }{
		{"GET", "/api/v1/plans"}, {"POST", "/api/v1/plans"}, {"GET", "/api/v1/plans/" + p.Id}, {"GET", "/api/v1/plans/" + p.Id + "/check"}, {"POST", "/api/v1/plans/" + p.Id + "/cancel"},
	} {
		if r := e.do(c.m, c.path, nil); r.code != 401 {
			t.Errorf("%s %s anonymous: %d", c.m, c.path, r.code)
		}
	}
	for _, c := range []struct{ m, path string }{{"PUT", "/api/v1/plans/" + p.Id}, {"DELETE", "/api/v1/plans/" + p.Id}, {"PATCH", "/api/v1/plans/" + p.Id}, {"POST", "/api/v1/plans/" + p.Id + "/check"}} {
		if r := e.as(w.bob, c.m, c.path, nil); r.code != 405 {
			t.Errorf("%s %s: %d, plans cannot be edited or deleted over the API", c.m, c.path, r.code)
		}
	}
	// Unknown fields and a wrong content type are refused.
	if r := e.postPlan(w.bob, map[string]any{"task_slug": "echo-plan", "task_version": 1, "targets": map[string]any{"host_ids": []string{w.host.Id}}, "risk": "D1"}); r.code != 400 {
		t.Errorf("unknown field: %d %s", r.code, r.body)
	}
	if r := e.postPlan(w.bob, map[string]any{"task_slug": "echo-plan", "task_version": 1, "targets": map[string]any{"host_ids": []string{w.host.Id}, "group_id": uuid0}}); r.code != 400 {
		t.Errorf("group selector is not implemented and must not be silently ignored: %d %s", r.code, r.body)
	}
}

// The largest plan: exactly MaxTargets hosts, in a group each pair so memberships differ, committed through the
// same triggers (sorted, distinct, count tied to the document) as any other plan.
func TestPlanWithTheMaximumNumberOfTargets(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	e := w.e
	su := e.c.superConn(t, e.db)
	ctx := context.Background()
	if _, err := su.Exec(ctx, `INSERT INTO sakuraops.hosts (alias, alias_norm, env, state)
		SELECT 'bulk-' || n, 'bulk-' || n, 'lab', 'active' FROM generate_series(1, $1::int - 1) AS n`, plans.MaxTargets); err != nil {
		t.Fatal(describe(err))
	}
	rows, err := su.Query(ctx, `SELECT id::text FROM sakuraops.hosts WHERE state = 'active' ORDER BY random()`)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	rows.Close()
	if len(ids) != plans.MaxTargets {
		t.Fatalf("hosts = %d", len(ids))
	}
	p := e.mustPlan(w.bob, planBody("echo-plan", inputs(nil), ids...))
	if len(p.Targets) != plans.MaxTargets {
		t.Fatalf("targets = %d", len(p.Targets))
	}
	for i := 1; i < len(p.Targets); i++ {
		if p.Targets[i-1].HostId >= p.Targets[i].HostId {
			t.Fatal("targets are not sorted by host id")
		}
	}
	if ck := e.checkPlan(w.bob, p.Id); !ck.Ok || len(ck.Targets) != plans.MaxTargets {
		t.Fatalf("check: ok=%v targets=%d", ck.Ok, len(ck.Targets))
	}
	if r := e.postPlan(w.bob, planBody("echo-plan", inputs(nil), append(ids, uuid0)...)); r.code != 422 || r.errCode() != "too_many_targets" {
		t.Fatalf("101 targets: %d %s", r.code, r.body)
	}
}
