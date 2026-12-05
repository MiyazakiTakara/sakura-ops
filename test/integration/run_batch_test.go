//go:build integration

package integration

import (
	"context"
	"encoding/csv"
	"strings"
	"testing"

	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
)

// finish forces the host runs of a run to the given states (host order) and the run to state, as the worker would have left them. The owner
// role with triggers off is used only to set up the starting point; retry and export are the code under test.
func (rw *runWorld) finish(run, state string, hostStates ...string) {
	rw.e.t.Helper()
	ctx := context.Background()
	tx, err := rw.e.c.superConn(rw.e.t, rw.e.db).Begin(ctx)
	if err != nil {
		rw.e.t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
		rw.e.t.Fatal(err)
	}
	for i, st := range hostStates {
		if _, err := tx.Exec(ctx, `UPDATE sakuraops.host_runs SET state = $2, reason = CASE WHEN $2 = 'succeeded' THEN NULL ELSE 'agent_failed' END, started_at = now(), finished_at = now()
			WHERE id = (SELECT id FROM sakuraops.host_runs WHERE run_id = $1 ORDER BY host_id OFFSET $3 LIMIT 1)`, run, st, i); err != nil {
			rw.e.t.Fatal(describe(err))
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE sakuraops.runs SET state = $2, started_at = now(), finished_at = now() WHERE id = $1`, run, state); err != nil {
		rw.e.t.Fatal(describe(err))
	}
	if err := tx.Commit(ctx); err != nil {
		rw.e.t.Fatal(err)
	}
}

func (rw *runWorld) retry(s session, run, key string) resp {
	return rw.e.as(s, "POST", "/api/v1/runs/"+run+"/retry", nil, withHeader("Idempotency-Key", key))
}

func TestRunRetryRunsOnlyTheFailedHostsWithTheSameInputs(t *testing.T) {
	rw := newRunWorld(t)
	e := rw.e
	h2 := e.activeHost(rw.a, "lab-02", "lab")
	rw.identity(h2.Id)
	h3 := e.activeHost(rw.a, "lab-03", "lab")
	rw.identity(h3.Id)
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(map[string]any{"count": 7, "loud": true, "tags": []string{"a", "b"}, "message": "batch"}), rw.host.Id, h2.Id, h3.Id))
	run := rw.mustRun(rw.bob, p.Id)

	// Not finished: refused and audited, nothing created.
	if r := rw.retry(rw.bob, run.Id, "retry-key-0001"); r.code != 409 || r.errCode() != "run_not_finished" {
		t.Fatalf("queued run: %d %s", r.code, r.body)
	}
	plansBefore := e.count(`SELECT count(*) FROM sakuraops.plans`)

	// Host order is by id; remember which host got which state.
	rw.finish(run.Id, "partial", "succeeded", "failed", "blocked")
	got := decode[apitypes.Run](t, rw.getRun(rw.bob, run.Id))
	var wantHosts []string
	for _, h := range *got.HostRuns {
		if h.State == apitypes.HostRunStateFailed || h.State == apitypes.HostRunStateBlocked {
			wantHosts = append(wantHosts, h.HostId)
		}
	}
	if len(wantHosts) != 2 {
		t.Fatalf("setup: %+v", *got.HostRuns)
	}

	r := rw.retry(rw.bob, run.Id, "retry-key-0002")
	if r.code != 201 || r.hdr.Get("Location") == "" {
		t.Fatalf("retry: %d %s", r.code, r.body)
	}
	nr := decode[apitypes.Run](t, r)
	if nr.Id == run.Id || nr.PlanId == p.Id || nr.State != apitypes.RunStateQueued || len(*nr.HostRuns) != 2 {
		t.Fatalf("new run: %+v", nr)
	}
	for _, h := range *nr.HostRuns {
		if h.HostId != wantHosts[0] && h.HostId != wantHosts[1] {
			t.Errorf("retried a host that had succeeded: %s", h.HostId)
		}
	}
	// The same task version and the same bound inputs.
	np := decode[apitypes.Plan](t, e.as(rw.bob, "GET", "/api/v1/plans/"+nr.PlanId, nil))
	if np.InputsDigest != p.InputsDigest || np.Task.Digest != p.Task.Digest || np.Task.Version != p.Task.Version || len(np.Targets) != 2 {
		t.Fatalf("new plan differs: %+v vs %+v", np, p)
	}
	if e.count(`SELECT count(*) FROM sakuraops.plans`) != plansBefore+1 {
		t.Fatal("exactly one plan must be created")
	}
	// The original run is untouched.
	if again := decode[apitypes.Run](t, rw.getRun(rw.bob, run.Id)); again.State != apitypes.RunStatePartial {
		t.Fatalf("original run changed: %+v", again)
	}
	// The new run is not finished, so it cannot be retried; a run whose hosts all succeeded has nothing to retry.
	if r := rw.retry(rw.bob, nr.Id, "retry-key-0003"); r.code != 409 || r.errCode() != "run_not_finished" {
		t.Fatalf("retry of a queued retry: %d %s", r.code, r.body)
	}
	rw.finish(nr.Id, "succeeded", "succeeded", "succeeded")
	if r := rw.retry(rw.bob, nr.Id, "retry-key-0004"); r.code != 409 || r.errCode() != "nothing_to_retry" {
		t.Fatalf("all succeeded: %d %s", r.code, r.body)
	}
	// Cancelled hosts are not retried either.
	rw.finish(nr.Id, "cancelled", "cancelled", "cancelled")
	if r := rw.retry(rw.bob, nr.Id, "retry-key-0005"); r.code != 409 || r.errCode() != "nothing_to_retry" {
		t.Fatalf("all cancelled: %d %s", r.code, r.body)
	}

	rows := e.audit("run.retry")
	if !hasAudit(rows, "run.retry", "success", "ok") || !hasAudit(rows, "run.retry", "failure", "run_not_finished") || !hasAudit(rows, "run.retry", "failure", "nothing_to_retry") {
		t.Fatalf("audit: %+v", rows)
	}
	for _, a := range rows {
		if a.Result == "success" && (!strings.Contains(a.Details, nr.Id) || !strings.Contains(a.Details, run.Id)) {
			t.Errorf("success row must name both runs: %s", a.Details)
		}
	}
}

func TestRunRetryAndExportAreServerEnforced(t *testing.T) {
	rw := newRunWorld(t)
	e := rw.e
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	run := rw.mustRun(rw.bob, p.Id)
	rw.finish(run.Id, "failed", "failed")
	e.addUser("dave", "dave correct horse battery", false)
	e.give("dave", "operator", "allow", "")
	dave := e.mustLogin("dave", "dave correct horse battery")
	runs := e.count(`SELECT count(*) FROM sakuraops.runs`)

	// A viewer has no run.plan: 403 on retry; the run is invisible to a viewer and to another operator: 404 on export.
	if r := rw.retry(rw.ca, run.Id, "viewer-key-0001"); r.code != 403 {
		t.Errorf("viewer retry: %d %s", r.code, r.body)
	}
	if r := rw.retry(dave, run.Id, "dave-key-00001"); r.code != 404 {
		t.Errorf("other operator retry: %d %s", r.code, r.body)
	}
	for name, s := range map[string]session{"viewer": rw.ca, "other operator": dave} {
		if r := e.as(s, "GET", "/api/v1/runs/"+run.Id+"/export?format=csv", nil); r.code != 404 {
			t.Errorf("%s export: %d %s", name, r.code, r.body)
		}
	}
	// Malformed ids and unknown formats.
	if r := rw.retry(rw.bob, "not-a-uuid", "bad-id-key-01"); r.code != 404 {
		t.Errorf("malformed id: %d", r.code)
	}
	if r := e.as(rw.bob, "GET", "/api/v1/runs/"+run.Id+"/export?format=xlsx", nil); r.code != 400 {
		t.Errorf("unknown format: %d", r.code)
	}
	if r := e.as(rw.bob, "POST", "/api/v1/runs/"+run.Id+"/retry", nil); r.code != 400 {
		t.Errorf("retry without Idempotency-Key: %d", r.code)
	}
	// Tokens and anonymous callers.
	for _, c := range []struct{ m, path string }{{"POST", "/api/v1/runs/" + run.Id + "/retry"}, {"GET", "/api/v1/runs/" + run.Id + "/export"}} {
		if r := e.do(c.m, c.path, nil, withHeader("Authorization", "Bearer abc"), withHeader("Idempotency-Key", "token-key-0001")); r.code != 403 || r.errCode() != "token_not_allowed" {
			t.Errorf("%s %s with a token: %d %s", c.m, c.path, r.code, r.body)
		}
		if r := e.do(c.m, c.path, nil, withHeader("Idempotency-Key", "nosession-key1")); r.code != 401 {
			t.Errorf("%s %s without a session: %d", c.m, c.path, r.code)
		}
	}
	if e.count(`SELECT count(*) FROM sakuraops.runs`) != runs {
		t.Fatal("a refused retry must create no run")
	}
	if len(e.audit("run.export")) != 0 {
		t.Fatal("a refused export must not be audited as an export")
	}
	// Losing run.plan on the host after the run: the retry is refused by plan creation, nothing is created.
	g := e.superGroup("g")
	e.give("bob", "operator", "deny", g)
	rw.exec(`INSERT INTO sakuraops.host_group_members (host_id, group_id) VALUES ($1, $2)`, rw.host.Id, g)
	bob2 := e.mustLogin("bob", bobPW)
	if r := rw.retry(bob2, run.Id, "bob-denied-001"); r.code != 404 && r.code != 403 {
		t.Errorf("denied target: %d %s", r.code, r.body)
	}
	if e.count(`SELECT count(*) FROM sakuraops.runs`) != runs {
		t.Fatal("a denied retry must create no run")
	}
}

func TestRunExportIsSanitizedAndAudited(t *testing.T) {
	rw := newRunWorld(t)
	e := rw.e
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	run := rw.mustRun(rw.bob, p.Id)
	rw.finish(run.Id, "failed", "failed")

	r := e.as(rw.bob, "GET", "/api/v1/runs/"+run.Id+"/export?format=csv", nil)
	if r.code != 200 || !strings.HasPrefix(r.hdr.Get("Content-Type"), "text/csv") || !strings.Contains(r.hdr.Get("Content-Disposition"), "attachment") {
		t.Fatalf("csv: %d %v %s", r.code, r.hdr, r.body)
	}
	rows, err := csv.NewReader(strings.NewReader(string(r.body))).ReadAll()
	if err != nil || len(rows) < 2 {
		t.Fatalf("csv parse: %v %s", err, r.body)
	}
	if rows[1][3] != "lab-01" || rows[1][5] != "agent_failed" {
		t.Errorf("host and reason cells: %q", rows[1][3])
	}
	if strings.Contains(string(r.body), rw.host.Id) {
		t.Error("the export names a host by id")
	}
	j := e.as(rw.bob, "GET", "/api/v1/runs/"+run.Id+"/export", nil)
	ex := decode[apitypes.RunExport](t, j)
	if j.code != 200 || ex.RunId != run.Id || ex.State != apitypes.RunStateFailed || len(ex.Hosts) != 1 || ex.Counts["failed"] != 1 || ex.Task != "echo-plan@1" {
		t.Fatalf("json: %d %s", j.code, j.body)
	}
	if strings.Contains(string(j.body), rw.host.Id) {
		t.Error("the json export names a host by id")
	}
	rows2 := e.audit("run.export")
	if len(rows2) != 2 || !hasAudit(rows2, "run.export", "success", "ok") || !strings.Contains(rows2[0].Details, "csv") || !strings.Contains(rows2[1].Details, "json") {
		t.Fatalf("audit: %+v", rows2)
	}
}
