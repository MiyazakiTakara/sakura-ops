//go:build integration

package integration

import (
	"context"
	"errors"
	"testing"

	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/signerwire"
)

// NEXT-021: TOCTOU. A change that happens AFTER a plan was frozen must stop the work at
// every later boundary, not only at the one the original test happened to cover:
//
//	run creation (hub recheck with locks)  -> 409 plan_stale, nothing is created
//	worker claim (recheck, no signer call)  -> host run blocked, signer never called
//	signer (its own recheck, own role)      -> refusal plan_stale, nothing journalled
//
// Each change is applied to a fresh world after: plan P1 + run R1 (queued), plan P2 (no
// run yet) and plan P3 + run R3 (forced to running so the signer's run check passes and
// only the recheck can refuse).
func TestToctouEveryChangeStopsEveryBoundary(t *testing.T) {
	type change struct {
		name string
		want apitypes.PlanReason
		do   func(rw *runWorld)
	}
	changes := []change{
		{"host suspended", apitypes.PlanReasonHostStateChanged, func(rw *runWorld) {
			rw.e.reauth(rw.a, alicePW)
			if r := rw.e.as(rw.a, "POST", "/api/v1/hosts/"+rw.host.Id+"/suspend", map[string]string{"reason": "maintenance"}); r.code != 200 {
				t.Fatalf("suspend: %d %s", r.code, r.body)
			}
		}},
		{"host retired", apitypes.PlanReasonHostStateChanged, func(rw *runWorld) {
			rw.e.reauth(rw.a, alicePW)
			if r := rw.e.as(rw.a, "POST", "/api/v1/hosts/"+rw.host.Id+"/retire", map[string]string{"reason": "decommissioned"}); r.code != 200 {
				t.Fatalf("retire: %d %s", r.code, r.body)
			}
		}},
		{"environment changed", apitypes.PlanReasonHostPolicyChanged, func(rw *runWorld) {
			rw.e.reauth(rw.a, alicePW)
			h := rw.e.getHost(rw.a, rw.host.Id)
			if r := rw.e.as(rw.a, "PUT", "/api/v1/hosts/"+rw.host.Id+"/env", map[string]string{"env": "prod"}, ifMatch(etag(h))); r.code != 200 {
				t.Fatalf("env: %d %s", r.code, r.body)
			}
		}},
		{"profile reassigned", apitypes.PlanReasonProfileChanged, func(rw *runWorld) {
			v := rw.e.customProfile("team-base", 1, `{"observation_ttl_minutes":15}`, false)
			rw.e.reauth(rw.a, alicePW)
			h := rw.e.getHost(rw.a, rw.host.Id)
			if r := rw.e.assign(rw.a, rw.host.Id, etag(h), v); r.code != 200 {
				t.Fatalf("assign: %d %s", r.code, r.body)
			}
		}},
		{"group membership added", apitypes.PlanReasonMembershipChanged, func(rw *runWorld) {
			rw.e.reauth(rw.a, alicePW)
			if r := rw.e.joinGroup(rw.a, rw.host.Id, rw.e.superGroup("late")); r.code != 200 {
				t.Fatalf("join: %d", r.code)
			}
		}},
		{"creator lost run.plan (grant revoked)", apitypes.PlanReasonActorLostPermission, func(rw *runWorld) {
			rw.e.give("bob", "viewer", "allow", "")
			rw.exec(`UPDATE sakuraops.user_role_grants SET revoked_at = now() WHERE role = 'operator' AND user_id = $1`, rw.e.userID("bob"))
		}},
		{"creator disabled", apitypes.PlanReasonActorLostPermission, func(rw *runWorld) {
			rw.exec(`UPDATE sakuraops.users SET disabled = true WHERE username_norm = 'bob'`)
		}},
		{"task retired", apitypes.PlanReasonTaskRetired, func(rw *runWorld) {
			rw.e.reauth(rw.a, alicePW)
			if r := rw.e.as(rw.a, "POST", "/api/v1/tasks/echo-plan/retire", nil); r.code != 200 {
				t.Fatalf("retire task: %d %s", r.code, r.body)
			}
		}},
	}
	for _, c := range changes {
		t.Run(c.name, func(t *testing.T) {
			rw := newRunWorld(t)
			e := rw.e
			p1 := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
			r1 := rw.mustRun(rw.bob, p1.Id)
			p2 := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
			p3 := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
			r3 := rw.mustRun(rw.bob, p3.Id)
			rw.exec(`UPDATE sakuraops.runs SET state = 'running', started_at = now() WHERE id = $1`, r3.Id)

			c.do(rw)

			// Boundary 1: the hub refuses to start a run of the frozen plan.
			// (A creator who lost the permission is stopped earlier, by authorisation, with a 403.)
			resp := rw.postRun(rw.bob, p2.Id, "toctou-run-creation-1")
			switch {
			case c.want == apitypes.PlanReasonActorLostPermission:
				if resp.code != 403 && resp.code != 401 && resp.code != 404 {
					t.Errorf("run creation after the creator lost the permission: %d %s", resp.code, resp.body)
				}
			case resp.code != 409 || resp.errCode() != "plan_stale":
				t.Errorf("run creation: %d %s", resp.code, resp.body)
			}
			if rw.val(`SELECT count(*)::text FROM sakuraops.runs WHERE plan_id = $1`, p2.Id) != "0" {
				t.Error("a run exists for the plan that was created stale")
			}

			// Boundary 3 (before the worker, so only the signer can be the one refusing): the signer rechecks with its own role.
			_, err := rw.sg.SignCommand(context.Background(), newCommandID(t), p3.Id, rw.host.Id, "one")
			var ref *signerwire.Refusal
			if !errors.As(err, &ref) || ref.Code != signerwire.CodePlanStale {
				t.Fatalf("signer: %v (want refusal plan_stale)", err)
			}
			found := false
			for _, x := range ref.Reasons {
				found = found || x == string(c.want)
			}
			if !found {
				t.Errorf("signer reasons %v, want %s", ref.Reasons, c.want)
			}
			if n := e.count(`SELECT count(*) FROM sakuraops.signer_journal`); n != 0 {
				t.Errorf("the signer journalled %d commands for a stale plan", n)
			}

			// Boundary 2: the worker blocks the queued runs without calling the signer and never creates a command.
			drain(t, rw.worker("w-toctou", nil))
			if rw.signed.Load() != 0 || e.count(`SELECT count(*) FROM sakuraops.commands`) != 0 || e.count(`SELECT count(*) FROM sakuraops.signer_journal`) != 0 {
				t.Errorf("a stale plan reached signing: signer calls %d", rw.signed.Load())
			}
			if st := rw.val(`SELECT state FROM sakuraops.host_runs WHERE run_id = $1`, r1.Id); st != "blocked" {
				t.Errorf("worker: host run is %q, want blocked", st)
			}
		})
	}
}
