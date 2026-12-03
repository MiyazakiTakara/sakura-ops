//go:build integration

package integration

import (
	"strings"
	"testing"

	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	gwsql "github.com/MiyazakiTakara/sakura-ops/internal/gateway/sqlstore"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
	"github.com/MiyazakiTakara/sakura-ops/internal/worker"
	wsql "github.com/MiyazakiTakara/sakura-ops/internal/worker/sqlstore"
	"time"
)

// The simulator hard switch (issue #105, owner decision of 2026-12-02: no simulator in a deployed homelab). Every other integration test
// opts in to the simulator explicitly (-simulator=lab, see simulator_helpers_test.go); these tests run each component with the real
// default, OFF, against a LAB host that is ACTIVE: the case the host rules alone (env lab, state active) used to allow.

// TestSimulatorOffHub: plan creation, run start (also for a plan made while the simulator was on), the plan check and the catalog.
func TestSimulatorOffHub(t *testing.T) {
	d := newDelWorld(t) // the hub of the harness runs with the simulator on
	onPlan := d.plan("cap-two", d.host.Id)
	if r := d.postRun(onPlan.Id); r.code != 201 {
		t.Fatalf("control: with the simulator on a lab host runs: %d %s", r.code, r.body)
	}
	secondOn := d.plan("cap-two", d.host.Id) // a second ready plan, made while it was on, never run

	off := startAuthEnv(t, d.e.c, d.e.db, d.e.clock, authOpts{simOff: true}) // the same database, a hub with the default switch
	plansBefore, runsBefore := off.planRows(), off.count(`SELECT count(*) FROM sakuraops.runs`)

	// 1. A new plan for an active lab host: refused with its own stable code and status, naming the action.
	r := off.postPlan(d.bob, planBody("cap-two", nil, d.host.Id))
	if r.code != 423 || r.errCode() != "simulator_disabled" {
		t.Fatalf("plan with the simulator off: %d %s", r.code, r.body)
	}
	if b := decode[apitypes.SimulatorDisabledError](t, r); b.Action == nil || *b.Action != "sakura.simulator.echo" || b.RequestId == "" {
		t.Fatalf("body: %s", r.body)
	}
	if off.planRows() != plansBefore {
		t.Fatal("a refused plan was stored")
	}

	// 2. The plan made while it was on is rechecked at run start: refused, nothing created, audited as a failed run.create.
	k, _ := newUUID()
	rr := off.as(d.bob, "POST", "/api/v1/plans/"+secondOn.Id+"/runs", nil, withHeader("Idempotency-Key", "key-"+k))
	if rr.code != 423 || rr.errCode() != "simulator_disabled" {
		t.Fatalf("run start with the simulator off: %d %s", rr.code, rr.body)
	}
	if n := off.count(`SELECT count(*) FROM sakuraops.runs`); n != runsBefore {
		t.Fatalf("a refused run start created a run: %d -> %d", runsBefore, n)
	}
	if n := off.count(`SELECT count(*) FROM sakuraops.audit_events WHERE action = 'run.create' AND result = 'failure' AND code = 'simulator_disabled'`); n != 1 {
		t.Fatalf("the refusal must be audited once: %d", n)
	}

	// 3. The plan check says so without widening the reason vocabulary: action_unavailable plus blocked_by.
	ck := off.checkPlan(d.bob, secondOn.Id)
	if ck.Ok || !hasReason(ck, apitypes.PlanReasonActionUnavailable) || ck.BlockedBy == nil || *ck.BlockedBy != apitypes.PlanCheckBlockedBySimulatorDisabled {
		t.Fatalf("check: %+v", ck)
	}

	// 4. The catalog shows the task as not runnable and why (what the UI renders); the D0 tasks are untouched.
	tv := off.as(d.bob, "GET", "/api/v1/tasks/cap-two/versions/1", nil)
	if tv.code != 200 || !strings.Contains(string(tv.body), `"runnable":false`) || !strings.Contains(string(tv.body), `"blocked_by":"simulator_disabled"`) || !strings.Contains(string(tv.body), `"reason":"adapter_not_accepted"`) {
		t.Fatalf("catalog with the simulator off: %d %s", tv.code, tv.body)
	}
	if lv := off.as(d.bob, "GET", "/api/v1/tasks/linux-facts/versions/1", nil); !strings.Contains(string(lv.body), `"runnable":true`) || strings.Contains(string(lv.body), "simulator_disabled") {
		t.Fatalf("a D0 task stays runnable: %s", lv.body)
	}
	// ... and the lab hub still lists it as runnable (the opt-in).
	if lv := d.e.as(d.bob, "GET", "/api/v1/tasks/cap-two/versions/1", nil); !strings.Contains(string(lv.body), `"runnable":true`) {
		t.Fatalf("with the simulator on: %s", lv.body)
	}

	// 5. A D0 task still plans on the same hub (the switch is about the simulator only).
	off.reportCaps(d.host.Id, "linux.facts@1")
	if r := off.postPlan(d.bob, map[string]any{"task_slug": "linux-facts", "task_version": 1, "targets": map[string]any{"host_ids": []string{d.host.Id}}}); r.code != 201 {
		t.Fatalf("a D0 plan with the simulator off: %d %s", r.code, r.body)
	}
}

// TestSimulatorOffWorker: a run started while the simulator was on is not signed by a worker with the default switch. Two layers, each
// refuses alone: the plan recheck of Prepare (the worker's availability rule) and the capability rule of the store (CheckCapabilities).
func TestSimulatorOffWorker(t *testing.T) {
	for name, tc := range map[string]struct {
		cfg    task.SimulatorMode // worker.Config.Simulator: the availability rule of the recheck
		store  task.SimulatorMode // sqlstore.WithSimulator: the capability rule before signing
		reason string
	}{
		"worker and store off (the default)":          {task.SimulatorOff, task.SimulatorOff, "simulator_disabled"},
		"recheck on, store off: the store refuses":    {task.SimulatorLab, task.SimulatorOff, "simulator_disabled"},
		"recheck off, store lab: the recheck refuses": {task.SimulatorOff, task.SimulatorLab, "simulator_disabled"},
	} {
		t.Run(name, func(t *testing.T) {
			d := newDelWorld(t)
			run := d.run(d.plan("cap-two", d.host.Id).Id) // created while the simulator was on
			sg := &capSigner{c: d.sg}
			w, err := worker.New(wsql.New(d.wst, wsql.WithSimulator(tc.store)), sg, worker.Config{Simulator: tc.cfg, InstanceID: "w-off", Concurrency: 1, Lease: 30 * time.Second, Poll: 50 * time.Millisecond, Grace: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			drain(t, w)
			if st, why := d.hostRunOf(run.Id); st != "blocked" || why != tc.reason {
				t.Fatalf("host run: %s %s", st, why)
			}
			if s := d.stepOf(run.Id, 0); s.State != "blocked" || s.Reason == nil || *s.Reason != tc.reason || s.Command != nil {
				t.Fatalf("step one: %+v", s)
			}
			if n := d.count(`SELECT count(*) FROM sakuraops.commands`); n != 0 || sg.n.Load() != 0 {
				t.Fatalf("nothing may be signed: %d commands, %d signer calls", n, sg.n.Load())
			}
		})
	}
}

// TestSimulatorOffGateway: a command signed while the simulator was on is not offered by a gateway with the default switch, even though
// the agent's active identity reported the action: it ends rejected with simulator_disabled and is never sent. A gateway with the
// simulator on offers it (the control).
func TestSimulatorOffGateway(t *testing.T) {
	d := newDelWorld(t)
	runID, cmd, agent := d.readyCommand(t) // signed by the lab worker; the agent reported sakura.simulator.echo@1
	off := gwsql.NewCommands(d.gst)        // no option: the default
	ok, err := off.MarkOffered(t.Context(), agent, "gw-cap", d.epoch(agent), cmd, time.Second)
	ref := refusedErr(t, err)
	if ok || ref.Code != "simulator_disabled" || !ref.Rejected || ref.Action != echoCap {
		t.Fatalf("%v %+v", ok, ref)
	}
	if got := d.cmdRow(cmd); got != "rejected/simulator_disabled/0/false" {
		t.Fatalf("command: %s", got)
	}
	w, _ := d.capWorker(t)
	drain(t, w)
	if s := d.stepOf(runID, 0); s.State != "failed" || s.Reason == nil || *s.Reason != "simulator_disabled" {
		t.Fatalf("the step fails closed with the reason: %+v", s)
	}

	// Control: with the switch on the same kind of command is offered.
	d2 := newDelWorld(t)
	_, cmd2, agent2 := d2.readyCommand(t)
	if ok, err := d2.markOffered(agent2, cmd2, d2.epoch(agent2)); err != nil || !ok {
		t.Fatalf("control: %v %v", ok, err)
	}
}

// TestSimulatorOffSignerRefusesToSign: the signer started with the default switch will not sign a simulator step even if asked directly
// (the worker is not the only caller it has to distrust).
func TestSimulatorOffSignerRefusesToSign(t *testing.T) {
	d := newDelWorld(t, "-simulator", "off")
	run := d.run(d.plan("cap-two", d.host.Id).Id)
	w, sg := d.capWorker(t) // a worker with the switch on: only the signer stands in the way
	drain(t, w)
	if n := d.count(`SELECT count(*) FROM sakuraops.commands`); n != 0 {
		t.Fatalf("a command was signed with the signer off: %d", n)
	}
	if sg.n.Load() == 0 {
		t.Fatal("the worker never reached the signer: the test proves nothing")
	}
	if st, why := d.hostRunOf(run.Id); st != "blocked" || why != "simulator_disabled" {
		t.Fatalf("host run: %s %s", st, why)
	}
}
