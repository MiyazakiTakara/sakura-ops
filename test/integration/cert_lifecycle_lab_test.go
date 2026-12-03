//go:build integration

package integration

import (
	"testing"
	"time"
)

// NEXT-027: a suspended host receives no command (the run is blocked before anything is signed, and the gateway refuses to offer to a suspended host),
// the agent stays connected (a suspension is not a revocation), and after resume the next run is delivered through the same connection and succeeds.
func TestLabSuspendedHostGetsNoDeliveryAndResumeWorks(t *testing.T) {
	d := newDelWorld(t)
	_, cfg := d.agentDir(t, nil)
	p := d.plan("two-steps", d.host.Id)
	gw := d.startGateway(t)
	ag := d.startAgent(t, cfg)
	defer func() {
		if t.Failed() {
			t.Logf("gateway:\n%s\nagent:\n%s", gw.logs.String(), ag.logs.String())
		}
	}()
	d.waitConn(t, 30*time.Second, "online", status("online"))
	run := d.run(p.Id)
	if r := d.e.as(d.a, "POST", "/api/v1/hosts/"+d.host.Id+"/suspend", map[string]string{"reason": "investigation"}); r.code != 200 {
		t.Fatalf("suspend: %d %s", r.code, r.body)
	}
	d.startWorker(t, "w-susp", nil)
	blocked := d.waitRun(t, run.Id, 30*time.Second, "succeeded", "failed", "partial", "cancelled")
	if blocked.State == "succeeded" {
		t.Fatal("a run on a suspended host succeeded")
	}
	if n := d.count(`SELECT count(*) FROM sakuraops.commands`); n != 0 {
		t.Fatalf("%d commands were signed for a suspended host", n)
	}
	// The agent was not disconnected.
	if c := d.connection(t); c == nil || c["status"] != "online" {
		t.Fatalf("a suspension must not disconnect the agent: %v", c)
	}
	// No new plan either.
	if r := d.e.as(d.bob, "POST", "/api/v1/plans", planBody("two-steps", nil, d.host.Id)); r.code != 422 {
		t.Fatalf("a plan for a suspended host: %d %s", r.code, r.body)
	}
	// Resume: the next plan and run are delivered through the same connection.
	if r := d.e.as(d.a, "POST", "/api/v1/hosts/"+d.host.Id+"/resume", nil); r.code != 200 {
		t.Fatalf("resume: %d %s", r.code, r.body)
	}
	p2 := d.e.mustPlan(d.bob, planBody("two-steps", nil, d.host.Id))
	run2 := d.run(p2.Id)
	if done := d.waitRun(t, run2.Id, 60*time.Second, "succeeded", "failed", "partial", "cancelled"); done.State != "succeeded" {
		t.Fatalf("after resume: %s", done.State)
	}
	if n := d.count(`SELECT count(*) FROM sakuraops.commands`); n != 2 {
		t.Fatalf("%d commands, want the 2 of the run after resume", n)
	}
	ag.stop()
	gw.stop()
}
