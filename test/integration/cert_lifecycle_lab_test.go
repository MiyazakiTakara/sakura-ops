//go:build integration

package integration

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/server"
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

// suspendBeforeOffer suspends the host through the hub API immediately before the first offer is attempted: the suspension commits while the
// stream's cached host state still says active, i.e. inside the window before the next recheck (NEXT-027 review F4).
type suspendBeforeOffer struct {
	server.Commands
	once    sync.Once
	suspend func()
	offered atomic.Int64
}

func (s *suspendBeforeOffer) MarkOffered(ctx context.Context, agentID, instanceID string, epoch uint64, commandID string, margin time.Duration) (bool, error) {
	s.once.Do(s.suspend)
	ok, err := s.Commands.MarkOffered(ctx, agentID, instanceID, epoch, commandID, margin)
	if ok && err == nil {
		s.offered.Add(1)
	}
	return ok, err
}

// A command that is `ready` while the host gets suspended is never offered, even before the stream's next recheck: the offer transaction reads
// the host state under a row lock (migration 00030). Work that the agent already acked or runs is not stopped by a suspension.
func TestLabReadyCommandIsNotOfferedToAHostSuspendedBeforeTheRecheck(t *testing.T) {
	d := newDelWorld(t)
	_, cfg := d.agentDir(t, nil)
	p := d.plan("two-steps", d.host.Id)
	var w *suspendBeforeOffer
	var mu sync.Mutex
	d.startInProcGateway(t, "gw-susp", func(c server.Commands) server.Commands {
		mu.Lock()
		defer mu.Unlock()
		w = &suspendBeforeOffer{Commands: c, suspend: func() {
			if r := d.e.as(d.a, "POST", "/api/v1/hosts/"+d.host.Id+"/suspend", map[string]string{"reason": "investigation"}); r.code != 200 {
				t.Errorf("suspend: %d %s", r.code, r.body)
			}
		}}
		return w
	})
	ag := d.startAgent(t, cfg)
	d.waitConn(t, 30*time.Second, "online", status("online"))
	d.startWorker(t, "w-f4", nil)
	d.run(p.Id)
	d.eventually(t, 30*time.Second, "the command to be signed", func() bool { return d.count(`SELECT count(*) FROM sakuraops.commands`) > 0 })
	time.Sleep(4 * time.Second) // several polls and at least one recheck
	mu.Lock()
	defer mu.Unlock()
	if n := w.offered.Load(); n != 0 {
		t.Fatalf("a command was offered to a suspended host (%d)", n)
	}
	if n := d.count(`SELECT count(*) FROM sakuraops.commands WHERE offer_attempts > 0 OR status NOT IN ('ready','cancelled','rejected')`); n != 0 {
		t.Fatalf("%d commands left the ready state on a suspended host", n)
	}
	ag.stop()
}
