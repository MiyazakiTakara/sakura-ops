//go:build integration

package integration

import (
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/server"
)

// The end-to-end proof of NEXT-018b: hub API -> real worker process -> real signer process -> real gateway process -> real
// agent process, a two-step task on one host. The second step is signed only after the first one succeeded.
func TestDeliveryTwoStepRunEndToEnd(t *testing.T) {
	d := newDelWorld(t)
	_, cfg := d.agentDir(t, nil)
	p := d.plan("two-steps", d.host.Id)
	gw := d.startGateway(t)
	ag := d.startAgent(t, cfg)
	d.waitConn(t, 30*time.Second, "online", status("online"))
	run := d.run(p.Id)
	defer func() {
		if t.Failed() {
			t.Logf("gateway:\n%s\nagent:\n%s", gw.logs.String(), ag.logs.String())
		}
	}()
	wp := startProc(t, workerBin, "run", "-database-url-file", writeDSNFile(t, d.e.c.workerDSN(d.e.db)), "-signer-socket", d.sg.Socket, "-instance-id", "w-e2e", "-poll", "1m", "-lease", "30s", "-simulator", "lab")

	done := d.waitRun(t, run.Id, 60*time.Second, "succeeded", "failed", "partial", "cancelled")
	if done.State != "succeeded" {
		t.Fatalf("run %s\nworker:\n%s\ngateway:\n%s\nagent:\n%s", done.State, wp.logs.String(), gw.logs.String(), ag.logs.String())
	}
	if got := d.q(`SELECT string_agg(s.state || '/' || c.status, ',' ORDER BY s.step_index) FROM sakuraops.step_runs s JOIN sakuraops.commands c ON c.step_run_id = s.id
		JOIN sakuraops.host_runs h ON h.id = s.host_run_id WHERE h.run_id = $1`, run.Id); got != "succeeded/succeeded,succeeded/succeeded" {
		t.Fatalf("steps %s", got)
	}
	// The second step was signed only after the first command had its result; every claim took the next fence (one per signed step).
	if d.q(`SELECT (c2.created_at >= c1.finished_at)::text FROM sakuraops.commands c1, sakuraops.commands c2
		WHERE c1.created_at < c2.created_at`) != "true" {
		t.Fatal("the second command was signed before the first had its result")
	}
	if got := d.q(`SELECT fence::text FROM sakuraops.host_runs WHERE run_id = $1`, run.Id); got != "2" {
		t.Fatalf("fence %s, want 2 (one claim per signed step)", got)
	}
	// run_id is in the signed envelope, taken from the database.
	if n := d.count(`SELECT count(*) FROM sakuraops.commands WHERE convert_from(envelope, 'UTF8')::jsonb->>'run_id' = $1`, run.Id); n != 2 {
		t.Fatalf("%d commands carry the run id, want 2", n)
	}
	// Events are stored once each: started (1) and result (2) per command, the ResultAck followed the commit.
	if got := d.q(`SELECT string_agg(seq || kind, ',' ORDER BY seq) FROM sakuraops.command_events WHERE command_id = (SELECT command_id FROM sakuraops.commands ORDER BY created_at LIMIT 1)`); got != "1started,2result" {
		t.Fatalf("events %s", got)
	}
	if got := d.q(`SELECT count(*)::text FROM sakuraops.signer_journal`); got != "2" {
		t.Fatalf("signer journal %s", got)
	}
	if got := d.q(`SELECT string_agg(offer_attempts::text, ',') FROM sakuraops.commands`); got != "1,1" {
		t.Fatalf("offer attempts %s", got)
	}
	for _, logs := range []string{wp.logs.String(), gw.logs.String(), ag.logs.String()} {
		if strings.Contains(logs, d.e.c.wkPW) || strings.Contains(logs, d.e.c.gwPW) {
			t.Fatal("a log leaks a password")
		}
	}
	wp.stop()
	ag.stop()
	gw.stop()
}

// --- loss: a restarted gateway, a restarted agent, a lost ResultAck ---------------------------------------------------

func (d *delWorld) lossyGateway(t *testing.T, name string, set func(*lossy)) (*inProcGateway, *lossy) {
	t.Helper()
	var l *lossy
	g := d.startInProcGateway(t, name, func(c server.Commands) server.Commands {
		l = &lossy{Commands: c}
		set(l)
		return l
	})
	return g, l
}

// The gateway dies after the agent accepted and executed the command and before anything was committed: nothing is acknowledged.
// The next gateway (a new epoch) offers the SAME bytes again, the agent answers duplicate (no second execution) and resends its
// result, which is stored once.
func TestDeliveryGatewayRestartReoffersTheSameBytes(t *testing.T) {
	d := newDelWorld(t)
	_, cfg := d.agentDir(t, nil)
	p := d.plan("two-steps", d.host.Id)
	g1, l := d.lossyGateway(t, "gw-1", func(l *lossy) { l.swallowAck, l.swallowAll = true, true })
	ag := d.startAgent(t, cfg)
	d.waitConn(t, 30*time.Second, "online", status("online"))
	d.startWorker(t, "w-1", nil)
	run := d.run(p.Id)
	d.eventually(t, 30*time.Second, "the agent's report to reach the dying gateway", func() bool { l.mu.Lock(); defer l.mu.Unlock(); return l.events >= 2 })
	if st := d.cmdStatus(run.Id, 1); st != "offered" {
		t.Fatalf("command %s, want offered (nothing was committed)", st)
	}
	if n := d.count(`SELECT count(*) FROM sakuraops.command_events`); n != 0 {
		t.Fatalf("%d events stored by a gateway that lost them", n)
	}
	digest := d.q(`SELECT envelope_digest FROM sakuraops.commands WHERE offer_attempts > 0`)
	g1.stop()
	// The new gateway's re-offer and the agent's resent `started` event race (both legal); hold events until the re-offer is
	// committed so this test checks the re-offer deterministically.
	g2, _ := d.lossyGateway(t, "gw-2", func(l *lossy) { l.holdEventsUntilOffer, l.offered = true, make(chan struct{}) })
	d.waitRun(t, run.Id, 90*time.Second, "succeeded")
	if got := d.q(`SELECT offer_attempts::text || ':' || (envelope_digest = '` + digest + `')::text FROM sakuraops.commands ORDER BY created_at LIMIT 1`); got != "2:true" {
		t.Fatalf("attempts/digest %s: the first command must be offered twice with the same bytes", got)
	}
	if got := d.q(`SELECT string_agg(seq || kind, ',' ORDER BY seq) FROM sakuraops.command_events WHERE command_id = (SELECT command_id FROM sakuraops.commands ORDER BY created_at LIMIT 1)`); got != "1started,2result" {
		t.Fatalf("events %s", got)
	}
	if g2.srv.Stats().ResultAcks.Load() < 1 {
		t.Fatal("no ResultAck after the commit")
	}
	if got := d.q(`SELECT count(*)::text FROM sakuraops.signer_journal`); got != "2" {
		t.Fatalf("signer journal %s: a command was signed again", got)
	}
	ag.stop()
}

// The agent is killed after it executed the command and before its result was acknowledged. The restarted agent resends the
// result from its journal; the command is not executed again.
func TestDeliveryAgentRestartResendsTheResultWithoutRunningItAgain(t *testing.T) {
	d := newDelWorld(t)
	_, cfg := d.agentDir(t, nil)
	p := d.plan("two-steps", d.host.Id)
	_, l := d.lossyGateway(t, "gw-1", func(l *lossy) { l.swallowAck, l.swallowAll = true, true })
	ag := d.startAgent(t, cfg)
	d.waitConn(t, 30*time.Second, "online", status("online"))
	d.startWorker(t, "w-1", nil)
	run := d.run(p.Id)
	d.eventually(t, 30*time.Second, "the report", func() bool { l.mu.Lock(); defer l.mu.Unlock(); return l.events >= 2 })
	ag.kill()
	d.waitConn(t, 20*time.Second, "offline", status("offline"))
	// The restarted agent may resend the journalled result before the hub re-offers the command; then the result commits
	// and no re-offer follows. Both orders are correct, but this test asserts the re-offer path, so events wait for it.
	l.set(func(l *lossy) {
		l.swallowAck, l.swallowAll = false, false
		l.holdEventsUntilOffer, l.offered = true, make(chan struct{})
	})
	ag2 := d.startAgent(t, cfg)
	d.waitRun(t, run.Id, 90*time.Second, "succeeded")
	if got := d.q(`SELECT string_agg(seq || kind, ',' ORDER BY seq) FROM sakuraops.command_events WHERE command_id = (SELECT command_id FROM sakuraops.commands ORDER BY created_at LIMIT 1)`); got != "1started,2result" {
		t.Fatalf("events %s (a second execution would have produced a second started event or none)", got)
	}
	if got := d.q(`SELECT offer_attempts::text FROM sakuraops.commands ORDER BY created_at LIMIT 1`); got != "2" {
		t.Fatalf("offer attempts %s, want 2 (re-offered after the restart, answered duplicate)", got)
	}
	ag2.stop()
}

// The result is committed but the ResultAck never reaches the agent. After a reconnect the agent resends; the hub deduplicates on
// (command, seq) and acknowledges now.
func TestDeliveryResultAckLostIsResentAndDeduplicated(t *testing.T) {
	d := newDelWorld(t)
	_, cfg := d.agentDir(t, nil)
	p := d.plan("two-steps", d.host.Id)
	g1, _ := d.lossyGateway(t, "gw-1", func(l *lossy) { l.noResultAck = true })
	ag := d.startAgent(t, cfg)
	d.waitConn(t, 30*time.Second, "online", status("online"))
	d.startWorker(t, "w-1", nil)
	run := d.run(p.Id)
	d.waitRun(t, run.Id, 60*time.Second, "succeeded")
	if g1.srv.Stats().ResultAcks.Load() != 0 {
		t.Fatal("the ResultAck was not lost")
	}
	before := d.count(`SELECT count(*) FROM sakuraops.command_events`)
	g1.stop()
	g2, _ := d.lossyGateway(t, "gw-2", func(*lossy) {})
	d.eventually(t, 60*time.Second, "the resent results to be acknowledged", func() bool { return g2.srv.Stats().ResultAcks.Load() >= 2 })
	if after := d.count(`SELECT count(*) FROM sakuraops.command_events`); after != before || before != 4 {
		t.Fatalf("events %d -> %d: a resent result must not create rows (4 = 2 commands x started+result)", before, after)
	}
	ag.stop()
}

// --- the agent refuses ----------------------------------------------------------------------------------------------

func TestDeliveryAgentRejectsTheStepFailsWithItsCodeAndNothingIsRetried(t *testing.T) {
	d := newDelWorld(t)
	_, cfg := d.agentDir(t, nil)
	patchAgentConfig(t, cfg, func(m map[string]any) { m["allow"] = []any{} }) // local policy: nothing is allowed
	p := d.plan("two-steps", d.host.Id)
	gw := d.startGateway(t)
	ag := d.startAgent(t, cfg)
	d.waitConn(t, 30*time.Second, "online", status("online"))
	d.startWorker(t, "w-1", nil)
	// Since issue #106 the hub itself refuses to start a run for an action the agent's Hello did not list (424 at run start, see
	// capability_recheck_test.go). The agent stays the final authority, so reach ITS refusal with a stale hub set (the operator
	// narrowed the allow-list and the agent has not said Hello again).
	d.staleHubSet(t, "sakura.simulator.echo@1")
	run := d.run(p.Id)
	done := d.waitRun(t, run.Id, 60*time.Second, "failed")
	if got := d.q(`SELECT c.status || '/' || c.reason || '/' || c.offer_attempts FROM sakuraops.commands c`); got != "rejected/action_not_allowed/1" {
		t.Fatalf("command %s\n%s", got, gw.logs.String())
	}
	if got := d.q(`SELECT string_agg(s.state || ':' || COALESCE(s.reason, ''), ',' ORDER BY s.step_index) FROM sakuraops.step_runs s`); got != "failed:action_not_allowed,cancelled:host_run_failed" {
		t.Fatalf("steps %s", got)
	}
	if got := d.q(`SELECT state || '/' || reason FROM sakuraops.host_runs`); got != "failed/action_not_allowed" {
		t.Fatalf("host run %s", got)
	}
	time.Sleep(3 * time.Second) // no retry: still one command, one offer
	if got := d.q(`SELECT count(*) || '/' || max(offer_attempts) FROM sakuraops.commands`); got != "1/1" {
		t.Fatalf("%s: a rejected command must not be retried", got)
	}
	_ = done
	ag.stop()
	gw.stop()
}

// --- expiry before delivery -----------------------------------------------------------------------------------------

func TestDeliveryExpiredBeforeDeliveryFailsTheStepNeverUnknown(t *testing.T) {
	d := newDelWorld(t, "-ttl", "3s") // shorter than the gateway's offer margin: the command can never be offered
	_, cfg := d.agentDir(t, nil)
	p := d.plan("two-steps", d.host.Id)
	gw := d.startGateway(t)
	ag := d.startAgent(t, cfg)
	d.waitConn(t, 30*time.Second, "online", status("online"))
	d.startWorker(t, "w-1", nil)
	run := d.run(p.Id)
	d.waitRun(t, run.Id, 60*time.Second, "failed")
	if got := d.q(`SELECT c.status || '/' || c.reason || '/' || c.offer_attempts FROM sakuraops.commands c`); got != "expired/command_expired_undelivered/0" {
		t.Fatalf("command %s", got)
	}
	if got := d.q(`SELECT string_agg(s.state || ':' || COALESCE(s.reason, ''), ',' ORDER BY s.step_index) FROM sakuraops.step_runs s`); got != "failed:command_expired_undelivered,cancelled:host_run_failed" {
		t.Fatalf("steps %s", got)
	}
	if got := d.q(`SELECT count(*)::text FROM sakuraops.signer_journal`); got != "1" {
		t.Fatalf("an expired command was signed again (%s journal rows)", got)
	}
	ag.stop()
	gw.stop()
}

// --- multiple hosts, the per-host lock ---------------------------------------------------------------------------------

func TestDeliveryMultiHostRunWithOneFailingHostIsPartial(t *testing.T) {
	d := newDelWorld(t, "-ttl", "12s")
	_, cfg := d.agentDir(t, nil)
	h2 := d.e.activeHost(d.a, "lab-gw-silent", "lab") // a host whose agent never connects
	d.e.identityOf(d.a, h2.Id)
	p := d.plan("two-steps", d.host.Id, h2.Id)
	gw := d.startGateway(t)
	ag := d.startAgent(t, cfg)
	d.waitConn(t, 30*time.Second, "online", status("online"))
	d.startWorker(t, "w-1", nil)
	run := d.run(p.Id)
	d.waitRun(t, run.Id, 90*time.Second, "partial")
	if got := d.q(`SELECT string_agg(h.state || ':' || COALESCE(h.reason, ''), ',' ORDER BY h.state) FROM sakuraops.host_runs h`); got != "failed:command_expired_undelivered,succeeded:" {
		t.Fatalf("host runs %s", got)
	}
	ag.stop()
	gw.stop()
}

func TestDeliveryPerHostLockHoldsAcrossRuns(t *testing.T) {
	d := newDelWorld(t)
	_, cfg := d.agentDir(t, nil)
	p1, p2 := d.plan("two-steps", d.host.Id), d.plan("two-steps", d.host.Id)
	gw := d.startGateway(t)
	ag := d.startAgent(t, cfg)
	d.waitConn(t, 30*time.Second, "online", status("online"))
	r1, r2 := d.run(p1.Id), d.run(p2.Id)
	stop := d.startWorker(t, "w-1", nil)
	d.waitRun(t, r1.Id, 90*time.Second, "succeeded")
	d.waitRun(t, r2.Id, 90*time.Second, "succeeded")
	if d.q(`SELECT (a.started_at >= b.finished_at OR b.started_at >= a.finished_at)::text FROM sakuraops.host_runs a, sakuraops.host_runs b WHERE a.run_id = $1 AND b.run_id = $2`, r1.Id, r2.Id) != "true" {
		t.Fatal("the two runs were on the host at the same time")
	}
	stop()
	ag.stop()
	gw.stop()
}
