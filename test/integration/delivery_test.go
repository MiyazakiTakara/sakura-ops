//go:build integration

package integration

import (
	"strings"
	"testing"
	"time"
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
	wp := startProc(t, workerBin, "run", "-database-url-file", writeDSNFile(t, d.e.c.workerDSN(d.e.db)), "-signer-socket", d.sg.Socket, "-instance-id", "w-e2e", "-poll", "1m", "-lease", "30s")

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
	if n := d.e.count(`SELECT count(*) FROM sakuraops.commands WHERE convert_from(envelope, 'UTF8')::jsonb->>'run_id' = $1`, run.Id); n != 2 {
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
