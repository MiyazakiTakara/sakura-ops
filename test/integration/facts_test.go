//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/server"
	gwsql "github.com/MiyazakiTakara/sakura-ops/internal/gateway/sqlstore"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

func (d *delWorld) mustPlanBuiltin(slug string) apitypes.Plan {
	d.e.t.Helper()
	return d.e.mustPlan(d.bob, planBody(slug, nil, d.host.Id))
}

func (d *delWorld) hostFacts(s session, hostID string) resp {
	d.e.t.Helper()
	return d.e.as(s, "GET", "/api/v1/hosts/"+hostID+"/facts", nil)
}

// NEXT-022: the three builtin tasks run end to end through the real hub API, signer, worker, gateway and agent PROCESSES. The results are
// typed and visible in the run; the facts of the host appear once, from the succeeded linux.facts command.
func TestFactsAndResultsEndToEndWithARealAgent(t *testing.T) {
	d := newDelWorld(t)
	_, cfg := d.agentDir(t, nil)
	patchAgentConfig(t, cfg, func(m map[string]any) {
		m["allow"] = []any{
			map[string]any{"action_id": "agent.ping", "version": 1},
			map[string]any{"action_id": "agent.version", "version": 1},
			map[string]any{"action_id": "linux.facts", "version": 1},
		}
	})
	gw := d.startGateway(t)
	ag := d.startAgent(t, cfg)
	d.waitConn(t, 30*time.Second, "online", status("online"))
	d.startWorker(t, "w-facts", nil)
	defer func() {
		if t.Failed() {
			t.Logf("gateway:\n%s\nagent:\n%s", gw.logs.String(), ag.logs.String())
		}
	}()

	// Before any facts command: a readable host answers collected=false and nothing else (no invented values).
	r := d.hostFacts(d.bob, d.host.Id)
	if r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	var raw map[string]any
	_ = json.Unmarshal(r.body, &raw)
	if len(raw) != 2 || raw["collected"] != false || raw["host_id"] != d.host.Id {
		t.Fatalf("no facts yet: %s", r.body)
	}

	runOf := func(slug string) apitypes.RunStep {
		t.Helper()
		run := d.run(d.mustPlanBuiltin(slug).Id)
		done := d.waitRun(t, run.Id, 60*time.Second, "succeeded", "failed", "partial", "cancelled")
		if done.State != "succeeded" {
			t.Fatalf("%s: run %s: %s", slug, done.State, d.q(`SELECT string_agg(c.status || '/' || COALESCE(c.reason, ''), ',') FROM sakuraops.commands c`))
		}
		steps := (*done.HostRuns)[0].Steps
		if len(steps) != 1 || steps[0].Result == nil {
			t.Fatalf("%s: step without a result: %+v", slug, steps)
		}
		return steps[0]
	}

	// agent.ping: what the agent knows, and what the hub measured; never an invented latency or last_seen.
	ping := runOf("agent-ping")
	if ping.Result.Outcome != "succeeded" || ping.Result.Effect != "none" || ping.Result.Outputs["status"] != "ok" || ping.Result.Outputs["adapter_id"] != "agent-native" {
		t.Fatalf("ping: %+v", ping.Result)
	}
	if v, _ := ping.Result.Outputs["agent_version"].(string); v == "" {
		t.Fatalf("ping agent_version: %v", ping.Result.Outputs)
	}
	for _, k := range []string{"latency_ms", "last_seen"} {
		if _, ok := ping.Result.Outputs[k]; ok {
			t.Errorf("the agent reported %s", k)
		}
	}
	if ping.Result.HubMeasured == nil || ping.Result.HubMeasured.OfferToAckMs == nil || *ping.Result.HubMeasured.OfferToAckMs < 0 {
		t.Fatalf("hub measurement: %+v", ping.Result.HubMeasured)
	}

	// agent.version: protocol_compatible comes from the real session's handshake.
	ver := runOf("agent-version")
	if ver.Result.Outputs["protocol_compatible"] != true || ver.Result.Outputs["agent_version"] == nil {
		t.Fatalf("version: %+v", ver.Result)
	}

	// linux.facts: typed outputs of the machine this test runs on (the agent really read /proc, uname and os-release).
	facts := runOf("linux-facts")
	o := facts.Result.Outputs
	bootID, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if o["status"] != "ok" || o["error_code"] != "" || o["boot_id"] != strings.TrimSpace(string(bootID)) {
		t.Fatalf("facts: %+v", facts.Result)
	}
	if up, ok := o["uptime_seconds"].(float64); !ok || up < 0 {
		t.Fatalf("uptime %#v", o["uptime_seconds"]) // JSON numbers are float64 through interface{}
	}
	for _, k := range []string{"os_id", "os_version", "kernel", "arch"} {
		if s, _ := o[k].(string); s == "" {
			t.Errorf("%s is empty: %+v", k, o)
		}
	}

	// The host facts: stored in the transaction that finished the command, once, from that command.
	if n := d.count(`SELECT count(*) FROM sakuraops.host_facts`); n != 1 {
		t.Fatalf("host_facts rows: %d", n)
	}
	if got := d.q(`SELECT (f.command_id = c.command_id)::text FROM sakuraops.host_facts f JOIN sakuraops.commands c ON c.command_id = f.command_id
		WHERE convert_from(c.envelope, 'UTF8')::jsonb->>'action_id' = 'linux.facts'`); got != "true" {
		t.Fatalf("facts command: %s", got)
	}
	fr := d.hostFacts(d.bob, d.host.Id)
	hf := decode[apitypes.HostFacts](t, fr)
	if fr.code != 200 || !hf.Collected || hf.OsId == nil || *hf.OsId != o["os_id"] || *hf.Kernel != o["kernel"] || string(*hf.Arch) != o["arch"] ||
		*hf.BootId != o["boot_id"] || hf.Stale == nil || *hf.Stale || hf.StaleAfterSeconds == nil || *hf.StaleAfterSeconds != 86400 ||
		hf.ObservedAt == nil || hf.ReceivedAt == nil || time.Since(*hf.ReceivedAt) > time.Minute {
		t.Fatalf("facts: %d %s", fr.code, fr.body)
	}
	// Freshness is judged by the hub's clock at read time: a day and a minute later the same row is stale.
	d.e.clock.Advance(24*time.Hour + time.Minute)
	bob2 := d.e.mustLogin("bob", bobPW) // the old session expired with the clock
	if hf2 := decode[apitypes.HostFacts](t, d.hostFacts(bob2, d.host.Id)); hf2.Stale == nil || !*hf2.Stale {
		t.Fatalf("25 h old facts must be stale: %+v", hf2)
	}

	// Visibility: a run and the facts of a host are as invisible as a missing one for someone who may not read the host.
	d.e.addUser("eve", "eve correct horse battery", false)
	d.e.give("eve", "viewer", "allow", "")
	g := d.e.superGroup("hidden")
	d.exec(`INSERT INTO sakuraops.host_group_members (host_id, group_id) VALUES ($1, $2)`, d.host.Id, g)
	d.e.give("eve", "viewer", "deny", g)
	eve := d.e.mustLogin("eve", "eve correct horse battery")
	missing := d.hostFacts(eve, "00000000-0000-4000-8000-000000000000")
	for name, rr := range map[string]resp{
		"facts of a hidden host": d.hostFacts(eve, d.host.Id),
		"malformed host id":      d.hostFacts(eve, "not-a-uuid"),
	} {
		if rr.code != 404 || rr.errCode() != "not_found" || rr.errCode() != missing.errCode() || missing.code != 404 {
			t.Errorf("%s: %d %s (missing: %d %s)", name, rr.code, rr.body, missing.code, missing.body)
		}
	}
	runID := d.q(`SELECT id::text FROM sakuraops.runs ORDER BY created_at LIMIT 1`)
	if rr := d.e.as(eve, "GET", "/api/v1/runs/"+runID, nil); rr.code != 404 || strings.Contains(string(rr.body), "os_id") {
		t.Fatalf("a hidden run: %d %s", rr.code, rr.body)
	}
	if rr := d.e.as(bob2, "GET", "/api/v1/runs/"+runID, nil); rr.code != 200 {
		t.Fatalf("the creator: %d", rr.code)
	}
	// An anonymous caller learns nothing either.
	if rr := d.e.do("GET", "/api/v1/hosts/"+d.host.Id+"/facts", nil); rr.code != 401 {
		t.Fatalf("anonymous: %d", rr.code)
	}
	_ = context.Background
}

// The agent refuses what its own allow-list does not name, and the run says so with the agent's code: nothing is run, no fact appears.
func TestFactsRefusedByTheAgentsLocalPolicy(t *testing.T) {
	d := newDelWorld(t)
	_, cfg := d.agentDir(t, nil)
	patchAgentConfig(t, cfg, func(m map[string]any) {
		m["allow"] = []any{map[string]any{"action_id": "agent.ping", "version": 1}} // linux.facts is not allowed locally
	})
	d.startGateway(t)
	d.startAgent(t, cfg)
	d.waitConn(t, 30*time.Second, "online", status("online"))
	d.startWorker(t, "w-facts-neg", nil)
	// Since issue #97 the hub knows what the agent said in Hello (agent.ping only) and refuses to plan linux.facts for this host at all.
	if r := d.e.postPlan(d.bob, map[string]any{"task_slug": "linux-facts", "task_version": 1, "targets": map[string]any{"host_ids": []string{d.host.Id}}}); r.code != 424 || r.errCode() != "capability_missing" {
		t.Fatalf("the hub must refuse the plan from the agent's own Hello: %d %s", r.code, r.body)
	}
	// The agent is still the authority at execution time. To reach its refusal, simulate a stale hub set (the operator narrowed the
	// agent's allow-list and the agent has not said Hello again): the set can only change with an epoch increase, which would fence
	// the live stream, so the owner role switches the guard off for this one statement.
	su := d.e.c.superConn(t, d.e.db)
	// One transaction: a failure rolls back, so the guard is never left disabled.
	if _, err := su.Exec(context.Background(), `BEGIN; ALTER TABLE sakuraops.agent_connections DISABLE TRIGGER agent_connections_caps_guard; `+`UPDATE sakuraops.agent_connections SET action_capabilities = array_append(action_capabilities, 'linux.facts@1') WHERE host_id = '`+d.host.Id+`'`+`; ALTER TABLE sakuraops.agent_connections ENABLE TRIGGER agent_connections_caps_guard; COMMIT`); err != nil {
		t.Fatal(describe(err))
	}
	run := d.run(d.mustPlanBuiltin("linux-facts").Id)
	done := d.waitRun(t, run.Id, 60*time.Second, "failed")
	st := (*done.HostRuns)[0].Steps[0]
	if st.State != "failed" || st.Command == nil || st.Command.Reason == nil || *st.Command.Reason != "action_not_allowed" || st.Result != nil {
		t.Fatalf("step: %+v", st)
	}
	if n := d.count(`SELECT count(*) FROM sakuraops.host_facts`); n != 0 {
		t.Fatalf("%d facts after a refused command", n)
	}
}

// The database enforces what the gateway promises, for every role: facts only from a succeeded command of the same host, only forward in
// the hub's time, written by the gateway alone.
func TestHostFactsTableInvariantsAndGrants(t *testing.T) {
	d := newDelWorld(t)
	_, cfg := d.agentDir(t, nil)
	patchAgentConfig(t, cfg, func(m map[string]any) {
		m["allow"] = []any{map[string]any{"action_id": "linux.facts", "version": 1}}
	})
	d.startGateway(t)
	d.startAgent(t, cfg)
	d.waitConn(t, 30*time.Second, "online", status("online"))
	d.startWorker(t, "w-facts-db", nil)
	d.waitRun(t, d.run(d.mustPlanBuiltin("linux-facts").Id).Id, 60*time.Second, "succeeded")
	ctx := context.Background()
	cmdID := d.q(`SELECT command_id::text FROM sakuraops.host_facts`)
	gw := mustConnect(t, d.e.c.gatewayDSN(d.e.db))
	app := mustConnect(t, d.e.c.appDSN(d.e.db))
	wk := mustConnect(t, d.e.c.workerDSN(d.e.db))
	const ins = `INSERT INTO sakuraops.host_facts (host_id, command_id, os_id, os_version, kernel, arch, uptime_seconds, boot_id, observed_at, received_at)
		VALUES ($1, $2, 'ubuntu', '24.04', '6.8.0', 'amd64', 1, '0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d', now(), now())`
	// Only the gateway writes; the hub reads; the worker has no access.
	if _, err := app.Exec(ctx, `UPDATE sakuraops.host_facts SET os_id = 'x'`); pgCode(err) != "42501" {
		t.Errorf("hub update: %v", err)
	}
	if _, err := app.Exec(ctx, `DELETE FROM sakuraops.host_facts`); pgCode(err) != "42501" {
		t.Errorf("hub delete: %v", err)
	}
	if _, err := wk.Exec(ctx, `SELECT 1 FROM sakuraops.host_facts`); pgCode(err) != "42501" {
		t.Errorf("worker read: %v", err)
	}
	if _, err := gw.Exec(ctx, `DELETE FROM sakuraops.host_facts`); pgCode(err) != "42501" {
		t.Errorf("gateway delete: %v", err)
	}
	if _, err := gw.Exec(ctx, `UPDATE sakuraops.host_facts SET host_id = host_id`); pgCode(err) != "42501" {
		t.Errorf("gateway changes the host column: %v", err)
	}
	// A command of another host cannot be the source of this host's facts.
	other := d.e.activeHost(d.a, "lab-other", "lab")
	if _, err := gw.Exec(ctx, ins+` ON CONFLICT (host_id) DO NOTHING`, other.Id, cmdID); pgCode(err) != "23000" {
		t.Errorf("a command of another host: %v", err)
	}
	// Going back in time is refused (the row is the newest by the hub's clock).
	if _, err := gw.Exec(ctx, `UPDATE sakuraops.host_facts SET received_at = received_at - interval '1 hour'`); pgCode(err) != "23000" {
		t.Errorf("older received_at: %v", err)
	}
	// Content rules.
	for name, set := range map[string]string{
		"injection in os_id":  `os_id = '$(rm -rf /)'`,
		"unknown arch":        `arch = 'vax'`,
		"negative uptime":     `uptime_seconds = -1`,
		"bad boot id":         `boot_id = 'nope'`,
		"space in the kernel": `kernel = 'a b'`,
	} {
		if _, err := gw.Exec(ctx, `UPDATE sakuraops.host_facts SET `+set); pgCode(err) != "23514" {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := d.q(`SELECT count(*)::text FROM sakuraops.host_facts WHERE command_id = $1`, cmdID); got != "1" {
		t.Fatalf("facts row: %s", got)
	}
}

// Upgrade: 00019 applies on top of 00018 alone (forward only), changes no existing table, is idempotent, and the new grants are the
// ones the golden file pins.
func TestMigration00019Upgrade(t *testing.T) {
	c := sharedPG
	db := c.newDB(t)
	ctx := context.Background()
	if _, err := newRunner(t, c, db, migrationsUpTo(t, 18)).Up(ctx); err != nil {
		t.Fatal(err)
	}
	su := c.superConn(t, db)
	if _, err := su.Exec(ctx, `SELECT 1 FROM sakuraops.host_facts`); pgCode(err) != "42P01" {
		t.Fatalf("host_facts must not exist before 00019: %v", err)
	}
	app := mustConnect(t, c.appDSN(db))
	if _, err := app.Exec(ctx, `SELECT payload FROM sakuraops.command_events`); pgCode(err) != "42501" {
		t.Fatalf("the hub must not read command events before 00019: %v", err)
	}
	applied, err := newRunner(t, c, db, migrationsUpTo(t, 19)).Up(ctx)
	if err != nil || len(applied) != 1 || applied[0].Version != 19 {
		t.Fatalf("upgrade must apply only 00019: %v %v", applied, err)
	}
	if _, err := su.Exec(ctx, `SELECT result_seq FROM sakuraops.commands`); pgCode(err) != "42703" {
		t.Fatalf("result_seq must not exist before 00020: %v", err)
	}
	if applied, err = newRunner(t, c, db, migrationsUpTo(t, 20)).Up(ctx); err != nil || len(applied) != 1 || applied[0].Version != 20 {
		t.Fatalf("upgrade must apply only 00020: %v %v", applied, err)
	}
	if _, err := su.Exec(ctx, `SELECT count(*) FROM sakuraops.host_facts`); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `SELECT payload FROM sakuraops.command_results`); err != nil {
		t.Fatalf("the hub reads result events through the view after 00019: %s", describe(err))
	}
	if _, err := app.Exec(ctx, `SELECT payload FROM sakuraops.command_events`); pgCode(err) != "42501" {
		t.Fatalf("the hub must not read the events table itself: %v", err)
	}
	if _, err := app.Exec(ctx, `SELECT envelope FROM sakuraops.commands`); pgCode(err) != "42501" {
		t.Fatalf("the hub still must not read envelopes: %v", err)
	}
	if applied, err := newRunner(t, c, db, migrationsUpTo(t, 20)).Up(ctx); err != nil || len(applied) != 0 {
		t.Fatalf("second up: %v %v", applied, err)
	}
}

// F2 and F5: the hub shows exactly the result that decided the command, whatever arrives later, in either seq order; a late result never
// touches the host's facts; and the database refuses a fact whose command did not succeed. The gateway's store is driven directly (no
// agent): the command is made `offered` by the owner, as the gateway would have done, then results are applied as the agent would send them.
func TestTheShownResultIsTheOneThatDecidedTheCommand(t *testing.T) {
	d := newDelWorld(t)
	d.startWorker(t, "w-f2", nil)
	ctx := context.Background()
	gws := gwsql.NewCommands(d.gst, gwsql.WithSimulator(task.SimulatorLab))

	// A run whose command is signed and offered, with no agent. (Planning needs the host's agent to have reported linux.facts@1.)
	d.e.reportCaps(d.host.Id, "linux.facts@1")
	runCmd := func() (runID, cmdID, agentID string) {
		run := d.run(d.mustPlanBuiltin("linux-facts").Id)
		d.eventually(t, 30*time.Second, "the command is signed", func() bool {
			return d.count(`SELECT count(*) FROM sakuraops.commands c JOIN sakuraops.host_runs h ON h.id = c.host_run_id WHERE h.run_id = $1`, run.Id) == 1
		})
		cmdID = d.q(`SELECT c.command_id::text FROM sakuraops.commands c JOIN sakuraops.host_runs h ON h.id = c.host_run_id WHERE h.run_id = $1`, run.Id)
		agentID = d.q(`SELECT agent_id::text FROM sakuraops.commands WHERE command_id = $1`, cmdID)
		d.exec(`UPDATE sakuraops.commands SET status = 'offered', offer_epoch = 1, offer_attempts = 1, offered_at = now() WHERE command_id = $1`, cmdID)
		return run.Id, cmdID, agentID
	}
	payload := func(outcome, osID string) []byte {
		return []byte(`{"outcome":"` + outcome + `","effect":"none","schema":"sakuraops.agent.core-result/draft1","observed_at":"` + time.Now().UTC().Format(time.RFC3339) +
			`","outputs":{"os_id":"` + osID + `","status":"ok"}}`)
	}
	apply := func(agentID, cmdID string, seq uint64, kind string, final *server.Final, facts *server.HostFacts, osID, outcome string) {
		t.Helper()
		if _, err := gws.ApplyEvent(ctx, agentID, server.EventReport{CommandID: cmdID, Seq: seq, Kind: kind, Payload: payload(outcome, osID), Final: final, Facts: facts}); err != nil {
			t.Fatal(describe(err))
		}
	}
	fact := func(os string) *server.HostFacts {
		return &server.HostFacts{OSID: os, OSVersion: "24.04", Kernel: "6.8.0", Arch: "amd64", BootID: "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d", UptimeSeconds: 5, ObservedAt: time.Now()}
	}
	shown := func(runID string) *apitypes.RunStepResult {
		t.Helper()
		run := d.getRun(runID)
		return (*run.HostRuns)[0].Steps[0].Result
	}

	runID, cmd, ag := runCmd()
	apply(ag, cmd, 5, "result", &server.Final{Status: "succeeded"}, fact("deciding"), "deciding", "succeeded")       // decides the command
	apply(ag, cmd, 3, "result", &server.Final{Status: "failed", Reason: "forged"}, fact("lower"), "lower", "failed") // late, LOWER seq
	apply(ag, cmd, 7, "result", &server.Final{Status: "succeeded"}, fact("higher"), "higher", "succeeded")           // late, HIGHER seq
	if got := d.q(`SELECT string_agg(seq::text, ',' ORDER BY seq) FROM sakuraops.command_events WHERE command_id = $1 AND kind = 'result'`, cmd); got != "3,5,7" {
		t.Fatalf("late results are still stored as events: %s", got)
	}
	if got := d.q(`SELECT status || '/' || result_seq FROM sakuraops.commands WHERE command_id = $1`, cmd); got != "succeeded/5" {
		t.Fatalf("command: %s", got)
	}
	r := shown(runID)
	if r == nil || r.Outcome != "succeeded" || r.Outputs["os_id"] != "deciding" {
		t.Fatalf("the hub must show the deciding result (seq 5), got %+v", r)
	}
	// The facts are the deciding command's: a late result changes nothing (the n > 0 guard).
	if got := d.q(`SELECT os_id FROM sakuraops.host_facts`); got != "deciding" {
		t.Fatalf("a late result changed the host facts: %s", got)
	}
	// The hub role reads results only through the view, and only the deciding one.
	app := mustConnect(t, d.e.c.appDSN(d.e.db))
	var n int
	if err := app.QueryRow(ctx, `SELECT count(*) FROM sakuraops.command_results WHERE command_id = $1`, cmd).Scan(&n); err != nil || n != 1 {
		t.Fatalf("view rows: %d %v", n, err)
	}
	if _, err := app.Exec(ctx, `SELECT payload FROM sakuraops.command_events`); pgCode(err) != "42501" {
		t.Fatalf("the hub must not read the events table: %v", err)
	}

	// A command that ended without a result (failed by the worker, expiry...) shows none, even if a result event arrives afterwards.
	run2, cmd2, ag2 := runCmd()
	d.exec(`UPDATE sakuraops.commands SET status = 'expired', reason = 'command_expired_undelivered', finished_at = now() WHERE command_id = $1`, cmd2)
	apply(ag2, cmd2, 2, "result", &server.Final{Status: "succeeded"}, fact("after-expiry"), "after-expiry", "succeeded")
	if r := shown(run2); r != nil {
		t.Fatalf("a result that arrived after the command ended must not be shown: %+v", r)
	}

	// F5: a fact cannot point at a command that did not succeed (the trigger's status check).
	gw := mustConnect(t, d.e.c.gatewayDSN(d.e.db))
	if _, err := gw.Exec(ctx, `UPDATE sakuraops.host_facts SET command_id = $1`, cmd2); pgCode(err) != "23000" {
		t.Fatalf("a fact from an expired command: %v", err)
	}
}
