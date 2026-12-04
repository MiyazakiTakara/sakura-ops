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

func (d *delWorld) hostStatus(s session, hostID string) resp {
	d.e.t.Helper()
	return d.e.as(s, "GET", "/api/v1/hosts/"+hostID+"/status", nil)
}

func (d *delWorld) runTask(t *testing.T, slug string) apitypes.Run {
	t.Helper()
	run := d.run(d.e.mustPlan(d.bob, planBodyV(slug, 1, nil, d.host.Id)).Id)
	done := d.waitRun(t, run.Id, 60*time.Second, "succeeded", "failed", "partial", "cancelled")
	if done.State != "succeeded" {
		t.Fatalf("%s: run %s: %s", slug, done.State, d.q(`SELECT string_agg(c.status || '/' || COALESCE(c.reason, ''), ',') FROM sakuraops.commands c`))
	}
	return done
}

// NEXT-031/032 end to end with a real agent process that reads THIS machine's files: both observations are stored, shown with their states, the
// reboot answer matches the machine's own /run/reboot-required, nothing is invented, visibility and freshness follow the host.
func TestStatusAndUpdatesEndToEndWithARealAgent(t *testing.T) {
	d := newDelWorld(t)
	_, cfg := d.agentDir(t, nil)
	patchAgentConfig(t, cfg, func(m map[string]any) {
		m["allow"] = []any{map[string]any{"action_id": "linux.status", "version": 1}, map[string]any{"action_id": "linux.updates.status", "version": 1}}
	})
	gw := d.startGateway(t)
	ag := d.startAgent(t, cfg)
	d.waitConn(t, 30*time.Second, "online", status("online"))
	d.startWorker(t, "w-status", nil)
	defer func() {
		if t.Failed() {
			t.Logf("gateway:\n%s\nagent:\n%s", gw.logs.String(), ag.logs.String())
		}
	}()

	r := d.hostStatus(d.bob, d.host.Id)
	rep := decode[apitypes.HostStatus](t, r)
	if r.code != 200 || rep.System.Collected || rep.Updates.Collected || rep.HostId != d.host.Id {
		t.Fatalf("nothing collected yet: %d %s", r.code, r.body)
	}
	var raw map[string]map[string]any
	_ = json.Unmarshal(r.body, &raw)
	if len(raw["system"]) != 1 || len(raw["updates"]) != 1 {
		t.Fatalf("an uncollected part carries nothing but collected=false: %s", r.body)
	}

	d.runTask(t, "linux-status")
	d.runTask(t, "linux-updates-status")
	if n := d.count(`SELECT count(*) FROM sakuraops.host_status`) + d.count(`SELECT count(*) FROM sakuraops.host_updates`); n != 2 {
		t.Fatalf("observation rows: %d", n)
	}
	rr := d.hostStatus(d.bob, d.host.Id)
	rep = decode[apitypes.HostStatus](t, rr)
	sy, up := rep.System, rep.Updates
	if !sy.Collected || sy.Status == nil || sy.Stale == nil || *sy.Stale || sy.StaleAfterSeconds == nil || sy.ReceivedAt == nil || time.Since(*sy.ReceivedAt) > time.Minute ||
		sy.ServicesState == nil || sy.PackagesState == nil || sy.PkgManager == nil || sy.RebootState == nil {
		t.Fatalf("system: %s", rr.body)
	}
	if !up.Collected || up.Status == nil || up.UpdatesState == nil || up.UpdatesSource == nil || up.Stale == nil || *up.Stale {
		t.Fatalf("updates: %s", rr.body)
	}
	// Honest values: a count exists exactly when its state is ok.
	if (string(*sy.ServicesState) == "ok") != (sy.ServicesRunningCount != nil) || (string(*sy.PackagesState) == "ok") != (sy.PackagesInstalledCount != nil) ||
		(string(*up.UpdatesState) == "ok") != (up.UpgradableCount != nil) || (up.UpgradableCount == nil) != (up.SecurityCount == nil) {
		t.Fatalf("a value without its state or the reverse: %s", rr.body)
	}
	if string(*sy.Status) == "partial" && (sy.ErrorCode == nil || *sy.ErrorCode == "") {
		t.Fatalf("partial names its reason: %s", rr.body)
	}
	// The agent's reboot answer is the machine's own (Debian family), or explicitly unknown (anything else).
	_, e1 := os.Stat("/run/reboot-required")
	switch string(*sy.PkgManager) {
	case "dpkg":
		if (string(*sy.RebootState) == "required") != (e1 == nil) {
			t.Errorf("reboot_state %s, /run/reboot-required stat err %v", *sy.RebootState, e1)
		}
	default:
		if string(*sy.RebootState) != "unknown" {
			t.Errorf("a host without dpkg reports reboot unknown, got %s", *sy.RebootState)
		}
	}

	// Freshness on the hub's clock against the effective TTL.
	ttl := time.Duration(*sy.StaleAfterSeconds) * time.Second
	d.e.clock.Advance(ttl + time.Minute)
	bob2 := d.e.mustLogin("bob", bobPW)
	if h := decode[apitypes.HostStatus](t, d.hostStatus(bob2, d.host.Id)); h.System.Stale == nil || !*h.System.Stale || h.Updates.Stale == nil || !*h.Updates.Stale {
		t.Fatalf("both parts are stale after the TTL: %+v", h)
	}

	// Visibility as the host: hidden, missing and malformed are the same 404; anonymous is 401.
	d.e.addUser("eve", "eve correct horse battery", false)
	d.e.give("eve", "viewer", "allow", "")
	g := d.e.superGroup("hidden")
	d.exec(`INSERT INTO sakuraops.host_group_members (host_id, group_id) VALUES ($1, $2)`, d.host.Id, g)
	d.e.give("eve", "viewer", "deny", g)
	eve := d.e.mustLogin("eve", "eve correct horse battery")
	missing := d.hostStatus(eve, "00000000-0000-4000-8000-000000000000")
	for name, x := range map[string]resp{"hidden host": d.hostStatus(eve, d.host.Id), "malformed id": d.hostStatus(eve, "not-a-uuid")} {
		if x.code != 404 || x.errCode() != missing.errCode() || strings.Contains(string(x.body), "services") {
			t.Errorf("%s: %d %s", name, x.code, x.body)
		}
	}
	if x := d.e.do("GET", "/api/v1/hosts/"+d.host.Id+"/status", nil); x.code != 401 {
		t.Fatalf("anonymous: %d", x.code)
	}
}

// Without the capability the plan is refused (424), and the agent's own allow-list is the last control.
func TestStatusTasksRefusedWithoutTheCapability(t *testing.T) {
	d := newDelWorld(t)
	d.e.reportCaps(d.host.Id, "agent.ping@1")
	for _, slug := range []string{"linux-status", "linux-updates-status"} {
		r := d.e.postPlan(d.bob, planBodyV(slug, 1, nil, d.host.Id))
		if r.code != 424 || r.errCode() != "capability_missing" {
			t.Errorf("%s without the capability: %d %s", slug, r.code, r.body)
		}
	}
}

// Table invariants, the trigger (action and version read from the signed envelope) and grants.
func TestHostStatusTablesInvariantsTriggerAndGrants(t *testing.T) {
	d := newDelWorld(t)
	d.startWorker(t, "w-status-db", nil)
	ctx := context.Background()
	gws := gwsql.NewCommands(d.gst, gwsql.WithSimulator(task.SimulatorLab))
	d.e.reportCaps(d.host.Id, "linux.status@1", "linux.updates.status@1", "linux.resources@2")
	cmd := func(plan apitypes.Plan) (cmdID, agentID string) {
		run := d.run(plan.Id)
		d.eventually(t, 30*time.Second, "the command is signed", func() bool {
			return d.count(`SELECT count(*) FROM sakuraops.commands c JOIN sakuraops.host_runs h ON h.id = c.host_run_id WHERE h.run_id = $1`, run.Id) == 1
		})
		cmdID = d.q(`SELECT c.command_id::text FROM sakuraops.commands c JOIN sakuraops.host_runs h ON h.id = c.host_run_id WHERE h.run_id = $1`, run.Id)
		agentID = d.q(`SELECT agent_id::text FROM sakuraops.commands WHERE command_id = $1`, cmdID)
		d.exec(`UPDATE sakuraops.commands SET status = 'offered', offer_epoch = 1, offer_attempts = 1, offered_at = now() WHERE command_id = $1`, cmdID)
		return
	}
	i32 := func(v int32) *int32 { return &v }
	finish := func(agentID, cmdID string, rep server.EventReport) error {
		rep.CommandID, rep.Seq, rep.Kind, rep.Final = cmdID, 1, "result", &server.Final{Status: "succeeded"}
		rep.Payload = []byte(`{"outcome":"succeeded","effect":"none","schema":"sakuraops.agent.core-result/draft1","outputs":{}}`)
		_, err := gws.ApplyEvent(ctx, agentID, rep)
		return err
	}

	// A linux.status command stores a partial reading, with the unknown parts NULL.
	sc, sa := cmd(d.e.mustPlan(d.bob, planBodyV("linux-status", 1, nil, d.host.Id)))
	if err := finish(sa, sc, server.EventReport{Status: &server.HostStatus{Status: "partial", ErrorCode: "rpm_count_unsupported", ServicesState: "ok", ServicesRunning: i32(5),
		PkgManager: "rpm", PackagesState: "unsupported", RebootState: "unknown", ObservedAt: time.Now()}}); err != nil {
		t.Fatal(describe(err))
	}
	if n := d.count(`SELECT count(*) FROM sakuraops.host_status WHERE packages_installed_count IS NULL AND services_running_count = 5`); n != 1 {
		t.Fatalf("status row: %d", n)
	}
	// A linux.updates.status command stores its own table; the other action's command cannot write it (trigger).
	rc, ra := cmd(d.e.mustPlan(d.bob, planBodyV("linux-resources", 2, nil, d.host.Id)))
	if err := finish(ra, rc, server.EventReport{Updates: &server.HostUpdates{Status: "ok", Source: "apt", State: "ok", Upgradable: i32(3), Security: i32(1), ObservedAt: time.Now()}}); err == nil {
		t.Error("a linux.resources command wrote host_updates")
	}
	if n := d.count(`SELECT count(*) FROM sakuraops.host_updates`); n != 0 {
		t.Fatalf("rows after the refused write: %d", n)
	}
	if err := finish(ra, rc, server.EventReport{}); err != nil { // the host's next command waits for this one to finish
		t.Fatal(describe(err))
	}
	uc, ua := cmd(d.e.mustPlan(d.bob, planBodyV("linux-updates-status", 1, nil, d.host.Id)))
	// Security count above the total is refused by the table, not stored.
	if err := finish(ua, uc, server.EventReport{Updates: &server.HostUpdates{Status: "ok", Source: "apt", State: "ok", Upgradable: i32(1), Security: i32(2), ObservedAt: time.Now()}}); err == nil {
		t.Error("security_count above upgradable_count was stored")
	}
	if err := finish(ua, uc, server.EventReport{Updates: &server.HostUpdates{Status: "ok", Source: "apt", State: "ok", Upgradable: i32(3), Security: i32(1), CacheAgeSeconds: func() *int64 { v := int64(60); return &v }(), ObservedAt: time.Now()}}); err != nil {
		t.Fatal(describe(err))
	}
	if n := d.count(`SELECT count(*) FROM sakuraops.host_updates WHERE upgradable_count = 3 AND security_count = 1 AND cache_age_seconds = 60`); n != 1 {
		t.Fatalf("updates row: %d", n)
	}
	for _, q := range []string{
		`UPDATE sakuraops.host_status SET status = 'ok', error_code = NULL`, // ok needs every part known
		`UPDATE sakuraops.host_status SET services_state = 'unsupported'`,   // a value without its state
		`UPDATE sakuraops.host_status SET reboot_state = 'maybe'`,
		`UPDATE sakuraops.host_status SET pkg_manager = 'brew'`,
		`UPDATE sakuraops.host_status SET services_running_count = -1`,
	} {
		if _, err := d.e.c.superConn(t, d.e.db).Exec(ctx, q); pgCode(err) != "23514" {
			t.Errorf("%s: %v", q, err)
		}
	}
	gw := mustConnect(t, d.e.c.gatewayDSN(d.e.db))
	app := mustConnect(t, d.e.c.appDSN(d.e.db))
	wk := mustConnect(t, d.e.c.workerDSN(d.e.db))
	for _, tbl := range []string{"host_status", "host_updates"} {
		if _, err := app.Exec(ctx, `SELECT 1 FROM sakuraops.`+tbl); err != nil {
			t.Errorf("%s hub read: %v", tbl, err)
		}
		if _, err := app.Exec(ctx, `DELETE FROM sakuraops.`+tbl); pgCode(err) != "42501" {
			t.Errorf("%s hub delete: %v", tbl, err)
		}
		if _, err := wk.Exec(ctx, `SELECT 1 FROM sakuraops.`+tbl); pgCode(err) != "42501" {
			t.Errorf("%s worker read: %v", tbl, err)
		}
		if _, err := gw.Exec(ctx, `DELETE FROM sakuraops.`+tbl); pgCode(err) != "42501" {
			t.Errorf("%s gateway delete: %v", tbl, err)
		}
		if _, err := gw.Exec(ctx, `UPDATE sakuraops.`+tbl+` SET host_id = host_id`); pgCode(err) != "42501" {
			t.Errorf("%s gateway changes the host column: %v", tbl, err)
		}
	}
}

// Upgrade: 00032 applies on top of 00031 alone (forward only), changes no existing table and is idempotent.
func TestMigration00032Upgrade(t *testing.T) {
	c := sharedPG
	db := c.newDB(t)
	ctx := context.Background()
	if _, err := newRunner(t, c, db, migrationsUpTo(t, 31)).Up(ctx); err != nil {
		t.Fatal(err)
	}
	su := c.superConn(t, db)
	if _, err := su.Exec(ctx, `SELECT 1 FROM sakuraops.host_status`); pgCode(err) != "42P01" {
		t.Fatalf("host_status must not exist before 00032: %v", err)
	}
	before := grantMatrix(t, c, db)
	applied, err := newRunner(t, c, db, migrationsUpTo(t, 32)).Up(ctx)
	if err != nil || len(applied) != 1 || applied[0].Version != 32 {
		t.Fatalf("upgrade must apply only 00032: %v %v", applied, err)
	}
	after := grantMatrix(t, c, db)
	old := map[string]bool{}
	for _, l := range strings.Split(before, "\n") {
		old[l] = true
	}
	for _, l := range strings.Split(after, "\n") {
		if !old[l] && !strings.Contains(l, "host_status") && !strings.Contains(l, "host_updates") && !strings.Contains(l, "host_observation_guard") {
			t.Errorf("00032 changed an existing line of the privilege matrix: %q", l)
		}
	}
	for l := range old {
		if !strings.Contains(after, l) {
			t.Errorf("00032 removed a line of the privilege matrix: %q", l)
		}
	}
	app := mustConnect(t, c.appDSN(db))
	for _, tbl := range []string{"host_status", "host_updates"} {
		if _, err := app.Exec(ctx, `SELECT count(*) FROM sakuraops.`+tbl); err != nil {
			t.Fatalf("the hub reads %s: %s", tbl, describe(err))
		}
	}
	if applied, err := newRunner(t, c, db, migrationsUpTo(t, 32)).Up(ctx); err != nil || len(applied) != 0 {
		t.Fatalf("second up: %v %v", applied, err)
	}
}
