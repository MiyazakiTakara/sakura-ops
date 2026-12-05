//go:build integration

package integration

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/server"
	gwsql "github.com/MiyazakiTakara/sakura-ops/internal/gateway/sqlstore"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

func (d *delWorld) hostResources(s session, hostID string) resp {
	d.e.t.Helper()
	return d.e.as(s, "GET", "/api/v1/hosts/"+hostID+"/resources", nil)
}

// meminfoKB reads one field of this machine's /proc/meminfo (the test and the real agent process share the machine).
func meminfoKB(t *testing.T, name string) int64 {
	t.Helper()
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), ":"); ok && k == name {
			n, err := strconv.ParseInt(strings.Fields(v)[0], 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
	}
	t.Fatalf("%s not in /proc/meminfo", name)
	return 0
}

func cpuLines(t *testing.T) int64 {
	t.Helper()
	f, err := os.Open("/proc/stat")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var n int64
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<16), 1<<22)
	for sc.Scan() {
		if l := sc.Text(); len(l) > 3 && strings.HasPrefix(l, "cpu") && l[3] >= '0' && l[3] <= '9' {
			n++
		}
	}
	return n
}

// planBodyV is planBody for an explicit task version.
func planBodyV(slug string, version int, in map[string]any, hosts ...string) map[string]any {
	b := planBody(slug, in, hosts...)
	b["task_version"] = version
	return b
}

// mustPlanResources plans linux-resources version 2, the version that runs (version 1 is the frozen design entry, see below).
func (d *delWorld) mustPlanResources() apitypes.Plan {
	d.e.t.Helper()
	return d.e.mustPlan(d.bob, planBodyV("linux-resources", 2, nil, d.host.Id))
}

// F5: linux-resources version 1 shipped in an installed release and stays as it was (never runnable); a new host is pinned to the latest
// linux-basic (version 2), which pins linux-resources version 2, so planning version 1 for it is refused by the profile.
func TestResourcesTaskVersion1IsFrozenAndNotPlannableOnANewHost(t *testing.T) {
	d := newDelWorld(t)
	d.e.reportCaps(d.host.Id, "linux.resources@2")
	r := d.e.postPlan(d.bob, planBodyV("linux-resources", 1, nil, d.host.Id))
	if r.code != 422 || r.errCode() != "task_not_in_profile" {
		t.Fatalf("version 1: %d %s", r.code, r.body)
	}
	if v := d.e.count(`SELECT count(*) FROM sakuraops.task_versions v JOIN sakuraops.tasks t ON t.id = v.task_id WHERE t.slug = 'linux-resources' AND v.version IN (1, 2)`); v != 2 {
		t.Errorf("both builtin versions must be stored: %d", v)
	}
	if n := d.e.count(`SELECT count(*) FROM sakuraops.profile_versions v JOIN sakuraops.profiles p ON p.id = v.profile_id WHERE p.slug = 'linux-basic'`); n != 3 {
		t.Errorf("linux-basic versions: %d", n)
	}
}

// A host created before NEXT-030 is pinned to linux-basic version 1, which does not pin linux-resources version 2. The documented upgrade is the
// existing PUT /api/v1/hosts/{id}/profile (policy.manage, reauth, If-Match): until it is made the plan is refused by the profile; afterwards the
// plan and the run succeed with a real agent and the observation is stored.
func TestHostOnLinuxBasicV1UpgradesToV2ThenRunsResources(t *testing.T) {
	d := newDelWorld(t)
	_, cfg := d.agentDir(t, nil)
	patchAgentConfig(t, cfg, func(m map[string]any) {
		m["allow"] = []any{map[string]any{"action_id": "linux.resources", "version": 2}}
	})
	gw := d.startGateway(t)
	ag := d.startAgent(t, cfg)
	d.waitConn(t, 30*time.Second, "online", status("online"))
	d.startWorker(t, "w-res-up", nil)
	defer func() {
		if t.Failed() {
			t.Logf("gateway:\n%s\nagent:\n%s", gw.logs.String(), ag.logs.String())
		}
	}()
	admin := d.e.adminSession()
	v1, v2 := d.e.basicV(admin, 1), d.e.basicV(admin, 2)
	pin := func(versionID string) apitypes.Host {
		t.Helper()
		r := d.e.getHost(admin, d.host.Id)
		if r.code != 200 {
			t.Fatalf("host: %d %s", r.code, r.body)
		}
		a := d.e.assign(admin, d.host.Id, etag(r), versionID)
		if a.code != 200 {
			t.Fatalf("assign: %d %s", a.code, a.body)
		}
		return decode[apitypes.Host](t, a)
	}
	if h := pin(v1.Id); h.Profile == nil || h.Profile.Version != 1 {
		t.Fatalf("the host must be on version 1: %+v", h.Profile)
	}
	// On version 1 the profile does not pin the task: refused, and no card hint can make it work.
	if r := d.e.postPlan(d.bob, planBodyV("linux-resources", 2, nil, d.host.Id)); r.code != 422 || r.errCode() != "task_not_in_profile" {
		t.Fatalf("v2 task on a v1 profile: %d %s", r.code, r.body)
	}
	// Version 1 of the task is pinned by that profile but is not runnable: not in the catalog as runnable, and not plannable (no agent has @1).
	if r := d.e.postPlan(d.bob, planBodyV("linux-resources", 1, nil, d.host.Id)); r.code == 201 {
		t.Fatalf("task v1 must not be plannable: %s", r.body)
	}
	if h := pin(v2.Id); h.Profile == nil || h.Profile.Version != 2 {
		t.Fatalf("the host must be on version 2: %+v", h.Profile)
	}
	run := d.run(d.mustPlanResources().Id)
	done := d.waitRun(t, run.Id, 60*time.Second, "succeeded", "failed", "partial", "cancelled")
	if done.State != "succeeded" {
		t.Fatalf("run %s", done.State)
	}
	if n := d.count(`SELECT count(*) FROM sakuraops.host_resources WHERE host_id = $1`, d.host.Id); n != 1 {
		t.Fatalf("observation rows: %d", n)
	}
}

// The catalog is version-aware: linux-resources version 1 (design entry, no agent implements it) is not runnable, version 2 is.
func TestCatalogShowsLinuxResourcesV1NotRunnable(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	e.give("bob", "viewer", "allow", "")
	bob := e.mustLogin("bob", bobPW)
	for v, want := range map[int]bool{1: false, 2: true} {
		r := e.as(bob, "GET", fmt.Sprintf("/api/v1/tasks/linux-resources/versions/%d", v), nil)
		if r.code != 200 {
			t.Fatalf("v%d: %d %s", v, r.code, r.body)
		}
		got := decode[apitypes.TaskVersion](t, r).Definition
		if got.Availability.Runnable != want {
			t.Errorf("version %d runnable = %v, want %v", v, got.Availability.Runnable, want)
		}
	}
	r := e.as(bob, "GET", "/api/v1/tasks/linux-resources", nil)
	var tv struct {
		Versions []struct {
			Version      int `json:"version"`
			Availability struct {
				Runnable bool `json:"runnable"`
			} `json:"availability"`
		} `json:"versions"`
	}
	_ = json.Unmarshal(r.body, &tv)
	if len(tv.Versions) != 2 {
		t.Fatalf("versions: %s", r.body)
	}
	for _, v := range tv.Versions {
		if v.Availability.Runnable != (v.Version == 2) {
			t.Errorf("version list: %d runnable=%v", v.Version, v.Availability.Runnable)
		}
	}
}

// NEXT-030: linux-resources runs end to end through the real hub API, signer, worker, gateway and an agent PROCESS that really reads this
// machine's /proc and mountinfo. The observation is stored once, shown with the host's effective TTL, and goes stale on the hub's clock.
func TestResourcesEndToEndWithARealAgent(t *testing.T) {
	d := newDelWorld(t)
	_, cfg := d.agentDir(t, nil)
	patchAgentConfig(t, cfg, func(m map[string]any) {
		m["allow"] = []any{map[string]any{"action_id": "linux.resources", "version": 2}}
	})
	gw := d.startGateway(t)
	ag := d.startAgent(t, cfg)
	d.waitConn(t, 30*time.Second, "online", status("online"))
	d.startWorker(t, "w-res", nil)
	defer func() {
		if t.Failed() {
			t.Logf("gateway:\n%s\nagent:\n%s", gw.logs.String(), ag.logs.String())
		}
	}()

	// Before any command: collected=false and nothing else (no invented values).
	r := d.hostResources(d.bob, d.host.Id)
	var raw map[string]any
	_ = json.Unmarshal(r.body, &raw)
	if r.code != 200 || len(raw) != 2 || raw["collected"] != false || raw["host_id"] != d.host.Id {
		t.Fatalf("no observation yet: %d %s", r.code, r.body)
	}

	run := d.run(d.mustPlanResources().Id)
	done := d.waitRun(t, run.Id, 60*time.Second, "succeeded", "failed", "partial", "cancelled")
	if done.State != "succeeded" {
		t.Fatalf("run %s: %s", done.State, d.q(`SELECT string_agg(c.status || '/' || COALESCE(c.reason, ''), ',') FROM sakuraops.commands c`))
	}
	st := (*done.HostRuns)[0].Steps[0]
	if st.Result == nil || st.Result.Outcome != "succeeded" || st.Result.Effect != "none" || st.Result.Outputs["adapter_id"] != "linux-procfs" {
		t.Fatalf("result: %+v", st.Result)
	}
	o := st.Result.Outputs
	// What the agent read is what this machine says (memory total and CPU count are stable between two reads).
	if o["mem_total_bytes"] != float64(meminfoKB(t, "MemTotal")*1024) || o["cpu_count"] != float64(cpuLines(t)) {
		t.Errorf("outputs differ from /proc: %v (MemTotal %d kB, cpus %d)", o, meminfoKB(t, "MemTotal"), cpuLines(t))
	}
	if n := d.count(`SELECT count(*) FROM sakuraops.host_resources`); n != 1 {
		t.Fatalf("host_resources rows: %d", n)
	}

	rr := d.hostResources(d.bob, d.host.Id)
	hr := decode[apitypes.HostResources](t, rr)
	if rr.code != 200 || !hr.Collected || hr.Status == nil || hr.Stale == nil || *hr.Stale || hr.ObservedAt == nil || hr.ReceivedAt == nil || time.Since(*hr.ReceivedAt) > time.Minute ||
		hr.MemTotalBytes == nil || *hr.MemTotalBytes != int64(meminfoKB(t, "MemTotal")*1024) || hr.CpuCount == nil || hr.CpuModel == nil {
		t.Fatalf("observation: %d %s", rr.code, rr.body)
	}
	if string(*hr.Status) == "ok" {
		if hr.ErrorCode != nil || hr.DiskMaxUsedPercent == nil || hr.DiskMaxUsedMount == nil || hr.InodeMaxUsedPercent == nil || hr.SwapTotalBytes == nil {
			t.Fatalf("an ok reading is complete: %s", rr.body)
		}
	} else if hr.ErrorCode == nil || *hr.ErrorCode == "" {
		t.Fatalf("a partial reading names its reason: %s", rr.body)
	}

	// Freshness follows the host's effective observation_ttl_minutes (the same number getEffectiveConfig shows), judged on the hub's clock.
	ec := d.e.as(d.bob, "GET", "/api/v1/hosts/"+d.host.Id+"/effective-config", nil)
	cfgv := decode[apitypes.EffectiveConfig](t, ec)
	ttl := time.Duration(cfgv.Settings.ObservationTtlMinutes.Value) * time.Minute
	if hr.StaleAfterSeconds == nil || *hr.StaleAfterSeconds != int(ttl.Seconds()) || ttl > 24*time.Hour {
		t.Fatalf("stale_after_seconds %v, effective ttl %v", hr.StaleAfterSeconds, ttl)
	}
	d.e.clock.Advance(ttl - time.Minute)
	bob2 := d.e.mustLogin("bob", bobPW)
	if h := decode[apitypes.HostResources](t, d.hostResources(bob2, d.host.Id)); h.Stale == nil || *h.Stale {
		t.Fatalf("an observation just inside the TTL is fresh: %+v", h)
	}
	d.e.clock.Advance(2 * time.Minute)
	bob3 := d.e.mustLogin("bob", bobPW)
	if h := decode[apitypes.HostResources](t, d.hostResources(bob3, d.host.Id)); h.Stale == nil || !*h.Stale {
		t.Fatalf("an observation past the TTL is stale: %+v", h)
	}

	// Visibility: as invisible as a missing host for someone who may not read it; anonymous is 401.
	d.e.addUser("eve", "eve correct horse battery", false)
	d.e.give("eve", "viewer", "allow", "")
	g := d.e.superGroup("hidden")
	d.exec(`INSERT INTO sakuraops.host_group_members (host_id, group_id) VALUES ($1, $2)`, d.host.Id, g)
	d.e.give("eve", "viewer", "deny", g)
	eve := d.e.mustLogin("eve", "eve correct horse battery")
	missing := d.hostResources(eve, "00000000-0000-4000-8000-000000000000")
	for name, x := range map[string]resp{"hidden host": d.hostResources(eve, d.host.Id), "malformed id": d.hostResources(eve, "not-a-uuid")} {
		if x.code != 404 || x.errCode() != "not_found" || missing.code != 404 || x.errCode() != missing.errCode() || strings.Contains(string(x.body), "mem_total") {
			t.Errorf("%s: %d %s (missing: %d %s)", name, x.code, x.body, missing.code, missing.body)
		}
	}
	if x := d.e.do("GET", "/api/v1/hosts/"+d.host.Id+"/resources", nil); x.code != 401 {
		t.Fatalf("anonymous: %d", x.code)
	}
}

// Capabilities: the plan is refused when the agent does not report the action, and the agent's own allow-list stays the last control.
func TestResourcesRefusedWithoutTheCapabilityAndByTheAgentsPolicy(t *testing.T) {
	d := newDelWorld(t)
	_, cfg := d.agentDir(t, nil)
	patchAgentConfig(t, cfg, func(m map[string]any) {
		m["allow"] = []any{map[string]any{"action_id": "agent.ping", "version": 1}} // linux.resources is not allowed locally
	})
	d.startGateway(t)
	d.startAgent(t, cfg)
	d.waitConn(t, 30*time.Second, "online", status("online"))
	d.startWorker(t, "w-res-neg", nil)
	// The agent's Hello says agent.ping@1 only: the hub refuses to plan linux-resources for this host.
	r := d.e.postPlan(d.bob, planBodyV("linux-resources", 2, nil, d.host.Id))
	if r.code != 424 || r.errCode() != "capability_missing" || r.refusal(t).Action != "linux.resources@2" {
		t.Fatalf("the plan must be refused from the agent's Hello: %d %s", r.code, r.body)
	}
	// A host whose agent never reported anything: capability_unknown.
	other := d.e.activeHost(d.a, "lab-silent", "lab")
	if r := d.e.postPlan(d.bob, planBodyV("linux-resources", 2, nil, other.Id)); r.code != 424 || r.errCode() != "capability_unknown" {
		t.Fatalf("no capability report: %d %s", r.code, r.body)
	}
	// The agent still refuses what its allow-list does not name (a stale hub set is simulated by the owner, as for linux.facts).
	su := d.e.c.superConn(t, d.e.db)
	if _, err := su.Exec(context.Background(), `BEGIN; ALTER TABLE sakuraops.agent_connections DISABLE TRIGGER agent_connections_caps_guard; `+`UPDATE sakuraops.agent_connections SET action_capabilities = array_append(action_capabilities, 'linux.resources@2') WHERE host_id = '`+d.host.Id+`'`+`; ALTER TABLE sakuraops.agent_connections ENABLE TRIGGER agent_connections_caps_guard; COMMIT`); err != nil {
		t.Fatal(describe(err))
	}
	run := d.run(d.mustPlanResources().Id)
	done := d.waitRun(t, run.Id, 60*time.Second, "failed")
	step := (*done.HostRuns)[0].Steps[0]
	if step.State != "failed" || step.Command == nil || step.Command.Reason == nil || *step.Command.Reason != "action_not_allowed" || step.Result != nil {
		t.Fatalf("step: %+v", step)
	}
	if n := d.count(`SELECT count(*) FROM sakuraops.host_resources`); n != 0 {
		t.Fatalf("%d observations after a refused command", n)
	}
}

// The gateway's store, driven directly (no agent): a PARTIAL reading is kept as partial with its absent values absent; an older result never
// replaces a newer one; a late result of a finished command changes nothing; the API shows exactly what is stored.
func TestResourcesPartialReadingsAreStoredAndShownAsPartial(t *testing.T) {
	d := newDelWorld(t)
	d.startWorker(t, "w-res-partial", nil)
	ctx := context.Background()
	gws := gwsql.NewCommands(d.gst, gwsql.WithSimulator(task.SimulatorLab))
	d.e.reportCaps(d.host.Id, "linux.resources@2")
	offered := func() (cmdID, agentID string) {
		run := d.run(d.mustPlanResources().Id)
		d.eventually(t, 30*time.Second, "the command is signed", func() bool {
			return d.count(`SELECT count(*) FROM sakuraops.commands c JOIN sakuraops.host_runs h ON h.id = c.host_run_id WHERE h.run_id = $1`, run.Id) == 1
		})
		cmdID = d.q(`SELECT c.command_id::text FROM sakuraops.commands c JOIN sakuraops.host_runs h ON h.id = c.host_run_id WHERE h.run_id = $1`, run.Id)
		agentID = d.q(`SELECT agent_id::text FROM sakuraops.commands WHERE command_id = $1`, cmdID)
		d.exec(`UPDATE sakuraops.commands SET status = 'offered', offer_epoch = 1, offer_attempts = 1, offered_at = now() WHERE command_id = $1`, cmdID)
		return cmdID, agentID
	}
	i64 := func(v int64) *int64 { return &v }
	i32 := func(v int32) *int32 { return &v }
	str := func(v string) *string { return &v }
	partial := &server.HostResources{Status: "partial", ErrorCode: "loadavg_unavailable", MemTotalBytes: i64(8 << 30), MemAvailableBytes: i64(4 << 30),
		SwapTotalBytes: i64(0), SwapUsedBytes: i64(0), CPUCount: i32(4), CPUModel: str("Fictional CPU"), UptimeSeconds: i64(100), ObservedAt: time.Now()}
	cmd, ag := offered()
	payload := []byte(`{"outcome":"succeeded","effect":"none","schema":"sakuraops.agent.core-result/draft1","observed_at":"` + time.Now().UTC().Format(time.RFC3339) + `","outputs":{"status":"partial"}}`)
	if _, err := gws.ApplyEvent(ctx, ag, server.EventReport{CommandID: cmd, Seq: 1, Kind: "result", Payload: payload, Final: &server.Final{Status: "succeeded"}, Resources: partial}); err != nil {
		t.Fatal(describe(err))
	}
	rr := d.hostResources(d.bob, d.host.Id)
	hr := decode[apitypes.HostResources](t, rr)
	if rr.code != 200 || !hr.Collected || hr.Status == nil || *hr.Status != "partial" || hr.ErrorCode == nil || *hr.ErrorCode != "loadavg_unavailable" ||
		hr.Load1Milli != nil || hr.Load5Milli != nil || hr.DiskMaxUsedPercent != nil || hr.DiskMountsCount != nil || hr.InodeMaxUsedPercent != nil ||
		hr.MemTotalBytes == nil || *hr.MemTotalBytes != 8<<30 || hr.CpuCount == nil || *hr.CpuCount != 4 {
		t.Fatalf("partial reading: %d %s", rr.code, rr.body)
	}
	var raw map[string]any
	_ = json.Unmarshal(rr.body, &raw)
	for _, k := range []string{"load1_milli", "disk_max_used_percent", "inode_max_used_percent"} {
		if _, ok := raw[k]; ok {
			t.Errorf("%s must be absent, not null or zero: %s", k, rr.body)
		}
	}
	// A late result of the finished command (another seq) is stored as an event and changes no observation.
	late := &server.HostResources{Status: "partial", ErrorCode: "meminfo_unavailable", CPUCount: i32(99), ObservedAt: time.Now()}
	if _, err := gws.ApplyEvent(ctx, ag, server.EventReport{CommandID: cmd, Seq: 2, Kind: "result", Payload: payload, Final: &server.Final{Status: "succeeded"}, Resources: late}); err != nil {
		t.Fatal(describe(err))
	}
	if got := d.q(`SELECT cpu_count::text || '/' || error_code FROM sakuraops.host_resources`); got != "4/loadavg_unavailable" {
		t.Fatalf("a late result changed the observation: %s", got)
	}
	// A failed command leaves the observation as it was.
	cmd2, ag2 := offered()
	if _, err := gws.ApplyEvent(ctx, ag2, server.EventReport{CommandID: cmd2, Seq: 1, Kind: "result", Payload: payload, Final: &server.Final{Status: "failed", Reason: "forged"}, Resources: late}); err != nil {
		t.Fatal(describe(err))
	}
	if got := d.q(`SELECT command_id::text FROM sakuraops.host_resources`); got != cmd {
		t.Fatalf("a failed command replaced the observation: %s", got)
	}
}

// The database enforces what the gateway promises, for every role.
func TestHostResourcesTableInvariantsAndGrants(t *testing.T) {
	d := newDelWorld(t)
	d.startWorker(t, "w-res-db", nil)
	ctx := context.Background()
	gws := gwsql.NewCommands(d.gst, gwsql.WithSimulator(task.SimulatorLab))
	d.e.reportCaps(d.host.Id, "linux.resources@2")
	run := d.run(d.mustPlanResources().Id)
	d.eventually(t, 30*time.Second, "the command is signed", func() bool {
		return d.count(`SELECT count(*) FROM sakuraops.commands c JOIN sakuraops.host_runs h ON h.id = c.host_run_id WHERE h.run_id = $1`, run.Id) == 1
	})
	cmdID := d.q(`SELECT c.command_id::text FROM sakuraops.commands c JOIN sakuraops.host_runs h ON h.id = c.host_run_id WHERE h.run_id = $1`, run.Id)
	agentID := d.q(`SELECT agent_id::text FROM sakuraops.commands WHERE command_id = $1`, cmdID)
	d.exec(`UPDATE sakuraops.commands SET status = 'offered', offer_epoch = 1, offer_attempts = 1, offered_at = now() WHERE command_id = $1`, cmdID)
	i32 := func(v int32) *int32 { return &v }
	payload := []byte(`{"outcome":"succeeded","effect":"none","schema":"sakuraops.agent.core-result/draft1","outputs":{}}`)
	if _, err := gws.ApplyEvent(ctx, agentID, server.EventReport{CommandID: cmdID, Seq: 1, Kind: "result", Payload: payload, Final: &server.Final{Status: "succeeded"},
		Resources: &server.HostResources{Status: "partial", ErrorCode: "meminfo_unavailable", CPUCount: i32(2), ObservedAt: time.Now()}}); err != nil {
		t.Fatal(describe(err))
	}
	gw := mustConnect(t, d.e.c.gatewayDSN(d.e.db))
	app := mustConnect(t, d.e.c.appDSN(d.e.db))
	wk := mustConnect(t, d.e.c.workerDSN(d.e.db))
	if _, err := app.Exec(ctx, `SELECT 1 FROM sakuraops.host_resources`); err != nil {
		t.Errorf("hub read: %v", err)
	}
	if _, err := app.Exec(ctx, `UPDATE sakuraops.host_resources SET cpu_count = 1`); pgCode(err) != "42501" {
		t.Errorf("hub update: %v", err)
	}
	if _, err := app.Exec(ctx, `DELETE FROM sakuraops.host_resources`); pgCode(err) != "42501" {
		t.Errorf("hub delete: %v", err)
	}
	if _, err := wk.Exec(ctx, `SELECT 1 FROM sakuraops.host_resources`); pgCode(err) != "42501" {
		t.Errorf("worker read: %v", err)
	}
	if _, err := gw.Exec(ctx, `DELETE FROM sakuraops.host_resources`); pgCode(err) != "42501" {
		t.Errorf("gateway delete: %v", err)
	}
	if _, err := gw.Exec(ctx, `UPDATE sakuraops.host_resources SET host_id = host_id`); pgCode(err) != "42501" {
		t.Errorf("gateway changes the host column: %v", err)
	}
	if _, err := gw.Exec(ctx, `UPDATE sakuraops.host_resources SET received_at = received_at - interval '1 hour'`); pgCode(err) != "23000" {
		t.Errorf("older received_at: %v", err)
	}
	// Two more SUCCEEDED commands of this host that no observation references: one for linux.resources and one for linux.facts. So that only
	// the trigger can refuse (not the unique key on command_id, not a status check), each is finished by the gateway's own store without an
	// observation.
	d.e.reportCaps(d.host.Id, "linux.resources@2", "linux.facts@1")
	finish := func(slug string) string {
		var plan apitypes.Plan
		if slug == "linux-resources" {
			plan = d.mustPlanResources()
		} else {
			plan = d.mustPlanBuiltin(slug)
		}
		run := d.run(plan.Id)
		d.eventually(t, 30*time.Second, "the command is signed", func() bool {
			return d.count(`SELECT count(*) FROM sakuraops.commands c JOIN sakuraops.host_runs h ON h.id = c.host_run_id WHERE h.run_id = $1`, run.Id) == 1
		})
		id := d.q(`SELECT c.command_id::text FROM sakuraops.commands c JOIN sakuraops.host_runs h ON h.id = c.host_run_id WHERE h.run_id = $1`, run.Id)
		ag := d.q(`SELECT agent_id::text FROM sakuraops.commands WHERE command_id = $1`, id)
		d.exec(`UPDATE sakuraops.commands SET status = 'offered', offer_epoch = 1, offer_attempts = 1, offered_at = now() WHERE command_id = $1`, id)
		if _, err := gws.ApplyEvent(ctx, ag, server.EventReport{CommandID: id, Seq: 1, Kind: "result", Payload: payload, Final: &server.Final{Status: "succeeded"}}); err != nil {
			t.Fatal(describe(err))
		}
		if got := d.q(`SELECT status FROM sakuraops.commands WHERE command_id = $1`, id); got != "succeeded" {
			t.Fatalf("command %s: %s", slug, got)
		}
		return id
	}
	freshResources, factsCmd := finish("linux-resources"), finish("linux-facts")
	// A succeeded, unreferenced command of THIS host used for ANOTHER host: only the host rule of the trigger can refuse it.
	other := d.e.activeHost(d.a, "lab-other-res", "lab")
	if _, err := gw.Exec(ctx, `INSERT INTO sakuraops.host_resources (host_id, command_id, status, error_code, observed_at, received_at) VALUES ($1, $2, 'partial', 'x_y', now(), now())`, other.Id, freshResources); pgCode(err) != "23000" || !strings.Contains(err.Error(), "same host") {
		t.Errorf("a command of another host: %v", err)
	}
	// A succeeded command of the right host but another action (linux.facts): refused by the trigger's action rule.
	if _, err := gw.Exec(ctx, `UPDATE sakuraops.host_resources SET command_id = $1`, factsCmd); pgCode(err) != "23000" || !strings.Contains(err.Error(), "linux.resources@2") {
		t.Errorf("a linux.facts command as the source: %v", err)
	}
	// The control: a succeeded linux.resources command of this host is accepted by the same statement.
	if _, err := gw.Exec(ctx, `UPDATE sakuraops.host_resources SET command_id = $1`, freshResources); err != nil {
		t.Errorf("a succeeded linux.resources command of this host: %s", describe(err))
	}
	// Version rule: a succeeded linux.resources command whose signed envelope names version 1 (the frozen design entry) is refused. The
	// envelope of factsCmd is rewritten by the owner with the commands triggers off, so that ONLY this trigger can say no.
	su := d.e.c.superConn(t, d.e.db)
	rewrite := func(version string) {
		t.Helper()
		q := `BEGIN; ALTER TABLE sakuraops.commands DISABLE TRIGGER USER; UPDATE sakuraops.commands SET envelope = convert_to(jsonb_set(jsonb_set(convert_from(envelope, 'UTF8')::jsonb, '{action_id}', '"linux.resources"'), '{action_version}', '` + version + `')::text, 'UTF8') WHERE command_id = '` + factsCmd + `'; ALTER TABLE sakuraops.commands ENABLE TRIGGER USER; COMMIT`
		if _, err := su.Exec(ctx, q); err != nil {
			t.Fatal(describe(err))
		}
	}
	rewrite("1")
	if _, err := gw.Exec(ctx, `UPDATE sakuraops.host_resources SET command_id = $1`, factsCmd); pgCode(err) != "23000" || !strings.Contains(err.Error(), "linux.resources@2") {
		t.Errorf("a linux.resources@1 command as the source: %v", err)
	}
	rewrite("2")
	if _, err := gw.Exec(ctx, `UPDATE sakuraops.host_resources SET command_id = $1`, factsCmd); err != nil {
		t.Errorf("the same command naming version 2 is accepted (control): %s", describe(err))
	}
	if _, err := gw.Exec(ctx, `UPDATE sakuraops.host_resources SET command_id = $1`, freshResources); err != nil {
		t.Errorf("back to the real command: %s", describe(err))
	}
	// Content and shape rules (each statement alone violates exactly one rule).
	for name, set := range map[string]string{
		"ok without values":            `status = 'ok', error_code = NULL`,
		"partial without a code":       `error_code = NULL`,
		"injection in the code":        `error_code = '$(id)'`,
		"unknown status":               `status = 'fine'`,
		"percent over 100":             `disk_max_used_percent = 101, disk_max_used_mount = '/', disk_mounts_count = 1`,
		"disk percent without a mount": `disk_max_used_percent = 5`,
		"mount not absolute":           `disk_max_used_percent = 5, disk_max_used_mount = 'etc', disk_mounts_count = 1`,
		"control char in the mount":    `disk_max_used_percent = 5, disk_max_used_mount = E'/a\nb', disk_mounts_count = 1`,
		"inode without disk":           `inode_max_used_percent = 5`,
		"available over total":         `mem_total_bytes = 5, mem_available_bytes = 6`,
		"swap used without total":      `swap_used_bytes = 1`,
		"swap used over total":         `swap_total_bytes = 1, swap_used_bytes = 2`,
		"load partially present":       `load1_milli = 1`,
		"negative load":                `load1_milli = -1, load5_milli = 0, load15_milli = 0`,
		"cpu count zero":               `cpu_count = 0`,
		"model with control char":      `cpu_model = E'a\tb'`,
		"too many mounts":              `disk_max_used_percent = 5, disk_max_used_mount = '/', disk_mounts_count = 65`,
	} {
		if _, err := gw.Exec(ctx, `UPDATE sakuraops.host_resources SET `+set); pgCode(err) != "23514" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The complete shape: a full `ok` reading is accepted only without an error code, and a full row with a code must say `partial`. Done in a
// transaction that is rolled back, so it does not interfere with the single-rule cases of the table test.
func TestHostResourcesOkShapeIsExact(t *testing.T) {
	d := newDelWorld(t)
	d.startWorker(t, "w-res-shape", nil)
	ctx := context.Background()
	gws := gwsql.NewCommands(d.gst, gwsql.WithSimulator(task.SimulatorLab))
	d.e.reportCaps(d.host.Id, "linux.resources@2")
	run := d.run(d.mustPlanResources().Id)
	d.eventually(t, 30*time.Second, "the command is signed", func() bool {
		return d.count(`SELECT count(*) FROM sakuraops.commands c JOIN sakuraops.host_runs h ON h.id = c.host_run_id WHERE h.run_id = $1`, run.Id) == 1
	})
	cmdID := d.q(`SELECT c.command_id::text FROM sakuraops.commands c JOIN sakuraops.host_runs h ON h.id = c.host_run_id WHERE h.run_id = $1`, run.Id)
	agentID := d.q(`SELECT agent_id::text FROM sakuraops.commands WHERE command_id = $1`, cmdID)
	d.exec(`UPDATE sakuraops.commands SET status = 'offered', offer_epoch = 1, offer_attempts = 1, offered_at = now() WHERE command_id = $1`, cmdID)
	i32 := func(v int32) *int32 { return &v }
	payload := []byte(`{"outcome":"succeeded","effect":"none","schema":"sakuraops.agent.core-result/draft1","outputs":{}}`)
	if _, err := gws.ApplyEvent(ctx, agentID, server.EventReport{CommandID: cmdID, Seq: 1, Kind: "result", Payload: payload, Final: &server.Final{Status: "succeeded"},
		Resources: &server.HostResources{Status: "partial", ErrorCode: "meminfo_unavailable", CPUCount: i32(2), ObservedAt: time.Now()}}); err != nil {
		t.Fatal(describe(err))
	}
	gw := mustConnect(t, d.e.c.gatewayDSN(d.e.db))
	const full = `mem_total_bytes = 1, mem_available_bytes = 1, swap_total_bytes = 0, swap_used_bytes = 0, load1_milli = 0, load5_milli = 0, load15_milli = 0,
		cpu_count = 1, cpu_model = 'x', uptime_seconds = 0, disk_max_used_percent = 1, disk_max_used_mount = '/', disk_mounts_count = 1`
	const inode = `, inode_max_used_percent = 1`
	try := func(set string) error {
		tx, err := gw.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		_, err = tx.Exec(ctx, `UPDATE sakuraops.host_resources SET `+set)
		return err
	}
	if err := try(full + inode + `, status = 'ok', error_code = NULL`); err != nil {
		t.Errorf("a complete ok reading must be accepted: %s", describe(err))
	}
	if err := try(full + inode + `, status = 'ok'`); pgCode(err) != "23514" {
		t.Errorf("ok with an error code: %v", err)
	}
	if err := try(full + `, status = 'ok', error_code = NULL, inode_max_used_percent = NULL`); pgCode(err) != "23514" {
		t.Errorf("ok without inodes: %v", err)
	}
	if err := try(full + inode + `, status = 'partial', error_code = 'inodes_unsupported'`); err != nil {
		t.Errorf("a complete reading with a reason may still be partial: %s", describe(err))
	}
}

// Upgrade: 00031 applies on top of 00030 alone (forward only), changes no existing table, is idempotent, and its grants are the ones the
// golden file pins.
func TestMigration00031Upgrade(t *testing.T) {
	c := sharedPG
	db := c.newDB(t)
	ctx := context.Background()
	if _, err := newRunner(t, c, db, migrationsUpTo(t, 30)).Up(ctx); err != nil {
		t.Fatal(err)
	}
	su := c.superConn(t, db)
	if _, err := su.Exec(ctx, `SELECT 1 FROM sakuraops.host_resources`); pgCode(err) != "42P01" {
		t.Fatalf("host_resources must not exist before 00031: %v", err)
	}
	before := grantMatrix(t, c, db)
	applied, err := newRunner(t, c, db, migrationsUpTo(t, 31)).Up(ctx)
	if err != nil || len(applied) != 1 || applied[0].Version != 31 {
		t.Fatalf("upgrade must apply only 00031: %v %v", applied, err)
	}
	after := grantMatrix(t, c, db)
	// Exactly the lines about the new table and its guard function are new: nothing existing was widened or changed.
	old := map[string]bool{}
	for _, l := range strings.Split(before, "\n") {
		old[l] = true
	}
	for _, l := range strings.Split(after, "\n") {
		if !old[l] && !strings.Contains(l, "host_resources") {
			t.Errorf("00031 changed an existing line of the privilege matrix: %q", l)
		}
	}
	for l := range old {
		if !strings.Contains(after, l) {
			t.Errorf("00031 removed a line of the privilege matrix: %q", l)
		}
	}
	app := mustConnect(t, c.appDSN(db))
	if _, err := app.Exec(ctx, `SELECT count(*) FROM sakuraops.host_resources`); err != nil {
		t.Fatalf("the hub reads the new table: %s", describe(err))
	}
	if applied, err := newRunner(t, c, db, migrationsUpTo(t, 31)).Up(ctx); err != nil || len(applied) != 0 {
		t.Fatalf("second up: %v %v", applied, err)
	}
}
