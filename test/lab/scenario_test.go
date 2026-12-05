//go:build lab

package lab

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/test/lab/labkit"
)

// world is the state the ordered scenarios share.
type world struct {
	ctx   context.Context
	admin *labkit.Client
	op    *labkit.Client
	nodes []labkit.Node
	slug  string
}

// runOne plans the lab task for the hosts as the operator, starts a run and waits for its end.
func (w *world) runOne(t *testing.T, bound time.Duration, hosts ...labkit.Node) labkit.RunView {
	t.Helper()
	return w.runSlug(t, w.slug, bound, hosts...)
}

// runSlug is runOne for any task slug (a builtin such as linux-facts, or the lab's own).
func (w *world) runSlug(t *testing.T, slug string, bound time.Duration, hosts ...labkit.Node) labkit.RunView {
	t.Helper()
	return w.runSlugVersion(t, slug, 1, bound, hosts...)
}

func (w *world) runSlugVersion(t *testing.T, slug string, version int, bound time.Duration, hosts ...labkit.Node) labkit.RunView {
	t.Helper()
	ids := make([]string, len(hosts))
	for i, h := range hosts {
		ids[i] = h.HostID
	}
	plan, r, err := w.op.CreatePlanVersion(w.ctx, slug, version, ids)
	if err != nil || plan == "" {
		t.Fatalf("plan: %v %s", err, r)
	}
	run, r, err := w.op.StartRun(w.ctx, plan)
	if err != nil || run == "" {
		t.Fatalf("run: %v %s", err, r)
	}
	v, err := w.op.WaitRun(w.ctx, run, bound)
	if err != nil {
		t.Fatalf("%v (host runs %+v)", err, v.HostRuns)
	}
	return v
}

func assertSucceeded(t *testing.T, v labkit.RunView, hosts int) {
	t.Helper()
	if v.State != "succeeded" || len(v.HostRuns) != hosts {
		t.Fatalf("run %s: %s with %d host runs, want succeeded with %d: %+v", v.ID, v.State, len(v.HostRuns), hosts, v.HostRuns)
	}
	for _, h := range v.HostRuns {
		if h.State != "succeeded" || len(h.Steps) != 2 {
			t.Fatalf("host run %s: %s, %d steps", h.HostID, h.State, len(h.Steps))
		}
		for _, s := range h.Steps {
			if s.State != "succeeded" || s.Command == nil || s.Command.Status != "succeeded" {
				t.Fatalf("host %s step %s: %s", h.HostID, s.StepID, s.State)
			}
		}
	}
}

func int64Of(t *testing.T, sql string, args ...any) int64 {
	t.Helper()
	n, err := lab.SQLInt(context.Background(), sql, args...)
	if err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return n
}

// journalRunning counts, in an agent's journal, how many times each command moved to "running" (the start of an execution).
func journalRunning(t *testing.T, n labkit.Node) map[string]int {
	t.Helper()
	f, err := os.Open(filepath.Join(n.State(), "journal.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := map[string]int{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		_, js, ok := strings.Cut(sc.Text(), " ")
		if !ok || !strings.HasPrefix(js, "{") {
			continue
		}
		var rec struct {
			K     string `json:"k"`
			C     string `json:"c"`
			State string `json:"state"`
		}
		if json.Unmarshal([]byte(js), &rec) == nil && rec.K == "st" && rec.State == "running" {
			out[rec.C]++
		}
	}
	return out
}

func (w *world) restart(t *testing.T, comp string) {
	t.Helper()
	if out, err := labsh("start", "-dir", labDir, comp); err != nil {
		t.Fatalf("start %s: %v\n%s", comp, err, out)
	}
}

// kill9 sends SIGKILL and waits until the process is really gone: its journal lock is released only when its last thread has ended, and a
// restart before that fails with "state directory is locked by another agent".
func (w *world) kill9(t *testing.T, pid int) {
	t.Helper()
	_ = syscall.Kill(pid, syscall.SIGKILL)
	if err := labkit.WaitProcessGone(pid, 20*time.Second); err != nil {
		t.Fatal(err)
	}
}

func (w *world) agentComp(n labkit.Node) string { return "agent-" + n.Alias }

func (w *world) waitOnline(t *testing.T, n labkit.Node, bound time.Duration) labkit.Connection {
	t.Helper()
	c, err := w.admin.WaitConnection(w.ctx, n.HostID, bound, labkit.Online)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (w *world) pid(t *testing.T, comp string) int {
	t.Helper()
	pid, err := lab.PIDFile(comp)
	if err != nil {
		t.Fatal(err)
	}
	return pid
}

// TestLab is one ordered story on one lab: later scenarios rely on the state earlier ones leave (which agent was revoked, which
// groups exist), so they are subtests of one test. Run a single one with -run 'TestLab/name'.
func TestLab(t *testing.T) {
	w := &world{ctx: ctxT(t, 25*time.Minute), slug: "lab-echo2-" + strings.ToLower(labkit.UUID()[:8])}
	if lab.Agents < 3 {
		t.Skipf("the lab has %d real agents, the scenarios need 3 (scripts/lab.sh up -agents 3)", lab.Agents)
	}
	var err error
	if w.admin, err = lab.AdminClient(w.ctx); err != nil {
		t.Fatal(err)
	}
	if w.op, err = lab.OperatorClient(w.ctx); err != nil {
		t.Fatal(err)
	}
	if w.nodes, err = lab.Nodes("agents"); err != nil || len(w.nodes) < 3 {
		t.Fatalf("nodes: %v %v", w.nodes, err)
	}
	w.nodes = w.nodes[:3]
	n1, n2, n3 := w.nodes[0], w.nodes[1], w.nodes[2]

	t.Run("setup_agents_online_and_custom_task_published", func(t *testing.T) {
		if err := lab.WaitOnline(w.ctx, w.admin, w.nodes, 60*time.Second); err != nil {
			t.Fatal(err)
		}
		if err := w.admin.Publish(w.ctx, labkit.TwoStepDoc(w.slug)); err != nil {
			t.Fatal(err)
		}
	})
	if t.Failed() {
		t.FailNow()
	}

	t.Run("happy_path_three_real_agents", func(t *testing.T) {
		start := time.Now()
		v := w.runOne(t, 90*time.Second, w.nodes...)
		took := time.Since(start)
		assertSucceeded(t, v, 3)
		t.Logf("RESULT run with 2 steps on 3 real agent processes: succeeded in %s", took.Round(time.Millisecond))
		// Outputs: the public API shows states and command status; the agent's output values are in the stored result events.
		for _, echo := range []string{"first", "second"} {
			n := int64Of(t, `SELECT count(*) FROM sakuraops.command_events e JOIN sakuraops.commands c USING (command_id) JOIN sakuraops.host_runs h ON h.id = c.host_run_id
				WHERE h.run_id = $1 AND e.kind = 'result' AND e.payload->>'outcome' = 'succeeded' AND e.payload->'outputs'->>'echo' = $2`, v.ID, echo)
			if n != 3 {
				t.Fatalf("result events with echo=%q: %d, want 3", echo, n)
			}
		}
		// skr-equivalent reads: the terminal uses these same endpoints.
		for _, p := range []string{"/api/v1/runs", "/api/v1/runs/" + v.ID, "/api/v1/hosts", "/api/v1/plans", "/api/v1/tasks/" + w.slug} {
			if r, err := w.op.Do(w.ctx, "GET", p, nil); err != nil || r.Code != 200 {
				t.Fatalf("GET %s: %v %s", p, err, r)
			}
		}
		// Audit rows through the audit API (admin) and the table.
		for _, a := range []string{"task.publish", "plan.create", "run.create"} {
			r, err := w.admin.Do(w.ctx, "GET", "/api/v1/audit?action="+a+"&limit=50", nil)
			if err != nil || r.Code != 200 {
				t.Fatalf("audit %s: %v %s", a, err, r)
			}
			var page struct {
				Items []struct {
					Action string `json:"action"`
					Result string `json:"result"`
				} `json:"items"`
			}
			if err := r.JSON(&page); err != nil || len(page.Items) == 0 || page.Items[0].Action != a || page.Items[0].Result != "success" {
				t.Fatalf("audit %s: %v %+v", a, err, page.Items)
			}
		}
	})

	t.Run("builtin_d0_adapters_linux_facts_and_agent_version_through_the_full_path", func(t *testing.T) {
		// hub -> worker -> signer -> gateway -> REAL agent process -> result -> hub API. The agents run on this machine, so the expected values
		// are read from the machine here, with code that shares nothing with the agent's parser.
		want := runnerFacts(t)
		vf := w.runSlug(t, "linux-facts", 90*time.Second, w.nodes...)
		if vf.State != "succeeded" || len(vf.HostRuns) != 3 {
			t.Fatalf("linux-facts run: %+v", vf)
		}
		for _, h := range vf.HostRuns {
			if len(h.Steps) != 1 || h.Steps[0].Result == nil {
				t.Fatalf("host %s: no typed result: %+v", h.HostID, h.Steps)
			}
			r := h.Steps[0].Result
			o := r.Outputs
			if r.Outcome != "succeeded" || r.Effect != "none" || r.Rejected != "" || o["status"] != "ok" || o["error_code"] != "" || o["adapter_id"] != "linux-common" {
				t.Fatalf("host %s result: %+v", h.HostID, r)
			}
			for k, v := range map[string]string{"os_id": want.osID, "os_version": want.osVersion, "kernel": want.kernel, "arch": want.arch, "boot_id": want.bootID} {
				if o[k] != v {
					t.Errorf("host %s: %s = %#v, the runner says %q", h.HostID, k, o[k], v)
				}
			}
			// Uptime: read by the agent between the run's start and now, so it lies between the runner's uptime then and now.
			up, _ := o["uptime_seconds"].(float64)
			if now := runnerUptime(t); up+1 < want.uptime || up > now+1 {
				t.Errorf("host %s: uptime_seconds = %v, the runner measured %v before and %v after", h.HostID, up, want.uptime, now)
			}
			// The host fact appears, equal to the result, fresh, with both clocks.
			r2, err := w.op.Do(w.ctx, "GET", "/api/v1/hosts/"+h.HostID+"/facts", nil)
			if err != nil || r2.Code != 200 {
				t.Fatalf("facts of %s: %v %s", h.HostID, err, r2)
			}
			var f struct {
				Collected bool   `json:"collected"`
				OSID      string `json:"os_id"`
				OSVersion string `json:"os_version"`
				Kernel    string `json:"kernel"`
				Arch      string `json:"arch"`
				BootID    string `json:"boot_id"`
				Stale     bool   `json:"stale"`
				Observed  string `json:"observed_at"`
				Received  string `json:"received_at"`
			}
			if err := r2.JSON(&f); err != nil || !f.Collected || f.Stale || f.OSID != want.osID || f.OSVersion != want.osVersion || f.Kernel != want.kernel || f.Arch != want.arch ||
				f.BootID != want.bootID || f.Observed == "" || f.Received == "" {
				t.Fatalf("host fact of %s: %v %+v", h.HostID, err, f)
			}
		}
		if n := int64Of(t, `SELECT count(*) FROM sakuraops.host_facts`); n != 3 {
			t.Fatalf("host_facts rows: %d, want 3 (one per host)", n)
		}

		// agent.version and agent.ping on the first agent: the build and the version are the binary's own; the protocol check is the real session's.
		out, err := exec.Command(lab.Path("bin", "sakuraops-agent"), "version").Output()
		if err != nil {
			t.Fatal(err)
		}
		f := strings.Fields(string(out)) // sakuraops-agent <version> commit=<rev> <go>
		if len(f) < 3 || !strings.HasPrefix(f[2], "commit=") {
			t.Fatalf("version output %q", out)
		}
		wantVersion, wantCommit := f[1], strings.TrimPrefix(f[2], "commit=")
		vv := w.runSlug(t, "agent-version", 90*time.Second, n1)
		vr := vv.HostRuns[0].Steps[0].Result
		if vv.State != "succeeded" || vr == nil || vr.Outputs["agent_version"] != wantVersion || vr.Outputs["protocol_compatible"] != true {
			t.Fatalf("agent-version: %+v %+v", vv, vr)
		}
		if b, _ := vr.Outputs["build"].(string); wantCommit == "" && b != "" || wantCommit != "" && !strings.HasPrefix(b, wantCommit) {
			t.Errorf("build %q, the binary says commit %q", b, wantCommit)
		}
		vp := w.runSlug(t, "agent-ping", 90*time.Second, n1)
		pr := vp.HostRuns[0].Steps[0].Result
		if vp.State != "succeeded" || pr == nil || pr.Outputs["agent_version"] != wantVersion {
			t.Fatalf("agent-ping: %+v %+v", vp, pr)
		}
		for _, k := range []string{"latency_ms", "last_seen"} {
			if _, ok := pr.Outputs[k]; ok {
				t.Errorf("the agent reported %s", k)
			}
		}
		if pr.HubMeasured == nil || pr.HubMeasured.OfferToAckMs == nil || *pr.HubMeasured.OfferToAckMs < 0 || *pr.HubMeasured.OfferToAckMs > 5000 {
			t.Errorf("hub measurement: %+v", pr.HubMeasured)
		}
		// The 14 builtins without an adapter stay refused at planning (the hub), not at the agent.
		if _, r3, _ := w.op.CreatePlan(w.ctx, "linux-updates-audit", []string{n1.HostID}); r3.Code != 422 || !strings.Contains(r3.String(), "action_unavailable") {
			t.Errorf("a builtin without an adapter must be refused at planning: %s", r3)
		}
	})

	t.Run("builtin_d0_linux_resources_through_the_full_path", func(t *testing.T) {
		// NEXT-030: linux-resources on all 3 real agents. Memory and CPU count are read from the machine here with independent code; disks
		// depend on the runner's filesystems (a container root is overlay, which is deliberately not evaluated), so the result may be
		// partial with a stated reason, and then the disk values must be absent, never invented.
		vr := w.runSlugVersion(t, "linux-resources", 2, 90*time.Second, w.nodes...)
		if vr.State != "succeeded" || len(vr.HostRuns) != 3 {
			t.Fatalf("linux-resources run: %+v", vr)
		}
		for _, h := range vr.HostRuns {
			if len(h.Steps) != 1 || h.Steps[0].Result == nil {
				t.Fatalf("host %s: no typed result: %+v", h.HostID, h.Steps)
			}
			r := h.Steps[0].Result
			if r.Outcome != "succeeded" || r.Effect != "none" || r.Rejected != "" || r.Outputs["adapter_id"] != "linux-procfs" {
				t.Fatalf("host %s: %+v", h.HostID, r)
			}
			o := r.Outputs
			if o["mem_total_bytes"] != float64(runnerMemTotalBytes(t)) || o["cpu_count"] != float64(runnerCPUs(t)) {
				t.Errorf("host %s: mem %v cpus %v, the runner says %d and %d", h.HostID, o["mem_total_bytes"], o["cpu_count"], runnerMemTotalBytes(t), runnerCPUs(t))
			}
			switch o["status"] {
			case "ok":
				if o["error_code"] != "" || o["disk_max_used_mount"] == nil || o["inode_max_used_percent"] == nil {
					t.Errorf("host %s: an ok reading is complete: %v", h.HostID, o)
				}
			case "partial":
				if c, _ := o["error_code"].(string); c == "" {
					t.Errorf("host %s: a partial reading names its reason: %v", h.HostID, o)
				}
			default:
				t.Errorf("host %s: status %v", h.HostID, o["status"])
			}
			r2, err := w.op.Do(w.ctx, "GET", "/api/v1/hosts/"+h.HostID+"/resources", nil)
			if err != nil || r2.Code != 200 {
				t.Fatalf("resources of %s: %v %s", h.HostID, err, r2)
			}
			var got struct {
				Collected  bool   `json:"collected"`
				Status     string `json:"status"`
				Stale      bool   `json:"stale"`
				StaleAfter int    `json:"stale_after_seconds"`
				Observed   string `json:"observed_at"`
				Received   string `json:"received_at"`
				MemTotal   int64  `json:"mem_total_bytes"`
			}
			if err := r2.JSON(&got); err != nil || !got.Collected || got.Stale || got.StaleAfter <= 0 || got.Observed == "" || got.Received == "" ||
				got.Status != o["status"] || got.MemTotal != runnerMemTotalBytes(t) {
				t.Fatalf("observation of %s: %v %+v", h.HostID, err, got)
			}
		}
		if n := int64Of(t, `SELECT count(*) FROM sakuraops.host_resources`); n != 3 {
			t.Fatalf("host_resources rows: %d, want 3 (one per host)", n)
		}
	})

	t.Run("builtin_d0_linux_status_and_updates_through_the_full_path", func(t *testing.T) {
		// NEXT-031/032: linux-status and linux-updates-status on all 3 real agents. Expected values come from the runner read with
		// independent code; services_running_count moves with the machine, so it is checked for presence and for equality with the
		// hub's stored observation, not against a second racy count.
		rs := readRunnerStatus(t)
		wantStatus, wantCode := "ok", ""
		if !rs.cgroupV2 {
			wantStatus, wantCode = "partial", "cgroup_v2_unavailable"
		} else if !rs.servicesDir {
			wantStatus, wantCode = "partial", "cgroup_unreadable"
		} else if !rs.dpkg {
			wantStatus, wantCode = "partial", "package_manager_unknown"
		}
		vs := w.runSlug(t, "linux-status", 90*time.Second, w.nodes...)
		vu := w.runSlug(t, "linux-updates-status", 90*time.Second, w.nodes...)
		for _, v := range []labkit.RunView{vs, vu} {
			if v.State != "succeeded" || len(v.HostRuns) != 3 {
				t.Fatalf("run: %+v", v)
			}
		}
		results := func(v labkit.RunView) map[string]map[string]any {
			m := map[string]map[string]any{}
			for _, h := range v.HostRuns {
				if len(h.Steps) != 1 || h.Steps[0].Result == nil {
					t.Fatalf("host %s: no typed result: %+v", h.HostID, h.Steps)
				}
				r := h.Steps[0].Result
				if r.Outcome != "succeeded" || r.Effect != "none" || r.Rejected != "" {
					t.Fatalf("host %s: %+v", h.HostID, r)
				}
				m[h.HostID] = r.Outputs
			}
			return m
		}
		sOut, uOut := results(vs), results(vu)
		for _, n := range w.nodes {
			o, u := sOut[n.HostID], uOut[n.HostID]
			if o["adapter_id"] != "linux-status" || o["status"] != wantStatus || o["error_code"] != wantCode {
				t.Errorf("host %s: linux.status %v, want %s %q", n.HostID, o, wantStatus, wantCode)
			}
			if rs.cgroupV2 && rs.servicesDir {
				if o["services_state"] != "ok" || o["services_running_count"] == nil {
					t.Errorf("host %s: services: %v", n.HostID, o)
				}
			}
			if rs.dpkg {
				if o["pkg_manager"] != "dpkg" || o["packages_state"] != "ok" || o["packages_installed_count"] != float64(rs.packages) || o["reboot_state"] != rs.reboot {
					t.Errorf("host %s: packages/reboot %v, the runner says dpkg %d %s", n.HostID, o, rs.packages, rs.reboot)
				}
			}
			// linux.updates.status: apt lists present => ok with counts; otherwise partial with the exact reason, and no counts.
			switch {
			case !rs.dpkg:
				if u["updates_source"] == "apt" || u["status"] != "partial" || u["updates_state"] != "unknown" || u["upgradable_count"] != nil {
					t.Errorf("host %s: updates without dpkg: %v", n.HostID, u)
				}
			case rs.aptListFiles > 0:
				up, _ := u["upgradable_count"].(float64)
				sec, _ := u["security_count"].(float64)
				if u["updates_source"] != "apt" || u["status"] != "ok" || u["updates_state"] != "ok" || u["upgradable_count"] == nil || sec > up {
					t.Errorf("host %s: updates with apt lists: %v", n.HostID, u)
				}
			default:
				code := "apt_lists_missing"
				if rs.aptCompressed {
					code = "apt_lists_compressed"
				}
				if u["updates_source"] != "apt" || u["status"] != "partial" || u["error_code"] != code || u["upgradable_count"] != nil || u["security_count"] != nil {
					t.Errorf("host %s: updates, want partial %s without counts: %v", n.HostID, code, u)
				}
			}
			r2, err := w.op.Do(w.ctx, "GET", "/api/v1/hosts/"+n.HostID+"/status", nil)
			if err != nil || r2.Code != 200 {
				t.Fatalf("status of %s: %v %s", n.HostID, err, r2)
			}
			var got struct {
				System struct {
					Collected bool     `json:"collected"`
					Status    string   `json:"status"`
					Code      string   `json:"error_code"`
					Services  *float64 `json:"services_running_count"`
					Packages  *float64 `json:"packages_installed_count"`
					Reboot    string   `json:"reboot_state"`
					Stale     bool     `json:"stale"`
					Received  string   `json:"received_at"`
				} `json:"system"`
				Updates struct {
					Collected  bool     `json:"collected"`
					Status     string   `json:"status"`
					Code       string   `json:"error_code"`
					Upgradable *float64 `json:"upgradable_count"`
					Security   *float64 `json:"security_count"`
					Stale      bool     `json:"stale"`
					Received   string   `json:"received_at"`
				} `json:"updates"`
			}
			if err := r2.JSON(&got); err != nil {
				t.Fatalf("status of %s: %v %s", n.HostID, err, r2)
			}
			gs, gu := got.System, got.Updates
			if !gs.Collected || gs.Stale || gs.Received == "" || gs.Status != o["status"] || gs.Code != wantCode ||
				gs.Reboot != o["reboot_state"] || !sameCount(gs.Services, o["services_running_count"]) || !sameCount(gs.Packages, o["packages_installed_count"]) {
				t.Errorf("host %s: stored system %+v differs from the run %v", n.HostID, gs, o)
			}
			if !gu.Collected || gu.Stale || gu.Received == "" || gu.Status != u["status"] || gu.Code != u["error_code"] ||
				!sameCount(gu.Upgradable, u["upgradable_count"]) || !sameCount(gu.Security, u["security_count"]) {
				t.Errorf("host %s: stored updates %+v differs from the run %v", n.HostID, gu, u)
			}
		}
		if n := int64Of(t, `SELECT count(*) FROM sakuraops.host_status`); n != 3 {
			t.Fatalf("host_status rows: %d, want 3", n)
		}
		if n := int64Of(t, `SELECT count(*) FROM sakuraops.host_updates`); n != 3 {
			t.Fatalf("host_updates rows: %d, want 3", n)
		}
	})

	t.Run("network_boundary_and_no_root_real_processes", func(t *testing.T) { checkBoundary(t, nil) })

	t.Run("rbac_negatives", func(t *testing.T) {
		suffix := strings.ToLower(labkit.UUID()[:6])
		mk := func(name, role string, group string) *labkit.Client {
			pw := labkit.UUID() + "x"
			r, err := w.admin.Do(w.ctx, "POST", "/api/v1/users", map[string]string{"username": name, "password": pw})
			if err != nil || r.Code != 201 {
				t.Fatalf("create %s: %v %s", name, err, r)
			}
			var u struct {
				ID string `json:"id"`
			}
			_ = r.JSON(&u)
			scope := map[string]string{"type": "global"}
			if group != "" {
				scope = map[string]string{"type": "group", "group_id": group}
			}
			if _, err := w.admin.Must(w.ctx, "POST", "/api/v1/users/"+u.ID+"/grants", map[string]any{"role": role, "scope": scope}, 201); err != nil {
				t.Fatal(err)
			}
			c := labkit.NewClient(lab.HubURL())
			if err := c.Login(w.ctx, name, pw); err != nil {
				t.Fatal(err)
			}
			return c
		}
		group := func(name string, hosts ...labkit.Node) string {
			r, err := w.admin.Do(w.ctx, "POST", "/api/v1/groups", map[string]string{"name": name})
			if err != nil || r.Code != 201 {
				t.Fatalf("group %s: %v %s", name, err, r)
			}
			var g struct {
				ID string `json:"id"`
			}
			_ = r.JSON(&g)
			for _, h := range hosts {
				if _, err := w.admin.Must(w.ctx, "PUT", "/api/v1/hosts/"+h.HostID+"/groups/"+g.ID, nil, 200, 204); err != nil {
					t.Fatal(err)
				}
			}
			return g.ID
		}
		if err := w.admin.Reauth(w.ctx); err != nil {
			t.Fatal(err)
		}
		viewer := mk("lab-viewer-"+suffix, "viewer", "")
		g1 := group("lab-grp-a-"+suffix, n1)
		_ = group("lab-grp-b-"+suffix, n2)
		grpOp := mk("lab-grpop-"+suffix, "operator", g1)

		if _, r, err := viewer.CreatePlan(w.ctx, w.slug, []string{n1.HostID}); err != nil || r.Code != 403 {
			t.Fatalf("a viewer must not plan: %v %s", err, r)
		}
		if id, r, err := grpOp.CreatePlan(w.ctx, w.slug, []string{n1.HostID}); err != nil || r.Code != 201 || id == "" {
			t.Fatalf("a group operator plans a host of its group: %v %s", err, r)
		}
		if _, r, err := grpOp.CreatePlan(w.ctx, w.slug, []string{n2.HostID}); err != nil || r.Code != 404 {
			t.Fatalf("a host outside the group must be 404: %v %s", err, r)
		}
		if _, r, err := grpOp.CreatePlan(w.ctx, w.slug, []string{n1.HostID, n2.HostID}); err != nil || r.Code != 404 {
			t.Fatalf("a mixed target list is all-or-nothing, 404: %v %s", err, r)
		}
		// The viewer cannot start a run of someone else's plan either; an anonymous client has no session.
		anon := labkit.NewClient(lab.HubURL())
		if r, err := anon.Do(w.ctx, "GET", "/api/v1/runs", nil); err != nil || r.Code != 401 {
			t.Fatalf("anonymous: %v %s", err, r)
		}
		t.Logf("RESULT viewer plan=403, group operator inside=201, outside=404, mixed=404, anonymous=401")
	})

	t.Run("replay_tamper_and_foreign_envelope_rejected_by_the_real_agent", func(t *testing.T) {
		ctx := context.Background()
		get := func(host string) (id string, env, sig []byte) {
			c, err := lab.SuperConn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close(ctx)
			if err := c.QueryRow(ctx, `SELECT command_id::text, envelope, signature FROM sakuraops.commands WHERE host_id = $1 AND status = 'succeeded' ORDER BY created_at DESC LIMIT 1`, host).Scan(&id, &env, &sig); err != nil {
				t.Fatal(err)
			}
			return
		}
		ownID, env, sig := get(n1.HostID)
		_, fenv, fsig := get(n2.HostID)
		dir := lab.Path("run", "offers")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		write := func(name string, b []byte) string {
			p := filepath.Join(dir, name)
			if err := os.WriteFile(p, b, 0o600); err != nil {
				t.Fatal(err)
			}
			return p
		}
		bad := append([]byte(nil), sig...)
		bad[0] ^= 0xff
		tampered := append([]byte(nil), env...)
		tampered[len(tampered)/2] ^= 0x01
		w.stop(t, w.agentComp(n1))
		offer := func(name string, e, s []byte) (map[string]any, int) {
			cmd := exec.Command(lab.Path("bin", "sakuraops-agent"), "offer-file", "-config", n1.Config(), "-envelope", write(name+".env", e), "-signature", write(name+".sig", s))
			var out, errb bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &errb
			err := cmd.Run()
			code := 0
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			var m map[string]any
			if err := json.Unmarshal(out.Bytes(), &m); err != nil {
				t.Fatalf("offer-file %s: %v\n%s\n%s", name, err, out.String(), errb.String())
			}
			return m, code
		}
		before := journalRunning(t, n1)
		if before[ownID] != 1 {
			t.Fatalf("the command ran %d times before the replay", before[ownID])
		}
		m, code := offer("replay", env, sig)
		if m["status"] != "duplicate" || m["state"] != "succeeded" || code != 0 {
			t.Fatalf("replay of a finished command must be a duplicate with the stored state, not an execution: %v exit %d", m, code)
		}
		m2, code2 := offer("badsig", env, bad)
		m3, code3 := offer("tampered", tampered, sig)
		m4, code4 := offer("foreign", fenv, fsig)
		for name, r := range map[string]struct {
			m    map[string]any
			code int
		}{"bad signature": {m2, code2}, "tampered envelope": {m3, code3}, "envelope of another host": {m4, code4}} {
			if r.m["status"] != "rejected" || r.code == 0 {
				t.Fatalf("%s must be rejected: %v exit %d", name, r.m, r.code)
			}
		}
		if after := journalRunning(t, n1); after[ownID] != 1 || len(after) != len(before) {
			t.Fatalf("an offer executed something: before %v after %v", before, after)
		}
		t.Logf("RESULT replay=%v/%v  bad signature=%v  tampered=%v  other host's envelope=%v (all rejected by the real agent core; journal unchanged)",
			m["status"], m["state"], m2["code"], m3["code"], m4["code"])
		w.restart(t, w.agentComp(n1))
		w.waitOnline(t, n1, 60*time.Second)
	})

	t.Run("revoke_identity_mid_lab", func(t *testing.T) {
		w.waitOnline(t, n2, 30*time.Second)
		if err := w.admin.Reauth(w.ctx); err != nil {
			t.Fatal(err)
		}
		t0 := time.Now()
		if _, err := w.admin.Must(w.ctx, "POST", "/api/v1/agents/"+n2.AgentID+"/revoke", map[string]string{"reason": "key_compromise"}, 200); err != nil {
			t.Fatal(err)
		}
		c, err := w.admin.WaitConnection(w.ctx, n2.HostID, 15*time.Second, func(c labkit.Connection) bool { return c.Status == "offline" })
		took := time.Since(t0)
		if err != nil {
			t.Fatal(err)
		}
		// The gateway's default recheck interval is 5 s: the stream must close within that bound plus a lookup.
		if took > 8*time.Second {
			t.Fatalf("the stream outlived the revocation by %s (recheck interval 5 s)", took)
		}
		t.Logf("RESULT revoke -> stream closed after %s (reason %s; recheck bound 5 s)", took.Round(time.Millisecond), c.LastCloseReason)
		// A new plan for the revoked host: refused or blocked, never executed; the others are unaffected.
		plan, r, err := w.op.CreatePlan(w.ctx, w.slug, []string{n2.HostID})
		switch {
		case err != nil:
			t.Fatal(err)
		case plan == "":
			t.Logf("RESULT plan for the revoked host refused at planning: %s", r)
		default:
			run, r, err := w.op.StartRun(w.ctx, plan)
			if err != nil {
				t.Fatal(err)
			}
			if run == "" {
				if r.Code != 409 && r.Code != 422 {
					t.Fatalf("run for the revoked host: %s", r)
				}
				t.Logf("RESULT run for the revoked host refused: %d %s", r.Code, r.ErrCode())
			} else {
				v, err := w.op.WaitRun(w.ctx, run, 60*time.Second)
				if err != nil || v.State == "succeeded" || len(v.HostRuns) != 1 || v.HostRuns[0].State != "blocked" {
					t.Fatalf("a revoked host must be blocked, never succeed: %v %+v", err, v)
				}
				t.Logf("RESULT run for the revoked host: host run %s (%s)", v.HostRuns[0].State, v.HostRuns[0].Reason)
			}
		}
		assertSucceeded(t, w.runOne(t, 90*time.Second, n1, n3), 2)
	})

	t.Run("kill9_stopped_agent_before_it_answers_then_restart", func(t *testing.T) {
		// Deterministic: freeze the agent (SIGSTOP) so the offer reaches the stream but is never processed, wait until the gateway
		// marked it offered, kill -9 and restart. The journal is empty, so the gateway offers the same bytes on the new epoch and
		// the command executes exactly once.
		pid := w.pid(t, w.agentComp(n3))
		if err := syscall.Kill(pid, syscall.SIGSTOP); err != nil {
			t.Fatal(err)
		}
		plan, r, err := w.op.CreatePlan(w.ctx, w.slug, []string{n3.HostID})
		if err != nil || plan == "" {
			t.Fatalf("%v %s", err, r)
		}
		run, r, err := w.op.StartRun(w.ctx, plan)
		if err != nil || run == "" {
			t.Fatalf("%v %s", err, r)
		}
		waitDB(t, 30*time.Second, "the first command to be offered", func() bool {
			return int64Of(t, `SELECT count(*) FROM sakuraops.commands c JOIN sakuraops.host_runs h ON h.id = c.host_run_id WHERE h.run_id = $1 AND c.status = 'offered'`, run) == 1
		})
		w.kill9(t, pid)
		w.restart(t, w.agentComp(n3))
		v, err := w.op.WaitRun(w.ctx, run, 120*time.Second)
		if err != nil {
			t.Fatalf("%v %+v", err, v.HostRuns)
		}
		assertSucceeded(t, v, 1)
		for id, n := range journalRunning(t, n3) {
			if n != 1 {
				t.Fatalf("command %s started %d times", id, n)
			}
		}
		attempts := int64Of(t, `SELECT max(c.offer_attempts) FROM sakuraops.commands c JOIN sakuraops.host_runs h ON h.id = c.host_run_id WHERE h.run_id = $1`, run)
		t.Logf("RESULT kill -9 before the agent answered: command re-offered on the new epoch (max offer attempts %d), run succeeded, every command started exactly once", attempts)
	})

	t.Run("kill9_agent_racing_a_run_never_double_executes", func(t *testing.T) {
		// Not deterministic by nature: kill -9 as soon as the agent has accepted or started a command, restart, and assert the
		// invariants of the contract whatever window was hit: succeeded via resend, or unknown when it died while running (never
		// success without execution), and no command ever has two starts in the journal.
		outcomes := map[string]int{}
		for i := 0; i < 5; i++ {
			plan, _, err := w.op.CreatePlan(w.ctx, w.slug, []string{n3.HostID})
			if err != nil || plan == "" {
				t.Fatal("plan", err)
			}
			run, r, err := w.op.StartRun(w.ctx, plan)
			if err != nil || run == "" {
				t.Fatalf("%v %s", err, r)
			}
			pid := w.pid(t, w.agentComp(n3))
			killed := false
			deadline := time.Now().Add(30 * time.Second)
			for time.Now().Before(deadline) && !killed {
				n := int64Of(t, `SELECT count(*) FROM sakuraops.commands c JOIN sakuraops.host_runs h ON h.id = c.host_run_id WHERE h.run_id = $1 AND c.status IN ('acked','running')`, run)
				if n > 0 {
					w.kill9(t, pid)
					killed = true
				}
				time.Sleep(2 * time.Millisecond)
			}
			if killed {
				w.restart(t, w.agentComp(n3))
			}
			v, err := w.op.WaitRun(w.ctx, run, 150*time.Second)
			if err != nil {
				t.Fatalf("iteration %d: %v %+v", i, err, v.HostRuns)
			}
			key := v.State
			if len(v.HostRuns) == 1 {
				key += "/" + v.HostRuns[0].State
				if v.HostRuns[0].State == "unknown" {
					key += ":" + v.HostRuns[0].Steps[0].Reason
				}
			}
			if !killed {
				key += " (agent finished before the kill)"
			}
			outcomes[key]++
			switch {
			case v.State == "succeeded":
				assertSucceeded(t, v, 1)
			case len(v.HostRuns) == 1 && v.HostRuns[0].State == "unknown":
				// Died while running: the agent reports unknown on restart; the outcome is never success.
			default:
				t.Fatalf("iteration %d: unexpected final state %s %+v", i, v.State, v.HostRuns)
			}
			for id, n := range journalRunning(t, n3) {
				if n != 1 {
					t.Fatalf("iteration %d: command %s started %d times (double execution)", i, id, n)
				}
			}
			w.waitOnline(t, n3, 60*time.Second)
		}
		t.Logf("RESULT 5 runs killed at accept/start: %v; no command started twice", outcomes)
	})

	t.Run("gateway_down_runs_wait_then_complete", func(t *testing.T) {
		if out, err := labsh("stop", "-dir", labDir, "gateway"); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		plan, _, err := w.op.CreatePlan(w.ctx, w.slug, []string{n1.HostID, n3.HostID})
		if err != nil || plan == "" {
			t.Fatal("plan", err)
		}
		run, r, err := w.op.StartRun(w.ctx, plan)
		if err != nil || run == "" {
			t.Fatalf("%v %s", err, r)
		}
		t0 := time.Now()
		time.Sleep(8 * time.Second)
		v, err := w.op.GetRun(w.ctx, run)
		if err != nil || labkit.IsTerminalRun(v.State) {
			t.Fatalf("with the gateway down the run must wait: %v %s", err, v.State)
		}
		if n := int64Of(t, `SELECT count(*) FROM sakuraops.commands c JOIN sakuraops.host_runs h ON h.id = c.host_run_id WHERE h.run_id = $1 AND c.status IN ('acked','running','succeeded')`, run); n != 0 {
			t.Fatalf("%d commands advanced without a gateway", n)
		}
		w.restart(t, "gateway")
		v, err = w.op.WaitRun(w.ctx, run, 150*time.Second)
		if err != nil {
			t.Fatalf("%v %+v", err, v.HostRuns)
		}
		assertSucceeded(t, v, 2)
		t.Logf("RESULT gateway stopped 8+ s with a run queued: run waited (non-terminal), agents reconnected after the restart, run succeeded %s after the stop", time.Since(t0).Round(time.Second))
	})

	// NEXT-021 recovery checks. The issuer is needed only to issue certificates: with it gone nothing that is running changes.
	t.Run("issuer_down_changes_nothing_for_running_agents", func(t *testing.T) {
		if out, err := labsh("stop", "-dir", labDir, "issuer"); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		defer w.restart(t, "issuer")
		for _, n := range []labkit.Node{n1, n3} {
			w.waitOnline(t, n, 30*time.Second)
		}
		assertSucceeded(t, w.runOne(t, 120*time.Second, n1, n3), 2)
		t.Log("RESULT issuer stopped: the agents stayed online and a two-host run succeeded (the issuer is on the enrollment path only)")
	})

	t.Run("signer_down_run_waits_with_backoff_then_signs", func(t *testing.T) {
		if out, err := labsh("stop", "-dir", labDir, "signer"); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		plan, _, err := w.op.CreatePlan(w.ctx, w.slug, []string{n1.HostID})
		if err != nil || plan == "" {
			t.Fatal("plan", err)
		}
		run, r, err := w.op.StartRun(w.ctx, plan)
		if err != nil || run == "" {
			t.Fatalf("%v %s", err, r)
		}
		time.Sleep(3 * time.Second)
		if n := int64Of(t, `SELECT count(*) FROM sakuraops.commands c JOIN sakuraops.host_runs h ON h.id = c.host_run_id WHERE h.run_id = $1`, run); n != 0 {
			t.Fatalf("%d commands exist although the signer is down: nothing may be sent unsigned", n)
		}
		w.restart(t, "signer")
		v, err := w.op.WaitRun(w.ctx, run, 150*time.Second)
		if err != nil {
			t.Fatalf("%v %+v", err, v.HostRuns)
		}
		assertSucceeded(t, v, 1)
		t.Log("RESULT signer stopped 3+ s with a run queued: no command was created while it was down, the worker retried, the run succeeded after the restart")
	})

	t.Run("simulated_fleet", func(t *testing.T) {
		m := 50
		if v := os.Getenv("SAKURAOPS_LAB_FLEET"); v != "" {
			if _, err := fmtSscan(v, &m); err != nil || m < 1 || m > 100 {
				t.Fatalf("SAKURAOPS_LAB_FLEET must be 1..100: %q", v)
			}
		}
		t0 := time.Now()
		fleet, err := lab.StartFleet(w.ctx, w.admin, m, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
		if err != nil {
			t.Fatal(err)
		}
		defer fleet.Stop()
		if err := lab.WaitOnline(w.ctx, w.admin, fleet.Nodes, 120*time.Second); err != nil {
			t.Fatal(err)
		}
		online := time.Since(t0)
		stat := dbCounters(t)
		start := time.Now()
		v := w.runOne(t, 300*time.Second, fleet.Nodes...)
		took := time.Since(start)
		after := dbCounters(t)
		assertSucceeded(t, v, m)
		secs := took.Seconds()
		t.Logf("RESULT %d simulated agents (real core + transport, in-process) + 3 real agent processes on one gateway: all online after %s; a 2-step run across %d hosts succeeded in %s",
			m, online.Round(time.Millisecond), m, took.Round(time.Millisecond))
		t.Logf("RESULT database during that run (lab number, not an SLA): %.0f transactions/s (%d commits+rollbacks in %.1f s)%s",
			float64(after.xacts-stat.xacts)/secs, after.xacts-stat.xacts, secs, stmtLine(stat, after, secs))
		t.Run("network_boundary_and_no_root_with_the_fleet_connected", func(t *testing.T) {
			checkBoundary(t, map[string]int{"sim-fleet(test process)": os.Getpid()})
		})
	})
}

func (w *world) stop(t *testing.T, comp string) {
	t.Helper()
	if out, err := labsh("stop", "-dir", labDir, comp); err != nil {
		t.Fatalf("stop %s: %v\n%s", comp, err, out)
	}
}

func waitDB(t *testing.T, bound time.Duration, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(bound)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

type counters struct{ xacts, stmts int64 }

func dbCounters(t *testing.T) counters {
	t.Helper()
	c := counters{xacts: int64Of(t, `SELECT xact_commit + xact_rollback FROM pg_stat_database WHERE datname = current_database()`), stmts: -1}
	if lab.PGStat {
		c.stmts = int64Of(t, `SELECT COALESCE(sum(calls), 0)::bigint FROM pg_stat_statements`)
	}
	return c
}

func stmtLine(a, b counters, secs float64) string {
	if a.stmts < 0 {
		return "; pg_stat_statements is not available in this PostgreSQL build"
	}
	return "; " + trimFloat(float64(b.stmts-a.stmts)/secs) + " statements/s (" + itoa(b.stmts-a.stmts) + " calls)"
}

// checkBoundary runs the process and file checks and fails on any problem; the facts go to the log.
func checkBoundary(t *testing.T, extra map[string]int) {
	t.Helper()
	rep, err := lab.CheckProcesses(extra)
	if err != nil {
		t.Fatal(err)
	}
	files := lab.CheckFiles()
	leak, err := lab.CheckNoSecretLeak()
	if err != nil {
		t.Fatal(err)
	}
	files.Facts, files.Problems = append(files.Facts, leak.Facts...), append(files.Problems, leak.Problems...)
	for _, f := range rep.Facts {
		t.Log("PASS  " + f)
	}
	t.Logf("PASS  %d file and directory mode checks (keys, secrets, configs 0600; state, run, secret and database directories 0700)", len(files.Facts))
	for _, p := range append(rep.Problems, files.Problems...) {
		t.Error("FAIL  " + p)
	}
}

// sameCount compares an optional stored count with an optional run output (both absent, or equal).
func sameCount(stored *float64, out any) bool {
	v, ok := out.(float64)
	if !ok {
		return stored == nil && out == nil
	}
	return stored != nil && *stored == v
}
