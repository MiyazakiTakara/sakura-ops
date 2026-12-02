package runs

import (
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

func mk(run, host, step, cmd string, cur int) Run {
	var c *CommandRef
	if cmd != "" {
		c = &CommandRef{CommandID: "c1", Status: cmd}
	}
	return Run{ID: "r", State: run, HostRuns: []HostRun{{HostID: "h1", State: host, CurrentStep: cur, StepCount: 1,
		Steps: []StepRun{{Index: 0, StepID: "one", State: step, Command: c}}}}}
}

// Every legal progression of docs/dev/runs.md strictly increases the revision: the event id never goes back.
func TestRevisionGrowsAlongEveryTransition(t *testing.T) {
	path := []Run{
		mk("queued", "queued", "pending", "", 0),
		mk("running", "queued", "pending", "", 0),
		mk("running", "running", "pending", "", 0),
		mk("running", "running", "signing", "", 0),
		mk("running", "running", "ready", "ready", 0),
		mk("running", "running", "ready", "offered", 0),
		mk("running", "running", "ready", "acked", 0),
		mk("running", "running", "running", "acked", 0),
		mk("running", "running", "running", "running", 0),
		mk("running", "running", "succeeded", "running", 0),
		mk("running", "running", "succeeded", "succeeded", 0),
		mk("running", "succeeded", "succeeded", "succeeded", 1),
		mk("succeeded", "succeeded", "succeeded", "succeeded", 1),
	}
	for i := 1; i < len(path); i++ {
		if a, b := Revision(path[i-1]), Revision(path[i]); b <= a {
			t.Errorf("step %d: revision %d -> %d must grow", i, a, b)
		}
	}
	// A jump (several changes between two reads) and the refusal shortcuts also grow.
	if Revision(mk("running", "running", "ready", "ready", 0)) >= Revision(mk("failed", "blocked", "blocked", "", 0)) {
		t.Error("refusal must outrank a ready step")
	}
	if Revision(mk("queued", "queued", "pending", "", 0)) >= Revision(mk("cancelled", "cancelled", "cancelled", "", 0)) {
		t.Error("cancel of a queued run must grow")
	}
	// Equal state, equal id.
	if Revision(path[4]) != Revision(mk("running", "running", "ready", "ready", 0)) {
		t.Error("revision must be a function of the state")
	}
}

func TestDiffNamesOnlyWhatChanged(t *testing.T) {
	a := mk("queued", "queued", "pending", "", 0)
	if got := Diff(a, a); len(got) != 0 {
		t.Fatalf("equal runs: %v", got)
	}
	b := mk("running", "running", "signing", "", 0)
	got := Diff(a, b)
	types := []string{}
	for _, e := range got {
		types = append(types, e.Type)
	}
	if strings.Join(types, ",") != "run.status,host.status,step.status" {
		t.Fatalf("order/types: %v", types)
	}
	if got[0].Run.HostRuns != nil || got[1].Host.Steps != nil || got[2].Of.Steps != nil {
		t.Error("delta events must not carry nested children")
	}
	// Only the step changes.
	c := mk("running", "running", "ready", "ready", 0)
	got = Diff(b, c)
	if len(got) != 1 || got[0].Type != EventStepStatus || got[0].Step.Command.Status != "ready" {
		t.Fatalf("step only: %+v", got)
	}
	// A host that appears is a change; times alone are a change.
	now := time.Now()
	d := mk("running", "running", "ready", "ready", 0)
	d.StartedAt = &now
	if got = Diff(c, d); len(got) != 1 || got[0].Type != EventRunStatus {
		t.Fatalf("times: %+v", got)
	}
	if got = Diff(Run{ID: "r", State: "queued"}, a); len(got) != 2 || got[0].Type != EventHostStatus || got[1].Type != EventStepStatus {
		t.Fatalf("new host: %+v", got)
	}
}

func TestTerminal(t *testing.T) {
	for st, want := range map[string]bool{"queued": false, "running": false, "succeeded": true, "failed": true, "partial": true, "cancelled": true} {
		if Terminal(Run{State: st}) != want {
			t.Errorf("%s", st)
		}
	}
}

// A state added to the API without a rank would silently count as terminal and could break the monotonic id: this test makes
// the author decide (add it to the rank map, or to the terminal list below).
func TestEveryStateHasARank(t *testing.T) {
	raw, err := os.ReadFile("../../api/openapi/sakuraops.v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	enum := func(name string) []string {
		m := regexp.MustCompile(`(?m)^    ` + name + `:\n(?:      .*\n)*?      enum: \[([^\]]*)\]`).FindSubmatch(raw)
		if m == nil {
			t.Fatalf("enum %s not found", name)
		}
		var out []string
		for _, v := range strings.Split(string(m[1]), ",") {
			out = append(out, strings.TrimSpace(v))
		}
		return out
	}
	cases := []struct {
		name     string
		ranks    map[string]int64
		terminal []string
	}{
		{"RunState", runRank, []string{"succeeded", "failed", "partial", "cancelled"}},
		{"HostRunState", hostRank, []string{"succeeded", "failed", "cancelled", "unknown", "blocked"}},
		{"StepRunState", stepRank, []string{"succeeded", "failed", "skipped", "cancelled", "unknown", "blocked"}},
		{"CommandStatus", cmdRank, []string{"succeeded", "failed", "rejected", "expired", "cancelled", "unknown"}},
	}
	for _, c := range cases {
		known := map[string]bool{}
		for k := range c.ranks {
			known[k] = true
		}
		for _, k := range c.terminal {
			known[k] = true
		}
		for _, v := range enum(c.name) {
			if !known[v] {
				t.Errorf("%s: state %q has no progress rank (events.go)", c.name, v)
			}
		}
	}
}

func TestCancelRequestIsAVisibleChange(t *testing.T) {
	a := mk("running", "running", "running", "running", 0)
	now := time.Now()
	b := a
	b.CancelRequestedAt = &now
	if Revision(b) <= Revision(a) {
		t.Error("a cancel request must raise the revision")
	}
	got := Diff(a, b)
	if len(got) != 1 || got[0].Type != EventRunStatus || got[0].Run.CancelRequestedAt == nil {
		t.Fatalf("cancel request: %+v", got)
	}
	// A command that ends with a reason is a change even at the same status.
	c := mk("running", "running", "running", "failed", 0)
	d := mk("running", "running", "running", "failed", 0)
	d.HostRuns[0].Steps[0].Command.Reason = "result_timeout"
	if got := Diff(c, d); len(got) != 1 || got[0].Type != EventStepStatus {
		t.Fatalf("command reason: %+v", got)
	}
}
