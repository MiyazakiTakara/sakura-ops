package plans

import (
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// The simulator hard switch (issue #105, owner decision of 2026-12-02). The zero value of HostFacts.Simulator is OFF, so every rule
// below is what a caller gets that says nothing about the simulator.

func TestSimulatorOffRefusesBeforeEveryHostRule(t *testing.T) {
	t.Parallel()
	sim := TaskRule{Slug: "echo-lab", Version: 1, Digest: "sha256:x", Actions: []string{"sakura.simulator.echo"}, ActionRefs: []string{"sakura.simulator.echo@1"}}
	mixed := TaskRule{Slug: "mix", Version: 1, Digest: "sha256:m", Actions: []string{"linux.facts", "sakura.simulator.echo"}, ActionRefs: []string{"linux.facts@1", "sakura.simulator.echo@1"}}
	for name, tc := range map[string]struct {
		rule TaskRule
		h    HostFacts
	}{
		"active lab host (the case of the owner decision)": {sim, HostFacts{ID: "h", Env: EnvLab, State: StateActive}},
		"lab host, agent reported the simulator":           {sim, HostFacts{ID: "h", Env: EnvLab, State: StateActive, CapabilitiesReported: true, Capabilities: []string{"sakura.simulator.echo@1"}}},
		"prod host":                                        {sim, HostFacts{ID: "h", Env: "prod", State: StateActive}},
		"mixed task on a lab host":                         {mixed, HostFacts{ID: "h", Env: EnvLab, State: StateActive}},
	} {
		got := CheckTarget(tc.rule, tc.h)
		if got == nil || got.Code != CodeSimulatorDisabled || got.HostID != "h" {
			t.Errorf("%s: got %v, want simulator_disabled naming the host", name, got)
		}
		tc.h.Simulator = true
		if on := CheckTarget(tc.rule, tc.h); on != nil && on.Code == CodeSimulatorDisabled {
			t.Errorf("%s: simulator_disabled with the simulator on", name)
		}
	}
}

func TestSimulatorOffRemovesTheCapabilityExemptionAndIgnoresReportedSets(t *testing.T) {
	t.Parallel()
	sim := []string{"sakura.simulator.echo@1"}
	for name, h := range map[string]HostFacts{
		"lab, never reported (the exemption of #102/#110)": {ID: "h", Env: EnvLab},
		"lab, reported with it":                            {ID: "h", Env: EnvLab, CapabilitiesReported: true, Capabilities: sim},
		"lab, reported without it":                         {ID: "h", Env: EnvLab, CapabilitiesReported: true, Capabilities: []string{}},
		"prod, never reported":                             {ID: "h", Env: "prod"},
		"env unknown (gateway)":                            {ID: "h", CapabilitiesReported: true, Capabilities: sim},
	} {
		ref := CheckCapabilities(sim, h)
		if ref == nil || ref.Code != CodeSimulatorDisabled || ref.Action != "sakura.simulator.echo@1" || ref.HostID != "h" {
			t.Errorf("%s: got %+v, want simulator_disabled naming host and action", name, ref)
		}
	}
	// The D0 actions are not touched by the switch.
	if ref := CheckCapabilities([]string{"linux.facts@1"}, HostFacts{ID: "h", CapabilitiesReported: true, Capabilities: []string{"linux.facts@1"}}); ref != nil {
		t.Errorf("a real action is refused with the simulator off: %+v", ref)
	}
}

// A plan made while the simulator was on is stale with the dedicated reason once it is off, and the reason stops every host of it.
func TestSimulatorOffEvaluateAndHostReasons(t *testing.T) {
	t.Parallel()
	p := samplePlan(t)
	now := p.CreatedAt.Add(time.Minute)
	l := goodLive(p) // the task of the plan has the action sakura.simulator.echo
	if r := Evaluate(p, l, now, accept); !r.OK {
		t.Fatalf("with the simulator on the plan is fine: %+v", r)
	}
	r := Evaluate(p, l, now, task.Availability) // the default rule: OFF
	if r.OK || r.Reason != ReasonSimulatorDisabled || len(r.Reasons) != 1 {
		t.Fatalf("off: %+v, want exactly simulator_disabled", r)
	}
	for _, tg := range p.Targets {
		rs := HostReasons(r, tg.HostID)
		if len(rs) != 1 || rs[0] != string(ReasonSimulatorDisabled) {
			t.Errorf("host %s: HostReasons %v, want [simulator_disabled]", tg.HostID, rs)
		}
	}
	// Not a missing adapter: an action that is really unavailable keeps action_unavailable.
	l.Actions = []string{"linux.reboot.status"}
	if r := Evaluate(p, l, now, task.Availability); r.Reason != ReasonActionUnavailable {
		t.Errorf("unaccepted adapter: %+v", r)
	}
}
