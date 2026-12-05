package action

import (
	"strings"
	"testing"

	"github.com/MiyazakiTakara/sakura-ops/internal/plans"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// NEXT-036, "no unauthorized changes": the MVP cannot modify a host. This pins the invariants that make it so, from the agent's side and
// from the hub's, in one place: a change that adds a non-read-only action to the release fails here before it can reach a lab host.

// privileged capabilities no D0 adapter may need: the helper (D1+) and every write. A contract naming one is not read-only.
var nonReadOnlyCapability = []string{"privileged.", "pkg.cache.", ".write", ".exec", ".self_update", "service.restart", "service.reload", "reboot"}

func TestAgentRegistryHoldsOnlyReadOnlyD0Adapters(t *testing.T) {
	for name, r := range map[string]Registry{"production": Default(), "simulator": DefaultWith(Options{Simulator: true})} {
		n := 0
		for _, c := range task.BuiltinContracts() {
			e, ok := r.Lookup(c.ID, int64(c.Version))
			if !ok {
				continue
			}
			n++
			if e.Contract.Risk != task.RiskD0 {
				t.Errorf("%s registry: %s@%d has risk %s, only D0 may be registered", name, c.ID, c.Version, e.Contract.Risk)
			}
			for _, cap := range e.Contract.Capabilities {
				for _, bad := range nonReadOnlyCapability {
					if strings.Contains(cap, bad) {
						t.Errorf("%s registry: %s@%d needs capability %q, which is not read-only", name, c.ID, c.Version, cap)
					}
				}
			}
		}
		if n != r.Len() {
			t.Errorf("%s registry: %d entries, %d match a builtin contract (an action outside the contract table)", name, r.Len(), n)
		}
	}
	if _, ok := Default().Lookup(task.SimulatorEchoID, 1); ok {
		t.Error("the simulator is registered in the production registry")
	}
}

func TestHubPlansOnlyReadOnlyD0Actions(t *testing.T) {
	if plans.MaxRunnableRisk != task.RiskD0 {
		t.Fatalf("MaxRunnableRisk = %s, the MVP plans D0 only", plans.MaxRunnableRisk)
	}
	for _, c := range task.BuiltinContracts() {
		runnable, _ := task.Availability([]string{c.ID})
		if runnable && c.Risk != task.RiskD0 {
			t.Errorf("%s@%d is runnable but has risk %s", c.ID, c.Version, c.Risk)
		}
	}
	// Every non-D0 builtin is refused by name, whatever the version.
	for _, id := range []string{"linux.reboot.status", "linux.updates.refresh", "agent.upgrade"} {
		if runnable, reason := task.Availability([]string{id}); runnable || reason != task.ReasonAdapterNotAccepted {
			t.Errorf("%s: runnable=%v reason=%q, want refused as adapter_not_accepted", id, runnable, reason)
		}
	}
	if runnable, reason := task.Availability([]string{task.SimulatorEchoID}); runnable || reason != task.ReasonSimulatorDisabled {
		t.Errorf("simulator with the default mode: runnable=%v reason=%q", runnable, reason)
	}
}
