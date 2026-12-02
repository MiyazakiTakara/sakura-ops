package task

import "sort"

// Availability reasons. They are part of the API contract.
const (
	// ReasonAdapterNotAccepted: at least one action of the task has no adapter that has been
	// accepted for execution yet. A registered ActionContract only describes an action.
	ReasonAdapterNotAccepted = "adapter_not_accepted"
)

// acceptedAction is the one place that says which actions have an accepted adapter. It is
// deliberately a function over a literal, not a variable: nothing can add to it at runtime.
// Today the simulator and the three D0 adapters of NEXT-022 (agent.ping, agent.version,
// linux.facts) are accepted; every other real adapter is added here by the change that ships and
// tests it, never earlier. The agent's own registry (internal/agent/action) must register exactly
// the actions accepted here; TestAcceptedActionsMatchTheAgentRegistry keeps the two together.
func acceptedAction(id string) bool {
	switch id {
	case SimulatorEchoID, "agent.ping", "agent.version", "linux.facts":
		return true
	}
	return false
}

// Availability reports whether every given action has an accepted adapter. The reason is
// empty when runnable. "Runnable" is a catalog fact, not a promise: planning, policy,
// approval and the worker still decide whether a run happens.
func Availability(actions []string) (runnable bool, reason string) {
	if len(actions) == 0 {
		return false, ReasonAdapterNotAccepted
	}
	for _, a := range actions {
		if !acceptedAction(a) {
			return false, ReasonAdapterNotAccepted
		}
	}
	return true, ""
}

// Actions returns the sorted, distinct action ids used by the steps of t.
func (t Task) Actions() []string {
	seen := map[string]struct{}{}
	for _, s := range t.Steps {
		seen[s.Action] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for a := range seen {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}
