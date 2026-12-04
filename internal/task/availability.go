package task

import (
	"fmt"
	"sort"
	"strings"
)

// Availability reasons. They are part of the API contract.
const (
	// ReasonAdapterNotAccepted: at least one action of the task has no adapter that has been
	// accepted for execution yet. A registered ActionContract only describes an action.
	ReasonAdapterNotAccepted = "adapter_not_accepted"
	// ReasonSimulatorDisabled: the task has a sakura.simulator.* action and this process runs with -simulator=off (the default). It is
	// stable across every stage that refuses it (plan, run start, worker, signer, gateway).
	ReasonSimulatorDisabled = "simulator_disabled"
)

// SimulatorPrefix is the action namespace of the test simulator (SimulatorEchoID).
const SimulatorPrefix = "sakura.simulator."

// IsSimulatorAction reports whether the action id belongs to the test simulator.
func IsSimulatorAction(id string) bool { return strings.HasPrefix(id, SimulatorPrefix) }

// SimulatorMode is the hard switch of the simulator (owner decision of 2026-12-02, issue #105: no simulator in a deployed homelab).
// The zero value behaves as "off": every process without an explicit setting has the simulator OFF, so the switch fails closed.
type SimulatorMode string

const (
	// SimulatorOff: no simulator action is planned, started, signed, delivered or registered. The default.
	SimulatorOff SimulatorMode = "off"
	// SimulatorLab: the simulator may run (on hosts of the lab environment only). For dev, CI and the lab harness.
	SimulatorLab SimulatorMode = "lab"
)

// ParseSimulatorMode accepts exactly "off" and "lab"; anything else (including "") is an error, never a silent default.
func ParseSimulatorMode(s string) (SimulatorMode, error) {
	switch SimulatorMode(s) {
	case SimulatorOff, SimulatorLab:
		return SimulatorMode(s), nil
	}
	return SimulatorOff, fmt.Errorf("simulator mode %q is not one of \"off\", \"lab\"", s)
}

// Enabled reports whether the simulator may run. Only an explicit "lab" does.
func (m SimulatorMode) Enabled() bool { return m == SimulatorLab }

// acceptedAction is the one place that says which actions have an accepted adapter. It is
// deliberately a function over a literal, not a variable: nothing can add to it at runtime.
// Today the simulator, the three D0 adapters of NEXT-022 (agent.ping, agent.version,
// linux.facts) and linux.resources (NEXT-030) are accepted; every other real adapter is added here by the change that ships and
// tests it, never earlier. The agent's own registry (internal/agent/action) must register exactly
// the actions accepted here; TestAcceptedActionsMatchTheAgentRegistry keeps the two together.
//
// An entry is either a bare action id (a stored `actions` list: any version of the id) or "id@version" (ActionRefsOf: only that version).
// The reference form is what the catalog and the profile views use, so that linux.resources@1 (a design entry no agent implements) is not
// shown as runnable while linux.resources@2 is.
func acceptedAction(id string) bool {
	if i := strings.LastIndexByte(id, '@'); i > 0 {
		switch id {
		case "agent.ping@1", "agent.version@1", "linux.facts@1", "linux.resources@2", "linux.status@1", "linux.updates.status@1", SimulatorEchoID + "@1":
			return true
		}
		return false
	}
	switch id {
	case SimulatorEchoID, "agent.ping", "agent.version", "linux.facts", "linux.resources", "linux.status", "linux.updates.status":
		return true
	}
	return false
}

// Availability reports whether every given action has an accepted adapter. The reason is
// empty when runnable. "Runnable" is a catalog fact, not a promise: planning, policy,
// approval and the worker still decide whether a run happens.
//
// Availability is the fail-closed default: the simulator is OFF. A process with the simulator on uses AvailabilityFor(SimulatorLab).
func Availability(actions []string) (runnable bool, reason string) {
	return AvailabilityFor(SimulatorOff)(actions)
}

// AvailabilityFor is Availability under a simulator mode. With the simulator off, a task with any simulator action is not runnable and
// the reason is ReasonSimulatorDisabled (it wins over adapter_not_accepted: it is the operator's decision, not a missing adapter).
func AvailabilityFor(m SimulatorMode) func(actions []string) (bool, string) {
	return func(actions []string) (bool, string) {
		if len(actions) == 0 {
			return false, ReasonAdapterNotAccepted
		}
		if !m.Enabled() {
			for _, a := range actions {
				if IsSimulatorAction(a) {
					return false, ReasonSimulatorDisabled
				}
			}
		}
		for _, a := range actions {
			if !acceptedAction(a) {
				return false, ReasonAdapterNotAccepted
			}
		}
		return true, ""
	}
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
