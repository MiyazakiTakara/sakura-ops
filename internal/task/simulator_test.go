package task

import "testing"

// The simulator switch fails closed (issue #105): off is the default, the zero value and Availability itself; only an explicit "lab"
// lets a simulator action be runnable, and the reason with it off is the stable simulator_disabled (not adapter_not_accepted).
func TestSimulatorOffIsTheDefaultAndFailsClosed(t *testing.T) {
	t.Parallel()
	for name, av := range map[string]func([]string) (bool, string){
		"Availability":         Availability,
		"AvailabilityFor off":  AvailabilityFor(SimulatorOff),
		"AvailabilityFor zero": AvailabilityFor(""),
		"AvailabilityFor junk": AvailabilityFor("on"),
	} {
		for _, actions := range [][]string{{SimulatorEchoID}, {"agent.ping", SimulatorEchoID}, {"sakura.simulator.other"}, {"linux.facts", "sakura.simulator.x", "made.up"}} {
			if ok, reason := av(actions); ok || reason != ReasonSimulatorDisabled {
				t.Errorf("%s %v = %v %q, want not runnable, simulator_disabled", name, actions, ok, reason)
			}
		}
		if ok, _ := av([]string{"agent.ping", "linux.facts"}); !ok {
			t.Errorf("%s: the D0 adapters stay runnable with the simulator off", name)
		}
	}
	if SimulatorMode("").Enabled() || SimulatorOff.Enabled() || SimulatorMode("on").Enabled() || !SimulatorLab.Enabled() {
		t.Error("only an explicit lab enables the simulator")
	}
	for _, bad := range []string{"", "on", "LAB", "true", " lab"} {
		if _, err := ParseSimulatorMode(bad); err == nil {
			t.Errorf("ParseSimulatorMode(%q) accepted", bad)
		}
	}
	for _, good := range []string{"off", "lab"} {
		if m, err := ParseSimulatorMode(good); err != nil || string(m) != good {
			t.Errorf("ParseSimulatorMode(%q) = %q %v", good, m, err)
		}
	}
}
