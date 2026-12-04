package task

import "testing"

// Availability by "id@version" reference tells versions of one action apart; a bare id keeps meaning "some version".
func TestAvailabilityByVersionReference(t *testing.T) {
	lab := AvailabilityFor(SimulatorLab)
	for _, ok := range []string{"agent.ping@1", "agent.version@1", "linux.facts@1", "linux.resources@2", SimulatorEchoID + "@1"} {
		if r, reason := lab([]string{ok}); !r || reason != "" {
			t.Errorf("%s must be runnable: %v %q", ok, r, reason)
		}
	}
	for _, no := range []string{"linux.resources@1", "linux.resources@3", "agent.ping@2", "linux.facts@0", "linux.reboot@1", "@1", "linux.resources@"} {
		if r, reason := lab([]string{no}); r || reason != ReasonAdapterNotAccepted {
			t.Errorf("%s must not be runnable: %v %q", no, r, reason)
		}
	}
	if r, _ := lab([]string{"linux.facts@1", "linux.resources@1"}); r {
		t.Error("a task that mixes an accepted action with linux.resources@1 must not be runnable")
	}
	if r, _ := Availability([]string{"linux.resources@2"}); !r {
		t.Error("linux.resources@2 is runnable with the simulator off")
	}
	if r, reason := Availability([]string{SimulatorEchoID + "@1"}); r || reason != ReasonSimulatorDisabled {
		t.Errorf("simulator reference with the simulator off: %v %q", r, reason)
	}
}

func TestActionRefsOf(t *testing.T) {
	got := ActionRefsOf([]byte(`{"steps":[{"id":"a","action":"linux.resources","version":2},{"id":"b","action":"agent.ping","version":1},{"id":"c","action":"agent.ping","version":1}]}`))
	if len(got) != 2 || got[0] != "agent.ping@1" || got[1] != "linux.resources@2" {
		t.Errorf("%v", got)
	}
	if ActionRefsOf([]byte("not json")) != nil {
		t.Error("garbage must give nil")
	}
}
