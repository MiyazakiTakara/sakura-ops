package task

import "testing"

func TestAvailabilityOnlyAcceptedAdaptersAreRunnable(t *testing.T) {
	lab := AvailabilityFor(SimulatorLab) // the simulator is on only when asked for (issue #105)
	t.Parallel()
	if ok, reason := lab([]string{SimulatorEchoID}); !ok || reason != "" {
		t.Errorf("simulator echo = %v %q", ok, reason)
	}
	// The D0 adapters of NEXT-022 are accepted, alone or together.
	for _, id := range []string{"agent.ping", "agent.version", "linux.facts"} {
		if ok, reason := lab([]string{id}); !ok || reason != "" {
			t.Errorf("%s = %v %q, want runnable", id, ok, reason)
		}
	}
	if ok, _ := lab([]string{"agent.ping", "agent.version", "linux.facts", "linux.resources", "linux.status", "linux.updates.status", SimulatorEchoID}); !ok {
		t.Error("all accepted actions together must be runnable")
	}
	// Every other registered action is described but has no accepted adapter (14 of them).
	n := 0
	for _, c := range BuiltinContracts() {
		switch c.ID {
		case SimulatorEchoID, "agent.ping", "agent.version", "linux.facts", "linux.resources", "linux.status", "linux.updates.status":
			continue
		}
		n++
		if ok, reason := lab([]string{c.ID}); ok || reason != ReasonAdapterNotAccepted {
			t.Errorf("%s = %v %q, want not runnable", c.ID, ok, reason)
		}
		if ok, _ := lab([]string{SimulatorEchoID, c.ID}); ok {
			t.Errorf("a task mixing the simulator with %s must not be runnable", c.ID)
		}
		if ok, _ := lab([]string{"linux.facts", c.ID}); ok {
			t.Errorf("a task mixing linux.facts with %s must not be runnable", c.ID)
		}
	}
	if n != 14 {
		t.Errorf("%d actions without an adapter, want 14", n)
	}
	if ok, reason := lab(nil); ok || reason == "" {
		t.Error("no actions must not be runnable")
	}
	if ok, _ := lab([]string{"made.up"}); ok {
		t.Error("unknown action runnable")
	}
}

func TestTaskActionsSortedDistinct(t *testing.T) {
	t.Parallel()
	tk := Task{Steps: []Step{{Action: "b"}, {Action: "a"}, {Action: "b"}}}
	got := tk.Actions()
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("got %v", got)
	}
}
