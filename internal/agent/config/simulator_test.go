package config

import (
	"strings"
	"testing"
)

// Issue #105: "simulator" is false by default and the simulator cannot be allow-listed without it.
func TestSimulatorSwitch(t *testing.T) {
	sim := `{"action_id":"sakura.simulator.echo","version":1}`
	for name, extra := range map[string]string{
		"allow names the simulator, switch absent": `,"allow":[` + sim + `]`,
		"allow names the simulator, switch false":  `,"simulator":false,"allow":[` + sim + `]`,
		"another simulator id, switch absent":      `,"allow":[{"action_id":"sakura.simulator.other","version":1}]`,
		"simulator in a list with a D0 action":     `,"allow":[{"action_id":"agent.ping","version":1},` + sim + `]`,
	} {
		if l, err := Parse([]byte(doc(extra))); err == nil || !strings.Contains(err.Error(), "simulator") {
			t.Errorf("%s: accepted (%v, %+v)", name, err, l)
		}
	}
	l, err := Parse([]byte(doc(`,"simulator":true,"allow":[` + sim + `]`)))
	if err != nil || !l.Simulator || len(l.Allow) != 1 || l.Allow[0].ID != "sakura.simulator.echo" {
		t.Fatalf("opt-in: %v %+v", err, l)
	}
	// Absent or false: off, and the default allow-list has no simulator.
	for _, extra := range []string{``, `,"simulator":false`} {
		l, err := Parse([]byte(doc(extra)))
		if err != nil || l.Simulator {
			t.Fatalf("%q: %v %+v", extra, err, l)
		}
		if len(l.Allow) != 0 {
			t.Errorf("%q: an absent allow must allow nothing, got %+v", extra, l.Allow)
		}
		for _, a := range l.Allow {
			if strings.HasPrefix(a.ID, "sakura.simulator.") {
				t.Errorf("%q: the default allow-list contains %s", extra, a.ID)
			}
		}
	}
}
