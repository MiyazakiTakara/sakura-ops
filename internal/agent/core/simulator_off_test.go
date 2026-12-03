package core

import (
	"os"
	"strings"
	"testing"

	"github.com/MiyazakiTakara/sakura-ops/internal/agent/action"
)

// Issue #105: an agent whose registry has no simulator (the default) refuses a correctly signed simulator command and does not report
// the adapter in its capabilities (the Hello carries Capabilities()).
func TestSimulatorOffRefusesAndDoesNotReport(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		c.Actions = action.Default() // production registry: no simulator
		c.Allow = []AllowedAction{{"agent.ping", 1}, {"agent.version", 1}, {"linux.facts", 1}}
	})
	caps := f.core.Capabilities()
	if len(caps) != 3 {
		t.Fatalf("capabilities %+v, want the three D0 actions", caps)
	}
	for _, c := range caps {
		if c.ActionID == echoID || c.AdapterID == "simulator" {
			t.Fatalf("the simulator is reported with it off: %+v", c)
		}
	}
	a, _, _ := f.offer(nil) // a valid, signed sakura.simulator.echo@1 command
	if a.Status != AckRejected || a.Code != CodeActionUnsupport {
		t.Fatalf("simulator command with the simulator off: %+v", a)
	}
	if f.cnt.runs.Load() != 0 {
		t.Fatal("something ran")
	}
}

// Even a local allow-list entry cannot revive it: the core refuses to open with an allow-listed action it does not implement.
func TestSimulatorOffAllowListEntryDoesNotRegister(t *testing.T) {
	f := newFixture(t, nil)
	cfg := f.cfg
	cfg.Actions = action.Default()
	cfg.Allow = []AllowedAction{{echoID, 1}}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	c, err := Open(dir, cfg)
	if err == nil {
		c.Close()
		t.Fatal("a core opened with the simulator allow-listed but not registered")
	}
	if !strings.Contains(err.Error(), "not implemented") {
		t.Fatalf("refused for another reason: %v", err)
	}
}
