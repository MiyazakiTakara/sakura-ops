package action

import (
	"context"
	"testing"

	"github.com/MiyazakiTakara/sakura-ops/internal/buildinfo"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

func fixedBuild(commit string, modified bool) func() buildinfo.Info {
	return func() buildinfo.Info { return buildinfo.Info{Version: "1.2.3", Commit: commit, Modified: modified} }
}

func TestPingReportsOnlyWhatTheAgentKnows(t *testing.T) {
	out, err := Options{Build: fixedBuild("abcdef012345", false)}.ping(context.Background(), nil, factsNow)
	if err != nil {
		t.Fatal(err)
	}
	if out["agent_version"] != "1.2.3" || out["status"] != "ok" || out["adapter_id"] != "agent-native" {
		t.Fatalf("%v", out)
	}
	for _, k := range []string{"latency_ms", "last_seen"} {
		if _, ok := out[k]; ok {
			t.Errorf("%s is invented by the agent: %v", k, out[k])
		}
	}
}

func TestVersionProtocolAndBuild(t *testing.T) {
	var p Protocol
	o := Options{Build: fixedBuild("abcdef012345", true), Protocol: &p}
	run := func() Outputs {
		out, err := o.version(context.Background(), nil, factsNow)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	// Unknown before any handshake: absent and explicit, never true by default.
	out := run()
	if _, ok := out["protocol_compatible"]; ok || out["status"] != "partial" || out["error_code"] != "protocol_unknown" {
		t.Fatalf("unknown: %v", out)
	}
	if out["build"] != "abcdef012345+modified" || out["agent_version"] != "1.2.3" {
		t.Fatalf("%v", out)
	}
	p.Set(true)
	out = run()
	if out["protocol_compatible"] != true || out["status"] != "ok" || out["error_code"] != "" {
		t.Fatalf("compatible: %v", out)
	}
	p.Set(false)
	if out = run(); out["protocol_compatible"] != false || out["status"] != "ok" {
		t.Fatalf("incompatible: %v", out)
	}
	p.Reset()
	if _, ok := run()["protocol_compatible"]; ok {
		t.Fatal("reset did not return to unknown")
	}
	var np *Protocol
	np.Set(true)
	np.Reset()
	if _, known := np.Compatible(); known {
		t.Fatal("nil protocol is known")
	}
	// A build without VCS information is explicit too.
	out, _ = Options{Build: fixedBuild("", false), Protocol: &p}.version(context.Background(), nil, factsNow)
	if _, ok := out["build"]; ok || out["error_code"] != "build_unknown" {
		t.Fatalf("%v", out)
	}
}

// Issue #105: Default() and DefaultWith without Simulator do not contain the simulator at all.
func TestSimulatorIsNotRegisteredByDefault(t *testing.T) {
	for name, r := range map[string]Registry{"Default": Default(), "DefaultWith zero": DefaultWith(Options{}), "DefaultWith false": DefaultWith(Options{Simulator: false})} {
		if _, ok := r.Lookup("sakura.simulator.echo", 1); ok || r.Len() != 6 {
			t.Errorf("%s registers the simulator (len %d)", name, r.Len())
		}
		for _, id := range []string{"agent.ping", "agent.version", "linux.facts"} {
			if _, ok := r.Lookup(id, 1); !ok {
				t.Errorf("%s lacks %s", name, id)
			}
		}
		if _, ok := r.Lookup("linux.resources", 2); !ok {
			t.Errorf("%s lacks linux.resources@2", name)
		}
		if _, ok := r.Lookup("linux.resources", 1); ok {
			t.Errorf("%s implements linux.resources@1, which is a design entry with another output set", name)
		}
	}
	if _, ok := DefaultWith(Options{Simulator: true}).Lookup("sakura.simulator.echo", 1); !ok {
		t.Error("the opt-in does not register the simulator")
	}
}

func TestDefaultRegistersExactlyTheShippedActions(t *testing.T) {
	r := DefaultWith(Options{Simulator: true}) // the simulator is opt-in (issue #105); Default() is checked below
	if r.Len() != 7 || Default().Len() != 6 {
		t.Fatalf("len = %d", r.Len())
	}
	for id, v := range map[string]int64{"sakura.simulator.echo": 1, "agent.ping": 1, "agent.version": 1, "linux.facts": 1, "linux.resources": 2, "linux.status": 1, "linux.updates.status": 1} {
		ent, ok := r.Lookup(id, v)
		if !ok || string(ent.Contract.Risk) != "D0" {
			t.Errorf("%s: %v %v", id, ok, ent.Contract.Risk)
		}
	}
	for _, id := range []string{"linux.reboot.status", "linux.reboot", "agent.upgrade", "linux.updates.security", "linux.services.status"} {
		if _, ok := r.Lookup(id, 1); ok {
			t.Errorf("%s must not be registered: it has no adapter yet", id)
		}
	}
	if _, ok := r.Lookup("linux.facts", 2); ok {
		t.Error("linux.facts@2 exists")
	}
	if e, _ := r.Lookup("linux.facts", 1); e.AdapterID != "linux-common" {
		t.Errorf("adapter %s", e.AdapterID)
	}
}

// The hub's availability table (task.Availability) and the agent's registry are two views of one fact: an action is runnable exactly when the
// agent implements some version of it (availability is by action id; a task that names a version the agent does not implement, such as
// linux.resources@1, is refused at planning by the capability check). A change to one without the other fails here.
func TestAcceptedActionsMatchTheAgentRegistry(t *testing.T) {
	r := Default()
	implemented := map[string]bool{}
	for _, c := range task.BuiltinContracts() {
		if _, ok := r.Lookup(c.ID, int64(c.Version)); ok {
			implemented[c.ID] = true
		}
	}
	for _, c := range task.BuiltinContracts() {
		runnable, _ := task.Availability([]string{c.ID})
		if runnable != implemented[c.ID] {
			t.Errorf("%s: hub says runnable=%v, agent implements=%v", c.ID, runnable, implemented[c.ID])
		}
	}
}
