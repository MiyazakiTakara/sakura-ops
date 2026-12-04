package core

import (
	"context"
	"testing"
	"testing/fstest"

	"github.com/MiyazakiTakara/sakura-ops/internal/agent/action"
	"github.com/MiyazakiTakara/sakura-ops/internal/signing"
)

func adaptersFixture(t *testing.T, allow ...string) *fixture {
	t.Helper()
	fsys := fstest.MapFS{
		"etc/os-release":                 {Data: []byte("ID=ubuntu\nVERSION_ID=\"24.04\"\n")},
		"proc/uptime":                    {Data: []byte("120.50 300.00\n")},
		"proc/sys/kernel/random/boot_id": {Data: []byte("0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d\n")},
	}
	var p action.Protocol
	p.Set(true)
	reg := action.DefaultWith(action.Options{
		Sources: action.Sources{FS: fsys, Uname: func() (action.Utsname, error) {
			return action.Utsname{Release: "6.8.0-45-generic", Machine: "x86_64"}, nil
		}},
		Protocol: &p,
	})
	var a []AllowedAction
	for _, id := range allow {
		a = append(a, AllowedAction{id, 1})
	}
	return newFixture(t, func(c *Config) { c.Actions = reg; c.Allow = a })
}

func adapterCmd(id, adapter string) func(*signing.Command) {
	return func(c *signing.Command) {
		c.ActionID = id
		c.Params = map[string]any{}
		c.AdapterID, c.AdapterVersion = sp(adapter), sp("1")
	}
}

func TestRealAdaptersThroughTheVerifiedPath(t *testing.T) {
	f := adaptersFixture(t, "agent.ping", "agent.version", "linux.facts")
	for _, c := range []struct {
		id, adapter, key string
		want             any
	}{
		{"agent.ping", "agent-native", "agent_version", "dev"},
		{"agent.version", "agent-native", "protocol_compatible", true},
		{"linux.facts", "linux-common", "os_id", "ubuntu"},
	} {
		a, _, _ := f.offer(adapterCmd(c.id, c.adapter))
		if a.Status != AckAccepted {
			t.Fatalf("%s: %v", c.id, a)
		}
		f.core.Wait(a.CommandID)
		st, res, _ := f.core.Status(a.CommandID)
		if st != StateSucceeded || res.Effect != EffectNone || res.Outputs[c.key] != c.want || res.Outputs["adapter_id"] != c.adapter {
			t.Fatalf("%s: %s %+v", c.id, st, res)
		}
		if err := f.core.AckResult(a.CommandID, 2); err != nil {
			t.Fatal(err)
		}
	}
}

// The local policy is independent of the hub: a registered adapter that the agent's allow-list does not name is refused, and an adapter id
// other than the local one is refused too.
func TestRealAdaptersLocalPolicy(t *testing.T) {
	f := adaptersFixture(t, "agent.ping")
	if a, _, _ := f.offer(adapterCmd("linux.facts", "linux-common")); a.Status != AckRejected || a.Code != CodeActionNotAllow {
		t.Fatalf("facts not allowed: %v", a)
	}
	if a, _, _ := f.offer(adapterCmd("agent.ping", "linux-common")); a.Status != AckRejected || a.Code != CodeAdapterUnsup {
		t.Fatalf("wrong adapter: %v", a)
	}
	if a, _, _ := f.offer(func(c *signing.Command) {
		adapterCmd("agent.ping", "agent-native")(c)
		c.Params = map[string]any{"x": "y"}
	}); a.Status != AckRejected || a.Code != CodeInvalidParams {
		t.Fatalf("params: %v", a)
	}
	if a, _, _ := f.offer(func(c *signing.Command) { adapterCmd("agent.ping", "agent-native")(c); c.TimeoutSeconds = 31 }); a.Status != AckRejected || a.Code != CodeTimeoutTooLong {
		t.Fatalf("timeout above the contract's 30 s: %v", a)
	}
	// Actions without an adapter in this release are unsupported even when named in the signed command.
	if a, _, _ := f.offer(func(c *signing.Command) { c.ActionID = "linux.reboot.status"; c.Params = map[string]any{} }); a.Status != AckRejected || a.Code != CodeActionUnsupport {
		t.Fatalf("no adapter: %v", a)
	}
	caps := f.core.Capabilities()
	if len(caps) != 1 || caps[0].ActionID != "agent.ping" || caps[0].AdapterID != "agent-native" {
		t.Fatalf("capabilities %+v", caps)
	}
	_ = context.Background
}
