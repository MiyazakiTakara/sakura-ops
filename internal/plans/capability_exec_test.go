package plans

import "testing"

// TestCheckCapabilitiesExecutionRules (issue #106): the one rule that plan creation, run start, the worker and the gateway share.
func TestCheckCapabilitiesExecutionRules(t *testing.T) {
	t.Parallel()
	sim, real := []string{"sakura.simulator.echo@1"}, []string{"linux.facts@1"}
	for name, tc := range map[string]struct {
		refs []string
		h    HostFacts
		want string // "" = allowed
	}{
		"supported":                    {real, HostFacts{ID: "h", CapabilitiesReported: true, Capabilities: []string{"linux.facts@1"}}, ""},
		"dropped from the set":         {real, HostFacts{ID: "h", CapabilitiesReported: true, Capabilities: []string{"agent.ping@1"}}, CodeCapabilityMissing},
		"other version only":           {real, HostFacts{ID: "h", CapabilitiesReported: true, Capabilities: []string{"linux.facts@2"}}, CodeCapabilityMissing},
		"empty reported set":           {real, HostFacts{ID: "h", CapabilitiesReported: true, Capabilities: []string{}}, CodeCapabilityMissing},
		"never reported":               {real, HostFacts{ID: "h"}, CodeCapabilityUnknown},
		"never reported, lab":          {real, HostFacts{ID: "h", Env: EnvLab}, CodeCapabilityUnknown},
		"simulator, lab, never":        {sim, HostFacts{ID: "h", Env: EnvLab}, ""},
		"simulator, lab, reported out": {sim, HostFacts{ID: "h", Env: EnvLab, CapabilitiesReported: true, Capabilities: []string{}}, CodeCapabilityMissing},
		"simulator, prod, never":       {sim, HostFacts{ID: "h", Env: "prod"}, CodeCapabilityUnknown},
		"simulator, test env, never":   {sim, HostFacts{ID: "h", Env: "test"}, CodeCapabilityUnknown},
		"simulator, env unknown":       {sim, HostFacts{ID: "h"}, CodeCapabilityUnknown},
		"mixed, lab, never":            {append(append([]string{}, sim...), real...), HostFacts{ID: "h", Env: EnvLab}, CodeCapabilityUnknown},
	} {
		tc.h.Simulator = true // the rules with the simulator ON (issue #105); simulator_off_test.go has the OFF ones
		ref := CheckCapabilities(tc.refs, tc.h)
		got := ""
		if ref != nil {
			got = ref.Code
		}
		if got != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
		if ref != nil && (ref.HostID != "h" || ref.Action == "") {
			t.Errorf("%s: the refusal must name the host and the action: %+v", name, ref)
		}
	}
}
