package plans

import (
	"strings"
	"testing"

	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

func TestActionRefsOf(t *testing.T) {
	t.Parallel()
	got := ActionRefsOf([]task.Step{{Action: "linux.facts", Version: 1}, {Action: "agent.ping", Version: 1}, {Action: "linux.facts", Version: 1}, {Action: "linux.facts", Version: 2}})
	want := []string{"agent.ping@1", "linux.facts@1", "linux.facts@2"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// TestRefusalNamesTheActionAndHost: the stable machine code, the host and the action@version are all present, and the message is
// human text that does not echo anything but the action reference.
func TestRefusalNamesTheActionAndHost(t *testing.T) {
	t.Parallel()
	r := TaskRule{Slug: "linux-facts", Version: 1, Digest: "sha256:r", Actions: []string{"linux.facts"}, ActionRefs: []string{"linux.facts@1"}}
	pin := []PinnedTask{{Slug: "linux-facts", Version: 1, Digest: "sha256:r"}}
	for name, tc := range map[string]struct {
		h    HostFacts
		code string
	}{
		"missing": {HostFacts{ID: "h1", Env: "lab", State: "active", HasProfile: true, Pinned: pin, CapabilitiesReported: true, Capabilities: []string{}}, CodeCapabilityMissing},
		"unknown": {HostFacts{ID: "h1", Env: "lab", State: "active", HasProfile: true, Pinned: pin}, CodeCapabilityUnknown},
	} {
		ref := CheckTarget(r, tc.h)
		if ref == nil || ref.Code != tc.code || ref.HostID != "h1" || ref.Action != "linux.facts@1" || !strings.Contains(ref.Message, "linux.facts@1") {
			t.Errorf("%s: %+v", name, ref)
		}
	}
}
