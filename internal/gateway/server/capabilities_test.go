package server

import (
	"fmt"
	"strings"
	"testing"
)

// TestActionCapabilities: the wire list becomes a sorted, distinct set of well-formed action entries; every other entry is dropped
// (never an error, never stored) and the result is never nil.
func TestActionCapabilities(t *testing.T) {
	t.Parallel()
	longOK := strings.Repeat("a", 64) + "." + strings.Repeat("b", 63)
	cases := []struct {
		name string
		in   []string
		want string
	}{
		{"nil", nil, ""},
		{"empty", []string{}, ""},
		{"sorted and deduplicated", []string{"action/linux.facts@1", "action/agent.ping@1", "action/linux.facts@1"}, "agent.ping@1,linux.facts@1"},
		{"adapters and unknown kinds are not actions", []string{"adapter/linux-common@1", "feature/x@1", "action/agent.version@2"}, "agent.version@2"},
		{"two versions of one action", []string{"action/linux.facts@2", "action/linux.facts@1"}, "linux.facts@1,linux.facts@2"},
		{"no version", []string{"action/linux.facts"}, ""},
		{"version zero", []string{"action/linux.facts@0"}, ""},
		{"leading zero version", []string{"action/linux.facts@01"}, ""},
		{"version too long", []string{"action/linux.facts@1234567890"}, ""},
		{"non numeric version", []string{"action/linux.facts@v1"}, ""},
		{"upper case id", []string{"action/Linux.facts@1"}, ""},
		{"id without a dot", []string{"action/facts@1"}, ""},
		{"empty id", []string{"action/@1"}, ""},
		{"path shaped", []string{"action/../etc.passwd@1", "action/a.b/c@1"}, ""},
		{"comma smuggling", []string{"action/a.b@1,action/c.d@1"}, ""},
		{"space", []string{"action/a.b @1"}, ""},
		{"newline", []string{"action/a.b@1\n"}, ""},
		{"NUL", []string{"action/a.b@1\x00"}, ""},
		{"quote and SQL", []string{"action/a.b'; DROP TABLE x;--@1"}, ""},
		{"id longer than the registry accepts", []string{"action/" + strings.Repeat("a", 64) + "." + strings.Repeat("b", 65) + "@1"}, ""},
		{"id at the limit", []string{"action/" + longOK + "@1"}, longOK + "@1"},
		{"good entries survive bad neighbours", []string{"action/bad", "action/a.b@1", "\x00"}, "a.b@1"},
	}
	for _, c := range cases {
		got := ActionCapabilities(c.in)
		if got == nil {
			t.Errorf("%s: nil result", c.name)
		}
		if strings.Join(got, ",") != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// TestActionCapabilitiesBounded: the largest list the Hello limit lets through keeps all its distinct entries and no more.
func TestActionCapabilitiesBounded(t *testing.T) {
	t.Parallel()
	in := make([]string, maxCapabilities)
	for i := range in {
		in[i] = fmt.Sprintf("action/a.b_%d@1", i)
	}
	// Digits are allowed after the first letter of a segment, so these are all well formed; a duplicate of each is dropped.
	got := ActionCapabilities(append(in, in...))
	if len(got) != maxCapabilities {
		t.Fatalf("got %d entries, want %d", len(got), maxCapabilities)
	}
}
