package server

import (
	"regexp"
	"sort"
	"strings"
)

// Reported action capabilities (issue #97, docs/dev/capabilities.md).
//
// The Hello of an agent lists "action/<id>@<version>" (and "adapter/<id>@<version>") entries. The gateway keeps the action set of the
// latest accepted Hello per agent identity; planning refuses a target whose agent does not list an action of the task. Bounds
// (count, length, printable ASCII) are enforced in hello() before this function runs, so a hostile list is refused as an invalid
// Hello. What this function adds is the syntax of an action entry: an entry that does not match is IGNORED (it never reaches the
// database and so grants nothing), never an error: an agent of a later protocol minor may report kinds this hub does not know.
var actionCapabilityRE = regexp.MustCompile(`^action/([a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+)@([1-9][0-9]{0,8})$`)

// maxActionIDLen is the longest action id the task registry accepts.
const maxActionIDLen = 128

// ActionCapabilities returns the sorted, distinct "<id>@<version>" strings of the well-formed action entries of a Hello's capability
// list; everything else (adapter entries, unknown kinds, malformed or over-long action entries) is dropped. The result is never nil.
func ActionCapabilities(wire []string) []string {
	seen := make(map[string]struct{}, len(wire))
	out := make([]string, 0, len(wire))
	for _, c := range wire {
		if !strings.HasPrefix(c, "action/") {
			continue
		}
		m := actionCapabilityRE.FindStringSubmatch(c)
		if m == nil || len(m[1]) > maxActionIDLen {
			continue
		}
		k := m[1] + "@" + m[2]
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
