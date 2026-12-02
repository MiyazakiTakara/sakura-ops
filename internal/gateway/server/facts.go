package server

import (
	"encoding/json"
	"regexp"
	"time"
)

// FactsActionID is the action whose success updates a host's facts.
const FactsActionID = "linux.facts"

var (
	factOSID    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	factOSVer   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~-]{0,63}$`)
	factKernel  = regexp.MustCompile(`^[!-~]{1,128}$`)
	factBootID  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	factArchOK  = map[string]bool{"amd64": true, "arm64": true, "386": true, "arm": true, "ppc64le": true, "s390x": true, "riscv64": true}
	maxUptimeOK = int64(3153600000)
)

// factsFrom builds HostFacts from the outputs of a succeeded linux.facts result, or returns nil: the facts are recorded only from a
// COMPLETE result (status "ok", every one of the six facts present) whose values obey the same rules as the table's constraints. A
// partial or odd result is still stored as a result event, and shown as such; it is just not a host fact.
func factsFrom(outputs map[string]any, observed time.Time) *HostFacts {
	str := func(k string) (string, bool) { s, ok := outputs[k].(string); return s, ok }
	if st, _ := str("status"); st != "ok" || observed.IsZero() {
		return nil
	}
	f := &HostFacts{ObservedAt: observed}
	var ok [5]bool
	f.OSID, ok[0] = str("os_id")
	f.OSVersion, ok[1] = str("os_version")
	f.Kernel, ok[2] = str("kernel")
	f.Arch, ok[3] = str("arch")
	f.BootID, ok[4] = str("boot_id")
	for _, b := range ok {
		if !b {
			return nil
		}
	}
	n, isNum := outputs["uptime_seconds"].(json.Number)
	if !isNum {
		return nil
	}
	up, err := n.Int64()
	if err != nil || up < 0 || up > maxUptimeOK {
		return nil
	}
	f.UptimeSeconds = up
	if !factOSID.MatchString(f.OSID) || !factOSVer.MatchString(f.OSVersion) || !factKernel.MatchString(f.Kernel) ||
		!factArchOK[f.Arch] || !factBootID.MatchString(f.BootID) {
		return nil
	}
	return f
}
