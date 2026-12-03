package plans

import "sort"

// hostPlanLevel are the recheck reasons that are about the plan, not one host.
var hostPlanLevel = map[Reason]bool{
	ReasonIntegrity: true, ReasonCancelled: true, ReasonExpired: true, ReasonTaskRetired: true,
	ReasonTaskDigestMismatch: true, ReasonActionUnavailable: true, ReasonSimulatorDisabled: true,
}

// HostReasons returns the recheck reasons that stop a command for one host: plan-level ones and that host's own.
// A stale sibling host does not stop this one.
func HostReasons(res Result, host string) []string {
	set := map[Reason]bool{}
	for _, r := range res.Reasons {
		if hostPlanLevel[r] {
			set[r] = true
		}
	}
	found := false
	for _, t := range res.Targets {
		if t.HostID == host {
			found = true
			for _, r := range t.Reasons {
				set[r] = true
			}
		}
	}
	if !found {
		set[ReasonActorLostPermission] = true
	}
	out := make([]string, 0, len(set))
	for r := range set {
		out = append(out, string(r))
	}
	sort.Strings(out)
	return out
}
