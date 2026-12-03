package httpserver

import (
	"net/http"

	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/plans"
)

// apiPlanReason maps a recheck reason to the API vocabulary. The simulator switch (issue #105) is not a new member of the enum
// (the contract changes additively only): it is action_unavailable here, and PlanCheck.blocked_by says why.
func apiPlanReason(r plans.Reason) apitypes.PlanReason {
	if r == plans.ReasonSimulatorDisabled {
		return apitypes.PlanReasonActionUnavailable
	}
	return apitypes.PlanReason(r)
}

// writeSimulatorDisabled answers 423 with its own body (plan creation and run start), so that the 422 and 424 vocabularies stay as they were.
func writeSimulatorDisabled(w http.ResponseWriter, ref *plans.RefusedError) {
	out := apitypes.SimulatorDisabledError{Code: apitypes.SimulatorDisabledErrorCodeSimulatorDisabled, Message: ref.Message, RequestId: w.Header().Get("X-Request-ID")}
	if ref.HostID != "" {
		h := ref.HostID
		out.HostId = &h
	}
	if ref.Action != "" {
		a := ref.Action
		out.Action = &a
	}
	writeJSON(w, http.StatusLocked, out)
}

// planCheckBlockedBy is PlanCheck.blocked_by: set when any reason of the check is the simulator switch.
func planCheckBlockedBy(res plans.Result) *apitypes.PlanCheckBlockedBy {
	for _, r := range res.Reasons {
		if r == plans.ReasonSimulatorDisabled {
			b := apitypes.PlanCheckBlockedBySimulatorDisabled
			return &b
		}
	}
	return nil
}
