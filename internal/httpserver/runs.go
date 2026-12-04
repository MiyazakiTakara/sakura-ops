package httpserver

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/plans"
	"github.com/MiyazakiTakara/sakura-ops/internal/runs"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
)

// registerRuns declares the run routes (NEXT-018a). Creating needs run.plan in some scope at the gate and on EVERY target inside the
// transaction; reads need host.read in some scope and then the plan's visibility. Session only: no route accepts a token.
func (s *server) registerRuns(mux *http.ServeMux) {
	create := Needs(authz.RunPlan).InAnyScope().NeedsRunService()
	list := Needs(authz.HostRead).InAnyScope().NeedsRunService()
	read := list.Hidden()
	s.route(mux, "/api/v1/plans/{plan_id}/runs", ep(http.MethodPost, create, s.createRun))
	s.route(mux, "/api/v1/runs", ep(http.MethodGet, list, s.listRuns))
	s.route(mux, "/api/v1/runs/{run_id}", ep(http.MethodGet, read, s.getRun))
	// Cancel: the gate needs host.read in some scope (like reading); run.cancel.own / run.cancel.any are decided per target in the store.
	s.route(mux, "/api/v1/runs/{run_id}/cancel", ep(http.MethodPost, read, s.cancelRun))
	s.registerRunBatch(mux)
}

func toAPIRun(r runs.Run) apitypes.Run {
	out := apitypes.Run{Id: r.ID, PlanId: r.PlanID, CreatedBy: r.CreatedBy, State: apitypes.RunState(r.State), CreatedAt: r.CreatedAt, StartedAt: r.StartedAt, FinishedAt: r.FinishedAt, CancelRequestedAt: r.CancelRequestedAt}
	if r.HostRuns != nil {
		hs := make([]apitypes.RunHost, 0, len(r.HostRuns))
		for _, h := range r.HostRuns {
			x := apitypes.RunHost{HostId: h.HostID, State: apitypes.HostRunState(h.State), CurrentStep: h.CurrentStep, StepCount: h.StepCount,
				StartedAt: h.StartedAt, FinishedAt: h.FinishedAt, Steps: make([]apitypes.RunStep, 0, len(h.Steps))}
			if h.Reason != "" {
				rs := h.Reason
				x.Reason = &rs
			}
			for _, st := range h.Steps {
				y := apitypes.RunStep{Index: st.Index, StepId: st.StepID, State: apitypes.StepRunState(st.State)}
				if st.Reason != "" {
					rs := st.Reason
					y.Reason = &rs
				}
				if st.Command != nil {
					y.Command = &apitypes.RunCommand{CommandId: st.Command.CommandID, Status: apitypes.CommandStatus(st.Command.Status), KeyId: st.Command.KeyID, ExpiresAt: st.Command.ExpiresAt}
					if st.Command.Reason != "" {
						cr := st.Command.Reason
						y.Command.Reason = &cr
					}
				}
				if st.Result != nil {
					y.Result = toAPIStepResult(st.Result)
				}
				x.Steps = append(x.Steps, y)
			}
			hs = append(hs, x)
		}
		out.HostRuns = &hs
	}
	return out
}

func toAPIStepResult(r *runs.StepResult) *apitypes.RunStepResult {
	out := &apitypes.RunStepResult{Outcome: r.Outcome, Effect: r.Effect, ReceivedAt: r.ReceivedAt, ObservedAt: r.ObservedAt, Outputs: map[string]interface{}{}}
	for k, v := range r.Outputs {
		out.Outputs[k] = v
	}
	if r.Code != "" {
		c := r.Code
		out.Code = &c
	}
	if r.Rejected != "" {
		c := r.Rejected
		out.Rejected = &c
	}
	if r.AckLatencyMs != nil {
		out.HubMeasured = &apitypes.RunStepHubMeasured{OfferToAckMs: r.AckLatencyMs}
	}
	return out
}

func (s *server) writeRunError(w http.ResponseWriter, err error) {
	var ref *runs.RefusedError
	var capRef *plans.RefusedError
	var stale *runs.StaleError
	rid := w.Header().Get("X-Request-ID")
	switch {
	case errors.As(err, &capRef) && capRef.Code == plans.CodeSimulatorDisabled:
		writeSimulatorDisabled(w, capRef)
	case errors.As(err, &capRef) && (capRef.Code == plans.CodeCapabilityMissing || capRef.Code == plans.CodeCapabilityUnknown):
		// Run start (issue #106): the same typed 424 as plan creation; nothing was stored.
		writeJSON(w, http.StatusFailedDependency, apitypes.PlanCapabilityRefusedError{Code: apitypes.PlanCapabilityRefusedErrorCode(capRef.Code), Message: capRef.Message,
			RequestId: rid, HostId: capRef.HostID, Action: capRef.Action})
	case errors.As(err, &ref):
		out := apitypes.RunRefusedError{Code: apitypes.RunRefusedErrorCode(ref.Code), Message: ref.Message, RequestId: rid}
		if ref.StepID != "" {
			st := ref.StepID
			out.StepId = &st
		}
		writeJSON(w, http.StatusUnprocessableEntity, out)
	case errors.As(err, &stale):
		rs := make([]apitypes.PlanReason, 0, len(stale.Result.Reasons))
		for _, x := range stale.Result.Reasons {
			rs = append(rs, apiPlanReason(x))
		}
		writeJSON(w, http.StatusConflict, apitypes.RunConflictError{Code: apitypes.PlanStale, Message: "The plan no longer passes its recheck.", RequestId: rid, Reasons: &rs})
	case errors.Is(err, runs.ErrIdempotencyConflict):
		writeJSON(w, http.StatusConflict, apitypes.RunConflictError{Code: apitypes.IdempotencyConflict, Message: "The Idempotency-Key was used for another request.", RequestId: rid})
	case errors.Is(err, runs.ErrPlanAlreadyRun):
		writeJSON(w, http.StatusConflict, apitypes.RunConflictError{Code: apitypes.PlanAlreadyRun, Message: "The plan already started a run.", RequestId: rid})
	case errors.Is(err, runs.ErrBadKey):
		writeError(w, http.StatusBadRequest, "idempotency_key_invalid", "Idempotency-Key must be 8 to 128 characters of A-Z a-z 0-9 . _ ~ : -.")
	case errors.Is(err, runs.ErrNotFound), errors.Is(err, plans.ErrNotFound), errors.Is(err, admin.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
	case errors.Is(err, runs.ErrBadCursor):
		writeError(w, http.StatusBadRequest, "bad_cursor", "Invalid cursor.")
	case errors.Is(err, plans.ErrIntegrity):
		s.log.Error("stored plan failed its integrity check", "request_id", rid)
		writeError(w, http.StatusServiceUnavailable, "integrity_error", "The stored plan failed its integrity check.")
	default:
		s.writeAdminError(w, err)
	}
}

func (s *server) createRun(w http.ResponseWriter, r *http.Request, p *principal) {
	id, ok := planParam(w, r)
	if !ok {
		return
	}
	keys := r.Header.Values("Idempotency-Key")
	if len(keys) != 1 {
		s.writeRunError(w, runs.ErrBadKey)
		return
	}
	// The request has no members: an empty body or {}.
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024))
	if err != nil || (len(strings.TrimSpace(string(raw))) != 0 && strings.TrimSpace(string(raw)) != "{}") {
		writeError(w, http.StatusBadRequest, "bad_request", "The body must be empty or {}.")
		return
	}
	run, created, err := s.runs.Create(r.Context(), s.actor(r, p, w), id, keys[0])
	if err != nil {
		if !errors.Is(err, runs.ErrBadKey) && !errors.Is(err, plans.ErrNotFound) {
			s.log.Debug("run creation refused", "err", store.Describe(err), "request_id", w.Header().Get("X-Request-ID"))
		}
		s.writeRunError(w, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
		w.Header().Set("Location", "/api/v1/runs/"+run.ID)
	}
	writeJSON(w, status, toAPIRun(run))
}

func (s *server) getRun(w http.ResponseWriter, r *http.Request, p *principal) {
	id := r.PathValue("run_id")
	if !isUUID(id) {
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
		return
	}
	run, err := s.runs.Get(r.Context(), p.subject(), id)
	if err != nil {
		if r.Context().Err() != nil {
			return // the client went away (navigation, closed tab): nothing to answer and nothing to log as a fault
		}
		if !errors.Is(err, runs.ErrNotFound) {
			s.log.Error("run read failed", "err", store.Describe(err), "request_id", w.Header().Get("X-Request-ID"))
		}
		s.writeRunError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toAPIRun(run))
}

func (s *server) listRuns(w http.ResponseWriter, r *http.Request, p *principal) {
	limit, after, ok := page(w, r)
	if !ok {
		return
	}
	if after.ID != "" {
		if _, err := strconv.ParseInt(after.Norm, 10, 64); err != nil {
			writeError(w, http.StatusBadRequest, "bad_cursor", "Invalid cursor.")
			return
		}
	}
	state := r.URL.Query().Get("state")
	if state != "" && !validRunState(state) {
		writeError(w, http.StatusBadRequest, "bad_request", "Unknown run state.")
		return
	}
	rows, err := s.runs.List(r.Context(), p.subject(), after, limit+1, state)
	if err != nil {
		s.writeRunError(w, err)
		return
	}
	out := apitypes.RunPage{Items: []apitypes.Run{}}
	for i, run := range rows {
		if i == limit {
			last := rows[limit-1]
			c := encodeCursor(admin.Cursor{Norm: strconv.FormatInt(last.CreatedAt.Unix(), 10), ID: last.ID})
			out.NextCursor = &c
			break
		}
		out.Items = append(out.Items, toAPIRun(run))
	}
	writeJSON(w, http.StatusOK, out)
}

// cancelRun records the cancel request of a run (202) or reports that nothing needs recording (200: finished or already requested).
func (s *server) cancelRun(w http.ResponseWriter, r *http.Request, p *principal) {
	id := r.PathValue("run_id")
	if !isUUID(id) {
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
		return
	}
	run, recorded, err := s.runs.Cancel(r.Context(), s.actor(r, p, w), id)
	if err != nil {
		if !errors.Is(err, runs.ErrNotFound) {
			s.log.Debug("run cancel refused", "err", store.Describe(err), "request_id", w.Header().Get("X-Request-ID"))
		}
		s.writeRunError(w, err)
		return
	}
	status := http.StatusOK
	if recorded {
		status = http.StatusAccepted
	}
	writeJSON(w, status, toAPIRun(run))
}

func validRunState(v string) bool {
	switch v {
	case runs.StateQueued, runs.StateRunning, runs.StateSucceeded, runs.StateFailed, runs.StatePartial, runs.StateCancelled:
		return true
	}
	return false
}
