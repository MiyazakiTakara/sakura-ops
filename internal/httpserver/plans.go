package httpserver

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/plans"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
)

// maxPlanBody bounds a plan request: up to 100 host ids plus bound inputs (a list of 64 strings of 1024 runes).
const maxPlanBody = 160 << 10

// registerPlans declares the plan routes (NEXT-015a). Creating needs run.plan in some scope at the gate and on
// EVERY target inside the transaction; every other route needs host.read in some scope at the gate, and the
// store applies the plan's visibility (every target readable now, creator or run.cancel.any). All plan routes
// are session only: a plan is the step before execution, and a token gets no plan access until the signer and
// run gates exist.
func (s *server) registerPlans(mux *http.ServeMux) {
	create := Needs(authz.RunPlan).InAnyScope().NeedsPlanService()
	list := Needs(authz.HostRead).InAnyScope().NeedsPlanService()
	read := list.Hidden()
	s.route(mux, "/api/v1/plans",
		ep(http.MethodGet, list, s.listPlans),
		ep(http.MethodPost, create, s.createPlan))
	s.route(mux, "/api/v1/plans/{plan_id}", ep(http.MethodGet, read, s.getPlan))
	s.route(mux, "/api/v1/plans/{plan_id}/check", ep(http.MethodGet, read, s.checkPlan))
	s.route(mux, "/api/v1/plans/{plan_id}/cancel", ep(http.MethodPost, read, s.cancelPlan))
}

func toAPIPlan(p plans.Plan) apitypes.Plan {
	out := apitypes.Plan{Id: p.ID, Status: apitypes.PlanStatus(p.Status), Risk: apitypes.TaskRisk(p.Risk), Inputs: map[string]any{}, InputsDigest: p.InputsDigest,
		CreatedBy: p.CreatedBy, CreatedAt: p.CreatedAt, ExpiresAt: p.ExpiresAt, Digest: p.Digest, CancelledAt: p.CancelledAt,
		Task:    apitypes.PlanTask{Id: p.TaskSlug, Version: p.TaskVersion, Digest: p.TaskDigest},
		Targets: make([]apitypes.PlanTarget, 0, len(p.Targets))}
	if p.CancelledBy != "" {
		by := p.CancelledBy
		out.CancelledBy = &by
	}
	for k, v := range p.Inputs {
		out.Inputs[k] = v
	}
	for _, t := range p.Targets {
		x := apitypes.PlanTarget{HostId: t.HostID, Env: apitypes.HostEnv(t.Env), State: t.State, PolicyRev: t.PolicyRev,
			MembershipDigest: t.MembershipDigest}
		if t.ProfileVersionID != "" {
			x.Profile = &apitypes.PlanProfileRef{VersionId: t.ProfileVersionID, Digest: t.ProfileDigest}
		}
		if t.Adapter != "" {
			a := t.Adapter
			x.Adapter = &a
		}
		out.Targets = append(out.Targets, x)
	}
	return out
}

func writePlan(w http.ResponseWriter, status int, p plans.Plan) {
	w.Header().Set("ETag", `"`+p.Digest+`"`)
	writeJSON(w, status, toAPIPlan(p))
}

func (s *server) writePlanError(w http.ResponseWriter, err error) {
	var ref *plans.RefusedError
	var inv *plans.InvalidInputsError
	switch {
	case errors.As(err, &ref) && ref.Code == plans.CodeSimulatorDisabled:
		writeSimulatorDisabled(w, ref)
	case errors.As(err, &ref) && (ref.Code == plans.CodeCapabilityMissing || ref.Code == plans.CodeCapabilityUnknown):
		// A separate status and body (424): widening the 422 vocabulary is a breaking change for the contract checks (issue #97).
		writeJSON(w, http.StatusFailedDependency, apitypes.PlanCapabilityRefusedError{Code: apitypes.PlanCapabilityRefusedErrorCode(ref.Code), Message: ref.Message,
			RequestId: w.Header().Get("X-Request-ID"), HostId: ref.HostID, Action: ref.Action})
	case errors.As(err, &ref):
		out := apitypes.PlanRefusedError{Code: apitypes.PlanRefusedErrorCode(ref.Code), Message: ref.Message, RequestId: w.Header().Get("X-Request-ID")}
		if ref.HostID != "" {
			h := ref.HostID
			out.HostId = &h
		}
		if ref.Action != "" {
			a := ref.Action
			out.Action = &a
		}
		writeJSON(w, http.StatusUnprocessableEntity, out)
	case errors.As(err, &inv):
		issues := toAPIIssues(inv.Issues)
		writeJSON(w, http.StatusUnprocessableEntity, apitypes.PlanRefusedError{Code: apitypes.PlanRefusedErrorCodeInvalidInputs, Message: "The inputs do not bind to the task.",
			RequestId: w.Header().Get("X-Request-ID"), Issues: &issues})
	case errors.Is(err, plans.ErrTaskNotFound):
		writeError(w, http.StatusNotFound, "task_not_found", "No such task version.")
	case errors.Is(err, plans.ErrTaskRetired):
		writeError(w, http.StatusConflict, "task_retired", "The task is retired and takes no new plan.")
	case errors.Is(err, plans.ErrTaskChanged):
		writeError(w, http.StatusConflict, "task_changed", "The task version changed while the plan was prepared. Try again.")
	case errors.Is(err, plans.ErrPlanLimit):
		writeError(w, http.StatusConflict, "plan_limit", "Too many ready plans. Cancel one or wait for it to expire.")
	case errors.Is(err, plans.ErrNotFound), errors.Is(err, admin.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
	case errors.Is(err, plans.ErrBadCursor):
		writeError(w, http.StatusBadRequest, "bad_cursor", "Invalid cursor.")
	case errors.Is(err, plans.ErrIntegrity):
		s.log.Error("stored plan failed its integrity check", "request_id", w.Header().Get("X-Request-ID"))
		writeError(w, http.StatusServiceUnavailable, "integrity_error", "The stored plan failed its integrity check.")
	default:
		s.writeAdminError(w, err)
	}
}

func planParam(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("plan_id")
	if !isUUID(id) {
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
		return "", false
	}
	return id, true
}

func (s *server) createPlan(w http.ResponseWriter, r *http.Request, p *principal) {
	var req apitypes.CreatePlanRequest
	if !readJSONLimit(w, r, &req, maxPlanBody) {
		return
	}
	cr := plans.CreateRequest{TaskSlug: req.TaskSlug, TaskVersion: req.TaskVersion, HostIDs: req.Targets.HostIds}
	if req.Inputs != nil {
		cr.Inputs = *req.Inputs
	}
	if req.TtlSeconds != nil {
		if *req.TtlSeconds < 60 || *req.TtlSeconds > 86400 {
			s.writePlanError(w, &plans.RefusedError{Code: plans.CodeInvalidTTL, Message: "The time to live must be between 1 minute and 24 hours."})
			return
		}
		cr.TTL = time.Duration(*req.TtlSeconds) * time.Second
	}
	pl, err := s.plans.Create(r.Context(), s.actor(r, p, w), cr)
	if err != nil {
		s.writePlanError(w, err)
		return
	}
	w.Header().Set("Location", "/api/v1/plans/"+pl.ID)
	writePlan(w, http.StatusCreated, pl)
}

func (s *server) getPlan(w http.ResponseWriter, r *http.Request, p *principal) {
	id, ok := planParam(w, r)
	if !ok {
		return
	}
	pl, err := s.plans.Get(r.Context(), p.subject(), id)
	if err != nil {
		if !errors.Is(err, plans.ErrNotFound) {
			s.log.Error("plan read failed", "err", store.Describe(err), "request_id", w.Header().Get("X-Request-ID"))
		}
		s.writePlanError(w, err)
		return
	}
	writePlan(w, http.StatusOK, pl)
}

func (s *server) listPlans(w http.ResponseWriter, r *http.Request, p *principal) {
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
	rows, err := s.plans.List(r.Context(), p.subject(), after, limit+1)
	if err != nil {
		s.writePlanError(w, err)
		return
	}
	out := apitypes.PlanPage{Items: []apitypes.Plan{}}
	for i, pl := range rows {
		if i == limit {
			last := rows[limit-1]
			c := encodeCursor(admin.Cursor{Norm: strconv.FormatInt(last.CreatedAt.Unix(), 10), ID: last.ID})
			out.NextCursor = &c
			break
		}
		out.Items = append(out.Items, toAPIPlan(pl))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) checkPlan(w http.ResponseWriter, r *http.Request, p *principal) {
	id, ok := planParam(w, r)
	if !ok {
		return
	}
	res, err := s.plans.Check(r.Context(), p.subject(), id)
	if err != nil {
		s.writePlanError(w, err)
		return
	}
	out := apitypes.PlanCheck{PlanId: res.PlanID, PlanDigest: res.PlanDigest, CheckedAt: res.CheckedAt, Ok: res.OK,
		Reasons: make([]apitypes.PlanReason, 0, len(res.Reasons)), Targets: make([]apitypes.PlanCheckTarget, 0, len(res.Targets))}
	out.BlockedBy = planCheckBlockedBy(res)
	if res.Reason != "" {
		rs := apiPlanReason(res.Reason)
		out.Reason = &rs
	}
	for _, x := range res.Reasons {
		out.Reasons = append(out.Reasons, apiPlanReason(x))
	}
	for _, t := range res.Targets {
		ct := apitypes.PlanCheckTarget{HostId: t.HostID, Ok: t.OK(), Reasons: make([]apitypes.PlanReason, 0, len(t.Reasons))}
		for _, x := range t.Reasons {
			ct.Reasons = append(ct.Reasons, apiPlanReason(x))
		}
		out.Targets = append(out.Targets, ct)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) cancelPlan(w http.ResponseWriter, r *http.Request, p *principal) {
	id, ok := planParam(w, r)
	if !ok {
		return
	}
	pl, err := s.plans.Cancel(r.Context(), s.actor(r, p, w), id)
	if err != nil {
		s.writePlanError(w, err)
		return
	}
	writePlan(w, http.StatusOK, pl)
}
