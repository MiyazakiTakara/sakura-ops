package httpserver

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/audit"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
)

// registerAudit declares the audit history routes (NEXT-019). Both need `rbac.manage` globally, i.e. a global
// administrator, and a session: no scoped token reaches the history, and a group-scoped reader never does (the history
// names users and addresses; per-host scoping for group readers is a documented non-goal, docs/dev/audit.md).
func (s *server) registerAudit(mux *http.ServeMux) {
	req := Needs(authz.RBACManage).NeedsAuditService()
	s.route(mux, "/api/v1/audit", ep(http.MethodGet, req, s.listAudit))
	s.route(mux, "/api/v1/audit/denied", ep(http.MethodGet, req, s.listAuditDenied))
}

func parseTimeParam(q url.Values, name string) (time.Time, bool) {
	v := q.Get(name)
	if v == "" {
		return time.Time{}, true
	}
	t, err := time.Parse(time.RFC3339, v)
	return t.UTC(), err == nil
}

func (s *server) auditQuery(w http.ResponseWriter, r *http.Request) (url.Values, int, bool) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Malformed query string.")
		return nil, 0, false
	}
	limit := 0
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > audit.MaxLimit {
			writeError(w, http.StatusBadRequest, "bad_request", "limit must be between 1 and 200.")
			return nil, 0, false
		}
		limit = n
	}
	return q, limit, true
}

func (s *server) writeAuditError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, audit.ErrBadCursor):
		writeError(w, http.StatusBadRequest, "bad_cursor", "Invalid cursor.")
	case errors.Is(err, audit.ErrBadQuery):
		writeError(w, http.StatusBadRequest, "bad_request", "A filter is not valid.")
	default:
		s.log.Error("audit read failed", "err", store.Describe(err), "request_id", w.Header().Get("X-Request-ID"))
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "The service is temporarily unavailable.")
	}
}

func apiActor(a *audit.Actor) *apitypes.AuditActor {
	if a == nil {
		return nil
	}
	out := &apitypes.AuditActor{Id: a.ID}
	if a.Username != "" {
		u := a.Username
		out.Username = &u
	}
	return out
}

func (s *server) listAudit(w http.ResponseWriter, r *http.Request, _ *principal) {
	q, limit, ok := s.auditQuery(w, r)
	if !ok {
		return
	}
	since, ok1 := parseTimeParam(q, "since")
	until, ok2 := parseTimeParam(q, "until")
	if !ok1 || !ok2 {
		writeError(w, http.StatusBadRequest, "bad_request", "since and until must be RFC 3339 timestamps.")
		return
	}
	page, err := s.audit.List(r.Context(), audit.Query{ActionPrefix: q.Get("action"), Result: q.Get("result"), ActorID: q.Get("actor_id"),
		TargetID: q.Get("target_user_id"), HostID: q.Get("host_id"), Since: since, Until: until, Limit: limit, Cursor: q.Get("cursor")})
	if err != nil {
		s.writeAuditError(w, err)
		return
	}
	out := apitypes.AuditPage{Items: make([]apitypes.AuditEvent, 0, len(page.Items))}
	for _, e := range page.Items {
		out.Items = append(out.Items, apitypes.AuditEvent{Seq: e.Seq, OccurredAt: e.OccurredAt, Action: e.Action, Result: apitypes.AuditEventResult(e.Result),
			Code: e.Code, Actor: apiActor(e.Actor), TargetUser: apiActor(e.Target), ClientNet: e.ClientNet, RequestId: e.RequestID, Details: e.Details})
	}
	if page.NextCursor != "" {
		n := page.NextCursor
		out.NextCursor = &n
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) listAuditDenied(w http.ResponseWriter, r *http.Request, _ *principal) {
	q, limit, ok := s.auditQuery(w, r)
	if !ok {
		return
	}
	since, ok1 := parseTimeParam(q, "since")
	until, ok2 := parseTimeParam(q, "until")
	if !ok1 || !ok2 {
		writeError(w, http.StatusBadRequest, "bad_request", "since and until must be RFC 3339 timestamps.")
		return
	}
	page, err := s.audit.ListDenied(r.Context(), audit.BucketQuery{ActorID: q.Get("actor_id"), Since: since, Until: until, Limit: limit, Cursor: q.Get("cursor")})
	if err != nil {
		s.writeAuditError(w, err)
		return
	}
	out := apitypes.AuditDeniedPage{Items: make([]apitypes.AuditDeniedBucket, 0, len(page.Items))}
	for _, b := range page.Items {
		out.Items = append(out.Items, apitypes.AuditDeniedBucket{Id: b.ID, Kind: apitypes.AuditDeniedBucketKind(b.Kind), BucketStart: b.BucketStart,
			Actor: apiActor(b.Actor), ClientNet: b.ClientNet, Action: b.Action, RouteKey: b.RouteKey, Method: b.Method, Code: b.Code,
			Count: b.Count, FirstAt: b.FirstAt, LastAt: b.LastAt, RequestId: b.RequestID})
	}
	if page.NextCursor != "" {
		n := page.NextCursor
		out.NextCursor = &n
	}
	writeJSON(w, http.StatusOK, out)
}
