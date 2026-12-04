package httpserver

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/agents"
	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/enrollment"
	"github.com/MiyazakiTakara/sakura-ops/internal/hosts"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
)

// registerEnrollments declares the administrator's enrollment routes (NEXT-023). Everything is session only (no token), needs
// enrollment.manage globally and, for a mutation, a fresh password confirmation. The agent-facing endpoints (claim, status,
// certificate) are NOT here: they live on the separate enrollment listener (internal/enrollhttp) and are not reachable through this
// handler, so a browser origin can never claim an invite and an agent can never approve one.
func (s *server) registerEnrollments(mux *http.ServeMux) {
	read := Needs(authz.EnrollmentManage).NeedsEnrollmentService()
	manage := read.WithReauth()
	s.route(mux, "/api/v1/enrollments",
		ep(http.MethodGet, read, s.listEnrollments),
		ep(http.MethodPost, manage, s.createEnrollment))
	// Static public values the wizard builds the host command from (NEXT-026); needs no service, only the permission.
	s.route(mux, "/api/v1/enrollment-config", ep(http.MethodGet, Needs(authz.EnrollmentManage), s.getEnrollmentConfig))
	s.route(mux, "/api/v1/enrollments/{enrollment_id}", ep(http.MethodGet, read, s.getEnrollment))
	s.route(mux, "/api/v1/enrollments/{enrollment_id}/revoke", ep(http.MethodPost, manage, s.revokeEnrollment))
	s.route(mux, "/api/v1/enrollments/{enrollment_id}/approve", ep(http.MethodPost, manage, s.approveEnrollment))
}

func toAPIEnrollment(e enrollment.Invite) apitypes.Enrollment {
	out := apitypes.Enrollment{Id: e.ID, HostId: e.HostID, State: apitypes.EnrollmentState(e.State), CreatedAt: e.CreatedAt, CreatedBy: e.CreatedBy,
		ExpiresAt: e.ExpiresAt, ClaimedAt: e.ClaimedAt, ApprovedAt: e.ApprovedAt, ActivatedAt: e.ActivatedAt, ClosedAt: e.ClosedAt, Mismatches: e.Mismatches}
	if e.ApprovedBy != "" {
		out.ApprovedBy = &e.ApprovedBy
	}
	if e.AgentID != "" {
		out.AgentId = &e.AgentID
	}
	if e.ClosedReason != "" {
		r := apitypes.EnrollmentClosedReason(e.ClosedReason)
		out.ClosedReason = &r
	}
	if a := e.Attempt; a != nil {
		at := &apitypes.EnrollmentAttempt{Id: a.ID, ExpiresAt: a.ExpiresAt}
		if a.SourceAddr != "" {
			at.SourceAddr = &a.SourceAddr
		}
		if a.Fingerprint != "" {
			at.KeyFingerprint = &a.Fingerprint
		}
		if a.CertSerial != "" {
			at.CertificateSerial = &a.CertSerial
		}
		out.Attempt = at
	}
	return out
}

func (s *server) writeEnrollmentError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, enrollment.ErrInvalidState):
		writeError(w, http.StatusConflict, "invalid_state", "Not allowed in the current state of the enrollment.")
	case errors.Is(err, enrollment.ErrInviteExists):
		writeError(w, http.StatusConflict, "invite_exists", "The host already has an open invite. Revoke it first.")
	case errors.Is(err, agents.ErrIdentityExists):
		writeError(w, http.StatusConflict, "identity_exists", "The host already has an active agent identity.")
	case errors.Is(err, hosts.ErrRetired):
		writeError(w, http.StatusConflict, "host_retired", "The host is retired and cannot change.")
	case errors.Is(err, hosts.ErrInvalidState):
		writeError(w, http.StatusConflict, "invalid_state", "Not allowed in the current host state.")
	case errors.Is(err, enrollment.ErrExpired):
		writeError(w, http.StatusConflict, "enrollment_expired", "The enrollment expired. Issue a new invite.")
	case errors.Is(err, enrollment.ErrRejected):
		writeError(w, http.StatusConflict, "enrollment_rejected", "The enrollment was rejected after repeated fingerprint mismatches. Issue a new invite.")
	case errors.Is(err, enrollment.ErrFingerprintMismatch):
		writeError(w, http.StatusUnprocessableEntity, "fingerprint_mismatch", "The fingerprint does not match the key that was claimed. Compare it with the one the host's console shows.")
	default:
		s.writeAdminError(w, err)
	}
}

func enrollmentParam(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("enrollment_id")
	if !isUUID(id) {
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
		return "", false
	}
	return id, true
}

func (s *server) createEnrollment(w http.ResponseWriter, r *http.Request, p *principal) {
	var req apitypes.CreateEnrollmentRequest
	if !readJSON(w, r, &req) {
		return
	}
	var ttl time.Duration
	if req.TtlSeconds != nil {
		if *req.TtlSeconds < 0 || *req.TtlSeconds > 1<<20 {
			s.writeEnrollmentError(w, &admin.ValidationError{Path: "ttl_seconds", Code: "ttl", Message: "must be between 60 and 3600 seconds"})
			return
		}
		ttl = time.Duration(*req.TtlSeconds) * time.Second
		if ttl == 0 {
			s.writeEnrollmentError(w, &admin.ValidationError{Path: "ttl_seconds", Code: "ttl", Message: "must be between 60 and 3600 seconds"})
			return
		}
	}
	if !isUUID(req.HostId) {
		s.writeEnrollmentError(w, &admin.ValidationError{Path: "host_id", Code: "host_id", Message: "must be a host id"})
		return
	}
	got, err := s.enrollments.Create(r.Context(), s.actor(r, p, w), req.HostId, ttl)
	if err != nil {
		s.writeEnrollmentError(w, err)
		return
	}
	w.Header().Set("Location", "/api/v1/enrollments/"+got.Invite.ID)
	writeJSON(w, http.StatusCreated, apitypes.EnrollmentCreated{Enrollment: toAPIEnrollment(got.Invite), Token: got.Token})
}

func (s *server) getEnrollment(w http.ResponseWriter, r *http.Request, p *principal) {
	id, ok := enrollmentParam(w, r)
	if !ok {
		return
	}
	inv, err := s.enrollments.Get(r.Context(), authz.Visible(p.subject(), authz.HostRead), id)
	if err != nil {
		if !errors.Is(err, admin.ErrNotFound) {
			s.log.Error("enrollment read failed", "err", store.Describe(err), "request_id", w.Header().Get("X-Request-ID"))
		}
		s.writeEnrollmentError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toAPIEnrollment(inv))
}

func (s *server) listEnrollments(w http.ResponseWriter, r *http.Request, p *principal) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Malformed query string.")
		return
	}
	limit := 50
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			writeError(w, http.StatusBadRequest, "bad_request", "limit must be between 1 and 200.")
			return
		}
		limit = n
	}
	var after admin.Cursor
	if v := q.Get("cursor"); v != "" {
		c, ok := decodeEnrollmentCursor(v)
		if !ok {
			writeError(w, http.StatusBadRequest, "bad_cursor", "Invalid cursor.")
			return
		}
		after = c
	}
	f := enrollment.Filter{HostID: q.Get("host_id")}
	if f.HostID != "" && !isUUID(f.HostID) {
		writeError(w, http.StatusBadRequest, "bad_request", "host_id must be a host id.")
		return
	}
	rows, err := s.enrollments.List(r.Context(), authz.Visible(p.subject(), authz.HostRead), f, after, limit+1)
	if err != nil {
		s.log.Error("enrollment list failed", "err", store.Describe(err), "request_id", w.Header().Get("X-Request-ID"))
		s.writeEnrollmentError(w, err)
		return
	}
	out := apitypes.EnrollmentPage{Items: []apitypes.Enrollment{}}
	for i, e := range rows {
		if i == limit {
			c := encodeEnrollmentCursor(rows[limit-1])
			out.NextCursor = &c
			break
		}
		out.Items = append(out.Items, toAPIEnrollment(e))
	}
	writeJSON(w, http.StatusOK, out)
}

func encodeEnrollmentCursor(e enrollment.Invite) string {
	return base64.RawURLEncoding.EncodeToString([]byte(e.CreatedAt.UTC().Format(time.RFC3339Nano) + "\x00" + e.ID))
}

func decodeEnrollmentCursor(v string) (admin.Cursor, bool) {
	if len(v) > 256 {
		return admin.Cursor{}, false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(v)
	if err != nil {
		return admin.Cursor{}, false
	}
	at, id, found := strings.Cut(string(raw), "\x00")
	if _, terr := time.Parse(time.RFC3339Nano, at); !found || terr != nil || !isUUID(id) {
		return admin.Cursor{}, false
	}
	return admin.Cursor{Norm: at, ID: id}, true
}

func (s *server) revokeEnrollment(w http.ResponseWriter, r *http.Request, p *principal) {
	id, ok := enrollmentParam(w, r)
	if !ok {
		return
	}
	var req apitypes.RevokeAgentRequest
	if !readJSON(w, r, &req) {
		return
	}
	inv, err := s.enrollments.Revoke(r.Context(), s.actor(r, p, w), id, string(req.Reason))
	if err != nil {
		s.writeEnrollmentError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toAPIEnrollment(inv))
}

func (s *server) approveEnrollment(w http.ResponseWriter, r *http.Request, p *principal) {
	id, ok := enrollmentParam(w, r)
	if !ok {
		return
	}
	var req apitypes.ApproveEnrollmentRequest
	if !readJSON(w, r, &req) {
		return
	}
	inv, err := s.enrollments.Approve(r.Context(), s.actor(r, p, w), id, req.Fingerprint)
	if err != nil {
		s.writeEnrollmentError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toAPIEnrollment(inv))
}

// getEnrollmentConfig answers with what the operator configured and nothing else: a value that is not configured is absent, never a
// default. The document was validated when the hub started (internal/enrollinfo), so every value is safe to show in a command line.
func (s *server) getEnrollmentConfig(w http.ResponseWriter, r *http.Request, p *principal) {
	i := s.enrollInfo
	out := apitypes.EnrollmentConfig{Missing: []apitypes.EnrollmentConfigMissing{}}
	str := func(v string) *string {
		if v == "" {
			return nil
		}
		return &v
	}
	out.ControllerUrl, out.ControllerCaSha256 = str(i.ControllerURL), str(i.ControllerCASHA)
	out.GatewayAddress, out.GatewayServerName, out.GatewayCaSha256 = str(i.GatewayAddress), str(i.GatewayServerName), str(i.GatewayCASHA)
	out.ReleaseKeyId, out.VerifierSha256, out.MinVersion = str(i.ReleaseKeyID), str(i.VerifierSHA), str(i.MinVersion)
	if len(i.TrustKeys) > 0 {
		keys := make([]apitypes.EnrollmentConfigTrustKey, 0, len(i.TrustKeys))
		for _, k := range i.TrustKeys {
			keys = append(keys, apitypes.EnrollmentConfigTrustKey{KeyId: k.KeyID, PublicKey: k.PublicKey})
		}
		out.TrustKeys = &keys
	}
	for _, m := range i.Missing() {
		out.Missing = append(out.Missing, apitypes.EnrollmentConfigMissing(m))
	}
	out.CommandReady = len(out.Missing) == 0
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}
