package httpserver

import (
	"errors"
	"net/http"

	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/apitoken"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
)

func toToken(m apitoken.Meta) apitypes.Token {
	t := apitypes.Token{Id: m.ID, Name: m.Name, CreatedAt: m.CreatedAt, ExpiresAt: m.ExpiresAt, Permissions: toPerms(m.Permissions)}
	if !m.LastUsedAt.IsZero() {
		v := m.LastUsedAt
		t.LastUsedAt = &v
	}
	if !m.RevokedAt.IsZero() {
		v := m.RevokedAt
		t.RevokedAt = &v
	}
	return t
}

func (s *server) writeTokenError(w http.ResponseWriter, err error) {
	var val *apitoken.ValidationError
	switch {
	case errors.As(err, &val):
		writeJSON(w, http.StatusUnprocessableEntity, apitypes.Error{Code: "invalid_request", Message: "The request is not valid.",
			RequestId:   w.Header().Get("X-Request-ID"),
			FieldErrors: &[]apitypes.FieldError{{Path: val.Path, Code: val.Code, Message: val.Message}}})
	case errors.Is(err, apitoken.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
	case errors.Is(err, apitoken.ErrLimit):
		writeError(w, http.StatusConflict, "token_limit", "Too many active tokens; revoke one first.")
	case errors.Is(err, apitoken.ErrStale):
		writeError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required.")
	default:
		s.log.Error("token operation failed", "err", store.Describe(err), "request_id", w.Header().Get("X-Request-ID"))
		writeError(w, http.StatusServiceUnavailable, "auth_unavailable", "The service is temporarily unavailable.")
	}
}

func (s *server) listTokens(w http.ResponseWriter, r *http.Request, p *principal) {
	rows, err := s.tokens.List(r.Context(), p.userID()) // the id comes from the session, never from the request
	if err != nil {
		s.writeTokenError(w, err)
		return
	}
	out := apitypes.TokenList{Items: []apitypes.Token{}}
	for _, m := range rows {
		out.Items = append(out.Items, toToken(m))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) createToken(w http.ResponseWriter, r *http.Request, p *principal) {
	var req apitypes.CreateTokenRequest
	if !readJSON(w, r, &req) {
		return
	}
	perms := make([]string, len(req.Permissions))
	for i, x := range req.Permissions {
		perms[i] = string(x)
	}
	tok, m, err := s.tokens.Create(r.Context(), p.subject(), apitoken.CreateInput{Name: req.Name, Permissions: perms,
		ExpiresDays: req.ExpiresInDays, ClientAddr: clientAddr(r), RequestID: w.Header().Get("X-Request-ID")})
	if err != nil {
		s.writeTokenError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, apitypes.TokenCreated{Token: tok, Metadata: toToken(m)})
}

func (s *server) revokeToken(w http.ResponseWriter, r *http.Request, p *principal) {
	if err := s.tokens.Revoke(r.Context(), p.userID(), r.PathValue("token_id"), clientAddr(r), w.Header().Get("X-Request-ID")); err != nil {
		s.writeTokenError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}
