package httpserver

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/passwd"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
)

// registerAPI is the only place that registers /api/v1 routes. Each one declares its
// authorisation (see Requirement); route() refuses an undeclared route.
func (s *server) registerAPI(mux *http.ServeMux) {
	s.route(mux, "/api/v1/auth/login", ep(http.MethodPost, Public(), s.login))
	s.route(mux, "/api/v1/auth/logout", ep(http.MethodPost, Self().PendingPasswordChangeOK(), s.logout))
	s.route(mux, "/api/v1/auth/session", ep(http.MethodGet, Self().PendingPasswordChangeOK(), s.session))
	s.route(mux, "/api/v1/auth/reauth", ep(http.MethodPost, Self(), s.reauth))
	s.route(mux, "/api/v1/auth/password", ep(http.MethodPost, Self().PendingPasswordChangeOK(), s.changePassword))

	rbac := Needs(authz.RBACManage)
	s.route(mux, "/api/v1/users",
		ep(http.MethodGet, rbac, s.listUsers),
		ep(http.MethodPost, rbac.WithReauth(), s.createUser))
	s.route(mux, "/api/v1/users/{user_id}", ep(http.MethodPatch, rbac.WithReauth(), s.updateUser))
	s.route(mux, "/api/v1/users/{user_id}/password", ep(http.MethodPost, rbac.WithReauth(), s.resetUserPassword))
	s.route(mux, "/api/v1/users/{user_id}/unlock", ep(http.MethodPost, rbac.WithReauth(), s.unlockUser))
	s.route(mux, "/api/v1/users/{user_id}/grants",
		ep(http.MethodGet, rbac, s.listGrants),
		ep(http.MethodPost, rbac.WithReauth(), s.grantRole))
	s.route(mux, "/api/v1/users/{user_id}/grants/{grant_id}", ep(http.MethodDelete, rbac.WithReauth(), s.revokeGrant))

	s.route(mux, "/api/v1/groups",
		ep(http.MethodGet, Needs(authz.HostRead).InAnyScope().WithToken(), s.listGroups),
		ep(http.MethodPost, rbac.WithReauth(), s.createGroup))
	s.route(mux, "/api/v1/groups/{group_id}", ep(http.MethodGet, Needs(authz.HostRead).InGroupParam("group_id").Hidden().WithToken(), s.getGroup))

	s.registerHosts(mux)
	s.registerTasks(mux)
	s.registerProfiles(mux)
	s.registerAudit(mux)
	s.registerPlans(mux)
	s.registerRuns(mux)
	s.registerRunEvents(mux)
	s.registerAgents(mux)
	s.registerEnrollments(mux)

	s.route(mux, "/api/v1/settings",
		ep(http.MethodGet, Needs(authz.HostRead).InAnyScope().NeedsSettingsService(), s.getSettings),
		ep(http.MethodPatch, Needs(authz.RBACManage).WithReauth().NeedsSettingsService(), s.patchSettings))
	s.route(mux, "/api/v1/status", ep(http.MethodGet, Self(), s.getStatus))

	tok := Self().NeedsTokenService()
	s.route(mux, "/api/v1/tokens",
		ep(http.MethodGet, tok, s.listTokens),
		ep(http.MethodPost, tok.WithReauth(), s.createToken))
	s.route(mux, "/api/v1/tokens/{token_id}", ep(http.MethodDelete, tok, s.revokeToken))
}

func toAuthUser(sess auth.Session) apitypes.AuthUser {
	sub := sess.Subject()
	u := apitypes.AuthUser{Id: sess.UserID, Username: sess.Username, IsAdmin: authz.IsGlobalAdmin(sub), MustChangePassword: sess.MustChange,
		Grants: make([]apitypes.RoleGrant, 0, len(sess.Grants))}
	for _, g := range sess.Grants {
		u.Grants = append(u.Grants, toRoleGrant(g.ID, g.Role, g.Effect, g.GroupID))
	}
	eff := authz.EffectivePermissions(sub)
	u.Permissions = apitypes.EffectivePermissions{Global: toPerms(eff.Global), Groups: []apitypes.GroupPermissions{}}
	ids := make([]string, 0, len(eff.Groups))
	for id := range eff.Groups {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		u.Permissions.Groups = append(u.Permissions.Groups, apitypes.GroupPermissions{GroupId: id, Permissions: toPerms(eff.Groups[id])})
	}
	return u
}

func toPerms(ps []authz.Permission) []apitypes.Permission {
	out := make([]apitypes.Permission, 0, len(ps))
	for _, p := range ps {
		out = append(out, apitypes.Permission(p))
	}
	return out
}

func toRoleGrant(id string, role authz.Role, effect authz.Effect, groupID string) apitypes.RoleGrant {
	sc := apitypes.Scope{Type: apitypes.ScopeTypeGlobal}
	if groupID != "" {
		g := groupID
		sc = apitypes.Scope{Type: apitypes.ScopeTypeGroup, GroupId: &g}
	}
	return apitypes.RoleGrant{Id: id, Role: apitypes.Role(role), Effect: apitypes.Effect(effect), Scope: sc}
}

func (s *server) actor(r *http.Request, p *principal, w http.ResponseWriter) admin.Actor {
	return admin.Actor{UserID: p.sess.UserID, SessionID: p.sess.ID, Revision: p.sess.Revision,
		ClientAddr: clientAddr(r), RequestID: w.Header().Get("X-Request-ID")}
}

// writeAdminError maps the administration errors to HTTP. Anything unknown is a 503
// that names no internals.
func (s *server) writeAdminError(w http.ResponseWriter, err error) {
	var den *admin.DeniedError
	var val *admin.ValidationError
	switch {
	case errors.As(err, &den):
		if den.Decision.Code == authz.CodeStaleRevision || den.Decision.Code == authz.CodeSubjectInvalid {
			writeError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required.")
			return
		}
		writeError(w, http.StatusForbidden, "forbidden", "Not permitted.")
	case errors.Is(err, admin.ErrReauthRequired):
		writeError(w, http.StatusForbidden, "reauth_required", "Confirm your password to continue.")
	case errors.As(err, &val):
		writeJSON(w, http.StatusUnprocessableEntity, apitypes.Error{Code: "invalid_request", Message: "The request is not valid.",
			RequestId:   w.Header().Get("X-Request-ID"),
			FieldErrors: &[]apitypes.FieldError{{Path: val.Path, Code: val.Code, Message: val.Message}}})
	case errors.Is(err, admin.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
	case errors.Is(err, admin.ErrGroupNotFound):
		writeJSON(w, http.StatusUnprocessableEntity, apitypes.Error{Code: "invalid_request", Message: "The request is not valid.",
			RequestId:   w.Header().Get("X-Request-ID"),
			FieldErrors: &[]apitypes.FieldError{{Path: "scope.group_id", Code: "unknown_group", Message: "No such group."}}})
	case errors.Is(err, admin.ErrLastAdmin):
		writeError(w, http.StatusConflict, "last_admin", "This would leave no enabled global administrator.")
	case errors.Is(err, admin.ErrUsernameTaken):
		writeError(w, http.StatusConflict, "username_taken", "Username already taken.")
	case errors.Is(err, admin.ErrGroupExists):
		writeError(w, http.StatusConflict, "group_exists", "Group name already taken.")
	case errors.Is(err, admin.ErrGrantExists):
		writeError(w, http.StatusConflict, "grant_exists", "An identical grant already exists.")
	case errors.Is(err, passwd.ErrBusy):
		w.Header().Set("Retry-After", "2")
		writeError(w, http.StatusServiceUnavailable, "busy", "Busy. Try again shortly.")
	default:
		s.log.Error("administration failed", "err", store.Describe(err), "request_id", w.Header().Get("X-Request-ID"))
		writeError(w, http.StatusServiceUnavailable, "auth_unavailable", "The service is temporarily unavailable.")
	}
}

func toUser(u admin.User) apitypes.User {
	return apitypes.User{Id: u.ID, Username: u.Username, Disabled: u.Disabled, MustChangePassword: u.MustChange, Revision: u.Revision, CreatedAt: u.CreatedAt}
}

func toHostGroup(g admin.Group) apitypes.HostGroup {
	return apitypes.HostGroup{Id: g.ID, Name: g.Name, Revision: g.Revision, CreatedAt: g.CreatedAt}
}

// page reads limit and cursor. A bad value is a 400 written here.
func page(w http.ResponseWriter, r *http.Request) (limit int, after admin.Cursor, ok bool) {
	limit = 50
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Malformed query string.")
		return 0, after, false
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			writeError(w, http.StatusBadRequest, "bad_request", "limit must be between 1 and 200.")
			return 0, after, false
		}
		limit = n
	}
	if v := q.Get("cursor"); v != "" {
		c, ok := decodeCursor(v)
		if !ok {
			writeError(w, http.StatusBadRequest, "bad_cursor", "Invalid cursor.")
			return 0, after, false
		}
		after = c
	}
	return limit, after, true
}

func encodeCursor(c admin.Cursor) string {
	return base64.RawURLEncoding.EncodeToString([]byte(c.Norm + "\x00" + c.ID))
}

func decodeCursor(v string) (admin.Cursor, bool) {
	if len(v) > 256 {
		return admin.Cursor{}, false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(v)
	if err != nil {
		return admin.Cursor{}, false
	}
	norm, id, found := strings.Cut(string(raw), "\x00")
	if !found || id == "" || !isUUID(id) {
		return admin.Cursor{}, false
	}
	if _, ok := admin.NormalizeName(norm); !ok || norm != strings.ToLower(norm) {
		return admin.Cursor{}, false
	}
	return admin.Cursor{Norm: norm, ID: id}, true
}

func (s *server) listUsers(w http.ResponseWriter, r *http.Request, p *principal) {
	limit, after, ok := page(w, r)
	if !ok {
		return
	}
	rows, err := s.admin.ListUsers(r.Context(), after, limit+1)
	if err != nil {
		s.writeAdminError(w, err)
		return
	}
	out := apitypes.UserPage{Items: []apitypes.User{}}
	for i, u := range rows {
		if i == limit {
			c := encodeCursor(admin.Cursor{Norm: strings.ToLower(rows[limit-1].Username), ID: rows[limit-1].ID})
			out.NextCursor = &c
			break
		}
		out.Items = append(out.Items, toUser(u))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) createUser(w http.ResponseWriter, r *http.Request, p *principal) {
	var req apitypes.CreateUserRequest
	if !readJSON(w, r, &req) {
		return
	}
	u, err := s.admin.CreateUser(r.Context(), s.actor(r, p, w), req.Username, req.Password,
		req.MustChangePassword != nil && *req.MustChangePassword)
	if err != nil {
		s.writeAdminError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, toUser(u))
}

func (s *server) updateUser(w http.ResponseWriter, r *http.Request, p *principal) {
	var req apitypes.PatchUserRequest
	if !readJSON(w, r, &req) {
		return
	}
	u, err := s.admin.SetDisabled(r.Context(), s.actor(r, p, w), r.PathValue("user_id"), req.Disabled)
	if err != nil {
		s.writeAdminError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toUser(u))
}

func (s *server) resetUserPassword(w http.ResponseWriter, r *http.Request, p *principal) {
	var req apitypes.ResetPasswordRequest
	if !readJSON(w, r, &req) {
		return
	}
	mustChange := req.MustChangePassword == nil || *req.MustChangePassword // temporary by default
	u, err := s.admin.ResetPassword(r.Context(), s.actor(r, p, w), r.PathValue("user_id"), req.NewPassword, mustChange)
	if err != nil {
		s.writeAdminError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, toUser(u))
}

func (s *server) unlockUser(w http.ResponseWriter, r *http.Request, p *principal) {
	if err := s.admin.Unlock(r.Context(), s.actor(r, p, w), r.PathValue("user_id")); err != nil {
		s.writeAdminError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) listGrants(w http.ResponseWriter, r *http.Request, p *principal) {
	rows, err := s.admin.ListGrants(r.Context(), r.PathValue("user_id"))
	if err != nil {
		s.writeAdminError(w, err)
		return
	}
	out := apitypes.GrantList{Items: []apitypes.RoleGrant{}}
	for _, g := range rows {
		out.Items = append(out.Items, toRoleGrant(g.ID, g.Role, g.Effect, g.GroupID))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) grantRole(w http.ResponseWriter, r *http.Request, p *principal) {
	var req apitypes.GrantRequest
	if !readJSON(w, r, &req) {
		return
	}
	groupID := ""
	switch req.Scope.Type {
	case apitypes.ScopeTypeGlobal:
		if req.Scope.GroupId != nil {
			s.writeAdminError(w, &admin.ValidationError{Path: "scope.group_id", Code: "scope", Message: "a global scope has no group"})
			return
		}
	case apitypes.ScopeTypeGroup:
		if req.Scope.GroupId == nil || !isUUID(*req.Scope.GroupId) {
			s.writeAdminError(w, &admin.ValidationError{Path: "scope.group_id", Code: "scope", Message: "a group scope needs a group id"})
			return
		}
		groupID = *req.Scope.GroupId
	default:
		s.writeAdminError(w, &admin.ValidationError{Path: "scope.type", Code: "scope", Message: "must be global or group"})
		return
	}
	effect := authz.Allow
	if req.Effect != nil {
		effect = authz.Effect(*req.Effect)
	}
	g, err := s.admin.Grant(r.Context(), s.actor(r, p, w), r.PathValue("user_id"), authz.Role(req.Role), effect, groupID)
	if err != nil {
		s.writeAdminError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, toRoleGrant(g.ID, g.Role, g.Effect, g.GroupID))
}

func (s *server) revokeGrant(w http.ResponseWriter, r *http.Request, p *principal) {
	if err := s.admin.Revoke(r.Context(), s.actor(r, p, w), r.PathValue("user_id"), r.PathValue("grant_id")); err != nil {
		s.writeAdminError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) createGroup(w http.ResponseWriter, r *http.Request, p *principal) {
	var req apitypes.CreateGroupRequest
	if !readJSON(w, r, &req) {
		return
	}
	g, err := s.admin.CreateGroup(r.Context(), s.actor(r, p, w), req.Name)
	if err != nil {
		s.writeAdminError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, toHostGroup(g))
}

// listGroups: the visibility filter goes into the query, so ordering, paging and the
// next-page decision only ever involve groups the caller may read.
func (s *server) listGroups(w http.ResponseWriter, r *http.Request, p *principal) {
	limit, after, ok := page(w, r)
	if !ok {
		return
	}
	vis := authz.Visible(p.subject(), authz.HostRead)
	rows, err := s.admin.ListGroups(r.Context(), vis, after, limit+1)
	if err != nil {
		s.writeAdminError(w, err)
		return
	}
	out := apitypes.GroupPage{Items: []apitypes.HostGroup{}}
	for i, g := range rows {
		if i == limit {
			c := encodeCursor(admin.Cursor{Norm: strings.ToLower(rows[limit-1].Name), ID: rows[limit-1].ID})
			out.NextCursor = &c
			break
		}
		out.Items = append(out.Items, toHostGroup(g))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) getGroup(w http.ResponseWriter, r *http.Request, p *principal) {
	g, err := s.admin.GetGroup(r.Context(), authz.Visible(p.subject(), authz.HostRead), r.PathValue("group_id"))
	if err != nil {
		s.writeAdminError(w, err) // not visible and not existing are both ErrNotFound
		return
	}
	writeJSON(w, http.StatusOK, toHostGroup(g))
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
	}
	return true
}
