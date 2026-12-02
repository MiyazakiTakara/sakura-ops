package httpserver

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strings"

	"github.com/MiyazakiTakara/sakura-ops/internal/apitoken"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
)

// Kind is the authorisation declaration of a route. Every route of the /api/v1
// namespace must carry one: registration panics on the zero value, and a test walks the
// route table of the real handler so a new route cannot slip in without it.
type Kind int

const (
	// KindNone is the missing declaration.
	KindNone Kind = iota
	// KindPublic: no session. Only login; the origin check and the throttle still apply.
	KindPublic
	// KindSelf: any signed-in user, acting only on its own session or credentials
	// (session, logout, reauth, own tokens). No permission is needed because the
	// handler never touches another user's data.
	KindSelf
	// KindPermission: the policy engine must allow Permission on the resource.
	KindPermission
)

// Requirement declares what a route needs. Build it with Public, Self or Needs.
type Requirement struct {
	Kind       Kind
	Permission authz.Permission
	// Resource derives the scope from the request (e.g. a group id from the path). Nil
	// means the installation (global grants only). AnyScope gates a list whose rows the
	// handler filters with authz.Visible.
	Resource   func(r *http.Request) authz.Resource
	AnyScope   bool
	Reauth     bool // mutation needs a fresh password confirmation on the session
	HideDenied bool // answer 404 instead of 403 when denied (the object's existence must not leak)
	Admin      bool // needs the administration service
	Tokens     bool // needs the token service
	Settings   bool // needs the instance settings service
	Hosts      bool // needs the host registry service
	Tasks      bool // needs the task catalog service
	Profiles   bool // needs the profile service
	Plans      bool // needs the plan service
	Runs       bool // needs the run service
	Agents     bool // needs the agent identity service
	Enrollment bool // needs the enrollment service
	Audit      bool // needs the audit read service
	// Token marks a route that also accepts `Authorization: Bearer`. Every other route
	// refuses a bearer request with 403 token_not_allowed, so a token can never reach
	// session-only functions (administration, token management, logout).
	Token bool
	// PendingPasswordChange lets a session whose user must change a temporary password call the
	// route. Every other session route answers 403 password_change_required until it is changed.
	PendingPasswordChange bool
}

// Public declares an unauthenticated route.
func Public() Requirement { return Requirement{Kind: KindPublic} }

// Self declares a route for any signed-in user acting on itself.
func Self() Requirement { return Requirement{Kind: KindSelf} }

// Needs declares that perm must be allowed on the installation (global grants only).
func Needs(p authz.Permission) Requirement {
	return Requirement{Kind: KindPermission, Permission: p, Admin: true}
}

// InAnyScope turns the requirement into the list gate: the permission in at least one scope.
func (r Requirement) InAnyScope() Requirement { r.AnyScope = true; return r }

// InGroupParam scopes the requirement to the group named by the path value.
func (r Requirement) InGroupParam(name string) Requirement {
	r.Resource = func(req *http.Request) authz.Resource { return authz.InGroups(req.PathValue(name)) }
	return r
}

// WithReauth requires a fresh password confirmation for state-changing methods.
func (r Requirement) WithReauth() Requirement { r.Reauth = true; return r }

// WithToken lets scoped API tokens call the route (the token's permissions are intersected
// with the user's current grants by the policy engine).
func (r Requirement) WithToken() Requirement { r.Token = true; return r }

// NeedsTokenService marks routes that use the token service.
func (r Requirement) NeedsTokenService() Requirement { r.Tokens = true; return r }

// PendingPasswordChangeOK lets a session with must_change_password call the route (session,
// logout and the password change itself).
func (r Requirement) PendingPasswordChangeOK() Requirement { r.PendingPasswordChange = true; return r }

// NeedsTaskService marks routes that use the task catalog service.
func (r Requirement) NeedsTaskService() Requirement { r.Tasks, r.Admin = true, false; return r }

// NeedsProfileService marks routes that use the profile service.
func (r Requirement) NeedsProfileService() Requirement { r.Profiles, r.Admin = true, false; return r }

// NeedsPlanService marks routes that use the plan service.
func (r Requirement) NeedsPlanService() Requirement { r.Plans, r.Admin = true, false; return r }

// NeedsRunService marks routes that use the run service.
func (r Requirement) NeedsRunService() Requirement { r.Runs, r.Admin = true, false; return r }

// NeedsAgentService marks routes that use the agent identity service.
func (r Requirement) NeedsAgentService() Requirement { r.Agents, r.Admin = true, false; return r }

// NeedsEnrollmentService marks routes that use the enrollment service.
func (r Requirement) NeedsEnrollmentService() Requirement {
	r.Enrollment, r.Admin = true, false
	return r
}

// NeedsAuditService marks routes that use the audit read service.
func (r Requirement) NeedsAuditService() Requirement { r.Audit, r.Admin = true, false; return r }

// NeedsSettingsService marks routes that use the instance settings service.
func (r Requirement) NeedsSettingsService() Requirement { r.Settings = true; return r }

// NeedsHostService marks routes that use the host registry service (not the administration one).
func (r Requirement) NeedsHostService() Requirement { r.Hosts, r.Admin = true, false; return r }

// Hidden makes a denial look like a missing object.
func (r Requirement) Hidden() Requirement { r.HideDenied = true; return r }

// RouteInfo describes one registered method and path for tests and documentation.
type RouteInfo struct {
	Method, Pattern string
	Requirement     Requirement
}

// Mutating reports whether the method changes state.
func (r RouteInfo) Mutating() bool { return isUnsafe(r.Method) }

type endpoint struct {
	method string
	req    Requirement
	h      func(w http.ResponseWriter, r *http.Request, p *principal)
}

// principal is the authenticated caller handed to a handler: a browser session, or a
// scoped token (then sess is the zero value and tokenSub carries the limited subject).
type principal struct {
	sess     auth.Session
	token    bool
	tokenID  string
	tokenSub authz.Subject
}

func (p *principal) subject() authz.Subject {
	if p.token {
		return p.tokenSub
	}
	return p.sess.Subject()
}

func (p *principal) userID() string {
	if p.token {
		return p.tokenSub.UserID
	}
	return p.sess.UserID
}

func ep(method string, req Requirement, h func(w http.ResponseWriter, r *http.Request, p *principal)) endpoint {
	return endpoint{method: method, req: req, h: h}
}

// route registers every method of one path. A method that is not registered answers 405
// with Allow. It panics at startup on a route without a declaration.
func (s *server) route(mux *http.ServeMux, path string, eps ...endpoint) {
	byMethod := map[string]endpoint{}
	var allow []string
	for _, e := range eps {
		if e.req.Kind == KindNone || (e.req.Kind == KindPermission && !e.req.Permission.Valid()) {
			panic("httpserver: route " + e.method + " " + path + " has no authorisation declaration")
		}
		if _, dup := byMethod[e.method]; dup {
			panic("httpserver: duplicate route " + e.method + " " + path)
		}
		byMethod[e.method] = e
		allow = append(allow, e.method)
		s.routes = append(s.routes, RouteInfo{Method: e.method, Pattern: path, Requirement: e.req})
	}
	sort.Strings(allow)
	mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		e, ok := byMethod[r.Method]
		if !ok {
			methodNotAllowed(w, strings.Join(allow, ", "))
			return
		}
		s.serve(w, r, e)
	})
}

// Routes returns the route table of a handler built by New (nil for any other handler).
func Routes(h http.Handler) []RouteInfo {
	if t, ok := h.(interface{ routeTable() []RouteInfo }); ok {
		return t.routeTable()
	}
	return nil
}

func (s *server) serve(w http.ResponseWriter, r *http.Request, e endpoint) {
	if !s.authReady(w) {
		return
	}
	if e.req.Admin && s.admin == nil {
		writeError(w, http.StatusServiceUnavailable, "admin_not_configured", "Administration is not configured.")
		return
	}
	if e.req.Tokens && s.tokens == nil {
		writeError(w, http.StatusServiceUnavailable, "tokens_not_configured", "API tokens are not configured.")
		return
	}
	if e.req.Settings && s.settings == nil {
		writeError(w, http.StatusServiceUnavailable, "settings_not_configured", "Instance settings are not configured.")
		return
	}
	if e.req.Hosts && s.hosts == nil {
		writeError(w, http.StatusServiceUnavailable, "hosts_not_configured", "The host registry is not configured.")
		return
	}
	if e.req.Tasks && s.tasks == nil {
		writeError(w, http.StatusServiceUnavailable, "tasks_not_configured", "The task catalog is not configured.")
		return
	}
	if e.req.Profiles && s.profiles == nil {
		writeError(w, http.StatusServiceUnavailable, "profiles_not_configured", "Profiles are not configured.")
		return
	}
	if e.req.Plans && s.plans == nil {
		writeError(w, http.StatusServiceUnavailable, "plans_not_configured", "Plans are not configured.")
		return
	}
	if e.req.Runs && s.runs == nil {
		writeError(w, http.StatusServiceUnavailable, "runs_not_configured", "Runs are not configured.")
		return
	}
	if e.req.Agents && s.agents == nil {
		writeError(w, http.StatusServiceUnavailable, "agents_not_configured", "Agent identities are not configured.")
		return
	}
	if e.req.Enrollment && s.enrollments == nil {
		writeError(w, http.StatusServiceUnavailable, "enrollments_not_configured", "Enrollment is not configured.")
		return
	}
	if e.req.Audit && s.audit == nil {
		writeError(w, http.StatusServiceUnavailable, "audit_not_configured", "The audit history is not configured.")
		return
	}
	var p *principal
	if hasAuthorization(r) {
		// A bearer request never reaches a route that has not declared token access, public
		// ones (login) included: the origin check was skipped for it in guard().
		if !e.req.Token {
			writeError(w, http.StatusForbidden, "token_not_allowed", "This endpoint does not accept API tokens.")
			return
		}
		var ok bool
		if p, ok = s.authenticateToken(w, r); !ok {
			return
		}
	} else {
		if e.req.Kind == KindPublic {
			e.h(w, r, nil)
			return
		}
		var ok bool
		if p, ok = s.authenticate(w, r); !ok {
			return
		}
	}
	if !p.token && p.sess.MustChange && !e.req.PendingPasswordChange {
		writeError(w, http.StatusForbidden, "password_change_required", "Change the temporary password first.")
		return
	}
	if e.req.Kind == KindPermission && !s.authorize(w, r, p, e.req) {
		return
	}
	if e.req.Reauth && isUnsafe(r.Method) && !p.sess.ReauthFresh(s.auth.Now(), s.reauthWindowOrDefault()) {
		writeError(w, http.StatusForbidden, "reauth_required", "Confirm your password to continue.")
		return
	}
	e.h(w, r.WithContext(context.WithValue(r.Context(), sessionCtxKey{}, p.sess)), p)
}

func hasAuthorization(r *http.Request) bool { return len(r.Header.Values("Authorization")) > 0 }

// bearerToken extracts the token of exactly one "Authorization: Bearer <token>" header.
func bearerToken(r *http.Request) (string, bool) {
	v := r.Header.Values("Authorization")
	if len(v) != 1 {
		return "", false
	}
	scheme, tok, found := strings.Cut(v[0], " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || tok == "" || strings.ContainsAny(tok, " \t") {
		return "", false
	}
	return tok, true
}

// authenticateToken resolves a bearer token. The query string is never consulted.
func (s *server) authenticateToken(w http.ResponseWriter, r *http.Request) (*principal, bool) {
	unauth := func() (*principal, bool) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required.")
		return nil, false
	}
	raw, ok := bearerToken(r)
	if !ok || s.tokens == nil {
		return unauth()
	}
	tp, err := s.tokens.Authenticate(r.Context(), raw)
	switch {
	case errors.Is(err, apitoken.ErrUnauthenticated):
		return unauth()
	case err != nil:
		s.log.Error("token lookup failed", "err", store.Describe(err), "request_id", w.Header().Get("X-Request-ID"))
		writeError(w, http.StatusServiceUnavailable, "auth_unavailable", "Authentication is temporarily unavailable.")
		return nil, false
	}
	return &principal{token: true, tokenID: tp.TokenID, tokenSub: tp.Subject}, true
}

// authenticate resolves the session cookie and enforces CSRF for unsafe methods.
func (s *server) authenticate(w http.ResponseWriter, r *http.Request) (*principal, bool) {
	c, err := r.Cookie(s.cookieName())
	token := ""
	if err == nil {
		token = c.Value
	}
	sess, err := s.auth.Authenticate(r.Context(), token)
	switch {
	case errors.Is(err, auth.ErrUnauthenticated):
		if token != "" {
			s.clearCookie(w)
		}
		writeError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required.")
		return nil, false
	case err != nil && r.Context().Err() != nil:
		return nil, false // the client went away (a navigation, a closed stream): nothing to answer and no fault to log
	case err != nil:
		s.log.Error("session lookup failed", "err", store.Describe(err), "request_id", w.Header().Get("X-Request-ID"))
		writeError(w, http.StatusServiceUnavailable, "auth_unavailable", "Authentication is temporarily unavailable.")
		return nil, false
	}
	if isUnsafe(r.Method) && !auth.VerifyCSRF(token, r.Header.Get(csrfHeader)) {
		writeError(w, http.StatusForbidden, "csrf_invalid", "Missing or invalid CSRF token.")
		return nil, false
	}
	return &principal{sess: sess}, true
}

// authorize applies the declared requirement. This is the first check; every mutation is
// rechecked inside its database transaction (internal/store.adminTx).
func (s *server) authorize(w http.ResponseWriter, r *http.Request, p *principal, req Requirement) bool {
	res := authz.Global()
	switch {
	case req.AnyScope:
		res = authz.AnyScope()
	case req.Resource != nil:
		res = req.Resource(r)
	}
	d := authz.Decide(p.subject(), req.Permission, res)
	if !d.Allow {
		if isUnsafe(r.Method) {
			s.auth.AuditDenied(r.Context(), p.userID(), string(req.Permission), d, r.Method, clientAddr(r), w.Header().Get("X-Request-ID"))
		}
		if req.HideDenied {
			writeError(w, http.StatusNotFound, "not_found", "Not found.")
		} else {
			writeError(w, http.StatusForbidden, "forbidden", "Not permitted.")
		}
		return false
	}
	return true
}
