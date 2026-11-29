package httpserver

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strings"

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

// principal is the authenticated caller handed to a handler.
type principal struct {
	sess auth.Session
}

func (p *principal) subject() authz.Subject { return p.sess.Subject() }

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
	if e.req.Kind == KindPublic {
		e.h(w, r, nil)
		return
	}
	p, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	if e.req.Kind == KindPermission && !s.authorize(w, r, p, e.req) {
		return
	}
	e.h(w, r.WithContext(context.WithValue(r.Context(), sessionCtxKey{}, p.sess)), p)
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
			s.auth.AuditDenied(r.Context(), p.sess, string(req.Permission), d, r.Method, clientAddr(r), w.Header().Get("X-Request-ID"))
		}
		if req.HideDenied {
			writeError(w, http.StatusNotFound, "not_found", "Not found.")
		} else {
			writeError(w, http.StatusForbidden, "forbidden", "Not permitted.")
		}
		return false
	}
	if req.Reauth && isUnsafe(r.Method) && !p.sess.ReauthFresh(s.auth.Now(), s.admin.ReauthWindow()) {
		writeError(w, http.StatusForbidden, "reauth_required", "Confirm your password to continue.")
		return false
	}
	return true
}
