// Package httpserver is the hub HTTP surface: liveness, the reserved /api
// namespace and the embedded single-page app.
package httpserver

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"path"
	"strings"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/agents"
	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/apitoken"
	"github.com/MiyazakiTakara/sakura-ops/internal/audit"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/buildinfo"
	"github.com/MiyazakiTakara/sakura-ops/internal/catalog"
	"github.com/MiyazakiTakara/sakura-ops/internal/enrollinfo"
	"github.com/MiyazakiTakara/sakura-ops/internal/enrollment"
	"github.com/MiyazakiTakara/sakura-ops/internal/hosts"
	"github.com/MiyazakiTakara/sakura-ops/internal/plans"
	"github.com/MiyazakiTakara/sakura-ops/internal/profiles"
	"github.com/MiyazakiTakara/sakura-ops/internal/runs"
	"github.com/MiyazakiTakara/sakura-ops/internal/settings"
)

const immutablePrefix = "_app/immutable/"

// Option customises the handler built by New.
type Option func(*server)

// WithReadiness enables /readyz backed by r. Without it /readyz answers 503
// db_not_configured.
func WithReadiness(r Readiness) Option {
	return func(s *server) { s.ready = r }
}

// WithAdmin enables the user, role and group administration (needs WithAuth).
func WithAdmin(a *admin.Service) Option {
	return func(s *server) { s.admin = a }
}

// WithTokens enables scoped API tokens (needs WithAuth).
func WithTokens(t *apitoken.Service) Option {
	return func(s *server) { s.tokens = t }
}

// WithSettings enables the instance settings API (needs WithAuth and WithAdmin).
func WithSettings(svc *settings.Service) Option {
	return func(s *server) { s.settings = svc }
}

// WithTasks enables the task catalog API (needs WithAuth).
func WithTasks(t *catalog.Service) Option {
	return func(s *server) { s.tasks = t }
}

// WithAudit enables the audit history API (needs WithAuth).
func WithAudit(a *audit.Service) Option {
	return func(s *server) { s.audit = a }
}

// WithProfiles enables the profile API and the effective host configuration (needs WithAuth).
func WithProfiles(p *profiles.Service) Option {
	return func(s *server) { s.profiles = p }
}

// WithPlans enables the plan API (needs WithAuth, WithHosts is not required: plans read hosts themselves).
func WithPlans(p *plans.Service) Option {
	return func(s *server) { s.plans = p }
}

// WithRuns enables the run API (needs WithAuth and WithPlans).
func WithRuns(r *runs.Service) Option {
	return func(s *server) { s.runs = r }
}

// WithHosts enables the host registry API (needs WithAuth).
func WithHosts(h *hosts.Service) Option {
	return func(s *server) { s.hosts = h }
}

// WithAgents enables the agent identity API (needs WithAuth).
func WithAgents(a *agents.Service) Option {
	return func(s *server) { s.agents = a }
}

// WithEnrollments enables the administrator's enrollment API (needs WithAuth). The agent-facing endpoints are served by the
// separate enrollment listener (internal/enrollhttp), never by this handler.
func WithEnrollments(e *enrollment.Service) Option {
	return func(s *server) { s.enrollments = e }
}

// WithEnrollInfo sets the public enrollment values GET /api/v1/enrollment-config returns (NEXT-026). Without it every value is absent.
func WithEnrollInfo(i enrollinfo.Info) Option {
	return func(s *server) { s.enrollInfo = i }
}

// WithBuildInfo overrides the build identity reported by GET /api/v1/status (tests).
func WithBuildInfo(b buildinfo.Info) Option {
	return func(s *server) { s.build = b }
}

// New returns the hub handler serving webFS (index.html at its root).
func New(webFS fs.FS, opts ...Option) http.Handler {
	s := &server{web: webFS, csp: contentSecurityPolicy(webFS), log: slog.New(slog.DiscardHandler), proxyLog: slog.New(slog.DiscardHandler), build: buildinfo.Get(), streamCfg: RunStreamConfig{}.withDefaults()}
	for _, o := range opts {
		o(s)
	}
	if s.peek == nil && s.auth != nil {
		s.peek = s.auth.Peek
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.healthz)
	mux.HandleFunc("/readyz", s.readyz)
	s.registerAPI(mux)
	mux.HandleFunc("/api", s.apiNotFound)
	mux.HandleFunc("/api/", s.apiNotFound)
	mux.HandleFunc("/", s.spa)
	return &handler{h: s.middleware(mux), routes: s.routes}
}

// handler is the hub handler; it also exposes its route table to tests (see Routes).
type handler struct {
	h      http.Handler
	routes []RouteInfo
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) { h.h.ServeHTTP(w, r) }
func (h *handler) routeTable() []RouteInfo                          { return append([]RouteInfo(nil), h.routes...) }

type server struct {
	web   fs.FS
	csp   string
	ready Readiness

	auth        *auth.Service
	admin       *admin.Service
	tokens      *apitoken.Service
	settings    *settings.Service
	hosts       *hosts.Service
	tasks       *catalog.Service
	profiles    *profiles.Service
	audit       *audit.Service
	plans       *plans.Service
	runs        *runs.Service
	agents      *agents.Service
	enrollments *enrollment.Service
	enrollInfo  enrollinfo.Info
	build       buildinfo.Info

	trustedProxy netip.Addr // zero: no trusted proxy (default); see clientaddr.go
	proxyLog     *slog.Logger
	routes       []RouteInfo
	authCfg      AuthConfig
	log          *slog.Logger

	streamCfg RunStreamConfig
	streams   streamSlots
	stop      <-chan struct{} // closed when the hub shuts down; nil never fires
	peekFault func(context.Context) error
	peek      func(context.Context, string) (auth.Session, error) // s.auth.Peek unless a unit test replaces it
}

func (s *server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Request-ID", newRequestID())
		h.Set("Content-Security-Policy", s.csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		// The client address is resolved ONCE, here; every consumer reads it through clientAddr(r). A request from the trusted proxy
		// whose header is missing or malformed is refused with 400 (the request is malformed: a trusted proxy that does not say who the
		// client is must not make the hub fall back to the proxy's own address, which would merge every client into one throttle bucket).
		addr, bad := s.resolveClient(r)
		if bad != "" {
			s.proxyLog.Warn("request from the trusted proxy refused: client address header "+bad, "header", ClientIPHeader, "values", len(r.Header.Values(ClientIPHeader)))
			writeError(w, http.StatusBadRequest, "bad_client_address", "The proxy did not identify the client correctly.")
			return
		}
		r = withClientAddr(r, addr)
		if !s.guard(w, r) {
			return
		}
		next.ServeHTTP(w, r)
	})
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.")
}

func (s *server) healthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, "GET, HEAD")
		return
	}
	writeJSON(w, http.StatusOK, apitypes.Health{Status: apitypes.HealthStatusOK})
}

// apiNotFound answers everything under /api until real endpoints exist. It must
// never fall back to index.html.
func (s *server) apiNotFound(w http.ResponseWriter, r *http.Request) {
	writeError(w, http.StatusNotFound, "not_found", "No such API endpoint.")
}

func (s *server) spa(w http.ResponseWriter, r *http.Request) {
	if isReserved(r.URL.Path) {
		// e.g. /healthz/x or /API/x: reserved names never reach the SPA.
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, "GET, HEAD")
		return
	}
	name, ok := cleanAssetPath(r.URL.Path)
	if !ok {
		writeError(w, http.StatusBadRequest, "bad_request", "Invalid path.")
		return
	}

	if classify(name) == kindAsset {
		// Static asset namespace: served when present, a real 404 otherwise, so a failed
		// script or stylesheet request never receives HTML.
		if !s.serveFile(w, r, name) {
			writeError(w, http.StatusNotFound, "not_found", "Not found.")
		}
		return
	}
	// Application route (any last segment, including ones that look like file names): SPA shell.
	if !s.serveFile(w, r, "index.html") {
		writeError(w, http.StatusServiceUnavailable, "frontend_not_built",
			"The web UI is not embedded in this binary.")
	}
}

// serveFile serves name if it is a regular file in the embedded FS.
func (s *server) serveFile(w http.ResponseWriter, r *http.Request, name string) bool {
	info, err := fs.Stat(s.web, name)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	data, err := fs.ReadFile(s.web, name)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			writeError(w, http.StatusInternalServerError, "internal", "Internal error.")
			return true
		}
		return false
	}
	h := w.Header()
	if ct := mime.TypeByExtension(path.Ext(name)); ct != "" {
		h.Set("Content-Type", ct)
	}
	if strings.HasPrefix(name, immutablePrefix) {
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		h.Set("Cache-Control", "no-cache")
	}
	// Zero modtime: embedded files have none, so no Last-Modified is emitted.
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(data))
	return true
}
