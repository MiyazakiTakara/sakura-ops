package httpserver

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
)

// Cookie names. The __Host- prefix makes browsers insist on Secure, Path=/ and no
// Domain, so it is used whenever the cookie is Secure.
const (
	SecureCookieName   = "__Host-sakuraops_session"
	InsecureCookieName = "sakuraops_session"
	csrfHeader         = "X-CSRF-Token"
	maxAuthBody        = 8 << 10
)

// AuthConfig is the browser-facing authentication setup.
type AuthConfig struct {
	// PublicOrigin is the exact origin browsers use ("https://host[:port]"). Origin
	// checks compare against it; it is never derived from the request.
	PublicOrigin string
	// InsecureCookies drops the Secure attribute and the __Host- prefix. Only for
	// development on a loopback listener; ValidateAuthConfig enforces that.
	InsecureCookies bool
}

// ValidateAuthConfig checks the public origin and refuses insecure cookies unless the
// listener (listen, "host:port") is loopback. main calls it before listening.
func ValidateAuthConfig(listen string, c AuthConfig) error {
	u, err := url.Parse(c.PublicOrigin)
	if err != nil || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return errors.New("public origin must look like https://host[:port] (no path, query or credentials)")
	}
	if u.Path == "/" || strings.HasSuffix(c.PublicOrigin, "/") {
		return errors.New("public origin must not end with a slash")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !c.InsecureCookies {
			return errors.New("public origin must be https unless insecure development cookies are enabled")
		}
	default:
		return errors.New("public origin scheme must be https")
	}
	if c.InsecureCookies {
		if !isLoopbackListen(listen) {
			return errors.New("insecure cookies are only allowed when listening on a loopback address")
		}
		if u.Scheme != "http" || !isLoopbackHost(u.Hostname()) {
			return errors.New("insecure cookies require an http public origin on a loopback host")
		}
	}
	if u.Scheme+"://"+strings.ToLower(u.Host) != c.PublicOrigin {
		return errors.New("public origin must be in canonical form (lower-case scheme and host)")
	}
	return nil
}

func isLoopbackListen(listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	return err == nil && isLoopbackHost(host)
}

func isLoopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(h)
	return err == nil && ip.IsLoopback()
}

// WithAuth enables /api/v1/auth/*. Without it those endpoints answer 503
// auth_not_configured and no Origin enforcement applies (nothing to protect yet).
func WithAuth(svc *auth.Service, cfg AuthConfig, log *slog.Logger) Option {
	return func(s *server) {
		s.auth = svc
		s.authCfg = cfg
		if log == nil {
			log = slog.New(slog.DiscardHandler)
		}
		s.log = log
	}
}

type sessionCtxKey struct{}

// SessionFromContext returns the session that requireSession authenticated.
func SessionFromContext(ctx context.Context) (auth.Session, bool) {
	s, ok := ctx.Value(sessionCtxKey{}).(auth.Session)
	return s, ok
}

func (s *server) cookieName() string {
	if s.authCfg.InsecureCookies {
		return InsecureCookieName
	}
	return SecureCookieName
}

func isUnsafe(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return true
}

// originAllowed is the cross-site check for state-changing requests: browsers send
// Origin on every such request, and Sec-Fetch-Site tells same-origin from cross-site.
// Without Origin only an explicit same-origin Fetch Metadata value is accepted, so a
// request with no evidence at all (a forged or non-browser one) is refused.
func (s *server) originAllowed(r *http.Request) bool {
	site := r.Header.Values("Sec-Fetch-Site")
	if len(site) > 1 || (len(site) == 1 && site[0] != "same-origin") {
		return false
	}
	switch origins := r.Header.Values("Origin"); len(origins) {
	case 0:
		return len(site) == 1
	case 1:
		return origins[0] == s.authCfg.PublicOrigin
	default:
		return false
	}
}

// guard runs before routing for every request. State-changing requests below /api/
// must pass the origin check when authentication is configured.
func (s *server) guard(w http.ResponseWriter, r *http.Request) bool {
	if s.auth == nil || !isUnsafe(r.Method) || !isAPIPath(r.URL.Path) {
		return true
	}
	if !s.originAllowed(r) {
		writeError(w, http.StatusForbidden, "origin_forbidden", "Request origin is not allowed.")
		return false
	}
	return true
}

func isAPIPath(p string) bool {
	return p == "/api" || strings.HasPrefix(p, "/api/")
}

func (s *server) authReady(w http.ResponseWriter) bool {
	if s.auth == nil {
		writeError(w, http.StatusServiceUnavailable, "auth_not_configured", "Authentication is not configured.")
		return false
	}
	return true
}

// requireSession wraps a handler that needs a signed-in user. It authenticates the
// cookie and, for every state-changing method, requires the CSRF token header bound
// to that session. Later routes get both checks by being wrapped; they cannot forget
// the CSRF one. Later routes in this package are registered through it.
func (s *server) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.authReady(w) {
			return
		}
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
			return
		case err != nil:
			s.log.Error("session lookup failed", "err", store.Describe(err), "request_id", w.Header().Get("X-Request-ID"))
			writeError(w, http.StatusServiceUnavailable, "auth_unavailable", "Authentication is temporarily unavailable.")
			return
		}
		if isUnsafe(r.Method) && !auth.VerifyCSRF(token, r.Header.Get(csrfHeader)) {
			writeError(w, http.StatusForbidden, "csrf_invalid", "Missing or invalid CSRF token.")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionCtxKey{}, sess)))
	})
}

func (s *server) setCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name: s.cookieName(), Value: token, Path: "/", HttpOnly: true,
		Secure: !s.authCfg.InsecureCookies, SameSite: http.SameSiteStrictMode,
	})
}

func (s *server) clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: s.cookieName(), Value: "", Path: "/", HttpOnly: true, MaxAge: -1,
		Secure: !s.authCfg.InsecureCookies, SameSite: http.SameSiteStrictMode,
	})
}

func clientAddr(r *http.Request) string {
	// Only the TCP peer: forwarding headers are client-controlled and are not trusted
	// until a trusted-proxy setting exists (docs/dev/auth.md).
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func toSession(sess auth.Session, csrf string) apitypes.AuthSession {
	return apitypes.AuthSession{
		User:              apitypes.AuthUser{Id: sess.UserID, Username: sess.Username, IsAdmin: sess.IsAdmin},
		CsrfToken:         csrf,
		IdleExpiresAt:     sess.IdleExpiresAt,
		AbsoluteExpiresAt: sess.AbsoluteExpiresAt,
	}
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, "POST")
		return
	}
	if !s.authReady(w) {
		return
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json.")
		return
	}
	var req apitypes.LoginRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAuthBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.More() || req.Username == "" || len(req.Username) > 64 {
		writeError(w, http.StatusBadRequest, "bad_request", "Malformed request body.")
		return
	}
	if _, err := dec.Token(); err != io.EOF {
		writeError(w, http.StatusBadRequest, "bad_request", "Malformed request body.")
		return
	}
	in := auth.LoginInput{Username: req.Username, Password: req.Password, ClientAddr: clientAddr(r), RequestID: w.Header().Get("X-Request-ID")}
	if c, err := r.Cookie(s.cookieName()); err == nil {
		in.ReplaceToken = c.Value
	}
	res, err := s.auth.Login(r.Context(), in)
	var thr *auth.ThrottledError
	switch {
	case errors.As(err, &thr):
		secs := int(thr.RetryAfter/time.Second) + 1
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeError(w, http.StatusTooManyRequests, "login_throttled", "Too many failed attempts. Try again later.")
	case errors.Is(err, auth.ErrInvalidCredentials):
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "Invalid username or password.")
	case errors.Is(err, auth.ErrBusy):
		w.Header().Set("Retry-After", "2")
		writeError(w, http.StatusServiceUnavailable, "busy", "Authentication is busy. Try again shortly.")
	case err != nil:
		s.log.Error("login failed", "err", store.Describe(err), "request_id", w.Header().Get("X-Request-ID"))
		writeError(w, http.StatusServiceUnavailable, "auth_unavailable", "Authentication is temporarily unavailable.")
	default:
		s.setCookie(w, res.Token)
		writeJSON(w, http.StatusOK, toSession(res.Session, res.CSRFToken))
	}
}

func (s *server) session(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, "GET")
		return
	}
	s.requireSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, _ := SessionFromContext(r.Context())
		c, _ := r.Cookie(s.cookieName())
		writeJSON(w, http.StatusOK, toSession(sess, auth.CSRFToken(c.Value)))
	})).ServeHTTP(w, r)
}

func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, "POST")
		return
	}
	s.requireSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, _ := SessionFromContext(r.Context())
		if err := s.auth.Logout(r.Context(), sess, clientAddr(r), w.Header().Get("X-Request-ID")); err != nil {
			// Not signed out: do not pretend otherwise and keep the cookie.
			s.log.Error("logout failed", "err", store.Describe(err), "request_id", w.Header().Get("X-Request-ID"))
			writeError(w, http.StatusServiceUnavailable, "auth_unavailable", "Authentication is temporarily unavailable.")
			return
		}
		s.clearCookie(w)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(w, r)
}
