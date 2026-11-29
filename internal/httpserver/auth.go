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

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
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

// guard runs before routing for every request below /api/ when authentication is configured.
//
//   - A request that carries both the session cookie and an Authorization header is
//     refused (400 ambiguous_credentials): one request, one kind of credential.
//   - A state-changing request must pass the origin check, EXCEPT a bearer-only request:
//     it is not cookie-based, so there is no ambient credential for a cross-site page to
//     abuse (a page cannot set the Authorization header without a CORS preflight, and there
//     is no CORS). Such a request is then refused by serve() unless the route declared
//     token access, so the exception never reaches login or any session route.
func (s *server) guard(w http.ResponseWriter, r *http.Request) bool {
	if s.auth == nil || !isAPIPath(r.URL.Path) {
		return true
	}
	bearer := hasAuthorization(r)
	if bearer {
		if _, err := r.Cookie(s.cookieName()); err == nil {
			writeError(w, http.StatusBadRequest, "ambiguous_credentials", "Send either the session cookie or a token, not both.")
			return false
		}
	}
	if !isUnsafe(r.Method) || bearer {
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

func toSession(sess auth.Session, csrf string, reauthWindow time.Duration, now time.Time) apitypes.AuthSession {
	out := apitypes.AuthSession{
		User:              toAuthUser(sess),
		CsrfToken:         csrf,
		IdleExpiresAt:     sess.IdleExpiresAt,
		AbsoluteExpiresAt: sess.AbsoluteExpiresAt,
	}
	if reauthWindow > 0 && sess.ReauthFresh(now, reauthWindow) {
		t := sess.ReauthAt.Add(reauthWindow).UTC()
		out.ReauthExpiresAt = &t
	}
	return out
}

func (s *server) login(w http.ResponseWriter, r *http.Request, _ *principal) {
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
		writeJSON(w, http.StatusOK, toSession(res.Session, res.CSRFToken, s.reauthWindow(), s.auth.Now()))
	}
}

// changePassword is the self-service change. A wrong current password is 403 (not 401: a 401
// would make the SPA believe the session ended). Success rotates the session: new cookie, new CSRF token.
func (s *server) changePassword(w http.ResponseWriter, r *http.Request, p *principal) {
	var req apitypes.ChangePasswordRequest
	if !readJSON(w, r, &req) {
		return
	}
	if req.CurrentPassword == "" {
		writeJSON(w, http.StatusUnprocessableEntity, apitypes.Error{Code: "invalid_request", Message: "The request is not valid.",
			RequestId:   w.Header().Get("X-Request-ID"),
			FieldErrors: &[]apitypes.FieldError{{Path: "current_password", Code: "required", Message: "the current password is required"}}})
		return
	}
	res, err := s.auth.ChangePassword(r.Context(), p.sess, auth.ChangePasswordInput{Current: req.CurrentPassword, New: req.NewPassword,
		ClientAddr: clientAddr(r), RequestID: w.Header().Get("X-Request-ID")})
	var thr *auth.ThrottledError
	var pol *auth.PasswordPolicyError
	switch {
	case errors.As(err, &thr):
		w.Header().Set("Retry-After", strconv.Itoa(int(thr.RetryAfter/time.Second)+1))
		writeError(w, http.StatusTooManyRequests, "login_throttled", "Too many failed attempts. Try again later.")
	case errors.As(err, &pol):
		code := "password"
		if pol.Code == "same_as_current" {
			code = pol.Code
		}
		writeJSON(w, http.StatusUnprocessableEntity, apitypes.Error{Code: "invalid_request", Message: "The request is not valid.",
			RequestId:   w.Header().Get("X-Request-ID"),
			FieldErrors: &[]apitypes.FieldError{{Path: "new_password", Code: code, Message: pol.Message}}})
	case errors.Is(err, auth.ErrInvalidCredentials):
		writeError(w, http.StatusForbidden, "invalid_credentials", "The current password is not correct.")
	case errors.Is(err, auth.ErrUnauthenticated):
		s.clearCookie(w)
		writeError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required.")
	case errors.Is(err, auth.ErrBusy):
		w.Header().Set("Retry-After", "2")
		writeError(w, http.StatusServiceUnavailable, "busy", "Authentication is busy. Try again shortly.")
	case err != nil:
		s.log.Error("password change failed", "err", store.Describe(err), "request_id", w.Header().Get("X-Request-ID"))
		writeError(w, http.StatusServiceUnavailable, "auth_unavailable", "Authentication is temporarily unavailable.")
	default:
		s.setCookie(w, res.Token)
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, toSession(res.Session, res.CSRFToken, s.reauthWindow(), s.auth.Now()))
	}
}

func (s *server) session(w http.ResponseWriter, r *http.Request, p *principal) {
	c, _ := r.Cookie(s.cookieName())
	writeJSON(w, http.StatusOK, toSession(p.sess, auth.CSRFToken(c.Value), s.reauthWindow(), s.auth.Now()))
}

func (s *server) logout(w http.ResponseWriter, r *http.Request, p *principal) {
	if err := s.auth.Logout(r.Context(), p.sess, clientAddr(r), w.Header().Get("X-Request-ID")); err != nil {
		// Not signed out: do not pretend otherwise and keep the cookie.
		s.log.Error("logout failed", "err", store.Describe(err), "request_id", w.Header().Get("X-Request-ID"))
		writeError(w, http.StatusServiceUnavailable, "auth_unavailable", "Authentication is temporarily unavailable.")
		return
	}
	s.clearCookie(w)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) reauth(w http.ResponseWriter, r *http.Request, p *principal) {
	var req apitypes.ReauthRequest
	if !readJSON(w, r, &req) {
		return
	}
	at, err := s.auth.Reauth(r.Context(), p.sess, req.Password, clientAddr(r), w.Header().Get("X-Request-ID"))
	var thr *auth.ThrottledError
	switch {
	case errors.As(err, &thr):
		w.Header().Set("Retry-After", strconv.Itoa(int(thr.RetryAfter/time.Second)+1))
		writeError(w, http.StatusTooManyRequests, "login_throttled", "Too many failed attempts. Try again later.")
	case errors.Is(err, auth.ErrReauthFailed):
		writeError(w, http.StatusForbidden, "reauth_failed", "Password confirmation failed.")
	case errors.Is(err, auth.ErrUnauthenticated):
		s.clearCookie(w)
		writeError(w, http.StatusUnauthorized, "unauthenticated", "Authentication required.")
	case errors.Is(err, auth.ErrBusy):
		w.Header().Set("Retry-After", "2")
		writeError(w, http.StatusServiceUnavailable, "busy", "Authentication is busy. Try again shortly.")
	case err != nil:
		s.log.Error("reauth failed", "err", store.Describe(err), "request_id", w.Header().Get("X-Request-ID"))
		writeError(w, http.StatusServiceUnavailable, "auth_unavailable", "Authentication is temporarily unavailable.")
	default:
		writeJSON(w, http.StatusOK, apitypes.ReauthResult{ReauthExpiresAt: at.Add(s.reauthWindow()).UTC()})
	}
}

// reauthWindowOrDefault is the confirmation window for routes that need one even when the
// administration service is absent (token creation).
func (s *server) reauthWindowOrDefault() time.Duration {
	if w := s.reauthWindow(); w > 0 {
		return w
	}
	return admin.DefaultReauthWindow
}

// reauthWindow is zero when administration is not configured (then reauth_expires_at is never shown).
func (s *server) reauthWindow() time.Duration {
	if s.admin == nil {
		return 0
	}
	return s.admin.ReauthWindow()
}

// readJSON decodes one JSON object with strict rules: application/json, a size cap, no
// unknown fields, no trailing data. It writes the error answer and returns false on failure.
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json.")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAuthBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil || dec.More() {
		writeError(w, http.StatusBadRequest, "bad_request", "Malformed request body.")
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		writeError(w, http.StatusBadRequest, "bad_request", "Malformed request body.")
		return false
	}
	return true
}
