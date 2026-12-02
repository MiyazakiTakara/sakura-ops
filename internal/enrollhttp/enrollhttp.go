// Package enrollhttp is the agent-facing enrollment listener of the hub (NEXT-023). It is a handler and a TLS server that share nothing
// with the browser API (internal/httpserver): no session, no cookie, no CSRF, no permission model, no static files, no /api
// namespace. A host holding an invite token (claim) or an attempt credential (status, certificate) is its only caller; the credential
// travels in the Authorization header, never in a URL. Every request is bounded (body, headers, time, concurrency), answers JSON
// only and never redirects.
//
// Why the hub and not the gateway: the claim, the approval and the certificate fetch are one transaction family over the same
// tables (invite, attempt, identity, host), the certificate comes from the issuer socket the hub already may call, and the gateway's
// database role is deliberately narrow (it writes only its own connection row). A second process would need grants on the
// enrollment tables and its own issuer access. The cost is that this listener and the administrator API share a process and a
// database role; the controls are the separate listener, port and certificate, a handler that serves exactly three routes, the
// per-source and per-secret limits, and the boundary tests (docs/dev/enrollment.md "Why the hub").
package enrollhttp

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
	"github.com/MiyazakiTakara/sakura-ops/internal/agentident/secretfile"
	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/enrollment"
)

// Limits.
const (
	MaxClaimBody  = 16 << 10
	MaxSmallBody  = 1 << 10
	maxInFlight   = 64
	maxHeaderSize = 8 << 10
	// maxSlotsPerSource is how many requests of one source (an IPv4 address, an IPv6 /64) may be in flight at once. The listener has
	// maxInFlight slots in total; without this cap one source holding slow bodies could take all of them.
	maxSlotsPerSource = 4
)

// smallBodyDeadline bounds how long a body of at most 1 KiB (status, certificate) may take to arrive. A variable only for tests.
var smallBodyDeadline = 3 * time.Second

// Route describes one registered route for tests and documentation.
type Route struct {
	Method, Pattern string
	MaxBody         int64
}

// Options of the handler.
type Options struct {
	Log *slog.Logger
	// NewRequestID returns a correlation id (default: random hex).
	NewRequestID func() string
}

type handler struct {
	svc    *enrollment.AgentService
	log    *slog.Logger
	rid    func() string
	mux    *http.ServeMux
	routes []Route
	sem    chan struct{}

	slotMu sync.Mutex
	slots  map[string]int // in-flight requests per source key; an entry exists only while it is above zero
}

func (h *handler) acquire(key string) bool {
	h.slotMu.Lock()
	defer h.slotMu.Unlock()
	if h.slots[key] >= maxSlotsPerSource {
		return false
	}
	h.slots[key]++
	return true
}

func (h *handler) release(key string) {
	h.slotMu.Lock()
	defer h.slotMu.Unlock()
	if h.slots[key] <= 1 {
		delete(h.slots, key)
		return
	}
	h.slots[key]--
}

// New builds the handler. It serves exactly the claim, status and certificate routes.
func New(svc *enrollment.AgentService, o Options) http.Handler {
	h := &handler{svc: svc, log: o.Log, rid: o.NewRequestID, mux: http.NewServeMux(), sem: make(chan struct{}, maxInFlight), slots: map[string]int{}}
	if h.log == nil {
		h.log = slog.New(slog.DiscardHandler)
	}
	if h.rid == nil {
		h.rid = newRequestID
	}
	h.route("/enroll/v1/enrollments/{enrollment_id}/claim", MaxClaimBody, h.claim)
	h.route("/enroll/v1/attempts/{attempt_id}/status", MaxSmallBody, h.status)
	h.route("/enroll/v1/attempts/{attempt_id}/certificate", MaxSmallBody, h.certificate)
	h.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
	})
	return h
}

// Routes returns the route table of a handler built by New (nil for any other handler).
func Routes(h http.Handler) []Route {
	if x, ok := h.(*handler); ok {
		return append([]Route(nil), x.routes...)
	}
	return nil
}

func (h *handler) route(path string, maxBody int64, fn func(w http.ResponseWriter, r *http.Request)) {
	h.routes = append(h.routes, Route{Method: http.MethodPost, Pattern: path, MaxBody: maxBody})
	h.mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		if maxBody <= MaxSmallBody {
			_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(smallBodyDeadline))
		}
		fn(w, r)
	})
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	hd := w.Header()
	hd.Set("X-Request-ID", h.rid())
	hd.Set("Cache-Control", "no-store")
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Referrer-Policy", "no-referrer")
	hd.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	hd.Set("X-Frame-Options", "DENY")
	// Per-source admission BEFORE a slot is taken and before any body is read: the request rate of the source, then its share of the
	// slots. A source that holds slow bodies runs out of its own slots, never of the listener's.
	src := source(r)
	if err := h.svc.AllowSource(src); err != nil {
		h.fail(w, err)
		return
	}
	key := enrollment.SourceKey(src)
	if !h.acquire(key) {
		hd.Set("Retry-After", "1")
		writeError(w, http.StatusTooManyRequests, "rate_limited", "Too many requests in flight from this source.")
		return
	}
	defer h.release(key)
	select {
	case h.sem <- struct{}{}:
		defer func() { <-h.sem }()
	default:
		hd.Set("Retry-After", "1")
		writeError(w, http.StatusServiceUnavailable, "busy", "Busy. Try again shortly.")
		return
	}
	// The route patterns are literal; a path that is not already in canonical form must not be redirected to one (the mux would
	// answer 301), and a query string has no meaning here: a secret must never travel in a URL.
	if r.URL.RawQuery != "" || r.URL.Path != cleanPath(r.URL.Path) || strings.Contains(r.URL.RawPath, "%") {
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
		return
	}
	h.mux.ServeHTTP(&noRedirect{ResponseWriter: w}, r)
}

func cleanPath(p string) string {
	if p == "" || p[0] != '/' || strings.Contains(p, "//") || strings.Contains(p, "/.") || strings.HasSuffix(p, "/") {
		return "\x00"
	}
	return p
}

// noRedirect turns any 3xx a lower layer would write into a plain 404: this listener never redirects (an agent must never be
// sent to another origin with a credential in hand).
type noRedirect struct{ http.ResponseWriter }

// Unwrap lets http.ResponseController reach the connection (read deadlines).
func (n *noRedirect) Unwrap() http.ResponseWriter { return n.ResponseWriter }

func (n *noRedirect) WriteHeader(code int) {
	if code >= 300 && code < 400 {
		n.Header().Del("Location")
		n.Header().Set("Content-Type", "application/json")
		n.ResponseWriter.WriteHeader(http.StatusNotFound)
		_, _ = n.ResponseWriter.Write([]byte(`{"code":"not_found","message":"Not found.","request_id":"` + n.Header().Get("X-Request-ID") + `"}` + "\n"))
		return
	}
	n.ResponseWriter.WriteHeader(code)
}

func (n *noRedirect) Write(b []byte) (int, error) {
	if n.Header().Get("Content-Type") == "" {
		n.Header().Set("Content-Type", "application/json")
	}
	return n.ResponseWriter.Write(b)
}

func newRequestID() string { return enrollment.RandomID() }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, apitypes.Error{Code: code, Message: message, RequestId: w.Header().Get("X-Request-ID")})
}

// source is the TCP peer only: nothing a client sends names its address.
func source(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// bearer extracts the credential: exactly one Authorization header, scheme Bearer, one token. Anything else is "no credential".
func bearer(r *http.Request) (string, bool) {
	v := r.Header.Values("Authorization")
	if len(v) != 1 {
		return "", false
	}
	scheme, tok, ok := strings.Cut(v[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || tok == "" || strings.ContainsAny(tok, " \t") {
		return "", false
	}
	return tok, true
}

// readJSON decodes one strict JSON object: application/json, the route's size limit, no unknown member, no trailing data.
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json.")
		return false
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == nil && dec.More() {
		err = errors.New("trailing data")
	}
	if err == nil {
		if _, terr := dec.Token(); terr != io.EOF {
			err = errors.New("trailing data")
		}
	}
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "The request body is too large.")
			return false
		}
		writeError(w, http.StatusBadRequest, "bad_request", "Malformed request body.")
		return false
	}
	return true
}

func (h *handler) fail(w http.ResponseWriter, err error) {
	var rate *enrollment.RateError
	var se *enrollment.StateError
	var ie *agentident.Error
	switch {
	case errors.As(err, &rate):
		secs := int(rate.RetryAfter/time.Second) + 1
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeError(w, http.StatusTooManyRequests, "rate_limited", "Too many requests. Wait and try again.")
	case errors.Is(err, enrollment.ErrInvalidCredential):
		writeError(w, http.StatusUnauthorized, "invalid_credential", "Invalid token or credential.")
	case errors.Is(err, enrollment.ErrBadProof):
		writeError(w, http.StatusUnauthorized, "invalid_proof", "The proof of possession does not verify.")
	case errors.Is(err, enrollment.ErrKeyReused):
		writeError(w, http.StatusConflict, "key_reused", "This key already belongs to another enrollment. Generate a new key.")
	case errors.As(err, &ie):
		writeError(w, http.StatusUnprocessableEntity, ie.Code, "The certificate request is not acceptable.")
	case errors.As(err, &se):
		h.state(w, se.State)
	case errors.Is(err, enrollment.ErrUnavailable):
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusServiceUnavailable, "unavailable", "The certificate cannot be issued now. Try again shortly.")
	default:
		h.log.Error("enrollment request failed", "request_id", w.Header().Get("X-Request-ID"))
		writeError(w, http.StatusServiceUnavailable, "unavailable", "The service is temporarily unavailable.")
	}
}

// state maps the state of an enrollment that cannot take the step to what the host should do about it.
func (h *handler) state(w http.ResponseWriter, st string) {
	switch st {
	case enrollment.StateExpired:
		writeError(w, http.StatusGone, "attempt_expired", "The enrollment expired. Ask the administrator for a new invite.")
	case enrollment.StateRevoked, enrollment.StateRejected, enrollment.StateActive:
		writeError(w, http.StatusGone, "enrollment_closed", "This enrollment is closed. Ask the administrator for a new invite.")
	default:
		writeError(w, http.StatusConflict, "not_approved", "The enrollment is not approved yet.")
	}
}

func (h *handler) claim(w http.ResponseWriter, r *http.Request) {
	tok, ok := bearer(r)
	var req apitypes.ClaimEnrollmentRequest
	if !readJSON(w, r, &req) {
		return
	}
	if !ok {
		h.fail(w, enrollment.ErrInvalidCredential)
		return
	}
	res, err := h.svc.Claim(r.Context(), enrollment.ClaimRequest{InviteID: r.PathValue("enrollment_id"), Token: tok, CSRPEM: req.CsrPem,
		Source: source(r), RequestID: w.Header().Get("X-Request-ID")})
	if err != nil {
		var se *enrollment.StateError
		if errors.As(err, &se) { // a holder of the right token learns why it cannot be used
			switch se.State {
			case enrollment.StateExpired:
				writeError(w, http.StatusGone, "invite_expired", "The invite expired. Ask the administrator for a new one.")
			case enrollment.StateRevoked, enrollment.StateRejected:
				writeError(w, http.StatusGone, "invite_revoked", "The invite was revoked. Ask the administrator for a new one.")
			default:
				writeError(w, http.StatusConflict, "invite_consumed", "The invite was already used. A token works once; ask the administrator for a new invite.")
			}
			return
		}
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, apitypes.ClaimEnrollmentResponse{AttemptId: res.AttemptID, AttemptCredential: res.Credential, ExpiresAt: res.ExpiresAt,
		State: apitypes.ClaimEnrollmentResponseStatePendingVerification})
}

func (h *handler) status(w http.ResponseWriter, r *http.Request) {
	cred, ok := bearer(r)
	var req struct{}
	if !readJSON(w, r, &req) {
		return
	}
	if !ok {
		h.fail(w, enrollment.ErrInvalidCredential)
		return
	}
	res, err := h.svc.Status(r.Context(), source(r), r.PathValue("attempt_id"), cred)
	if err != nil {
		h.fail(w, err)
		return
	}
	out := apitypes.AttemptStatus{State: apitypes.EnrollmentState(res.State), NonceExpiresAt: res.NonceExpiresAt}
	if res.Nonce != "" {
		out.Nonce = &res.Nonce
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *handler) certificate(w http.ResponseWriter, r *http.Request) {
	cred, ok := bearer(r)
	var req apitypes.FetchCertificateRequest
	if !readJSON(w, r, &req) {
		return
	}
	if !ok {
		h.fail(w, enrollment.ErrInvalidCredential)
		return
	}
	res, err := h.svc.Certificate(r.Context(), source(r), r.PathValue("attempt_id"), cred, req.Nonce, req.Signature, w.Header().Get("X-Request-ID"))
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, apitypes.EnrollmentCertificate{AgentId: res.AgentID, HostId: res.HostID, CertificatePem: res.CertPEM, CaPem: res.ChainPEM, Serial: res.Serial,
		IssuerKeyId: res.IssuerKeyID, NotBefore: res.NotBefore, NotAfter: res.NotAfter})
}

// TLSConfig loads the listener's server certificate and key (the key file must be a regular file, not a symlink, owned by this
// user and mode 0600 or stricter; the certificate file not writable by others) and returns a configuration with TLS 1.2 as the
// floor, no session tickets issue and no client certificate request: the agent authenticates with a secret, not with a certificate it
// does not have yet.
func TLSConfig(certFile, keyFile string) (*tls.Config, error) {
	certPEM, err := secretfile.ReadPublic(certFile, 64<<10)
	if err != nil {
		return nil, errors.New("enrollment TLS certificate file: " + err.Error())
	}
	keyPEM, err := secretfile.ReadPrivate(keyFile, 16<<10)
	if err != nil {
		return nil, errors.New("enrollment TLS key file: " + err.Error())
	}
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, errors.New("enrollment TLS certificate and key do not form a pair")
	}
	return &tls.Config{Certificates: []tls.Certificate{c}, MinVersion: tls.VersionTLS12, ClientAuth: tls.NoClientCert, SessionTicketsDisabled: true}, nil
}

// NewServer returns the HTTPS server for h. Timeouts and header sizes are small: this is an unauthenticated surface.
func NewServer(addr string, h http.Handler, cfg *tls.Config) *http.Server {
	return &http.Server{Addr: addr, Handler: h, TLSConfig: cfg, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: maxHeaderSize}
}
