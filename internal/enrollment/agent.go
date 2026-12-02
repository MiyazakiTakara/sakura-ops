package enrollment

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
)

// Agent-facing errors. The HTTP layer maps them to stable codes; none of them tells an unauthenticated caller whether an invite or an
// attempt exists: an unknown id, a malformed secret and a wrong secret are all ErrInvalidCredential.
var (
	ErrInvalidCredential = errors.New("enrollment: invalid token or credential")
	ErrRateLimited       = errors.New("enrollment: rate limited")
	ErrBadProof          = errors.New("enrollment: the proof of possession does not verify")
	ErrKeyReused         = errors.New("enrollment: the key was already used for an enrollment")
	ErrUnavailable       = errors.New("enrollment: the certificate cannot be issued now")
	ErrNotApproved       = errors.New("enrollment: not approved")
)

// StateError reports an enrollment that cannot take the step: the state it is in. It is returned only to a caller that holds the
// right secret.
type StateError struct{ State string }

func (e *StateError) Error() string { return "enrollment: in state " + e.State }

// RateError carries how long to wait.
type RateError struct{ RetryAfter time.Duration }

func (e *RateError) Error() string { return ErrRateLimited.Error() }
func (e *RateError) Unwrap() error { return ErrRateLimited }

// ClaimParams is what the store needs to consume an invite.
type ClaimParams struct {
	InviteID            string
	TokenHash           []byte
	Now                 time.Time
	CredentialHash      []byte
	CredentialExpiresAt time.Time
	CSRPEM, Fingerprint string
	Source, RequestID   string
}

// Claimed is the store's answer to a claim.
type Claimed struct {
	AttemptID string
	ExpiresAt time.Time
}

// AttemptRecord is the stored attempt with its invite's effective state (expired when an open enrollment is past its deadline).
type AttemptRecord struct {
	AttemptID, InviteID, HostID, AgentID string
	State                                string
	CredentialHash                       []byte
	CredentialExpiresAt                  time.Time
	CSRPEM, Fingerprint                  string
	CertSerial                           string
}

// CertRecord is an issued certificate as the registry holds it (public data).
type CertRecord struct {
	DER                 []byte
	Serial, IssuerKeyID string
	NotBefore, NotAfter time.Time
	Revoked             bool
}

// AgentStore is the part of the persistence the host-facing service uses.
type AgentStore interface {
	// ClaimInvite atomically consumes the invite: it checks the token hash in constant time under the row lock, requires state
	// issued and the claim deadline, moves it issued -> claimed -> pending_verification, stores the attempt and writes the audit row,
	// in one transaction. At most one concurrent claim succeeds. ErrInvalidCredential, *StateError, ErrKeyReused.
	ClaimInvite(ctx context.Context, p ClaimParams, ev auth.AuditEvent) (Claimed, error)
	// GetAttempt returns the attempt and the invite's effective state; ErrInvalidCredential when it does not exist.
	GetAttempt(ctx context.Context, now time.Time, attemptID string) (AttemptRecord, error)
	// IssueNonce stores the single outstanding challenge, only while the enrollment is approved and the attempt unexpired.
	IssueNonce(ctx context.Context, now time.Time, attemptID string, nonceHash []byte, expires time.Time) error
	// ConsumeNonce checks and clears the challenge in a transaction that re-checks state and deadline under the invite's row lock.
	// ErrBadProof when it is absent, spent, expired or different; *StateError when the enrollment is no longer approved.
	ConsumeNonce(ctx context.Context, now time.Time, attemptID string, nonceHash []byte) error
	// FindCertificate returns the certificate already issued for this agent and key, if any.
	FindCertificate(ctx context.Context, agentID, fingerprint string) (CertRecord, bool, error)
	// RecordCertificate notes the certificate on the attempt (once) and writes agent.cert_issue the first time.
	RecordCertificate(ctx context.Context, now time.Time, attemptID string, c CertRecord, source, requestID string) error
}

// Issuer asks the issuer process for a certificate (the hub's adapter over internal/issuerwire.Client lives in cmd/sakuraops-server, so
// this package, which the gateway links through internal/store, links no issuer client). A refusal of the issuer is an *IssuerRefusal.
type Issuer interface {
	Issue(ctx context.Context, agentID, csrPEM string) (IssuedCert, error)
	Info(ctx context.Context) (caPEM, issuerKeyID string, err error)
}

// IssuedCert is what the issuer returned.
type IssuedCert struct{ CertPEM, ChainPEM, Serial, IssuerKeyID string }

// Issuer refusal codes the service reacts to (the same strings as the issuer's wire protocol).
const (
	RefusalIdentityRevoked = "identity_revoked"
	RefusalAgentNotFound   = "agent_not_found"
	RefusalHostNotEligible = "host_not_eligible"
	RefusalKeyReused       = "key_reused"
)

// IssuerRefusal is a refusal by the issuer.
type IssuerRefusal struct{ Code string }

func (r *IssuerRefusal) Error() string { return "issuer refused: " + r.Code }

// RateConfig sets the request limits per fixed window. Zero values take the defaults.
type RateConfig struct {
	Window        time.Duration // default 1 minute
	PerSource     int           // all requests of one source address; default 120
	PerInvite     int           // claims naming one invite id; default 20
	PerAttempt    int           // status and certificate requests naming one attempt id; default 30
	MaxTrackedKey int           // per limiter; default 10000
}

// AgentConfig of the host-facing service.
type AgentConfig struct {
	Now    func() time.Time
	Rand   io.Reader
	Issuer Issuer
	Rate   RateConfig
}

// AgentService is the host-facing use-case layer: no session, no user, only a token or an attempt credential.
type AgentService struct {
	st      AgentStore
	cfg     AgentConfig
	log     *slog.Logger
	source  *Limiter
	invite  *Limiter
	attempt *Limiter
}

// NewAgent validates the configuration.
func NewAgent(st AgentStore, cfg AgentConfig, log *slog.Logger) (*AgentService, error) {
	if cfg.Issuer == nil {
		return nil, errors.New("enrollment: an issuer client is required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Rand == nil {
		cfg.Rand = rand.Reader
	}
	r := &cfg.Rate
	if r.Window == 0 {
		r.Window = time.Minute
	}
	if r.PerSource == 0 {
		r.PerSource = 120
	}
	if r.PerInvite == 0 {
		r.PerInvite = 20
	}
	if r.PerAttempt == 0 {
		r.PerAttempt = 30
	}
	if r.MaxTrackedKey == 0 {
		r.MaxTrackedKey = 10000
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &AgentService{st: st, cfg: cfg, log: log,
		source:  NewLimiter(r.PerSource, r.Window, r.MaxTrackedKey),
		invite:  NewLimiter(r.PerInvite, r.Window, r.MaxTrackedKey),
		attempt: NewLimiter(r.PerAttempt, r.Window, r.MaxTrackedKey)}, nil
}

func (s *AgentService) now() time.Time { return s.cfg.Now().UTC() }

// AllowSource counts one request of a source against its per-source budget. The HTTP layer calls it first, before it takes a slot or
// reads a body, so the per-id limiters below are only reached by requests the source may still make (spraying random ids is
// bounded by this budget). IPv6 sources are counted by /64.
func (s *AgentService) AllowSource(source string) error {
	return s.limit(s.source, "src:"+SourceKey(source))
}

func (s *AgentService) limit(l *Limiter, key string) error {
	if ok, wait := l.Allow(key, s.now()); !ok {
		return &RateError{RetryAfter: wait}
	}
	return nil
}

// ClaimRequest is a claim as the HTTP layer parsed it. Token comes from the Authorization header only.
type ClaimRequest struct {
	InviteID, Token, CSRPEM string
	Source, RequestID       string
}

// ClaimResult is declarative only: the attempt and the credential for status and certificate, never a certificate or a grant.
type ClaimResult struct {
	AttemptID  string
	Credential string
	ExpiresAt  time.Time
	State      string
}

// Claim consumes an invite with its token and binds the CSR's key to the attempt. The token is checked before anything is stored;
// a request that fails any check consumes nothing.
func (s *AgentService) Claim(ctx context.Context, r ClaimRequest) (ClaimResult, error) {
	if !isUUID(r.InviteID) || r.InviteID != lower(r.InviteID) || !ValidToken(r.Token) {
		return ClaimResult{}, ErrInvalidCredential
	}
	if err := s.limit(s.invite, "inv:"+r.InviteID); err != nil {
		return ClaimResult{}, err
	}
	info, err := agentident.ParseEnrollCSR(r.CSRPEM)
	if err != nil {
		return ClaimResult{}, err
	}
	cred, credHash, err := newSecret(s.cfg.Rand, credPrefix)
	if err != nil {
		return ClaimResult{}, err
	}
	now := s.now()
	ev := auth.AuditEvent{OccurredAt: now, Action: "enrollment.claim", Result: auth.ResultSuccess, Code: "ok", ClientAddr: r.Source, RequestID: r.RequestID,
		Details: map[string]string{}}
	c, err := s.st.ClaimInvite(ctx, ClaimParams{InviteID: r.InviteID, TokenHash: HashSecret(r.Token), Now: now, CredentialHash: credHash,
		CredentialExpiresAt: now.Add(AttemptTTL), CSRPEM: r.CSRPEM, Fingerprint: info.Fingerprint, Source: r.Source, RequestID: r.RequestID}, ev)
	if err != nil {
		return ClaimResult{}, err
	}
	return ClaimResult{AttemptID: c.AttemptID, Credential: cred, ExpiresAt: c.ExpiresAt, State: StatePendingVerification}, nil
}

func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'F' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// authAttempt finds the attempt and checks the credential in constant time. An unknown attempt, a malformed credential and a
// wrong one are the same error. A right credential past its deadline is a *StateError{expired}.
func (s *AgentService) authAttempt(ctx context.Context, source, attemptID, credential string) (AttemptRecord, error) {
	if !isUUID(attemptID) || attemptID != lower(attemptID) || !ValidCredential(credential) {
		return AttemptRecord{}, ErrInvalidCredential
	}
	if err := s.limit(s.attempt, "att:"+attemptID); err != nil {
		return AttemptRecord{}, err
	}
	now := s.now()
	rec, err := s.st.GetAttempt(ctx, now, attemptID)
	if err != nil {
		if errors.Is(err, ErrInvalidCredential) {
			// Equalise the work of a miss with a hit's.
			_ = subtle.ConstantTimeCompare(HashSecret(credential), make([]byte, 32))
		}
		return AttemptRecord{}, err
	}
	if subtle.ConstantTimeCompare(HashSecret(credential), rec.CredentialHash) != 1 {
		return AttemptRecord{}, ErrInvalidCredential
	}
	if !now.Before(rec.CredentialExpiresAt) && rec.State != StateActive {
		rec.State = StateExpired
	}
	return rec, nil
}

// StatusResult is what a host learns while it waits: the state and, once approved, the single-use challenge to sign.
type StatusResult struct {
	State          string
	Nonce          string // base64url, only when approved
	NonceExpiresAt *time.Time
}

// Status reports the state of the attempt. While the enrollment is approved it also issues a fresh proof-of-possession challenge
// (replacing any earlier one). It never reveals the key fingerprint, the administrator or the reason of a closure.
func (s *AgentService) Status(ctx context.Context, source, attemptID, credential string) (StatusResult, error) {
	rec, err := s.authAttempt(ctx, source, attemptID, credential)
	if err != nil {
		return StatusResult{}, err
	}
	if rec.State == StateExpired {
		return StatusResult{}, &StateError{State: StateExpired}
	}
	if rec.State != StateApproved {
		return StatusResult{State: rec.State}, nil
	}
	nonce := make([]byte, 32)
	if _, err := io.ReadFull(s.cfg.Rand, nonce); err != nil {
		return StatusResult{}, err
	}
	now := s.now()
	exp := now.Add(NonceTTL)
	if exp.After(rec.CredentialExpiresAt) {
		exp = rec.CredentialExpiresAt
	}
	if err := s.st.IssueNonce(ctx, now, attemptID, hashBytes(nonce), exp); err != nil {
		var se *StateError
		if errors.As(err, &se) {
			return StatusResult{State: se.State}, nil
		}
		return StatusResult{}, err
	}
	return StatusResult{State: StateApproved, Nonce: base64.RawURLEncoding.EncodeToString(nonce), NonceExpiresAt: &exp}, nil
}

// CertificateResult is the agent's certificate with the ids it must write into its configuration.
type CertificateResult struct {
	AgentID, HostID     string
	CertPEM, ChainPEM   string
	Serial, IssuerKeyID string
	NotBefore, NotAfter time.Time
}

// Certificate hands over the certificate of an approved enrollment to the holder of the attempt credential who proves possession of
// the claimed key: a signature, with that key, over the attempt id, the server's single-use nonce and the key fingerprint.
// The first successful call asks the issuer (identity, host state and key reuse are re-checked there); a repeat after a lost
// response, with a new challenge, returns the same certificate. After activation, revocation or expiry nothing is returned.
func (s *AgentService) Certificate(ctx context.Context, source, attemptID, credential, nonceB64, sigB64, requestID string) (CertificateResult, error) {
	rec, err := s.authAttempt(ctx, source, attemptID, credential)
	if err != nil {
		return CertificateResult{}, err
	}
	if rec.State != StateApproved {
		return CertificateResult{}, &StateError{State: rec.State}
	}
	nonce, err1 := base64.RawURLEncoding.Strict().DecodeString(nonceB64)
	sig, err2 := base64.RawURLEncoding.Strict().DecodeString(sigB64)
	if err1 != nil || err2 != nil || len(nonce) != 32 || len(sig) == 0 {
		return CertificateResult{}, ErrBadProof
	}
	info, err := agentident.ParseEnrollCSR(rec.CSRPEM)
	if err != nil {
		return CertificateResult{}, ErrUnavailable // the stored request was valid when claimed; never happens
	}
	if !agentident.VerifyPoP(info.Public, agentident.PoPMessage(attemptID, nonce, rec.Fingerprint), sig) {
		return CertificateResult{}, ErrBadProof
	}
	now := s.now()
	if err := s.st.ConsumeNonce(ctx, now, attemptID, hashBytes(nonce)); err != nil {
		return CertificateResult{}, err
	}
	if c, ok, err := s.st.FindCertificate(ctx, rec.AgentID, rec.Fingerprint); err != nil {
		return CertificateResult{}, err
	} else if ok {
		return s.result(ctx, rec, c, attemptID, source, requestID)
	}
	iss, err := s.cfg.Issuer.Issue(ctx, rec.AgentID, rec.CSRPEM)
	if err != nil {
		var ref *IssuerRefusal
		if errors.As(err, &ref) {
			switch ref.Code {
			case RefusalIdentityRevoked, RefusalAgentNotFound, RefusalHostNotEligible:
				return CertificateResult{}, &StateError{State: StateRevoked}
			case RefusalKeyReused:
				// A concurrent fetch of the same attempt won the race: its certificate is the answer.
				if c, ok, ferr := s.st.FindCertificate(ctx, rec.AgentID, rec.Fingerprint); ferr == nil && ok {
					return s.result(ctx, rec, c, attemptID, source, requestID)
				}
				return CertificateResult{}, ErrKeyReused
			}
		}
		s.log.Error("issuer call failed", "enrollment", rec.InviteID, "refusal", refusalCode(err))
		return CertificateResult{}, ErrUnavailable
	}
	serial := iss.Serial
	c, ok, err := s.st.FindCertificate(ctx, rec.AgentID, rec.Fingerprint)
	if err != nil || !ok || c.Serial != serial {
		s.log.Error("a certificate the issuer returned is not in the registry", "enrollment", rec.InviteID)
		return CertificateResult{}, ErrUnavailable
	}
	return s.resultWith(ctx, rec, c, iss.CertPEM, iss.ChainPEM, attemptID, source, requestID)
}

func refusalCode(err error) string {
	var ref *IssuerRefusal
	if errors.As(err, &ref) {
		return ref.Code
	}
	return "transport"
}

func (s *AgentService) result(ctx context.Context, rec AttemptRecord, c CertRecord, attemptID, source, requestID string) (CertificateResult, error) {
	chain, _, err := s.cfg.Issuer.Info(ctx)
	if err != nil {
		s.log.Error("issuer info failed", "refusal", refusalCode(err))
		return CertificateResult{}, ErrUnavailable
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.DER}))
	return s.resultWith(ctx, rec, c, certPEM, chain, attemptID, source, requestID)
}

func (s *AgentService) resultWith(ctx context.Context, rec AttemptRecord, c CertRecord, certPEM, chainPEM, attemptID, source, requestID string) (CertificateResult, error) {
	if c.Revoked {
		return CertificateResult{}, &StateError{State: StateRevoked}
	}
	if err := s.st.RecordCertificate(ctx, s.now(), attemptID, c, source, requestID); err != nil {
		return CertificateResult{}, err
	}
	return CertificateResult{AgentID: rec.AgentID, HostID: rec.HostID, CertPEM: certPEM, ChainPEM: chainPEM, Serial: c.Serial, IssuerKeyID: c.IssuerKeyID,
		NotBefore: c.NotBefore, NotAfter: c.NotAfter}, nil
}

func hashBytes(b []byte) []byte { return HashSecret(string(b)) }
