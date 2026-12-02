// Package enrollment is the hub-side use-case layer of agent enrollment (NEXT-023, docs/05-enrollment.md): an administrator
// issues an invite for one intended host, an agent claims it once with the token and a certificate request, the administrator
// approves it after comparing the key fingerprint with the one the host's own console shows, and the agent then fetches its
// certificate (issued by the separate issuer process, never here) with a short-lived attempt credential and a proof of possession.
//
// Two services share the store: Service (the administrator, session only: enrollment.manage globally plus a fresh password
// confirmation for every mutation, audited in the same transaction) and AgentService (the host: a token or an attempt credential,
// no session, no user). They run behind two different listeners (internal/httpserver and internal/enrollhttp). The package holds
// no key and no CA code; certificates come from the issuer's socket (internal/issuerwire).
package enrollment

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
	"github.com/MiyazakiTakara/sakura-ops/internal/agents"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/hosts"
)

// States of an enrollment (the database CHECK is the same list). Expired is also derived: an open enrollment past its deadline
// is reported as expired even before a transaction has recorded it.
const (
	StateIssued              = "issued"
	StateClaimed             = "claimed"
	StatePendingVerification = "pending_verification"
	StateApproved            = "approved"
	StateActive              = "active"
	StateExpired             = "expired"
	StateRevoked             = "revoked"
	StateRejected            = "rejected"
)

// Limits. The database CHECKs repeat the hard bounds.
const (
	DefaultTTL    = 15 * time.Minute // docs/05: the proposed invite expiry
	MinTTL        = time.Minute
	MaxTTL        = time.Hour
	AttemptTTL    = 30 * time.Minute // the attempt credential: from the claim, bounds approval and the certificate fetch
	NonceTTL      = 2 * time.Minute  // one proof-of-possession challenge
	MaxMismatches = 3                // the third wrong fingerprint rejects the enrollment
	tokenBytes    = 32               // 256 bits
	tokenPrefix   = "enr_"
	credPrefix    = "att_"
)

var (
	tokenRE = regexp.MustCompile(`^enr_[A-Za-z0-9_-]{43}$`)
	credRE  = regexp.MustCompile(`^att_[A-Za-z0-9_-]{43}$`)
)

// Administrator errors. The HTTP layer maps each to a stable code.
var (
	ErrInvalidState        = errors.New("enrollment: not allowed in the current state")
	ErrInviteExists        = errors.New("enrollment: the host already has an open invite")
	ErrExpired             = errors.New("enrollment: expired")
	ErrFingerprintMismatch = errors.New("enrollment: the fingerprint does not match the key that was claimed")
	ErrRejected            = errors.New("enrollment: rejected after repeated fingerprint mismatches")
)

// Invite is the administrator's view. It never carries the token (shown once at creation) or the credential, and the key
// fingerprint of the claimed request only after approval: before it the operator must read it from the host's own console and
// type it, so that approving is a comparison and not a copy from this very screen.
type Invite struct {
	ID, HostID, State                  string
	CreatedAt, ExpiresAt               time.Time
	CreatedBy                          string
	ClaimedAt, ApprovedAt, ActivatedAt *time.Time
	ClosedAt                           *time.Time
	ApprovedBy, AgentID, ClosedReason  string
	Mismatches                         int
	Attempt                            *Attempt
}

// Attempt is the claimed request of an invite.
type Attempt struct {
	ID          string
	SourceAddr  string
	ExpiresAt   time.Time // the attempt credential's deadline: approval and the certificate fetch happen before it
	Fingerprint string    // only once approved
	CertSerial  string    // once the issuer has issued the certificate
}

// Created is the result of creating an invite: the token is shown here and never again.
type Created struct {
	Invite Invite
	Token  string
}

// Filter of a list.
type Filter struct {
	HostID string // "" = every visible host
}

// NewInvite is what the store inserts.
type NewInvite struct {
	HostID    string
	TokenHash []byte
	ExpiresAt time.Time
}

// Store is the persistence; internal/store implements it. Every administrator mutation runs in one transaction (advisory lock,
// actor recheck, host row lock for visibility and ordering, the change, the audit row). Lock order: host, identity, invite.
type Store interface {
	// CreateInvite: the host must be pending or active, visible to the actor, without an active identity or an open invite
	// (ErrInviteExists, agents.ErrIdentityExists, hosts.ErrRetired, hosts.ErrInvalidState, admin.ErrNotFound).
	CreateInvite(ctx context.Context, c admin.Check, n NewInvite, ev auth.AuditEvent) (Invite, error)
	GetInvite(ctx context.Context, now time.Time, vis authz.Visibility, id string) (Invite, error) // admin.ErrNotFound
	ListInvites(ctx context.Context, now time.Time, vis authz.Visibility, f Filter, after admin.Cursor, limit int) ([]Invite, error)
	// RevokeInvite closes an open invite (and revokes the identity an approval created) by an administrator.
	// ErrInvalidState when it is not open; admin.ErrNotFound.
	RevokeInvite(ctx context.Context, c admin.Check, id, reason string, ev auth.AuditEvent) (Invite, error)
	// ApproveInvite compares the canonical fingerprint with the claimed key's, re-checks expiry, state and host inside the
	// transaction and creates the agent identity. ErrFingerprintMismatch / ErrRejected commit the counter (and the audit row)
	// before they are returned; ErrExpired commits the expiry.
	ApproveInvite(ctx context.Context, c admin.Check, id, fingerprint string, ev auth.AuditEvent) (Invite, error)
	RecordAudit(ctx context.Context, ev auth.AuditEvent) error

	AgentStore
}

// Config of the administrator service.
type Config struct {
	ReauthWindow time.Duration // default admin.DefaultReauthWindow
	Now          func() time.Time
	Rand         io.Reader // default crypto/rand
}

// Service is the administrator use-case layer.
type Service struct {
	st  Store
	cfg Config
	log *slog.Logger
}

// New validates the configuration.
func New(st Store, cfg Config, log *slog.Logger) (*Service, error) {
	if cfg.ReauthWindow == 0 {
		cfg.ReauthWindow = admin.DefaultReauthWindow
	}
	if cfg.ReauthWindow < time.Minute || cfg.ReauthWindow > 15*time.Minute {
		return nil, errors.New("enrollment: reauth window must be between 1 and 15 minutes")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Rand == nil {
		cfg.Rand = rand.Reader
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Service{st: st, cfg: cfg, log: log}, nil
}

func (s *Service) now() time.Time { return s.cfg.Now().UTC() }

func (s *Service) check(a admin.Actor) admin.Check {
	return admin.Check{Actor: a, Now: s.now(), ReauthWindow: s.cfg.ReauthWindow}
}

func (s *Service) event(a admin.Actor, action string) auth.AuditEvent {
	return auth.AuditEvent{OccurredAt: s.now(), ActorUserID: a.UserID, Action: action, Result: auth.ResultSuccess, Code: "ok",
		ClientAddr: a.ClientAddr, RequestID: a.RequestID, Details: map[string]string{}}
}

// fail records a refused mutation (best effort; fixed codes and a well-formed id only, never a typed value).
func (s *Service) fail(ctx context.Context, a admin.Actor, action, key, id string, err error) error {
	if code := failureCode(err); code != "" {
		d := map[string]string{}
		if isUUID(id) {
			d[key] = strings.ToLower(id)
		}
		ev := s.event(a, action)
		ev.Result, ev.Code, ev.Details = auth.ResultFailure, code, d
		if aerr := s.st.RecordAudit(ctx, ev); aerr != nil {
			s.log.Error("audit write failed", "action", action, "code", code)
		}
	}
	return err
}

func failureCode(err error) string {
	var den *admin.DeniedError
	var val *admin.ValidationError
	switch {
	case errors.As(err, &den):
		return den.Decision.Code
	case errors.As(err, &val):
		return "invalid_" + val.Code
	case errors.Is(err, admin.ErrReauthRequired):
		return authz.CodeReauthRequired
	case errors.Is(err, ErrInvalidState):
		return "invalid_state"
	case errors.Is(err, ErrInviteExists):
		return "invite_exists"
	case errors.Is(err, agents.ErrIdentityExists):
		return "identity_exists"
	case errors.Is(err, hosts.ErrRetired):
		return "host_retired"
	case errors.Is(err, hosts.ErrInvalidState):
		return "host_state"
	case errors.Is(err, admin.ErrNotFound):
		return "not_found"
	case errors.Is(err, ErrExpired):
		return "expired"
	}
	return "" // a fingerprint mismatch is audited by the transaction itself; infrastructure errors are logged by the caller
}

func isUUID(s string) bool { return agentident.IsUUID(strings.ToLower(s)) }

// NewToken returns a fresh token and its hash. The token is 256 random bits; the hash is its SHA-256 (the token has far
// more entropy than any password, so a plain hash is the right storage: nothing to brute-force).
func newSecret(r io.Reader, prefix string) (secret string, hash []byte, err error) {
	b := make([]byte, tokenBytes)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", nil, err
	}
	secret = prefix + base64.RawURLEncoding.EncodeToString(b)
	return secret, HashSecret(secret), nil
}

// HashSecret is the stored form of a token or an attempt credential.
func HashSecret(secret string) []byte {
	h := sha256.Sum256([]byte(secret))
	return h[:]
}

// ValidToken reports whether s has the shape of an enrollment token (it says nothing about validity).
func ValidToken(s string) bool { return tokenRE.MatchString(s) }

// ValidCredential reports whether s has the shape of an attempt credential.
func ValidCredential(s string) bool { return credRE.MatchString(s) }

// Create issues an invite for an existing host. Needs enrollment.manage globally and a fresh password confirmation. ttl 0 is the
// default (15 minutes); anything outside 1 minute to 1 hour is refused. The token is in the result and nowhere else.
func (s *Service) Create(ctx context.Context, a admin.Actor, hostID string, ttl time.Duration) (Created, error) {
	if ttl == 0 {
		ttl = DefaultTTL
	}
	if ttl < MinTTL || ttl > MaxTTL {
		return Created{}, s.fail(ctx, a, "enrollment.create", "host_id", hostID,
			&admin.ValidationError{Path: "ttl_seconds", Code: "ttl", Message: "must be between 60 and 3600 seconds"})
	}
	tok, hash, err := newSecret(s.cfg.Rand, tokenPrefix)
	if err != nil {
		return Created{}, err
	}
	c := s.check(a)
	inv, err := s.st.CreateInvite(ctx, c, NewInvite{HostID: hostID, TokenHash: hash, ExpiresAt: c.Now.Add(ttl)}, s.event(a, "enrollment.create"))
	if err != nil {
		return Created{}, s.fail(ctx, a, "enrollment.create", "host_id", hostID, err)
	}
	return Created{Invite: inv, Token: tok}, nil
}

// Get reads one invite under the caller's host visibility (admin.ErrNotFound when absent or hidden).
func (s *Service) Get(ctx context.Context, vis authz.Visibility, id string) (Invite, error) {
	return s.st.GetInvite(ctx, s.now(), vis, id)
}

// List reads invites newest first.
func (s *Service) List(ctx context.Context, vis authz.Visibility, f Filter, after admin.Cursor, limit int) ([]Invite, error) {
	return s.st.ListInvites(ctx, s.now(), vis, f, after, limit)
}

// Revoke closes an open invite. Needs enrollment.manage globally, a fresh password confirmation and a reason from the closed
// vocabulary of agents.Reasons. An approved enrollment also revokes the identity its approval created (and any certificate).
func (s *Service) Revoke(ctx context.Context, a admin.Actor, id, reason string) (Invite, error) {
	if !agents.ValidReason(reason) {
		return Invite{}, s.fail(ctx, a, "enrollment.revoke", "enrollment_id", id,
			&admin.ValidationError{Path: "reason", Code: "reason", Message: "must be one of: " + strings.Join(agents.Reasons, ", ")})
	}
	inv, err := s.st.RevokeInvite(ctx, s.check(a), id, reason, s.event(a, "enrollment.revoke"))
	if err != nil {
		return Invite{}, s.fail(ctx, a, "enrollment.revoke", "enrollment_id", id, err)
	}
	return inv, nil
}

// Approve accepts the claimed key after the administrator typed the fingerprint the host's console shows. The comparison is made by
// the server against the key it holds, inside the transaction, together with expiry, revocation and host state: delivering the
// fingerprint to the API is not approval, a matching one is. Needs enrollment.manage globally and a fresh password confirmation.
func (s *Service) Approve(ctx context.Context, a admin.Actor, id, fingerprint string) (Invite, error) {
	fp, ok := agentident.NormalizeFingerprint(fingerprint)
	if !ok {
		return Invite{}, s.fail(ctx, a, "enrollment.approve", "enrollment_id", id,
			&admin.ValidationError{Path: "fingerprint", Code: "fingerprint", Message: "must be the 64 hex digits of the key fingerprint shown on the host"})
	}
	inv, err := s.st.ApproveInvite(ctx, s.check(a), id, fp, s.event(a, "enrollment.approve"))
	if err != nil {
		return Invite{}, s.fail(ctx, a, "enrollment.approve", "enrollment_id", id, err)
	}
	return inv, nil
}

// RandomID returns 16 random bytes as hex: a correlation id, not a secret.
func RandomID() string {
	b := make([]byte, 16)
	_, _ = io.ReadFull(rand.Reader, b)
	const hexd = "0123456789abcdef"
	out := make([]byte, 32)
	for i, c := range b {
		out[2*i], out[2*i+1] = hexd[c>>4], hexd[c&15]
	}
	return string(out)
}
