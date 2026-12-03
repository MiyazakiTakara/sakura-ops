// Package agents is the hub-side use-case layer for agent identities (NEXT-017a): creating an identity for a host, revoking it
// together with every certificate it has, and reading the registry. It never issues a certificate and holds no key: issuing
// is the separate issuer process (internal/issuer), and enrollment (invites, CSR claim, approval) is a later stage. Every
// mutation needs enrollment.manage globally and a fresh password confirmation, runs in one transaction with the
// advisory lock and the actor recheck (internal/store.permTx) and writes its audit row in that transaction.
package agents

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/hosts"
)

// Identity states and the closed revocation vocabulary (the database CHECK is the same list).
const (
	StateActive  = "active"
	StateRevoked = "revoked"
)

// Reasons are the accepted revocation reason codes.
var Reasons = []string{"key_compromise", "host_compromise", "decommissioned", "replaced", "registered_in_error", "other"}

// Errors.
var (
	ErrIdentityExists = errors.New("agents: the host already has an active identity")
	ErrAlreadyRevoked = errors.New("agents: the identity is already revoked")
	ErrNotFrozen      = errors.New("agents: the agent is not frozen")
	// ErrStreamLive: a freeze is cleared only while no stream of the agent is live.
	ErrStreamLive = errors.New("agents: a stream of the agent is live")
)

// Identity is one agent identity.
type Identity struct {
	AgentID, HostID, State string
	CreatedAt              time.Time
	RevokedAt              *time.Time
	RevokedReason          string
}

// Certificate is the summary of one issued certificate (no bytes).
type Certificate struct {
	IssuerKeyID, Serial, KeyFingerprint string
	NotBefore, NotAfter, IssuedAt       time.Time
	RevokedAt                           *time.Time
	RevokedReason                       string
}

// Connection is the gateway's record of one agent (agent_connections, migration 00013), read-only here except for clearing a
// freeze. Status is derived by the database clock: frozen, online (stream open and authenticated contact within OfflineWindow),
// offline.
type Connection struct {
	Status                       string // online | offline | frozen
	FrozenReason                 string
	Epoch                        int64
	ConnectedAt, LastHeartbeatAt *time.Time
	BootChangedAt                *time.Time
	AgentVersion                 string
	ProtocolMajor, ProtocolMinor *int
	LastCloseReason              string
	LastCloseAt                  *time.Time
	LastRejectReason             string
	LastRejectAt                 *time.Time
	LastProbeOutcome             string // dead | answered | not_probeable: what the gateway's liveness probe of an older stream found
	LastProbeAt                  *time.Time
}

// OfflineWindow is docs/13's offline threshold: no authenticated contact for this long means offline.
const OfflineWindow = 90 * time.Second

// Detail is an identity with its certificates and, when the gateway has ever seen it, its connection.
type Detail struct {
	Identity     Identity
	Certificates []Certificate
	Connection   *Connection
}

// RevokeResult is what a revocation did.
type RevokeResult struct {
	Identity            Identity
	CertificatesRevoked int
	HostPolicyRev       int64
}

// Store is the persistence; internal/store implements it. Mutations run in one transaction: advisory lock, actor recheck,
// host row lock (so retire, revoke and issue serialize on the host first), the change, the revision bump and the audit row.
type Store interface {
	// CreateIdentity creates the identity for a host the actor may read. hosts.ErrRetired, hosts.ErrInvalidState,
	// ErrIdentityExists, admin.ErrNotFound (absent or hidden host).
	CreateIdentity(ctx context.Context, c admin.Check, hostID string, ev auth.AuditEvent) (Identity, error)
	// RevokeIdentity revokes the identity (and, by the database trigger, all its certificates) and bumps the host's policy_rev.
	// admin.ErrNotFound (unknown identity or hidden host), ErrAlreadyRevoked.
	RevokeIdentity(ctx context.Context, c admin.Check, agentID, reason string, ev auth.AuditEvent) (RevokeResult, error)
	// ForHost lists the identities of a host the caller may read, newest first, with their certificate summaries.
	ForHost(ctx context.Context, vis authz.Visibility, hostID string) ([]Detail, error) // admin.ErrNotFound when absent or invisible
	// ClearFreeze lifts the duplicate-stream freeze of an agent (the operator's review is done). admin.ErrNotFound (unknown agent
	// or hidden host), ErrNotFrozen.
	ClearFreeze(ctx context.Context, c admin.Check, agentID string, ev auth.AuditEvent) (Connection, error)
	// RevokeCertificate revokes one certificate and the renewals descended from it (same key), bumping the host's policy_rev (NEXT-027).
	// admin.ErrNotFound (unknown agent, hidden host or a serial the agent does not have), ErrAlreadyRevoked (revoked identity or nothing left to revoke).
	RevokeCertificate(ctx context.Context, c admin.Check, agentID, serial, reason string, ev auth.AuditEvent) (CertRevokeResult, error)
	RecordAudit(ctx context.Context, ev auth.AuditEvent) error
}

// CertRevokeResult is what the revocation of one certificate did.
type CertRevokeResult struct {
	AgentID, HostID, Serial string
	// CertificatesRevoked counts the certificate and its renewals that were still valid.
	CertificatesRevoked int
	HostPolicyRev       int64
}

// Config of the service.
type Config struct {
	ReauthWindow time.Duration // default admin.DefaultReauthWindow
	Now          func() time.Time
}

// Service is the use-case layer.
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
		return nil, errors.New("agents: reauth window must be between 1 and 15 minutes")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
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

func (s *Service) event(a admin.Actor, action string, details map[string]string) auth.AuditEvent {
	d := map[string]string{}
	for k, v := range details {
		d[k] = v
	}
	return auth.AuditEvent{OccurredAt: s.now(), ActorUserID: a.UserID, Action: action, Result: auth.ResultSuccess,
		Code: "ok", ClientAddr: a.ClientAddr, RequestID: a.RequestID, Details: d}
}

// fail records a refused mutation (best effort; fixed codes and a well-formed id only, never request values).
func (s *Service) fail(ctx context.Context, a admin.Actor, action, key, id string, err error) error {
	if code := failureCode(err); code != "" {
		d := map[string]string{}
		if isUUID(id) {
			d[key] = strings.ToLower(id)
		}
		ev := s.event(a, action, d)
		ev.Result, ev.Code = auth.ResultFailure, code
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
	case errors.Is(err, ErrIdentityExists):
		return "identity_exists"
	case errors.Is(err, ErrAlreadyRevoked):
		return "already_revoked"
	case errors.Is(err, ErrNotFrozen):
		return "not_frozen"
	case errors.Is(err, ErrStreamLive):
		return "stream_live"
	case errors.Is(err, hosts.ErrRetired):
		return "host_retired"
	case errors.Is(err, hosts.ErrInvalidState):
		return "invalid_state"
	case errors.Is(err, admin.ErrNotFound):
		return "not_found"
	}
	return "" // infrastructure errors are logged by the caller, not audited as policy failures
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
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return false
			}
		}
	}
	return true
}

// ValidReason reports whether r is in the closed vocabulary.
func ValidReason(r string) bool {
	for _, x := range Reasons {
		if r == x {
			return true
		}
	}
	return false
}

// CreateIdentity creates the identity of a host. Needs enrollment.manage globally and a fresh password confirmation.
func (s *Service) CreateIdentity(ctx context.Context, a admin.Actor, hostID string) (Identity, error) {
	id, err := s.st.CreateIdentity(ctx, s.check(a), hostID, s.event(a, "agent.identity_create", nil))
	if err != nil {
		return Identity{}, s.fail(ctx, a, "agent.identity_create", "host_id", hostID, err)
	}
	return id, nil
}

// Revoke revokes an identity and all its certificates. Needs enrollment.manage globally, a fresh password confirmation and a
// reason from the closed vocabulary.
func (s *Service) Revoke(ctx context.Context, a admin.Actor, agentID, reason string) (RevokeResult, error) {
	if !ValidReason(reason) {
		return RevokeResult{}, s.fail(ctx, a, "agent.revoke", "agent_id", agentID,
			&admin.ValidationError{Path: "reason", Code: "reason", Message: "must be one of: " + strings.Join(Reasons, ", ")})
	}
	r, err := s.st.RevokeIdentity(ctx, s.check(a), agentID, reason, s.event(a, "agent.revoke", nil))
	if err != nil {
		return RevokeResult{}, s.fail(ctx, a, "agent.revoke", "agent_id", agentID, err)
	}
	return r, nil
}

// serialRE is the canonical serial: 32 lower-case hex digits.
func validSerial(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// RevokeCertificate revokes one certificate (and the renewals made from it: they carry the same key) without ending the identity: the agent
// keeps any certificate that is not in that chain, and an agent that presented a revoked one is refused at its next handshake or recheck. For a
// compromised key use Revoke (the whole identity). Needs enrollment.manage globally, a fresh password confirmation and a reason code.
func (s *Service) RevokeCertificate(ctx context.Context, a admin.Actor, agentID, serial, reason string) (CertRevokeResult, error) {
	const action = "agent.cert_revoke"
	if !ValidReason(reason) {
		return CertRevokeResult{}, s.fail(ctx, a, action, "agent_id", agentID,
			&admin.ValidationError{Path: "reason", Code: "reason", Message: "must be one of: " + strings.Join(Reasons, ", ")})
	}
	if !validSerial(serial) {
		return CertRevokeResult{}, s.fail(ctx, a, action, "agent_id", agentID, admin.ErrNotFound)
	}
	r, err := s.st.RevokeCertificate(ctx, s.check(a), agentID, serial, reason, s.event(a, action, nil))
	if err != nil {
		return CertRevokeResult{}, s.fail(ctx, a, action, "agent_id", agentID, err)
	}
	return r, nil
}

// ForHost reads the identities of a host under the caller's visibility.
func (s *Service) ForHost(ctx context.Context, vis authz.Visibility, hostID string) ([]Detail, error) {
	return s.st.ForHost(ctx, vis, hostID)
}

// ClearFreeze lifts the freeze that two concurrent streams of one certificate caused (docs/13). Needs enrollment.manage globally and
// a fresh password confirmation; audited as agent.freeze_clear. It does not make the situation safe by itself: the operator
// reviews first (is the certificate on two hosts? then revoke it instead).
func (s *Service) ClearFreeze(ctx context.Context, a admin.Actor, agentID string) (Connection, error) {
	c, err := s.st.ClearFreeze(ctx, s.check(a), agentID, s.event(a, "agent.freeze_clear", nil))
	if err != nil {
		return Connection{}, s.fail(ctx, a, "agent.freeze_clear", "agent_id", agentID, err)
	}
	return c, nil
}
