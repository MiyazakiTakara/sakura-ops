// Package apitoken implements scoped API tokens for the CLI and scripts (NEXT-008).
//
// A token is 256 random bits behind the prefix "sot_" and is shown once; only its SHA-256
// is stored. It carries an explicit permission subset and an explicit expiry (at most
// 90 days) and is bound to the revision of its user: a disabled user or any revision
// change (role grant or revoke, password) ends it. On every request the effective
// permissions are the intersection of the token's permissions and the user's CURRENT
// grants (internal/authz Subject.Limited), so a token never outlives or exceeds its owner.
package apitoken

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
)

// Limits.
const (
	Prefix           = "sot_"
	MaxLifetimeDays  = 90
	MaxActivePerUser = 20
	tokenBytes       = 32
)

// Errors.
var (
	ErrUnauthenticated = errors.New("invalid token") // unknown, malformed, expired, revoked, owner disabled or changed
	ErrNotFound        = errors.New("not found")
	ErrLimit           = errors.New("too many active tokens")
	ErrStale           = errors.New("the user's grants changed; sign in again")
)

// ValidationError is a refused input.
type ValidationError struct{ Path, Code, Message string }

func (e *ValidationError) Error() string { return e.Path + ": " + e.Message }

// Meta is the non-secret view of a token.
type Meta struct {
	ID          string
	Name        string
	Permissions []authz.Permission
	CreatedAt   time.Time
	ExpiresAt   time.Time
	LastUsedAt  time.Time // zero: never used
	RevokedAt   time.Time // zero: active
}

// Record is the stored token joined with its owner, as needed to authenticate a request.
type Record struct {
	ID              string
	UserID          string
	Permissions     []authz.Permission
	UserRevision    int64
	ExpiresAt       time.Time
	RevokedAt       time.Time
	Disabled        bool
	CurrentRevision int64
}

// Store is the persistence; internal/store implements it. Create and Revoke append their
// audit event in the same transaction.
type Store interface {
	// Create re-reads the owner under a lock: ErrStale when its revision is not wantRevision,
	// ErrLimit above MaxActivePerUser active tokens.
	TokenCreate(ctx context.Context, userID string, wantRevision int64, name string, hash []byte, perms []authz.Permission, now, expires time.Time, ev auth.AuditEvent) (Meta, error)
	TokenList(ctx context.Context, userID string) ([]Meta, error)
	TokenRevoke(ctx context.Context, userID, tokenID string, now time.Time, ev auth.AuditEvent) error // ErrNotFound
	TokenGetByHash(ctx context.Context, hash []byte) (Record, error)                                  // ErrNotFound
	TokenTouch(ctx context.Context, tokenID string, now time.Time) error
	ActiveGrants(ctx context.Context, userID string) ([]authz.Grant, error)
}

// Service is the token use-case layer.
type Service struct {
	st  Store
	now func() time.Time
	log *slog.Logger
}

// New builds the service; now defaults to time.Now.
func New(st Store, now func() time.Time, log *slog.Logger) *Service {
	if now == nil {
		now = time.Now
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Service{st: st, now: func() time.Time { return now().UTC() }, log: log}
}

// Principal is an authenticated token request: the user it acts for and the limited
// subject the policy engine must use.
type Principal struct {
	TokenID string
	Subject authz.Subject
}

// Hash is SHA-256 of the whole token string (including the prefix).
func Hash(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// ValidShape rejects everything that cannot be a token issued here before it reaches the database.
func ValidShape(t string) bool {
	if len(t) != len(Prefix)+base64.RawURLEncoding.EncodedLen(tokenBytes) || t[:len(Prefix)] != Prefix {
		return false
	}
	_, err := base64.RawURLEncoding.Strict().DecodeString(t[len(Prefix):])
	return err == nil
}

// CreateInput is a token request made by a signed-in user.
type CreateInput struct {
	Name        string
	Permissions []string
	ExpiresDays int
	ClientAddr  string
	RequestID   string
}

// Create issues a token for the subject. Every requested permission must be token-eligible
// and held by the subject in at least one scope right now (subset of own effective
// permissions); the lifetime is explicit, 1 to 90 days. The raw token is returned once.
func (s *Service) Create(ctx context.Context, sub authz.Subject, in CreateInput) (token string, m Meta, err error) {
	if !validName(in.Name) {
		return "", Meta{}, &ValidationError{Path: "name", Code: "name", Message: "1-64 ASCII letters, digits, space, '.', '_' or '-', starting with a letter or digit"}
	}
	if in.ExpiresDays < 1 || in.ExpiresDays > MaxLifetimeDays {
		return "", Meta{}, &ValidationError{Path: "expires_in_days", Code: "expiry", Message: "must be between 1 and 90"}
	}
	if len(in.Permissions) < 1 || len(in.Permissions) > 12 {
		return "", Meta{}, &ValidationError{Path: "permissions", Code: "permissions", Message: "between 1 and 12 permissions"}
	}
	seen := map[authz.Permission]bool{}
	perms := make([]authz.Permission, 0, len(in.Permissions))
	for i, raw := range in.Permissions {
		p := authz.Permission(raw)
		path := "permissions[" + strconv.Itoa(i) + "]"
		switch {
		case !p.TokenEligible():
			return "", Meta{}, &ValidationError{Path: path, Code: "not_token_eligible", Message: "this permission cannot be placed in a token"}
		case seen[p]:
			return "", Meta{}, &ValidationError{Path: path, Code: "duplicate", Message: "listed twice"}
		case !authz.Decide(sub, p, authz.AnyScope()).Allow:
			return "", Meta{}, &ValidationError{Path: path, Code: "exceeds_grants", Message: "you do not hold this permission"}
		}
		seen[p] = true
		perms = append(perms, p)
	}
	raw := make([]byte, tokenBytes)
	if _, err := rand.Read(raw); err != nil {
		panic("apitoken: crypto/rand failed: " + err.Error())
	}
	token = Prefix + base64.RawURLEncoding.EncodeToString(raw)
	now := s.now()
	names := make([]string, len(perms))
	for i, p := range perms {
		names[i] = string(p)
	}
	ev := auth.AuditEvent{OccurredAt: now, ActorUserID: sub.UserID, Action: "token.create", Result: auth.ResultSuccess, Code: "ok",
		ClientAddr: in.ClientAddr, RequestID: in.RequestID,
		Details: map[string]string{"permissions": strings.Join(names, ","), "expires_in_days": strconv.Itoa(in.ExpiresDays)}}
	m, err = s.st.TokenCreate(ctx, sub.UserID, sub.Revision, in.Name, Hash(token), perms, now, now.Add(time.Duration(in.ExpiresDays)*24*time.Hour), ev)
	if err != nil {
		return "", Meta{}, err
	}
	return token, m, nil
}

// List returns the caller's own tokens (never anyone else's: the user id comes from the session).
func (s *Service) List(ctx context.Context, userID string) ([]Meta, error) {
	return s.st.TokenList(ctx, userID)
}

// Revoke retires one of the caller's own tokens. A token of another user is ErrNotFound.
func (s *Service) Revoke(ctx context.Context, userID, tokenID, clientAddr, requestID string) error {
	now := s.now()
	return s.st.TokenRevoke(ctx, userID, tokenID, now, auth.AuditEvent{OccurredAt: now, ActorUserID: userID, Action: "token.revoke",
		Result: auth.ResultSuccess, Code: "ok", ClientAddr: clientAddr, RequestID: requestID, Details: map[string]string{"token_id": tokenID}})
}

// Authenticate resolves a presented token. Every failure is ErrUnauthenticated.
func (s *Service) Authenticate(ctx context.Context, raw string) (Principal, error) {
	if !ValidShape(raw) {
		return Principal{}, ErrUnauthenticated
	}
	rec, err := s.st.TokenGetByHash(ctx, Hash(raw))
	if errors.Is(err, ErrNotFound) {
		return Principal{}, ErrUnauthenticated
	}
	if err != nil {
		return Principal{}, err
	}
	now := s.now()
	if !rec.RevokedAt.IsZero() || !now.Before(rec.ExpiresAt) || rec.Disabled || rec.UserRevision != rec.CurrentRevision {
		return Principal{}, ErrUnauthenticated
	}
	grants, err := s.st.ActiveGrants(ctx, rec.UserID)
	if err != nil {
		return Principal{}, err
	}
	if err := s.st.TokenTouch(ctx, rec.ID, now); err != nil {
		s.log.Warn("token touch failed", "token_id", rec.ID) // informational only
	}
	return Principal{TokenID: rec.ID, Subject: authz.Subject{UserID: rec.UserID, Revision: rec.CurrentRevision, Grants: grants,
		Limited: true, Limit: rec.Permissions}}, nil
}

func validName(n string) bool {
	if len(n) < 1 || len(n) > 64 {
		return false
	}
	for i := 0; i < len(n); i++ {
		c := n[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alnum && (i == 0 || (c != ' ' && c != '.' && c != '_' && c != '-')) {
			return false
		}
	}
	return true
}
