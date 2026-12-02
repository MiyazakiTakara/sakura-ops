// Package auth is local authentication: login with Argon2id passwords, server-side
// sessions, CSRF tokens, persistent login throttling and the first-admin bootstrap.
// It has no HTTP code; internal/httpserver adapts it.
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/passwd"
)

// Errors returned by the Service. They carry no user-specific detail.
var (
	// ErrInvalidCredentials covers unknown user, wrong password, disabled user,
	// user without a local password and unacceptable input: all look the same.
	ErrInvalidCredentials = errors.New("invalid credentials")
	// ErrUnauthenticated: missing, malformed, unknown, expired, revoked or stale session.
	ErrUnauthenticated = errors.New("unauthenticated")
	// ErrBusy: the password hasher is saturated; the caller answers 503.
	ErrBusy = errors.New("authentication temporarily unavailable")
	// ErrUsersExist: bootstrap refused because a user already exists.
	ErrUsersExist = errors.New("users already exist")
	// ErrUsernameTaken is returned by Store.InsertBootstrapAdmin on a duplicate name.
	ErrUsernameTaken = errors.New("username already taken")
	// ErrNotFound is returned by Store lookups that find nothing.
	ErrNotFound = errors.New("not found")
)

// ThrottledError is returned when the attempt was refused by the login throttle.
type ThrottledError struct{ RetryAfter time.Duration }

func (e *ThrottledError) Error() string { return "login throttled" }

// Config holds the session lifetime and throttle policy.
type Config struct {
	IdleTTL     time.Duration // sliding, default 30 min
	AbsoluteTTL time.Duration // hard cap from login, default 12 h
	Throttle    ThrottleConfig
	// TouchInterval is the minimum age of last_seen_at before the sliding idle expiry
	// is written again (avoids one UPDATE per request), default 30 s.
	TouchInterval time.Duration
	// Now is injectable for tests; default time.Now.
	Now func() time.Time
}

// Default session lifetimes (docs/dev/auth.md).
const (
	DefaultIdleTTL     = 30 * time.Minute
	DefaultAbsoluteTTL = 12 * time.Hour
)

func (c Config) withDefaults() (Config, error) {
	if c.IdleTTL == 0 {
		c.IdleTTL = DefaultIdleTTL
	}
	if c.AbsoluteTTL == 0 {
		c.AbsoluteTTL = DefaultAbsoluteTTL
	}
	if c.Throttle == (ThrottleConfig{}) {
		c.Throttle = DefaultThrottle()
	}
	if c.TouchInterval == 0 {
		c.TouchInterval = 30 * time.Second
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	t := c.Throttle
	switch {
	case c.IdleTTL < time.Minute || c.IdleTTL > c.AbsoluteTTL:
		return c, errors.New("auth: idle TTL must be between 1 minute and the absolute TTL")
	case c.AbsoluteTTL > 30*24*time.Hour:
		return c, errors.New("auth: absolute TTL must not exceed 30 days")
	case t.UserThreshold < 1 || t.AddrThreshold < 1 || t.Base <= 0 || t.Max < t.Base || t.Decay <= 0:
		return c, errors.New("auth: invalid throttle configuration")
	}
	return c, nil
}

// User is the account data the service needs.
type User struct {
	ID           string
	Username     string
	UsernameNorm string
	PasswordHash string // empty when the user has no local password
	Disabled     bool
	MustChange   bool
	Revision     int64
}

// SessionRecord is a stored session joined with its user.
type SessionRecord struct {
	ID                string
	UserID            string
	UserRevision      int64
	CreatedAt         time.Time
	LastSeenAt        time.Time
	IdleExpiresAt     time.Time
	AbsoluteExpiresAt time.Time
	RevokedAt         time.Time // zero when active
	Username          string
	Disabled          bool
	CurrentRevision   int64
	ReauthAt          time.Time // zero when the password was never re-confirmed
	MustChange        bool      // users.must_change_password
}

// NewSession is what Store.CreateSession persists.
type NewSession struct {
	TokenHash         []byte
	UserID            string
	UserRevision      int64
	CreatedAt         time.Time
	IdleExpiresAt     time.Time
	AbsoluteExpiresAt time.Time
}

// Audit event vocabulary (the database enforces the same lists).
const (
	ActionLogin     = "auth.login"
	ActionLogout    = "auth.logout"
	ActionBootstrap = "auth.bootstrap"
	ActionReauth    = "auth.reauth"

	ActionPasswordChange = "auth.password_change"

	ResultSuccess = "success"
	ResultFailure = "failure"
)

// AuditEvent is one append-only audit row. It never carries a password, a token or
// the username typed into a failed login. ActorUserID is empty when unknown.
// TargetUserID and Details (a small JSON object built from typed fields: role, scope,
// effect; never a secret) are used by the administration actions.
type AuditEvent struct {
	OccurredAt   time.Time
	ActorUserID  string
	Action       string
	Result       string
	Code         string
	ClientAddr   string
	RequestID    string
	TargetUserID string
	Details      map[string]string
}

// Store is the persistence the service needs; internal/store implements it on PostgreSQL.
// Methods that bundle several effects do so in one transaction.
type Store interface {
	GetUserByNorm(ctx context.Context, norm string) (User, error) // ErrNotFound
	// ReserveAttempt locks both throttle rows (address first), and either returns the
	// longest remaining lock without changing anything, or counts the attempt on both.
	ReserveAttempt(ctx context.Context, userKey, addrKey []byte, cfg ThrottleConfig, now time.Time) (retryAfter time.Duration, err error)
	// CompleteLogin atomically: revokes replaceTokenHash (when non-nil), inserts the
	// session, clears the user throttle, refunds the address attempt and appends the audit event.
	CompleteLogin(ctx context.Context, s NewSession, replaceTokenHash, userKey, addrKey []byte, ev AuditEvent) (sessionID string, err error)
	RecordAudit(ctx context.Context, ev AuditEvent) error
	GetSession(ctx context.Context, tokenHash []byte) (SessionRecord, error) // ErrNotFound
	// ActiveGrants returns the user's active (not revoked) role grants.
	ActiveGrants(ctx context.Context, userID string) ([]authz.Grant, error)
	// CompleteReauth atomically records reauth_at on the session, clears the user
	// throttle, refunds the address attempt and appends the audit event.
	CompleteReauth(ctx context.Context, sessionID string, at time.Time, userKey, addrKey []byte, ev AuditEvent) error
	TouchSession(ctx context.Context, id string, seen, idleExpires time.Time) error
	// RevokeSession revokes by token hash and appends the audit event in one transaction.
	RevokeSession(ctx context.Context, tokenHash []byte, at time.Time, reason string, ev AuditEvent) error
	// InsertBootstrapAdmin inserts the first user and its global admin grant under an advisory lock and fails with
	// ErrUsersExist when any user exists, appending the audit event in the same transaction.
	InsertBootstrapAdmin(ctx context.Context, username, norm, hash string, ev AuditEvent) (userID string, err error)
	// CompletePasswordChange atomically (one transaction, rows locked): re-checks that the user
	// is enabled, still at OldRevision with OldHash and that the current session is live; stores
	// NewHash, clears must_change_password and bumps the revision; revokes every session and
	// API token of the user; inserts the replacement session (bound to the new revision); clears
	// the user throttle, refunds the address attempt and appends the audit event. ErrUnauthenticated
	// when the recheck fails.
	CompletePasswordChange(ctx context.Context, pc PasswordChange) (sessionID string, err error)
	// Purge removes sessions expired before cutoff and stale throttle rows.
	Purge(ctx context.Context, cutoff time.Time) error
}

// PasswordChange is what Store.CompletePasswordChange persists. NewSession.UserRevision is
// filled in by the store (the revision after the bump).
type PasswordChange struct {
	UserID           string
	OldRevision      int64
	OldHash          string
	NewHash          string
	CurrentSessionID string
	NewSession       NewSession
	UserKey, AddrKey []byte
	Event            AuditEvent
}

// Service implements login, session authentication and bootstrap.
type Service struct {
	store     Store
	hasher    *passwd.Hasher
	cfg       Config
	log       *slog.Logger
	dummyHash string // verified for unknown users so that timing does not reveal them
	purgeMu   sync.Mutex
	lastPurge time.Time
}

// New builds the service. It computes the dummy hash with the hasher's current parameters.
func New(st Store, h *passwd.Hasher, cfg Config, log *slog.Logger) (*Service, error) {
	cfg, err := cfg.withDefaults()
	if err != nil {
		return nil, err
	}
	dummy, err := h.Hash(context.Background(), randomString(16))
	if err != nil {
		return nil, fmt.Errorf("auth: dummy hash: %w", err)
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Service{store: st, hasher: h, cfg: cfg, log: log, dummyHash: dummy}, nil
}

// Config returns the effective configuration.
func (s *Service) Config() Config { return s.cfg }

// Now returns the service clock.
func (s *Service) Now() time.Time { return s.cfg.Now().UTC() }

// NormalizeUsername validates a username (ASCII, 1-64, starts alphanumeric, then
// letters, digits, '.', '_' or '-') and returns its case-folded form.
func NormalizeUsername(u string) (string, bool) {
	if len(u) < 1 || len(u) > 64 {
		return "", false
	}
	for i := 0; i < len(u); i++ {
		c := u[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alnum && (i == 0 || (c != '.' && c != '_' && c != '-')) {
			return "", false
		}
	}
	return strings.ToLower(u), true
}

// LoginInput is one login attempt. ReplaceToken is the pre-existing session cookie
// token, if the browser sent one; it is revoked when the login succeeds (rotation).
type LoginInput struct {
	Username     string
	Password     string
	ClientAddr   string
	RequestID    string
	ReplaceToken string
}

// LoginResult is returned on success. Token is the only time the raw token exists.
type LoginResult struct {
	Token     string
	CSRFToken string
	Session   Session
}

// Session is the authenticated view handed to handlers.
type Session struct {
	ID                string
	UserID            string
	Username          string
	Revision          int64 // users.revision the grants were read under
	Grants            []authz.Grant
	ReauthAt          time.Time // last password confirmation on this session, zero if none
	IdleExpiresAt     time.Time
	AbsoluteExpiresAt time.Time
	TokenHash         []byte
	MustChange        bool // the user must change the password before anything else (users.must_change_password)
}

// Subject is the policy-engine view of the session's user.
func (s Session) Subject() authz.Subject {
	return authz.Subject{UserID: s.UserID, Revision: s.Revision, Grants: s.Grants}
}

// ReauthFresh reports whether the password was confirmed on this session within window of now.
func (s Session) ReauthFresh(now time.Time, window time.Duration) bool {
	return !s.ReauthAt.IsZero() && !s.ReauthAt.After(now) && now.Sub(s.ReauthAt) <= window
}

// Login authenticates and creates a session. Unknown user, wrong password,
// disabled user and unacceptable input all return ErrInvalidCredentials after
// comparable work (an Argon2id verification is always performed for acceptable input).
func (s *Service) Login(ctx context.Context, in LoginInput) (LoginResult, error) {
	now := s.Now()
	norm, nameOK := NormalizeUsername(in.Username)
	userKey := UserKey(strings.TrimSpace(in.Username))
	addrKey := AddrKey(in.ClientAddr)

	retry, err := s.store.ReserveAttempt(ctx, userKey, addrKey, s.cfg.Throttle, now)
	if err != nil {
		return LoginResult{}, fmt.Errorf("auth: reserve attempt: %w", err)
	}
	if retry > 0 {
		// Throttled attempts are COUNTED (audit_denied_buckets, per network and minute), never written one row each: an
		// unbounded flood must not grow the audit table (docs/dev/audit.md).
		s.audit(ctx, AuditEvent{OccurredAt: now, Action: ActionLogin, Result: ResultFailure, Code: "login_throttled",
			ClientAddr: in.ClientAddr, RequestID: in.RequestID})
		s.log.Warn("login throttled", "request_id", in.RequestID)
		return LoginResult{}, &ThrottledError{RetryAfter: retry}
	}

	var (
		user  User
		found bool
	)
	if nameOK {
		user, err = s.store.GetUserByNorm(ctx, norm)
		switch {
		case err == nil:
			found = true
		case errors.Is(err, ErrNotFound):
		default:
			return LoginResult{}, fmt.Errorf("auth: load user: %w", err)
		}
	}

	hash := s.dummyHash
	if found && user.PasswordHash != "" {
		hash = user.PasswordHash
	}
	ok := false
	if passwd.Acceptable(in.Password) {
		ok, err = s.hasher.Verify(ctx, in.Password, hash)
		if err != nil {
			if errors.Is(err, passwd.ErrBusy) {
				return LoginResult{}, ErrBusy
			}
			// Malformed stored hash: treat as a failed login, never as success.
			s.log.Error("stored password hash unusable", "user_id", user.ID)
			ok = false
		}
	}

	code := "invalid_credentials"
	switch {
	case !found:
		ok = false
	case user.PasswordHash == "":
		ok, code = false, "no_local_password"
	case user.Disabled:
		if ok {
			code = "user_disabled"
		}
		ok = false
	}
	if !ok {
		s.audit(ctx, AuditEvent{OccurredAt: now, ActorUserID: ifFound(found, user.ID), Action: ActionLogin,
			Result: ResultFailure, Code: code, ClientAddr: in.ClientAddr, RequestID: in.RequestID})
		return LoginResult{}, ErrInvalidCredentials
	}

	token := randomString(32)
	hashBytes := hashToken(token)
	var replace []byte
	if validTokenShape(in.ReplaceToken) {
		replace = hashToken(in.ReplaceToken)
	}
	abs := now.Add(s.cfg.AbsoluteTTL)
	ns := NewSession{
		TokenHash: hashBytes, UserID: user.ID, UserRevision: user.Revision, CreatedAt: now,
		IdleExpiresAt: minTime(now.Add(s.cfg.IdleTTL), abs), AbsoluteExpiresAt: abs,
	}
	ev := AuditEvent{OccurredAt: now, ActorUserID: user.ID, Action: ActionLogin, Result: ResultSuccess,
		Code: "ok", ClientAddr: in.ClientAddr, RequestID: in.RequestID}
	id, err := s.store.CompleteLogin(ctx, ns, replace, userKey, addrKey, ev)
	if err != nil {
		// Includes an audit failure: no audit row, no session (fail closed).
		return LoginResult{}, fmt.Errorf("auth: complete login: %w", err)
	}
	s.maybePurge(ctx, now)
	grants, err := s.store.ActiveGrants(ctx, user.ID)
	if err != nil {
		// The session exists; without grants the caller sees an unprivileged user and the next request loads them.
		s.log.Warn("load grants after login failed", "user_id", user.ID)
		grants = nil
	}
	return LoginResult{
		Token:     token,
		CSRFToken: CSRFToken(token),
		Session: Session{ID: id, UserID: user.ID, Username: user.Username, Revision: user.Revision, Grants: grants,
			MustChange: user.MustChange, IdleExpiresAt: ns.IdleExpiresAt, AbsoluteExpiresAt: abs, TokenHash: hashBytes},
	}, nil
}

// Authenticate resolves a cookie token to a live session. Every failure mode
// returns ErrUnauthenticated.
func (s *Service) Authenticate(ctx context.Context, token string) (Session, error) {
	return s.authenticate(ctx, token, true)
}

// Peek validates a session exactly like Authenticate (revoked, idle, absolute, disabled, revision) but never extends the
// idle expiry: a long-lived stream that rechecks its session must not keep an otherwise idle session alive (NEXT-018b2).
func (s *Service) Peek(ctx context.Context, token string) (Session, error) {
	return s.authenticate(ctx, token, false)
}

func (s *Service) authenticate(ctx context.Context, token string, touch bool) (Session, error) {
	if !validTokenShape(token) {
		return Session{}, ErrUnauthenticated
	}
	hash := hashToken(token)
	rec, err := s.store.GetSession(ctx, hash)
	if errors.Is(err, ErrNotFound) {
		return Session{}, ErrUnauthenticated
	}
	if err != nil {
		return Session{}, fmt.Errorf("auth: load session: %w", err)
	}
	now := s.Now()
	switch {
	case !rec.RevokedAt.IsZero(),
		!now.Before(rec.IdleExpiresAt),
		!now.Before(rec.AbsoluteExpiresAt),
		rec.Disabled,
		rec.UserRevision != rec.CurrentRevision:
		return Session{}, ErrUnauthenticated
	}
	idle := rec.IdleExpiresAt
	if touch && now.Sub(rec.LastSeenAt) >= s.cfg.TouchInterval {
		idle = minTime(now.Add(s.cfg.IdleTTL), rec.AbsoluteExpiresAt)
		if err := s.store.TouchSession(ctx, rec.ID, now, idle); err != nil {
			// Not security relevant: the session is valid; it just expires earlier than extended.
			s.log.Warn("touch session failed", "session_id", rec.ID)
			idle = rec.IdleExpiresAt
		}
	}
	grants, err := s.store.ActiveGrants(ctx, rec.UserID)
	if err != nil {
		return Session{}, fmt.Errorf("auth: load grants: %w", err)
	}
	return Session{ID: rec.ID, UserID: rec.UserID, Username: rec.Username, Revision: rec.CurrentRevision, Grants: grants,
		ReauthAt: rec.ReauthAt, IdleExpiresAt: idle, AbsoluteExpiresAt: rec.AbsoluteExpiresAt, TokenHash: hash,
		MustChange: rec.MustChange}, nil
}

// ErrReauthFailed: the password given to Reauth is wrong (or unusable).
var ErrReauthFailed = errors.New("password confirmation failed")

// Reauth confirms the password of the signed-in user and records it on the session,
// which unlocks administrative mutations for a short window. It shares the login
// throttle (a stolen session must not become a password-guessing oracle), runs an
// Argon2id verification for every acceptable input and audits the outcome.
func (s *Service) Reauth(ctx context.Context, sess Session, password, clientAddr, requestID string) (time.Time, error) {
	now := s.Now()
	userKey := UserKey(strings.TrimSpace(sess.Username))
	addrKey := AddrKey(clientAddr)
	retry, err := s.store.ReserveAttempt(ctx, userKey, addrKey, s.cfg.Throttle, now)
	if err != nil {
		return time.Time{}, fmt.Errorf("auth: reserve attempt: %w", err)
	}
	if retry > 0 {
		s.log.Warn("reauth throttled", "request_id", requestID)
		return time.Time{}, &ThrottledError{RetryAfter: retry}
	}
	norm, _ := NormalizeUsername(sess.Username)
	user, err := s.store.GetUserByNorm(ctx, norm)
	hash := s.dummyHash
	switch {
	case err == nil && user.PasswordHash != "" && user.ID == sess.UserID:
		hash = user.PasswordHash
	case err == nil || errors.Is(err, ErrNotFound):
		user = User{}
	default:
		return time.Time{}, fmt.Errorf("auth: load user: %w", err)
	}
	ok := false
	if passwd.Acceptable(password) {
		ok, err = s.hasher.Verify(ctx, password, hash)
		if err != nil {
			if errors.Is(err, passwd.ErrBusy) {
				return time.Time{}, ErrBusy
			}
			s.log.Error("stored password hash unusable", "user_id", sess.UserID)
			ok = false
		}
	}
	ok = ok && user.ID != "" && !user.Disabled
	ev := AuditEvent{OccurredAt: now, ActorUserID: sess.UserID, Action: ActionReauth, ClientAddr: clientAddr, RequestID: requestID}
	if !ok {
		ev.Result, ev.Code = ResultFailure, "invalid_credentials"
		s.audit(ctx, ev)
		return time.Time{}, ErrReauthFailed
	}
	ev.Result, ev.Code = ResultSuccess, "ok"
	if err := s.store.CompleteReauth(ctx, sess.ID, now, userKey, addrKey, ev); err != nil {
		return time.Time{}, fmt.Errorf("auth: complete reauth: %w", err)
	}
	return now, nil
}

// PasswordPolicyError is a refused new password. Code is stable (too_short, too_long, nul,
// not_utf8, same_as_username, same_as_current); Message never contains the password.
type PasswordPolicyError struct{ Code, Message string }

func (e *PasswordPolicyError) Error() string { return "password policy: " + e.Code }

// CheckNewPassword maps passwd.CheckPolicy to a PasswordPolicyError (nil when acceptable).
// username may be empty; current, when not empty, must differ from the new password.
func CheckNewPassword(newPassword, username, current string) error {
	if err := passwd.CheckPolicy(newPassword, username); err != nil {
		code := "invalid"
		switch {
		case errors.Is(err, passwd.ErrTooShort):
			code = "too_short"
		case errors.Is(err, passwd.ErrTooLong):
			code = "too_long"
		case errors.Is(err, passwd.ErrNUL):
			code = "nul"
		case errors.Is(err, passwd.ErrNotUTF8):
			code = "not_utf8"
		case errors.Is(err, passwd.ErrSameUser):
			code = "same_as_username"
		}
		return &PasswordPolicyError{Code: code, Message: err.Error()}
	}
	if current != "" && newPassword == current {
		return &PasswordPolicyError{Code: "same_as_current", Message: "the new password must differ from the current one"}
	}
	return nil
}

// ChangePasswordInput is a self-service password change by a signed-in user.
type ChangePasswordInput struct {
	Current, New string
	ClientAddr   string
	RequestID    string
}

// ChangePassword replaces the password of the session's user.
//
// Order: the new password is checked against the policy and against the current one first
// (pure checks on caller-supplied text, no throttle cost); then the attempt is counted in the
// login throttle (shared with login and reauth, so a stolen session is no guessing oracle) and
// the current password is verified with Argon2id (a dummy hash when it cannot match, so a wrong
// value always looks the same). Only then is the new password hashed. One transaction then stores
// it, bumps the revision (every other session and every API token of the user ends), revokes the
// existing sessions and tokens, creates the replacement session and audits. The returned
// session carries a NEW cookie token: the old one is revoked, so a copy of it is useless.
func (s *Service) ChangePassword(ctx context.Context, sess Session, in ChangePasswordInput) (LoginResult, error) {
	now := s.Now()
	ev := AuditEvent{OccurredAt: now, ActorUserID: sess.UserID, TargetUserID: sess.UserID, Action: ActionPasswordChange,
		ClientAddr: in.ClientAddr, RequestID: in.RequestID}
	if err := CheckNewPassword(in.New, sess.Username, in.Current); err != nil {
		ev.Result, ev.Code = ResultFailure, "invalid_new_password"
		var pe *PasswordPolicyError
		if errors.As(err, &pe) {
			ev.Details = map[string]string{"reason": pe.Code}
		}
		s.audit(ctx, ev)
		return LoginResult{}, err
	}
	userKey := UserKey(strings.TrimSpace(sess.Username))
	addrKey := AddrKey(in.ClientAddr)
	retry, err := s.store.ReserveAttempt(ctx, userKey, addrKey, s.cfg.Throttle, now)
	if err != nil {
		return LoginResult{}, fmt.Errorf("auth: reserve attempt: %w", err)
	}
	if retry > 0 {
		s.log.Warn("password change throttled", "request_id", in.RequestID)
		return LoginResult{}, &ThrottledError{RetryAfter: retry}
	}
	norm, _ := NormalizeUsername(sess.Username)
	user, err := s.store.GetUserByNorm(ctx, norm)
	hash := s.dummyHash
	switch {
	case err == nil && user.PasswordHash != "" && user.ID == sess.UserID:
		hash = user.PasswordHash
	case err == nil || errors.Is(err, ErrNotFound):
		user = User{}
	default:
		return LoginResult{}, fmt.Errorf("auth: load user: %w", err)
	}
	ok := false
	if passwd.Acceptable(in.Current) {
		ok, err = s.hasher.Verify(ctx, in.Current, hash)
		if err != nil {
			if errors.Is(err, passwd.ErrBusy) {
				return LoginResult{}, ErrBusy
			}
			s.log.Error("stored password hash unusable", "user_id", sess.UserID)
			ok = false
		}
	}
	if !ok || user.ID == "" || user.Disabled {
		ev.Result, ev.Code = ResultFailure, "invalid_credentials"
		s.audit(ctx, ev)
		return LoginResult{}, ErrInvalidCredentials
	}
	newHash, err := s.hasher.Hash(ctx, in.New)
	if err != nil {
		if errors.Is(err, passwd.ErrBusy) {
			return LoginResult{}, ErrBusy
		}
		return LoginResult{}, fmt.Errorf("auth: hash new password: %w", err)
	}
	token := randomString(tokenBytes)
	tokenHash := hashToken(token)
	abs := now.Add(s.cfg.AbsoluteTTL)
	ns := NewSession{TokenHash: tokenHash, UserID: user.ID, CreatedAt: now,
		IdleExpiresAt: minTime(now.Add(s.cfg.IdleTTL), abs), AbsoluteExpiresAt: abs}
	ev.Result, ev.Code = ResultSuccess, "ok"
	id, err := s.store.CompletePasswordChange(ctx, PasswordChange{UserID: user.ID, OldRevision: sess.Revision, OldHash: user.PasswordHash,
		NewHash: newHash, CurrentSessionID: sess.ID, NewSession: ns, UserKey: userKey, AddrKey: addrKey, Event: ev})
	if err != nil {
		// Includes an audit failure: no change, no new session (fail closed).
		return LoginResult{}, err
	}
	grants, err := s.store.ActiveGrants(ctx, user.ID)
	if err != nil {
		s.log.Warn("load grants after password change failed", "user_id", user.ID)
		grants = nil
	}
	return LoginResult{Token: token, CSRFToken: CSRFToken(token), Session: Session{ID: id, UserID: user.ID, Username: user.Username,
		Revision: sess.Revision + 1, Grants: grants, IdleExpiresAt: ns.IdleExpiresAt, AbsoluteExpiresAt: abs, TokenHash: tokenHash}}, nil
}

// Logout revokes the session on the server and audits it in one transaction.
func (s *Service) Logout(ctx context.Context, sess Session, clientAddr, requestID string) error {
	now := s.Now()
	return s.store.RevokeSession(ctx, sess.TokenHash, now, "logout", AuditEvent{
		OccurredAt: now, ActorUserID: sess.UserID, Action: ActionLogout, Result: ResultSuccess, Code: "ok",
		ClientAddr: clientAddr, RequestID: requestID})
}

// Bootstrap creates the first administrator. The password is checked against the
// policy here and hashed; it is never logged. Refuses with ErrUsersExist if any user exists.
func (s *Service) Bootstrap(ctx context.Context, username, password string) (string, error) {
	norm, ok := NormalizeUsername(username)
	if !ok {
		return "", errors.New("username must be 1-64 ASCII letters, digits, '.', '_' or '-' and start with a letter or digit")
	}
	if err := passwd.CheckPolicy(password, username); err != nil {
		return "", err
	}
	hash, err := s.hasher.Hash(ctx, password)
	if err != nil {
		return "", err
	}
	return s.store.InsertBootstrapAdmin(ctx, username, norm, hash, AuditEvent{
		OccurredAt: s.Now(), Action: ActionBootstrap, Result: ResultSuccess, Code: "ok", ClientAddr: "local"})
}

// AuditDenied records a state-changing request that the policy engine refused (reads are
// not audited). Best effort: the refusal is already the answer. The audit row carries the
// permission name and the decision code, never the request body.
func (s *Service) AuditDenied(ctx context.Context, userID, permission string, d authz.Decision, method, clientAddr, requestID string) {
	s.audit(ctx, AuditEvent{OccurredAt: s.Now(), ActorUserID: userID, Action: "authz.denied", Result: ResultFailure,
		Code: d.Code, ClientAddr: clientAddr, RequestID: requestID,
		Details: map[string]string{"permission": permission, "method": method}})
}

func (s *Service) audit(ctx context.Context, ev AuditEvent) {
	// Failed logins are audited best effort: the 401 must not turn into a 500 (and
	// stay distinguishable) because the audit insert failed. The error is logged.
	if err := s.store.RecordAudit(ctx, ev); err != nil {
		s.log.Error("audit write failed", "action", ev.Action, "code", ev.Code)
	}
}

func (s *Service) maybePurge(ctx context.Context, now time.Time) {
	s.purgeMu.Lock()
	due := now.Sub(s.lastPurge) >= time.Hour
	if due {
		s.lastPurge = now
	}
	s.purgeMu.Unlock()
	if !due {
		return
	}
	if err := s.store.Purge(ctx, now.Add(-7*24*time.Hour)); err != nil {
		s.log.Warn("purge failed")
	}
}

func ifFound(found bool, id string) string {
	if found {
		return id
	}
	return ""
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

const tokenBytes = 32 // 256 bit

func randomString(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("auth: crypto/rand failed: " + err.Error()) // cannot continue safely
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// NewToken returns a fresh 256-bit session token (43 URL-safe base64 characters).
func NewToken() string { return randomString(tokenBytes) }

func hashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// HashToken is exported for tests and tooling that must look a session up.
func HashToken(token string) []byte { return hashToken(token) }

// validTokenShape rejects anything that cannot be a token this server issued
// before it is hashed or sent to the database.
func validTokenShape(t string) bool {
	if len(t) != base64.RawURLEncoding.EncodedLen(tokenBytes) {
		return false
	}
	_, err := base64.RawURLEncoding.Strict().DecodeString(t)
	return err == nil
}

// CSRFToken derives the CSRF token of a session from its cookie token with HMAC-SHA256.
// The database holds only SHA-256(token), which does not allow computing it, and no
// per-session CSRF secret has to be stored. A token is therefore bound to exactly one session.
func CSRFToken(sessionToken string) string {
	m := hmac.New(sha256.New, []byte(sessionToken))
	m.Write([]byte("sakuraops-csrf-v1"))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// VerifyCSRF compares the presented token with the one derived from the session token, in constant time.
func VerifyCSRF(sessionToken, presented string) bool {
	return subtle.ConstantTimeCompare([]byte(CSRFToken(sessionToken)), []byte(presented)) == 1
}
