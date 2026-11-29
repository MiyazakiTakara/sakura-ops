// Package admin implements the user, role and group administration of the hub
// (NEXT-008). Every mutation is rechecked inside its database transaction (the actor's
// revision, the rbac.manage permission and a fresh password confirmation) and audited in
// the same transaction, so a mutation without an audit row cannot commit.
package admin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/passwd"
)

// Errors. They map one to one to HTTP answers in internal/httpserver.
var (
	ErrNotFound        = errors.New("not found")
	ErrReauthRequired  = errors.New("recent password confirmation required")
	ErrLastAdmin       = errors.New("operation would leave no enabled global administrator")
	ErrUsernameTaken   = errors.New("username already taken")
	ErrGroupExists     = errors.New("group name already taken")
	ErrGrantExists     = errors.New("an identical active grant exists")
	ErrGroupNotFound   = errors.New("group does not exist")
	ErrInvalidPassword = errors.New("password does not meet the policy")
)

// DeniedError carries the policy decision that refused an operation.
type DeniedError struct{ Decision authz.Decision }

func (e *DeniedError) Error() string { return "denied: " + e.Decision.Code }

// ValidationError is a refused input with a field path and a stable code.
type ValidationError struct{ Path, Code, Message string }

func (e *ValidationError) Error() string { return e.Path + ": " + e.Message }

// Actor identifies the administrator behind a request. Revision is the users.revision the
// request was authenticated under; the transaction refuses the mutation if it changed.
type Actor struct {
	UserID, SessionID string
	Revision          int64
	ClientAddr        string
	RequestID         string
}

// Check is what a store method rechecks inside its transaction before it mutates.
type Check struct {
	Actor        Actor
	Now          time.Time
	ReauthWindow time.Duration
}

// User, Group and GrantRecord are the administration views of the rows.
type User struct {
	ID       string
	Username string
	Disabled bool
	// MustChange: the user has a temporary password and may do nothing but change it.
	MustChange bool
	Revision   int64
	CreatedAt  time.Time
}

type Group struct {
	ID        string
	Name      string
	Revision  int64
	CreatedAt time.Time
}

type GrantRecord struct {
	ID        string
	Role      authz.Role
	Effect    authz.Effect
	GroupID   string // empty: global
	CreatedAt time.Time
}

// Cursor is the keyset position of a list (name_norm, id). The zero value is the start.
type Cursor struct{ Norm, ID string }

// Store is the persistence of the administration; internal/store implements it.
// Mutating methods run in one transaction: advisory lock, recheck (revision, rbac.manage,
// reauth), the change, the revision bump of affected users and the audit row.
type Store interface {
	ListUsers(ctx context.Context, after Cursor, limit int) ([]User, error)
	ListGrants(ctx context.Context, userID string) ([]GrantRecord, error) // ErrNotFound for an unknown user
	GetUser(ctx context.Context, userID string) (User, error)             // ErrNotFound
	CreateUser(ctx context.Context, c Check, username, norm, passwordHash string, mustChange bool, ev auth.AuditEvent) (User, error)
	// ResetPassword stores the hash, sets must_change_password, bumps the target's revision and
	// retires its sessions and API tokens, all in the checked transaction. The actor cannot be the target.
	ResetPassword(ctx context.Context, c Check, userID, passwordHash string, mustChange bool, ev auth.AuditEvent) (User, error)
	SetDisabled(ctx context.Context, c Check, userID string, disabled bool, ev auth.AuditEvent) (User, error)
	Grant(ctx context.Context, c Check, userID string, role authz.Role, effect authz.Effect, groupID string, ev auth.AuditEvent) (GrantRecord, error)
	Revoke(ctx context.Context, c Check, userID, grantID string, ev auth.AuditEvent) error
	Unlock(ctx context.Context, c Check, userID string, ev auth.AuditEvent) error
	CreateGroup(ctx context.Context, c Check, name, norm string, ev auth.AuditEvent) (Group, error)
	ListGroups(ctx context.Context, vis authz.Visibility, after Cursor, limit int) ([]Group, error)
	GetGroup(ctx context.Context, vis authz.Visibility, id string) (Group, error) // ErrNotFound when absent or not visible
	RecordAudit(ctx context.Context, ev auth.AuditEvent) error
	// RestoreAdmin is the break-glass: enable the user, give it an active global admin
	// grant, bump its revision, revoke its sessions and API tokens, audit; no actor, no reauth.
	// With a non-empty passwordHash it also stores it and sets must_change_password.
	RestoreAdmin(ctx context.Context, norm, passwordHash string, ev auth.AuditEvent) (userID string, err error)
}

// Config of the service.
type Config struct {
	// ReauthWindow is how long after a password confirmation administrative mutations are
	// accepted. Default 5 minutes, at least 1 minute, at most 15.
	ReauthWindow time.Duration
	Now          func() time.Time
}

// DefaultReauthWindow of administrative mutations.
const DefaultReauthWindow = 5 * time.Minute

// Service is the administration use-case layer.
type Service struct {
	st     Store
	hasher *passwd.Hasher
	cfg    Config
	log    *slog.Logger
}

// New validates the configuration.
func New(st Store, h *passwd.Hasher, cfg Config, log *slog.Logger) (*Service, error) {
	if cfg.ReauthWindow == 0 {
		cfg.ReauthWindow = DefaultReauthWindow
	}
	if cfg.ReauthWindow < time.Minute || cfg.ReauthWindow > 15*time.Minute {
		return nil, errors.New("admin: reauth window must be between 1 and 15 minutes")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Service{st: st, hasher: h, cfg: cfg, log: log}, nil
}

// ReauthWindow is the configured freshness window.
func (s *Service) ReauthWindow() time.Duration { return s.cfg.ReauthWindow }

func (s *Service) now() time.Time { return s.cfg.Now().UTC() }

func (s *Service) check(a Actor) Check {
	return Check{Actor: a, Now: s.now(), ReauthWindow: s.cfg.ReauthWindow}
}

func (s *Service) event(a Actor, action, target string, details map[string]string) auth.AuditEvent {
	return auth.AuditEvent{OccurredAt: s.now(), ActorUserID: a.UserID, Action: action, Result: auth.ResultSuccess,
		Code: "ok", ClientAddr: a.ClientAddr, RequestID: a.RequestID, TargetUserID: target, Details: details}
}

// fail records a refused administrative mutation. Best effort: the refusal itself is
// already returned to the caller, and an audit outage must not turn it into a different answer.
func (s *Service) fail(ctx context.Context, a Actor, action, target string, details map[string]string, err error) error {
	code := failureCode(err)
	if code != "" {
		if errors.Is(err, ErrNotFound) {
			// The target does not exist, so it cannot be a foreign key. Keep the id (only when it
			// has the shape of one, the path value is attacker-controlled) in the details.
			d := map[string]string{}
			for k, v := range details {
				d[k] = v
			}
			if len(target) == 36 && !strings.ContainsAny(target, " \"'<>\x00") {
				d["target_id"] = target
			}
			details, target = d, ""
		}
		ev := s.event(a, action, target, details)
		ev.Result, ev.Code = auth.ResultFailure, code
		if aerr := s.st.RecordAudit(ctx, ev); aerr != nil {
			s.log.Error("audit write failed", "action", action, "code", code)
		}
	}
	return err
}

func failureCode(err error) string {
	var den *DeniedError
	var val *ValidationError
	switch {
	case errors.As(err, &den):
		return den.Decision.Code
	case errors.As(err, &val):
		return "invalid_" + val.Code
	case errors.Is(err, ErrReauthRequired):
		return authz.CodeReauthRequired
	case errors.Is(err, ErrLastAdmin):
		return "last_admin"
	case errors.Is(err, ErrUsernameTaken):
		return "username_taken"
	case errors.Is(err, ErrGroupExists):
		return "group_exists"
	case errors.Is(err, ErrGrantExists):
		return "grant_exists"
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrGroupNotFound):
		return "not_found"
	case errors.Is(err, ErrInvalidPassword):
		return "invalid_password"
	}
	return "" // infrastructure errors are logged by the caller, not audited as policy failures
}

// NormalizeName validates a username or group name (ASCII, 1-64) and folds its case.
func NormalizeName(n string) (string, bool) { return auth.NormalizeUsername(n) }

// ListUsers returns one page after the cursor (limit+1 rows are never returned; the caller asks for limit+1).
func (s *Service) ListUsers(ctx context.Context, after Cursor, limit int) ([]User, error) {
	return s.st.ListUsers(ctx, after, limit)
}

// ListGrants of one user.
func (s *Service) ListGrants(ctx context.Context, userID string) ([]GrantRecord, error) {
	return s.st.ListGrants(ctx, userID)
}

// CreateUser creates a local user with an initial password set by the administrator.
// The user has no role until one is granted.
//
// mustChange marks the initial password as temporary: until the user changes it, the only
// endpoints it can use are the session, logout and password-change ones.
func (s *Service) CreateUser(ctx context.Context, a Actor, username, password string, mustChange bool) (User, error) {
	norm, ok := NormalizeName(username)
	if !ok {
		return User{}, &ValidationError{Path: "username", Code: "username", Message: "1-64 ASCII letters, digits, '.', '_' or '-', starting with a letter or digit"}
	}
	if err := passwd.CheckPolicy(password, username); err != nil {
		return User{}, &ValidationError{Path: "password", Code: "password", Message: err.Error()}
	}
	hash, err := s.hasher.Hash(ctx, password)
	if err != nil {
		return User{}, err // passwd.ErrBusy is mapped to 503 by the caller
	}
	u, err := s.st.CreateUser(ctx, s.check(a), username, norm, hash, mustChange, s.event(a, "user.create", "", nil))
	if err != nil {
		return User{}, s.fail(ctx, a, "user.create", "", nil, err)
	}
	return u, nil
}

// ResetPassword sets a new password for another user (the administrator's forgotten-password
// path). The administrator cannot use it on itself: the self-service change, which verifies the
// current password, is the only way to change one's own. The target's revision is bumped, so
// every session and API token of the target ends at once; with mustChange the target is forced to
// choose its own password at the next sign-in. The password never appears in the audit trail.
func (s *Service) ResetPassword(ctx context.Context, a Actor, userID, newPassword string, mustChange bool) (User, error) {
	d := map[string]string{"must_change": boolText(mustChange)}
	if userID == a.UserID {
		return User{}, s.fail(ctx, a, "user.password_reset", userID, d,
			&ValidationError{Path: "user_id", Code: "self", Message: "use the password change in your own account"})
	}
	target, err := s.st.GetUser(ctx, userID)
	if err != nil {
		return User{}, s.fail(ctx, a, "user.password_reset", userID, d, err)
	}
	if err := auth.CheckNewPassword(newPassword, target.Username, ""); err != nil {
		var pe *auth.PasswordPolicyError
		msg := err.Error()
		if errors.As(err, &pe) {
			msg = pe.Message
		}
		return User{}, s.fail(ctx, a, "user.password_reset", userID, d, &ValidationError{Path: "new_password", Code: "password", Message: msg})
	}
	hash, err := s.hasher.Hash(ctx, newPassword)
	if err != nil {
		return User{}, err // passwd.ErrBusy is mapped to 503 by the caller
	}
	u, err := s.st.ResetPassword(ctx, s.check(a), userID, hash, mustChange, s.event(a, "user.password_reset", userID, d))
	if err != nil {
		return User{}, s.fail(ctx, a, "user.password_reset", userID, d, err)
	}
	return u, nil
}

func boolText(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// SetDisabled disables or enables a user. Disabling revokes its sessions and refuses to
// disable the last enabled global administrator.
func (s *Service) SetDisabled(ctx context.Context, a Actor, userID string, disabled bool) (User, error) {
	action := "user.enable"
	if disabled {
		action = "user.disable"
	}
	u, err := s.st.SetDisabled(ctx, s.check(a), userID, disabled, s.event(a, action, userID, nil))
	if err != nil {
		return User{}, s.fail(ctx, a, action, userID, nil, err)
	}
	return u, nil
}

// Grant gives a role in a scope (global when groupID is empty).
func (s *Service) Grant(ctx context.Context, a Actor, userID string, role authz.Role, effect authz.Effect, groupID string) (GrantRecord, error) {
	if !role.Valid() {
		return GrantRecord{}, &ValidationError{Path: "role", Code: "role", Message: "unknown role"}
	}
	if effect == "" {
		effect = authz.Allow
	}
	if effect != authz.Allow && effect != authz.Deny {
		return GrantRecord{}, &ValidationError{Path: "effect", Code: "effect", Message: "must be allow or deny"}
	}
	if effect == authz.Deny && role == authz.Admin {
		return GrantRecord{}, &ValidationError{Path: "effect", Code: "effect", Message: "the admin role cannot be denied"}
	}
	d := grantDetails(role, effect, groupID)
	g, err := s.st.Grant(ctx, s.check(a), userID, role, effect, groupID, s.event(a, "role.grant", userID, d))
	if err != nil {
		return GrantRecord{}, s.fail(ctx, a, "role.grant", userID, d, err)
	}
	return g, nil
}

// Revoke retires one grant of a user. The last enabled global administrator cannot lose the admin grant.
func (s *Service) Revoke(ctx context.Context, a Actor, userID, grantID string) error {
	d := map[string]string{"grant_id": grantID}
	err := s.st.Revoke(ctx, s.check(a), userID, grantID, s.event(a, "role.revoke", userID, d))
	if err != nil {
		return s.fail(ctx, a, "role.revoke", userID, d, err)
	}
	return nil
}

// Unlock clears the login throttle of one username (a known user may be locked out for up
// to 15 minutes by an attacker who fails against it; docs/dev/auth.md).
func (s *Service) Unlock(ctx context.Context, a Actor, userID string) error {
	err := s.st.Unlock(ctx, s.check(a), userID, s.event(a, "auth.unlock", userID, nil))
	if err != nil {
		return s.fail(ctx, a, "auth.unlock", userID, nil, err)
	}
	return nil
}

// CreateGroup creates a host group.
func (s *Service) CreateGroup(ctx context.Context, a Actor, name string) (Group, error) {
	norm, ok := NormalizeName(name)
	if !ok {
		return Group{}, &ValidationError{Path: "name", Code: "name", Message: "1-64 ASCII letters, digits, '.', '_' or '-', starting with a letter or digit"}
	}
	g, err := s.st.CreateGroup(ctx, s.check(a), name, norm, s.event(a, "group.create", "", nil))
	if err != nil {
		return Group{}, s.fail(ctx, a, "group.create", "", nil, err)
	}
	return g, nil
}

// ListGroups returns the groups visible under vis, filtered before ordering and paging.
func (s *Service) ListGroups(ctx context.Context, vis authz.Visibility, after Cursor, limit int) ([]Group, error) {
	return s.st.ListGroups(ctx, vis, after, limit)
}

// GetGroup returns a visible group; a group outside vis is indistinguishable from a missing one.
func (s *Service) GetGroup(ctx context.Context, vis authz.Visibility, id string) (Group, error) {
	return s.st.GetGroup(ctx, vis, id)
}

// RestoreAdmin implements the break-glass of `sakuraops-server admin restore-admin`. With a
// non-empty newPassword (policy checked, hashed here, never logged) the user's password is also
// replaced and marked temporary (must_change_password); the audit code says so.
func (s *Service) RestoreAdmin(ctx context.Context, username, newPassword string) (string, error) {
	norm, ok := NormalizeName(username)
	if !ok {
		return "", &ValidationError{Path: "username", Code: "username", Message: "invalid username"}
	}
	code, hash := "restore_admin", ""
	if newPassword != "" {
		if err := auth.CheckNewPassword(newPassword, username, ""); err != nil {
			return "", &ValidationError{Path: "password", Code: "password", Message: err.Error()}
		}
		h, err := s.hasher.Hash(ctx, newPassword)
		if err != nil {
			return "", err
		}
		code, hash = "restore_admin_password_reset", h
	}
	ev := auth.AuditEvent{OccurredAt: s.now(), Action: "auth.break_glass", Result: auth.ResultSuccess,
		Code: code, ClientAddr: "local"}
	return s.st.RestoreAdmin(ctx, norm, hash, ev)
}

func grantDetails(role authz.Role, effect authz.Effect, groupID string) map[string]string {
	d := map[string]string{"role": string(role), "effect": string(effect), "scope": "global"}
	if groupID != "" {
		d["scope"], d["group_id"] = "group", strings.ToLower(groupID)
	}
	return d
}

// String renders a decision for logs.
func Describe(d authz.Decision) string { return fmt.Sprintf("%s (revision %d)", d.Code, d.Revision) }
