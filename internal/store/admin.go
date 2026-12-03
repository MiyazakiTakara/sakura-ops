package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/store/dbgen"
)

var _ admin.Store = (*Store)(nil)

func isUnique(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func nilUUID() pgtype.UUID { return pgtype.UUID{Bytes: [16]byte{}, Valid: true} }

func cursorArgs(c admin.Cursor) (string, pgtype.UUID, error) {
	if c.ID == "" {
		return "", nilUUID(), nil
	}
	id, err := parseUUID(c.ID)
	return c.Norm, id, err
}

func uuidList(ids []string) ([]pgtype.UUID, error) {
	out := make([]pgtype.UUID, 0, len(ids))
	for _, s := range ids {
		u, err := parseUUID(s)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, nil
}

// adminTx runs fn in a transaction after the serialising advisory lock and the recheck
// of the actor: still the same revision, still enabled, rbac.manage on the installation
// and a password confirmation on the session within the window. All administrative
// mutations go through it (docs/15: "recheck w transakcji i audyt").
func (s *Store) adminTx(ctx context.Context, c admin.Check, fn func(q *dbgen.Queries, actor pgtype.UUID) error) error {
	return s.permTx(ctx, c, authz.RBACManage, true, func(q *dbgen.Queries, actor pgtype.UUID, _ authz.Subject) error {
		return fn(q, actor)
	})
}

// permTx is adminTx for any global-only permission, with or without the fresh password
// confirmation. fn also receives the actor's subject as rechecked under the lock, so a mutation can
// apply further decisions (e.g. host visibility) on the same grants.
func (s *Store) permTx(ctx context.Context, c admin.Check, perm authz.Permission, needReauth bool,
	fn func(q *dbgen.Queries, actor pgtype.UUID, sub authz.Subject) error) error {
	decide := func(sub authz.Subject) error {
		if d := authz.Decide(sub, perm, authz.Global()); !d.Allow {
			return &admin.DeniedError{Decision: d}
		}
		return nil
	}
	return s.actorTx(ctx, c, decide, func(q *dbgen.Queries, actor pgtype.UUID, sub authz.Subject, ss dbgen.GetSessionReauthRow) error {
		if needReauth && (!ss.ReauthAt.Valid || c.Now.Sub(ss.ReauthAt.Time) > c.ReauthWindow || ss.ReauthAt.Time.After(c.Now.Add(time.Second))) {
			return admin.ErrReauthRequired
		}
		return fn(q, actor, sub)
	})
}

// actorTx is the common start of every mutation by a signed-in user: the serialising advisory lock, then the
// recheck of the actor under it (still the same revision, enabled, a live session). fn receives the actor's
// subject as rechecked. decide (optional) is applied right after the revision check, before the session is
// read (global permissions in permTx); per-host decisions are made by fn itself (plans).
func (s *Store) actorTx(ctx context.Context, c admin.Check, decide func(sub authz.Subject) error,
	fn func(q *dbgen.Queries, actor pgtype.UUID, sub authz.Subject, ss dbgen.GetSessionReauthRow) error) error {
	actor, err := parseUUID(c.Actor.UserID)
	if err != nil || !actor.Valid {
		return &admin.DeniedError{Decision: authz.Decision{Code: authz.CodeSubjectInvalid, Reason: "invalid actor"}}
	}
	sid, err := parseUUID(c.Actor.SessionID)
	if err != nil || !sid.Valid {
		return &admin.DeniedError{Decision: authz.Decision{Code: authz.CodeSubjectInvalid, Reason: "administration needs a session"}}
	}
	return s.inTx(ctx, func(q *dbgen.Queries) error {
		if err := q.LockRBAC(ctx); err != nil {
			return err
		}
		st, err := q.GetActorState(ctx, actor)
		if errors.Is(err, pgx.ErrNoRows) {
			return &admin.DeniedError{Decision: authz.Decision{Code: authz.CodeSubjectInvalid, Reason: "actor does not exist"}}
		}
		if err != nil {
			return err
		}
		grants, err := s.grantsOf(ctx, q, actor)
		if err != nil {
			return err
		}
		sub := authz.Subject{UserID: c.Actor.UserID, Revision: st.Revision, Disabled: st.Disabled, Grants: grants}
		if st.Revision != c.Actor.Revision {
			return &admin.DeniedError{Decision: authz.Decision{Code: authz.CodeStaleRevision, Reason: "the actor's grants changed since authentication", Revision: st.Revision}}
		}
		if decide != nil {
			if err := decide(sub); err != nil {
				return err
			}
		}
		ss, err := q.GetSessionReauth(ctx, sid)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return &admin.DeniedError{Decision: authz.Decision{Code: authz.CodeSubjectInvalid, Reason: "session does not exist", Revision: st.Revision}}
			}
			return err
		}
		if ss.RevokedAt.Valid {
			return &admin.DeniedError{Decision: authz.Decision{Code: authz.CodeSubjectInvalid, Reason: "session revoked", Revision: st.Revision}}
		}
		return fn(q, actor, sub, ss)
	})
}

func (s *Store) grantsOf(ctx context.Context, q *dbgen.Queries, user pgtype.UUID) ([]authz.Grant, error) {
	rows, err := q.ListActiveGrants(ctx, user)
	if err != nil {
		return nil, err
	}
	out := make([]authz.Grant, 0, len(rows))
	for _, r := range rows {
		g := authz.Grant{ID: r.ID.String(), Role: authz.Role(r.Role), Effect: authz.Effect(r.Effect)}
		if r.GroupID.Valid {
			g.GroupID = r.GroupID.String()
		}
		out = append(out, g)
	}
	return out, nil
}

func audit(ctx context.Context, q *dbgen.Queries, ev auth.AuditEvent) error {
	ap, err := auditParams(ev)
	if err != nil {
		return err
	}
	return q.InsertAuditEvent(ctx, ap)
}

// auditSystem writes an audit row that has no actor and no target user: the host-facing enrollment paths and the deadline expiry. It uses
// the seven-column insert the separate enrollment role is granted (migration 00027). An event that names a user is a programming
// error and is refused here, never written.
func auditSystem(ctx context.Context, q *dbgen.Queries, ev auth.AuditEvent) error {
	if ev.ActorUserID != "" || ev.TargetUserID != "" {
		return errors.New("store: a system audit event has no actor or target user")
	}
	ap, err := auditParams(ev)
	if err != nil {
		return err
	}
	return q.InsertSystemAuditEvent(ctx, dbgen.InsertSystemAuditEventParams{OccurredAt: ap.OccurredAt, Action: ap.Action, Result: ap.Result, Code: ap.Code,
		ClientAddr: ap.ClientAddr, RequestID: ap.RequestID, Details: ap.Details})
}

func userView(id pgtype.UUID, name string, disabled, mustChange bool, rev int64, created pgtype.Timestamptz) admin.User {
	return admin.User{ID: id.String(), Username: name, Disabled: disabled, MustChange: mustChange, Revision: rev, CreatedAt: tsOut(created)}
}

func (s *Store) ListUsers(ctx context.Context, after admin.Cursor, limit int) ([]admin.User, error) {
	norm, id, err := cursorArgs(after)
	if err != nil {
		return nil, err
	}
	rows, err := s.q.ListUsersPage(ctx, dbgen.ListUsersPageParams{AfterNorm: norm, AfterID: id, PageLimit: int32(limit)})
	if err != nil {
		return nil, err
	}
	out := make([]admin.User, 0, len(rows))
	for _, r := range rows {
		out = append(out, userView(r.ID, r.Username, r.Disabled, r.MustChangePassword, r.Revision, r.CreatedAt))
	}
	return out, nil
}

func (s *Store) ListGrants(ctx context.Context, userID string) ([]admin.GrantRecord, error) {
	uid, err := parseUUID(userID)
	if err != nil || !uid.Valid {
		return nil, admin.ErrNotFound
	}
	if _, err := s.q.GetUserByID(ctx, uid); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, admin.ErrNotFound
		}
		return nil, err
	}
	rows, err := s.q.ListGrantsForUser(ctx, uid)
	if err != nil {
		return nil, err
	}
	out := make([]admin.GrantRecord, 0, len(rows))
	for _, r := range rows {
		g := admin.GrantRecord{ID: r.ID.String(), Role: authz.Role(r.Role), Effect: authz.Effect(r.Effect), CreatedAt: tsOut(r.CreatedAt)}
		if r.GroupID.Valid {
			g.GroupID = r.GroupID.String()
		}
		out = append(out, g)
	}
	return out, nil
}

func (s *Store) GetUser(ctx context.Context, userID string) (admin.User, error) {
	uid, err := parseUUID(userID)
	if err != nil || !uid.Valid {
		return admin.User{}, admin.ErrNotFound
	}
	u, err := s.q.GetUserByID(ctx, uid)
	if errors.Is(err, pgx.ErrNoRows) {
		return admin.User{}, admin.ErrNotFound
	}
	if err != nil {
		return admin.User{}, err
	}
	return userView(u.ID, u.Username, u.Disabled, u.MustChangePassword, u.Revision, u.CreatedAt), nil
}

func (s *Store) ResetPassword(ctx context.Context, c admin.Check, userID, hash string, mustChange bool, ev auth.AuditEvent) (admin.User, error) {
	uid, err := parseUUID(userID)
	if err != nil || !uid.Valid {
		return admin.User{}, admin.ErrNotFound
	}
	var out admin.User
	err = s.adminTx(ctx, c, func(q *dbgen.Queries, actor pgtype.UUID) error {
		if actor == uid {
			return &admin.ValidationError{Path: "user_id", Code: "self", Message: "use the password change in your own account"}
		}
		u, err := q.GetUserForUpdate(ctx, uid)
		if errors.Is(err, pgx.ErrNoRows) {
			return admin.ErrNotFound
		}
		if err != nil {
			return err
		}
		rev, err := q.SetUserPassword(ctx, dbgen.SetUserPasswordParams{ID: uid, PasswordHash: pgtype.Text{String: hash, Valid: true},
			PasswordChangedAt: ts(c.Now), MustChangePassword: mustChange})
		if err != nil {
			return err
		}
		if _, err := q.RevokeUserSessions(ctx, dbgen.RevokeUserSessionsParams{UserID: uid, RevokedAt: ts(c.Now)}); err != nil {
			return err
		}
		if _, err := q.RevokeUserTokens(ctx, dbgen.RevokeUserTokensParams{UserID: uid, RevokedAt: ts(c.Now), Reason: "admin"}); err != nil {
			return err
		}
		out = userView(u.ID, u.Username, u.Disabled, mustChange, rev, u.CreatedAt)
		return audit(ctx, q, ev)
	})
	return out, err
}

func (s *Store) CreateUser(ctx context.Context, c admin.Check, username, norm, hash string, mustChange bool, ev auth.AuditEvent) (admin.User, error) {
	var out admin.User
	err := s.adminTx(ctx, c, func(q *dbgen.Queries, actor pgtype.UUID) error {
		id, err := q.InsertUser(ctx, dbgen.InsertUserParams{Username: username, UsernameNorm: norm,
			PasswordHash: pgtype.Text{String: hash, Valid: true}, MustChangePassword: mustChange})
		if err != nil {
			if isUnique(err) {
				return admin.ErrUsernameTaken
			}
			return err
		}
		u, err := q.GetUserByID(ctx, id)
		if err != nil {
			return err
		}
		out = userView(u.ID, u.Username, u.Disabled, u.MustChangePassword, u.Revision, u.CreatedAt)
		ev.TargetUserID = out.ID
		return audit(ctx, q, ev)
	})
	return out, err
}

func (s *Store) SetDisabled(ctx context.Context, c admin.Check, userID string, disabled bool, ev auth.AuditEvent) (admin.User, error) {
	uid, err := parseUUID(userID)
	if err != nil || !uid.Valid {
		return admin.User{}, admin.ErrNotFound
	}
	var out admin.User
	err = s.adminTx(ctx, c, func(q *dbgen.Queries, actor pgtype.UUID) error {
		u, err := q.GetUserForUpdate(ctx, uid)
		if errors.Is(err, pgx.ErrNoRows) {
			return admin.ErrNotFound
		}
		if err != nil {
			return err
		}
		if u.Disabled == disabled {
			out = userView(u.ID, u.Username, u.Disabled, u.MustChangePassword, u.Revision, u.CreatedAt)
			return nil // idempotent: nothing changes, nothing to audit
		}
		if disabled {
			isAdmin, err := q.HasActiveGlobalAdmin(ctx, uid)
			if err != nil {
				return err
			}
			if isAdmin {
				n, err := q.CountOtherAdminsExcludingUser(ctx, uid)
				if err != nil {
					return err
				}
				if n == 0 {
					return admin.ErrLastAdmin
				}
			}
		}
		rev, err := q.SetUserDisabled(ctx, dbgen.SetUserDisabledParams{ID: uid, Disabled: disabled, UpdatedAt: ts(c.Now)})
		if err != nil {
			return err
		}
		if disabled {
			if _, err := q.RevokeUserSessions(ctx, dbgen.RevokeUserSessionsParams{UserID: uid, RevokedAt: ts(c.Now)}); err != nil {
				return err
			}
		}
		out = userView(u.ID, u.Username, disabled, u.MustChangePassword, rev, u.CreatedAt)
		return audit(ctx, q, ev)
	})
	return out, err
}

func (s *Store) Grant(ctx context.Context, c admin.Check, userID string, role authz.Role, effect authz.Effect, groupID string, ev auth.AuditEvent) (admin.GrantRecord, error) {
	uid, err := parseUUID(userID)
	if err != nil || !uid.Valid {
		return admin.GrantRecord{}, admin.ErrNotFound
	}
	gid, err := parseUUID(groupID)
	if err != nil {
		return admin.GrantRecord{}, admin.ErrGroupNotFound
	}
	var out admin.GrantRecord
	err = s.adminTx(ctx, c, func(q *dbgen.Queries, actor pgtype.UUID) error {
		if _, err := q.GetUserForUpdate(ctx, uid); errors.Is(err, pgx.ErrNoRows) {
			return admin.ErrNotFound
		} else if err != nil {
			return err
		}
		if gid.Valid {
			ok, err := q.GroupExists(ctx, gid)
			if err != nil {
				return err
			}
			if !ok {
				return admin.ErrGroupNotFound
			}
		}
		id, err := q.InsertGrant(ctx, dbgen.InsertGrantParams{UserID: uid, Role: string(role), Effect: string(effect),
			GroupID: gid, CreatedAt: ts(c.Now), CreatedBy: actor})
		if err != nil {
			if isUnique(err) {
				return admin.ErrGrantExists
			}
			return err
		}
		if _, err := q.BumpUserRevision(ctx, dbgen.BumpUserRevisionParams{ID: uid, UpdatedAt: ts(c.Now)}); err != nil {
			return err
		}
		out = admin.GrantRecord{ID: id.String(), Role: role, Effect: effect, GroupID: groupID, CreatedAt: c.Now}
		return audit(ctx, q, ev)
	})
	return out, err
}

func (s *Store) Revoke(ctx context.Context, c admin.Check, userID, grantID string, ev auth.AuditEvent) error {
	uid, err := parseUUID(userID)
	if err != nil || !uid.Valid {
		return admin.ErrNotFound
	}
	gid, err := parseUUID(grantID)
	if err != nil || !gid.Valid {
		return admin.ErrNotFound
	}
	return s.adminTx(ctx, c, func(q *dbgen.Queries, actor pgtype.UUID) error {
		g, err := q.GetGrantForUpdate(ctx, gid)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && (g.RevokedAt.Valid || g.UserID != uid)) {
			return admin.ErrNotFound
		}
		if err != nil {
			return err
		}
		target, err := q.GetUserForUpdate(ctx, uid)
		if err != nil {
			return err
		}
		if g.Role == string(authz.Admin) && g.Effect == string(authz.Allow) && !g.GroupID.Valid && !target.Disabled {
			n, err := q.CountOtherAdminsExcludingGrant(ctx, gid)
			if err != nil {
				return err
			}
			if n == 0 {
				return admin.ErrLastAdmin
			}
		}
		if _, err := q.RevokeGrant(ctx, dbgen.RevokeGrantParams{ID: gid, RevokedAt: ts(c.Now), RevokedBy: actor}); err != nil {
			return err
		}
		if _, err := q.BumpUserRevision(ctx, dbgen.BumpUserRevisionParams{ID: uid, UpdatedAt: ts(c.Now)}); err != nil {
			return err
		}
		return audit(ctx, q, ev)
	})
}

func (s *Store) Unlock(ctx context.Context, c admin.Check, userID string, ev auth.AuditEvent) error {
	uid, err := parseUUID(userID)
	if err != nil || !uid.Valid {
		return admin.ErrNotFound
	}
	return s.adminTx(ctx, c, func(q *dbgen.Queries, actor pgtype.UUID) error {
		u, err := q.GetUserForUpdate(ctx, uid)
		if errors.Is(err, pgx.ErrNoRows) {
			return admin.ErrNotFound
		}
		if err != nil {
			return err
		}
		// Same key the login uses: SHA-256 of the lower-cased username. Only the user scope
		// is cleared; the address scope protects other accounts and stays.
		key := auth.UserKey(strings.TrimSpace(u.Username))
		if err := q.UpdateThrottleRow(ctx, dbgen.UpdateThrottleRowParams{Scope: auth.ScopeUser, KeyHash: key}); err != nil {
			return err
		}
		return audit(ctx, q, ev)
	})
}

func (s *Store) CreateGroup(ctx context.Context, c admin.Check, name, norm string, ev auth.AuditEvent) (admin.Group, error) {
	var out admin.Group
	err := s.adminTx(ctx, c, func(q *dbgen.Queries, actor pgtype.UUID) error {
		r, err := q.InsertHostGroup(ctx, dbgen.InsertHostGroupParams{Name: name, NameNorm: norm, CreatedAt: ts(c.Now), CreatedBy: actor})
		if err != nil {
			if isUnique(err) {
				return admin.ErrGroupExists
			}
			return err
		}
		out = admin.Group{ID: r.ID.String(), Name: name, Revision: r.Revision, CreatedAt: tsOut(r.CreatedAt)}
		ev.Details = map[string]string{"group_id": out.ID}
		return audit(ctx, q, ev)
	})
	return out, err
}

func visArgs(v authz.Visibility) (allowed, except []pgtype.UUID, err error) {
	if allowed, err = uuidList(v.Groups); err != nil {
		return nil, nil, err
	}
	if except, err = uuidList(v.Except); err != nil {
		return nil, nil, err
	}
	return allowed, except, nil
}

func (s *Store) ListGroups(ctx context.Context, v authz.Visibility, after admin.Cursor, limit int) ([]admin.Group, error) {
	allowed, except, err := visArgs(v)
	if err != nil {
		return nil, err
	}
	norm, id, err := cursorArgs(after)
	if err != nil {
		return nil, err
	}
	rows, err := s.q.ListVisibleGroups(ctx, dbgen.ListVisibleGroupsParams{AllGroups: v.All, ExceptGroups: except,
		AllowedGroups: allowed, AfterNorm: norm, AfterID: id, PageLimit: int32(limit)})
	if err != nil {
		return nil, err
	}
	out := make([]admin.Group, 0, len(rows))
	for _, r := range rows {
		out = append(out, admin.Group{ID: r.ID.String(), Name: r.Name, Revision: r.Revision, CreatedAt: tsOut(r.CreatedAt)})
	}
	return out, nil
}

func (s *Store) GetGroup(ctx context.Context, v authz.Visibility, id string) (admin.Group, error) {
	gid, err := parseUUID(id)
	if err != nil || !gid.Valid {
		return admin.Group{}, admin.ErrNotFound
	}
	allowed, except, err := visArgs(v)
	if err != nil {
		return admin.Group{}, err
	}
	r, err := s.q.GetVisibleGroup(ctx, dbgen.GetVisibleGroupParams{ID: gid, AllGroups: v.All, ExceptGroups: except, AllowedGroups: allowed})
	if errors.Is(err, pgx.ErrNoRows) {
		return admin.Group{}, admin.ErrNotFound
	}
	if err != nil {
		return admin.Group{}, err
	}
	return admin.Group{ID: r.ID.String(), Name: r.Name, Revision: r.Revision, CreatedAt: tsOut(r.CreatedAt)}, nil
}

func (s *Store) RestoreAdmin(ctx context.Context, norm, passwordHash string, ev auth.AuditEvent) (string, error) {
	var id string
	err := s.inTx(ctx, func(q *dbgen.Queries) error {
		if err := q.LockRBAC(ctx); err != nil {
			return err
		}
		u, err := q.GetUserByNorm(ctx, norm)
		if errors.Is(err, pgx.ErrNoRows) {
			return admin.ErrNotFound
		}
		if err != nil {
			return err
		}
		id = u.ID.String()
		if _, err := q.SetUserDisabled(ctx, dbgen.SetUserDisabledParams{ID: u.ID, Disabled: false, UpdatedAt: ts(ev.OccurredAt)}); err != nil {
			return err
		}
		has, err := q.HasActiveGlobalAdmin(ctx, u.ID)
		if err != nil {
			return err
		}
		if !has {
			if _, err := q.InsertGrant(ctx, dbgen.InsertGrantParams{UserID: u.ID, Role: string(authz.Admin), Effect: string(authz.Allow),
				CreatedAt: ts(ev.OccurredAt)}); err != nil {
				return err
			}
		}
		if passwordHash != "" {
			if _, err := q.SetUserPassword(ctx, dbgen.SetUserPasswordParams{ID: u.ID, PasswordHash: pgtype.Text{String: passwordHash, Valid: true},
				PasswordChangedAt: ts(ev.OccurredAt), MustChangePassword: true}); err != nil {
				return err
			}
		}
		if _, err := q.RevokeUserSessions(ctx, dbgen.RevokeUserSessionsParams{UserID: u.ID, RevokedAt: ts(ev.OccurredAt)}); err != nil {
			return err
		}
		if _, err := q.RevokeUserTokens(ctx, dbgen.RevokeUserTokensParams{UserID: u.ID, RevokedAt: ts(ev.OccurredAt), Reason: "admin"}); err != nil {
			return err
		}
		ev.TargetUserID = id
		return audit(ctx, q, ev)
	})
	return id, err
}
