package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/store/dbgen"
)

// Compile-time proof that the store satisfies the auth persistence contract.
var _ auth.Store = (*Store)(nil)

func ts(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t.UTC(), Valid: !t.IsZero()} }

func tsOut(t pgtype.Timestamptz) time.Time {
	if !t.Valid {
		return time.Time{}
	}
	return t.Time.UTC()
}

func parseUUID(s string) (pgtype.UUID, error) {
	var u pgtype.UUID
	if s == "" {
		return u, nil // NULL
	}
	if err := u.Scan(s); err != nil {
		return u, fmt.Errorf("invalid uuid")
	}
	return u, nil
}

func (s *Store) inTx(ctx context.Context, fn func(q *dbgen.Queries) error) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	if err := fn(s.q.WithTx(tx)); err != nil {
		_ = tx.Rollback(ctx)
		return err
	}
	return tx.Commit(ctx)
}

func auditParams(ev auth.AuditEvent) (dbgen.InsertAuditEventParams, error) {
	actor, err := parseUUID(ev.ActorUserID)
	if err != nil {
		return dbgen.InsertAuditEventParams{}, err
	}
	target, err := parseUUID(ev.TargetUserID)
	if err != nil {
		return dbgen.InsertAuditEventParams{}, err
	}
	details := ev.Details
	if details == nil {
		details = map[string]string{}
	}
	raw, err := json.Marshal(details)
	if err != nil {
		return dbgen.InsertAuditEventParams{}, err
	}
	return dbgen.InsertAuditEventParams{
		OccurredAt: ts(ev.OccurredAt), ActorUserID: actor, Action: ev.Action, Result: ev.Result,
		Code: ev.Code, ClientAddr: truncate(ev.ClientAddr, 64), RequestID: truncate(ev.RequestID, 64),
		TargetUserID: target, Details: raw,
	}, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (s *Store) GetUserByNorm(ctx context.Context, norm string) (auth.User, error) {
	r, err := s.q.GetUserByNorm(ctx, norm)
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.User{}, auth.ErrNotFound
	}
	if err != nil {
		return auth.User{}, err
	}
	return auth.User{ID: r.ID.String(), Username: r.Username, UsernameNorm: r.UsernameNorm,
		PasswordHash: r.PasswordHash.String, Disabled: r.Disabled, MustChange: r.MustChangePassword, Revision: r.Revision}, nil
}

func (s *Store) ReserveAttempt(ctx context.Context, userKey, addrKey []byte, cfg auth.ThrottleConfig, now time.Time) (time.Duration, error) {
	var retry time.Duration
	err := s.inTx(ctx, func(q *dbgen.Queries) error {
		type subj struct {
			scope     string
			key       []byte
			threshold int
			next      auth.ThrottleState
			wait      time.Duration
		}
		// Fixed lock order (address, then user) so concurrent attempts cannot deadlock.
		subs := []*subj{{scope: auth.ScopeAddr, key: addrKey, threshold: cfg.AddrThreshold}, {scope: auth.ScopeUser, key: userKey, threshold: cfg.UserThreshold}}
		for _, sj := range subs {
			if err := q.EnsureThrottleRow(ctx, dbgen.EnsureThrottleRowParams{Scope: sj.scope, KeyHash: sj.key}); err != nil {
				return err
			}
			row, err := q.LockThrottleRow(ctx, dbgen.LockThrottleRowParams{Scope: sj.scope, KeyHash: sj.key})
			if err != nil {
				return err
			}
			cur := auth.ThrottleState{Failures: int(row.Failures), LastFailure: tsOut(row.LastFailureAt), LockedUntil: tsOut(row.LockedUntil)}
			sj.next, sj.wait = cfg.Reserve(cur, sj.threshold, now)
		}
		for _, sj := range subs {
			retry = max(retry, sj.wait)
		}
		if retry > 0 {
			return nil // locked: nothing is counted
		}
		for _, sj := range subs {
			if err := q.UpdateThrottleRow(ctx, dbgen.UpdateThrottleRowParams{Scope: sj.scope, KeyHash: sj.key,
				Failures: int32(sj.next.Failures), LastFailureAt: ts(sj.next.LastFailure), LockedUntil: ts(sj.next.LockedUntil)}); err != nil {
				return err
			}
		}
		return nil
	})
	return retry, err
}

func (s *Store) CompleteLogin(ctx context.Context, ns auth.NewSession, replace, userKey, addrKey []byte, ev auth.AuditEvent) (string, error) {
	uid, err := parseUUID(ns.UserID)
	if err != nil {
		return "", err
	}
	ap, err := auditParams(ev)
	if err != nil {
		return "", err
	}
	var id string
	err = s.inTx(ctx, func(q *dbgen.Queries) error {
		if replace != nil {
			if _, err := q.RevokeSessionByTokenHash(ctx, dbgen.RevokeSessionByTokenHashParams{
				TokenHash: replace, RevokedAt: ts(ns.CreatedAt), RevokeReason: pgtype.Text{String: "rotated", Valid: true}}); err != nil {
				return err
			}
		}
		sid, err := q.InsertSession(ctx, dbgen.InsertSessionParams{TokenHash: ns.TokenHash, UserID: uid, UserRevision: ns.UserRevision,
			CreatedAt: ts(ns.CreatedAt), IdleExpiresAt: ts(ns.IdleExpiresAt), AbsoluteExpiresAt: ts(ns.AbsoluteExpiresAt)})
		if err != nil {
			return err
		}
		id = sid.String()
		// User scope: success wipes the count. Address scope: only this attempt's own count is returned.
		// Lock order is address, then user, as in ReserveAttempt: the reverse deadlocks with a
		// concurrent attempt on the same subjects (regression test TestThrottleLockOrderNoDeadlock).
		row, err := q.LockThrottleRow(ctx, dbgen.LockThrottleRowParams{Scope: auth.ScopeAddr, KeyHash: addrKey})
		if err != nil {
			return err
		}
		if err := q.UpdateThrottleRow(ctx, dbgen.UpdateThrottleRowParams{Scope: auth.ScopeUser, KeyHash: userKey}); err != nil {
			return err
		}
		st := auth.Refund(auth.ThrottleState{Failures: int(row.Failures), LastFailure: tsOut(row.LastFailureAt), LockedUntil: tsOut(row.LockedUntil)})
		if err := q.UpdateThrottleRow(ctx, dbgen.UpdateThrottleRowParams{Scope: auth.ScopeAddr, KeyHash: addrKey,
			Failures: int32(st.Failures), LastFailureAt: ts(st.LastFailure), LockedUntil: ts(st.LockedUntil)}); err != nil {
			return err
		}
		return q.InsertAuditEvent(ctx, ap)
	})
	return id, err
}

func (s *Store) RecordAudit(ctx context.Context, ev auth.AuditEvent) error {
	// Refused requests are bounded (docs/dev/audit.md): counted in buckets, or individually up to a cap.
	switch classifyDenial(ev) {
	case denialBucket:
		return s.recordBucket(ctx, ev)
	case denialCapped:
		return s.recordCappedDenial(ctx, ev)
	}
	ap, err := auditParams(ev)
	if err != nil {
		return err
	}
	return s.q.InsertAuditEvent(ctx, ap)
}

func (s *Store) GetSession(ctx context.Context, tokenHash []byte) (auth.SessionRecord, error) {
	r, err := s.q.GetSessionByTokenHash(ctx, tokenHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.SessionRecord{}, auth.ErrNotFound
	}
	if err != nil {
		return auth.SessionRecord{}, err
	}
	return auth.SessionRecord{ID: r.ID.String(), UserID: r.UserID.String(), UserRevision: r.UserRevision,
		CreatedAt: tsOut(r.CreatedAt), LastSeenAt: tsOut(r.LastSeenAt), IdleExpiresAt: tsOut(r.IdleExpiresAt),
		AbsoluteExpiresAt: tsOut(r.AbsoluteExpiresAt), RevokedAt: tsOut(r.RevokedAt), Username: r.Username,
		Disabled: r.Disabled, MustChange: r.MustChangePassword, CurrentRevision: r.CurrentRevision, ReauthAt: tsOut(r.ReauthAt)}, nil
}

func (s *Store) TouchSession(ctx context.Context, id string, seen, idle time.Time) error {
	u, err := parseUUID(id)
	if err != nil {
		return err
	}
	return s.q.TouchSession(ctx, dbgen.TouchSessionParams{ID: u, LastSeenAt: ts(seen), IdleExpiresAt: ts(idle)})
}

func (s *Store) RevokeSession(ctx context.Context, tokenHash []byte, at time.Time, reason string, ev auth.AuditEvent) error {
	ap, err := auditParams(ev)
	if err != nil {
		return err
	}
	return s.inTx(ctx, func(q *dbgen.Queries) error {
		if _, err := q.RevokeSessionByTokenHash(ctx, dbgen.RevokeSessionByTokenHashParams{
			TokenHash: tokenHash, RevokedAt: ts(at), RevokeReason: pgtype.Text{String: reason, Valid: true}}); err != nil {
			return err
		}
		return q.InsertAuditEvent(ctx, ap)
	})
}

func (s *Store) InsertBootstrapAdmin(ctx context.Context, username, norm, hash string, ev auth.AuditEvent) (string, error) {
	var id string
	err := s.inTx(ctx, func(q *dbgen.Queries) error {
		if err := q.LockBootstrap(ctx); err != nil {
			return err
		}
		n, err := q.CountUsers(ctx)
		if err != nil {
			return err
		}
		if n > 0 {
			return auth.ErrUsersExist
		}
		uid, err := q.InsertUser(ctx, dbgen.InsertUserParams{Username: username, UsernameNorm: norm,
			PasswordHash: pgtype.Text{String: hash, Valid: true}, MustChangePassword: false})
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return auth.ErrUsernameTaken
			}
			return err
		}
		id = uid.String()
		if _, err := q.InsertGrant(ctx, dbgen.InsertGrantParams{UserID: uid, Role: string(authz.Admin), Effect: string(authz.Allow),
			CreatedAt: ts(ev.OccurredAt)}); err != nil {
			return err
		}
		ev.ActorUserID = id
		ap, err := auditParams(ev)
		if err != nil {
			return err
		}
		return q.InsertAuditEvent(ctx, ap)
	})
	return id, err
}

func (s *Store) Purge(ctx context.Context, cutoff time.Time) error {
	if _, err := s.q.DeleteExpiredSessions(ctx, ts(cutoff)); err != nil {
		return err
	}
	_, err := s.q.DeleteStaleThrottleRows(ctx, ts(cutoff))
	return err
}

func (s *Store) ActiveGrants(ctx context.Context, userID string) ([]authz.Grant, error) {
	uid, err := parseUUID(userID)
	if err != nil {
		return nil, err
	}
	rows, err := s.q.ListActiveGrants(ctx, uid)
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

func (s *Store) CompleteReauth(ctx context.Context, sessionID string, at time.Time, userKey, addrKey []byte, ev auth.AuditEvent) error {
	sid, err := parseUUID(sessionID)
	if err != nil {
		return err
	}
	ap, err := auditParams(ev)
	if err != nil {
		return err
	}
	return s.inTx(ctx, func(q *dbgen.Queries) error {
		n, err := q.SetSessionReauth(ctx, dbgen.SetSessionReauthParams{ID: sid, ReauthAt: ts(at)})
		if err != nil {
			return err
		}
		if n != 1 {
			return auth.ErrUnauthenticated // revoked between authentication and now
		}
		// Address row first, then the user row (the order of ReserveAttempt; see CompleteLogin).
		row, err := q.LockThrottleRow(ctx, dbgen.LockThrottleRowParams{Scope: auth.ScopeAddr, KeyHash: addrKey})
		if err != nil {
			return err
		}
		if err := q.UpdateThrottleRow(ctx, dbgen.UpdateThrottleRowParams{Scope: auth.ScopeUser, KeyHash: userKey}); err != nil {
			return err
		}
		st := auth.Refund(auth.ThrottleState{Failures: int(row.Failures), LastFailure: tsOut(row.LastFailureAt), LockedUntil: tsOut(row.LockedUntil)})
		if err := q.UpdateThrottleRow(ctx, dbgen.UpdateThrottleRowParams{Scope: auth.ScopeAddr, KeyHash: addrKey,
			Failures: int32(st.Failures), LastFailureAt: ts(st.LastFailure), LockedUntil: ts(st.LockedUntil)}); err != nil {
			return err
		}
		return q.InsertAuditEvent(ctx, ap)
	})
}

func (s *Store) CompletePasswordChange(ctx context.Context, pc auth.PasswordChange) (string, error) {
	uid, err := parseUUID(pc.UserID)
	if err != nil || !uid.Valid {
		return "", auth.ErrUnauthenticated
	}
	sid, err := parseUUID(pc.CurrentSessionID)
	if err != nil || !sid.Valid {
		return "", auth.ErrUnauthenticated
	}
	ap, err := auditParams(pc.Event)
	if err != nil {
		return "", err
	}
	var id string
	err = s.inTx(ctx, func(q *dbgen.Queries) error {
		u, err := q.GetUserForPasswordChange(ctx, uid)
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.ErrUnauthenticated
		}
		if err != nil {
			return err
		}
		// Anything that changed since authentication (disabled, grants, another password change)
		// invalidated the session already; do not act on a stale view.
		if u.Disabled || u.Revision != pc.OldRevision || u.PasswordHash.String != pc.OldHash {
			return auth.ErrUnauthenticated
		}
		cur, err := q.GetSessionReauth(ctx, sid)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && cur.RevokedAt.Valid) {
			return auth.ErrUnauthenticated
		}
		if err != nil {
			return err
		}
		now := pc.Event.OccurredAt
		rev, err := q.SetUserPassword(ctx, dbgen.SetUserPasswordParams{ID: uid, PasswordHash: pgtype.Text{String: pc.NewHash, Valid: true},
			PasswordChangedAt: ts(now), MustChangePassword: false})
		if err != nil {
			return err
		}
		if _, err := q.RevokeUserSessionsPassword(ctx, dbgen.RevokeUserSessionsPasswordParams{UserID: uid, RevokedAt: ts(now)}); err != nil {
			return err
		}
		if _, err := q.RevokeUserTokens(ctx, dbgen.RevokeUserTokensParams{UserID: uid, RevokedAt: ts(now), Reason: "password"}); err != nil {
			return err
		}
		ns := pc.NewSession
		nid, err := q.InsertSession(ctx, dbgen.InsertSessionParams{TokenHash: ns.TokenHash, UserID: uid, UserRevision: rev,
			CreatedAt: ts(ns.CreatedAt), IdleExpiresAt: ts(ns.IdleExpiresAt), AbsoluteExpiresAt: ts(ns.AbsoluteExpiresAt)})
		if err != nil {
			return err
		}
		id = nid.String()
		// Same lock order as ReserveAttempt (address row, then user row): the reverse deadlocks
		// with a concurrent attempt on the same subjects.
		row, err := q.LockThrottleRow(ctx, dbgen.LockThrottleRowParams{Scope: auth.ScopeAddr, KeyHash: pc.AddrKey})
		if err != nil {
			return err
		}
		if err := q.UpdateThrottleRow(ctx, dbgen.UpdateThrottleRowParams{Scope: auth.ScopeUser, KeyHash: pc.UserKey}); err != nil {
			return err
		}
		st := auth.Refund(auth.ThrottleState{Failures: int(row.Failures), LastFailure: tsOut(row.LastFailureAt), LockedUntil: tsOut(row.LockedUntil)})
		if err := q.UpdateThrottleRow(ctx, dbgen.UpdateThrottleRowParams{Scope: auth.ScopeAddr, KeyHash: pc.AddrKey,
			Failures: int32(st.Failures), LastFailureAt: ts(st.LastFailure), LockedUntil: ts(st.LockedUntil)}); err != nil {
			return err
		}
		return q.InsertAuditEvent(ctx, ap)
	})
	return id, err
}
