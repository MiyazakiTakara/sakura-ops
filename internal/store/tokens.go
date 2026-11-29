package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/MiyazakiTakara/sakura-ops/internal/apitoken"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/store/dbgen"
)

var _ apitoken.Store = (*Store)(nil)

func permsToStrings(ps []authz.Permission) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = string(p)
	}
	return out
}

func permsFromStrings(ss []string) []authz.Permission {
	out := make([]authz.Permission, len(ss))
	for i, s := range ss {
		out[i] = authz.Permission(s)
	}
	return out
}

func (s *Store) TokenCreate(ctx context.Context, userID string, wantRevision int64, name string, hash []byte, perms []authz.Permission, now, expires time.Time, ev auth.AuditEvent) (apitoken.Meta, error) {
	uid, err := parseUUID(userID)
	if err != nil || !uid.Valid {
		return apitoken.Meta{}, apitoken.ErrStale
	}
	var out apitoken.Meta
	err = s.inTx(ctx, func(q *dbgen.Queries) error {
		// Serialises concurrent creates of one user (the limit check) and with every grant change.
		st, err := q.GetActorState(ctx, uid)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && (st.Disabled || st.Revision != wantRevision)) {
			return apitoken.ErrStale
		}
		if err != nil {
			return err
		}
		if _, err := q.GetUserForUpdate(ctx, uid); err != nil {
			return err
		}
		n, err := q.CountActiveTokens(ctx, dbgen.CountActiveTokensParams{UserID: uid, ExpiresAt: ts(now)})
		if err != nil {
			return err
		}
		if n >= apitoken.MaxActivePerUser {
			return apitoken.ErrLimit
		}
		id, err := q.InsertToken(ctx, dbgen.InsertTokenParams{UserID: uid, Name: name, TokenHash: hash,
			Permissions: permsToStrings(perms), UserRevision: wantRevision, CreatedAt: ts(now), ExpiresAt: ts(expires)})
		if err != nil {
			return err
		}
		out = apitoken.Meta{ID: id.String(), Name: name, Permissions: perms, CreatedAt: now, ExpiresAt: expires}
		ev.Details["token_id"] = out.ID
		return audit(ctx, q, ev)
	})
	return out, err
}

func (s *Store) TokenList(ctx context.Context, userID string) ([]apitoken.Meta, error) {
	uid, err := parseUUID(userID)
	if err != nil {
		return nil, err
	}
	rows, err := s.q.ListTokens(ctx, uid)
	if err != nil {
		return nil, err
	}
	out := make([]apitoken.Meta, 0, len(rows))
	for _, r := range rows {
		out = append(out, apitoken.Meta{ID: r.ID.String(), Name: r.Name, Permissions: permsFromStrings(r.Permissions),
			CreatedAt: tsOut(r.CreatedAt), ExpiresAt: tsOut(r.ExpiresAt), LastUsedAt: tsOut(r.LastUsedAt), RevokedAt: tsOut(r.RevokedAt)})
	}
	return out, nil
}

func (s *Store) TokenRevoke(ctx context.Context, userID, tokenID string, now time.Time, ev auth.AuditEvent) error {
	uid, err := parseUUID(userID)
	if err != nil || !uid.Valid {
		return apitoken.ErrNotFound
	}
	tid, err := parseUUID(tokenID)
	if err != nil || !tid.Valid {
		return apitoken.ErrNotFound
	}
	return s.inTx(ctx, func(q *dbgen.Queries) error {
		n, err := q.RevokeOwnToken(ctx, dbgen.RevokeOwnTokenParams{ID: tid, UserID: uid, RevokedAt: ts(now)})
		if err != nil {
			return err
		}
		if n != 1 {
			return apitoken.ErrNotFound // someone else's, missing or already revoked: indistinguishable
		}
		return audit(ctx, q, ev)
	})
}

func (s *Store) TokenGetByHash(ctx context.Context, hash []byte) (apitoken.Record, error) {
	r, err := s.q.GetTokenByHash(ctx, hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return apitoken.Record{}, apitoken.ErrNotFound
	}
	if err != nil {
		return apitoken.Record{}, err
	}
	return apitoken.Record{ID: r.ID.String(), UserID: r.UserID.String(), Permissions: permsFromStrings(r.Permissions),
		UserRevision: r.UserRevision, ExpiresAt: tsOut(r.ExpiresAt), RevokedAt: tsOut(r.RevokedAt),
		Disabled: r.Disabled, CurrentRevision: r.CurrentRevision}, nil
}

func (s *Store) TokenTouch(ctx context.Context, tokenID string, now time.Time) error {
	id, err := parseUUID(tokenID)
	if err != nil {
		return err
	}
	return s.q.TouchToken(ctx, dbgen.TouchTokenParams{ID: id, LastUsedAt: ts(now)})
}
