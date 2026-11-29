package store

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/settings"
	"github.com/MiyazakiTakara/sakura-ops/internal/store/dbgen"
)

var _ settings.Store = (*Store)(nil)

func settingsView(name, tz string, publicURL pgtype.Text, rev int64, updated pgtype.Timestamptz) settings.Settings {
	return settings.Settings{InstanceName: name, Timezone: tz, PublicURL: publicURL.String, Revision: rev, UpdatedAt: tsOut(updated)}
}

// GetSettings implements settings.Store.
func (s *Store) GetSettings(ctx context.Context) (settings.Settings, error) {
	r, err := s.q.GetInstanceSettings(ctx)
	if err != nil {
		return settings.Settings{}, err
	}
	return settingsView(r.InstanceName, r.Timezone, r.PublicUrl, r.Revision, r.UpdatedAt), nil
}

// UpdateSettings implements settings.Store. It reuses adminTx, so the actor recheck is the same as for
// every other administrative mutation.
func (s *Store) UpdateSettings(ctx context.Context, c admin.Check, p settings.Patch, ev auth.AuditEvent) (settings.Settings, error) {
	var out settings.Settings
	err := s.adminTx(ctx, c, func(q *dbgen.Queries, actor pgtype.UUID) error {
		r, err := q.GetInstanceSettingsForUpdate(ctx)
		if err != nil {
			return err
		}
		cur := settingsView(r.InstanceName, r.Timezone, r.PublicUrl, r.Revision, r.UpdatedAt)
		if cur.Revision != p.Revision {
			return settings.ErrConflict
		}
		next, changed := settings.Apply(cur, p)
		if len(changed) == 0 {
			out = cur
			return nil
		}
		u, err := q.UpdateInstanceSettings(ctx, dbgen.UpdateInstanceSettingsParams{
			InstanceName: next.InstanceName, Timezone: next.Timezone,
			PublicUrl: pgtype.Text{String: next.PublicURL, Valid: next.PublicURL != ""},
			UpdatedAt: ts(ev.OccurredAt),
		})
		if err != nil {
			return err
		}
		out = settingsView(u.InstanceName, u.Timezone, u.PublicUrl, u.Revision, u.UpdatedAt)
		ev.Details = map[string]string{"fields": strings.Join(changed, ","), "revision": strconv.FormatInt(out.Revision, 10)}
		return audit(ctx, q, ev)
	})
	if errors.Is(err, settings.ErrConflict) {
		return settings.Settings{}, err
	}
	return out, err
}
