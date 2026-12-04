package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/profiles"
	"github.com/MiyazakiTakara/sakura-ops/internal/store/dbgen"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

var _ profiles.Store = (*Store)(nil)

func profileRow(id pgtype.UUID, slug, source string, retired pgtype.Timestamptz, version int32, name, digest string,
	canonical []byte, by pgtype.UUID, at pgtype.Timestamptz) profiles.VersionRow {
	r := profiles.VersionRow{ID: id.String(), Slug: slug, Source: source, Retired: retired.Valid, Version: int(version), Name: name,
		Digest: digest, Canonical: canonical, PublishedAt: tsOut(at)}
	if by.Valid {
		r.PublishedBy = by.String()
	}
	return r
}

func (s *Store) ListProfiles(ctx context.Context, afterSlug string, limit int, includeRetired bool) ([]profiles.VersionRow, error) {
	rows, err := s.q.ListLatestProfiles(ctx, dbgen.ListLatestProfilesParams{AfterSlug: afterSlug, IncludeRetired: includeRetired, PageLimit: int32(limit)})
	if err != nil {
		return nil, err
	}
	out := make([]profiles.VersionRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, profileRow(r.ID, r.Slug, r.Source, r.RetiredAt, r.Version, r.Name, r.Digest, r.Canonical, r.PublishedBy, r.PublishedAt))
	}
	return out, nil
}

func (s *Store) GetProfile(ctx context.Context, slug string) (profiles.Record, []profiles.VersionRow, error) {
	p, err := s.q.GetProfileBySlug(ctx, slug)
	if errors.Is(err, pgx.ErrNoRows) {
		return profiles.Record{}, nil, profiles.ErrNotFound
	}
	if err != nil {
		return profiles.Record{}, nil, err
	}
	rows, err := s.q.ListProfileVersions(ctx, slug)
	if err != nil {
		return profiles.Record{}, nil, err
	}
	rec := profiles.Record{Slug: p.Slug, Source: p.Source, CreatedAt: tsOut(p.CreatedAt)}
	if p.RetiredAt.Valid {
		at := tsOut(p.RetiredAt)
		rec.RetiredAt = &at
	}
	out := make([]profiles.VersionRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, profileRow(r.ID, slug, p.Source, p.RetiredAt, r.Version, r.Name, r.Digest, nil, pgtype.UUID{}, r.PublishedAt))
	}
	return rec, out, nil
}

func (s *Store) GetProfileVersion(ctx context.Context, slug string, version int) (profiles.VersionRow, error) {
	return getProfileVersion(ctx, s.q, slug, version)
}

func getProfileVersion(ctx context.Context, q *dbgen.Queries, slug string, version int) (profiles.VersionRow, error) {
	if version < 1 || version > 2147483647 {
		return profiles.VersionRow{}, profiles.ErrNotFound
	}
	r, err := q.GetProfileVersion(ctx, dbgen.GetProfileVersionParams{Slug: slug, Version: int32(version)})
	if errors.Is(err, pgx.ErrNoRows) {
		return profiles.VersionRow{}, profiles.ErrNotFound
	}
	if err != nil {
		return profiles.VersionRow{}, err
	}
	return profileRow(r.ID, r.Slug, r.Source, r.RetiredAt, r.Version, r.Name, r.Digest, r.Canonical, r.PublishedBy, r.PublishedAt), nil
}

func (s *Store) TaskVersionByDigest(ctx context.Context, digest string) (profiles.TaskInfo, error) {
	r, err := s.q.GetTaskVersionByDigest(ctx, digest)
	if errors.Is(err, pgx.ErrNoRows) {
		return profiles.TaskInfo{}, profiles.ErrNotFound
	}
	if err != nil {
		return profiles.TaskInfo{}, err
	}
	return profiles.TaskInfo{Slug: r.Slug, Version: int(r.Version), Name: r.Name, Digest: r.Digest, Risk: r.Risk, Actions: r.Actions, ActionRefs: task.ActionRefsOf(r.Canonical)}, nil
}

func (s *Store) HostInput(ctx context.Context, v authz.Visibility, id string) (profiles.HostInput, error) {
	hid, err := parseUUID(id)
	if err != nil || !hid.Valid {
		return profiles.HostInput{}, admin.ErrNotFound
	}
	allowed, except, err := visArgs(v)
	if err != nil {
		return profiles.HostInput{}, err
	}
	r, err := s.q.GetVisibleHost(ctx, dbgen.GetVisibleHostParams{ID: hid, AllGroups: v.All, ExceptGroups: except, AllowedGroups: allowed})
	if errors.Is(err, pgx.ErrNoRows) {
		return profiles.HostInput{}, admin.ErrNotFound
	}
	if err != nil {
		return profiles.HostInput{}, err
	}
	in := profiles.HostInput{HostID: r.ID.String(), State: r.State, PolicyRev: r.PolicyRev}
	if r.ProfileVersionID.Valid {
		pv, err := s.q.GetProfileVersionByID(ctx, r.ProfileVersionID)
		if err != nil {
			return profiles.HostInput{}, err
		}
		row := profileRow(pv.ID, pv.Slug, pv.Source, pv.RetiredAt, pv.Version, pv.Name, pv.Digest, pv.Canonical, pv.PublishedBy, pv.PublishedAt)
		in.Profile = &row
	}
	return in, nil
}

func (s *Store) SyncBuiltinProfiles(ctx context.Context, defs []profiles.BuiltinData) (profiles.SyncResult, error) {
	var res profiles.SyncResult
	err := s.inTx(ctx, func(q *dbgen.Queries) error {
		res = profiles.SyncResult{}
		if err := q.LockProfiles(ctx); err != nil {
			return err
		}
		now := time.Now().UTC()
		for _, d := range defs {
			p, err := q.GetProfileBySlugForUpdate(ctx, d.Slug)
			var id pgtype.UUID
			switch {
			case errors.Is(err, pgx.ErrNoRows):
				id, err = q.InsertProfile(ctx, dbgen.InsertProfileParams{Slug: d.Slug, Source: profiles.SourceBuiltin, CreatedAt: ts(now)})
				if err != nil {
					return err
				}
			case err != nil:
				return err
			case p.Source != profiles.SourceBuiltin:
				return &profiles.BuiltinSlugTakenError{Slug: d.Slug}
			default:
				id = p.ID
				cur, gerr := getProfileVersion(ctx, q, d.Slug, d.Version)
				if gerr == nil {
					if cur.Digest != d.Digest {
						return &profiles.BuiltinDriftError{Slug: d.Slug, Version: d.Version, Stored: cur.Digest, Embedded: d.Digest}
					}
					res.Unchanged++
					continue
				}
				if !errors.Is(gerr, profiles.ErrNotFound) {
					return gerr
				}
			}
			if _, err := q.InsertProfileVersion(ctx, dbgen.InsertProfileVersionParams{ProfileID: id, Version: int32(d.Version), Name: d.Name,
				Digest: d.Digest, Canonical: d.Canonical, PublishedAt: ts(now)}); err != nil {
				return err
			}
			res.Inserted++
		}
		return nil
	})
	return res, err
}
