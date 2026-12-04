package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/catalog"
	"github.com/MiyazakiTakara/sakura-ops/internal/store/dbgen"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

var _ catalog.Store = (*Store)(nil)

func versionRow(slug, source string, retired pgtype.Timestamptz, version int32, name, digest string, canonical []byte,
	risk string, caps, actions []string, by pgtype.UUID, at pgtype.Timestamptz) catalog.VersionRow {
	r := catalog.VersionRow{Slug: slug, Source: source, Retired: retired.Valid, Version: int(version), Name: name, Digest: digest,
		Canonical: canonical, Risk: risk, Capabilities: caps, Actions: actions, ActionRefs: task.ActionRefsOf(canonical), PublishedAt: tsOut(at)}
	if by.Valid {
		r.PublishedBy = by.String()
	}
	return r
}

// withoutBytes drops the canonical bytes of a list row (lists never carry them) after the action references were taken from them.
func withoutBytes(r catalog.VersionRow) catalog.VersionRow {
	r.Canonical = nil
	return r
}

func taskRecord(t dbgen.SakuraopsTask) catalog.TaskRecord {
	r := catalog.TaskRecord{Slug: t.Slug, Source: t.Source, CreatedAt: tsOut(t.CreatedAt)}
	if t.CreatedBy.Valid {
		r.CreatedBy = t.CreatedBy.String()
	}
	if t.RetiredAt.Valid {
		at := tsOut(t.RetiredAt)
		r.RetiredAt = &at
		r.RetiredBy = t.RetiredBy.String()
	}
	return r
}

func draftOf(d dbgen.SakuraopsTaskDraft) catalog.Draft {
	return catalog.Draft{ID: d.ID.String(), OwnerID: d.OwnerID.String(), Revision: d.Revision, CreatedAt: tsOut(d.CreatedAt), UpdatedAt: tsOut(d.UpdatedAt),
		DraftWrite: catalog.DraftWrite{Format: d.Format, Source: d.Source, Slug: d.Slug, Version: int(d.Version), Name: d.Name, Digest: d.Digest}}
}

func (s *Store) ListCatalog(ctx context.Context, f catalog.ListFilter, afterSlug string, limit int) ([]catalog.VersionRow, error) {
	rows, err := s.q.ListCatalog(ctx, dbgen.ListCatalogParams{AfterSlug: afterSlug, Source: f.Source, Risk: f.Risk, Q: f.Query,
		IncludeRetired: f.IncludeRetired, PageLimit: int32(limit)})
	if err != nil {
		return nil, err
	}
	out := make([]catalog.VersionRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, withoutBytes(versionRow(r.Slug, r.Source, r.RetiredAt, r.Version, r.Name, r.Digest, r.Canonical, r.Risk, nil, r.Actions, pgtype.UUID{}, r.PublishedAt)))
	}
	return out, nil
}

func (s *Store) GetTask(ctx context.Context, slug string) (catalog.TaskRecord, []catalog.VersionRow, error) {
	t, err := s.q.GetTaskBySlug(ctx, slug)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.TaskRecord{}, nil, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.TaskRecord{}, nil, err
	}
	rows, err := s.q.ListTaskVersions(ctx, slug)
	if err != nil {
		return catalog.TaskRecord{}, nil, err
	}
	out := make([]catalog.VersionRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, withoutBytes(versionRow(slug, t.Source, t.RetiredAt, r.Version, r.Name, r.Digest, r.Canonical, r.Risk, r.Capabilities, r.Actions, r.PublishedBy, r.PublishedAt)))
	}
	return taskRecord(t), out, nil
}

func (s *Store) GetVersion(ctx context.Context, slug string, version int) (catalog.VersionRow, error) {
	return getVersion(ctx, s.q, slug, version)
}

func getVersion(ctx context.Context, q *dbgen.Queries, slug string, version int) (catalog.VersionRow, error) {
	if version < 1 || version > 2147483647 {
		return catalog.VersionRow{}, catalog.ErrNotFound
	}
	r, err := q.GetTaskVersion(ctx, dbgen.GetTaskVersionParams{Slug: slug, Version: int32(version)})
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.VersionRow{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.VersionRow{}, err
	}
	return versionRow(r.Slug, r.Source, r.RetiredAt, r.Version, r.Name, r.Digest, r.Canonical, r.Risk, r.Capabilities, r.Actions, r.PublishedBy, r.PublishedAt), nil
}

// preflight applies the publish rules to slug@version/digest. It returns the task row when the
// task exists, published=true when exactly this digest is already stored.
func preflight(ctx context.Context, q *dbgen.Queries, lock bool, slug string, version int, digest string) (t dbgen.SakuraopsTask, exists, published bool, err error) {
	if lock {
		t, err = q.GetTaskBySlugForUpdate(ctx, slug)
	} else {
		t, err = q.GetTaskBySlug(ctx, slug)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return t, false, false, nil
	}
	if err != nil {
		return t, false, false, err
	}
	if t.Source == catalog.SourceBuiltin {
		return t, true, false, catalog.ErrSlugReserved
	}
	if cur, gerr := getVersion(ctx, q, slug, version); gerr == nil {
		if cur.Digest == digest {
			return t, true, true, nil
		}
		return t, true, false, catalog.ErrVersionConflict
	} else if !errors.Is(gerr, catalog.ErrNotFound) {
		return t, true, false, gerr
	}
	if t.RetiredAt.Valid {
		return t, true, false, catalog.ErrTaskRetired
	}
	latest, err := q.LatestTaskVersionNumber(ctx, t.ID)
	if err != nil {
		return t, true, false, err
	}
	if version <= int(latest) {
		return t, true, false, catalog.ErrVersionNotGreater
	}
	return t, true, false, nil
}

func (s *Store) Preflight(ctx context.Context, slug string, version int, digest string) (bool, error) {
	_, _, published, err := preflight(ctx, s.q, false, slug, version, digest)
	return published, err
}

func (s *Store) GetDraft(ctx context.Context, ownerID, id string) (catalog.Draft, error) {
	oid, err1 := parseUUID(ownerID)
	did, err2 := parseUUID(id)
	if err1 != nil || err2 != nil || !did.Valid {
		return catalog.Draft{}, catalog.ErrNotFound
	}
	d, err := s.q.GetTaskDraft(ctx, dbgen.GetTaskDraftParams{ID: did, OwnerID: oid})
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.Draft{}, catalog.ErrNotFound
	}
	if err != nil {
		return catalog.Draft{}, err
	}
	return draftOf(d), nil
}

func (s *Store) ListDrafts(ctx context.Context, ownerID string) ([]catalog.Draft, error) {
	oid, err := parseUUID(ownerID)
	if err != nil {
		return nil, err
	}
	rows, err := s.q.ListTaskDrafts(ctx, oid)
	if err != nil {
		return nil, err
	}
	out := make([]catalog.Draft, 0, len(rows))
	for _, r := range rows {
		out = append(out, draftOf(r))
	}
	return out, nil
}

func (s *Store) CreateDraft(ctx context.Context, c admin.Check, d catalog.DraftWrite, ev auth.AuditEvent) (catalog.Draft, error) {
	var out catalog.Draft
	err := s.permTx(ctx, c, authz.TaskWrite, false, func(q *dbgen.Queries, actor pgtype.UUID, _ authz.Subject) error {
		n, err := q.CountTaskDrafts(ctx, actor)
		if err != nil {
			return err
		}
		if n >= catalog.MaxDraftsPerOwner {
			return catalog.ErrDraftLimit
		}
		now := c.Now.UTC()
		r, err := q.InsertTaskDraft(ctx, dbgen.InsertTaskDraftParams{OwnerID: actor, Format: d.Format, Source: d.Source, Slug: d.Slug,
			Version: int32(d.Version), Name: d.Name, Digest: d.Digest, CreatedAt: ts(now)})
		if err != nil {
			return err
		}
		out = catalog.Draft{ID: r.ID.String(), OwnerID: actor.String(), Revision: r.Revision, CreatedAt: now, UpdatedAt: now, DraftWrite: d}
		ev.Details = withDetail(ev.Details, "draft", out.ID)
		return audit(ctx, q, ev)
	})
	return out, err
}

func withDetail(m map[string]string, k, v string) map[string]string {
	out := make(map[string]string, len(m)+1)
	for a, b := range m {
		out[a] = b
	}
	out[k] = v
	return out
}

func (s *Store) ReplaceDraft(ctx context.Context, c admin.Check, id string, revision int64, d catalog.DraftWrite, ev auth.AuditEvent) (catalog.Draft, error) {
	var out catalog.Draft
	did, err := parseUUID(id)
	if err != nil || !did.Valid {
		return out, catalog.ErrNotFound
	}
	err = s.permTx(ctx, c, authz.TaskWrite, false, func(q *dbgen.Queries, actor pgtype.UUID, _ authz.Subject) error {
		cur, err := q.GetTaskDraftForUpdate(ctx, dbgen.GetTaskDraftForUpdateParams{ID: did, OwnerID: actor})
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.ErrNotFound
		}
		if err != nil {
			return err
		}
		if cur.Revision != revision {
			return catalog.ErrDraftChanged
		}
		now := c.Now.UTC()
		rev, err := q.UpdateTaskDraft(ctx, dbgen.UpdateTaskDraftParams{ID: did, OwnerID: actor, Format: d.Format, Source: d.Source, Slug: d.Slug,
			Version: int32(d.Version), Name: d.Name, Digest: d.Digest, UpdatedAt: ts(now)})
		if err != nil {
			return err
		}
		out = catalog.Draft{ID: id, OwnerID: actor.String(), Revision: rev, CreatedAt: tsOut(cur.CreatedAt), UpdatedAt: now, DraftWrite: d}
		return audit(ctx, q, ev)
	})
	return out, err
}

func (s *Store) DeleteDraft(ctx context.Context, c admin.Check, id string, ev auth.AuditEvent) error {
	did, err := parseUUID(id)
	if err != nil || !did.Valid {
		return catalog.ErrNotFound
	}
	return s.permTx(ctx, c, authz.TaskWrite, false, func(q *dbgen.Queries, actor pgtype.UUID, _ authz.Subject) error {
		n, err := q.DeleteTaskDraft(ctx, dbgen.DeleteTaskDraftParams{ID: did, OwnerID: actor})
		if err != nil {
			return err
		}
		if n == 0 {
			return catalog.ErrNotFound
		}
		return audit(ctx, q, ev)
	})
}

func (s *Store) PublishDraft(ctx context.Context, c admin.Check, id string, revision int64, d catalog.PublishData, ev auth.AuditEvent) (catalog.VersionRow, bool, error) {
	var out catalog.VersionRow
	created := false
	did, err := parseUUID(id)
	if err != nil || !did.Valid {
		return out, false, catalog.ErrNotFound
	}
	err = s.permTx(ctx, c, authz.TaskPublish, true, func(q *dbgen.Queries, actor pgtype.UUID, _ authz.Subject) error {
		cur, err := q.GetTaskDraftForUpdate(ctx, dbgen.GetTaskDraftForUpdateParams{ID: did, OwnerID: actor})
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.ErrNotFound
		}
		if err != nil {
			return err
		}
		if cur.Revision != revision || cur.Digest != d.Digest {
			return catalog.ErrDraftChanged
		}
		t, exists, published, err := preflight(ctx, q, true, d.Slug, d.Version, d.Digest)
		if err != nil {
			return err
		}
		if published {
			out, err = getVersion(ctx, q, d.Slug, d.Version)
			if err != nil {
				return err
			}
			ev.Code = "unchanged"
			return audit(ctx, q, ev)
		}
		taskID := t.ID
		if !exists {
			taskID, err = q.InsertTask(ctx, dbgen.InsertTaskParams{Slug: d.Slug, Source: catalog.SourceCustom, CreatedBy: actor, CreatedAt: ts(c.Now.UTC())})
			if err != nil {
				return err
			}
		}
		if _, err := q.InsertTaskVersion(ctx, dbgen.InsertTaskVersionParams{TaskID: taskID, Version: int32(d.Version), Name: d.Name, Digest: d.Digest,
			Canonical: d.Canonical, Risk: d.Risk, Capabilities: nonNil(d.Capabilities), Actions: d.Actions, PublishedBy: actor, PublishedAt: ts(c.Now.UTC())}); err != nil {
			return err
		}
		out, err = getVersion(ctx, q, d.Slug, d.Version)
		if err != nil {
			return err
		}
		created = true
		return audit(ctx, q, ev)
	})
	return out, created, err
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (s *Store) Retire(ctx context.Context, c admin.Check, slug string, ev auth.AuditEvent) (catalog.TaskRecord, error) {
	var out catalog.TaskRecord
	err := s.permTx(ctx, c, authz.TaskPublish, true, func(q *dbgen.Queries, actor pgtype.UUID, _ authz.Subject) error {
		t, err := q.GetTaskBySlugForUpdate(ctx, slug)
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.ErrNotFound
		}
		if err != nil {
			return err
		}
		if t.Source == catalog.SourceBuiltin {
			return catalog.ErrBuiltinImmutable
		}
		if t.RetiredAt.Valid {
			out = taskRecord(t) // already retired: nothing to write or audit
			return nil
		}
		if err := q.RetireTask(ctx, dbgen.RetireTaskParams{ID: t.ID, RetiredAt: ts(c.Now.UTC()), RetiredBy: actor}); err != nil {
			return err
		}
		t, err = q.GetTaskBySlug(ctx, slug)
		if err != nil {
			return err
		}
		out = taskRecord(t)
		return audit(ctx, q, ev)
	})
	return out, err
}

func (s *Store) SyncBuiltins(ctx context.Context, defs []catalog.PublishData) (catalog.SyncResult, error) {
	var res catalog.SyncResult
	err := s.inTx(ctx, func(q *dbgen.Queries) error {
		res = catalog.SyncResult{}
		if err := q.LockTasks(ctx); err != nil {
			return err
		}
		now := time.Now().UTC()
		for _, d := range defs {
			t, err := q.GetTaskBySlugForUpdate(ctx, d.Slug)
			var id pgtype.UUID
			switch {
			case errors.Is(err, pgx.ErrNoRows):
				id, err = q.InsertTask(ctx, dbgen.InsertTaskParams{Slug: d.Slug, Source: catalog.SourceBuiltin, CreatedAt: ts(now)})
				if err != nil {
					return err
				}
			case err != nil:
				return err
			case t.Source != catalog.SourceBuiltin:
				return &catalog.BuiltinSlugTakenError{Slug: d.Slug}
			default:
				id = t.ID
				cur, gerr := getVersion(ctx, q, d.Slug, d.Version)
				if gerr == nil {
					if cur.Digest != d.Digest {
						return &catalog.BuiltinDriftError{Slug: d.Slug, Version: d.Version, Stored: cur.Digest, Embedded: d.Digest}
					}
					res.Unchanged++
					continue
				}
				if !errors.Is(gerr, catalog.ErrNotFound) {
					return gerr
				}
			}
			if _, err := q.InsertTaskVersion(ctx, dbgen.InsertTaskVersionParams{TaskID: id, Version: int32(d.Version), Name: d.Name, Digest: d.Digest,
				Canonical: d.Canonical, Risk: d.Risk, Capabilities: nonNil(d.Capabilities), Actions: d.Actions, PublishedAt: ts(now)}); err != nil {
				return err
			}
			res.Inserted++
		}
		return nil
	})
	return res, err
}
