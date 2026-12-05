package store

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/hosts"
	"github.com/MiyazakiTakara/sakura-ops/internal/store/dbgen"
)

var _ hosts.Store = (*Store)(nil)

func hostView(id pgtype.UUID, alias, desc, env, state string, reason pgtype.Text, mrev, prev int64, created, updated, retired pgtype.Timestamptz) hosts.Host {
	h := hosts.Host{ID: id.String(), Alias: alias, Description: desc, Env: env, State: state, StateReason: reason.String,
		Tags: []string{}, Groups: []hosts.GroupRef{}, MetadataRev: mrev, PolicyRev: prev, CreatedAt: tsOut(created), UpdatedAt: tsOut(updated)}
	if retired.Valid {
		t := tsOut(retired)
		h.RetiredAt = &t
	}
	return h
}

// hydrate adds tags and the groups the reader may see (a group-scoped reader never learns about
// other groups of the host) to the hosts of one page.
func hydrate(ctx context.Context, q *dbgen.Queries, vis authz.Visibility, hs []hosts.Host) error {
	if len(hs) == 0 {
		return nil
	}
	ids := make([]string, len(hs))
	idx := make(map[string]int, len(hs))
	for i, h := range hs {
		ids[i], idx[h.ID] = h.ID, i
	}
	uids, err := uuidList(ids)
	if err != nil {
		return err
	}
	tags, err := q.ListTagsForHosts(ctx, uids)
	if err != nil {
		return err
	}
	for _, t := range tags {
		i := idx[t.HostID.String()]
		hs[i].Tags = append(hs[i].Tags, t.Tag)
	}
	allowed, except, err := visArgs(vis)
	if err != nil {
		return err
	}
	profs, err := q.ListProfilesForHosts(ctx, uids)
	if err != nil {
		return err
	}
	for _, p := range profs {
		i := idx[p.HostID.String()]
		hs[i].Profile = &hosts.ProfileRef{VersionID: p.VersionID.String(), Slug: p.Slug, Version: int(p.Version), Retired: p.RetiredAt.Valid}
	}
	groups, err := q.ListVisibleGroupsForHosts(ctx, dbgen.ListVisibleGroupsForHostsParams{Ids: uids, AllGroups: vis.All, ExceptGroups: except, AllowedGroups: allowed})
	if err != nil {
		return err
	}
	for _, g := range groups {
		i := idx[g.HostID.String()]
		hs[i].Groups = append(hs[i].Groups, hosts.GroupRef{ID: g.GroupID.String(), Name: g.Name})
	}
	return nil
}

func (s *Store) ListHosts(ctx context.Context, v authz.Visibility, f hosts.Filter, after admin.Cursor, limit int) ([]hosts.Host, error) {
	allowed, except, err := visArgs(v)
	if err != nil {
		return nil, err
	}
	norm, id, err := cursorArgs(after)
	if err != nil {
		return nil, err
	}
	filterGroup := nilUUID()
	if f.GroupID != "" {
		if !v.Contains(f.GroupID) {
			return []hosts.Host{}, nil // a filter must not reveal the members of a group the caller cannot read
		}
		if filterGroup, err = parseUUID(f.GroupID); err != nil {
			return nil, err
		}
	}
	rows, err := s.q.ListVisibleHosts(ctx, dbgen.ListVisibleHostsParams{ExceptGroups: except, AllGroups: v.All, AllowedGroups: allowed,
		State: f.State, ExcludeRetired: f.ExcludeRetired, Env: f.Env, AliasPrefix: f.AliasPrefix, Tag: f.Tag, FilterGroup: filterGroup,
		AfterNorm: norm, AfterID: id, PageLimit: int32(limit)})
	if err != nil {
		return nil, err
	}
	out := make([]hosts.Host, 0, len(rows))
	for _, r := range rows {
		out = append(out, hostView(r.ID, r.Alias, r.Description, r.Env, r.State, r.StateReason, r.MetadataRev, r.PolicyRev, r.CreatedAt, r.UpdatedAt, r.RetiredAt))
	}
	return out, hydrate(ctx, s.q, v, out)
}

func (s *Store) GetHost(ctx context.Context, v authz.Visibility, id string) (hosts.Host, error) {
	hid, err := parseUUID(id)
	if err != nil || !hid.Valid {
		return hosts.Host{}, admin.ErrNotFound
	}
	allowed, except, err := visArgs(v)
	if err != nil {
		return hosts.Host{}, err
	}
	r, err := s.q.GetVisibleHost(ctx, dbgen.GetVisibleHostParams{ID: hid, AllGroups: v.All, ExceptGroups: except, AllowedGroups: allowed})
	if errors.Is(err, pgx.ErrNoRows) {
		return hosts.Host{}, admin.ErrNotFound
	}
	if err != nil {
		return hosts.Host{}, err
	}
	hs := []hosts.Host{hostView(r.ID, r.Alias, r.Description, r.Env, r.State, r.StateReason, r.MetadataRev, r.PolicyRev, r.CreatedAt, r.UpdatedAt, r.RetiredAt)}
	if err := hydrate(ctx, s.q, v, hs); err != nil {
		return hosts.Host{}, err
	}
	return hs[0], nil
}

// GetHostFacts implements hosts.Store: the facts of a host the caller may read.
func (s *Store) GetHostFacts(ctx context.Context, v authz.Visibility, id string) (hosts.Facts, error) {
	hid, err := parseUUID(id)
	if err != nil || !hid.Valid {
		return hosts.Facts{}, admin.ErrNotFound
	}
	allowed, except, err := visArgs(v)
	if err != nil {
		return hosts.Facts{}, err
	}
	// One snapshot: the visibility decision and the facts must describe the same moment.
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return hosts.Facts{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)
	if _, err := q.GetVisibleHost(ctx, dbgen.GetVisibleHostParams{ID: hid, AllGroups: v.All, ExceptGroups: except, AllowedGroups: allowed}); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return hosts.Facts{}, admin.ErrNotFound
		}
		return hosts.Facts{}, err
	}
	r, err := q.GetVisibleHostFacts(ctx, dbgen.GetVisibleHostFactsParams{ID: hid, AllGroups: v.All, ExceptGroups: except, AllowedGroups: allowed})
	if errors.Is(err, pgx.ErrNoRows) {
		return hosts.Facts{HostID: hid.String()}, nil
	}
	if err != nil {
		return hosts.Facts{}, err
	}
	return hosts.Facts{HostID: r.HostID.String(), Collected: true, OSID: r.OsID, OSVersion: r.OsVersion, Kernel: r.Kernel, Arch: r.Arch,
		UptimeSeconds: r.UptimeSeconds, BootID: r.BootID, ObservedAt: tsOut(r.ObservedAt), ReceivedAt: tsOut(r.ReceivedAt)}, nil
}

// GetHostResources implements hosts.Store: the resource observation of a host the caller may read.
func (s *Store) GetHostResources(ctx context.Context, v authz.Visibility, id string) (hosts.Resources, error) {
	hid, err := parseUUID(id)
	if err != nil || !hid.Valid {
		return hosts.Resources{}, admin.ErrNotFound
	}
	allowed, except, err := visArgs(v)
	if err != nil {
		return hosts.Resources{}, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return hosts.Resources{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)
	if _, err := q.GetVisibleHost(ctx, dbgen.GetVisibleHostParams{ID: hid, AllGroups: v.All, ExceptGroups: except, AllowedGroups: allowed}); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return hosts.Resources{}, admin.ErrNotFound
		}
		return hosts.Resources{}, err
	}
	r, err := q.GetVisibleHostResources(ctx, dbgen.GetVisibleHostResourcesParams{ID: hid, AllGroups: v.All, ExceptGroups: except, AllowedGroups: allowed})
	if errors.Is(err, pgx.ErrNoRows) {
		return hosts.Resources{HostID: hid.String()}, nil
	}
	if err != nil {
		return hosts.Resources{}, err
	}
	i8 := func(p pgtype.Int8) *int64 {
		if !p.Valid {
			return nil
		}
		return &p.Int64
	}
	i4 := func(p pgtype.Int4) *int32 {
		if !p.Valid {
			return nil
		}
		return &p.Int32
	}
	i2 := func(p pgtype.Int2) *int16 {
		if !p.Valid {
			return nil
		}
		return &p.Int16
	}
	txt := func(p pgtype.Text) *string {
		if !p.Valid {
			return nil
		}
		return &p.String
	}
	return hosts.Resources{HostID: r.HostID.String(), Collected: true, Status: r.Status, ErrorCode: r.ErrorCode.String,
		MemTotalBytes: i8(r.MemTotalBytes), MemAvailableBytes: i8(r.MemAvailableBytes), SwapTotalBytes: i8(r.SwapTotalBytes), SwapUsedBytes: i8(r.SwapUsedBytes),
		Load1Milli: i8(r.Load1Milli), Load5Milli: i8(r.Load5Milli), Load15Milli: i8(r.Load15Milli), CPUCount: i4(r.CpuCount), CPUModel: txt(r.CpuModel),
		UptimeSeconds: i8(r.UptimeSeconds), DiskMaxUsedPercent: i2(r.DiskMaxUsedPercent), DiskMaxUsedMount: txt(r.DiskMaxUsedMount),
		DiskMountsCount: i4(r.DiskMountsCount), InodeMaxUsedPercent: i2(r.InodeMaxUsedPercent),
		ObservedAt: tsOut(r.ObservedAt), ReceivedAt: tsOut(r.ReceivedAt)}, nil
}

// GetHostStatus implements hosts.Store: the status and update observations of a host the caller may read.
func (s *Store) GetHostStatus(ctx context.Context, v authz.Visibility, id string) (hosts.HostStatusReport, error) {
	hid, err := parseUUID(id)
	if err != nil || !hid.Valid {
		return hosts.HostStatusReport{}, admin.ErrNotFound
	}
	allowed, except, err := visArgs(v)
	if err != nil {
		return hosts.HostStatusReport{}, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return hosts.HostStatusReport{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)
	if _, err := q.GetVisibleHost(ctx, dbgen.GetVisibleHostParams{ID: hid, AllGroups: v.All, ExceptGroups: except, AllowedGroups: allowed}); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return hosts.HostStatusReport{}, admin.ErrNotFound
		}
		return hosts.HostStatusReport{}, err
	}
	rep := hosts.HostStatusReport{HostID: hid.String()}
	i4 := func(p pgtype.Int4) *int32 {
		if !p.Valid {
			return nil
		}
		return &p.Int32
	}
	st, err := q.GetVisibleHostStatus(ctx, dbgen.GetVisibleHostStatusParams{ID: hid, AllGroups: v.All, ExceptGroups: except, AllowedGroups: allowed})
	switch {
	case err == nil:
		rep.System = hosts.StatusObs{Collected: true, Status: st.Status, ErrorCode: st.ErrorCode.String, ServicesState: st.ServicesState,
			PkgManager: st.PkgManager, PackagesState: st.PackagesState, RebootState: st.RebootState, ServicesRunning: i4(st.ServicesRunningCount),
			PackagesInstalled: i4(st.PackagesInstalledCount), ObservedAt: tsOut(st.ObservedAt), ReceivedAt: tsOut(st.ReceivedAt)}
	case !errors.Is(err, pgx.ErrNoRows):
		return hosts.HostStatusReport{}, err
	}
	up, err := q.GetVisibleHostUpdates(ctx, dbgen.GetVisibleHostUpdatesParams{ID: hid, AllGroups: v.All, ExceptGroups: except, AllowedGroups: allowed})
	switch {
	case err == nil:
		var age *int64
		if up.CacheAgeSeconds.Valid {
			age = &up.CacheAgeSeconds.Int64
		}
		rep.Updates = hosts.UpdatesObs{Collected: true, Status: up.Status, ErrorCode: up.ErrorCode.String, Source: up.UpdatesSource, State: up.UpdatesState,
			Upgradable: i4(up.UpgradableCount), Security: i4(up.SecurityCount), CacheAgeSeconds: age,
			ObservedAt: tsOut(up.ObservedAt), ReceivedAt: tsOut(up.ReceivedAt)}
	case !errors.Is(err, pgx.ErrNoRows):
		return hosts.HostStatusReport{}, err
	}
	return rep, nil
}

// lockHost locks the host row and applies the actor's own read decision: a host the actor may not
// read (a deny of any of its groups, or no grant reaching it) is as absent as a missing one.
func lockHost(ctx context.Context, q *dbgen.Queries, sub authz.Subject, hid pgtype.UUID) (dbgen.GetHostForUpdateRow, error) {
	r, err := q.GetHostForUpdate(ctx, hid)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, admin.ErrNotFound
	}
	if err != nil {
		return r, err
	}
	gs, err := q.ListHostGroupIDs(ctx, hid)
	if err != nil {
		return r, err
	}
	ids := make([]string, len(gs))
	for i, g := range gs {
		ids[i] = g.String()
	}
	if d := authz.Decide(sub, authz.HostRead, authz.InGroups(ids...)); !d.Allow {
		return r, admin.ErrNotFound
	}
	return r, nil
}

// reload reads the host back inside the transaction for the answer.
func reload(ctx context.Context, q *dbgen.Queries, sub authz.Subject, hid pgtype.UUID) (hosts.Host, error) {
	r, err := q.GetHostForUpdate(ctx, hid)
	if err != nil {
		return hosts.Host{}, err
	}
	hs := []hosts.Host{hostView(r.ID, r.Alias, r.Description, r.Env, r.State, r.StateReason, r.MetadataRev, r.PolicyRev, r.CreatedAt, r.UpdatedAt, r.RetiredAt)}
	if err := hydrate(ctx, q, authz.Visible(sub, authz.HostRead), hs); err != nil {
		return hosts.Host{}, err
	}
	return hs[0], nil
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func (s *Store) CreateHost(ctx context.Context, c admin.Check, n hosts.NewHost, ev auth.AuditEvent) (hosts.Host, error) {
	var out hosts.Host
	err := s.permTx(ctx, c, authz.EnrollmentManage, false, func(q *dbgen.Queries, actor pgtype.UUID, sub authz.Subject) error {
		id, err := q.InsertHost(ctx, dbgen.InsertHostParams{Alias: n.Alias, AliasNorm: n.AliasNorm, Description: n.Description, Env: n.Env,
			CreatedAt: ts(c.Now), CreatedBy: actor, DefaultProfile: hosts.DefaultProfileSlug})
		if err != nil {
			if isUnique(err) {
				return hosts.ErrAliasTaken
			}
			return err
		}
		for _, t := range n.Tags {
			if err := q.InsertHostTag(ctx, dbgen.InsertHostTagParams{HostID: id, Tag: t}); err != nil {
				return err
			}
		}
		if out, err = reload(ctx, q, sub, id); err != nil {
			return err
		}
		ev.Details["host_id"] = out.ID
		ev.Details["alias"] = n.AliasNorm
		ev.Details["env"] = n.Env
		ev.Details["tags"] = itoa(int64(len(n.Tags)))
		if out.Profile != nil {
			ev.Details["profile"] = out.Profile.Slug + "@" + itoa(int64(out.Profile.Version))
		}
		return audit(ctx, q, ev)
	})
	return out, err
}

func hostID(id string) (pgtype.UUID, error) {
	hid, err := parseUUID(id)
	if err != nil || !hid.Valid {
		return hid, admin.ErrNotFound
	}
	return hid, nil
}

func (s *Store) UpdateHost(ctx context.Context, c admin.Check, id string, rev hosts.Rev, p hosts.Patch, ev auth.AuditEvent) (hosts.Host, error) {
	hid, err := hostID(id)
	if err != nil {
		return hosts.Host{}, err
	}
	var out hosts.Host
	err = s.permTx(ctx, c, authz.EnrollmentManage, false, func(q *dbgen.Queries, actor pgtype.UUID, sub authz.Subject) error {
		cur, err := lockHost(ctx, q, sub, hid)
		if err != nil {
			return err
		}
		if cur.State == hosts.StateRetired {
			return hosts.ErrRetired
		}
		if cur.MetadataRev != rev.Metadata || cur.PolicyRev != rev.Policy {
			return hosts.ErrPreconditionFailed
		}
		var fields []string
		alias, norm, desc := cur.Alias, cur.AliasNorm, cur.Description
		if p.Alias != nil && *p.Alias != cur.Alias {
			alias, norm = *p.Alias, *p.AliasNorm
			fields = append(fields, "alias")
		}
		if p.Description != nil && *p.Description != cur.Description {
			desc = *p.Description
			fields = append(fields, "description")
		}
		tagsChanged := false
		if p.Tags != nil {
			have, err := q.ListHostTags(ctx, hid)
			if err != nil {
				return err
			}
			want := slices.Clone(*p.Tags)
			slices.Sort(want)
			if !slices.Equal(have, want) {
				tagsChanged = true
				fields = append(fields, "tags")
				if err := q.DeleteHostTags(ctx, hid); err != nil {
					return err
				}
				for _, t := range want {
					if err := q.InsertHostTag(ctx, dbgen.InsertHostTagParams{HostID: hid, Tag: t}); err != nil {
						return err
					}
				}
			}
		}
		if len(fields) == 0 { // idempotent: nothing changes, nothing to audit
			out, err = reload(ctx, q, sub, hid)
			return err
		}
		// One revision step per request, however many fields changed.
		if tagsChanged && len(fields) == 1 {
			_, err = q.BumpHostMetadataRev(ctx, dbgen.BumpHostMetadataRevParams{ID: hid, UpdatedAt: ts(c.Now)})
		} else {
			_, err = q.UpdateHostMetadata(ctx, dbgen.UpdateHostMetadataParams{ID: hid, Alias: alias, AliasNorm: norm, Description: desc, UpdatedAt: ts(c.Now)})
		}
		if err != nil {
			if isUnique(err) {
				return hosts.ErrAliasTaken
			}
			return err
		}
		if out, err = reload(ctx, q, sub, hid); err != nil {
			return err
		}
		ev.Details["host_id"] = out.ID
		ev.Details["fields"] = strings.Join(fields, ",")
		ev.Details["metadata_rev"] = itoa(out.MetadataRev)
		return audit(ctx, q, ev)
	})
	return out, err
}

func (s *Store) SetEnv(ctx context.Context, c admin.Check, id string, rev hosts.Rev, env string, ev auth.AuditEvent) (hosts.Host, error) {
	hid, err := hostID(id)
	if err != nil {
		return hosts.Host{}, err
	}
	var out hosts.Host
	err = s.permTx(ctx, c, authz.EnrollmentManage, true, func(q *dbgen.Queries, actor pgtype.UUID, sub authz.Subject) error {
		cur, err := lockHost(ctx, q, sub, hid)
		if err != nil {
			return err
		}
		if cur.State == hosts.StateRetired {
			return hosts.ErrRetired
		}
		if cur.MetadataRev != rev.Metadata || cur.PolicyRev != rev.Policy {
			return hosts.ErrPreconditionFailed
		}
		if cur.Env == env {
			out, err = reload(ctx, q, sub, hid)
			return err
		}
		if _, err := q.SetHostEnv(ctx, dbgen.SetHostEnvParams{ID: hid, Env: env, UpdatedAt: ts(c.Now)}); err != nil {
			return err
		}
		if out, err = reload(ctx, q, sub, hid); err != nil {
			return err
		}
		ev.Details["host_id"] = out.ID
		ev.Details["from"] = cur.Env
		ev.Details["to"] = env
		ev.Details["policy_rev"] = itoa(out.PolicyRev)
		return audit(ctx, q, ev)
	})
	return out, err
}

func (s *Store) Transition(ctx context.Context, c admin.Check, id string, t hosts.Transition, reason string, ev auth.AuditEvent) (hosts.Host, error) {
	hid, err := hostID(id)
	if err != nil {
		return hosts.Host{}, err
	}
	var out hosts.Host
	err = s.permTx(ctx, c, authz.EnrollmentManage, true, func(q *dbgen.Queries, actor pgtype.UUID, sub authz.Subject) error {
		cur, err := lockHost(ctx, q, sub, hid)
		if err != nil {
			return err
		}
		if cur.State == hosts.StateRetired {
			return hosts.ErrRetired
		}
		switch t {
		case hosts.Suspend:
			if cur.State != hosts.StatePending && cur.State != hosts.StateActive {
				return hosts.ErrInvalidState
			}
			_, err = q.SuspendHost(ctx, dbgen.SuspendHostParams{ID: hid, Reason: reason, At: ts(c.Now)})
		case hosts.Resume:
			if cur.State != hosts.StateSuspended {
				return hosts.ErrInvalidState
			}
			_, err = q.ResumeHost(ctx, dbgen.ResumeHostParams{ID: hid, At: ts(c.Now)})
		case hosts.Retire:
			// A retired host is terminal: its agent identity and certificates are revoked in the same transaction (NEXT-017a).
			if err = revokeIdentityOfRetiredHost(ctx, q, hid, actor, reason, c.Now, ev); err != nil {
				return err
			}
			_, err = q.RetireHost(ctx, dbgen.RetireHostParams{ID: hid, Reason: reason, At: ts(c.Now), By: actor})
		default:
			return hosts.ErrInvalidState
		}
		if err != nil {
			return err
		}
		if out, err = reload(ctx, q, sub, hid); err != nil {
			return err
		}
		ev.Details["host_id"] = out.ID
		ev.Details["from"] = cur.State
		ev.Details["to"] = out.State
		if reason != "" {
			ev.Details["reason"] = reason
		}
		ev.Details["policy_rev"] = itoa(out.PolicyRev)
		return audit(ctx, q, ev)
	})
	return out, err
}

func (s *Store) SetMembership(ctx context.Context, c admin.Check, id, groupID string, add bool, ev auth.AuditEvent) (hosts.Host, error) {
	hid, err := hostID(id)
	if err != nil {
		return hosts.Host{}, err
	}
	gid, err := parseUUID(groupID)
	if err != nil || !gid.Valid {
		return hosts.Host{}, admin.ErrGroupNotFound
	}
	var out hosts.Host
	err = s.permTx(ctx, c, authz.RBACManage, true, func(q *dbgen.Queries, actor pgtype.UUID, sub authz.Subject) error {
		cur, err := lockHost(ctx, q, sub, hid)
		if err != nil {
			return err
		}
		if cur.State == hosts.StateRetired {
			return hosts.ErrRetired
		}
		ok, err := q.GroupExists(ctx, gid)
		if err != nil {
			return err
		}
		if !ok {
			return admin.ErrGroupNotFound
		}
		var n int64
		if add {
			n, err = q.InsertHostMember(ctx, dbgen.InsertHostMemberParams{HostID: hid, GroupID: gid, AddedAt: ts(c.Now), AddedBy: actor})
		} else {
			n, err = q.DeleteHostMember(ctx, dbgen.DeleteHostMemberParams{HostID: hid, GroupID: gid})
			if err == nil && n == 0 {
				return admin.ErrNotFound // not a member
			}
		}
		if err != nil {
			return err
		}
		if n == 0 { // already a member: idempotent, nothing changes, nothing to audit
			out, err = reload(ctx, q, sub, hid)
			return err
		}
		grev, err := q.BumpGroupRevision(ctx, gid)
		if err != nil {
			return err
		}
		prev, err := q.BumpHostPolicyRev(ctx, dbgen.BumpHostPolicyRevParams{ID: hid, UpdatedAt: ts(c.Now)})
		if err != nil {
			return err
		}
		if out, err = reload(ctx, q, sub, hid); err != nil {
			return err
		}
		ev.Details["host_id"] = out.ID
		ev.Details["group_revision"] = itoa(grev)
		ev.Details["policy_rev"] = itoa(prev)
		return audit(ctx, q, ev)
	})
	return out, err
}

func (s *Store) AssignProfile(ctx context.Context, c admin.Check, id string, rev hosts.Rev, profileVersionID string, ev auth.AuditEvent) (hosts.Host, error) {
	hid, err := hostID(id)
	if err != nil {
		return hosts.Host{}, err
	}
	var out hosts.Host
	err = s.permTx(ctx, c, authz.PolicyManage, true, func(q *dbgen.Queries, actor pgtype.UUID, sub authz.Subject) error {
		cur, err := lockHost(ctx, q, sub, hid)
		if err != nil {
			return err
		}
		if cur.State == hosts.StateRetired {
			return hosts.ErrRetired
		}
		if cur.MetadataRev != rev.Metadata || cur.PolicyRev != rev.Policy {
			return hosts.ErrPreconditionFailed
		}
		pid, err := parseUUID(profileVersionID)
		if err != nil || !pid.Valid {
			return &admin.ValidationError{Path: "profile_version_id", Code: "profile_version", Message: "must be the id of a published profile version"}
		}
		pv, err := q.GetProfileVersionByID(ctx, pid)
		if errors.Is(err, pgx.ErrNoRows) {
			return &admin.ValidationError{Path: "profile_version_id", Code: "profile_version", Message: "must be the id of a published profile version"}
		}
		if err != nil {
			return err
		}
		if pv.RetiredAt.Valid {
			return hosts.ErrProfileRetired
		}
		before, err := reload(ctx, q, sub, hid)
		if err != nil {
			return err
		}
		if before.Profile != nil && before.Profile.VersionID == pid.String() {
			out = before // idempotent: nothing changes, nothing to audit
			return nil
		}
		prev, err := q.AssignHostProfile(ctx, dbgen.AssignHostProfileParams{ID: hid, ProfileVersionID: pid, UpdatedAt: ts(c.Now)})
		if err != nil {
			return err
		}
		if out, err = reload(ctx, q, sub, hid); err != nil {
			return err
		}
		from := "none"
		if before.Profile != nil {
			from = before.Profile.Slug + "@" + itoa(int64(before.Profile.Version))
		}
		ev.Details["host_id"] = out.ID
		ev.Details["from"] = from
		ev.Details["to"] = pv.Slug + "@" + itoa(int64(pv.Version))
		ev.Details["policy_rev"] = itoa(prev)
		return audit(ctx, q, ev)
	})
	return out, err
}
