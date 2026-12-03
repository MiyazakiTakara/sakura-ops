package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/plans"
	"github.com/MiyazakiTakara/sakura-ops/internal/store/dbgen"
)

var _ plans.Store = (*Store)(nil)

func (s *Store) TaskVersionForPlan(ctx context.Context, slug string, version int) (plans.TaskVersionRow, error) {
	if version < 1 || version > 2147483647 {
		return plans.TaskVersionRow{}, plans.ErrTaskNotFound
	}
	r, err := s.q.GetTaskVersionForPlan(ctx, dbgen.GetTaskVersionForPlanParams{Slug: slug, Version: int32(version)})
	if errors.Is(err, pgx.ErrNoRows) {
		return plans.TaskVersionRow{}, plans.ErrTaskNotFound
	}
	if err != nil {
		return plans.TaskVersionRow{}, err
	}
	return plans.TaskVersionRow{ID: r.ID.String(), Retired: r.RetiredAt.Valid, Digest: r.Digest, Canonical: r.Canonical, Risk: r.Risk, Actions: r.Actions}, nil
}

// hostGroups maps host id to its groups (with revisions) for the given hosts.
func hostGroups(ctx context.Context, q *dbgen.Queries, ids []pgtype.UUID) (map[string][]plans.GroupRev, error) {
	rows, err := q.ListHostGroupMemberships(ctx, ids)
	if err != nil {
		return nil, err
	}
	out := map[string][]plans.GroupRev{}
	for _, r := range rows {
		h := r.HostID.String()
		out[h] = append(out[h], plans.GroupRev{GroupID: r.GroupID.String(), Revision: r.Revision})
	}
	return out, nil
}

func groupResource(gs []plans.GroupRev) authz.Resource {
	ids := make([]string, len(gs))
	for i, g := range gs {
		ids[i] = g.GroupID
	}
	return authz.InGroups(ids...)
}

// pinnedOf parses the task references of a profile version after checking the bytes against the digest.
func pinnedOf(canonical []byte, digest string) ([]plans.PinnedTask, error) {
	if plans.DigestOf(canonical) != digest {
		return nil, plans.ErrIntegrity
	}
	var doc struct {
		Tasks []struct {
			ID      string `json:"id"`
			Version int    `json:"version"`
			Digest  string `json:"digest"`
		} `json:"tasks"`
	}
	if err := json.Unmarshal(canonical, &doc); err != nil {
		return nil, plans.ErrIntegrity
	}
	out := make([]plans.PinnedTask, 0, len(doc.Tasks))
	for _, t := range doc.Tasks {
		out = append(out, plans.PinnedTask{Slug: t.ID, Version: t.Version, Digest: t.Digest})
	}
	return out, nil
}

func (s *Store) CreatePlan(ctx context.Context, c admin.Check, np plans.NewPlan, ev auth.AuditEvent) (plans.Plan, error) {
	var out plans.Plan
	err := s.actorTx(ctx, c, nil, func(q *dbgen.Queries, actor pgtype.UUID, sub authz.Subject, _ dbgen.GetSessionReauthRow) error {
		tv, err := q.GetTaskVersionForPlan(ctx, dbgen.GetTaskVersionForPlanParams{Slug: np.Rule.Slug, Version: int32(np.Rule.Version)})
		if errors.Is(err, pgx.ErrNoRows) {
			return plans.ErrTaskNotFound
		}
		if err != nil {
			return err
		}
		if tv.RetiredAt.Valid {
			return plans.ErrTaskRetired
		}
		if tv.Digest != np.Rule.Digest || tv.ID.String() != np.TaskVersionID {
			return plans.ErrTaskChanged
		}

		ids, err := uuidList(np.HostIDs)
		if err != nil {
			return admin.ErrNotFound
		}
		locked, err := q.LockHostsShare(ctx, ids)
		if err != nil {
			return err
		}
		byID := make(map[string]dbgen.LockHostsShareRow, len(locked))
		for _, h := range locked {
			byID[h.ID.String()] = h
		}
		groups, err := hostGroups(ctx, q, ids)
		if err != nil {
			return err
		}
		// Pass 1: every target must exist and be readable by the actor. A missing and an unreadable host are
		// the same answer, and nothing says which one.
		for _, id := range np.HostIDs {
			if _, ok := byID[id]; !ok {
				return admin.ErrNotFound
			}
			if d := authz.Decide(sub, authz.HostRead, groupResource(groups[id])); !d.Allow {
				return admin.ErrNotFound
			}
		}
		// Pass 2: run.plan on every target. The actor can see each host, so naming the refusal reveals nothing.
		for _, id := range np.HostIDs {
			if d := authz.Decide(sub, authz.RunPlan, groupResource(groups[id])); !d.Allow {
				return &admin.DeniedError{Decision: d}
			}
		}
		caps, err := hostCapabilities(ctx, q, ids)
		if err != nil {
			return err
		}
		now := c.Now.UTC().Truncate(time.Second)
		n, err := q.CountReadyPlans(ctx, dbgen.CountReadyPlansParams{Creator: actor, Now: ts(now)})
		if err != nil {
			return err
		}
		if n >= plans.MaxReadyPerUser {
			return plans.ErrPlanLimit
		}

		// Pass 3: per-host rules and the snapshot.
		type prof struct {
			digest string
			pinned []plans.PinnedTask
		}
		profs := map[string]prof{}
		targets := make([]plans.Target, 0, len(np.HostIDs))
		for _, id := range np.HostIDs {
			h := byID[id]
			facts := plans.HostFacts{ID: id, Env: h.Env, State: h.State, Simulator: np.Simulator}
			facts.Capabilities, facts.CapabilitiesReported = caps[id], caps[id] != nil
			t := plans.Target{HostID: id, Env: h.Env, State: h.State, PolicyRev: h.PolicyRev}
			if h.ProfileVersionID.Valid {
				pid := h.ProfileVersionID.String()
				p, ok := profs[pid]
				if !ok {
					pv, err := q.GetProfileVersionByID(ctx, h.ProfileVersionID)
					if err != nil {
						return err
					}
					pinned, err := pinnedOf(pv.Canonical, pv.Digest)
					if err != nil {
						return err
					}
					p = prof{digest: pv.Digest, pinned: pinned}
					profs[pid] = p
				}
				facts.HasProfile, facts.Pinned = true, p.pinned
				t.ProfileVersionID, t.ProfileDigest = pid, p.digest
			}
			if ref := plans.CheckTarget(np.Rule, facts); ref != nil {
				return ref
			}
			if t.MembershipDigest, err = plans.MembershipDigest(groups[id]); err != nil {
				return err
			}
			targets = append(targets, t)
		}

		expires := now.Add(np.TTL.Truncate(time.Second))
		canonical, digest, err := plans.BuildDocument(plans.DocInput{ID: np.ID, CreatedBy: actor.String(), CreatedAt: now, ExpiresAt: expires,
			Risk: np.Risk, TaskSlug: np.Rule.Slug, TaskVersion: np.Rule.Version, TaskDigest: np.Rule.Digest, InputsDigest: np.InputsDigest, Targets: targets})
		if err != nil {
			return err
		}
		pid, err := parseUUID(np.ID)
		if err != nil {
			return err
		}
		if err := q.InsertPlan(ctx, dbgen.InsertPlanParams{ID: pid, TaskVersionID: tv.ID, TaskDigest: np.Rule.Digest, Inputs: np.Inputs,
			InputsDigest: np.InputsDigest, Risk: np.Risk, CreatedBy: actor, CreatedAt: ts(now), ExpiresAt: ts(expires), Canonical: canonical, Digest: digest}); err != nil {
			return err
		}
		for _, t := range targets {
			hid, _ := parseUUID(t.HostID)
			row := dbgen.InsertPlanTargetParams{PlanID: pid, HostID: hid, HostEnv: t.Env, HostState: t.State, HostPolicyRev: t.PolicyRev, MembershipDigest: t.MembershipDigest}
			if t.ProfileVersionID != "" {
				row.ProfileVersionID, _ = parseUUID(t.ProfileVersionID)
				row.ProfileDigest = pgtype.Text{String: t.ProfileDigest, Valid: true}
			}
			if err := q.InsertPlanTarget(ctx, row); err != nil {
				return err
			}
		}
		if out, err = loadPlan(ctx, q, pid); err != nil {
			return err
		}
		if out, err = finish(out); err != nil {
			return err
		}
		ev.Details["plan_digest"] = out.Digest
		return audit(ctx, q, ev)
	})
	return out, err
}

// loadPlan reads a plan and its targets. It does NOT verify: callers decide visibility first, so that an
// integrity failure never becomes an oracle for a plan the caller may not see.
func loadPlan(ctx context.Context, q *dbgen.Queries, id pgtype.UUID) (plans.Plan, error) {
	r, err := q.GetPlanRow(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return plans.Plan{}, plans.ErrNotFound
	}
	if err != nil {
		return plans.Plan{}, err
	}
	ts, err := q.ListPlanTargets(ctx, []pgtype.UUID{id})
	if err != nil {
		return plans.Plan{}, err
	}
	p := plans.Plan{ID: r.ID.String(), TaskVersionID: r.TaskVersionID.String(), TaskSlug: r.TaskSlug, TaskVersion: int(r.TaskVersion), TaskDigest: r.TaskDigest,
		Risk: r.Risk, InputsBytes: r.Inputs, InputsDigest: r.InputsDigest, CreatedBy: r.CreatedBy.String(), CreatedAt: tsOut(r.CreatedAt),
		ExpiresAt: tsOut(r.ExpiresAt), Digest: r.Digest, Canonical: r.Canonical, Status: r.Status, Targets: make([]plans.Target, 0, len(ts))}
	if r.CancelledAt.Valid {
		at := tsOut(r.CancelledAt)
		p.CancelledAt = &at
		p.CancelledBy = r.CancelledBy.String()
	}
	for _, t := range ts {
		tg := plans.Target{HostID: t.HostID.String(), Env: t.HostEnv, State: t.HostState, PolicyRev: t.HostPolicyRev, MembershipDigest: t.MembershipDigest,
			Adapter: t.Adapter.String}
		if t.ProfileVersionID.Valid {
			tg.ProfileVersionID, tg.ProfileDigest = t.ProfileVersionID.String(), t.ProfileDigest.String
		}
		p.Targets = append(p.Targets, tg)
	}
	return p, nil
}

// decodeInputs turns the stored canonical bound inputs into typed values (string, int64, bool, []string).
func decodeInputs(b []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var raw map[string]any
	if err := dec.Decode(&raw); err != nil {
		return nil, plans.ErrIntegrity
	}
	out := make(map[string]any, len(raw))
	for k, v := range raw {
		switch x := v.(type) {
		case json.Number:
			n, err := strconv.ParseInt(x.String(), 10, 64)
			if err != nil {
				return nil, plans.ErrIntegrity
			}
			out[k] = n
		case []any:
			l := make([]string, 0, len(x))
			for _, e := range x {
				str, ok := e.(string)
				if !ok {
					return nil, plans.ErrIntegrity
				}
				l = append(l, str)
			}
			out[k] = l
		case string, bool:
			out[k] = x
		default:
			return nil, plans.ErrIntegrity
		}
	}
	return out, nil
}

// finish verifies a loaded plan and decodes its inputs.
func finish(p plans.Plan) (plans.Plan, error) {
	if err := p.Verify(); err != nil {
		return plans.Plan{}, err
	}
	in, err := decodeInputs(p.InputsBytes)
	if err != nil {
		return plans.Plan{}, err
	}
	p.Inputs = in
	return p, nil
}

func hostUUIDs(p plans.Plan) ([]pgtype.UUID, error) {
	ids := make([]string, len(p.Targets))
	for i, t := range p.Targets {
		ids[i] = t.HostID
	}
	return uuidList(ids)
}

// planVisible: the subject may read EVERY target now, and created the plan or may cancel any run on every
// target. A creator who lost the read scope of a target no longer sees the plan (it would leak the host).
func planVisible(sub authz.Subject, p plans.Plan, groups map[string][]plans.GroupRev) bool {
	for _, t := range p.Targets {
		res := groupResource(groups[t.HostID])
		if !authz.Decide(sub, authz.HostRead, res).Allow {
			return false
		}
		if p.CreatedBy != sub.UserID && !authz.Decide(sub, authz.RunCancelAny, res).Allow {
			return false
		}
	}
	return true
}

func (s *Store) GetPlan(ctx context.Context, sub authz.Subject, id string) (plans.Plan, error) {
	pid, err := parseUUID(id)
	if err != nil || !pid.Valid {
		return plans.Plan{}, plans.ErrNotFound
	}
	p, err := loadPlan(ctx, s.q, pid)
	if err != nil {
		return plans.Plan{}, err
	}
	ids, err := hostUUIDs(p)
	if err != nil {
		return plans.Plan{}, err
	}
	groups, err := hostGroups(ctx, s.q, ids)
	if err != nil {
		return plans.Plan{}, err
	}
	if !planVisible(sub, p, groups) {
		return plans.Plan{}, plans.ErrNotFound
	}
	return finish(p)
}

func (s *Store) ListPlans(ctx context.Context, sub authz.Subject, after admin.Cursor, limit int) ([]plans.Plan, error) {
	creator, err := parseUUID(sub.UserID)
	if err != nil || !creator.Valid {
		return []plans.Plan{}, nil
	}
	allowed, except, err := visArgs(authz.Visible(sub, authz.HostRead))
	if err != nil {
		return nil, err
	}
	arg := dbgen.ListPlansOfCreatorParams{Creator: creator, ExceptGroups: except, AllGroups: authz.Visible(sub, authz.HostRead).All,
		AllowedGroups: allowed, PageLimit: int32(limit), AfterID: nilUUID()}
	if after.ID != "" {
		secs, perr := strconv.ParseInt(after.Norm, 10, 64)
		aid, uerr := parseUUID(after.ID)
		if perr != nil || uerr != nil {
			return nil, plans.ErrBadCursor
		}
		arg.HasAfter, arg.AfterAt, arg.AfterID = true, ts(time.Unix(secs, 0)), aid
	}
	ids, err := s.q.ListPlansOfCreator(ctx, arg)
	if err != nil {
		return nil, err
	}
	out := make([]plans.Plan, 0, len(ids))
	for _, id := range ids {
		p, err := loadPlan(ctx, s.q, id)
		if err != nil {
			return nil, err
		}
		if p, err = finish(p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func (s *Store) CancelPlan(ctx context.Context, c admin.Check, id string, ev auth.AuditEvent) (plans.Plan, bool, error) {
	var out plans.Plan
	changed := false
	pid, err := parseUUID(id)
	if err != nil || !pid.Valid {
		return out, false, plans.ErrNotFound
	}
	err = s.actorTx(ctx, c, nil, func(q *dbgen.Queries, actor pgtype.UUID, sub authz.Subject, _ dbgen.GetSessionReauthRow) error {
		cur, err := q.GetPlanRowForUpdate(ctx, pid)
		if errors.Is(err, pgx.ErrNoRows) {
			return plans.ErrNotFound
		}
		if err != nil {
			return err
		}
		p, err := loadPlan(ctx, q, pid)
		if err != nil {
			return err
		}
		ids, err := hostUUIDs(p)
		if err != nil {
			return err
		}
		groups, err := hostGroups(ctx, q, ids)
		if err != nil {
			return err
		}
		if !planVisible(sub, p, groups) {
			return plans.ErrNotFound
		}
		// The creator needs run.cancel.own, anyone else run.cancel.any, on every target.
		for _, t := range p.Targets {
			res := groupResource(groups[t.HostID])
			d := authz.Decide(sub, authz.RunCancelAny, res)
			if !d.Allow && p.CreatedBy == sub.UserID {
				d = authz.Decide(sub, authz.RunCancelOwn, res)
			}
			if !d.Allow {
				return &admin.DeniedError{Decision: d}
			}
		}
		if cur.Status == plans.StatusCancelled { // idempotent: nothing changes, nothing to audit
			out, err = finish(p)
			return err
		}
		if err := q.CancelPlan(ctx, dbgen.CancelPlanParams{ID: pid, By: actor, At: ts(c.Now.UTC())}); err != nil {
			return err
		}
		if p, err = loadPlan(ctx, q, pid); err != nil {
			return err
		}
		if out, err = finish(p); err != nil {
			return err
		}
		changed = true
		return audit(ctx, q, ev)
	})
	return out, changed, err
}

func (s *Store) CheckPlan(ctx context.Context, sub authz.Subject, id string, now time.Time, avail plans.AvailabilityFunc) (plans.Result, error) {
	pid, err := parseUUID(id)
	if err != nil || !pid.Valid {
		return plans.Result{}, plans.ErrNotFound
	}
	// One consistent snapshot for the whole check.
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return plans.Result{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)
	p, err := loadPlan(ctx, q, pid)
	if err != nil {
		return plans.Result{}, err
	}
	ids, err := hostUUIDs(p)
	if err != nil {
		return plans.Result{}, err
	}
	groups, err := hostGroups(ctx, q, ids)
	if err != nil {
		return plans.Result{}, err
	}
	if !planVisible(sub, p, groups) {
		return plans.Result{}, plans.ErrNotFound
	}
	return s.recheckPlan(ctx, q, p, now, avail, false)
}

// recheckPlan compares a loaded plan with the live state: the task version, the plan creator's current
// permissions (grants are read now, not the ones the plan was made under) and every target host. With lock
// the hosts are share-locked (for a caller that goes on to write in the same transaction, e.g. run creation
// or command signing); without it the caller supplies a consistent snapshot.
func (s *Store) recheckPlan(ctx context.Context, q *dbgen.Queries, p plans.Plan, now time.Time, avail plans.AvailabilityFunc, lock bool) (plans.Result, error) {
	live := plans.Live{PlanIntact: p.Verify() == nil, Hosts: map[string]plans.LiveHost{}}
	tid, err := parseUUID(p.TaskVersionID)
	if err != nil {
		return plans.Result{}, err
	}
	tl, err := q.GetTaskLive(ctx, tid)
	if err != nil {
		return plans.Result{}, err
	}
	live.TaskRetired = tl.RetiredAt.Valid
	live.TaskDigest = tl.Digest
	live.TaskIntact = plans.DigestOf(tl.Canonical) == tl.Digest
	live.Actions = tl.Actions

	creator, err := parseUUID(p.CreatedBy)
	if err != nil {
		return plans.Result{}, err
	}
	var csub authz.Subject
	if u, err := q.GetUserDisabled(ctx, creator); err == nil {
		grants, gerr := s.grantsOf(ctx, q, creator)
		if gerr != nil {
			return plans.Result{}, gerr
		}
		csub = authz.Subject{UserID: p.CreatedBy, Revision: u.Revision, Disabled: u.Disabled, Grants: grants}
		live.ActorActive = !u.Disabled
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return plans.Result{}, err
	}

	ids, err := hostUUIDs(p)
	if err != nil {
		return plans.Result{}, err
	}
	type hostRow struct {
		id, env, state, profile string
		policy                  int64
	}
	var rows []hostRow
	if lock {
		hs, err := q.LockHostsShare(ctx, ids)
		if err != nil {
			return plans.Result{}, err
		}
		for _, h := range hs {
			rows = append(rows, hostRow{h.ID.String(), h.Env, h.State, uuidText(h.ProfileVersionID), h.PolicyRev})
		}
	} else {
		hs, err := q.ListHostsLive(ctx, ids)
		if err != nil {
			return plans.Result{}, err
		}
		for _, h := range hs {
			rows = append(rows, hostRow{h.ID.String(), h.Env, h.State, uuidText(h.ProfileVersionID), h.PolicyRev})
		}
	}
	groups, err := hostGroups(ctx, q, ids)
	if err != nil {
		return plans.Result{}, err
	}
	for _, h := range rows {
		md, err := plans.MembershipDigest(groups[h.id])
		if err != nil {
			return plans.Result{}, err
		}
		res := groupResource(groups[h.id])
		live.Hosts[h.id] = plans.LiveHost{Exists: true, Env: h.env, State: h.state, PolicyRev: h.policy, ProfileVersionID: h.profile, MembershipDigest: md,
			Readable:  live.ActorActive && authz.Decide(csub, authz.HostRead, res).Allow,
			Plannable: live.ActorActive && authz.Decide(csub, authz.RunPlan, res).Allow}
	}
	return plans.Evaluate(p, live, now, avail), nil
}

func uuidText(u pgtype.UUID) string {
	if !u.Valid {
		return ""
	}
	return u.String()
}

// RecheckPlan rechecks a stored plan against the live state in its own read-only snapshot, without any
// visibility check: it is for the hub's own later stages (run creation, command signing), never an endpoint.
func (s *Store) RecheckPlan(ctx context.Context, planID string, now time.Time, avail plans.AvailabilityFunc) (plans.Result, error) {
	pid, err := parseUUID(planID)
	if err != nil || !pid.Valid {
		return plans.Result{}, plans.ErrNotFound
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return plans.Result{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)
	p, err := loadPlan(ctx, q, pid)
	if err != nil {
		return plans.Result{}, err
	}
	return s.recheckPlan(ctx, q, p, now, avail, false)
}

// hostCapabilities returns, per host id, the action set reported by the agent of its active identity in its latest accepted Hello.
// A host with no active identity, no connection row or a NULL set is absent from the map; a reported empty set is a non-nil empty slice.
func hostCapabilities(ctx context.Context, q *dbgen.Queries, ids []pgtype.UUID) (map[string][]string, error) {
	rows, err := q.ListHostActionCapabilities(ctx, ids)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]string, len(rows))
	for _, r := range rows {
		if r.ActionCapabilities == nil || !r.CapabilitiesReportedAt.Valid {
			continue
		}
		out[r.HostID.String()] = append([]string{}, r.ActionCapabilities...)
	}
	return out, nil
}
