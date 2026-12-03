package store

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/plans"
	"github.com/MiyazakiTakara/sakura-ops/internal/runs"
	"github.com/MiyazakiTakara/sakura-ops/internal/store/dbgen"
)

var _ runs.Store = (*Store)(nil)

func optTime(t pgtype.Timestamptz) *time.Time {
	if !t.Valid {
		return nil
	}
	v := t.Time.UTC()
	return &v
}

// CreateRun implements runs.Store: one transaction (read committed, host rows share-locked by the recheck).
func (s *Store) CreateRun(ctx context.Context, c admin.Check, in runs.NewRun, policy runs.StepPolicy, ev auth.AuditEvent) (runs.Run, bool, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		r, created, err := s.createRunOnce(ctx, c, in, policy, ev)
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			// A concurrent request inserted the same key or plan between our lookup and our insert: look again.
			lastErr = err
			continue
		}
		return r, created, err
	}
	return runs.Run{}, false, lastErr
}

func (s *Store) createRunOnce(ctx context.Context, c admin.Check, in runs.NewRun, policy runs.StepPolicy, ev auth.AuditEvent) (runs.Run, bool, error) {
	var out runs.Run
	created := false
	err := s.actorTx(ctx, c, nil, func(q *dbgen.Queries, actor pgtype.UUID, sub authz.Subject, _ dbgen.GetSessionReauthRow) error {
		pid, err := parseUUID(in.PlanID)
		if err != nil || !pid.Valid {
			return plans.ErrNotFound
		}
		// Plan visibility first: a plan the caller cannot see is 404 whatever else is true (no oracle).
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
		// Replay: the same key from the same user with the same request returns the existing run, whatever the plan is now.
		if ex, err := q.GetRunByKey(ctx, dbgen.GetRunByKeyParams{Creator: actor, Key: in.Key}); err == nil {
			if ex.RequestDigest != in.RequestDigest {
				return runs.ErrIdempotencyConflict
			}
			r, err := loadRun(ctx, q, ex.ID)
			if err != nil {
				return err
			}
			out = r
			return nil
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		// Only the creator starts the run of a plan (the recheck judges the creator's permissions), and needs run.plan on every target.
		if p.CreatedBy != sub.UserID {
			return &admin.DeniedError{Decision: authz.Decision{Code: authz.CodeNoGrant, Reason: "only the creator of a plan starts its run", Revision: sub.Revision}}
		}
		for _, t := range p.Targets {
			if d := authz.Decide(sub, authz.RunPlan, groupResource(groups[t.HostID])); !d.Allow {
				return &admin.DeniedError{Decision: d}
			}
		}
		if _, err := q.GetRunByPlan(ctx, pid); err == nil {
			return runs.ErrPlanAlreadyRun
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if p, err = finish(p); err != nil {
			return err
		}
		// The recheck, with the target hosts share-locked: a host change must wait for this transaction or be seen by it.
		now := c.Now.UTC().Truncate(time.Second)
		res, err := s.recheckPlan(ctx, q, p, now, in.Avail, true)
		if err != nil {
			return err
		}
		if !res.OK {
			// The simulator switch (issue #105) is the operator's decision, not a stale host: a plan made while the simulator was on is
			// refused here with its own stable code (423), before any other staleness is reported.
			for _, r := range res.Reasons {
				if r == plans.ReasonSimulatorDisabled {
					return &plans.RefusedError{Code: plans.CodeSimulatorDisabled, Message: "The simulator is disabled on this server."}
				}
			}
			return &runs.StaleError{Result: res}
		}
		tl, err := q.GetTaskLive(ctx, mustUUID(p.TaskVersionID))
		if err != nil {
			return err
		}
		sp, err := policy(p, tl.Canonical)
		if err != nil {
			return err
		}
		steps := sp.StepIDs
		// Capabilities at run start (issue #106): the same rule as plan creation (plans.CheckCapabilities), on what each target's
		// ACTIVE agent identity has reported NOW. An identity replaced since the plan was made contributes its own set (none: unknown).
		caps, err := hostCapabilities(ctx, q, ids)
		if err != nil {
			return err
		}
		for _, t := range p.Targets {
			facts := plans.HostFacts{ID: t.HostID, Env: t.Env, State: t.State, Capabilities: caps[t.HostID], CapabilitiesReported: caps[t.HostID] != nil, Simulator: in.Simulator}
			if ref := plans.CheckCapabilities(sp.ActionRefs, facts); ref != nil {
				return ref
			}
		}
		rid, err := parseUUID(in.ID)
		if err != nil {
			return err
		}
		if err := q.InsertRun(ctx, dbgen.InsertRunParams{ID: rid, PlanID: pid, CreatedBy: actor, IdempotencyKey: in.Key, RequestDigest: in.RequestDigest, CreatedAt: ts(now)}); err != nil {
			return err
		}
		for _, t := range p.Targets {
			hid, _ := parseUUID(t.HostID)
			hrID, err := plans.NewID()
			if err != nil {
				return err
			}
			hr, _ := parseUUID(hrID)
			if err := q.InsertHostRun(ctx, dbgen.InsertHostRunParams{ID: hr, RunID: rid, HostID: hid, StepCount: int32(len(steps)), CreatedAt: ts(now)}); err != nil {
				return err
			}
			if err := q.InsertStepRuns(ctx, dbgen.InsertStepRunsParams{HostRunID: hr, Now: ts(now), StepIds: steps}); err != nil {
				return err
			}
		}
		if err := q.InsertOutbox(ctx, dbgen.InsertOutboxParams{Kind: "run.start", Ref: rid, Now: ts(now)}); err != nil {
			return err
		}
		if err := q.NotifyWork(ctx); err != nil {
			return err
		}
		ev.Details["hosts"] = strconv.Itoa(len(p.Targets))
		ev.Details["steps"] = strconv.Itoa(len(steps))
		if err := audit(ctx, q, ev); err != nil {
			return err
		}
		if out, err = loadRun(ctx, q, rid); err != nil {
			return err
		}
		created = true
		return nil
	})
	return out, created, err
}

func mustUUID(s string) pgtype.UUID { u, _ := parseUUID(s); return u }

// loadRun reads a run with its host runs, step runs and command status (never the signed bytes).
func loadRun(ctx context.Context, q *dbgen.Queries, id pgtype.UUID) (runs.Run, error) {
	r, err := q.GetRunRow(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return runs.Run{}, runs.ErrNotFound
	}
	if err != nil {
		return runs.Run{}, err
	}
	out := runs.Run{ID: r.ID.String(), PlanID: r.PlanID.String(), CreatedBy: r.CreatedBy.String(), State: r.State, CreatedAt: tsOut(r.CreatedAt),
		StartedAt: optTime(r.StartedAt), FinishedAt: optTime(r.FinishedAt)}
	if at, err := q.HubGetRunCancel(ctx, id); err == nil {
		out.CancelRequestedAt = optTime(pgtype.Timestamptz{Time: at.Time, Valid: at.Valid})
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return runs.Run{}, err
	}
	hrs, err := q.ListHostRunsOfRun(ctx, id)
	if err != nil {
		return runs.Run{}, err
	}
	steps, err := q.ListStepRunsOfRun(ctx, id)
	if err != nil {
		return runs.Run{}, err
	}
	byHR := map[string][]runs.StepRun{}
	for _, st := range steps {
		sr := runs.StepRun{Index: int(st.StepIndex), StepID: st.StepID, State: st.State, Reason: st.Reason.String}
		if st.CommandID.Valid && st.CommandStatus.Valid {
			sr.Command = &runs.CommandRef{CommandID: st.CommandID.String(), Status: st.CommandStatus.String, KeyID: st.CommandKeyID.String, ExpiresAt: tsOut(st.CommandExpiresAt),
				Reason: st.CommandReason.String}
			if len(st.ResultPayload) > 0 && st.ResultReceivedAt.Valid {
				sr.Result = runs.ParseResult(st.ResultPayload, tsOut(st.ResultReceivedAt), optTime(st.CommandOfferedAt), optTime(st.CommandAckedAt))
			}
		}
		k := st.HostRunID.String()
		byHR[k] = append(byHR[k], sr)
	}
	for _, h := range hrs {
		out.HostRuns = append(out.HostRuns, runs.HostRun{HostID: h.HostID.String(), State: h.State, Reason: h.Reason.String, CurrentStep: int(h.CurrentStep),
			StepCount: int(h.StepCount), CreatedAt: tsOut(h.CreatedAt), StartedAt: optTime(h.StartedAt), FinishedAt: optTime(h.FinishedAt), Steps: byHR[h.ID.String()]})
	}
	return out, nil
}

// GetRun returns a run the subject may see: the visibility of its plan.
func (s *Store) GetRun(ctx context.Context, sub authz.Subject, id string) (runs.Run, error) {
	rid, err := parseUUID(id)
	if err != nil || !rid.Valid {
		return runs.Run{}, runs.ErrNotFound
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return runs.Run{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)
	r, err := loadRun(ctx, q, rid)
	if err != nil {
		return runs.Run{}, err
	}
	pid, _ := parseUUID(r.PlanID)
	p, err := loadPlan(ctx, q, pid)
	if err != nil {
		if errors.Is(err, plans.ErrNotFound) {
			return runs.Run{}, runs.ErrNotFound
		}
		return runs.Run{}, err
	}
	ids, err := hostUUIDs(p)
	if err != nil {
		return runs.Run{}, err
	}
	groups, err := hostGroups(ctx, q, ids)
	if err != nil {
		return runs.Run{}, err
	}
	if !planVisible(sub, p, groups) {
		return runs.Run{}, runs.ErrNotFound
	}
	return r, nil
}

// ListRuns returns the subject's own runs (without host runs), newest first, whose every target the subject may still read.
func (s *Store) ListRuns(ctx context.Context, sub authz.Subject, after admin.Cursor, limit int, state string) ([]runs.Run, error) {
	creator, err := parseUUID(sub.UserID)
	if err != nil || !creator.Valid {
		return []runs.Run{}, nil
	}
	allowed, except, err := visArgs(authz.Visible(sub, authz.HostRead))
	if err != nil {
		return nil, err
	}
	arg := dbgen.ListRunsOfCreatorParams{Creator: creator, ExceptGroups: except, AllGroups: authz.Visible(sub, authz.HostRead).All,
		AllowedGroups: allowed, PageLimit: int32(limit), AfterID: nilUUID(), StateFilter: state}
	if after.ID != "" {
		secs, perr := strconv.ParseInt(after.Norm, 10, 64)
		aid, uerr := parseUUID(after.ID)
		if perr != nil || uerr != nil {
			return nil, runs.ErrBadCursor
		}
		arg.HasAfter, arg.AfterAt, arg.AfterID = true, ts(time.Unix(secs, 0)), aid
	}
	ids, err := s.q.ListRunsOfCreator(ctx, arg)
	if err != nil {
		return nil, err
	}
	out := make([]runs.Run, 0, len(ids))
	for _, id := range ids {
		r, err := s.q.GetRunRow(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, runs.Run{ID: r.ID.String(), PlanID: r.PlanID.String(), CreatedBy: r.CreatedBy.String(), State: r.State,
			CreatedAt: tsOut(r.CreatedAt), StartedAt: optTime(r.StartedAt), FinishedAt: optTime(r.FinishedAt)})
	}
	return out, nil
}

// CancelRun implements runs.Store.
func (s *Store) CancelRun(ctx context.Context, c admin.Check, id string, ev auth.AuditEvent) (runs.Run, bool, error) {
	rid, err := parseUUID(id)
	if err != nil || !rid.Valid {
		return runs.Run{}, false, runs.ErrNotFound
	}
	var out runs.Run
	recorded := false
	err = s.actorTx(ctx, c, nil, func(q *dbgen.Queries, actor pgtype.UUID, sub authz.Subject, _ dbgen.GetSessionReauthRow) error {
		r, err := loadRun(ctx, q, rid)
		if err != nil {
			return err
		}
		pid, _ := parseUUID(r.PlanID)
		p, err := loadPlan(ctx, q, pid)
		if err != nil {
			if errors.Is(err, plans.ErrNotFound) {
				return runs.ErrNotFound
			}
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
			return runs.ErrNotFound
		}
		// The creator needs run.cancel.own, anyone else run.cancel.any, on every target (as for a plan).
		for _, t := range p.Targets {
			res := groupResource(groups[t.HostID])
			d := authz.Decide(sub, authz.RunCancelAny, res)
			if !d.Allow && r.CreatedBy == sub.UserID {
				d = authz.Decide(sub, authz.RunCancelOwn, res)
			}
			if !d.Allow {
				return &admin.DeniedError{Decision: d}
			}
		}
		out = r
		if r.State != runs.StateQueued && r.State != runs.StateRunning || r.CancelRequestedAt != nil {
			return nil // finished or already requested: idempotent, nothing to audit
		}
		n, err := q.HubInsertRunCancel(ctx, dbgen.HubInsertRunCancelParams{RunID: rid, RequestedBy: actor, RequestedAt: ts(c.Now.UTC())})
		if err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		if err := q.NotifyWork(ctx); err != nil {
			return err
		}
		if err := audit(ctx, q, ev); err != nil {
			return err
		}
		if out, err = loadRun(ctx, q, rid); err != nil {
			return err
		}
		recorded = true
		return nil
	})
	return out, recorded, err
}
