// Package sqlstore is the worker's PostgreSQL adapter (worker.Store). It runs as the sakuraops_worker role (grants: migration
// 00015). Only cmd/sakuraops-worker and tests import it; the hub must not (TestHubLinksNoWorkerCode).
package sqlstore

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/MiyazakiTakara/sakura-ops/internal/plans"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
	"github.com/MiyazakiTakara/sakura-ops/internal/store/dbgen"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
	"github.com/MiyazakiTakara/sakura-ops/internal/worker"
)

// Store implements worker.Store on a store.Store opened with the worker role's DSN.
type Store struct {
	st *store.Store

	compOnce sync.Once
	comp     *task.Compiler
	compErr  error

	// simulator is the hard simulator switch of this process (zero value: off). The same value as worker.Config.Simulator.
	simulator bool
}

var _ worker.Store = (*Store)(nil)

// New wraps an opened store.
// Option configures the store.
type Option func(*Store)

// WithSimulator sets the simulator switch of the capability check before signing. Without it the simulator is OFF (fail closed).
func WithSimulator(m task.SimulatorMode) Option { return func(s *Store) { s.simulator = m.Enabled() } }

func New(st *store.Store, opts ...Option) *Store {
	s := &Store{st: st}
	for _, o := range opts {
		o(s)
	}
	return s
}

func ts(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t.UTC(), Valid: !t.IsZero()} }

func uid(s string) pgtype.UUID {
	var u pgtype.UUID
	_ = u.Scan(s)
	return u
}

func pgCode(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

// StartRuns claims one pending run.start outbox row (SKIP LOCKED), moves its run queued -> running and marks the row done, all in
// one transaction: a crash rolls everything back and another worker picks the row up.
func (s *Store) StartRuns(ctx context.Context, now time.Time) (int, error) {
	started := 0
	err := s.st.ReadCommitted(ctx, func(t *store.Tx) error {
		q := t.Queries()
		row, err := q.WorkerClaimOutbox(ctx, ts(now))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		run, err := q.WorkerLockRun(ctx, row.Ref)
		if err != nil {
			return err
		}
		if run.State == "queued" {
			if _, err := q.WorkerStartRun(ctx, dbgen.WorkerStartRunParams{ID: row.Ref, Now: ts(now)}); err != nil {
				return err
			}
		}
		if err := q.WorkerDoneOutbox(ctx, dbgen.WorkerDoneOutboxParams{ID: row.ID, Now: ts(now)}); err != nil {
			return err
		}
		started = 1
		return nil
	})
	return started, err
}

// Claim picks a host run (row lock, SKIP LOCKED) and takes it with fence + 1. The partial unique index refuses a second running
// host run on the same host (worker.ErrHostBusy).
func (s *Store) Claim(ctx context.Context, owner string, lease time.Duration, now time.Time) (worker.Claim, bool, error) {
	var out worker.Claim
	found := false
	err := s.st.ReadCommitted(ctx, func(t *store.Tx) error {
		q := t.Queries()
		pick, err := q.WorkerPickHostRun(ctx, ts(now))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		row, err := q.WorkerTakeHostRun(ctx, dbgen.WorkerTakeHostRunParams{ID: pick.ID, Owner: owner, LeaseUntil: ts(now.Add(lease)), Now: ts(now)})
		if err != nil {
			return err
		}
		out = worker.Claim{Owner: owner, HostRunID: row.ID.String(), RunID: row.RunID.String(), HostID: row.HostID.String(), Fence: row.Fence, Attempts: int(row.Attempts)}
		found = true
		return nil
	})
	if pgCode(err) == "23505" {
		return worker.Claim{}, false, worker.ErrHostBusy
	}
	return out, found, err
}

// fenced locks the claimed host run if the claim is still the caller's.
func fenced(ctx context.Context, q *dbgen.Queries, c worker.Claim) (dbgen.WorkerLockHostRunRow, error) {
	row, err := q.WorkerLockHostRun(ctx, dbgen.WorkerLockHostRunParams{ID: uid(c.HostRunID), Fence: c.Fence, Owner: c.Owner})
	if errors.Is(err, pgx.ErrNoRows) {
		return row, worker.ErrFenceLost
	}
	return row, err
}

func newUUID() (pgtype.UUID, string, error) {
	id, err := plans.NewID()
	if err != nil {
		return pgtype.UUID{}, "", err
	}
	return uid(id), id, nil
}

// Prepare runs in one repeatable-read transaction whose first statement locks the claimed row (a lost fence ends it): it
// rechecks the plan for this host (the same function the signer and the hub use, without host locks: the worker role cannot
// take them) and, when the host may go on, reserves the command id for the current step. A retry after a crash finds the id
// already reserved and reuses it.
func (s *Store) Prepare(ctx context.Context, c worker.Claim, now time.Time, avail plans.AvailabilityFunc) (worker.Prepared, error) {
	if avail == nil {
		avail = task.AvailabilityFor(task.SimulatorOff)
	}
	var out worker.Prepared
	err := s.st.RepeatableRead(ctx, func(t *store.Tx) error {
		q := t.Queries()
		hr, err := fenced(ctx, q, c)
		if err != nil {
			return err
		}
		planID, err := q.WorkerGetPlanIDOfRun(ctx, hr.RunID)
		if err != nil {
			return err
		}
		step, err := q.WorkerGetStep(ctx, dbgen.WorkerGetStepParams{HostRunID: hr.ID, StepIndex: hr.CurrentStep})
		if err != nil {
			return err
		}
		out = worker.Prepared{PlanID: planID.String(), StepRunID: step.ID.String(), StepID: step.StepID}
		if step.State != "pending" && step.State != "signing" {
			out.Kind = worker.PrepareNothing
			return nil
		}
		p, err := t.VerifiedPlan(ctx, planID.String())
		if errors.Is(err, plans.ErrIntegrity) {
			out.Kind, out.Reasons = worker.PrepareStale, []string{string(plans.ReasonIntegrity)}
			return nil
		}
		if err != nil {
			return err
		}
		res, err := t.RecheckNoLock(ctx, p, now, avail)
		if err != nil {
			return err
		}
		if rs := plans.HostReasons(res, c.HostID); len(rs) > 0 {
			out.Kind, out.Reasons = worker.PrepareStale, byPriority(rs)
			return nil
		}
		// Capabilities, before every command (issue #106): what the host's ACTIVE agent identity has reported NOW, in the snapshot of
		// the transaction that also reserves the command id. The same rule as plan creation, run start and delivery.
		if refused, err := s.checkStepCapability(ctx, t, p, c.HostID, step.StepID); err != nil {
			return err
		} else if refused != nil {
			out.Kind, out.Reasons = worker.PrepareUnsupported, []string{refused.Code}
			return nil
		}
		out.Kind = worker.PrepareSign
		if step.State == "signing" && step.CommandID.Valid {
			out.CommandID = step.CommandID.String()
			return nil
		}
		cu, cid, err := newUUID()
		if err != nil {
			return err
		}
		if err := q.WorkerSetStepSigning(ctx, dbgen.WorkerSetStepSigningParams{ID: step.ID, CommandID: cu, Now: ts(now)}); err != nil {
			return err
		}
		out.CommandID = cid
		return nil
	})
	if err != nil {
		return worker.Prepared{}, err
	}
	return out, nil
}

// compiler builds the task compiler once (the compiled-in registry, like the signer's).
func (s *Store) compiler() (*task.Compiler, error) {
	s.compOnce.Do(func() { s.comp, s.compErr = task.NewCompiler(task.BuiltinRegistry()) })
	return s.comp, s.compErr
}

// checkStepCapability applies plans.CheckCapabilities to the action@version of ONE step (the one about to be signed) on one host. The
// host's environment is the live one, so the simulator exemption (capability_unknown only, lab hosts only) is decided on current
// state, not on the plan's snapshot.
func (s *Store) checkStepCapability(ctx context.Context, t *store.Tx, p plans.Plan, hostID, stepID string) (*plans.RefusedError, error) {
	q := t.Queries()
	tv, err := q.GetTaskLive(ctx, uid(p.TaskVersionID))
	if err != nil {
		return nil, err
	}
	comp, err := s.compiler()
	if err != nil {
		return nil, err
	}
	def, err := comp.Compile(tv.Canonical, task.FormatJSON)
	if err != nil || def.Digest != p.TaskDigest {
		return nil, plans.ErrIntegrity
	}
	ref := ""
	for _, st := range def.Task.Steps {
		if st.ID == stepID {
			ref = st.Action + "@" + strconv.Itoa(st.Version)
		}
	}
	if ref == "" {
		return nil, fmt.Errorf("step %q is not in the task of plan %s", stepID, p.ID)
	}
	hid := []pgtype.UUID{uid(hostID)}
	hosts, err := q.ListHostsLive(ctx, hid)
	if err != nil {
		return nil, err
	}
	if len(hosts) != 1 {
		return nil, fmt.Errorf("host %s not found", hostID)
	}
	caps, err := q.ListHostActionCapabilities(ctx, hid)
	if err != nil {
		return nil, err
	}
	facts := plans.HostFacts{ID: hostID, Env: hosts[0].Env, Simulator: s.simulator}
	for _, r := range caps {
		if r.ActionCapabilities != nil && r.CapabilitiesReportedAt.Valid {
			facts.CapabilitiesReported, facts.Capabilities = true, r.ActionCapabilities
		}
	}
	return plans.CheckCapabilities([]string{ref}, facts), nil
}

func byPriority(rs []string) []string {
	rank := map[string]int{}
	for i, r := range plans.AllReasons() {
		rank[string(r)] = i
	}
	out := append([]string(nil), rs...)
	sort.SliceStable(out, func(i, j int) bool { return rank[out[i]] < rank[out[j]] })
	return out
}

// Complete stores the signed command and marks the step ready; the claim is released in the same transaction.
func (s *Store) Complete(ctx context.Context, c worker.Claim, p worker.Prepared, cmd worker.StoredCommand, now time.Time) error {
	err := s.st.ReadCommitted(ctx, func(t *store.Tx) error {
		q := t.Queries()
		hr, err := fenced(ctx, q, c)
		if err != nil {
			return err
		}
		step, err := q.WorkerGetStep(ctx, dbgen.WorkerGetStepParams{HostRunID: hr.ID, StepIndex: hr.CurrentStep})
		if err != nil {
			return err
		}
		if step.State != "signing" || step.ID.String() != p.StepRunID || step.CommandID.String() != p.CommandID {
			return worker.ErrFenceLost // someone else already moved this step
		}
		if err := q.WorkerInsertCommand(ctx, dbgen.WorkerInsertCommandParams{CommandID: uid(p.CommandID), StepRunID: step.ID, HostRunID: hr.ID,
			PlanID: uid(p.PlanID), HostID: hr.HostID, AgentID: uid(cmd.AgentID), Fence: c.Fence, Envelope: cmd.Envelope, Signature: cmd.Signature,
			KeyID: cmd.KeyID, EnvelopeDigest: cmd.Digest, ExpiresAt: ts(cmd.ExpiresAt), CreatedAt: ts(now)}); err != nil {
			return err
		}
		if err := q.WorkerSetStepState(ctx, dbgen.WorkerSetStepStateParams{ID: step.ID, State: "ready", Now: ts(now)}); err != nil {
			return err
		}
		if err := q.WorkerReleaseHostRun(ctx, dbgen.WorkerReleaseHostRunParams{ID: hr.ID, Fence: c.Fence, Attempts: 0}); err != nil {
			return err
		}
		return q.WorkerNotifyDeliver(ctx) // wakes the gateway streams; delivered at commit
	})
	if pgCode(err) == "23505" {
		return worker.ErrFenceLost
	}
	return err
}

// Refuse ends the claimed host run (blocked or failed) and settles its run, in one read-committed transaction that takes the run
// row first: two workers finishing the last two host runs of a run serialise on it, and the second sees the first one's result.
func (s *Store) Refuse(ctx context.Context, c worker.Claim, p worker.Prepared, state, reason string, now time.Time) error {
	return s.st.ReadCommitted(ctx, func(t *store.Tx) error {
		q := t.Queries()
		if _, err := q.WorkerLockRun(ctx, uid(c.RunID)); err != nil {
			return err
		}
		hr, err := fenced(ctx, q, c)
		if err != nil {
			return err
		}
		step, err := q.WorkerGetStep(ctx, dbgen.WorkerGetStepParams{HostRunID: hr.ID, StepIndex: hr.CurrentStep})
		if err != nil {
			return err
		}
		if step.State == "pending" || step.State == "signing" {
			if err := q.WorkerSetStepState(ctx, dbgen.WorkerSetStepStateParams{ID: step.ID, State: state, Reason: pgtype.Text{String: reason, Valid: true}, Now: ts(now)}); err != nil {
				return err
			}
		}
		if err := q.WorkerCancelPendingSteps(ctx, dbgen.WorkerCancelPendingStepsParams{HostRunID: hr.ID, Reason: "host_run_" + state, Now: ts(now)}); err != nil {
			return err
		}
		if err := q.WorkerFinishHostRun(ctx, dbgen.WorkerFinishHostRunParams{ID: hr.ID, Fence: c.Fence, State: state, Reason: reason, Now: ts(now)}); err != nil {
			return err
		}
		agg, err := q.WorkerRunAggregate(ctx, hr.RunID)
		if err != nil {
			return err
		}
		if agg != "" {
			if _, err := q.WorkerFinishRun(ctx, dbgen.WorkerFinishRunParams{ID: hr.RunID, State: agg, Now: ts(now)}); err != nil {
				return err
			}
		}
		return nil
	})
}

// Retry releases the claim, counts the attempt and delays the next claim.
func (s *Store) Retry(ctx context.Context, c worker.Claim, attempts int, notBefore, now time.Time) error {
	return s.st.ReadCommitted(ctx, func(t *store.Tx) error {
		q := t.Queries()
		hr, err := fenced(ctx, q, c)
		if err != nil {
			return err
		}
		return q.WorkerReleaseHostRun(ctx, dbgen.WorkerReleaseHostRunParams{ID: hr.ID, Fence: c.Fence, Attempts: int32(attempts), NextAttemptAt: ts(notBefore)})
	})
}

// Release gives the claim back.
func (s *Store) Release(ctx context.Context, c worker.Claim) error {
	return s.st.ReadCommitted(ctx, func(t *store.Tx) error {
		q := t.Queries()
		hr, err := fenced(ctx, q, c)
		if err != nil {
			return err
		}
		return q.WorkerReleaseHostRun(ctx, dbgen.WorkerReleaseHostRunParams{ID: hr.ID, Fence: c.Fence, Attempts: hr.Attempts})
	})
}
