package sqlstore

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/MiyazakiTakara/sakura-ops/internal/store"
	"github.com/MiyazakiTakara/sakura-ops/internal/store/dbgen"
	"github.com/MiyazakiTakara/sakura-ops/internal/worker"
)

// errRaced: a command changed between the read under the row lock and the conditional write (cannot happen while the locks
// are held; kept as a guard so that a surprise rolls the whole transaction back instead of applying half of it).
var errRaced = errors.New("worker: a command changed under the lock")

// Reconcile implements worker.Store: settle one run (lock order: run, host runs, commands).
func (s *Store) Reconcile(ctx context.Context, now time.Time, grace time.Duration, cooldown []string) (worker.Reconciled, error) {
	var out worker.Reconciled
	cd := make([]pgtype.UUID, 0, len(cooldown))
	for _, id := range cooldown {
		cd = append(cd, uid(id))
	}
	err := s.st.ReadCommitted(ctx, func(t *store.Tx) error {
		out = worker.Reconciled{}
		q := t.Queries()
		run, err := q.WorkerPickReconcileRun(ctx, dbgen.WorkerPickReconcileRunParams{Now: ts(now), ExpiryCutoff: ts(now.Add(-grace)),
			CancelHorizon: ts(now.Add(worker.CancelRenewal)), Cooldown: cd})
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		out.Found = true
		cancel, err := q.WorkerHasCancel(ctx, run.ID)
		if err != nil {
			return err
		}
		hrs, err := q.WorkerListHostRunsForUpdate(ctx, run.ID)
		if err != nil {
			return err
		}
		cmds, err := q.WorkerListCommandsOfRunForUpdate(ctx, run.ID)
		if err != nil {
			return err
		}
		stepRows, err := q.WorkerListStepsOfRun(ctx, run.ID)
		if err != nil {
			return err
		}
		byStep := map[string]*worker.CmdView{}
		for _, c := range cmds {
			v := &worker.CmdView{ID: c.CommandID.String(), Status: c.Status, Reason: c.Reason.String, ExpiresAt: c.ExpiresAt.Time.UTC(),
				HasCancel: c.HasCancel}
			if c.DeadlineAt.Valid {
				v.DeadlineAt = c.DeadlineAt.Time.UTC()
			}
			if c.CancelExpiresAt.Valid {
				v.CancelExpiresAt = c.CancelExpiresAt.Time.UTC()
			}
			byStep[c.StepRunID.String()] = v
		}
		steps := map[string][]worker.StepView{}
		for _, r := range stepRows {
			steps[r.HostRunID.String()] = append(steps[r.HostRunID.String()], worker.StepView{ID: r.ID.String(), Index: int(r.StepIndex), State: r.State, Cmd: byStep[r.ID.String()]})
		}
		finished := false
		for _, h := range hrs {
			view := worker.HostView{ID: h.ID.String(), State: h.State, CurrentStep: int(h.CurrentStep), StepCount: int(h.StepCount), Steps: steps[h.ID.String()]}
			a := worker.Decide(view, cancel, now, grace)
			if a.Command != nil {
				n, err := q.WorkerSetCommandStatus(ctx, dbgen.WorkerSetCommandStatusParams{CommandID: uid(a.Command.ID), FromStatus: a.Command.From,
					Status: a.Command.To, Reason: a.Command.Reason, Now: ts(now)})
				if err != nil {
					return err
				}
				if n != 1 {
					return errRaced
				}
				out.Changed = true
			}
			if a.Step != nil {
				for i, st := range a.Step.Path {
					reason := pgtype.Text{}
					if i == len(a.Step.Path)-1 && a.Step.Reason != "" {
						reason = pgtype.Text{String: a.Step.Reason, Valid: true}
					}
					if err := q.WorkerSetStepState(ctx, dbgen.WorkerSetStepStateParams{ID: uid(a.Step.ID), State: st, Reason: reason, Now: ts(now)}); err != nil {
						return err
					}
				}
				out.Changed = true
			}
			if a.Advance {
				if err := q.WorkerSetCurrentStep(ctx, dbgen.WorkerSetCurrentStepParams{ID: h.ID, CurrentStep: h.CurrentStep + 1}); err != nil {
					return err
				}
				out.Changed = true
			}
			if a.Finish != nil {
				if err := q.WorkerCancelAllPendingSteps(ctx, dbgen.WorkerCancelAllPendingStepsParams{HostRunID: h.ID, Reason: "host_run_" + a.Finish.State, Now: ts(now)}); err != nil {
					return err
				}
				reason := pgtype.Text{String: a.Finish.Reason, Valid: a.Finish.Reason != ""}
				if err := q.WorkerFinishHostRunLocked(ctx, dbgen.WorkerFinishHostRunLockedParams{ID: h.ID, State: a.Finish.State, Reason: reason, Now: ts(now)}); err != nil {
					return err
				}
				finished, out.Changed = true, true
			}
			if a.SignCancel != "" {
				out.Cancels = append(out.Cancels, a.SignCancel)
			}
		}
		if finished {
			agg, err := q.WorkerRunAggregate(ctx, run.ID)
			if err != nil {
				return err
			}
			if agg != "" {
				if _, err := q.WorkerFinishQueuedOrRunningRun(ctx, dbgen.WorkerFinishQueuedOrRunningRunParams{ID: run.ID, State: agg, Now: ts(now)}); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return worker.Reconciled{}, err
	}
	return out, nil
}

// StoreCancel implements worker.Store.
func (s *Store) StoreCancel(ctx context.Context, commandID string, c worker.StoredCancel, now time.Time) error {
	return s.st.ReadCommitted(ctx, func(t *store.Tx) error {
		q := t.Queries()
		if _, err := q.WorkerSetCancelEnvelope(ctx, dbgen.WorkerSetCancelEnvelopeParams{CommandID: uid(commandID), Envelope: c.Envelope, Signature: c.Signature,
			KeyID: c.KeyID, ExpiresAt: ts(c.ExpiresAt), Now: ts(now)}); err != nil {
			return err
		}
		return q.WorkerNotifyDeliver(ctx)
	})
}
