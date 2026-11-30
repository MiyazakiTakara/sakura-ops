// Package sqlstore is the signer's PostgreSQL adapter (signer.Store). Only cmd/sakuraops-signer (and tests) import it: the
// hub must link no signing code, which TestHubLinksNoSigningCode enforces. It runs as the sakuraops_signer role, whose grants
// are in migration 00011 (and 00014 for the agent identity columns).
package sqlstore

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/MiyazakiTakara/sakura-ops/internal/plans"
	"github.com/MiyazakiTakara/sakura-ops/internal/signer"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
	"github.com/MiyazakiTakara/sakura-ops/internal/store/dbgen"
)

const txAttempts = 3

// Store implements signer.Store on a store.Store opened with the signer role's DSN.
type Store struct{ st *store.Store }

var _ signer.Store = (*Store)(nil)

// New wraps an opened store.
func New(st *store.Store) *Store { return &Store{st: st} }

// InTx runs fn in one repeatable-read read-write transaction. A serialization failure or a unique violation on the journal
// (a concurrent request signed the same command or step first) rolls back and runs fn again on a fresh snapshot, which then
// sees the committed row.
func (s *Store) InTx(ctx context.Context, fn func(signer.Tx) error) error {
	var err error
	for attempt := 0; attempt < txAttempts; attempt++ {
		err = s.st.RepeatableRead(ctx, func(t *store.Tx) error { return fn(&tx{t: t, q: t.Queries()}) })
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && (pgErr.Code == "40001" || pgErr.Code == "23505") {
			continue
		}
		return err
	}
	return err
}

type tx struct {
	t *store.Tx
	q *dbgen.Queries
}

func uuid(s string) (pgtype.UUID, bool) {
	var u pgtype.UUID
	if err := u.Scan(s); err != nil || !u.Valid {
		return u, false
	}
	return u, true
}

func ts(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t.UTC(), Valid: !t.IsZero()} }

func tsOut(t pgtype.Timestamptz) time.Time {
	if !t.Valid {
		return time.Time{}
	}
	return t.Time.UTC()
}

func (t *tx) Journal(ctx context.Context, commandID string) (signer.JournalEntry, bool, error) {
	id, ok := uuid(commandID)
	if !ok {
		return signer.JournalEntry{}, false, nil
	}
	r, err := t.q.GetSignerJournal(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return signer.JournalEntry{}, false, nil
	}
	if err != nil {
		return signer.JournalEntry{}, false, err
	}
	return signer.JournalEntry{CommandID: r.CommandID.String(), Nonce: r.Nonce, PlanID: r.PlanID.String(), HostID: r.HostID.String(), StepID: r.StepID,
		Envelope: r.Envelope, EnvelopeDigest: r.EnvelopeDigest, Signature: r.Signature, KeyID: r.KeyID, IssuedAt: tsOut(r.IssuedAt), ExpiresAt: tsOut(r.ExpiresAt)}, true, nil
}

func (t *tx) JournalByStep(ctx context.Context, planID, hostID, stepID string) (signer.JournalEntry, bool, error) {
	pid, ok1 := uuid(planID)
	hid, ok2 := uuid(hostID)
	if !ok1 || !ok2 {
		return signer.JournalEntry{}, false, nil
	}
	r, err := t.q.GetSignerJournalByStep(ctx, dbgen.GetSignerJournalByStepParams{PlanID: pid, HostID: hid, StepID: stepID})
	if errors.Is(err, pgx.ErrNoRows) {
		return signer.JournalEntry{}, false, nil
	}
	if err != nil {
		return signer.JournalEntry{}, false, err
	}
	return signer.JournalEntry{CommandID: r.CommandID.String(), Nonce: r.Nonce, PlanID: r.PlanID.String(), HostID: r.HostID.String(), StepID: r.StepID,
		Envelope: r.Envelope, EnvelopeDigest: r.EnvelopeDigest, Signature: r.Signature, KeyID: r.KeyID, IssuedAt: tsOut(r.IssuedAt), ExpiresAt: tsOut(r.ExpiresAt)}, true, nil
}

func (t *tx) Plan(ctx context.Context, planID string) (plans.Plan, error) {
	return t.t.VerifiedPlan(ctx, planID)
}

func (t *tx) TaskCanonical(ctx context.Context, p plans.Plan) ([]byte, error) {
	tid, ok := uuid(p.TaskVersionID)
	if !ok {
		return nil, errors.New("invalid task version id")
	}
	tl, err := t.q.GetTaskLive(ctx, tid)
	if err != nil {
		return nil, err
	}
	return tl.Canonical, nil
}

func (t *tx) Recheck(ctx context.Context, p plans.Plan, now time.Time, avail plans.AvailabilityFunc) (plans.Result, error) {
	return t.t.RecheckNoLock(ctx, p, now, avail)
}

// ActiveAgent reads the host's active identity (column grant of migration 00014). Two rows cannot exist (partial unique
// index); if they somehow did, the answer is "none": the signer never guesses between identities.
func (t *tx) ActiveAgent(ctx context.Context, hostID string) (string, bool, error) {
	hid, ok := uuid(hostID)
	if !ok {
		return "", false, nil
	}
	ids, err := t.q.GetSignerActiveAgent(ctx, hid)
	if err != nil {
		return "", false, err
	}
	if len(ids) != 1 {
		return "", false, nil
	}
	return ids[0].String(), true, nil
}

// RunOfPlan reads the run of a plan (column grant of 00018: id, plan_id, state).
func (t *tx) RunOfPlan(ctx context.Context, planID string) (string, string, bool, error) {
	pid, ok := uuid(planID)
	if !ok {
		return "", "", false, nil
	}
	r, err := t.q.GetSignerRunOfPlan(ctx, pid)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	return r.ID.String(), r.State, true, nil
}

func (t *tx) InsertJournal(ctx context.Context, e signer.JournalEntry) error {
	cid, ok1 := uuid(e.CommandID)
	pid, ok2 := uuid(e.PlanID)
	hid, ok3 := uuid(e.HostID)
	if !ok1 || !ok2 || !ok3 {
		return errors.New("invalid journal ids")
	}
	return t.q.InsertSignerJournal(ctx, dbgen.InsertSignerJournalParams{CommandID: cid, Nonce: e.Nonce, PlanID: pid, HostID: hid, StepID: e.StepID,
		Envelope: e.Envelope, EnvelopeDigest: e.EnvelopeDigest, Signature: e.Signature, KeyID: e.KeyID, IssuedAt: ts(e.IssuedAt), ExpiresAt: ts(e.ExpiresAt)})
}

func (t *tx) LatestCancel(ctx context.Context, commandID string) (signer.CancelEntry, bool, error) {
	id, ok := uuid(commandID)
	if !ok {
		return signer.CancelEntry{}, false, nil
	}
	r, err := t.q.GetLatestSignerCancel(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return signer.CancelEntry{}, false, nil
	}
	if err != nil {
		return signer.CancelEntry{}, false, err
	}
	return signer.CancelEntry{CommandID: r.CommandID.String(), HostID: r.HostID.String(), ReasonCode: r.ReasonCode, Nonce: r.Nonce, Envelope: r.Envelope,
		EnvelopeDigest: r.EnvelopeDigest, Signature: r.Signature, KeyID: r.KeyID, IssuedAt: tsOut(r.IssuedAt), ExpiresAt: tsOut(r.ExpiresAt)}, true, nil
}

func (t *tx) InsertCancel(ctx context.Context, e signer.CancelEntry) error {
	cid, ok1 := uuid(e.CommandID)
	hid, ok2 := uuid(e.HostID)
	if !ok1 || !ok2 {
		return errors.New("invalid cancel ids")
	}
	return t.q.InsertSignerCancel(ctx, dbgen.InsertSignerCancelParams{Nonce: e.Nonce, CommandID: cid, HostID: hid, ReasonCode: e.ReasonCode,
		Envelope: e.Envelope, EnvelopeDigest: e.EnvelopeDigest, Signature: e.Signature, KeyID: e.KeyID, IssuedAt: ts(e.IssuedAt), ExpiresAt: ts(e.ExpiresAt)})
}
