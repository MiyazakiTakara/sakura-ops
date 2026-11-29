package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/MiyazakiTakara/sakura-ops/internal/plans"
	"github.com/MiyazakiTakara/sakura-ops/internal/signer"
	"github.com/MiyazakiTakara/sakura-ops/internal/store/dbgen"
)

// Signer store (NEXT-015b). The signer process opens a Store with the DSN of the sakuraops_signer role, whose grants
// cover exactly the reads of the plan recheck and INSERT on the two journal tables (migration 00011). The hub
// never calls InTx.

var _ signer.Store = (*Store)(nil)

const signerTxAttempts = 3

// InTx runs fn in one repeatable-read read-write transaction. A serialization failure or a unique violation on
// the journal (a concurrent request signed the same command or step first) rolls the transaction back and runs
// fn again on a fresh snapshot, which then sees the committed row.
func (s *Store) InTx(ctx context.Context, fn func(signer.Tx) error) error {
	var err error
	for attempt := 0; attempt < signerTxAttempts; attempt++ {
		err = s.signerTx(ctx, fn)
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && (pgErr.Code == "40001" || pgErr.Code == "23505") {
			continue
		}
		return err
	}
	return err
}

func (s *Store) signerTx(ctx context.Context, fn func(signer.Tx) error) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(&signerTx{s: s, q: s.q.WithTx(tx)}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

type signerTx struct {
	s *Store
	q *dbgen.Queries
}

func (t *signerTx) Journal(ctx context.Context, commandID string) (signer.JournalEntry, bool, error) {
	id, err := parseUUID(commandID)
	if err != nil || !id.Valid {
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

func (t *signerTx) JournalByStep(ctx context.Context, planID, hostID, stepID string) (signer.JournalEntry, bool, error) {
	pid, err1 := parseUUID(planID)
	hid, err2 := parseUUID(hostID)
	if err1 != nil || err2 != nil || !pid.Valid || !hid.Valid {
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

func (t *signerTx) Plan(ctx context.Context, planID string) (plans.Plan, error) {
	id, err := parseUUID(planID)
	if err != nil || !id.Valid {
		return plans.Plan{}, plans.ErrNotFound
	}
	p, err := loadPlan(ctx, t.q, id)
	if err != nil {
		return plans.Plan{}, err
	}
	return finish(p) // verifies digest, document, columns, inputs
}

func (t *signerTx) TaskCanonical(ctx context.Context, p plans.Plan) ([]byte, error) {
	tid, err := parseUUID(p.TaskVersionID)
	if err != nil {
		return nil, err
	}
	tl, err := t.q.GetTaskLive(ctx, tid)
	if err != nil {
		return nil, err
	}
	return tl.Canonical, nil
}

// Recheck is the plan recheck of NEXT-015a in the signer's snapshot. It does not lock the host rows (FOR SHARE
// needs UPDATE privilege, which the signer role must not have); the validity of the command (at most 300 s,
// never beyond the plan) bounds the window in which a concurrent change could go unseen. See docs/dev/signing.md.
func (t *signerTx) Recheck(ctx context.Context, p plans.Plan, now time.Time, avail plans.AvailabilityFunc) (plans.Result, error) {
	return t.s.recheckPlan(ctx, t.q, p, now, avail, false)
}

func (t *signerTx) InsertJournal(ctx context.Context, e signer.JournalEntry) error {
	cid, err1 := parseUUID(e.CommandID)
	pid, err2 := parseUUID(e.PlanID)
	hid, err3 := parseUUID(e.HostID)
	if err1 != nil || err2 != nil || err3 != nil {
		return errors.New("invalid journal ids")
	}
	return t.q.InsertSignerJournal(ctx, dbgen.InsertSignerJournalParams{CommandID: cid, Nonce: e.Nonce, PlanID: pid, HostID: hid, StepID: e.StepID,
		Envelope: e.Envelope, EnvelopeDigest: e.EnvelopeDigest, Signature: e.Signature, KeyID: e.KeyID, IssuedAt: ts(e.IssuedAt), ExpiresAt: ts(e.ExpiresAt)})
}

func (t *signerTx) LatestCancel(ctx context.Context, commandID string) (signer.CancelEntry, bool, error) {
	id, err := parseUUID(commandID)
	if err != nil || !id.Valid {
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

func (t *signerTx) InsertCancel(ctx context.Context, e signer.CancelEntry) error {
	cid, err1 := parseUUID(e.CommandID)
	hid, err2 := parseUUID(e.HostID)
	if err1 != nil || err2 != nil {
		return errors.New("invalid cancel ids")
	}
	return t.q.InsertSignerCancel(ctx, dbgen.InsertSignerCancelParams{Nonce: e.Nonce, CommandID: cid, HostID: hid, ReasonCode: e.ReasonCode,
		Envelope: e.Envelope, EnvelopeDigest: e.EnvelopeDigest, Signature: e.Signature, KeyID: e.KeyID, IssuedAt: ts(e.IssuedAt), ExpiresAt: ts(e.ExpiresAt)})
}

// Ping checks that the connection and the role work, with a statement the signer role may run.
func (s *Store) Ping(ctx context.Context) error {
	var one int
	return s.pool.QueryRow(ctx, "SELECT 1").Scan(&one)
}

// CurrentUser returns the database role of the connection (the signer refuses to run as any role but its own).
func (s *Store) CurrentUser(ctx context.Context) (string, error) {
	var u string
	err := s.pool.QueryRow(ctx, "SELECT current_user::text").Scan(&u)
	return u, err
}
