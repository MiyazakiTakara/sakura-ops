package store

import (
	"context"
	"errors"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/MiyazakiTakara/sakura-ops/internal/plans"
	"github.com/MiyazakiTakara/sakura-ops/internal/store/dbgen"
)

// Tx is a repeatable-read read-write transaction handed to a stage-specific adapter that lives in its own package (the
// signer's, internal/signer/sqlstore). It exposes the generated queries and the two shared plan reads, and nothing signer
// specific: internal/store must not import the signer, so that the hub binary links no signing code (TestHubLinksNoSigningCode).
type Tx struct {
	s *Store
	q *dbgen.Queries
}

// RepeatableRead runs fn in one repeatable-read read-write transaction (rollback on error, commit on success). Retry policy
// is the caller's.
func (s *Store) RepeatableRead(ctx context.Context, fn func(*Tx) error) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(&Tx{s: s, q: s.q.WithTx(tx)}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Queries returns the generated queries bound to the transaction.
func (t *Tx) Queries() *dbgen.Queries { return t.q }

// VerifiedPlan loads a plan and verifies its digest, canonical form, columns and inputs (plans.ErrNotFound, plans.ErrIntegrity).
func (t *Tx) VerifiedPlan(ctx context.Context, planID string) (plans.Plan, error) {
	id, err := parseUUID(planID)
	if err != nil || !id.Valid {
		return plans.Plan{}, plans.ErrNotFound
	}
	p, err := loadPlan(ctx, t.q, id)
	if err != nil {
		return plans.Plan{}, err
	}
	return finish(p)
}

// RecheckNoLock is the plan recheck of NEXT-015a in the transaction's snapshot, WITHOUT locking the host rows (FOR SHARE needs
// UPDATE privilege, which the signer role must not have). Read-only semantics: the caller bounds the window by the validity of
// what it produces.
func (t *Tx) RecheckNoLock(ctx context.Context, p plans.Plan, now time.Time, avail plans.AvailabilityFunc) (plans.Result, error) {
	return t.s.recheckPlan(ctx, t.q, p, now, avail, false)
}

// Ping checks that the connection and the role work, with a statement every role may run.
func (s *Store) Ping(ctx context.Context) error {
	var one int
	return s.pool.QueryRow(ctx, "SELECT 1").Scan(&one)
}

// CurrentUser returns the database role of the connection. When the session user is another role (a login role that was switched with
// SET ROLE or an equivalent: not something any SakuraOps DSN does) the answer is "current/session", which is never a SakuraOps role
// name, so every binary that compares it with its own role (worker, signer, issuer, gateway, enrollment, audit prune) refuses to run.
func (s *Store) CurrentUser(ctx context.Context) (string, error) {
	var u string
	err := s.pool.QueryRow(ctx, "SELECT CASE WHEN session_user = current_user THEN current_user::text ELSE current_user::text || '/' || session_user::text END").Scan(&u)
	return u, err
}

// ReadCommitted runs fn in one read-committed read-write transaction (rollback on error, commit on success). The issuer's
// adapter uses it: the certificate insert trigger (migration 00012) takes FOR SHARE locks on the host and identity and relies on
// read-committed re-evaluation after waiting for a concurrent revocation, which a repeatable-read snapshot would turn into
// a serialization failure instead.
func (s *Store) ReadCommitted(ctx context.Context, fn func(*Tx) error) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(&Tx{s: s, q: s.q.WithTx(tx)}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

var channelForm = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

// Listen subscribes to a PostgreSQL notification channel on a dedicated connection and calls onNotify for every notification
// until ctx ends. It reconnects after a connection error. A notification is only a wake-up signal (docs/10-stack.md): the
// caller's source of truth is a table it polls, so a lost notification costs at most one polling interval.
func (s *Store) Listen(ctx context.Context, channel string, onNotify func(), onError func(error)) error {
	if !channelForm.MatchString(channel) {
		return errors.New("store: invalid channel name")
	}
	for ctx.Err() == nil {
		err := s.listenOnce(ctx, channel, onNotify)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if onError != nil {
			onError(err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return ctx.Err()
}

func (s *Store) listenOnce(ctx context.Context, channel string, onNotify func()) error {
	pc, err := s.pool.Acquire(ctx)
	if err != nil {
		return err
	}
	conn := pc.Hijack() // never returned to the pool: a LISTEN session must not be reused
	defer func() { _ = conn.Close(context.Background()) }()
	if _, err := conn.Exec(ctx, "LISTEN "+channel); err != nil {
		return err
	}
	for {
		if _, err := conn.WaitForNotification(ctx); err != nil {
			return err
		}
		onNotify()
	}
}
