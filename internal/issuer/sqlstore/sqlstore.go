// Package sqlstore is the issuer's PostgreSQL adapter (issuer.Store). Only cmd/sakuraops-issuer (and tests) import it: the hub links no
// issuer code (TestHubLinksNoIssuerCode). It runs as the sakuraops_issuer role, whose grants are in migration 00012: SELECT
// on identities and the minimum of hosts, INSERT on certificates and the journal, nothing else.
package sqlstore

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/MiyazakiTakara/sakura-ops/internal/issuer"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
	"github.com/MiyazakiTakara/sakura-ops/internal/store/dbgen"
)

// Store implements issuer.Store on a store.Store opened with the issuer role's DSN.
type Store struct{ st *store.Store }

var _ issuer.Store = (*Store)(nil)

// New wraps an opened store.
func New(st *store.Store) *Store { return &Store{st: st} }

// InTx runs fn in one read-committed read-write transaction. Database refusals that the issuer maps to protocol codes (a
// key already certified, a serial collision, a revoke or retire that won the race) come back as the issuer's sentinel
// errors.
func (s *Store) InTx(ctx context.Context, fn func(issuer.Tx) error) error {
	err := s.st.ReadCommitted(ctx, func(t *store.Tx) error { return fn(&tx{q: t.Queries()}) })
	return mapErr(err)
}

func mapErr(err error) error {
	var pe *pgconn.PgError
	if !errors.As(err, &pe) {
		return err
	}
	switch {
	case pe.Code == "23505" && pe.ConstraintName == "agent_certificates_key_fingerprint_key":
		return issuer.ErrKeyReused
	case pe.Code == "23505" && pe.ConstraintName == "agent_certificates_one_successor":
		return issuer.ErrRenewalRace
	case pe.Code == "23505":
		return issuer.ErrSerialConflict
	case pe.Code == "23514" && pe.ConstraintName == "agent_certificates_renewal_predecessor":
		return issuer.ErrRenewalPredecessor
	case pe.Code == "23514" && pe.ConstraintName == "agent_certificates_identity_active":
		return issuer.ErrIdentityState
	case pe.Code == "23514" && pe.ConstraintName == "agent_certificates_host_state":
		return issuer.ErrHostState
	}
	return err
}

type tx struct{ q *dbgen.Queries }

func uuid(s string) (pgtype.UUID, bool) {
	var u pgtype.UUID
	if err := u.Scan(s); err != nil || !u.Valid {
		return u, false
	}
	return u, true
}

func (t *tx) Identity(ctx context.Context, agentID string) (issuer.Identity, bool, error) {
	id, ok := uuid(agentID)
	if !ok {
		return issuer.Identity{}, false, nil
	}
	r, err := t.q.IssuerGetIdentity(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return issuer.Identity{}, false, nil
	}
	if err != nil {
		return issuer.Identity{}, false, err
	}
	return issuer.Identity{ID: r.ID.String(), HostID: r.HostID.String(), State: r.State, HostState: r.HostState, HostEnv: r.HostEnv}, true, nil
}

func (t *tx) Binding(ctx context.Context, agentID string) (issuer.Binding, bool, error) {
	id, ok := uuid(agentID)
	if !ok {
		return issuer.Binding{}, false, nil
	}
	r, err := t.q.IssuerGetEnrollmentBinding(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return issuer.Binding{}, false, nil
	}
	if err != nil {
		return issuer.Binding{}, false, err
	}
	return issuer.Binding{KeyFingerprint: r.KeyFingerprint, Issued: r.Issued}, true, nil
}

func (t *tx) RenewTarget(ctx context.Context, issuerKeyID, serial string) (issuer.RenewTarget, bool, error) {
	r, err := t.q.IssuerGetRenewTarget(ctx, dbgen.IssuerGetRenewTargetParams{IssuerKeyID: issuerKeyID, Serial: serial})
	if errors.Is(err, pgx.ErrNoRows) {
		return issuer.RenewTarget{}, false, nil
	}
	if err != nil {
		return issuer.RenewTarget{}, false, err
	}
	return issuer.RenewTarget{AgentID: r.AgentID.String(), HostID: r.HostID.String(), KeyFingerprint: r.KeyFingerprint,
		NotBefore: r.NotBefore.Time.UTC(), NotAfter: r.NotAfter.Time.UTC(), Revoked: r.Revoked,
		IdentityState: r.IdentityState, HostState: r.HostState, Env: r.HostEnv}, true, nil
}

func (t *tx) Successor(ctx context.Context, issuerKeyID, serial string) (issuer.Successor, bool, error) {
	r, err := t.q.IssuerGetSuccessor(ctx, dbgen.IssuerGetSuccessorParams{IssuerKeyID: pgtype.Text{String: issuerKeyID, Valid: true}, Serial: pgtype.Text{String: serial, Valid: true}})
	if errors.Is(err, pgx.ErrNoRows) {
		return issuer.Successor{}, false, nil
	}
	if err != nil {
		return issuer.Successor{}, false, err
	}
	return issuer.Successor{IssuerKeyID: r.IssuerKeyID, Serial: r.Serial, KeyFingerprint: r.KeyFingerprint,
		NotBefore: r.NotBefore.Time.UTC(), NotAfter: r.NotAfter.Time.UTC(), CertDER: r.CertDer, Revoked: r.Revoked}, true, nil
}

func (t *tx) Insert(ctx context.Context, r issuer.Record) error {
	aid, ok1 := uuid(r.AgentID)
	hid, ok2 := uuid(r.HostID)
	if !ok1 || !ok2 {
		return errors.New("issuer: invalid ids")
	}
	var rfIssuer, rfSerial pgtype.Text
	if r.RenewedFrom != nil {
		rfIssuer, rfSerial = pgtype.Text{String: r.RenewedFrom.IssuerKeyID, Valid: true}, pgtype.Text{String: r.RenewedFrom.Serial, Valid: true}
	}
	if err := t.q.InsertAgentCertificate(ctx, dbgen.InsertAgentCertificateParams{
		RenewedFromIssuerKeyID: rfIssuer, RenewedFromSerial: rfSerial,
		IssuerKeyID: r.IssuerKeyID, Serial: r.Serial, AgentID: aid, HostID: hid, KeyFingerprint: r.KeyFingerprint,
		NotBefore: pgtype.Timestamptz{Time: r.NotBefore.UTC(), Valid: true}, NotAfter: pgtype.Timestamptz{Time: r.NotAfter.UTC(), Valid: true},
		IssuedAt: pgtype.Timestamptz{Time: r.IssuedAt.UTC(), Valid: true}, CertDer: r.CertDER,
	}); err != nil {
		return err
	}
	return t.q.InsertIssuerJournal(ctx, dbgen.InsertIssuerJournalParams{
		IssuerKeyID: r.IssuerKeyID, Serial: r.Serial, AgentID: aid, HostID: hid, KeyFingerprint: r.KeyFingerprint, CertSha256: r.CertSHA256,
		NotBefore: pgtype.Timestamptz{Time: r.NotBefore.UTC(), Valid: true}, NotAfter: pgtype.Timestamptz{Time: r.NotAfter.UTC(), Valid: true},
		PeerUid: int64(r.PeerUID), IssuedAt: pgtype.Timestamptz{Time: r.IssuedAt.UTC(), Valid: true},
	})
}
