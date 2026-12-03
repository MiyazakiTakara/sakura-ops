package store

import (
	"context"
	"crypto/subtle"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/enrollment"
	"github.com/MiyazakiTakara/sakura-ops/internal/store/dbgen"
)

var _ enrollment.AgentStore = (*Store)(nil)

// dummyHash equalises the work of a claim for an unknown invite with one for a known invite.
var dummyHash = make([]byte, 32)

// ClaimInvite consumes an invite in one transaction. The invite row is locked, the token hash compared in constant time under the
// lock, the state and deadline checked, and only then are the invite moved issued -> claimed, the attempt stored and the invite moved
// to pending_verification. Concurrent claims serialise on the row lock; the loser sees a state that is no longer issued. A request
// that fails any check consumes nothing (the whole transaction rolls back, a key already used included).
func (s *Store) ClaimInvite(ctx context.Context, p enrollment.ClaimParams, ev auth.AuditEvent) (enrollment.Claimed, error) {
	iid, err := parseUUID(p.InviteID)
	if err != nil || !iid.Valid {
		return enrollment.Claimed{}, enrollment.ErrInvalidCredential
	}
	var out enrollment.Claimed
	var after error
	err = s.inTx(ctx, func(q *dbgen.Queries) error {
		row, err := q.GetEnrollmentInviteForUpdate(ctx, iid)
		if errors.Is(err, pgx.ErrNoRows) {
			_ = subtle.ConstantTimeCompare(p.TokenHash, dummyHash)
			return enrollment.ErrInvalidCredential
		}
		if err != nil {
			return err
		}
		if subtle.ConstantTimeCompare(p.TokenHash, row.TokenHash) != 1 {
			return enrollment.ErrInvalidCredential
		}
		if row.State != enrollment.StateIssued {
			return &enrollment.StateError{State: effectiveState(row.State, p.Now, row.ExpiresAt, row.CredentialExpiresAt, row.CertSerial)}
		}
		if !p.Now.Before(row.ExpiresAt.Time) {
			if err := expireOne(ctx, q, iid, pgtype.UUID{}, row.State, p.Now); err != nil {
				return err
			}
			after = &enrollment.StateError{State: enrollment.StateExpired}
			return nil
		}
		if n, err := q.MarkEnrollmentClaimed(ctx, dbgen.MarkEnrollmentClaimedParams{ID: iid, At: ts(p.Now)}); err != nil || n != 1 {
			if err == nil {
				err = &enrollment.StateError{State: enrollment.StateClaimed}
			}
			return err
		}
		aid, err := q.InsertEnrollmentAttempt(ctx, dbgen.InsertEnrollmentAttemptParams{InviteID: iid, HostID: row.HostID, CredentialHash: p.CredentialHash,
			CreatedAt: ts(p.Now), CredentialExpiresAt: ts(p.CredentialExpiresAt), CsrPem: p.CSRPEM, KeyFingerprint: p.Fingerprint, SourceAddr: truncate(p.Source, 64)})
		if err != nil {
			var pe *pgconn.PgError
			if errors.As(err, &pe) && pe.Code == "23505" && pe.ConstraintName == "enrollment_attempts_key_fingerprint_key" {
				return enrollment.ErrKeyReused
			}
			return err
		}
		if n, err := q.MarkEnrollmentPending(ctx, dbgen.MarkEnrollmentPendingParams{ID: iid, At: ts(p.Now)}); err != nil || n != 1 {
			if err == nil {
				err = &enrollment.StateError{State: enrollment.StateClaimed}
			}
			return err
		}
		ev.Details["enrollment_id"] = iid.String()
		ev.Details["host_id"] = row.HostID.String()
		ev.Details["attempt_id"] = aid.String()
		ev.Details["key_fingerprint"] = p.Fingerprint
		if err := auditSystem(ctx, q, ev); err != nil {
			return err
		}
		out = enrollment.Claimed{AttemptID: aid.String(), ExpiresAt: p.CredentialExpiresAt.UTC()}
		return nil
	})
	if err != nil {
		return enrollment.Claimed{}, err
	}
	return out, after
}

// GetAttempt reads an attempt and the effective state of its invite.
func (s *Store) GetAttempt(ctx context.Context, now time.Time, attemptID string) (enrollment.AttemptRecord, error) {
	aid, err := parseUUID(attemptID)
	if err != nil || !aid.Valid {
		return enrollment.AttemptRecord{}, enrollment.ErrInvalidCredential
	}
	r, err := s.q.GetEnrollmentAttempt(ctx, aid)
	if errors.Is(err, pgx.ErrNoRows) {
		return enrollment.AttemptRecord{}, enrollment.ErrInvalidCredential
	}
	if err != nil {
		return enrollment.AttemptRecord{}, err
	}
	rec := enrollment.AttemptRecord{AttemptID: r.AttemptID.String(), InviteID: r.InviteID.String(), HostID: r.HostID.String(), CredentialHash: r.CredentialHash,
		CredentialExpiresAt: tsOut(r.CredentialExpiresAt), CSRPEM: r.CsrPem, Fingerprint: r.KeyFingerprint, CertSerial: r.CertSerial.String,
		State: effectiveState(r.State, now, r.ExpiresAt, r.CredentialExpiresAt, r.CertSerial)}
	if r.AgentID.Valid {
		rec.AgentID = r.AgentID.String()
	}
	return rec, nil
}

// lockApproved locks the attempt's invite and returns the locked row, or a *StateError when it is no longer approved and unexpired.
func lockApproved(ctx context.Context, q *dbgen.Queries, now time.Time, attemptID string) (dbgen.LockEnrollmentByAttemptRow, error) {
	aid, err := parseUUID(attemptID)
	if err != nil || !aid.Valid {
		return dbgen.LockEnrollmentByAttemptRow{}, enrollment.ErrInvalidCredential
	}
	r, err := q.LockEnrollmentByAttempt(ctx, aid)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, enrollment.ErrInvalidCredential
	}
	if err != nil {
		return r, err
	}
	if eff := effectiveState(r.State, now, r.ExpiresAt, r.CredentialExpiresAt, r.CertSerial); eff != enrollment.StateApproved {
		return r, &enrollment.StateError{State: eff}
	}
	if !now.Before(r.CredentialExpiresAt.Time) {
		return r, &enrollment.StateError{State: enrollment.StateExpired}
	}
	return r, nil
}

// IssueNonce stores the single outstanding challenge of an approved enrollment.
func (s *Store) IssueNonce(ctx context.Context, now time.Time, attemptID string, nonceHash []byte, expires time.Time) error {
	return s.inTx(ctx, func(q *dbgen.Queries) error {
		r, err := lockApproved(ctx, q, now, attemptID)
		if err != nil {
			return err
		}
		_, err = q.SetEnrollmentNonce(ctx, dbgen.SetEnrollmentNonceParams{ID: r.AttemptID, NonceHash: nonceHash, Expires: ts(expires)})
		return err
	})
}

// ConsumeNonce checks the challenge and clears it so that it works once. State and deadlines are re-checked under the invite's row lock,
// so a revoke or an expiry that committed first wins.
func (s *Store) ConsumeNonce(ctx context.Context, now time.Time, attemptID string, nonceHash []byte) error {
	return s.inTx(ctx, func(q *dbgen.Queries) error {
		r, err := lockApproved(ctx, q, now, attemptID)
		if err != nil {
			return err
		}
		if len(r.NonceHash) != 32 || !r.NonceExpiresAt.Valid || !now.Before(r.NonceExpiresAt.Time) || subtle.ConstantTimeCompare(r.NonceHash, nonceHash) != 1 {
			return enrollment.ErrBadProof
		}
		_, err = q.ClearEnrollmentNonce(ctx, r.AttemptID)
		return err
	})
}

// FindCertificate returns the certificate issued for this agent and key.
func (s *Store) FindCertificate(ctx context.Context, agentID, fingerprint string) (enrollment.CertRecord, bool, error) {
	aid, err := parseUUID(agentID)
	if err != nil || !aid.Valid {
		return enrollment.CertRecord{}, false, nil
	}
	r, err := s.q.FindAgentCertificateByKey(ctx, dbgen.FindAgentCertificateByKeyParams{AgentID: aid, KeyFingerprint: fingerprint})
	if errors.Is(err, pgx.ErrNoRows) {
		return enrollment.CertRecord{}, false, nil
	}
	if err != nil {
		return enrollment.CertRecord{}, false, err
	}
	return enrollment.CertRecord{DER: r.CertDer, Serial: r.Serial, IssuerKeyID: r.IssuerKeyID, NotBefore: tsOut(r.NotBefore), NotAfter: tsOut(r.NotAfter), Revoked: r.RevokedAt.Valid}, true, nil
}

// RecordCertificate notes the certificate on the attempt once and writes agent.cert_issue then.
func (s *Store) RecordCertificate(ctx context.Context, now time.Time, attemptID string, c enrollment.CertRecord, source, requestID string) error {
	return s.inTx(ctx, func(q *dbgen.Queries) error {
		r, err := lockApproved(ctx, q, now, attemptID)
		if err != nil {
			return err
		}
		n, err := q.RecordEnrollmentCertificate(ctx, dbgen.RecordEnrollmentCertificateParams{ID: r.AttemptID, IssuerKeyID: pgtype.Text{String: c.IssuerKeyID, Valid: true},
			Serial: pgtype.Text{String: c.Serial, Valid: true}, At: ts(now)})
		if err != nil {
			return err
		}
		d := map[string]string{"enrollment_id": r.InviteID.String(), "host_id": r.HostID.String(), "agent_id": r.AgentID.String(), "serial": c.Serial, "issuer_key_id": c.IssuerKeyID}
		delivery := "repeat"
		if n > 0 { // the first delivery: the certificate is noted on the attempt and issuance is audited once
			delivery = "first"
			if err := auditSystem(ctx, q, auth.AuditEvent{OccurredAt: now, Action: "agent.cert_issue", Result: auth.ResultSuccess, Code: "ok", ClientAddr: truncate(source, 64), RequestID: requestID, Details: d}); err != nil {
				return err
			}
		}
		// Every delivery is on record, with who asked (the address) and for which attempt: a repeat is exactly what a cloned host would produce.
		return auditSystem(ctx, q, auth.AuditEvent{OccurredAt: now, Action: "enrollment.cert_fetch", Result: auth.ResultSuccess, Code: "ok", ClientAddr: truncate(source, 64), RequestID: requestID,
			Details: map[string]string{"enrollment_id": r.InviteID.String(), "attempt_id": r.AttemptID.String(), "host_id": r.HostID.String(), "agent_id": r.AgentID.String(), "serial": c.Serial, "delivery": delivery}})
	})
}
