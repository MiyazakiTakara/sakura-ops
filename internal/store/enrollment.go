package store

import (
	"context"
	"crypto/subtle"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/agents"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/enrollment"
	"github.com/MiyazakiTakara/sakura-ops/internal/hosts"
	"github.com/MiyazakiTakara/sakura-ops/internal/store/dbgen"
)

var _ enrollment.Store = (*Store)(nil)

// invRow is the common shape of the invite rows the queries return.
type invRow struct {
	ID, HostID, CreatedBy, ApprovedBy, AgentID, AttemptID pgtype.UUID
	State                                                 string
	CreatedAt, ExpiresAt, ClaimedAt, ApprovedAt           pgtype.Timestamptz
	ActivatedAt, ClosedAt, CredentialExpiresAt            pgtype.Timestamptz
	ClosedReason, KeyFingerprint, SourceAddr, CertSerial  pgtype.Text
	Mismatches                                            int16
}

// effectiveState is the state a reader sees: an open enrollment past its deadline is expired, even before a transaction has
// recorded it. The deadline is the claim deadline before the claim and the attempt's credential deadline after it; an approved
// enrollment whose certificate was issued waits for the connection (or a revoke) and does not expire.
func effectiveState(state string, now time.Time, expires pgtype.Timestamptz, attemptExp pgtype.Timestamptz, certSerial pgtype.Text) string {
	switch state {
	case enrollment.StateIssued, enrollment.StateClaimed, enrollment.StatePendingVerification, enrollment.StateApproved:
		deadline := expires
		if attemptExp.Valid {
			deadline = attemptExp
		}
		if !now.Before(deadline.Time) && !(state == enrollment.StateApproved && certSerial.Valid) {
			return enrollment.StateExpired
		}
	}
	return state
}

func (r invRow) view(now time.Time) enrollment.Invite {
	st := effectiveState(r.State, now, r.ExpiresAt, r.CredentialExpiresAt, r.CertSerial)
	out := enrollment.Invite{ID: r.ID.String(), HostID: r.HostID.String(), State: st, CreatedAt: tsOut(r.CreatedAt), ExpiresAt: tsOut(r.ExpiresAt),
		CreatedBy: r.CreatedBy.String(), ClaimedAt: tsPtr(r.ClaimedAt), ApprovedAt: tsPtr(r.ApprovedAt), ActivatedAt: tsPtr(r.ActivatedAt),
		ClosedAt: tsPtr(r.ClosedAt), ClosedReason: r.ClosedReason.String, Mismatches: int(r.Mismatches)}
	if r.ApprovedBy.Valid {
		out.ApprovedBy = r.ApprovedBy.String()
	}
	if r.AgentID.Valid {
		out.AgentID = r.AgentID.String()
	}
	if r.State == enrollment.StateExpired { // recorded: report the recorded closing reason
		out.ClosedReason = r.ClosedReason.String
	} else if st == enrollment.StateExpired {
		out.ClosedReason = "expired"
	}
	if r.AttemptID.Valid {
		a := &enrollment.Attempt{ID: r.AttemptID.String(), SourceAddr: r.SourceAddr.String, ExpiresAt: tsOut(r.CredentialExpiresAt), CertSerial: r.CertSerial.String}
		// The claimed key's fingerprint is shown only once the operator has approved it: before that the operator reads it from the
		// host's own console and types it, so approval is a comparison and not a copy of what this screen shows.
		if st == enrollment.StateApproved || st == enrollment.StateActive {
			a.Fingerprint = r.KeyFingerprint.String
		}
		out.Attempt = a
	}
	return out
}

func invFromForUpdate(r dbgen.GetEnrollmentInviteForUpdateRow) invRow {
	return invRow{r.ID, r.HostID, r.CreatedBy, r.ApprovedBy, r.AgentID, r.AttemptID, r.State, r.CreatedAt, r.ExpiresAt, r.ClaimedAt, r.ApprovedAt,
		r.ActivatedAt, r.ClosedAt, r.CredentialExpiresAt, r.ClosedReason, r.KeyFingerprint, r.SourceAddr, r.CertSerial, r.Mismatches}
}

func invFromVisible(r dbgen.GetVisibleEnrollmentInviteRow) invRow {
	return invRow{r.ID, r.HostID, r.CreatedBy, r.ApprovedBy, r.AgentID, r.AttemptID, r.State, r.CreatedAt, r.ExpiresAt, r.ClaimedAt, r.ApprovedAt,
		r.ActivatedAt, r.ClosedAt, r.CredentialExpiresAt, r.ClosedReason, r.KeyFingerprint, r.SourceAddr, r.CertSerial, r.Mismatches}
}

func invFromList(r dbgen.ListVisibleEnrollmentInvitesRow) invRow {
	return invRow{r.ID, r.HostID, r.CreatedBy, r.ApprovedBy, r.AgentID, r.AttemptID, r.State, r.CreatedAt, r.ExpiresAt, r.ClaimedAt, r.ApprovedAt,
		r.ActivatedAt, r.ClosedAt, r.CredentialExpiresAt, r.ClosedReason, r.KeyFingerprint, r.SourceAddr, r.CertSerial, r.Mismatches}
}

func isOpen(state string) bool {
	switch state {
	case enrollment.StateIssued, enrollment.StateClaimed, enrollment.StatePendingVerification, enrollment.StateApproved:
		return true
	}
	return false
}

// expireOne closes one open enrollment that is past its deadline: the identity (when the approval had created one, and the
// certificate was never issued) first, then the invite, in the order every writer uses. It audits enrollment.expire without an actor.
func expireOne(ctx context.Context, q *dbgen.Queries, id, agentID pgtype.UUID, state string, now time.Time) error {
	if state == enrollment.StateApproved && agentID.Valid {
		if _, err := q.GetAgentIdentityForUpdate(ctx, agentID); err != nil {
			return err
		}
	}
	row, err := q.GetEnrollmentInviteForUpdate(ctx, id)
	if err != nil {
		return err
	}
	if !isOpen(row.State) || effectiveState(row.State, now, row.ExpiresAt, row.CredentialExpiresAt, row.CertSerial) != enrollment.StateExpired {
		return nil // someone else moved it first
	}
	if n, err := q.CloseEnrollment(ctx, dbgen.CloseEnrollmentParams{ID: id, State: enrollment.StateExpired, At: ts(now), Reason: "expired", By: pgtype.UUID{}}); err != nil || n != 1 {
		if err == nil {
			err = enrollment.ErrInvalidState
		}
		return err
	}
	if row.State == enrollment.StateApproved && row.AgentID.Valid {
		if _, err := q.RevokeAgentIdentity(ctx, dbgen.RevokeAgentIdentityParams{ID: row.AgentID, At: ts(now), By: pgtype.UUID{}, Reason: "other"}); err != nil {
			return err
		}
	}
	return audit(ctx, q, auth.AuditEvent{OccurredAt: now, Action: "enrollment.expire", Result: auth.ResultSuccess, Code: "ok",
		Details: map[string]string{"enrollment_id": id.String(), "host_id": row.HostID.String(), "from_state": row.State}})
}

// expireDue closes the host's due enrollments (the host row is already locked).
func expireDue(ctx context.Context, q *dbgen.Queries, hid pgtype.UUID, now time.Time) error {
	due, err := q.ListDueEnrollmentsOfHost(ctx, dbgen.ListDueEnrollmentsOfHostParams{HostID: hid, Now: ts(now)})
	if err != nil {
		return err
	}
	for _, d := range due {
		if err := expireOne(ctx, q, d.ID, d.AgentID, d.State, now); err != nil {
			return err
		}
	}
	return nil
}

// CreateInvite issues an invite: the host row is locked first (visibility, ordering with every other writer), the host must be
// pending or active, without an active identity and without an open invite; due invites of the host are closed first.
func (s *Store) CreateInvite(ctx context.Context, c admin.Check, n enrollment.NewInvite, ev auth.AuditEvent) (enrollment.Invite, error) {
	hid, err := hostID(n.HostID)
	if err != nil {
		return enrollment.Invite{}, err
	}
	var out enrollment.Invite
	err = s.permTx(ctx, c, authz.EnrollmentManage, true, func(q *dbgen.Queries, actor pgtype.UUID, sub authz.Subject) error {
		cur, err := lockHost(ctx, q, sub, hid)
		if err != nil {
			return err
		}
		switch cur.State {
		case hosts.StateRetired:
			return hosts.ErrRetired
		case hosts.StatePending, hosts.StateActive:
		default:
			return hosts.ErrInvalidState
		}
		if err := expireDue(ctx, q, hid, c.Now); err != nil {
			return err
		}
		if _, err := q.GetActiveAgentIdentityOfHostForUpdate(ctx, hid); err == nil {
			return agents.ErrIdentityExists
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		id, err := q.InsertEnrollmentInvite(ctx, dbgen.InsertEnrollmentInviteParams{HostID: hid, TokenHash: n.TokenHash, CreatedAt: ts(c.Now), CreatedBy: actor, ExpiresAt: ts(n.ExpiresAt)})
		if err != nil {
			var pe *pgconn.PgError
			if errors.As(err, &pe) && pe.Code == "23505" {
				return enrollment.ErrInviteExists
			}
			return err
		}
		out = enrollment.Invite{ID: id.String(), HostID: hid.String(), State: enrollment.StateIssued, CreatedAt: c.Now.UTC(), ExpiresAt: n.ExpiresAt.UTC(), CreatedBy: actor.String()}
		ev.Details["enrollment_id"] = out.ID
		ev.Details["host_id"] = out.HostID
		ev.Details["expires_at"] = out.ExpiresAt.Format(time.RFC3339)
		return audit(ctx, q, ev)
	})
	return out, err
}

// GetInvite reads one invite the caller may see (the host's visibility decides; absent and hidden are the same).
func (s *Store) GetInvite(ctx context.Context, now time.Time, vis authz.Visibility, id string) (enrollment.Invite, error) {
	iid, err := parseUUID(id)
	if err != nil || !iid.Valid {
		return enrollment.Invite{}, admin.ErrNotFound
	}
	allowed, except, err := visArgs(vis)
	if err != nil {
		return enrollment.Invite{}, err
	}
	r, err := s.q.GetVisibleEnrollmentInvite(ctx, dbgen.GetVisibleEnrollmentInviteParams{ID: iid, AllGroups: vis.All, ExceptGroups: except, AllowedGroups: allowed})
	if errors.Is(err, pgx.ErrNoRows) {
		return enrollment.Invite{}, admin.ErrNotFound
	}
	if err != nil {
		return enrollment.Invite{}, err
	}
	return invFromVisible(r).view(now), nil
}

// ListInvites lists newest first. The cursor is (created_at, id) of the last row; Norm carries the time as RFC 3339 with nanoseconds.
func (s *Store) ListInvites(ctx context.Context, now time.Time, vis authz.Visibility, f enrollment.Filter, after admin.Cursor, limit int) ([]enrollment.Invite, error) {
	allowed, except, err := visArgs(vis)
	if err != nil {
		return nil, err
	}
	p := dbgen.ListVisibleEnrollmentInvitesParams{AllGroups: vis.All, ExceptGroups: except, AllowedGroups: allowed, FilterHost: nilUUID(), PageLimit: int32(limit)}
	if f.HostID != "" {
		if p.FilterHost, err = parseUUID(f.HostID); err != nil {
			return []enrollment.Invite{}, nil
		}
	}
	if after.ID != "" {
		at, err := time.Parse(time.RFC3339Nano, after.Norm)
		if err != nil {
			return nil, err
		}
		if p.AfterID, err = parseUUID(after.ID); err != nil {
			return nil, err
		}
		p.HasCursor, p.AfterAt = true, ts(at)
	}
	rows, err := s.q.ListVisibleEnrollmentInvites(ctx, p)
	if err != nil {
		return nil, err
	}
	out := make([]enrollment.Invite, 0, len(rows))
	for _, r := range rows {
		out = append(out, invFromList(r).view(now))
	}
	return out, nil
}

// reread returns the invite as the transaction now sees it.
func reread(ctx context.Context, q *dbgen.Queries, id pgtype.UUID, now time.Time) (enrollment.Invite, error) {
	r, err := q.GetEnrollmentInviteForUpdate(ctx, id)
	if err != nil {
		return enrollment.Invite{}, err
	}
	return invFromForUpdate(r).view(now), nil
}

// RevokeInvite closes an open invite. The host row is locked first, then (for an approved enrollment) the identity, then the
// invite: the order every writer uses, so revoking cannot deadlock with revoking the identity or retiring the host. An approved
// enrollment's identity (and any certificate) is revoked in the same transaction, so nothing issued from it stays usable.
func (s *Store) RevokeInvite(ctx context.Context, c admin.Check, id, reason string, ev auth.AuditEvent) (enrollment.Invite, error) {
	iid, err := parseUUID(id)
	if err != nil || !iid.Valid {
		return enrollment.Invite{}, admin.ErrNotFound
	}
	var out enrollment.Invite
	err = s.permTx(ctx, c, authz.EnrollmentManage, true, func(q *dbgen.Queries, actor pgtype.UUID, sub authz.Subject) error {
		h, err := q.GetEnrollmentInviteHost(ctx, iid)
		if errors.Is(err, pgx.ErrNoRows) {
			return admin.ErrNotFound
		}
		if err != nil {
			return err
		}
		if _, err := lockHost(ctx, q, sub, h.HostID); err != nil {
			return err
		}
		if h.AgentID.Valid {
			if _, err := q.GetAgentIdentityForUpdate(ctx, h.AgentID); err != nil {
				return err
			}
		}
		row, err := q.GetEnrollmentInviteForUpdate(ctx, iid)
		if err != nil {
			return err
		}
		if !isOpen(row.State) {
			return enrollment.ErrInvalidState
		}
		if n, err := q.CloseEnrollment(ctx, dbgen.CloseEnrollmentParams{ID: iid, State: enrollment.StateRevoked, At: ts(c.Now), Reason: reason, By: actor}); err != nil || n != 1 {
			if err == nil {
				err = enrollment.ErrInvalidState
			}
			return err
		}
		ev.Details["enrollment_id"] = iid.String()
		ev.Details["host_id"] = row.HostID.String()
		ev.Details["reason"] = reason
		ev.Details["from_state"] = row.State
		if row.State == enrollment.StateApproved && row.AgentID.Valid {
			live, err := q.CountLiveAgentCertificates(ctx, row.AgentID)
			if err != nil {
				return err
			}
			if _, err := q.RevokeAgentIdentity(ctx, dbgen.RevokeAgentIdentityParams{ID: row.AgentID, At: ts(c.Now), By: actor, Reason: reason}); err != nil {
				return err
			}
			rev, err := q.BumpHostPolicyRev(ctx, dbgen.BumpHostPolicyRevParams{ID: row.HostID, UpdatedAt: ts(c.Now)})
			if err != nil {
				return err
			}
			ev.Details["agent_id"] = row.AgentID.String()
			ev.Details["certificates_revoked"] = itoa(live)
			if err := audit(ctx, q, auth.AuditEvent{OccurredAt: ev.OccurredAt, ActorUserID: ev.ActorUserID, Action: "agent.revoke", Result: auth.ResultSuccess, Code: "ok",
				ClientAddr: ev.ClientAddr, RequestID: ev.RequestID, Details: map[string]string{"agent_id": row.AgentID.String(), "host_id": row.HostID.String(),
					"reason": reason, "certificates_revoked": itoa(live), "policy_rev": itoa(rev), "cause": "enrollment_revoke"}}); err != nil {
				return err
			}
		}
		if err := audit(ctx, q, ev); err != nil {
			return err
		}
		out, err = reread(ctx, q, iid, c.Now)
		return err
	})
	return out, err
}

// ApproveInvite is the one place an enrollment is accepted. Under the host and invite row locks it re-checks state, the
// attempt's deadline and the host, compares the fingerprint the operator typed with the one of the claimed key in constant time
// and, on a match, creates the agent identity and moves the invite to approved (the database trigger demands an unexpired
// attempt and an active identity of the host for any role). A mismatch, a rejection (the third mismatch) and an expiry are
// COMMITTED (counter, state, audit row) and returned afterwards, so the refusal is on record.
func (s *Store) ApproveInvite(ctx context.Context, c admin.Check, id, fingerprint string, ev auth.AuditEvent) (enrollment.Invite, error) {
	iid, err := parseUUID(id)
	if err != nil || !iid.Valid {
		return enrollment.Invite{}, admin.ErrNotFound
	}
	var out enrollment.Invite
	var after error
	err = s.permTx(ctx, c, authz.EnrollmentManage, true, func(q *dbgen.Queries, actor pgtype.UUID, sub authz.Subject) error {
		h, err := q.GetEnrollmentInviteHost(ctx, iid)
		if errors.Is(err, pgx.ErrNoRows) {
			return admin.ErrNotFound
		}
		if err != nil {
			return err
		}
		host, err := lockHost(ctx, q, sub, h.HostID)
		if err != nil {
			return err
		}
		row, err := q.GetEnrollmentInviteForUpdate(ctx, iid)
		if err != nil {
			return err
		}
		eff := effectiveState(row.State, c.Now, row.ExpiresAt, row.CredentialExpiresAt, row.CertSerial)
		if isOpen(row.State) && eff == enrollment.StateExpired {
			if err := expireOne(ctx, q, iid, row.AgentID, row.State, c.Now); err != nil {
				return err
			}
			after = enrollment.ErrExpired
			return nil
		}
		switch {
		case row.State == enrollment.StateExpired:
			return enrollment.ErrExpired
		case row.State != enrollment.StatePendingVerification:
			return enrollment.ErrInvalidState
		}
		switch host.State {
		case hosts.StateRetired:
			return hosts.ErrRetired
		case hosts.StatePending, hosts.StateActive:
		default:
			return hosts.ErrInvalidState
		}
		if _, err := q.GetActiveAgentIdentityOfHostForUpdate(ctx, row.HostID); err == nil {
			return agents.ErrIdentityExists
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if subtle.ConstantTimeCompare([]byte(fingerprint), []byte(row.KeyFingerprint.String)) != 1 {
			n, err := q.CountEnrollmentMismatch(ctx, dbgen.CountEnrollmentMismatchParams{ID: iid, At: ts(c.Now)})
			if err != nil {
				return err
			}
			d := map[string]string{"enrollment_id": iid.String(), "host_id": row.HostID.String(), "mismatches": itoa(int64(n))}
			fail := auth.AuditEvent{OccurredAt: ev.OccurredAt, ActorUserID: ev.ActorUserID, Action: "enrollment.approve", Result: auth.ResultFailure,
				Code: "fingerprint_mismatch", ClientAddr: ev.ClientAddr, RequestID: ev.RequestID, Details: d}
			if err := audit(ctx, q, fail); err != nil {
				return err
			}
			after = enrollment.ErrFingerprintMismatch
			if int(n) >= enrollment.MaxMismatches {
				if k, err := q.CloseEnrollment(ctx, dbgen.CloseEnrollmentParams{ID: iid, State: enrollment.StateRejected, At: ts(c.Now), Reason: "fingerprint_mismatch", By: actor}); err != nil || k != 1 {
					if err == nil {
						err = enrollment.ErrInvalidState
					}
					return err
				}
				if err := audit(ctx, q, auth.AuditEvent{OccurredAt: ev.OccurredAt, ActorUserID: ev.ActorUserID, Action: "enrollment.reject", Result: auth.ResultSuccess,
					Code: "fingerprint_mismatch", ClientAddr: ev.ClientAddr, RequestID: ev.RequestID, Details: map[string]string{"enrollment_id": iid.String(), "host_id": row.HostID.String()}}); err != nil {
					return err
				}
				after = enrollment.ErrRejected
			}
			return nil
		}
		aid, err := q.InsertAgentIdentity(ctx, dbgen.InsertAgentIdentityParams{HostID: row.HostID, CreatedAt: ts(c.Now), CreatedBy: actor})
		if err != nil {
			var pe *pgconn.PgError
			if errors.As(err, &pe) && pe.Code == "23505" {
				return agents.ErrIdentityExists
			}
			return err
		}
		if n, err := q.MarkEnrollmentApproved(ctx, dbgen.MarkEnrollmentApprovedParams{ID: iid, At: ts(c.Now), By: actor, AgentID: aid}); err != nil || n != 1 {
			if err == nil {
				err = enrollment.ErrInvalidState
			}
			return err
		}
		if err := audit(ctx, q, auth.AuditEvent{OccurredAt: ev.OccurredAt, ActorUserID: ev.ActorUserID, Action: "agent.identity_create", Result: auth.ResultSuccess, Code: "ok",
			ClientAddr: ev.ClientAddr, RequestID: ev.RequestID, Details: map[string]string{"host_id": row.HostID.String(), "agent_id": aid.String(), "cause": "enrollment_approve"}}); err != nil {
			return err
		}
		ev.Details["enrollment_id"] = iid.String()
		ev.Details["host_id"] = row.HostID.String()
		ev.Details["agent_id"] = aid.String()
		ev.Details["key_fingerprint"] = row.KeyFingerprint.String
		if err := audit(ctx, q, ev); err != nil {
			return err
		}
		out, err = reread(ctx, q, iid, c.Now)
		return err
	})
	if err != nil {
		return enrollment.Invite{}, err
	}
	return out, after
}
