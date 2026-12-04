package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/agents"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/store/dbgen"
)

// RevokeCertificate revokes one certificate of an agent and every renewal descended from it (they carry the same key), in one transaction with
// the host and identity row locks (so no renewal can be inserted meanwhile and a revoke of the whole identity serializes with it), the host's
// policy revision bump and the audit row. admin.ErrNotFound for an unknown agent, a hidden host or a serial the agent does not have;
// agents.ErrAlreadyRevoked when the identity is revoked or nothing in the chain is left to revoke.
func (s *Store) RevokeCertificate(ctx context.Context, c admin.Check, agentID, serial, reason string, ev auth.AuditEvent) (agents.CertRevokeResult, error) {
	aid, err := parseUUID(agentID)
	if err != nil || !aid.Valid {
		return agents.CertRevokeResult{}, admin.ErrNotFound
	}
	var out agents.CertRevokeResult
	err = s.permTx(ctx, c, authz.EnrollmentManage, true, func(q *dbgen.Queries, actor pgtype.UUID, sub authz.Subject) error {
		hid, err := q.GetAgentIdentityHost(ctx, aid)
		if errors.Is(err, pgx.ErrNoRows) {
			return admin.ErrNotFound
		}
		if err != nil {
			return err
		}
		if _, err := lockHost(ctx, q, sub, hid); err != nil { // hidden host: as absent as a missing one
			return err
		}
		cur, err := q.GetAgentIdentityForUpdate(ctx, aid)
		if err != nil {
			return err
		}
		n, err := q.CountAgentCertificatesBySerial(ctx, dbgen.CountAgentCertificatesBySerialParams{AgentID: aid, Serial: serial})
		if err != nil {
			return err
		}
		if n == 0 {
			return admin.ErrNotFound
		}
		if cur.State != agents.StateActive {
			return agents.ErrAlreadyRevoked
		}
		rows, err := q.RevokeAgentCertificateChain(ctx, dbgen.RevokeAgentCertificateChainParams{AgentID: aid, Serial: serial, At: ts(c.Now), Reason: reason})
		if err != nil {
			return err
		}
		if rows == 0 {
			return agents.ErrAlreadyRevoked
		}
		rev, err := q.BumpHostPolicyRev(ctx, dbgen.BumpHostPolicyRevParams{ID: hid, UpdatedAt: ts(c.Now)})
		if err != nil {
			return err
		}
		out = agents.CertRevokeResult{AgentID: aid.String(), HostID: hid.String(), Serial: serial, CertificatesRevoked: int(rows), HostPolicyRev: rev}
		ev.Details["agent_id"] = out.AgentID
		ev.Details["host_id"] = out.HostID
		ev.Details["serial"] = serial
		ev.Details["reason"] = reason
		ev.Details["certificates_revoked"] = itoa(rows)
		ev.Details["policy_rev"] = itoa(rev)
		return audit(ctx, q, ev)
	})
	return out, err
}
