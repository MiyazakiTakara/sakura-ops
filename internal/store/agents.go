package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/agents"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/revocation"
	"github.com/MiyazakiTakara/sakura-ops/internal/hosts"
	"github.com/MiyazakiTakara/sakura-ops/internal/store/dbgen"
)

var _ agents.Store = (*Store)(nil)

func tsPtr(t pgtype.Timestamptz) *time.Time {
	if !t.Valid {
		return nil
	}
	v := t.Time.UTC()
	return &v
}

func identityView(id, host pgtype.UUID, state string, created, revoked pgtype.Timestamptz, reason pgtype.Text) agents.Identity {
	return agents.Identity{AgentID: id.String(), HostID: host.String(), State: state, CreatedAt: tsOut(created), RevokedAt: tsPtr(revoked), RevokedReason: reason.String}
}

// CreateIdentity creates the identity of a host in one transaction with the host row lock (the same order as every other
// writer: host first), the state checks, the insert and the audit row.
func (s *Store) CreateIdentity(ctx context.Context, c admin.Check, hostID string, ev auth.AuditEvent) (agents.Identity, error) {
	hid, err := hostID2(hostID)
	if err != nil {
		return agents.Identity{}, err
	}
	var out agents.Identity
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
		id, err := q.InsertAgentIdentity(ctx, dbgen.InsertAgentIdentityParams{HostID: hid, CreatedAt: ts(c.Now), CreatedBy: actor})
		if err != nil {
			var pe *pgconn.PgError
			if errors.As(err, &pe) && pe.Code == "23505" {
				return agents.ErrIdentityExists
			}
			return err
		}
		out = agents.Identity{AgentID: id.String(), HostID: hid.String(), State: agents.StateActive, CreatedAt: c.Now.UTC()}
		ev.Details["host_id"] = out.HostID
		ev.Details["agent_id"] = out.AgentID
		return audit(ctx, q, ev)
	})
	return out, err
}

// hostID2 is hostID for the agent paths: anything that is not a UUID is as absent as a missing host.
func hostID2(id string) (pgtype.UUID, error) { return hostID(id) }

// RevokeIdentity revokes the identity and, through the database trigger, all its certificates, and bumps the host's policy_rev, with the
// audit row, in one transaction. The host row is locked first and the identity second, the order every writer uses.
func (s *Store) RevokeIdentity(ctx context.Context, c admin.Check, agentID, reason string, ev auth.AuditEvent) (agents.RevokeResult, error) {
	aid, err := parseUUID(agentID)
	if err != nil || !aid.Valid {
		return agents.RevokeResult{}, admin.ErrNotFound
	}
	var out agents.RevokeResult
	err = s.permTx(ctx, c, authz.EnrollmentManage, true, func(q *dbgen.Queries, actor pgtype.UUID, sub authz.Subject) error {
		hid, err := q.GetAgentIdentityHost(ctx, aid)
		if errors.Is(err, pgx.ErrNoRows) {
			return admin.ErrNotFound
		}
		if err != nil {
			return err
		}
		if _, err := lockHost(ctx, q, sub, hid); err != nil { // hidden host: the identity is as absent as a missing one
			return err
		}
		cur, err := q.GetAgentIdentityForUpdate(ctx, aid)
		if err != nil {
			return err
		}
		if cur.State != agents.StateActive {
			return agents.ErrAlreadyRevoked
		}
		live, err := q.CountLiveAgentCertificates(ctx, aid)
		if err != nil {
			return err
		}
		n, err := q.RevokeAgentIdentity(ctx, dbgen.RevokeAgentIdentityParams{ID: aid, At: ts(c.Now), By: actor, Reason: reason})
		if err != nil {
			return err
		}
		if n != 1 {
			return agents.ErrAlreadyRevoked
		}
		rev, err := q.BumpHostPolicyRev(ctx, dbgen.BumpHostPolicyRevParams{ID: hid, UpdatedAt: ts(c.Now)})
		if err != nil {
			return err
		}
		if conn, err := q.GetAgentConnection(ctx, dbgen.GetAgentConnectionParams{AgentID: aid, OfflineSecs: int32(agents.OfflineWindow.Seconds())}); err == nil && conn.State == "frozen" {
			ev.Details["cause"] = "freeze_recovery_revoke" // the operator's decision for a frozen agent: revoke and re-enrol
			ev.Details["freeze_reason"] = conn.FrozenReason
		}
		out = agents.RevokeResult{
			Identity: agents.Identity{AgentID: aid.String(), HostID: hid.String(), State: agents.StateRevoked, CreatedAt: tsOut(cur.CreatedAt),
				RevokedAt: tsPtr(ts(c.Now)), RevokedReason: reason},
			CertificatesRevoked: int(live), HostPolicyRev: rev,
		}
		ev.Details["agent_id"] = out.Identity.AgentID
		ev.Details["host_id"] = out.Identity.HostID
		ev.Details["reason"] = reason
		ev.Details["certificates_revoked"] = itoa(live)
		ev.Details["policy_rev"] = itoa(rev)
		return audit(ctx, q, ev)
	})
	return out, err
}

// revokeIdentityOfRetiredHost revokes the active identity of a host that is being retired (inside the retire transaction, host row
// already locked): the host is terminal, so its identity and certificates must not stay usable. No extra policy bump (the
// retirement bumps it). It writes its own agent.revoke audit row. A host without an active identity is a no-op.
func revokeIdentityOfRetiredHost(ctx context.Context, q *dbgen.Queries, hid, actor pgtype.UUID, reason string, now time.Time, host auth.AuditEvent) error {
	aid, err := q.GetActiveAgentIdentityOfHostForUpdate(ctx, hid)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	switch reason {
	case "decommissioned", "replaced", "registered_in_error":
	default:
		reason = "other"
	}
	live, err := q.CountLiveAgentCertificates(ctx, aid)
	if err != nil {
		return err
	}
	if _, err := q.RevokeAgentIdentity(ctx, dbgen.RevokeAgentIdentityParams{ID: aid, At: ts(now), By: actor, Reason: reason}); err != nil {
		return err
	}
	return audit(ctx, q, auth.AuditEvent{OccurredAt: host.OccurredAt, ActorUserID: host.ActorUserID, Action: "agent.revoke", Result: auth.ResultSuccess,
		Code: "ok", ClientAddr: host.ClientAddr, RequestID: host.RequestID,
		Details: map[string]string{"agent_id": aid.String(), "host_id": hid.String(), "reason": reason, "certificates_revoked": itoa(live), "cause": "host_retire"}})
}

// ForHost lists a visible host's identities with the summary of their certificates.
func (s *Store) ForHost(ctx context.Context, vis authz.Visibility, hostID string) ([]agents.Detail, error) {
	if _, err := s.GetHost(ctx, vis, hostID); err != nil { // absent and invisible are both ErrNotFound
		return nil, err
	}
	hid, err := hostID2(hostID)
	if err != nil {
		return nil, err
	}
	ids, err := s.q.ListAgentIdentitiesOfHost(ctx, hid)
	if err != nil {
		return nil, err
	}
	out := make([]agents.Detail, 0, len(ids))
	for _, r := range ids {
		d := agents.Detail{Identity: identityView(r.ID, r.HostID, r.State, r.CreatedAt, r.RevokedAt, r.RevokedReason), Certificates: []agents.Certificate{}}
		conn, err := s.q.GetAgentConnection(ctx, dbgen.GetAgentConnectionParams{AgentID: r.ID, OfflineSecs: int32(agents.OfflineWindow.Seconds())})
		switch {
		case err == nil:
			d.Connection = connectionView(conn)
		case !errors.Is(err, pgx.ErrNoRows):
			return nil, err
		}
		cs, err := s.q.ListAgentCertificatesOfAgent(ctx, r.ID)
		if err != nil {
			return nil, err
		}
		for _, c := range cs {
			d.Certificates = append(d.Certificates, agents.Certificate{IssuerKeyID: c.IssuerKeyID, Serial: c.Serial, KeyFingerprint: c.KeyFingerprint,
				NotBefore: tsOut(c.NotBefore), NotAfter: tsOut(c.NotAfter), IssuedAt: tsOut(c.IssuedAt), RevokedAt: tsPtr(c.RevokedAt), RevokedReason: c.RevokedReason.String})
		}
		out = append(out, d)
	}
	return out, nil
}

var _ revocation.Source = (*Store)(nil)

// LookupAgentCertificate is the gateway's revocation lookup (internal/gateway/revocation): one row by (issuer key id, serial)
// joined with the identity and the host. It reads the primary, so every replica sees a committed revocation at once.
func (s *Store) LookupAgentCertificate(ctx context.Context, issuerKeyID, serial string) (revocation.Row, bool, error) {
	r, err := s.q.LookupAgentCertificate(ctx, dbgen.LookupAgentCertificateParams{IssuerKeyID: issuerKeyID, Serial: serial})
	if errors.Is(err, pgx.ErrNoRows) {
		return revocation.Row{}, false, nil
	}
	if err != nil {
		return revocation.Row{}, false, err
	}
	return revocation.Row{AgentID: r.AgentID.String(), HostID: r.HostID.String(), KeyFingerprint: r.KeyFingerprint, NotAfter: tsOut(r.NotAfter),
		CertRevokedAt: tsPtr(r.RevokedAt), CertRevokedReason: r.RevokedReason.String, IdentityState: r.IdentityState, HostState: r.HostState}, true, nil
}

func connectionView(r dbgen.GetAgentConnectionRow) *agents.Connection {
	c := &agents.Connection{Status: "offline", FrozenReason: r.FrozenReason, Epoch: r.Epoch, ConnectedAt: tsPtr(r.ConnectedAt), LastHeartbeatAt: tsPtr(r.LastHeartbeatAt),
		BootChangedAt: tsPtr(r.BootChangedAt), AgentVersion: r.AgentVersion, LastCloseReason: r.LastCloseReason, LastCloseAt: tsPtr(r.LastCloseAt),
		LastRejectReason: r.LastRejectReason, LastRejectAt: tsPtr(r.LastRejectAt), LastProbeOutcome: r.LastProbeOutcome, LastProbeAt: tsPtr(r.LastProbeAt)}
	if r.ProtocolMajor.Valid {
		v, w := int(r.ProtocolMajor.Int32), int(r.ProtocolMinor.Int32)
		c.ProtocolMajor, c.ProtocolMinor = &v, &w
	}
	switch {
	case r.State == "frozen":
		c.Status = "frozen"
	case r.IsOnline:
		c.Status = "online"
	}
	return c
}

// ClearFreeze lifts a duplicate-stream freeze under the host row lock (the same order as every writer: host first), with the
// audit row in the same transaction. The database trigger accepts nothing else from the hub's role on this table.
func (s *Store) ClearFreeze(ctx context.Context, c admin.Check, agentID string, ev auth.AuditEvent) (agents.Connection, error) {
	aid, err := parseUUID(agentID)
	if err != nil || !aid.Valid {
		return agents.Connection{}, admin.ErrNotFound
	}
	var out agents.Connection
	err = s.permTx(ctx, c, authz.EnrollmentManage, true, func(q *dbgen.Queries, actor pgtype.UUID, sub authz.Subject) error {
		hid, err := q.GetAgentIdentityHost(ctx, aid)
		if errors.Is(err, pgx.ErrNoRows) {
			return admin.ErrNotFound
		}
		if err != nil {
			return err
		}
		if _, err := lockHost(ctx, q, sub, hid); err != nil {
			return err
		}
		cur, err := q.GetAgentConnectionForUpdate(ctx, dbgen.GetAgentConnectionForUpdateParams{AgentID: aid, OfflineSecs: int32(agents.OfflineWindow.Seconds())})
		if errors.Is(err, pgx.ErrNoRows) {
			return agents.ErrNotFrozen
		}
		if err != nil {
			return err
		}
		if cur.State != "frozen" {
			return agents.ErrNotFrozen
		}
		// Safe recovery: a freeze is lifted only while NO stream of this agent is live. The row lock serialises this with the
		// gateway's Open, so a stream cannot slip in between the check and the update; a clone that connects afterwards meets
		// the (now unfrozen) first stream and freezes the agent again. With a live stream the operator stops the agent first,
		// or revokes the identity (docs/dev/gateway.md "Freeze and recovery").
		if cur.IsOnline {
			return agents.ErrStreamLive
		}
		frozenReason := ""
		if pre, err := q.GetAgentConnection(ctx, dbgen.GetAgentConnectionParams{AgentID: aid, OfflineSecs: int32(agents.OfflineWindow.Seconds())}); err == nil {
			frozenReason = pre.FrozenReason
		}
		if n, err := q.ClearAgentFreeze(ctx, aid); err != nil || n != 1 {
			if err == nil {
				err = agents.ErrNotFrozen
			}
			return err
		}
		row, err := q.GetAgentConnection(ctx, dbgen.GetAgentConnectionParams{AgentID: aid, OfflineSecs: int32(agents.OfflineWindow.Seconds())})
		if err != nil {
			return err
		}
		out = *connectionView(row)
		ev.Details["agent_id"] = aid.String()
		ev.Details["host_id"] = hid.String()
		ev.Details["freeze_reason"] = frozenReason
		ev.Details["cause"] = "clear_freeze" // the operator's decision (the other one is agent.revoke with cause freeze_recovery_revoke)
		return audit(ctx, q, ev)
	})
	return out, err
}
