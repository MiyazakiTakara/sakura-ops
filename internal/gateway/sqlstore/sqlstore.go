// Package sqlstore is the gateway's PostgreSQL adapter (server.State) over agent_connections (migration 00013). Only
// cmd/sakuraops-gateway and tests import it; the hub links no gateway code (TestHubLinksNoGatewayCode). It runs as the
// sakuraops_gateway role: column-level reads of the revocation lookup, SELECT/INSERT/UPDATE of its own table, nothing else.
//
// Every state change of one agent runs in one read-committed transaction under that agent's row lock
// (SELECT ... FOR UPDATE), so concurrent gateways, a reconnecting agent and the hub's clear-freeze are serialised and the
// epoch is a strict fencing token. Time is the database's now().
package sqlstore

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/server"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
	"github.com/MiyazakiTakara/sakura-ops/internal/store/dbgen"
)

// Store implements server.State.
type Store struct {
	st *store.Store
}

var _ server.State = (*Store)(nil)

// New wraps a store opened with the gateway role's DSN.
func New(st *store.Store) *Store { return &Store{st: st} }

func uuid(s string) (pgtype.UUID, error) {
	var u pgtype.UUID
	if err := u.Scan(s); err != nil || !u.Valid {
		return u, errors.New("gateway: invalid id")
	}
	return u, nil
}

// Open implements server.State.
func (s *Store) Open(ctx context.Context, p server.OpenParams) (server.OpenResult, error) {
	aid, err := uuid(p.AgentID)
	if err != nil {
		return server.OpenResult{}, err
	}
	hid, err := uuid(p.HostID)
	if err != nil {
		return server.OpenResult{}, err
	}
	var res server.OpenResult
	var outcome error // returned after the transaction commits (a duplicate must persist its freeze)
	err = s.st.ReadCommitted(ctx, func(t *store.Tx) error {
		q := t.Queries()
		if err := q.GatewayEnsureConnection(ctx, dbgen.GatewayEnsureConnectionParams{AgentID: aid, HostID: hid}); err != nil {
			return err
		}
		cur, err := q.GatewayLockConnection(ctx, dbgen.GatewayLockConnectionParams{AgentID: aid, OfflineSecs: int32(p.OfflineAfter.Seconds())})
		if err != nil {
			return err
		}
		digest := p.NonceDigest[:]
		if string(cur.NonceDigest) == string(digest) {
			outcome = server.ErrNonceReused
			return q.GatewayRecordReject(ctx, dbgen.GatewayRecordRejectParams{AgentID: aid, Reason: string(server.RejectNonceReuse)})
		}
		probe := ""
		if cur.IsLive {
			switch {
			case cur.CertKeyFingerprint == "" || cur.CertKeyFingerprint != p.KeyFingerprint:
				// Another key (or none recorded): never an automatic takeover, never an automatic unfreeze.
				outcome = server.ErrKeyConflict
				return q.GatewayFreeze(ctx, dbgen.GatewayFreezeParams{AgentID: aid, Reason: string(server.RejectKeyConflict)})
			case cur.BootID == p.BootID:
				// The same process reconnecting before its old connection was noticed dead: take over (the old one is fenced).
			case p.Probe == nil:
				outcome = &server.ProbeNeeded{Epoch: uint64(cur.Epoch), InstanceID: cur.GatewayInstanceID}
				return nil
			case p.Probe.Outcome == server.ProbeDead && (uint64(cur.Epoch) != p.Probe.Epoch || cur.GatewayInstanceID != p.Probe.InstanceID):
				// The picture changed while the old stream was probed: look again.
				outcome = &server.ProbeNeeded{Epoch: uint64(cur.Epoch), InstanceID: cur.GatewayInstanceID}
				return nil
			case p.Probe.Outcome == server.ProbeDead:
				probe = string(server.ProbeDead) // proven dead: take over below
			default:
				// A live clone (the old stream answered) or a stream that cannot be proven dead: freeze, close the newcomer.
				outcome = server.ErrDuplicate
				return q.GatewayFreeze(ctx, dbgen.GatewayFreezeParams{AgentID: aid, Reason: string(server.RejectDuplicate), ProbeOutcome: string(p.Probe.Outcome)})
			}
		}
		caps := p.ActionCapabilities
		if caps == nil {
			caps = []string{}
		}
		row, err := q.GatewayOpenStream(ctx, dbgen.GatewayOpenStreamParams{
			AgentID: aid, InstanceID: pgtype.Text{String: p.InstanceID, Valid: true}, IssuerKeyID: pgtype.Text{String: p.IssuerKeyID, Valid: true},
			Serial: pgtype.Text{String: p.Serial, Valid: true}, KeyFingerprint: pgtype.Text{String: p.KeyFingerprint, Valid: true}, ProbeOutcome: probe, BootID: pgtype.Text{String: p.BootID, Valid: true},
			AgentVersion: pgtype.Text{String: p.AgentVersion, Valid: true}, BuildDigest: pgtype.Text{String: p.BuildDigest, Valid: true},
			ProtocolMajor: pgtype.Int4{Int32: int32(p.ProtoMajor), Valid: true}, ProtocolMinor: pgtype.Int4{Int32: int32(p.ProtoMinor), Valid: true},
			NonceDigest: digest, ActionCapabilities: caps,
		})
		if err != nil {
			return err
		}
		res = server.OpenResult{Epoch: uint64(row.Epoch), Frozen: row.State == "frozen",
			BootChanged: cur.BootID != "" && cur.BootID != p.BootID, TookOver: cur.IsLive}
		return nil
	})
	if err != nil {
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == "23514" && pe.ConstraintName == "agent_connections_identity_active" {
			return server.OpenResult{}, server.ErrNotAuthorised
		}
		return server.OpenResult{}, err
	}
	if outcome != nil {
		return server.OpenResult{}, outcome
	}
	return res, nil
}

// do runs one statement in its own short transaction.
func (s *Store) do(ctx context.Context, fn func(q *dbgen.Queries) error) error {
	return s.st.ReadCommitted(ctx, func(t *store.Tx) error { return fn(t.Queries()) })
}

// Heartbeat implements server.State.
func (s *Store) Heartbeat(ctx context.Context, agentID string, epoch uint64, instanceID string) (bool, error) {
	aid, err := uuid(agentID)
	if err != nil {
		return false, err
	}
	var st string
	err = s.do(ctx, func(q *dbgen.Queries) (e error) {
		st, e = q.GatewayHeartbeat(ctx, dbgen.GatewayHeartbeatParams{AgentID: aid, Epoch: int64(epoch), InstanceID: pgtype.Text{String: instanceID, Valid: true}})
		return e
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, server.ErrFenced
	}
	return st == "frozen", err
}

// Check implements server.State.
func (s *Store) Check(ctx context.Context, agentID string, epoch uint64, instanceID string) (bool, error) {
	aid, err := uuid(agentID)
	if err != nil {
		return false, err
	}
	var st string
	err = s.do(ctx, func(q *dbgen.Queries) (e error) {
		st, e = q.GatewayCheckStream(ctx, dbgen.GatewayCheckStreamParams{AgentID: aid, Epoch: int64(epoch), InstanceID: pgtype.Text{String: instanceID, Valid: true}})
		return e
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, server.ErrFenced
	}
	return st == "frozen", err
}

// Close implements server.State.
func (s *Store) Close(ctx context.Context, agentID string, epoch uint64, instanceID string, reason server.CloseReason) error {
	aid, err := uuid(agentID)
	if err != nil {
		return err
	}
	var n int64
	err = s.do(ctx, func(q *dbgen.Queries) (e error) {
		n, e = q.GatewayCloseStream(ctx, dbgen.GatewayCloseStreamParams{AgentID: aid, Epoch: int64(epoch), InstanceID: pgtype.Text{String: instanceID, Valid: true}, Reason: string(reason)})
		return e
	})
	if err != nil {
		return err
	}
	if n == 0 {
		return server.ErrFenced
	}
	return nil
}

// Reject implements server.State.
func (s *Store) Reject(ctx context.Context, agentID, hostID string, reason server.RejectReason) error {
	aid, err := uuid(agentID)
	if err != nil {
		return err
	}
	hid, err := uuid(hostID)
	if err != nil {
		return err
	}
	return s.st.ReadCommitted(ctx, func(t *store.Tx) error {
		q := t.Queries()
		if err := q.GatewayEnsureConnection(ctx, dbgen.GatewayEnsureConnectionParams{AgentID: aid, HostID: hid}); err != nil {
			return err
		}
		return q.GatewayRecordReject(ctx, dbgen.GatewayRecordRejectParams{AgentID: aid, Reason: string(reason)})
	})
}

// Release implements server.State.
func (s *Store) Release(ctx context.Context, instanceID string) (int, error) {
	var n int64
	err := s.do(ctx, func(q *dbgen.Queries) (e error) {
		n, e = q.GatewayReleaseInstance(ctx, pgtype.Text{String: instanceID, Valid: true})
		return e
	})
	return int(n), err
}
