package sqlstore

// The gateway's side of the command queue (server.Commands): reading what to deliver and storing what agents report, over the
// grants of migration 00018 (SELECT of the commands it delivers, UPDATE of their delivery and ingestion columns, INSERT of
// events; nothing else). Every ingestion is ONE read-committed transaction under the command's row lock, so a resent event, a
// result racing the worker's timeout and a second stream of the same agent are serialised, and the ResultAck that the caller
// sends afterwards always follows a committed row.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	pb "github.com/MiyazakiTakara/sakura-ops/internal/agentproto/agentv1"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/server"
	"github.com/MiyazakiTakara/sakura-ops/internal/plans"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
	"github.com/MiyazakiTakara/sakura-ops/internal/store/dbgen"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// Commands implements server.Commands.
type Commands struct {
	st *store.Store
	// simulator: this gateway runs with -simulator=lab (zero value: off, fail closed).
	simulator bool
}

// Option configures Commands.
type Option func(*Commands)

// WithSimulator sets the simulator switch of the delivery check. Without it the simulator is OFF: a simulator command is never offered.
func WithSimulator(m task.SimulatorMode) Option {
	return func(c *Commands) { c.simulator = m.Enabled() }
}

var _ server.Commands = (*Commands)(nil)

// NewCommands wraps a store opened with the gateway role's DSN.
func NewCommands(st *store.Store, opts ...Option) *Commands {
	c := &Commands{st: st}
	for _, o := range opts {
		o(c)
	}
	return c
}

// transientCodes are refusals that decide nothing: the same bytes may be offered again until they expire.
var transientCodes = map[string]bool{"busy": true, "spool_full": true, "journal_full": true, "clock_unsynchronized": true, "draining": true, "cancelled": true}

// ignoredAckCodes answer a CANCEL (the transport sends cancel answers as CommandAck); they say nothing about the offer.
var ignoredAckCodes = map[string]bool{"unknown_command": true, "already_terminal": true}

func tsOut(t pgtype.Timestamptz) time.Time {
	if !t.Valid {
		return time.Time{}
	}
	return t.Time.UTC()
}

func epochOut(v pgtype.Int8) uint64 {
	if !v.Valid || v.Int64 < 0 {
		return 0
	}
	return uint64(v.Int64)
}

// Open implements server.Commands.
func (c *Commands) Open(ctx context.Context, agentID string, limit int) ([]server.Command, error) {
	aid, err := uuid(agentID)
	if err != nil {
		return nil, err
	}
	var rows []dbgen.GatewayOpenCommandsRow
	err = c.st.ReadCommitted(ctx, func(t *store.Tx) (e error) {
		rows, e = t.Queries().GatewayOpenCommands(ctx, dbgen.GatewayOpenCommandsParams{AgentID: aid, PageLimit: int32(limit)})
		return e
	})
	if err != nil {
		return nil, err
	}
	out := make([]server.Command, 0, len(rows))
	for _, r := range rows {
		out = append(out, server.Command{ID: r.CommandID.String(), HostID: r.HostID.String(), Status: r.Status, Envelope: r.Envelope, Signature: r.Signature,
			KeyID: r.KeyID, ExpiresAt: tsOut(r.ExpiresAt), CreatedAt: tsOut(r.CreatedAt), OfferEpoch: epochOut(r.OfferEpoch), OfferAttempts: int(r.OfferAttempts),
			NextOfferAt: tsOut(r.NextOfferAt), StartedAt: tsOut(r.StartedAt), DeadlineAt: tsOut(r.DeadlineAt),
			CancelEnvelope: r.CancelEnvelope, CancelSignature: r.CancelSignature, CancelKeyID: r.CancelKeyID.String, CancelExpiresAt: tsOut(r.CancelExpiresAt),
			Now: tsOut(r.DbNow)})
	}
	return out, nil
}

// MarkOffered implements server.Commands. One read-committed transaction (issue #106):
//
//  1. GatewayLockOfferContext reads the command and the agent's connection row under FOR UPDATE / FOR SHARE. The epoch, the stream
//     owner and the reported action set are columns of the same row, written by the same UPDATE of an accepted Hello, so they are one
//     consistent version; and no Hello can commit a different set (or epoch) until this transaction ends.
//  2. If the stream does not own the agent, or the command is not ready/offered: false, as before (the fence is unchanged).
//  3. plans.CheckCapabilities on the command's action@version (from the signed envelope) against the set of the ACTIVE identity. A
//     refusal ends a still-`ready` command as `rejected` (capability_missing / capability_unknown, in this transaction) and returns an
//     *server.OfferRefusedError after the commit; an already `offered` command is left as it is and is not offered again.
//  4. Otherwise the original fenced UPDATE marks the command offered.
//
// The gateway has no host environment (no grant), so it passes none: the simulator exemption of plan time (a lab host) does not apply
// here, which is narrower, never wider. An open stream implies an accepted Hello, which always stores a set.
func (c *Commands) MarkOffered(ctx context.Context, agentID, instanceID string, epoch uint64, commandID string, margin time.Duration) (bool, error) {
	aid, err := uuid(agentID)
	if err != nil {
		return false, err
	}
	cid, err := uuid(commandID)
	if err != nil {
		return false, err
	}
	ok := false
	var refusal *server.OfferRefusedError
	err = c.st.ReadCommitted(ctx, func(t *store.Tx) error {
		q := t.Queries()
		row, e := q.GatewayLockOfferContext(ctx, dbgen.GatewayLockOfferContextParams{CommandID: cid, AgentID: aid})
		if errors.Is(e, pgx.ErrNoRows) {
			return nil
		}
		if e != nil {
			return e
		}
		if row.Epoch != int64(epoch) || row.GatewayInstanceID.String != instanceID || !row.GatewayInstanceID.Valid || !row.StreamOpen || row.ConnectionState == "frozen" ||
			(row.Status != server.StatusReady && row.Status != server.StatusOffered) {
			return nil // the stream does not own the agent, or the command moved on: the original fence, nothing marked
		}
		// NEXT-027 F4: the host state was read under FOR SHARE in the same statement: a suspended or retired host is never offered anything,
		// not even in the window before the stream's next recheck. Work the agent already acked or runs is not stopped (cancels still go out).
		if row.HostState != "active" && row.HostState != "pending" {
			return nil
		}
		// The stored envelope is the signer's output (checked by the commands trigger when it was stored); only the action is read, and
		// the gateway links no signing package (it holds no key and verifies nothing: the agent does). Unreadable: fail closed, no offer.
		var cl struct {
			ActionID      string `json:"action_id"`
			ActionVersion int64  `json:"action_version"`
		}
		if e := json.Unmarshal(row.Envelope, &cl); e != nil || cl.ActionID == "" || cl.ActionVersion < 1 {
			return fmt.Errorf("stored envelope of command %s does not name its action", commandID)
		}
		ref := cl.ActionID + "@" + strconv.FormatInt(cl.ActionVersion, 10)
		// A set counts only for an identity that is active now (the same rule as plans: ListHostActionCapabilities joins state = 'active').
		facts := plans.HostFacts{ID: row.HostID.String(), Simulator: c.simulator}
		if row.IdentityActive && row.ActionCapabilities != nil && row.CapabilitiesReportedAt.Valid {
			facts.CapabilitiesReported, facts.Capabilities = true, row.ActionCapabilities
		}
		if refused := plans.CheckCapabilities([]string{ref}, facts); refused != nil {
			refusal = &server.OfferRefusedError{Code: refused.Code, Action: ref}
			if row.Status == server.StatusReady {
				if _, e := q.GatewayRefuseReadyCommand(ctx, dbgen.GatewayRefuseReadyCommandParams{CommandID: cid, Reason: refused.Code}); e != nil {
					return e
				}
				refusal.Rejected = true
			}
			return nil
		}
		_, e = q.GatewayMarkOffered(ctx, dbgen.GatewayMarkOfferedParams{Epoch: int64(epoch), CommandID: cid, AgentID: aid, MarginSecs: int32(margin.Seconds()), InstanceID: instanceID})
		if errors.Is(e, pgx.ErrNoRows) {
			return nil
		}
		ok = e == nil
		return e
	})
	if err != nil {
		return false, err
	}
	if refusal != nil {
		if refusal.Rejected {
			c.notifyWorker(ctx) // the worker settles the step: a rejected command fails it with the command's reason
		}
		return false, refusal
	}
	return ok, nil
}

// Get implements server.Commands.
func (c *Commands) Get(ctx context.Context, agentID, commandID string) (server.Command, bool, error) {
	aid, err := uuid(agentID)
	if err != nil {
		return server.Command{}, false, err
	}
	cid, err := uuid(commandID)
	if err != nil {
		return server.Command{}, false, nil // not a command id of ours
	}
	var row dbgen.GatewayLockCommandRow
	found := false
	// No lock needed: only the immutable envelope and the owner are used. The read-committed read under FOR UPDATE would block on the worker.
	err = c.st.ReadCommitted(ctx, func(t *store.Tx) error {
		r, e := t.Queries().GatewayGetCommand(ctx, cid)
		if errors.Is(e, pgx.ErrNoRows) {
			return nil
		}
		if e != nil {
			return e
		}
		row = dbgen.GatewayLockCommandRow(r)
		found = true
		return nil
	})
	if err != nil || !found || row.AgentID != aid {
		return server.Command{}, false, err
	}
	return server.Command{ID: row.CommandID.String(), HostID: row.HostID.String(), Status: row.Status, Envelope: row.Envelope}, true, nil
}

func backoffSecs(attempts int32) int32 { return min(5*max(attempts, 1), 30) }

// ApplyAck implements server.Commands.
func (c *Commands) ApplyAck(ctx context.Context, agentID string, a server.AckReport) error {
	aid, err := uuid(agentID)
	if err != nil {
		return err
	}
	changed := false
	err = c.st.ReadCommitted(ctx, func(t *store.Tx) error {
		q := t.Queries()
		var cid pgtype.UUID
		if a.CommandID == "" {
			// A refusal before the envelope could be read names nothing: it belongs to the one command offered on this epoch.
			ids, e := q.GatewayOfferedOfAgent(ctx, dbgen.GatewayOfferedOfAgentParams{AgentID: aid, Epoch: int64(a.Epoch)})
			if e != nil {
				return e
			}
			if len(ids) != 1 {
				return nil
			}
			cid = ids[0]
		} else {
			var e error
			if cid, e = uuid(a.CommandID); e != nil {
				return nil
			}
		}
		cmd, e := q.GatewayLockCommand(ctx, cid)
		if errors.Is(e, pgx.ErrNoRows) {
			return nil
		}
		if e != nil {
			return e
		}
		if cmd.AgentID != aid { // another agent's command: not this stream's business
			return nil
		}
		switch a.Disposition {
		case pb.CommandAck_DISPOSITION_ACCEPTED, pb.CommandAck_DISPOSITION_DUPLICATE:
			// The agent holds the command (a duplicate is the stored state of an offer we may have lost the answer to).
			n, e := q.GatewaySetAcked(ctx, cid)
			changed = n > 0
			return e
		case pb.CommandAck_DISPOSITION_REJECTED:
			if cmd.Status != server.StatusOffered || ignoredAckCodes[a.Code] {
				return nil
			}
			if transientCodes[a.Code] {
				_, e := q.GatewayBackoffOffer(ctx, dbgen.GatewayBackoffOfferParams{CommandID: cid, DelaySecs: backoffSecs(cmd.OfferAttempts)})
				return e
			}
			reason := a.Code
			if !validCode(reason) {
				reason = "rejected"
			}
			n, e := q.GatewayRejectCommand(ctx, dbgen.GatewayRejectCommandParams{CommandID: cid, Reason: reason})
			changed = n > 0
			return e
		}
		return nil
	})
	if err == nil && changed {
		c.notifyWorker(ctx)
	}
	return err
}

// ApplyEvent implements server.Commands.
func (c *Commands) ApplyEvent(ctx context.Context, agentID string, e server.EventReport) (server.EventOutcome, error) {
	// The same bound the server applies to the wire: the agent chooses the number, the column is a 32-bit integer and the highest
	// contiguous sequence is a generate_series over 1..max(seq). Checked before any lookup so an unknown command cannot hide it.
	if e.Seq == 0 || e.Seq > server.MaxEventSeq {
		return server.EventOutcome{}, fmt.Errorf("gateway: event sequence number %d out of range 1..%d", e.Seq, server.MaxEventSeq)
	}
	aid, err := uuid(agentID)
	if err != nil {
		return server.EventOutcome{}, err
	}
	cid, err := uuid(e.CommandID)
	if err != nil {
		return server.EventOutcome{}, nil
	}
	var out server.EventOutcome
	changed := false
	err = c.st.ReadCommitted(ctx, func(t *store.Tx) error {
		q := t.Queries()
		out, changed = server.EventOutcome{}, false
		cmd, err := q.GatewayLockCommand(ctx, cid)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if cmd.AgentID != aid {
			return nil
		}
		// A command that was never offered cannot have events: nothing is stored for it.
		if cmd.Status == server.StatusReady {
			return nil
		}
		n, err := q.GatewayInsertEvent(ctx, dbgen.GatewayInsertEventParams{CommandID: cid, Seq: int32(e.Seq), Kind: e.Kind, Payload: e.Payload})
		if err != nil {
			return err
		}
		if n == 1 { // a resent event changes nothing: its first storage already moved the command
			if e.Final == nil && e.Kind == "started" {
				if cmd.Status == server.StatusOffered {
					if n, err = q.GatewaySetAcked(ctx, cid); err != nil {
						return err
					}
					changed = changed || n > 0
				}
				// started moves only a command that is acked (or was just acked above); a terminal command keeps its state.
				if n, err = q.GatewaySetRunning(ctx, dbgen.GatewaySetRunningParams{CommandID: cid, DeadlineSecs: int32(deadlineOr(e.DeadlineSecs))}); err != nil {
					return err
				}
				changed = changed || n > 0
			}
			if e.Final != nil {
				if cmd.Status == server.StatusOffered {
					if _, err = q.GatewaySetAcked(ctx, cid); err != nil {
						return err
					}
				}
				n, err = q.GatewayFinishCommand(ctx, dbgen.GatewayFinishCommandParams{CommandID: cid, Status: e.Final.Status, Reason: pgtype.Text{String: e.Final.Reason, Valid: e.Final.Reason != ""}, ResultSeq: int32(e.Seq)})
				if err != nil {
					return err
				}
				changed = changed || n > 0
				// The facts of a host: only when THIS result moved the command to succeeded (a late result of a command that is already
				// terminal changes nothing), in the same transaction, so a fact exists only for a command that really succeeded.
				if n > 0 && e.Facts != nil && e.Final.Status == server.StatusSucceeded {
					f := e.Facts
					if _, err = q.GatewayUpsertHostFacts(ctx, dbgen.GatewayUpsertHostFactsParams{HostID: cmd.HostID, CommandID: cid, OsID: f.OSID,
						OsVersion: f.OSVersion, Kernel: f.Kernel, Arch: f.Arch, UptimeSeconds: f.UptimeSeconds, BootID: f.BootID,
						ObservedAt: pgtype.Timestamptz{Time: f.ObservedAt, Valid: true}}); err != nil {
						return err
					}
				}
				// The resource observation of a host (NEXT-030): same rule as the facts, and a partial reading is kept as such.
				if n > 0 && e.Resources != nil && e.Final.Status == server.StatusSucceeded {
					if _, err = q.GatewayUpsertHostResources(ctx, resourcesParams(cmd.HostID, cid, e.Resources)); err != nil {
						return err
					}
				}
				// The status and update-audit observations (NEXT-031/032): same rule.
				if n > 0 && e.Status != nil && e.Final.Status == server.StatusSucceeded {
					if _, err = q.GatewayUpsertHostStatus(ctx, statusParams(cmd.HostID, cid, e.Status)); err != nil {
						return err
					}
				}
				if n > 0 && e.Updates != nil && e.Final.Status == server.StatusSucceeded {
					if _, err = q.GatewayUpsertHostUpdates(ctx, updatesParams(cmd.HostID, cid, e.Updates)); err != nil {
						return err
					}
				}
			}
		}
		h, err := q.GatewayHighestContiguousSeq(ctx, cid)
		if err != nil {
			return err
		}
		out = server.EventOutcome{Known: true, Highest: uint64(max(h, 0))}
		return nil
	})
	if err != nil {
		return server.EventOutcome{}, err
	}
	if changed {
		c.notifyWorker(ctx)
	}
	return out, nil
}

func deadlineOr(secs int) int {
	if secs <= 0 {
		return 60
	}
	return secs
}

func validCode(s string) bool {
	if len(s) == 0 || len(s) > 63 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '_') {
			return false
		}
	}
	return true
}

// notifyWorker signals the worker that a command changed (after the commit; polling remains the source of truth).
func (c *Commands) notifyWorker(ctx context.Context) {
	_ = c.st.ReadCommitted(ctx, func(t *store.Tx) error { return t.Queries().GatewayNotifyWorker(ctx) })
}

func resourcesParams(host, cmd pgtype.UUID, r *server.HostResources) dbgen.GatewayUpsertHostResourcesParams {
	i8 := func(p *int64) pgtype.Int8 {
		if p == nil {
			return pgtype.Int8{}
		}
		return pgtype.Int8{Int64: *p, Valid: true}
	}
	i4 := func(p *int32) pgtype.Int4 {
		if p == nil {
			return pgtype.Int4{}
		}
		return pgtype.Int4{Int32: *p, Valid: true}
	}
	i2 := func(p *int16) pgtype.Int2 {
		if p == nil {
			return pgtype.Int2{}
		}
		return pgtype.Int2{Int16: *p, Valid: true}
	}
	txt := func(p *string) pgtype.Text {
		if p == nil {
			return pgtype.Text{}
		}
		return pgtype.Text{String: *p, Valid: true}
	}
	return dbgen.GatewayUpsertHostResourcesParams{HostID: host, CommandID: cmd, Status: r.Status,
		ErrorCode:     pgtype.Text{String: r.ErrorCode, Valid: r.ErrorCode != ""},
		MemTotalBytes: i8(r.MemTotalBytes), MemAvailableBytes: i8(r.MemAvailableBytes), SwapTotalBytes: i8(r.SwapTotalBytes), SwapUsedBytes: i8(r.SwapUsedBytes),
		Load1Milli: i8(r.Load1Milli), Load5Milli: i8(r.Load5Milli), Load15Milli: i8(r.Load15Milli), CpuCount: i4(r.CPUCount), CpuModel: txt(r.CPUModel),
		UptimeSeconds: i8(r.UptimeSeconds), DiskMaxUsedPercent: i2(r.DiskMaxUsedPercent), DiskMaxUsedMount: txt(r.DiskMaxUsedMount),
		DiskMountsCount: i4(r.DiskMountsCount), InodeMaxUsedPercent: i2(r.InodeMaxUsedPercent),
		ObservedAt: pgtype.Timestamptz{Time: r.ObservedAt, Valid: true}}
}

func i4p(p *int32) pgtype.Int4 {
	if p == nil {
		return pgtype.Int4{}
	}
	return pgtype.Int4{Int32: *p, Valid: true}
}

func statusParams(host, cmd pgtype.UUID, s *server.HostStatus) dbgen.GatewayUpsertHostStatusParams {
	return dbgen.GatewayUpsertHostStatusParams{HostID: host, CommandID: cmd, Status: s.Status,
		ErrorCode:     pgtype.Text{String: s.ErrorCode, Valid: s.ErrorCode != ""},
		ServicesState: s.ServicesState, ServicesRunningCount: i4p(s.ServicesRunning), PkgManager: s.PkgManager,
		PackagesState: s.PackagesState, PackagesInstalledCount: i4p(s.PackagesInstalled), RebootState: s.RebootState,
		ObservedAt: pgtype.Timestamptz{Time: s.ObservedAt, Valid: true}}
}

func updatesParams(host, cmd pgtype.UUID, u *server.HostUpdates) dbgen.GatewayUpsertHostUpdatesParams {
	age := pgtype.Int8{}
	if u.CacheAgeSeconds != nil {
		age = pgtype.Int8{Int64: *u.CacheAgeSeconds, Valid: true}
	}
	return dbgen.GatewayUpsertHostUpdatesParams{HostID: host, CommandID: cmd, Status: u.Status,
		ErrorCode:     pgtype.Text{String: u.ErrorCode, Valid: u.ErrorCode != ""},
		UpdatesSource: u.Source, UpdatesState: u.State, UpgradableCount: i4p(u.Upgradable), SecurityCount: i4p(u.Security),
		CacheAgeSeconds: age, ObservedAt: pgtype.Timestamptz{Time: u.ObservedAt, Valid: true}}
}
