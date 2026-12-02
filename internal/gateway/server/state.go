package server

import (
	"context"
	"errors"
	"time"
)

// CloseReason is why an established stream ended; RejectReason is why a Hello was refused. Both are closed vocabularies
// that match the CHECK constraints of agent_connections (migration 00013): stable codes, never free text.
type CloseReason string

// Close reasons.
const (
	CloseClient             CloseReason = "client_closed"
	CloseHeartbeatTimeout   CloseReason = "heartbeat_timeout"
	CloseCertificateRevoked CloseReason = "certificate_revoked"
	CloseIdentityRevoked    CloseReason = "identity_revoked"
	CloseHostRetired        CloseReason = "host_retired"
	CloseCertificateExpired CloseReason = "certificate_expired"
	CloseFenced             CloseReason = "fenced"
	CloseDuplicate          CloseReason = "duplicate_stream"
	CloseProtocolError      CloseReason = "protocol_error"
	CloseBackpressure       CloseReason = "backpressure"
	CloseShutdown           CloseReason = "gateway_shutdown"
	CloseLookupFailed       CloseReason = "lookup_failed"
)

// RejectReason values for a refused Hello.
type RejectReason string

// Reject reasons.
const (
	RejectVersion          RejectReason = "version_incompatible"
	RejectIdentityMismatch RejectReason = "identity_mismatch"
	RejectDuplicate        RejectReason = "duplicate_stream"
	RejectKeyConflict      RejectReason = "key_conflict"
	RejectInvalidHello     RejectReason = "invalid_hello"
	RejectHandshake        RejectReason = "handshake_timeout"
	RejectNonceReuse       RejectReason = "nonce_reuse"
	RejectNotAuthorised    RejectReason = "not_authorised"
)

// ProbeOutcome is what the liveness probe of an older stream found; it is recorded in agent_connections.last_probe_outcome
// (closed vocabulary, migration 00017).
type ProbeOutcome string

// Probe outcomes.
const (
	// ProbeDead: no answer within the bound. The old stream is closed and fenced and the new one takes over (same key only).
	ProbeDead ProbeOutcome = "dead"
	// ProbeAnswered: the old stream is alive: a real duplicate (clone). The agent is frozen and the new stream refused.
	ProbeAnswered ProbeOutcome = "answered"
	// ProbeNotProbeable: the old stream cannot be proven dead (another gateway instance, a peer that negotiated minor 0, a full
	// outbound queue, a stream this process does not hold). Fail closed: frozen, the new stream refused.
	ProbeNotProbeable ProbeOutcome = "not_probeable"
)

// Errors of State.
var (
	// ErrDuplicate: a live stream of this agent with another boot id exists; the agent is now frozen.
	ErrDuplicate = errors.New("gateway: a live stream of this agent already exists")
	// ErrKeyConflict: a live stream of this agent id was opened with another key. The agent is frozen (frozen_reason
	// key_conflict) and nothing is ever taken over automatically.
	ErrKeyConflict = errors.New("gateway: a live stream of this agent id uses another key")
	// ErrNonceReused: the connection nonce equals the previous accepted one.
	ErrNonceReused = errors.New("gateway: connection nonce reused")
	// ErrNotAuthorised: the registry refused to open a stream (identity revoked or host retired at commit time).
	ErrNotAuthorised = errors.New("gateway: identity or host no longer allows a stream")
	// ErrFenced: this stream no longer owns the connection (newer epoch, other instance, already closed).
	ErrFenced = errors.New("gateway: stream fenced by a newer epoch")
)

// ProbeNeeded is returned by Open (and only changes nothing) when a live stream of the same key but another boot id exists:
// the caller must prove the old stream dead (or alive) and call Open again with OpenParams.Probe.
type ProbeNeeded struct {
	Epoch      uint64 // epoch of the live stream
	InstanceID string // the gateway instance that holds it
}

func (e *ProbeNeeded) Error() string {
	return "gateway: a live stream of this key exists: probe it first"
}

// Probe is the caller's finding about the live stream that Open reported with ProbeNeeded.
type Probe struct {
	Outcome    ProbeOutcome
	Epoch      uint64 // the stream that was probed: Open honours ProbeDead only while the row still shows this epoch and instance
	InstanceID string
}

// OpenParams describes an accepted Hello.
type OpenParams struct {
	AgentID, HostID, InstanceID string
	IssuerKeyID, Serial         string
	KeyFingerprint              string // SPKI fingerprint of the certificate's key (agentident.Identity)
	Probe                       *Probe // nil on the first call
	BootID, AgentVersion        string
	BuildDigest                 string
	ProtoMajor, ProtoMinor      uint32
	NonceDigest                 [32]byte
	// ActionCapabilities is the validated action set of this Hello (ActionCapabilities); Open stores it, replacing the previous
	// set, in the same transaction that accepts the Hello. Never nil: empty means "supports nothing".
	ActionCapabilities []string
	OfflineAfter       time.Duration
}

// OpenResult is the outcome of a successful Open.
type OpenResult struct {
	Epoch       uint64
	Frozen      bool // the agent is frozen (an earlier duplicate): the stream may exist but no task may be dispatched
	BootChanged bool // the boot id differs from the previous connection's
	TookOver    bool // a live stream of the same boot id was superseded (it is fenced by the new epoch)
}

// State is the gateway's persistent connection state (agent_connections). Implementations are safe for concurrent use. The
// durable state of one agent changes only under its row lock, so every gateway instance agrees on epoch and freeze.
type State interface {
	// Open records an accepted Hello: the epoch increases by one. When a live stream exists (open, authenticated contact
	// within OfflineAfter):
	//   - another key (or an unknown one): ErrKeyConflict, the agent is frozen;
	//   - the same key and boot id: the new stream takes over (the old one is fenced);
	//   - the same key, another boot id: with p.Probe == nil, *ProbeNeeded (nothing changes); with Probe dead and the row still
	//     at the probed epoch and instance, the new stream takes over; otherwise ErrDuplicate and the agent is frozen.
	// A freeze is sticky: it is never lifted here. ErrNonceReused and ErrNotAuthorised change nothing but the rejection record.
	Open(ctx context.Context, p OpenParams) (OpenResult, error)
	// Heartbeat records authenticated contact. ErrFenced when this stream is no longer the owner.
	Heartbeat(ctx context.Context, agentID string, epoch uint64, instanceID string) (frozen bool, err error)
	// Check is Heartbeat without the write (the periodic fence check).
	Check(ctx context.Context, agentID string, epoch uint64, instanceID string) (frozen bool, err error)
	// Close records the end of the stream (only if it is still the owner) with the reason.
	Close(ctx context.Context, agentID string, epoch uint64, instanceID string, reason CloseReason) error
	// Reject records a refused Hello (version, identity, handshake...) without touching epoch or liveness.
	Reject(ctx context.Context, agentID, hostID string, reason RejectReason) error
	// Release marks every stream left open by this instance id as closed (start and stop of the gateway).
	Release(ctx context.Context, instanceID string) (int, error)
}
