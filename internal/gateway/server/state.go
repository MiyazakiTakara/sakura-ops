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
	RejectInvalidHello     RejectReason = "invalid_hello"
	RejectHandshake        RejectReason = "handshake_timeout"
	RejectNonceReuse       RejectReason = "nonce_reuse"
	RejectNotAuthorised    RejectReason = "not_authorised"
)

// Errors of State.
var (
	// ErrDuplicate: a live stream of this agent with another boot id exists; the agent is now frozen.
	ErrDuplicate = errors.New("gateway: a live stream of this agent already exists")
	// ErrNonceReused: the connection nonce equals the previous accepted one.
	ErrNonceReused = errors.New("gateway: connection nonce reused")
	// ErrNotAuthorised: the registry refused to open a stream (identity revoked or host retired at commit time).
	ErrNotAuthorised = errors.New("gateway: identity or host no longer allows a stream")
	// ErrFenced: this stream no longer owns the connection (newer epoch, other instance, already closed).
	ErrFenced = errors.New("gateway: stream fenced by a newer epoch")
)

// OpenParams describes an accepted Hello.
type OpenParams struct {
	AgentID, HostID, InstanceID string
	IssuerKeyID, Serial         string
	BootID, AgentVersion        string
	BuildDigest                 string
	ProtoMajor, ProtoMinor      uint32
	NonceDigest                 [32]byte
	OfflineAfter                time.Duration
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
	// Open records an accepted Hello: the epoch increases by one. ErrDuplicate freezes the agent and records the
	// rejected attempt; ErrNonceReused and ErrNotAuthorised change nothing but the rejection record.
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
