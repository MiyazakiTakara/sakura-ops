package server

import "time"

// Protocol constants (docs/13-agent-protocol.md).
const (
	// MaxFrame is the largest gRPC message in either direction.
	MaxFrame = 256 << 10
	// ProtocolMajor and ProtocolMinor are what this gateway speaks. A different major is incompatible; the negotiated minor
	// is the smaller of the two.
	ProtocolMajor uint32 = 1
	ProtocolMinor uint32 = 1 // 1: LivenessProbe/LivenessReply (freeze recovery)

	DefaultHelloTimeout      = 10 * time.Second
	DefaultHeartbeatInterval = 30 * time.Second
	DefaultOfflineAfter      = 90 * time.Second
	// DefaultRecheckInterval is how often every open stream's certificate is looked up again (revocation, retire, expiry)
	// and its fence checked. It is the upper bound of the time between a committed revocation and the closed stream, plus
	// one lookup (the revocation checker's cache is off), documented in docs/dev/gateway.md. 5 s (was 15 s) since the measurement of 2026-11-30 (docs/dev/gateway.md "Revocation recheck: measurement", ADR 0003). MaxRecheckInterval is the
	// hard limit the process refuses to exceed.
	DefaultRecheckInterval = 5 * time.Second
	MaxRecheckInterval     = 30 * time.Second
	// MinRecheckInterval is the shortest interval the server accepts (a hot loop against the registry is a denial of service);
	// the gateway binary refuses anything below MinOperatorRecheckInterval.
	MinRecheckInterval         = 100 * time.Millisecond
	MinOperatorRecheckInterval = time.Second
	// DefaultProbeTimeout bounds the liveness probe of an older stream when a second connection of the same key arrives:
	// within it the old stream answers (a real duplicate: freeze) or is closed and fenced (a half-open connection: takeover).
	DefaultProbeTimeout  = 3 * time.Second
	MinProbeTimeout      = 100 * time.Millisecond
	MaxProbeTimeout      = 10 * time.Second
	DefaultLookupTimeout = 5 * time.Second
	// DefaultMaxConnectionAge forces a long connection to re-handshake (and so to be verified again from scratch).
	DefaultMaxConnectionAge   = 24 * time.Hour
	DefaultConnectionAgeGrace = 30 * time.Second
	MaxMaxConnectionAge       = 24 * time.Hour

	DefaultMaxStreams = 4096
	// outQueue bounds the messages waiting to be written to one agent; a full queue closes the stream (backpressure).
	outQueue = 16
	// MaxHandshakes bounds the revocation lookups in flight at once during TLS handshakes.
	MaxHandshakes = 64

	// Field bounds of the messages an agent sends.
	maxActiveCommands = 64
	maxCommandIDLen   = 64
	maxCapabilities   = 128
	maxCapabilityLen  = 256
	maxResume         = 64
	maxStringField    = 128
	minNonce          = 16
	maxNonce          = 64
	maxEventKind      = 64
	maxEventPayload   = 200 << 10
	// MaxEventSeq (exported: the store applies the same bound) is the highest event_seq the gateway accepts from an agent (events are numbered from 1 per command: started,
	// a few progress events, the result). The agent chooses the number, the column is a 32-bit integer and the ResultAck scans
	// 1..max(seq), so an unbounded value was a wrapping conversion and an expensive query (NEXT-021).
	MaxEventSeq = 4096

	// Inbound message budget per stream: a burst after a reconnect (a spool of results) plus a sustained rate far above
	// anything a heartbeat/ack/result stream needs.
	inBurst = 256
	inRate  = 50.0 // messages per second
)
