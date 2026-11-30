// Package transport is the agent's side of the gateway protocol (NEXT-017b): it dials the gateway over TLS 1.3 with the agent's
// client certificate, speaks the gRPC Connect stream of proto/sakuraops/agent/v1 (Hello, ServerHello, heartbeat, offers, acks,
// events, results, ResultAck, Drain, cancel) and drives the agent core through its API (Offer, Cancel, Pending, AckResult,
// Active, Capabilities, Drain). It is the only place in the agent that links gRPC and crypto/tls (TestAgentLinksNoHubCode); it
// never listens: the agent has no inbound port.
//
// Trust: the server certificate must chain to the pinned server CA file and carry the configured server name; there is no
// insecure mode. The client certificate and key are re-read and re-verified (chain to the pinned agent CA, profile, agent_id,
// host_id, key, validity) before EVERY connection attempt, so an expired, not-yet-valid or mismatched certificate is never
// presented and a renewed one is picked up without a restart.
//
// Reconnect: exponential backoff with jitter over [2 s, cap] where the cap starts at 10 s and doubles to 60 s (docs/13: 2-60 s
// jitter); the attempt counter resets only after a stream stayed established for StableAfter, so a gateway that accepts and
// immediately drops cannot be hammered.
package transport
