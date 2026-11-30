// Package server is the SakuraOps agent gateway (NEXT-017b): the gRPC bidirectional-stream endpoint that agents
// connect to over mutual TLS 1.3. It runs in its own process (cmd/sakuraops-gateway) with its own database role
// (sakuraops_gateway); the hub does not link it (TestHubLinksNoGatewayCode) and it does not link the hub's HTTP server, the
// signer or the issuer (TestGatewayLinksNoHubOrKeyCode). Design and runbook: docs/dev/gateway.md.
//
// What it does: authenticates every connection (certificate chain to the pinned agent CA, the agent profile, the
// persistent revocation lookup, deny on any error), reads Hello within a deadline, negotiates the protocol version, assigns a
// fencing epoch under a database row lock, answers heartbeats, and closes a stream the moment its certificate expires, is
// revoked, its host is retired, it is fenced by a newer epoch, or the agent stops sending heartbeats. A second concurrent
// stream of one agent freezes the agent (no new tasks) and is closed; it never evicts the old stream by guesswork.
//
// What it does NOT do in this release: it sends no command from any queue (the worker and queue are P07). Inbound results
// go to an optional Sink; without one they are dropped and no ResultAck is sent, so an agent keeps its spool. The
// lab-only push seam used by the integration tests exists only under the build tag gatewaylab (labseam.go) and is not
// linked into the production binary (TestGatewayLabSeamNotInProduction).
package server
