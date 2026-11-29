// Package issuer is the policy and socket server of the certificate issuer process (NEXT-017a): it validates a request to
// certify an agent's public key, builds the certificate itself, signs it with the CA key (internal/issuer/cakey) and records
// it in PostgreSQL through the narrow Store. Only cmd/sakuraops-issuer (and tests) link it; the hub, the gateway and the agent must not
// (TestHubLinksNoIssuerCode, TestAgentLinksNoHubCode). Design: docs/dev/issuer.md, docs/13-agent-protocol.md, ADR 0001/0002.
package issuer
