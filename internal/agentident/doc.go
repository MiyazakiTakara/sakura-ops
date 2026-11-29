// Package agentident is the shared, verification-only definition of an agent's client certificate (NEXT-017a): the profile
// the issuer must produce and the gateway and the agent must demand, the parser that extracts the agent and host
// identity, and the revocation lookup contract. It holds no CA key, signs nothing and has no database or network code,
// so the agent binary may link it (TestAgentLinksNoHubCode keeps the rest out).
//
// Profile (docs/dev/issuer.md): X.509 v3, ECDSA P-256 key, signature ECDSA-SHA256; Subject exactly CN=agent:<agent_id>;
// SubjectAltName exactly two URIs, in this order: urn:sakuraops:agent:<agent_id> and urn:sakuraops:host:<host_id> (no DNS,
// IP, e-mail or other names); KeyUsage digitalSignature only; ExtKeyUsage clientAuth only; BasicConstraints present and
// CA:false; extensions limited to those five and the key identifiers; serial 1..2^128-1 (rendered as 32 lower-case hex
// digits); validity at most 30 days; a chain of exactly two certificates to a pinned CA that is itself restricted to the
// clientAuth purpose with pathlen 0. A hub-side field such as host_id is never trusted by itself: the identity is the
// one the certificate names, and the gateway must additionally look the serial up (revocation, agent and host binding).
package agentident
