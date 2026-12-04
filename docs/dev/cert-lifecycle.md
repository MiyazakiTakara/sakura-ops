# Certificate lifecycle: renewal, revoke, suspend, de-enrol, reinstall, uninstall (NEXT-027)

Code: `internal/issuer` (`Renew`), `internal/issuerwire` (`renew`), `internal/gateway/server/renew.go` (`AgentHub.Renew`), `cmd/sakuraops-gateway/renew.go`,
`internal/agent/transport/renew.go`, `internal/agent/config/identity.go` (`RenewalCSR`, `InstallRenewed`), `internal/agentident/secretfile` (`Replace`),
`internal/agents` + `internal/store/agent_cert.go` + `internal/httpserver/agents.go` (revoke one certificate), `frontend/src/lib/hosts/AgentCard.svelte`,
`frontend/src/lib/skr/enrollCommands.ts` (`agent revoke`, `agent cert-revoke`), migration `00029_cert_renewal.sql`. Context: issue #31, docs/05-enrollment.md,
docs/dev/issuer.md, docs/dev/gateway.md, docs/dev/enrollment.md. **Lab only**; nothing here enables production.

## Decisions (and why)

| Question | Decision | Why |
| --- | --- | --- |
| Which path renews? | A **new mTLS connection that presents the agent's current certificate** (not the unauthenticated enrollment path): one unary call `AgentHub.Renew` on the same listener (additive RPC and two additive messages; no change to `Connect`, no minor bump). | The caller is the certificate of the TLS handshake, which the gateway already verifies and looks up. The unauthenticated enrollment listener never renews. An older gateway answers `Unimplemented`; the agent reports `renewal_unsupported` and keeps working. |
| Same key or new key? | **Same key**, proved by a CSR signed with it. | (1) A thief of the gateway, or of a CSR, obtains certificates that are useless without the private key; with a new key the issuer would have to trust the relay for *which* key to bind, and a compromised relay could substitute its own. (2) No two-file switch on the host (key + certificate) to crash in the middle of; only the certificate file is replaced, atomically. (3) The key never leaves the host either way. Cost: key hygiene comes from the validity (7 days), not from rotating the key; a compromised key is handled by **revoking the identity** and re-enrolling with a new key (reinstall below). |
| What does the old certificate do? | **Stays valid until its own expiry** (not revoked by the renewal). | A revocation after the switch would need either an issuer or gateway write path to certificates (today: the issuer can neither revoke nor un-revoke, the gateway cannot write) or a confirmation protocol that can strand an agent when the reply is lost. With the same key the old certificate gives a key holder nothing the new one does not. The number of live certificates per agent is bounded: renewal is allowed from half of the certificate's life, once per certificate. An operator ends any of them at once (`agent revoke`, `agent cert-revoke`, below). |
| Who asks the issuer? | The **gateway** (a new issuer peer uid), with the minimum grants. | It is the process that holds the verified session. The hub and the worker are not involved. The enrollment uid gets **no** renewal power, and the gateway uid gets **no** issuance power. |

## Renewal, end to end

```
agent (key K, cert C)                gateway (uid G)                              issuer (CA key)                    PostgreSQL
  |  mTLS handshake with C  --------->  VerifyPeer + registry Lookup(C)  (as for Connect)
  |  Renew(csr signed with K) ------->  re-verify C, re-Lookup(C), per-agent gap (5 s), bound (8 in flight)
  |                                      renew{agent_id, csr, issuer_key_id(C), serial(C)} ---> SO_PEERCRED: uid G is a renewal peer?
  |                                                                                              one transaction:
  |                                                                                              C exists, agent_id matches, not revoked, not expired,
  |                                                                                              identity active, host pending/active/suspended, env allowed,
  |                                                                                              key(CSR) == key(C), now >= C.not_before + life/2,
  |                                                                                              no successor yet (else return the same one),
  |                                                                                              sign, self-check, INSERT cert (renewed_from = C) + journal
  |  <------- RenewReply{ok, certificate_pem}                                                  <- certificate
  |  verify (pinned CA bundle, profile, this agent/host, key K, valid now, not earlier than C), write agent.crt atomically
  |  the next connection presents the new certificate; the open stream ends at C's NotAfter or earlier and the agent reconnects
```

* **The request names nothing.** `RenewRequest` has only `csr_pem`. The gateway passes the *presented* certificate's agent id, issuer key id and serial to the issuer
  (`TestRenewHappyPathRelaysThePresentedCertificate`); a request cannot renew another certificate.
* **Issuer binding (the analogue of issue #99 F1 for enrollment).** In the same transaction as the insert the issuer checks everything above. Refusal codes:
  `certificate_not_found` (unknown serial and another agent's serial look the same: no serial oracle), `certificate_revoked`, `certificate_expired`,
  `identity_revoked`, `host_not_eligible` (retired; a **suspended** host may renew, because a suspension is not a revocation and resume must find a working identity),
  `env_not_allowed`, `renewal_key_mismatch`, `renewal_too_early`, `renewal_not_extending`, `op_not_allowed` (wrong peer uid or wrong operation for it), `invalid_csr`, `key_type_not_allowed`.
  `renewal_not_extending` (review L1): the successor would not end strictly after the predecessor (the CA expires within the validity, so the predecessor was already clamped to the CA's end, or `-validity`
  was lowered). The issuer refuses it **before signing**; the agent treats it like `renewal_too_early` and looks again at the normal check interval instead of retrying every minute. The database guard's
  rejection of a predecessor (revoked in a race, expired, not later) is reported as a neutral `internal_error`, never as `certificate_revoked`. The code is a string in the issuer wire protocol and in `RenewReply.code` (no enum, no proto number change).
  A repeat for a certificate that was already renewed returns the same successor (a lost reply costs nothing; the chain does not branch); a revoked successor is not
  handed out again.
* **Peers.** `sakuraops-issuer serve -renew-uid G` (a subset of `-allowed-uid`, disjoint from `-direct-uid`). A renewal peer may only `renew` (`info` is refused too); every other allowed uid
  (the enrollment process, the lab helper) is refused `renew` with `op_not_allowed`. Renewal is off unless `-renew-uid` is given. The gateway reaches the issuer with
  `-issuer-socket PATH`; without it `AgentHub.Renew` is `Unimplemented`. Nothing about the gateway's database role changes (`TestRoleGrantMatrix` is exact).
* **Deployment (not enabled by default anywhere).** Renewal needs the gateway's uid in the issuer's `-renew-uid` and the issuer's socket reachable from the gateway (`-issuer-socket`). The
  `scripts/lab.sh` stack runs every process as one uid (the enrollment path and the renewal peer would be the same uid, which the issuer forbids by design), so it does **not** enable renewal:
  its gateway answers `Unimplemented` and agents log `renewal_unsupported` at their normal interval (a lab.sh host is re-enrolled, or its certificate validity raised with the issuer's `-validity`).
  The **Compose lab (#105) enables it**: gateway uid 10005 is the issuer's `-renew-uid` (and in `-allowed-uid`), shares the socket group, mounts the socket read-only; asserted in CI by `scripts/lab-compose-check.sh`. Nothing here is production. Renewal over real processes is proven by
  `TestLabAgentRenewsItsCertificateOverTheGatewayAndRevocationDisconnects`, which serves the issuer on a second socket whose only peer is the renewal peer.
* **Database (00029).** `agent_certificates.renewed_from_issuer_key_id/serial` (set at insert, immutable, self-referencing FK); a unique index makes a certificate renewable
  once; the former `UNIQUE (key_fingerprint)` becomes a partial unique index **`WHERE renewed_from_serial IS NULL`** under the same name, so *issuing* one key twice is still
  refused (`key_reused`), also after renewals exist. The guard trigger (SECURITY DEFINER, any role) forces a renewal row to be the direct successor of an **unrevoked**
  certificate of the **same agent, host and key**, takes the predecessor row `FOR SHARE` (a concurrent revoke either wins and the insert is refused, or waits), and allows a
  renewal (never a first issuance) on a suspended host. The trigger also demands that the predecessor is **unexpired** and that the renewal **ends later** than it (review F5); the half-life rule is deliberately the issuer's policy (`renewal_too_early`), not a trigger. Lock order stays host, identity, certificate. No new grant for any role.
* **Cached verdicts.** The gateway's revocation checker has an optional cache (`CacheTTL`, at most 30 s, production default 0). A cache hit returns the whole verdict, host state included, so it can be up to `CacheTTL` old; the stream recheck adds its own interval.
* **Rate and size.** Per-agent minimum gap of 5 s between renewal calls that reach the issuer, at most 8 calls to the issuer in flight, CSR at most 8 KiB. The agent asks at
  two thirds of the certificate's life (check every 10 minutes, jitter, 1 min back-off doubling to the check interval); the issuer refuses before one half, so renewal is not a loop.
* **Failure modes.** Gateway or issuer down: the agent keeps its certificate and retries; if it expires it cannot connect and the operator re-enrols (the gateway refuses an
  expired certificate; there is no grace). A certificate the agent refuses locally (wrong host, wrong key, earlier end) is not installed and the old file stays.
  The new certificate is used from the next connection; the live stream is not interrupted.
* **Limits (honest).** Validity is the issuer's `-validity` (default 7 days, at most 30); there is no maximum age of an identity: a key that keeps renewing stays valid until
  the identity is revoked or the host retired. A compromised **gateway** can ask the issuer to renew a certificate it can read from the registry, but only for **the
  certificate's own key** (it cannot sign a CSR) and only once per certificate; the result is a certificate the gateway cannot use. A thief of the agent's key and certificate
  can renew exactly as the agent can until the operator revokes the identity. The CA remains lab-only (ADR 0003 for production).

## Revoke (admin)

* **The key's certificates:** `POST /api/v1/agents/{agent_id}/certificates/{serial}/revoke {"reason"}` (and `agent cert-revoke` in skr, the **Unieważnij** button on the server card).
  Revokes **every unrevoked certificate of the agent with the same key** as the named one: ancestors **and** descendants (review F1: a renewal re-certifies the key, so revoking a renewal while its
  ancestor stays valid would leave a key thief with access). One statement under the host and identity locks, so a concurrent renewal is either included or refused, leaves the identity active, bumps the host's `policy_rev`, audits `agent.cert_revoke` (agent, host, serial, reason, count). 404 for an unknown agent, a hidden
  host or a serial the agent does not have; 409 `already_revoked` (revoked identity, or nothing left to revoke).
* **No recovery in place (review L2).** All certificates of an agent share one key, so a certificate revoke removes the agent's only credential: the identity stays `active`, but the issuer
  will not certify that key again (`key_reused`; `issue` needs an approved, not-yet-issued enrollment) and a new invite is refused while the identity is active (`identity_exists`).
  Recovery is **de-enrol (`agent revoke`, Wyrejestruj agenta), then reinstall and enrol again** with a new invite and a new key. The dialog (`AgentRevokeDialog`), the `agent cert-revoke`
  confirmation and the OpenAPI description say this; the server semantics are unchanged.
* **The identity:** `POST /api/v1/agents/{agent_id}/revoke` (existing, #87): identity terminal, all certificates revoked, `policy_rev` bumped, `agent.revoke`. For a compromised key.
* Both need `enrollment.manage` globally, a fresh password confirmation, session only (no token), CSRF; the server authorises, the UI only hints.
* **Effect on a live agent:** the gateway rechecks every open stream every `-recheck-interval` (default 5 s, at most 30 s; no cache) and closes it with
  `certificate_revoked` or `identity_revoked`; the handshake refuses the certificate from then on. Measured in the lab with the real binaries:
  `TestLabAgentRenewsItsCertificateOverTheGatewayAndRevocationDisconnects` (stream closed 0.94 s after the revoke with a 1 s recheck) and the existing #87 test.

## Suspend, resume, de-enrol, retire

| Action | Existing mechanism (reused, no new state) | Effect |
| --- | --- | --- |
| Suspend (`POST /hosts/{id}/suspend`) | host state `suspended`, `policy_rev` bump | No plan, no run: plans are refused (422 `host_not_active`) and a queued run is blocked by the worker before anything is signed; the gateway offers **nothing** to a suspended host (cancels are still delivered). The offer itself reads the host state **under a row lock** in the same transaction (migration 00030, `gateway_host_state_for_offer`, `FOR SHARE`), so a command that is `ready` is not offered even in the window before the stream's next recheck (`TestLabReadyCommandIsNotOfferedToAHostSuspendedBeforeTheRecheck`); work the agent has already acked or is running is **not stopped** (only a cancel stops it). The agent is **not** disconnected: a suspension is not a revocation (docs/13; reconnecting would be allowed anyway), its certificate may renew, and resume needs no re-enrolment. |
| Resume | `POST /hosts/{id}/resume` | Next plan and run are delivered over the same connection (`TestLabSuspendedHostGetsNoDeliveryAndResumeWorks`, `TestSuspendedHostGetsNoCommandAndResumeDelivers`). |
| De-enrol | `POST /agents/{agent_id}/revoke` with reason `decommissioned` (or another), `agent revoke`, **Wyrejestruj agenta** | Identity retired, every certificate revoked, live stream closed in the recheck window, an invite that is still open (`approved`) is closed by the database cascade (`identity_revoked`); the invite of an *activated* enrolment is history (`active`) and not open. The host stays registered (`pending`/`active`/`suspended`). |
| Retire (`POST /hosts/{id}/retire`) | existing | Terminal for the host: identity and certificates revoked, open invites closed. A retired host cannot be re-enrolled (its alias stays taken); use de-enrol when the machine is to come back. |

## Reinstall

A de-enrolled host is enrolled again like a new one: `POST /enrollments` (a **new invite**), `sakuraops-agent enroll` (a **new key**), fingerprint approval; the approval creates a **new
identity** (new agent id) and the issuer certifies the new key. Nothing of the old identity is reused: the old identity stays `revoked`, its certificates stay revoked (the registry
refuses them for the old agent and for the new one), the old token is dead, and the old key cannot be claimed again (unique per key). History shows both identities, newest first
(`TestDeEnrolThenReinstallGetsANewIdentityAndKeepsTheOldCertificatesRefused`).

## Local uninstall (coordination with NEXT-025)

The agent package uninstall (NEXT-024) leaves the state directory (key, journal, certificate) on purpose; the enroll script and its uninstall are NEXT-025 (branch
`next/025-enroll-script`) and are not touched here. **Order for a decommissioned server:** (1) de-enrol in the hub (**Wyrejestruj agenta** or `agent revoke`): access is revoked centrally
at once and the live stream closes within the recheck window; (2) uninstall the package on the host; (3) remove the state directory deliberately (it holds the private key). If the host is
unreachable, step 1 alone is the state "central access revoked, local removal unconfirmed" (docs/05); the key on the machine is then useless to anyone (the registry refuses its
certificates). This matches [enroll-script.md](enroll-script.md): `sakuraops-enroll.sh --uninstall` keeps the state and reminds the operator that the host is still enrolled centrally and must be de-enrolled in the panel; `--uninstall --purge` additionally deletes the key. Doing the hub step first is the recommended order, and the reminder covers the reverse. Uninstalling first leaves a working identity on a machine nobody manages: do not.

## UI and skr

* Server card: the **Agent** section reads `GET /hosts/{id}/agent` (loading, error, stale, forbidden through the shared resource notice; "Agent: niezarejestrowany" when none; the history of
  retired identities), shows the connection status, the certificates (serial, expiry, valid/expired/revoked, never bytes) and, with `enrollment.manage`, the two actions in dialogs
  with a reason list; de-enrol also asks for the alias. A refusal (403, reauth, 409) is shown as the server's answer.
* skr: `agent revoke <agent-id> [--reason R]`, `agent cert-revoke <agent-id> <serial> [--reason R]`; both ask for a confirmation and send nothing on "no".
* Contract changes are additive: OpenAPI `revokeAgentCertificate`, protobuf `Renew`/`RenewRequest`/`RenewReply`; generated code, TypeScript schema and drift checks are updated.

## Tests

Unit: issuer `Renew` (happy path, idempotence, every refusal, enrollment/direct/renewal uids, no loop; mutation checks: dropping the agent binding, the revoked check or the key check
fails a test), wire, gateway `Renew` (relays the presented identity, unimplemented, revoked/unknown/expired/foreign CA, registry down, validation, rate limit, issuer refusal and
outage codes), suspended host delivery, agent transport (due at two thirds, refusals carry their code, local verification has the last word), `InstallRenewed` refusals leave the old file,
`secretfile.Replace`, boundary (the gateway links the wire client and no issuer code). Integration (real PostgreSQL): renewal on the real database, database guards for every forged
renewal row, revoke one certificate (guards, chain, audit, policy bump, final), de-enrol then reinstall, `TestRoleGrantMatrix` unchanged. Lab (real processes): a real agent renews over
a real gateway through the issuer service, restarts with the new certificate, the revoke closes the stream; a suspended host gets no delivery and resume works. **NOT RUN:** physical
distribution VMs (NEXT-028).
