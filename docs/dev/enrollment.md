# Enrollment: invite, claim, approval, certificate (NEXT-023)

Code: `internal/enrollment` (use cases, rate limiter), `internal/store/enrollment*.go` and `db/queries/enrollment.sql`, migration
`db/migrations/00021_enrollment.sql`, `internal/httpserver/enrollments.go` (the administrator API), `internal/enrollhttp` + `cmd/sakuraops-enroll` (the agent-facing
listener), `internal/agentident/enroll.go` (CSR check, fingerprint, proof-of-possession message: shared by hub, agent and tests),
`internal/agent/enroll` + `internal/agent/enrolltoken` + `cmd/sakuraops-agent/enroll.go` (the agent side), `frontend/src/lib/skr/enrollCommands.ts`.
Spec: docs/05-enrollment.md, contract: `api/openapi/sakuraops.v1.yaml` (tags `enrollments`, `enroll-agent`), threats: docs/20.

**What exists:** the complete server side and the agent CLI of enrollment, tested end to end with a real agent process in the lab.
**The panel wizard exists since NEXT-026**: [add-server-wizard.md](add-server-wizard.md) (stages, the generated host command, the verify-release section, `GET /api/v1/enrollment-config`, skr parity).
**What does not:** `prepared/connecting/connection_failed/cleanup_required`
states, certificate renewal, production use. The agent's trust material for signed commands and the gateway address come from a pre-provisioned
configuration file (the installer's job), not from the controller. **The installer exists since NEXT-025**: `deployment/enroll/sakuraops-enroll.sh`, docs/dev/enroll-script.md (lab only; a real-VM run is NOT RUN). It also works around one gap of this design: `sakuraops-agent enroll` rewrites its configuration with a temp file and a rename, which the service account cannot do in `/etc/sakuraops` (root:sakuraops-agent 0750), so the script runs the agent on a private copy in the state directory and installs the result.

## Flow

```
administrator (session, enrollment.manage, password confirmed)      hub, browser listener            sakuraops-enroll (HTTPS)        host (agent CLI)
 POST /api/v1/enrollments {host_id, ttl_seconds}  ------------->  invite + SHA-256(token), audit
 <-- token (once)  -- delivered to the host by a 0600 file --------------------------------------------------------------------------------> token file
                                                                                                           <--- sakuraops-agent enroll ----  key generated HERE
                                                                                                  POST .../claim  Authorization: Bearer enr_...
                                                                                                  CSR checked, token consumed atomically,
                                                                                                  attempt + credential (att_..., 30 min)  --->  prints the fingerprint on ITS console
 reads the fingerprint on the host's console (independent channel)                                                                          polls status (backoff 2 s ... 15 s)
 POST .../approve {fingerprint}  --->  constant-time compare with the claimed key; identity created; state approved
                                                                                                  status -> approved + challenge (nonce, 2 min)
                                                                                                  POST .../certificate {nonce, signature}  <---  signs with the key
                                                                                                  proof checked, state re-checked under the row lock
                                                                                                  issuer socket: certificate for the identity's agent_id  --->  cert, CA; config written
 (first mTLS stream accepted by the gateway: the database trigger marks the enrollment active and the host active)       sakuraops-agent run
```

### States

`issued -> claimed -> pending_verification -> approved -> active`, side states `expired`, `revoked`, `rejected`. `claimed` is the instant the token is
consumed inside the claim transaction (the same transaction moves it on to `pending_verification`). `expired` is also derived on read: an open
enrollment past its deadline is reported expired before anything has recorded it, and recorded lazily by the next operation on the host. Deadlines:
the invite until the claim (15 min default, 1 min to 1 h), then the attempt credential (30 min from the claim) for approval and the certificate fetch.
An approved enrollment whose certificate was already issued does not expire; it waits for the first connection or a revoke.

**Which clock.** The trigger decides every deadline with the database's `clock_timestamp()`, never with a timestamp the writer supplies (`claimed_at`, `approved_at`, `closed_at` are the writer's account and are checked for order only). A writer that back-dates a column cannot revive an expired invite or approve an expired attempt, and one that forward-dates cannot expire a live one (`TestEnrollmentDeadlinesAreTheDatabasesClockNotTheCallers`, under the hub's own role). Tests that need time to pass age the stored rows (superuser, replica role); the database clock cannot be moved.

The database enforces the machine with the trigger `enrollment_invites_guard` for EVERY role, a superuser included: only the legal transitions, the
precondition of each (a stored attempt for `pending_verification`; an unexpired attempt and an active identity of the same host for `approved`; an accepted
connection of the agent, `agent_connections.epoch >= 1`, for `active`; a passed deadline for `expired`; three mismatches for `rejected`), immutable binding
(host, token hash, expiry), set-once steps, no DELETE/TRUNCATE. `enrollment_attempts_guard` binds an attempt to the invite claimed in the same step, to its
key and credential (immutable), allows one challenge at a time and records the issued certificate once. At most one OPEN invite per host (partial unique index).

## The secrets

| Secret | Form | Where | Lifetime |
| --- | --- | --- | --- |
| invite token | `enr_` + 256 random bits (base64url) | shown once in the create answer; the database holds SHA-256 only | 15 min default, 1 h max, one use |
| attempt credential | `att_` + 256 random bits | shown once in the claim answer; the database holds SHA-256 only | 30 min, bound to the claimed key |
| challenge (nonce) | 256 random bits | SHA-256 stored on the attempt, one outstanding | 2 min, one use |

All three have more entropy than any password, so a plain hash is the right storage; they are looked up by an id that is not secret (invite id, attempt id)
and compared in constant time, so there is no hash-lookup timing oracle. They travel only in the `Authorization` header (a query string is refused, never read), never in a
log, an audit row, an error, argv or the environment (tests scan the audit table and the hub log; `TestNoSecretShapedValueIsLogged` covers the code).

## The fingerprint and the independent channel

The fingerprint is `sha256:` + SHA-256 of the key's SubjectPublicKeyInfo, the same value the issuer records. The agent prints it as `SHA256:` and sixteen groups of four hex
digits on ITS console. The administrator types or pastes it into `approve` (case, spaces, colons, dashes tolerated; a prefix is not enough). The API never returns the
claimed key's fingerprint before the invite is approved, so approving is a comparison with a channel the controller does not control, not a copy from the same screen. The
server compares in constant time inside the approval transaction. A mismatch is audited (`enrollment.approve`, failure, `fingerprint_mismatch`, without the typed value),
counted, and the third one rejects the enrollment (a new invite is needed).

## Races and deterministic outcomes

Every writer takes locks in one order: the host row, then the identity, then the invite. `approve` and `revoke` of one invite therefore serialise on the host row:
either approve commits first (then revoke closes the invite and revokes the identity it created) or revoke commits first (then approve answers 409 `invalid_state`
and no identity exists). Expiry is re-checked under the lock in approve, the challenge consumption and the certificate record. The certificate is requested from the
issuer after the challenge is consumed; the issuer re-checks identity, host state and key reuse, and its own trigger orders issuance against a revoke
(docs/dev/issuer.md), so no certificate can exist on a revoked identity. Two concurrent claims serialise on the invite row: exactly one wins, the others see a consumed invite.
A claim that fails any check (bad CSR, key already used by another enrollment) rolls back and consumes nothing.

## Lost responses

* Claim: the agent saves `enroll-attempt.json` (0600, in its state directory) with the attempt id and credential right after the claim answer. A restart resumes with the
  credential and never needs the token again. If the answer is lost before it was saved, the invite is consumed and a new invite and key are required (the agent removes the
  unused key when a claim fails). The old token is never accepted again.
* Certificate: after the first successful fetch, a new challenge returns the same certificate (looked up by agent and key); the issuer is not asked twice.

## The enrollment process (`sakuraops-enroll`) and its database role (issue #99)

The agent-facing, unauthenticated listener is **its own process**, `cmd/sakuraops-enroll`, with its own database role, `sakuraops_enroll` (migration `00027`). The hub does not serve it any
more (the flags `-enroll-listen`, `-enroll-tls-cert-file`, `-enroll-tls-key-file` and `-issuer-socket` are gone; the hub links no `internal/enrollhttp` and no issuer client). Invites, approval,
revocation and the audit views are the administrator side and stay in the hub (browser API, `internal/enrollment`).

**Why.** Code execution in a process that listens to the internet reaches PostgreSQL with that process's role. In the hub that role (`sakuraops_app`) can read sessions, users and grants. A separate role is
useless while the listener stays in the hub process, so both moved. The enrollment process reaches the database as `sakuraops_enroll` only (it refuses to run as any other role and as root), and the
issuer only through its Unix socket, where the issuer checks the peer uid.

**What the process is.** `sakuraops-enroll serve -listen ADDR -tls-cert-file F -tls-key-file F -database-url-file F -issuer-socket PATH`: the same three routes, TLS (floor 1.2, no client certificate, no session
tickets), body, header, time, in-flight and per-source limits as before (`internal/enrollhttp`, `internal/enrollment`; the slot pin of #98 is unchanged) and nothing else: no browser API, no session, no cookie, no
static files, no administrator function, no CA key, no signing key. It links the shared `internal/store` (like the gateway and the worker) and the issuer socket **client**; `internal/boundary`
(`TestEnrollmentListenerOnlyInTheEnrollProcess`) fails when the hub links the listener or the issuer client, when another binary links the listener, or when the enrollment binary links the hub's HTTP
server or UI, signer, issuer, gateway or worker code, `os/exec` or gRPC. The route table and the separation from the browser handler are still tested
(`TestEnrollListenerRouteMatrix`, `TestEnrollmentListenersAreSeparate`, `TestNeverRedirectsAndNoSecretInTheURL`). The process answers a hub-style probe with 404: `TestEnrollProcessFullFlow`.

**Issuer peer uid.** The issuer serves only the uids on its own `-allowed-uid`. Put the enrollment process's uid there and no other uid of the hub, worker or gateway (lab Compose: uid 10008, with the socket group
10011 added to the container; `scripts/lab.sh`: the invoking user, everything in the lab runs as it). With another uid the claim still works (it needs no issuer), approval works, and the certificate
fetch answers 503 with no detail (`TestEnrollProcessIsRefusedByTheIssuerForAnotherUID`).

**Moving an existing deployment.** Re-run `db/bootstrap/roles.sql` with the new `enroll_password` (idempotent, UPGRADE STEP; `00027` refuses to run without the role), migrate, create the
`sakuraops_enroll` DSN file (0600, readable by the enrollment process only), start `sakuraops-enroll`, then restart the hub without the old flags (an old flag is an error, not a silent no-op). Agents keep
the same URL and CA pin when the new process takes over the old address and certificate; during the gap an agent's claim or fetch retries (the invite and the attempt are in the database).

### The role `sakuraops_enroll` (migration `00027`, `role_grants.golden`)

| Object | Privilege | Why (the route that needs it) |
| --- | --- | --- |
| `enrollment_invites` | SELECT (all columns); UPDATE (`state`, `claimed_at`, `pending_at`, `closed_at`, `closed_reason`, `updated_at`) | claim (`issued -> claimed -> pending_verification`), expiry of an unclaimed invite, token check and the effective state; the attempts guard reads the row type |
| `enrollment_attempts` | SELECT (all columns); INSERT (`invite_id`, `host_id`, `credential_hash`, `created_at`, `credential_expires_at`, `csr_pem`, `key_fingerprint`, `source_addr`); UPDATE (`nonce_hash`, `nonce_expires_at`, `cert_issuer_key_id`, `cert_serial`, `cert_issued_at`) | claim stores the attempt; status stores the single challenge; the certificate route records the delivery once |
| `agent_certificates` | SELECT (`agent_id`, `key_fingerprint`, `issuer_key_id`, `serial`, `not_before`, `not_after`, `cert_der`, `revoked_at`) | delivery and re-delivery of the public certificate; never a write |
| `audit_events` | INSERT (`occurred_at`, `action`, `result`, `code`, `client_addr`, `request_id`, `details`) | `enrollment.claim`, `agent.cert_issue`, `enrollment.cert_fetch`, `enrollment.expire`; no `actor_user_id`, no `target_user_id`, no read |
| schema `sakuraops`, database | USAGE, CONNECT | |

Nothing else: no `hosts`, `agent_identities`, `agent_connections`, `users`, `sessions`, `api_tokens`, `commands`, signer or issuer tables, no sequence, no function, no DDL. The design asked for read access to host and
identity state "as needed"; the routes need none (`GetAttempt` joins only the invite and the attempt, the issuer re-checks identity and host), so none is granted. Two things a column grant cannot say are enforced by
two `SECURITY INVOKER` triggers that apply to this role only: `audit_events_enroll_guard` (only the four actions above; 42501 otherwise) and `enrollment_invites_enroll_guard` (only `issued -> claimed`,
`claimed -> pending_verification` and `issued -> expired`; it cannot approve, reject, revoke or activate even though it may write `state`). Every transition still passes `enrollment_invites_guard` (00021).

**Triggers it fires.** `enrollment_invites_guard` and `enrollment_attempts_guard` (INVOKER since 00024; they read `enrollment_attempts` and `enrollment_invites` as the row type: covered by the two SELECTs; the branches
that read `agent_identities` and `agent_connections` are the approve and activate transitions, which this role cannot make) and the two guards of 00027. It never fires `enrollment_on_connection` (the one
remaining DEFINER function, on `agent_connections`) nor the host and identity cascades. No `SECURITY DEFINER` was added or restored (`TestEnrollRoleFiresNoDefinerFunction`, `TestMigration00027Text`).

**Proof.** `TestEnrollRoleHoldsExactlyWhatTheFlowNeeds` revokes each privilege above alone (about 40 of them) and shows its stage of the flow fails and changes nothing, then restores it and shows the stage works, and
checks the table is the whole catalogue of the role's table privileges. `TestEnrollRoleIsRefusedEverywhereElse` shows 42501 on every other table, on every column outside the grants, on other audit actions and on
other transitions. The whole enrollment suite (`enroll_test.go`, `enroll_web_test.go`, ...) runs the agent-facing service on the real role, and `TestEnrollProcessFullFlow` runs the real binary: invite, claim, status,
approval, challenge, certificate, activation by the gateway's stream, audit rows without an actor, no secret in its log.

**Residual risk, stated honestly (review of #117).**

* The token check is **application-side**. The role reads every `token_hash` and may run `issued -> claimed -> pending_verification`, so a compromised enrollment process can claim ANY issued invite **without its token**, with a key of its own choosing. The token does not stop a compromised process; it stops a stranger who talks to an honest one.
* What stops a wrong host from getting a certificate is the **operator's comparison of the fingerprint at approval**: the administrator reads the key fingerprint on the host's own console (never from the UI, which hides it before approval) and types it, a mismatch is refused and **three mismatches reject** the enrollment. **Never copy the fingerprint from the UI or from a message the attacker could have changed: read it from the host console only.** An approval of an unverified fingerprint is the only way a hijacked claim becomes a certificate.
* Practical effect of a compromised process: it can **hijack or deny** issued invites (claim them with its own key so the real host's claim is refused, and the operator then sees a fingerprint that is not the host's), read the enrollment tables and public certificates, flood the audit trail with the four enrollment actions (see below), spend its rate budget and refuse service. It cannot approve, activate, read users, sessions, commands or signer data, write hosts, revoke or expire anything but an unclaimed invite, or write another audit action.
* A certificate needs more than the claim: the issuer (migration 00028, docs/dev/issuer.md) certifies only the key of the approved attempt, once, for that identity. So the process cannot mint certificates for other enrolled agents or for identities nobody approved.
* **Audit rows** of the role are bound to their action (review F4): the four actions only, result `success`, code `ok`, the exact `details` key set of the action, `occurred_at` stamped by the database (the writer's time is discarded). They can still be **flooded** and carry wrong ids (a compromised process can write any number of them); retention and a volume alarm are the mitigation, not the database.
* **Resources** (review F5): `sakuraops_enroll` has `CONNECTION LIMIT 16`, a 15 s `statement_timeout` and a 30 s idle-in-transaction timeout as role defaults, and large-object creation (`lo_create`, `lo_creat`, `lo_from_bytea`) is withdrawn from PUBLIC in the bootstrapped database (nothing in SakuraOps uses large objects). Rows it may insert (attempts) are still bounded only by the invites an administrator issued (one attempt per invite).
* **Role check** (review F7): every binary that checks its database role (enrollment, worker, signer, issuer, gateway, audit prune) uses `store.CurrentUser`, which now also requires `session_user = current_user`; a login role that switched to the right role with `SET ROLE` is refused (`TestEnrollProcessRefusesASwitchedRole`).

Source address binding of the certificate re-delivery and cluster-wide limits are NOT part of this change (issue #99, #93).

## Limits and rate limits

Admission is checked in this order, all before a body is read (`ServeHTTP`): (1) the per-source request budget, (2) the per-source slot cap, (3) the listener's global slots, then (4) the per-invite
and per-attempt budgets inside the service. Per process, not cluster-wide:

| Limit | Default | Key |
| --- | --- | --- |
| requests per source | 120 / minute | IPv4 address as is; IPv6 by its **/64** (one subscriber owns a whole /64); IPv4-mapped IPv6 is the IPv4 address; zone ignored |
| in-flight requests per source | 4 | the same key; the slot is held while a body is being read, so a source that sends slow bodies runs out of ITS slots, not the listener's |
| in-flight requests, total | 64 | one process |
| claims per invite id | 20 / minute | invite id |
| status and certificate requests per attempt id | 30 / minute | attempt id |

Bodies of at most 1 KiB (status, certificate) must arrive within 3 s; the claim (16 KiB) within the server's 10 s read timeout. A limiter table holds at most 10000 keys; when it is full it
drops expired windows and then evicts the OLDEST one, so memory stays bounded and spraying random ids cannot make the table refuse real invites. The spray itself is bounded by the per-source
budget, which is checked first. Residual: anyone who knows an invite id can use up its per-invite budget and delay the legitimate agent for a minute (the token cannot be guessed: 256 bits); a
distributed flood needs a proxy or firewall (issue #93).

## The agent

```
sakuraops-agent enroll -config PATH -controller https://HOST:PORT -controller-ca FILE -invite-id ID [-token-file PATH]
                       [-gateway-address HOST:PORT -gateway-server-name NAME -gateway-ca FILE]
```

* Runs as the unprivileged agent user (root is refused). `-config` is the pre-provisioned base configuration (state dir 0700, `host_id`, pinned signer keys) without `agent_id` or
  `cert_file`; an already enrolled configuration is refused (exit 3).
* The token comes from `-token-file` (a regular file, not a symlink, owned by the user, mode 0600 or stricter, one `enr_...` line) or from a terminal prompt without echo; never from
  argv or the environment. A non-terminal stdin is refused.
* TLS is pinned to `-controller-ca`: the system roots are not used, there is no insecure option, no proxy from the environment, and a redirect is an error (the credential is never sent elsewhere).
* The key is generated here (P-256, 0600, never overwritten) and never leaves; the claim carries the request only. After approval the agent signs the challenge, fetches the certificate and checks
  it before writing anything: pinned CA profile, chain, the ids against its configuration, the key. Then `agent.crt` (0644) and `agent-ca.crt` in the state directory and the configuration
  (atomic rename, 0600) are written; start the service with `sakuraops-agent run`.
* Exit codes: 0 enrolled, 2 usage, 3 configuration or already enrolled, 4 TLS or controller error, 6 the invite was refused, expired, revoked, rejected or used.
* No `os/exec` anywhere; the agent's network clients are `internal/agent/transport` and this client only (`TestAgentLinksNoHubCode`).

## skr

`enrollment add-host <alias> [--env lab|prod]`, `enrollment create <host-id> [--ttl SEC]`, `enrollment command <id>` (the host command lines, NEXT-026), `enrollment release` (verify-release instructions), `enrollment list`, `enrollment show <id>`, `enrollment revoke <id> [--reason R]`, `enrollment approve <id> <fingerprint>`. They call the same REST
endpoints. `create` prints the token once with a Polish warning; `approve` and `revoke` ask for a confirmation; `approve` is kept out of the history. The terminal cannot confirm a password:
on `reauth_required` it says so and changes nothing.

## Audit

`enrollment.create`, `enrollment.claim` (no actor; client address), `enrollment.approve` (success or failure with `fingerprint_mismatch`), `enrollment.reject`, `enrollment.revoke`, `enrollment.expire`,
`enrollment.activate` (written by the trigger on the gateway's connection row), `enrollment.cert_fetch` (EVERY delivery of the certificate: `delivery` is `first` or `repeat`, with the source address and the attempt id; a repeat is what a cloned host would produce), plus the existing `agent.identity_create`, `agent.cert_issue` (hub, once, at the first delivery) and `agent.revoke`. The audit API (`GET /api/v1/audit`) shows `enrollment_id`, `attempt_id`, `mismatches`, `from_state` and `delivery`; it never shows `key_fingerprint` (the claimed key's fingerprint is what the operator reads from the host console, so no read API serves it before approval, and the audit API does not serve it afterwards either).
Rows carry ids, codes and counters, never a token, credential, challenge, request or typed fingerprint. Refusals of unauthenticated callers (unknown id, wrong token) are not audited (an
anonymous caller could grow the table); they are counted by the rate limiter and the response is the same for all of them.

## Database roles (migration 00021)

Only `sakuraops_app` has grants: SELECT, INSERT and column-level UPDATE (not `activated_at`, `token_hash`, `credential_hash`, key, expiry); no DELETE. The issuer, signer, gateway and worker have none
(`TestEnrollmentRoleGrants`, `test/integration/testdata/role_grants.golden`). Trigger functions and who runs them (all with a fixed `search_path`; migration 00024, issue #99):

| Function | Security | Runs as | Needs |
|---|---|---|---|
| `enrollment_invites_guard` | INVOKER | the hub (or the migrator, inside the DEFINER connection trigger) | SELECT on attempts, identities (state, host_id), agent_connections (agent_id, host_id, epoch) |
| `enrollment_attempts_guard` | INVOKER | the hub | SELECT on invites |
| `enrollment_on_host_change` | INVOKER | the hub (the only role that may UPDATE `hosts.state`), or the migrator inside the DEFINER connection trigger | SELECT/FOR UPDATE and column UPDATE on invites, INSERT on `audit_events` |
| `enrollment_on_identity_revoked` | INVOKER | the hub (the only role that may UPDATE `agent_identities`) | the same as above |
| `enrollment_on_connection` | DEFINER (owner = migrator) | the gateway, which has no grant on invites, hosts or `audit_events` | UPDATE invites and hosts, INSERT `audit_events` |

An INVOKER cascade is refused with 42501 for an actor without those grants, instead of acting with the owner's rights
(`TestEnrollmentCascadesNeedTheActorsOwnPrivileges`, for the two cascades only). The two guards are pinned only structurally
(`prosecdef` in `TestMigration00024Upgrade` plus `role_grants.golden`): leaving one DEFINER would not fail that test, because the
cascade's own SELECT is refused first. `TestEnrollmentGatewayActivatesThroughTheDefinerTrigger` runs the real gateway role through
the DEFINER `enrollment_on_connection` into the nested INVOKER guard and host-change functions (running as the owner).
Enabling row level security on `enrollment_attempts` or `enrollment_invites` must be reviewed against the INVOKER guards: a row hidden
from the invoking role would make a guard see no row and fail open.
Forward-only; rollback is restore from backup. Merge order: migration 00021 needs 00020 (reserved for the NEXT-022 review fix) and 00019 to be applied first on a database that has them.

## Threats

| Threat | Control | Residual |
| --- | --- | --- |
| Token stolen before use | one use, 15 min, only hash stored; the CSR key is bound; the administrator compares the key fingerprint on the host's console before anything is certified | an attacker with the token AND a way to show the administrator his own fingerprint as the host's |
| Token replay or concurrent claim | atomic consume under the row lock; exactly one winner (tested with 10 concurrent claims) | none known |
| Administrator approves a key from the screen they are looking at | the API does not show the fingerprint before approval | a careless administrator who copies it from another untrusted channel |
| CSR smuggles names or a CA flag | refused (not just ignored) by `ParseEnrollCSR`; the issuer ignores them anyway | none known |
| Attempt credential theft or a cloned VM | credential bound to the key; certificate only with a fresh signed challenge; credential dead after activation, revoke or expiry | a clone with the copied KEY and a live credential can fetch the same certificate until activation; the gateway freezes a duplicate stream (docs/dev/gateway.md) |
| Revoke races approval | row locks in one order, deterministic outcomes, tests | none known |
| Token or credential in a log | never logged; scanned in tests and by the log-secret scan | a secret in a place no test scans |
| Flooding the unauthenticated listener | body, header, time, in-flight and per-source/invite/attempt limits | per-process limits; a distributed flood needs a proxy or firewall (issue #93) |
