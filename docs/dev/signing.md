# Signed commands, the signer process and the nonce journal (NEXT-015b, agent binding NEXT-015c)

Code: `internal/signing` (envelopes, **verification only**: what the hub and the agent may link), `internal/signing/signkey` (the Ed25519
signer and private key files: signer process only), `internal/signer` (policy and socket server), `internal/signer/sqlstore` (the signer's
PostgreSQL adapter, on the narrow `store.Tx` API of `internal/store/readtx.go`), `internal/signerwire` (the wire protocol and refusal codes only) and `internal/signerclient` (client, used by the worker since NEXT-018a; it imports only `signerwire`, so it links no signer logic),
`cmd/sakuraops-signer` (the process), migrations `00011_signer_journal.sql`, `00014_signer_agent_identity.sql` and `00022_hub_signer_read.sql`. Design: docs/13-agent-protocol.md ("Podpisane zlecenie"), ADR 0001/0002,
docs/20-threat-model.md. Golden fixtures: `api/fixtures/signing/`.

**Nothing here executes anything.** There is no agent yet (P06), no run (P07) and no enrollment (P08). What exists is the format, the
only component allowed to sign it, and the library the agent will use to refuse it.

## Envelope (command)

One JSON object, serialized as RFC 8785 canonical bytes (`task.Canonicalize`, the one canonicalisation of the hub). Exactly these members,
all always present, no others:

| Member | Type | Notes |
| --- | --- | --- |
| `protocol_version` | integer | `1` |
| `command_id` | uuid | idempotency key; lower-case canonical form |
| `run_id` | uuid or `null` | **NEXT-018b:** the id of the run the plan started (`runs.plan_id` is UNIQUE), read by the signer from the database (column grant `runs (id, plan_id, state)`, migration 00018); never from the caller. `null` only for a plan that has no run (lab and test callers). A plan whose run is not `running` is refused `run_not_active`; a stored command is never handed out for another run (`command_id_conflict`) |
| `step_id` | string | step id of the task (`^[a-z][a-z0-9_-]{0,62}$`) |
| `agent_id` | uuid or `null` | **Always set by the signer (NEXT-015c)**: the id of the host's single ACTIVE agent identity (`agent_identities`, migration 00012), read in the same snapshot as the plan recheck; `null` is only possible in a legacy journal row. The agent requires it non-null and equal to its own id (`Options.RequireAgentID`, `ExpectAgentID`) |
| `host_id` | uuid | the target host of the plan |
| `action_id`, `action_version` | string, integer | from the immutable task version, never from the caller |
| `adapter_id`, `adapter_version` | string or `null` (both or neither) | `null` until the host reports facts (NEXT-018); the signer refuses a plan target that already names an adapter (`adapter_unsupported`) because the plan carries no adapter version |
| `params` | object | typed scalars only: string (<= 1024 runes), integer (+/-(2^53-1)), boolean, list of strings (<= 64); <= 32 params, names `^[a-z][a-z0-9_]{0,62}$`. No floats, no nested objects, no null |
| `params_digest` | string | `sha256:` + hex of the canonical `params` object; checked by the verifier |
| `plan_id`, `plan_digest` | uuid, `sha256:...` | the frozen plan (docs/dev/plans.md); binds the command to the exact task digest, bound inputs, snapshot of this host and expiry |
| `policy_revision` | integer | the target's frozen `policy_rev` from the plan |
| `issued_at`, `expires_at` | `YYYY-MM-DDTHH:MM:SSZ` | UTC, whole seconds |
| `nonce` | string | 128 random bits, 32 lower-case hex digits |
| `approval_class` | string | `D0` (the only class the MVP signs) |
| `timeout_seconds` | integer | 1..3600, from the action contract |
| `key_id` | string | `ed25519:` + first 32 hex digits of SHA-256(public key); inside the signed bytes, so an envelope names its own key |

`effect_plan_digest` and approved constraints (docs/13) come with D1 and above; they are not in v1 and a v1 verifier rejects them as unknown fields.

## Cancel envelope

Members: `protocol_version`, `command_id`, `host_id`, `agent_id` (copied from the journalled command, so a cancel names the identity the command was signed for, even if that identity was revoked since), `reason_code`
(`operator_cancel`, `plan_cancelled`, `plan_stale`, `host_suspended`, `policy_changed`; the verifier checks only the format), `issued_at`,
`expires_at`, `nonce`, `key_id`. A cancel starts nothing: it has no params, no action and no plan.

## Signed bytes, algorithm, key id

```
signature = Ed25519( domain || canonical_json )
command:  domain = "sakuraops-command-v1" 0x00
cancel:   domain = "sakuraops-cancel-v1"  0x00
```

Ed25519 from the Go standard library (`crypto/ed25519`). Protobuf is never signed: the wire message (`CommandOffer`) only carries the
envelope bytes, the signature and the key id as opaque bytes. The two domain separators make a command signature useless as a cancel
signature and vice versa, and keep either from being a signature over any other SakuraOps document (plan digests, task digests, profile
digests are all unprefixed hashes, never signed). `TestVectors` has both crossings as fixtures.

## Verification (`signing.VerifyCommand`, `signing.VerifyCancel`)

Pure functions: no clock, no state, no I/O. In this order, each failure a typed `signing.Code`:

1. size <= 64 KiB (`oversize`);
2. strict JSON (`task.DecodeStrictJSON`: UTF-8, no BOM, **no duplicate keys** `duplicate_key`, **no floats** `float_not_allowed`, one value) (`malformed`);
3. exactly the members of the envelope (`unknown_field`, `missing_field`);
4. the bytes **are** the canonical form: re-canonicalising the parsed tree must give the identical bytes (`not_canonical`);
5. `key_id` is in the pinned `TrustSet` (`unknown_key`) and the signature verifies over `domain || bytes` (`bad_signature`);
6. every field: type, format, range, `params_digest` (`params_digest_mismatch`), `approval_class == D0`, TTL `expires_at - issued_at` in (0, 300 s] (`ttl_too_long`), version (`unsupported_version`), others `invalid_field`;
7. time: `now >= issued_at - 30 s` (`not_yet_valid`) and `now < expires_at` (`expired`);
8. the verifier's own expectations (`Options`): `ExpectHostID` (`wrong_host`), `ExpectAgentID`/`RequireAgentID` (`wrong_agent`), `RequireRunID`, `RequireAdapter`.

What the **agent must additionally do in P06** (the library cannot): pin the trust set from its own configuration (never from the network,
an envelope or the hub); set `ExpectHostID`, `ExpectAgentID` + `RequireAgentID`; record the nonce and the `command_id` + envelope digest
durably *before* acknowledging (docs/13: same id and digest = stored result, same id with another digest = tamper); keep nonces at least as
long as the longest acceptance window (`MaxTTL + MaxSkew` = 330 s) and as long as docs/13 requires for results; refuse when its own clock is
not synchronised; check `action_id`/`version`/capabilities and its local policy independently; honour the cancel only for a command it knows.
`signing.ParseCommand` exists for the signer's own journal rows only and is not a verifier.

`TrustSet` holds 1 to 8 keys, which is what a rotation needs.

## The signer process

`sakuraops-signer` is a separate binary, a separate process, a separate database role (`sakuraops_signer`) and holds the only private key.
The hub (`sakuraops-server`) has no private key and no signing code path. There is no TCP listener at all.

```
sakuraops-signer keygen -out PATH                       # PKCS#8 PEM, 0600, atomic, never overwrites; prints key_id and public_key_hex only
sakuraops-signer pubkey -key PATH
sakuraops-signer serve  -key PATH -database-url-file PATH -socket PATH -allowed-uid N[,M] [-ttl 120s]
```

`serve` refuses to start (exit 3) when: the key file is not a regular file, is a symlink, is group- or world-accessible or is not owned by the
current uid; the DSN file is looser than `dsnfile` allows; the database role is not `sakuraops_signer` (the migrator or app DSN is refused); the
socket directory is world-writable, the path is a non-socket or is served by another process; `-allowed-uid` is missing (not even the signer's
own uid is implicit). The socket is created with mode `0660` (the hub's group gets access through the directory and group, or its uid is in
`-allowed-uid`). On every accepted connection the signer reads `SO_PEERCRED` and closes the connection **without a reply** when the uid is not
in the list.

**Protocol.** One request and one reply per connection; each is a 4-byte big-endian length (1..65536) plus JSON. Deadlines 10 s. Strict
request decoding; every member not listed for the operation is `invalid_request`:

| `op` | members | reply |
| --- | --- | --- |
| `sign_command` | `command_id`, `plan_id`, `host_id`, `step_id` | `{ok, envelope, signature, key_id, expires_at, replay}` (base64 bytes) |
| `sign_cancel` | `command_id`, `reason_code` | same |
| `info` | none | `{ok, key_id, public_key}` |

A refusal is `{ok:false, code, reasons?}`; codes: `invalid_request`, `plan_not_found`, `host_not_in_plan`, `step_not_found`, `plan_stale`
(with the recheck reasons of docs/dev/plans.md), `runtime_params_unsupported`, `risk_not_allowed`, `action_unsupported`, `adapter_unsupported`,
`command_id_conflict`, `step_already_signed`, `expired`, `run_not_active`, `unknown_command`, `reason_not_allowed`, `agent_not_enrolled`, `agent_changed`, `internal_error` (never a database message).

**Why it is not a signing oracle.** The caller names a command, a plan, a host and a step and nothing else: no params, action, version, time,
nonce, key id or risk can be passed (they are rejected as unknown members). The signer derives the rest itself, in one repeatable-read database
transaction under its own role:

1. load the plan and **re-verify** its digest, canonical form, columns and inputs (`plan_integrity_failed` otherwise);
2. the host must be a frozen target of the plan;
3. **recheck** (plans.Evaluate, docs/dev/plans.md): plan-level reasons and this host's reasons stop the command (`plan_stale` + reasons); a stale
   *other* host of the plan does not;
3b. **agent identity** (NEXT-015c): the host's single ACTIVE identity is read (`agent_identities (id, host_id, state)`, the only columns the signer role may read, migration 00014). None, or only revoked ones: `agent_not_enrolled`, no journal row, nothing signed. That id becomes `agent_id`, inside the signed bytes;
4. compile the stored task version, require its digest to equal the plan's, find the step;
5. a step with a `when`, or a parameter that references `{output: ...}`, is refused (`runtime_params_unsupported`) until step results exist (run creation refuses such plans up front, docs/dev/runs.md);
   parameters that are literals or `{input: ...}` take the plan's **bound** inputs;
6. the action must have an accepted adapter (`task.Availability`) and a D0 contract; risk of the plan is D0;
7. `issued_at` = now (whole seconds), `expires_at` = min(now + TTL, plan expiry) with TTL <= 300 s (default 120 s), fresh 128-bit nonce;
8. insert the journal row, then return the signature. The row is written in the same transaction that decided.

**Idempotency and one command per step.** `command_id` is the idempotency key. The same id for the same (plan, host, step) returns the stored
envelope and signature byte for byte (`replay: true`, no new nonce) while it is valid, the plan still passes the recheck **and the journalled `agent_id` is still the host's active identity** (otherwise `agent_changed`: the stored envelope is never returned for a revoked or replaced identity, and the same command id is never signed again under another identity); the same id
for a different (plan, host, step) is `command_id_conflict`; after `expires_at` it is `expired`. There is also a database UNIQUE on
`(plan_id, host_id, step_id)`: a *second* command id for the same step is `step_already_signed`, so a caller cannot mint many commands for one step
(docs/13: a new D0 attempt needs its own plan or retry policy). A lost command therefore needs a new plan. Concurrent requests are serialised by
the unique constraints; the loser retries on a fresh snapshot and sees the committed row (race-tested).

**Cancels.** `sign_cancel` works only for a `command_id` in the journal, also after the command expired (an agent may still be running it).
A cancel carries the `agent_id` of the journalled command (it is not re-resolved: a cancel for a revoked identity is still signed, the agent that no longer exists simply never receives it, and it cannot be redirected to a replacement identity). A repeat with the same reason while the previous cancel is valid returns it; otherwise a new cancel (new nonce) is signed. Several cancels per
command are allowed because a cancel starts nothing and the first one may expire undelivered.

## Journal (migration 00011)

`signer_journal`: `command_id` PK, `nonce` unique, `plan_id`, `host_id` (composite foreign key to `plan_targets`), `step_id`, `envelope` (bytea,
exact bytes), `envelope_digest`, `signature`, `key_id`, `issued_at`, `expires_at`, `created_at`; UNIQUE `(plan_id, host_id, step_id)`;
CHECK TTL <= 300 s. `signer_cancels`: `nonce` PK, `command_id` (FK), `host_id`, `reason_code`, same envelope columns. An insert trigger recomputes
the digest and cross-checks the columns against the envelope; UPDATE, DELETE and TRUNCATE are refused for every role (as in 00008).
**The journal is the signer's audit trail** (what was signed, for which plan, when, with which key); the signer writes nothing to `audit_events`
and does not record who asked, only that the peer uid was allowed. Retention is not implemented: nonces must be kept at least as long as the
longest acceptance window (330 s) and docs/13's recovery period; pruning needs its own reviewed change.

### Grants

| Role | `signer_journal`, `signer_cancels` | Reads | Writes |
| --- | --- | --- | --- |
| `sakuraops_signer` | `SELECT, INSERT` | `plans`, `plan_targets`; columns only: `task_versions(id, task_id, version, digest, canonical, risk, actions)`, `tasks(id, slug, retired_at)`, `hosts(id, env, state, policy_rev, profile_version_id)`, `host_group_members(host_id, group_id)`, `host_groups(id, revision)`, `users(id, revision, disabled)`, `user_role_grants(id, user_id, role, effect, group_id, created_at, revoked_at)` | nothing else; no `FOR UPDATE/SHARE` (needs `UPDATE`), no audit, no DDL, no temp tables, no `CREATE ROLE` |
| `sakuraops_app` (hub) | none: since 00022 (issue #91) no privilege of any kind, not even on metadata columns (no hub query reads these tables; `TestHubCannotReadTheSignerJournal`, `TestMigration00022Upgrade`). 00011 had granted a table-wide `SELECT` | unchanged | none |

The role is created by `db/bootstrap/roles.sql` (a migration cannot `CREATE ROLE`): `signer_password` / `SAKURAOPS_SIGNER_PASSWORD_FILE`, same
rules as the two existing roles. **Re-run the bootstrap (it is idempotent) before applying 00011**; the migration fails with a clear
message when the role is missing. `scripts/dev-secrets.sh` creates `signer_password` and `signer_database_url`.

## Key generation and rotation (lab procedure)

1. `sakuraops-signer keygen -out /path/signing.pem` as the user that will run the signer; record `key_id` and `public_key_hex` (public, safe to
   put in agent configuration). Back up the key file like any CA key; never commit it, never put it in a secret that the hub mounts.
2. Pin the public key in the agent (P06: configuration file with the key ids and public keys, 1 to 8 entries).
3. Rotate: generate key B; add B to the trust set of every agent while A stays; wait until all agents have it; switch the signer to B
   (`-key` of B, restart); keep A pinned for at least `MaxTTL + MaxSkew` (330 s) plus delivery time so that in-flight commands verify; remove A.
   A compromised key is removed from the trust set at once (commands signed with it stop verifying; the plan for the incident is docs/20).
4. The signer holds one key at a time. There is no online rotation and no key in the database.

## No signing code in the hub (mechanically enforced)

`TestHubLinksNoSigningCode` (`internal/boundary`, run by `make test` in the CI "Go" job) runs `go list -deps` for `cmd/sakuraops-server` and
`cmd/sakuraops-migrate` and fails if they link `internal/signer`, `internal/signer/sqlstore`, `internal/signing/signkey`,
`internal/signerclient` or `cmd/sakuraops-signer`. It also checks that the signer binary does link them (the guard is not vacuous).
`internal/signing` (verification, `TrustSet`, envelope types) is allowed: the agent and later the hub verify, they never sign.

## Residual risk and limitations

- **Signer compromise** (process or key) still allows signing arbitrary D0 commands for any ready plan; the agent's local policy, allow-list and
  profile are the second line (docs/20, unchanged). The signer limits what a *caller* can obtain, not what a compromised signer can do.
- **TOCTOU.** The recheck is a snapshot without host locks (the signer role cannot `SELECT ... FOR SHARE`). A change committed after the
  snapshot is not seen by that command. The window is bounded by the TTL (<= 300 s, default 120 s) and by the plan expiry; the agent and the
  next recheck still apply. P07 must recheck again before dispatch.
- Steps with `when` or `{output: ...}` parameters, multi-step data flow and run state: not signable until P07 (`runtime_params_unsupported`).
- The adapter fields are `null` until NEXT-018/P10. `run_id` is set for commands of runs (NEXT-018b), `agent_id` since NEXT-015c.
- **Revocation order.** Revoking an identity through the hub bumps the host's policy revision, so the plan recheck refuses first (`plan_stale`, `host_policy_changed`) for plans made before the revocation; a plan made after it reaches the identity check and gets `agent_not_enrolled` (until a new identity is created). `agent_changed` is the signer's own comparison and covers a change of identity that leaves the policy revision alone (SQL by an owner, a future code path): defence in depth, tested with SQL.
- A command lost before delivery needs a new plan (one command per step).
- No rate limit beyond the uid allow-list and 16 concurrent connections; the allow-list is the control.
- No container for the signer in the dev Compose stack yet (deferred to P06, which is the first consumer); the role and its secrets exist.
- The signer-to-gateway-to-agent chain is proven end to end with the real binaries (`TestLabEndToEndSignedCommandThroughTheGatewayToTheRealAgent`, docs/dev/gateway.md); only the dispatcher (P07) is a lab stand-in.
- The nonce journal on the signer side is for audit and uniqueness; replay protection is the **agent's** durable nonce record (implemented in NEXT-016, docs/dev/agent.md: it pins the trust set, requires `host_id` and a non-null `agent_id` equal to its configuration, journals before the ack and keeps nonces 1 h past expiry).

## Tests

`internal/signing`: fixtures (`TestFixtureIsCurrent`, `TestVectors`; regenerate with `SAKURAOPS_UPDATE_FIXTURES=1 go test ./internal/signing`),
round trip, rotation, options, key files, fuzz (`FuzzVerifyCommand`, `FuzzVerifyCancel`, in `make fuzz-short`). Integration
(`test/integration/signer_test.go`): sign and verify with the library, every stale reason, unknown plan/host/step, output refs and `when`,
idempotency, conflicts, expiry, cancel and domain separation, protocol strictness, peer uid, socket checks, concurrency, grants (both roles),
trigger checks, the real binary as its own process (key mode, wrong role, SIGTERM).

The fixture keys are derived from published labels in the test code ("test vector, never use"); no private key file is committed.
