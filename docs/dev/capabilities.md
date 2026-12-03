# Agent capabilities: what an agent reports, what planning and execution do with it (issues #97, #106)

Migration `00023_agent_capabilities.sql`; code in `internal/gateway/server/capabilities.go` (validation), `internal/gateway/sqlstore`
(the write, inside `Open`), `internal/plans` (`CheckTarget`, `ActionRefsOf`), `internal/store/plans.go` (the read). Part of the NEXT-022
follow-ups; `agent.ping@2` is a separate owner decision and is not touched here. Execution-time recheck (issue #106): migration
`00025_capability_recheck.sql`, `plans.CheckCapabilities`, `internal/store/runs.go`, `internal/worker/sqlstore`, `internal/gateway/sqlstore/commands.go`.

## The problem

The agent already refuses an action that its local allow-list does not contain (`action_not_allowed`). That is fail-closed but late: the
operator plans, approves and dispatches, and only then learns that the host cannot run the task. The agent also tells the hub what it
supports (the `capabilities` of `Hello`), and until now the hub threw that away.

## What is reported and stored

The agent lists `action/<id>@<version>` and `adapter/<id>@<version>` entries in every `Hello` (docs/13-agent-protocol.md). The gateway:

1. **Refuses an invalid Hello** (existing rule, unchanged): more than 128 capabilities, an entry that is empty, longer than 256 bytes or
   not printable ASCII (so no control characters, no space, no non-ASCII). The stream is closed with `invalid_field`, the Hello gets no
   epoch and nothing is stored.
2. **Keeps only well-formed action entries** (`server.ActionCapabilities`): `action/<id>@<version>` where `<id>` is an action id of the
   task registry (`[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+`, at most 128 characters) and `<version>` a decimal integer 1..999999999 without
   leading zeros. Adapter entries, unknown kinds and malformed or over-long action entries are **ignored**, not an error: an agent of a
   later protocol minor may report kinds this hub does not know, and an entry that is dropped grants nothing. The result is sorted and
   de-duplicated.
3. **Replaces** the stored set in the transaction that accepts the Hello (`GatewayOpenStream`, under the agent's row lock, the same
   statement that increases the epoch). A later Hello replaces the set, also with an empty one. A Hello that is refused (invalid, nonce
   reuse, duplicate stream, not authorised) changes nothing.

The set is stored in `agent_connections`, **two columns**: `action_capabilities text[]` (sorted distinct `<id>@<version>`, the `action/`
prefix is dropped) and `capabilities_reported_at timestamptz` (the database clock). `NULL` means *never reported*; an empty array means
*reported, supports nothing*; the two columns are NULL together or set together (CHECK).

### Why per identity, in `agent_connections`

`agent_connections` is already one row per agent identity (`agent_id` is its key), is already written by the gateway in exactly this
transaction, and already has the grants and the epoch fence. A host has at most one *active* identity
(`agent_identities_one_active_per_host`), so planning reads the set of the host's active identity. Keying by identity and not by host
means a replaced identity (revoked, then a new one enrolled) starts with *no* set: nothing a revoked key reported carries over to its
successor. A separate table would need its own grants and a second write to keep in step with the epoch.

### Database guarantees

- CHECK: at most 128 entries, no NULL element, every entry has the id@version syntax (checked on the joined text, so a comma inside an
  entry is refused as well), and the action id of an entry is at most 128 characters (the gateway's bound).
- An ordinary (not SECURITY DEFINER) BEFORE INSERT OR UPDATE trigger `agent_connections_caps_guard` refuses an INSERT that carries a set
  (a row starts with both columns NULL) and refuses a change of either column unless the epoch increases in the same UPDATE, i.e. the set
  can change only with an accepted Hello (for every role, the gateway included).
- Grants (see `test/integration/testdata/role_grants.golden`): the gateway gets `UPDATE (action_capabilities, capabilities_reported_at)`
  and nothing else new; the hub (`sakuraops_app`) already had table-wide `SELECT` on `agent_connections`, so it reads the columns and has
  no `UPDATE` on them (a test proves it). **No SECURITY DEFINER function was added**: the new trigger only compares `OLD` and `NEW`.

## What planning does

`POST /api/v1/plans` refuses a target in the per-host rules, after the actor was authorised on every target (so a host is named only to
someone who may see it) and after the profile rules:

| Situation | Answer |
| --- | --- |
| the agent of the host reported a set and an `action@version` of the task is not in it | 424 `capability_missing`, with `host_id` and `action` (`<id>@<version>`) |
| the host has no reported set (no active identity, an identity that never connected, a connection row from before this feature, a replacement identity that has not said Hello yet) | 424 `capability_unknown`, same fields (**fail closed**) |

**Why 424 and not 422.** The other per-host refusals are 422 with a closed `code` enum. `oasdiff` (the contract gate,
`make openapi-breaking`, fails on WARN) reports adding values to that response enum as breaking (`response-property-enum-value-added`),
and turning it into an extensible enum or a `oneOf` is flagged as well; so the contract change would not have been additive. A new
status with its own schema (`PlanCapabilityRefusedError`, `codes` `capability_missing` and `capability_unknown`, `host_id` and `action`
required) is additive and passes. 424 (Failed Dependency) fits: the request is well formed and allowed, and cannot proceed because of the
state of something it depends on, the agent. If the owner accepts a breaking-by-tool enum widening the codes can move into the 422 list in
one small change (the code, the tests and the client switch on `code`, not on the status).

The set a task needs is the set of distinct `(action, version)` pairs of its steps (`plans.ActionRefsOf`), not just the action ids.
As with the other per-host rules the whole request is refused and nothing is stored: there is never a partial plan, so a plan has no
"refused target" state. The refusal is audited as a failed `plan.create` with the code (no capability values).

**Simulator exception (documented, narrow).** The simulator actions (`sakura.simulator.*`) are a lab-only test double with no effect on
a host, and the lab and test hosts that run them have no agent identity, so `capability_unknown` does not apply to a simulator action.
A *reported* set is enforced for simulator actions too (`capability_missing`), and a real action in the same task is never excused.
Real actions have no exception.

The agent's own allow-list refusal stays: this is an additional, earlier refusal, not a replacement. A set can be out of date (the
operator edits the agent's allow-list and restarts it, which makes the agent say Hello again; until then the hub's set is the old one),
so the agent remains the final authority. The set is **rechecked at execution time** (next section).

### The agent reports at most 127 entries

The agent puts two wire entries per action (`action/...` and `adapter/...`) and stops at 127 (`internal/agent/transport/client.go`, `maxCaps-1`),
so it can report about 63 actions. Beyond that the set the hub stores is partial and an action cut off is refused as `capability_missing`,
which fails closed. The agent has far fewer actions today.

### What is deliberately not done here

- **No expiry of the set.** A set stays valid until the next Hello. The agent's liveness is the existing connection state, not this
  feature. `capabilities_reported_at` is stored so a later freshness rule is possible without a migration.
- Adapters are not stored (nothing consumes them yet; `plan_targets.adapter` stays NULL).

## Execution time: the recheck, fail closed (issue #106)

A plan made while the agent listed an action must not run after a later Hello dropped it, or after the identity was replaced. The same
rule as at plan time, **`plans.CheckCapabilities(refs, HostFacts)`** (one function, the only implementation of the semantics), is applied
at four points, always to what the host's **active** agent identity has reported **now**:

| Where | Who | What is checked | If not supported |
| --- | --- | --- | --- |
| plan creation | hub | every `action@version` of the task | 424 (above), nothing stored |
| **run start** (`POST /plans/{id}/runs`) | hub, in the creation transaction, after the plan recheck | every `action@version` of the task, every target | 424 `capability_missing` / `capability_unknown` (same typed body), nothing created, audited as a failed `run.create` with the code |
| **before each command is signed** | worker, `Prepare`: the repeatable-read transaction that also reserves the command id | the action@version of the step about to be signed, on its host | host run `blocked`, step `blocked`, both with reason `capability_missing` / `capability_unknown`; the signer is never called; later steps `cancelled` / `host_run_blocked` |
| **before each command is offered** | gateway, `MarkOffered`, in the transaction that marks it offered | the action@version in the signed envelope, against the connection row of the command's agent | a `ready` command ends `rejected` with that reason (never sent), the worker then fails the step and the host run with the same reason; an already `offered` command (the agent may hold it) is neither rejected nor offered again |

Identity: only the set of the host's **active** identity counts (`agent_identities.state = 'active'`). A replacement identity has no
connection row until it says Hello, so it is `capability_unknown`; nothing a revoked identity reported carries over (and a command that
was signed for the old identity is not offered to anyone, as its stream is gone). Through the API a revocation also bumps the host's
`policy_rev`, so the plan goes stale (`host_policy_changed`) before this check is reached; the capability rule is what decides when
the identity changed without that bump.

**Visible:** the reason is the `reason` of the step and of the host run in `GET /runs/{id}` (and the SSE `step.status` / `host.status`
events), and of the command when the gateway ended it; the run page and `skr run-status` print it in Polish
(`frontend/src/lib/runs/messages.ts`). A run start refusal is shown by the plan page with the action and "nothing was created".

**Audit.** The refusal at run start is an audit event (`run.create`, failure, code). The worker and the gateway have no INSERT grant on
`audit_events` (only the hub has it, see `role_grants.golden`) and this change does not add one: what they decide is recorded as the
durable state itself (the step's and the command's `reason`, written in the same transaction as the decision, never changed afterwards by
the guard triggers) and in a structured log line (`host run blocked: the agent does not report the action of the step`,
`command not offered: ...`, with action id and code, no secret). Counters: `worker.Stats.CapabilityBlocked`,
`server.Stats.OffersCapabilityRefused`. Refusals of an already offered command are logged and counted once per command and stream. Whether these two roles should also write audit events is tracked as a follow-up (they follow the repo rule that they hold no audit grant).

### Simulator exemption at execution time

**Since issue #105 the exemption exists only when the process runs with `-simulator=lab` (default off).** With the switch off, `CheckCapabilities` refuses every simulator action first with `simulator_disabled`, whatever the agent reported and whatever the host's environment (docs/dev/simulator.md). The text below is the rule with the switch on.

At plan time and at run start the simulator (`sakura.simulator.*`) is excused from `capability_unknown` **only**, and only when the host's
environment is `lab` (`CheckCapabilities` repeats the condition of `simulator_lab_only` from `HostFacts.Env`; an empty or other
environment gets no exemption). The worker passes the host's **live** environment. A reported set is enforced for the simulator too, and
a real action is never excused. The gateway has no grant on `hosts.env` and passes none, so **at delivery there is no exemption at all**:
this is narrower, never wider, and loses nothing in practice because a stream is open only after an accepted Hello, which always stores a
set (NULL there is a connection row of before migration 00023 on a stream that has not reconnected; the command is refused, fail closed).

### The guarantee, and the race with Hello

Epoch, stream owner and the reported set are **columns of one row** (`agent_connections`), written by the one UPDATE of an accepted Hello
(`GatewayOpenStream`, the epoch increase and the new set together; the trigger refuses a changed set without an epoch increase). The
delivery reads them in **one statement that locks the command row `FOR UPDATE` and the connection row `FOR SHARE`**
(`GatewayLockOfferContext`) and decides and marks in the same read-committed transaction. Therefore:

1. The set the check reads is exactly the set that belongs to the epoch the offer is fenced on: no mixed view of one Hello's epoch and
   another Hello's set.
2. A Hello that is in flight (its UPDATE not yet committed) holds the row lock: the delivery waits for it, then sees the new epoch and is
   **fenced** (a stream of the old epoch gets `false`, decides nothing, rejects nothing); the stream of the new epoch reads the new set.
3. While the delivery transaction is open no Hello can commit: the offer is **ordered before** that Hello. There is no window in which a
   command is marked offered on a set that a *committed* Hello had already replaced.
4. What cannot be prevented, and is not claimed: an offer that was committed before a Hello is on the wire (or in the agent) when the
   Hello arrives. Such a command is a decision of the old epoch; the agent's local allow-list (`action_not_allowed`) is the last gate, as
   before. Between **signing** and **offering** the worker's check and the gateway's check are separate transactions; the gateway's is the
   authoritative one (it is the last hub-side step before the agent), the worker's is the early, cheap one in the transaction that
   reserves the command id.

Tests: `TestGatewayCheckAndHelloAreOrderedByTheConnectionRowLock` (a Hello in flight makes the delivery wait, then fences it),
`TestGatewayNeverOffersOnASetThatAHelloHasReplaced` (Hellos flip the set while offers run; every successful offer carries an epoch whose
set contained the action; both outcomes happen thousands of times).

An already `offered` command whose capability dropped is not offered again and ends `expired` with reason `command_expired_undelivered` (the
reconciler's rule). Until then it is the oldest open command of that agent, and delivery is oldest-first with one command in flight, so it also
blocks later commands to that agent for at most its remaining validity (the signer TTL, 120 s by default plus grace).

**Rolling upgrade.** A gateway binary from before this change does not make the delivery check: while old and new gateways run side by side,
an old one offers without it (the migration is applied first, so the schema is ready). Upgrade the gateways together, or accept that the
agent's allow-list is the only gate on streams served by an old instance.

### Migration 00025 and recovery

Forward only (docs/dev/database.md). It (1) grants the **worker** `SELECT (id, host_id, state)` on `agent_identities` and
`SELECT (agent_id, host_id, action_capabilities, capabilities_reported_at)` on `agent_connections`, nothing else (no write, no epoch,
no nonce, no certificate data; `role_grants.golden` has exactly these two new lines); (2) re-issues `commands_guard()` (the 00018 text)
with one more transition, `ready -> rejected`, allowed **only** with reason `capability_missing` or `capability_unknown`. No existing
row changes. Recovery: restore from backup; the old binaries ignore the grants, and the old guard simply refuses the new transition
(the new gateway must not run against an old schema: the readiness check compares the schema version).
After the upgrade, hosts whose agent has not said Hello since migration 00023 are `capability_unknown` for real actions at every stage,
exactly as at plan time (restart or reconnect the agent).

Contract (additive only): `POST /plans/{id}/runs` gains the response `424` `RunCapabilityRefused`, whose body is the existing
`PlanCapabilityRefusedError` (so no enum is widened: `oasdiff` flags a widened response enum as breaking, which is why #102 used a typed
424 and this change reuses it). `reason` of a step, a host run and a command are free strings in the contract; the new values are
described, not enumerated.

## UI

The plan form shows the refusal as text (no plan exists to show it on): the action `<id>@<version>` and, from the host list the form
already loaded, the host alias ("Serwer: ..."), with a sentence that says whether the agent reported a set without the action
(`capability_missing`) or has not reported one (`capability_unknown`), and that nothing was created. The API client keeps `host_id`
and `action` only when they are well formed (a UUID, an action reference); anything else makes the answer a generic failure and is never
shown. (Before this change a 422 refusal that named a host was read as a generic failure because the strict envelope check rejected
`host_id`; that is fixed as a side effect.)

## Migration, rollback, recovery

Forward only (docs/dev/database.md). 00023 adds two nullable columns, two CHECKs, one trigger and one column-level grant; existing rows
read as *never reported* and are filled by the next Hello of each agent. Until then real-action plans against such hosts are refused
with `capability_unknown`: **after upgrading the hub and the gateway, each agent must say Hello once** (any reconnect or restart does it;
a long-lived stream that has not reconnected, and an agent that is offline, stay unknown, which is the fail-closed answer). Rollback is restore from backup; the columns are ignored by the old
binaries (the old gateway's `GatewayOpenStream` does not write them, the trigger only fires when they change).

## Tests

- `internal/gateway/server`: `TestActionCapabilities*` (syntax, hostile and boundary entries), `TestInvalidHello` (control characters,
  NUL, space, non-ASCII, empty, count and length), `TestHelloCapabilitiesAreStoredAndReplaced`.
- `internal/plans`: `TestCheckTarget` (missing, unknown, other version, empty set, simulator, mixed), `TestRefusalNamesTheActionAndHost`,
  `TestActionRefsOf`.
- `test/integration` (`capabilities_test.go`): `TestMigration00023Upgrade`, `TestGatewayStoresAndReplacesCapabilities`,
  `TestPlanRefusesAnActionTheAgentDoesNotSupport`, `TestPlanRefusesAnUnknownCapabilitySet`, `TestPlanSimulatorCapabilityRules`,
  `TestPlanRefusesTheWholeRequestForOneUnsupportedTarget`, `TestCapabilityRefusalIsNotAnOracle`; `TestRoleGrantMatrix` (golden).
- `frontend/src/lib/api/refusal.test.ts` (client parsing and the message).
- Execution time (#106): `internal/plans` `TestCheckCapabilitiesExecutionRules`; `internal/worker` `TestPrepareUnsupportedBlocks...`;
  `test/integration/capability_recheck_test.go` (`TestRunStart...`: dropped after planning, identity replaced, unknown, simulator;
  `TestWorker...`: dropped after run start, dropped between steps, identity replaced, simulator exemption;
  `TestGatewayOffers...`: supported, dropped, unknown, identity not active, stale epoch, already offered; the two Hello races),
  `capability_recheck_migration_test.go` (`TestMigration00025Upgrade`, the guard's narrow transition), `TestRoleGrantMatrix` (golden),
  `frontend/src/lib/runs/messages.test.ts`, `frontend/src/lib/skr/runCommands.test.ts` and the e2e test "a capability dropped after
  planning refuses the run start".
