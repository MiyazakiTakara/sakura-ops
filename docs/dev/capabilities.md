# Agent capabilities: what an agent reports, what planning does with it (issue #97)

Migration `00023_agent_capabilities.sql`; code in `internal/gateway/server/capabilities.go` (validation), `internal/gateway/sqlstore`
(the write, inside `Open`), `internal/plans` (`CheckTarget`, `ActionRefsOf`), `internal/store/plans.go` (the read). Part of the NEXT-022
follow-ups; `agent.ping@2` is a separate owner decision and is not touched here.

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
so the agent remains the authority at execution time.

### The agent reports at most 127 entries

The agent puts two wire entries per action (`action/...` and `adapter/...`) and stops at 127 (`internal/agent/transport/client.go`, `maxCaps-1`),
so it can report about 63 actions. Beyond that the set the hub stores is partial and an action cut off is refused as `capability_missing`,
which fails closed. The agent has far fewer actions today.

### What is deliberately not done here

- **No recheck reason.** A plan made while the set contained the action is not marked stale if a later Hello drops it; the signer and the
  agent refuse as before. Adding a recheck reason would change the `PlanReason` vocabulary and the signer's checks and is a separate
  decision (listed as an open question on the PR).
- **No expiry of the set.** A set stays valid until the next Hello. The agent's liveness is the existing connection state, not this
  feature. `capabilities_reported_at` is stored so a later freshness rule is possible without a migration.
- Adapters are not stored (nothing consumes them yet; `plan_targets.adapter` stays NULL).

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
