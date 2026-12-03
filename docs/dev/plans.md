# Plans: immutable, frozen targets, expiry and recheck (NEXT-015a)

Migration `00010_plans.sql`; code in `internal/plans` (document, rules, recheck, service), `internal/store/plans.go` (transactions),
`internal/httpserver/plans.go` (routes), `task.Compiler.BindInputs` (input binding). Design: docs/14-workflow-engine.md ("Plan"),
docs/21-profiles.md (plan pins), docs/15-permissions.md, docs/22-data-model.md, API in `api/openapi/sakuraops.v1.yaml` (tag `plans`).

A plan is a frozen intent. **Nothing here runs anything**: no commands, no runs, no approvals (the signer is NEXT-015b/015c, docs/dev/signing.md; dispatch is P07, post-MVP for D1+).

## What exists

- **Create** `POST /api/v1/plans`: explicit `host_ids` (no group selector yet; an unknown field such as `group_id` is a 400, never silently
  ignored), a published task version, inputs, optional `ttl_seconds` (60-86400, default 900). One transaction: advisory RBAC lock,
  recheck of the actor (revision, enabled, live session), share-lock of the task row and the target hosts (in id order), the actor's
  decisions on every target, the ready-plan cap, per-host rules, snapshot, digest, insert, audit `plan.create`.
- **Read** `GET /plans` (own plans), `GET /plans/{id}`, **dry-run recheck** `GET /plans/{id}/check`, **cancel** `POST /plans/{id}/cancel`.
  Permissions and visibility: docs/15-permissions.md. Session only; every plan route refuses tokens (`token_not_allowed`).
- **Immutable.** The application role may insert plans and targets and may only update `status`, `cancelled_by`, `cancelled_at` of a plan;
  triggers refuse everything but `ready -> cancelled` (with who and when) for every role, refuse DELETE and TRUNCATE, and cross-check
  every insert against the plan document (digest, columns, risk, task digest, 1-100 distinct targets sorted by host id; a deferred
  trigger ties the `plan_targets` rows to the document at commit). Expiry is `expires_at`; status `expired` is derived on read.
- **Verified on every read.** The stored bytes are checked against the digest, re-built from their parsed content (the canonical form is
  part of the contract), and compared with the columns and target rows. A mismatch is 503 `integrity_error`; nothing is served. The
  check endpoint reports it as `plan_integrity_failed`.

## Rules of creation (in this order)

1. Shape: slug and version, `ttl_seconds` 60-86400 (422 `invalid_ttl`), 1-100 distinct canonical UUIDs (422 `no_targets`,
   `too_many_targets`, `duplicate_target`, `invalid_target`).
2. Task version exists (404 `task_not_found`), is not retired (409 `task_retired`), its stored bytes match its digest.
3. Risk is D0 (422 `risk_not_allowed`; also a CHECK on `plans.risk`). Every action has an accepted adapter (422 `action_unavailable`
   with `action`): today only `sakura.simulator.echo`.
4. Inputs bind (422 `invalid_inputs` with `issues`, paths `/inputs/<name>`): see docs/14.
5. In the transaction: every target exists and is readable by the actor (else 404 for the whole request, nothing says which host);
   `run.plan` on every readable target (else 403); fewer than 50 ready plans (409 `plan_limit`).
6. Per host, after authorization (so a host is named only to someone who may see it): state `active` (422 `host_not_active`);
   a task with a simulator action only with the hub switch on (`-simulator=lab`; default off: 423 `simulator_disabled`, docs/dev/simulator.md) and then only on a `lab` host (422 `simulator_lab_only`); a task with a real action needs a profile
   that pins exactly this task version (422 `host_without_profile`, `task_not_in_profile`); then the host's agent must support every
   `action@version` of the task as it reported in its latest Hello (424 `capability_missing` when it reported a set without the
   action, 424 `capability_unknown` when it never reported one; both carry `host_id` and `action` as `<id>@<version>`). Simulator
   actions are excused from `capability_unknown` only, and only on a `lab` host. docs/dev/capabilities.md. The same rule
   (`plans.CheckCapabilities`) is applied again at run start (424, same body), by the worker before each command is signed
   and by the gateway before each command is offered (issue #106, "Execution time" in that document). It is **not** a
   `PlanReason`: the plan recheck (`GET /plans/{id}/check`, 409 `plan_stale`) and its enum are unchanged; a capability that
   went away after planning shows up as the typed 424 at run start and as the `reason` of a blocked or failed step.

**Only `active` hosts can be planned against.** No host is active yet in the product (enrollment is a later gate, NEXT-016+), so the
tests simulate enrollment by setting `hosts.state = 'active'` as the owner role (`activeHost` in `test/integration/plans_test.go`).

**Test seam.** `plans.Config.Availability` replaces `task.Availability` (default). It is a constructor argument, not a flag or setting.
Integration tests use it to make `linux.facts` runnable and so exercise the profile-membership branch, and to simulate a later release
that no longer accepts the simulator (`action_unavailable` on recheck).

## The plan document and its digest

The digest is `sha256:` + hex of the **canonical bytes** (RFC 8785, `task.Canonicalize`, the one canonicalisation of the hub) of
this document; the bytes are stored in `plans.canonical` next to `plans.digest`, so any holder can re-verify them. Targets are sorted by
host id (byte order). Timestamps are UTC with whole seconds. The bound inputs are covered through `inputs_digest` (digest of the canonical
bound-inputs object stored in `plans.inputs`).

Example (fictional ids; this is the golden fixture of `TestPlanDocumentGolden`, shown with whitespace added):

```json
{
  "apiVersion": "sakuraops/v1",
  "kind": "Plan",
  "id": "11111111-1111-4111-8111-111111111111",
  "created_by": "22222222-2222-4222-8222-222222222222",
  "created_at": "2026-03-04T05:06:07Z",
  "expires_at": "2026-03-04T05:21:07Z",
  "risk": "D0",
  "task": {"id": "echo-lab", "version": 1, "digest": "sha256:aaaa...aaaa"},
  "inputs_digest": "sha256:bbbb...bbbb",
  "targets": [
    {"host_id": "00000000-0000-4000-8000-000000000001", "env": "lab", "state": "active", "policy_rev": 1,
     "profile": {"version_id": "44444444-4444-4444-8444-444444444444", "digest": "sha256:dddd...dddd"},
     "membership_digest": "sha256:eeee...eeee", "adapter": null},
    {"host_id": "33333333-3333-4333-8333-333333333333", "env": "lab", "state": "active", "policy_rev": 2,
     "profile": null, "membership_digest": "sha256:cccc...cccc", "adapter": null}
  ]
}
```

(The real canonical form has keys sorted by UTF-16 code units and no whitespace; the golden test holds the exact bytes.)

- `membership_digest`: sha256 of the canonical list `[{"group_id", "revision"}, ...]` of the host's groups sorted by group id (the empty
  list for a host in no group). Any membership change bumps a group revision.
- `adapter` is `null` until the host reports facts and capabilities (NEXT-018); it is already part of the document so the field exists in
  every digest from now on. `profile` is `null` for a host that had no profile.
- Each target is a snapshot of `hosts` (env, state, `policy_rev`) and of the pinned profile version (id and digest) at planning time.

### Binding commands to the plan (for NEXT-015b)

A command for host H, step S of plan P should carry `plan_digest` (P's digest) and `host_id`: together they bind it to this exact task
digest, bound inputs, snapshot of H and expiry, and the signer can re-run the recheck below in the transaction that signs. The signed
payload needs a domain prefix of its own (never sign the plan bytes as they are); implemented in NEXT-015b, see docs/dev/signing.md. Because `kind` is `Plan` and the apiVersion is part of
the bytes, a plan digest cannot be confused with a task or profile digest. Adding a field later changes digests of new plans only; stored
plans verify against their own stored bytes.

## Recheck: reasons

`GET /plans/{id}/check` (and the same function inside a later transaction, `Store.recheckPlan` with `lock = true`: hosts share-locked)
compares the frozen plan with the live state in one repeatable-read snapshot and lists **every** reason that applies. `ok` is true only when
there is none. `reason` is the first in the priority order below.

| Reason | Level | Triggered by |
| --- | --- | --- |
| `plan_integrity_failed` | plan | stored bytes, digest, inputs digest, columns or target rows do not agree |
| `cancelled` | plan | `status = cancelled` |
| `expired` | plan | `now >= expires_at` (the injectable clock) |
| `task_retired` | plan | the task was retired |
| `task_digest_mismatch` | plan | the stored task version digest is not the plan's, or its bytes do not match its digest |
| `action_unavailable` | plan | an action of the task no longer has an accepted adapter |
| `actor_lost_permission` | target | the plan **creator** is disabled, or no longer has `host.read` or `run.plan` on the host (grants are read now, with deny precedence), or the host is gone |
| `host_state_changed` | target | state is not the snapshot (suspended, retired, ...) |
| `host_policy_changed` | target | environment changed, or `policy_rev` moved without a more specific explanation (e.g. suspend then resume) |
| `profile_changed` | target | the pinned profile version changed or was removed |
| `membership_changed` | target | the digest of the host's groups and their revisions changed |

A change that bumps `policy_rev` and is explained by a specific reason (state, profile, membership) does not add `host_policy_changed`.
Changes of host alias, description or tags do not touch the plan (they bump `metadata_rev` only).

## Limits

Targets 100 per plan; ready (not cancelled, not expired) plans 50 per user, counted under the RBAC lock (race-tested); TTL 1 minute to
24 hours; bound inputs 16 KiB canonical, string 1024 characters, list 64 items; request body 160 KiB.

## Migration, rollback, recovery

Forward-only. Rollback is restore from backup (docs/dev/database.md). The migration only adds tables, triggers, grants and widens the
audit CHECK; the upgrade test applies 00010 on a database migrated to 9 and checks the audit vocabulary. Plans hold no secrets (inputs are
checked by the secret heuristics and are never written to the audit log). Nothing is deleted: a cancelled or expired plan stays for audit.

## Deferred (not implemented, not promised)

Run results, delivery and cancel (NEXT-018b; run creation exists since NEXT-018a and calls the same recheck with host locks in its transaction, docs/dev/runs.md); approvals and D1/Z1/Z2 plans (post-MVP, need an owner decision); group targets (selector expanded and frozen at creation,
the actor must see every expanded host); token access to plans; adapter selection from host facts (NEXT-018); listing other users' plans
for administrators (own plans only for now); a plans UI.
