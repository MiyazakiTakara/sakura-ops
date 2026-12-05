# Runs, the durable queue, the worker, delivery and progression (NEXT-018a, NEXT-018b part 1)

Migration `00015_runs.sql`; code in `internal/runs` (use cases), `internal/store/runs.go` (run creation, reads), `internal/httpserver/runs.go`
(routes), `internal/worker` (claim/sign logic), `internal/worker/sqlstore` (the worker's database adapter), `cmd/sakuraops-worker` (the
process), `internal/signerwire` + `internal/signerclient` (the wire and the client of the signer). Design: docs/14-workflow-engine.md
("Wykonanie"), docs/22-data-model.md ("Transactions and invariants"), docs/dev/plans.md, docs/dev/signing.md, ADR 0001/0002.
API: `api/openapi/sakuraops.v1.yaml`, tag `runs`.

**What NEXT-018a does:** queues a run of a ready plan (hub, one transaction), has a separate worker start it, claim each host with a lease
and a fence, recheck the plan for that host, ask the signer for the command of the current step and store it `ready`.
**NEXT-018b part 1** (chapter "Progression, delivery, timeout, cancel") delivers it through the gateway, ingests the result, signs the next step,
stops on failure, handles timeout, expiry, unknown and cancel. SSE, the runs UI and the skr run commands are part 2 (chapter "Live events" below). A `201` from `POST .../runs` means *queued*.

## Processes and roles

| Process | Role | Does |
| --- | --- | --- |
| `sakuraops-server` (hub) | `sakuraops_app` | creates runs (INSERT), reads them. Never signs, never calls the signer, never updates the queue |
| `sakuraops-worker` | `sakuraops_worker` | the only writer of the queue state; reads what the recheck reads (and, since migration 00025, the reported action set of the host's active agent identity: `SELECT` on four columns of `agent_connections` and three of `agent_identities`, no write); inserts `commands`; calls the signer over its Unix socket |
| `sakuraops-signer` | `sakuraops_signer` | signs (unchanged: docs/dev/signing.md) |

The worker holds no key, links no signer logic (`internal/signerwire` has only frames and codes) and no HTTP server
(`TestWorkerBoundaries`, `TestSignerClientLinksNoSignerLogic`, `TestHubLinksNoSigningCode`). It has no audit grant: the run tables are the
history of what it did.

## Data (migration 00015; 00018 in the next chapter; 00019 adds `host_facts` and the hub's read of result events: docs/dev/facts.md)

| Table | Content |
| --- | --- |
| `runs` | `plan_id` **UNIQUE** (a plan starts at most one run), `created_by`, `idempotency_key` (UNIQUE with `created_by`), `request_digest`, `state`, `created_at`, `started_at`, `finished_at` |
| `host_runs` | one per (run, target host): `state`, `reason`, `current_step`, `step_count`, `lease_owner`, `lease_until`, `fence`, `attempts`, `next_attempt_at`, times; UNIQUE (run, host); **partial UNIQUE (host_id) WHERE state = 'running'** = the per-host lock |
| `step_runs` | one per (host run, step): `state`, `reason`, `command_id` (reserved **before** the signer is called, UNIQUE); UNIQUE (host run, index) and (host run, step id) |
| `commands` | the signed envelope as returned by the signer: `command_id` PK, `step_run_id` UNIQUE, `host_run_id`, `plan_id`, `host_id`, `agent_id`, `fence`, `envelope`, `signature`, `key_id`, `envelope_digest`, `expires_at`, `status`, times |
| `command_events` | PK (command, seq), payload <= 8 KiB; written by the gateway since 00018; since 00019 the hub reads `command_id, seq, kind, payload, received_at` to return typed step results |
| `outbox` | `run.start` rows (and `command.deliver` for 018b): `state` pending/done/dead, `attempts`, `next_attempt_at`; UNIQUE (kind, ref); never deleted |

`docs/22` named a `host_locks` table; the MVP lock is the partial unique index instead (one fewer table to keep consistent, and the database
refuses a second running host run on a host **whoever** writes). A real lock table can come with groups-level locks.

### State machines (enforced by triggers for every role, including the owner)

**Run.** `queued -> running -> {succeeded | failed | partial | cancelled}`; `queued -> cancelled` (018b). Terminal states are immutable.
A terminal state other than `cancelled` must equal `sakuraops.run_aggregate(run)`; `cancelled` needs every host run finished.

| Host runs (all finished) | Run |
| --- | --- |
| every one `succeeded` | `succeeded` |
| every one `cancelled` | `cancelled` |
| at least one `succeeded` and at least one not | `partial` |
| none `succeeded` (`failed`, `blocked`, `unknown`, mixed with `cancelled`) | `failed` |
| any not finished (`queued`, `running`) | not finished |

**Host run.** `queued -> running` (claim) or `queued -> cancelled` (018b); `running -> {succeeded | failed | cancelled | unknown | blocked}`.
`blocked` = refused before any command was delivered (stale plan, no agent identity, signer refusal): no effect on the host.
`unknown` = outcome cannot be known; **it never becomes success** (explicit trigger error; terminal states are immutable, so there is no
way out of `unknown` in this stage: resolving it needs an owner decision, see open questions). The `fence` only grows, by exactly one per
claim, and a claim sets a lease and the `running` state.

**Step run.** `pending -> signing -> ready -> running (018b) -> {succeeded | failed | cancelled | unknown}`;
`pending -> {blocked | failed | cancelled | skipped}`; `signing -> {blocked | failed | cancelled}`; `ready -> {failed | cancelled | unknown}`.
A step leaves `pending` only when every earlier step is `succeeded` or `skipped` ("next step only after the previous result") and its host
run is `running`. `signing` and later need a `command_id`, which never changes.

**Command.** `ready -> {offered | expired | cancelled}`; `offered -> {acked | rejected | expired | cancelled | unknown}`;
`acked -> {running | succeeded | failed | cancelled | unknown}`; `running -> {succeeded | failed | cancelled | unknown}`. Inserted `ready` only,
by a trigger that recomputes the envelope digest and checks the columns against the envelope (command, plan, host, agent, step, key, expiry,
plan digest), the step (`signing`, same command id) and the host run (`running`, same **fence**, same plan). Only 018a's insert is used today.

## Creating a run (`POST /api/v1/plans/{plan_id}/runs`)

Session only (tokens: `token_not_allowed`). `Idempotency-Key` required (8-128 characters of `A-Za-z0-9._~:-`; else 400
`idempotency_key_invalid`). Body empty or `{}`. In **one** transaction (read committed; the target hosts are share-locked by the recheck):

1. the plan must be visible to the caller (every target readable, creator or `run.cancel.any`), else 404;
2. **replay**: the same key from the same user returns the existing run with `200` if `request_digest` (domain-prefixed hash of the plan id)
   is equal - **even if the plan is stale now** (the key names a run that exists). Another plan under the same key: 409 `idempotency_conflict`;
3. the caller must be the plan's creator (else 403) and hold `run.plan` on every target (else 403);
4. a plan starts at most one run (restrictive; a new attempt needs a new plan, as with the signer): 409 `plan_already_run`;
5. the **recheck with locks** (`recheckPlan(..., lock=true)`); any reason: 409 `plan_stale` with the `reasons`;
6. the step check: a step with `when` or an `{output: ...}` parameter: 422 `runtime_params_unsupported` with `step_id`. **Documented limitation:**
   the signer cannot sign them before step results exist, so they are refused at creation instead of being accepted and blocked later;
   6a. **capabilities** (issue #106): every `action@version` of the task must be in the set reported by the ACTIVE agent identity of every
   target (`plans.CheckCapabilities`, the rule of plan creation): else 424 `capability_missing` / `capability_unknown` with `host_id` and
   `action`, nothing created, audited as a failed `run.create` with the code (docs/dev/capabilities.md "Execution time");
7. insert the run, one host run per target, one step run per step, the `run.start` outbox row, `pg_notify('sakuraops_work')` (delivered at
   commit) and the audit row `run.create` (also written, as a failure, for `plan_stale`, `idempotency_conflict`, `plan_already_run`,
   `runtime_params_unsupported`). A deferred constraint trigger refuses a run without its host runs, step runs and outbox row.

Concurrent requests with the same key or for the same plan are serialised by the unique constraints; the loser re-reads and gets the replay
or the 409 (race-tested).

`GET /runs` (own runs whose every target the caller can still read), `GET /runs/{id}` (host runs, step runs, command id, status, key id and
expiry of the command, and since NEXT-022 the typed `result` of a step: outputs, outcome, times, the hub's own offer-to-ack measurement). **The envelope and the signature are never returned** (the hub role has no `SELECT` on those columns).

## The worker

```
sakuraops-worker run -database-url-file PATH -signer-socket PATH -instance-id ID [-concurrency 4] [-lease 30s] [-poll 2s]
```

Refuses to start (exit 3) as root, with a DSN file looser than `dsnfile` allows, with a database role other than `sakuraops_worker`, with a
relative socket path, `-lease` outside 5 s..10 m, `-concurrency` outside 1..32. SIGTERM/SIGINT: claims in progress are **released** (no attempt
counted) and the process exits 0.

**Wake-up.** `LISTEN sakuraops_work` on a dedicated connection (reconnects after errors) only shortens the wait; **polling every `-poll` is
the source of truth** (docs/10-stack.md). A lost notification costs one polling interval.

**Loop (per worker slot).**

1. *Start runs.* One transaction: `SELECT ... FROM outbox WHERE kind = 'run.start' AND state = 'pending' ... FOR UPDATE SKIP LOCKED`, lock the
   run, `queued -> running`, outbox `done`. A crash rolls it all back.
2. *Claim.* One transaction: pick one host run `FOR UPDATE SKIP LOCKED` whose run is `running` and that is either **queued on a host with no
   running host run** (the per-host lock) or **running with an expired (or released) lease while its current step is `pending` or `signing`**
   (crash recovery, retry); take it: `state = running`, `lease_owner`, `lease_until = now + lease`, **`fence = fence + 1`**. A race between two
   workers for two host runs of one host ends in the partial unique index (`23505` -> `ErrHostBusy`, the next read sees the winner).
3. *Prepare* (repeatable read; the first statement locks the row **only if** `fence` and `lease_owner` still match, else `ErrFenceLost`):
   verify the plan (digest, canonical form), run the same recheck as everywhere (`RecheckNoLock`: the worker role cannot take
   `FOR SHARE`; the window is the signer TTL and the signer rechecks again) and keep the reasons that concern this host (`plans.HostReasons`).
   Reasons: the step is not started, nothing is signed (*Refuse*, below). No reasons: **capabilities** (issue #106): the action@version of
   THIS step must be in the set the host's active agent identity has reported now (`plans.CheckCapabilities`, live host environment, same
   snapshot); if not, `PrepareUnsupported`: host run and step `blocked` with reason `capability_missing` / `capability_unknown`, the signer is
   not called, later steps `cancelled` / `host_run_blocked`. This runs for every step, so a capability dropped between step one and step two With the simulator off (`-simulator=off`, default, issue #105) a simulator step is stale at the recheck (reason `simulator_disabled`, host run `blocked`), and the store's capability rule refuses it again (`CheckCapabilities`, `simulator_disabled`); the signer is not called. docs/dev/simulator.md.
   blocks step two. Otherwise reserve `command_id` for the current step (a `uuid` persisted with the step in state `signing`; if it is
   already there, **reuse it**).
4. *Sign.* Outside any transaction: `sign_command(command_id, plan_id, host_id, step_id)` over the Unix socket (10 s). The signer derives
   everything itself, rechecks, binds the host's active agent identity and journals before answering; the same command id returns the same
   bytes (`replay`). The worker cross-checks the answer (`command_id`, plan, host, step, key, agent present, signature length): a mismatch
   fails the host run `signer_reply_invalid`. This is not signature verification (only the agent verifies, against its pinned keys).
5. *Complete* (read committed, fenced): insert the command `ready`, step `signing -> ready`, release the lease. The host run stays `running`:
   it keeps the host (the per-host lock) until 018b finishes it. A `ready` step is not picked again.
6. *Refuse*: one transaction that locks the **run row first**, then the host run (fenced); step -> `blocked`/`failed` with the reason, unstarted
   steps -> `cancelled` (`host_run_blocked`...), host run finished, **run settled** from the aggregate. Two workers finishing the last two hosts
   of a run serialise on the run row, and the second one sees the first's result, so the run is never left unsettled.

**Fencing.** Every write of the worker names `(host_run id, fence, lease_owner)`; zero rows = `ErrFenceLost` = no effect (logged, counted as
`fence_lost`). A late worker (lease expired, someone else has a higher fence) cannot store a command, move a step, retry, release or
finish; the commands trigger also refuses a command whose fence is not the host run's current one. Lease expiry is judged by the claimer's
clock against `lease_until` written by the previous claimer: workers on one PostgreSQL host share a clock; with several hosts keep NTP
within a small fraction of the lease (the fence, not the clock, is what protects the data).

### Outcomes of a signer call

| Signer answer | Host run | Step | Reason |
| --- | --- | --- | --- |
| signed (also `replay`) | stays `running` | `ready` + command `ready` | - |
| `plan_stale` (with reasons) | `blocked` | `blocked` | first reason by priority (docs/dev/plans.md) |
| `agent_not_enrolled`, `agent_changed`, `runtime_params_unsupported`, `risk_not_allowed`, `action_unsupported`, `adapter_unsupported` | `blocked` | `blocked` | the code |
| `expired` (signed in an earlier attempt, never stored, validity gone) | `failed` | `failed` | `command_expired_unstored` (it was never delivered; a lost command needs a new plan) |
| other codes (`plan_not_found`, `step_not_found`, `command_id_conflict`, `step_already_signed`, ...) | `failed` | `failed` | `signer_<code>` |
| `internal_error`, socket error, timeout | stays `running`, released, **retried** with 2^n s back-off (`next_attempt_at`) | `signing` | after `5` attempts: `failed` / `signer_unavailable` |

The recheck inside Prepare gives `blocked` with the recheck reason (`host_state_changed`, `cancelled`, `expired`, ...) **without calling the signer**.
The capability check of Prepare gives `blocked` with `capability_missing` / `capability_unknown`, also without calling the signer. After signing,
the gateway makes the same check before it offers the command; there a `ready` command ends `rejected` with that reason and the step and host run
end `failed` with it (a rejected command fails its step with the command's reason).

## Progression, delivery, timeout, cancel (NEXT-018b part 1)

Migration `00018_delivery.sql`. **A `201` still means queued; since this release a run executes** when a gateway with a connected agent
and a worker are running. SSE, the runs UI and the skr run commands are part 2. Delivery and ingestion: docs/dev/gateway.md.

### Who writes what

| State | Writer |
| --- | --- |
| `commands` ready -> offered -> acked -> running -> terminal (from the agent) | gateway (`sakuraops_gateway`), fenced by epoch |
| `commands` expired / unknown / cancelled-before-offer; stored signed cancel | worker (`sakuraops_worker`) |
| `step_runs`, `host_runs`, `runs` after a command moves | worker only (the **reconciler**): a command is the fact, the step follows |
| `run_cancels` (the request) | hub (`sakuraops_app`), append only |

The gateway has no grant on steps, host runs or runs; ResultAck therefore follows only the command and event commit. The worker
follows within one poll or one NOTIFY.

### Progression

After a step's command is `succeeded` the reconciler (one transaction under the run, host-run and command row locks) moves the step
(`ready -> running -> succeeded`) and sets `current_step + 1`; the next step stays `pending`. The existing claim loop then claims the host
run again (**fence + 1**), rechecks the plan for the host and has the signer sign the next step - so the second command does not exist before
the first has its result. Any other terminal command stops the host run:

| Command | Step | Host run | Remaining steps |
| --- | --- | --- | --- |
| `succeeded`, not last | `succeeded` | stays `running` (advance) | `pending` |
| `succeeded`, last | `succeeded` | `succeeded` | - |
| `failed` (agent code, `timed_out`, `result_invalid`, `expired_before_start`) | `failed` + reason | `failed` + reason | `cancelled` / `host_run_failed` |
| `rejected` (agent code) | `failed` + code | `failed` | `cancelled` / `host_run_failed` |
| `expired` (undelivered) | `failed` / `command_expired_undelivered` | `failed` | `cancelled` / `host_run_failed` |
| `cancelled` | `cancelled` | `cancelled` | `cancelled` / `host_run_cancelled` |
| `unknown` | `unknown` + reason | `unknown` (never success) | `cancelled` / `host_run_unknown` |

"Not run" is the existing step state `cancelled` with a `host_run_<state>` reason (no enum change). The run is settled by the existing
aggregate (`partial` when some host succeeded). `skipped` stays reserved for `when`, still refused at creation.

### Timeout, expiry, unknown (the worker, every poll)

`grace` = 30 s (the agent's clock skew). Result deadline = `started_at + timeout_seconds + 60 s` (`deadline_at`, set when the agent reports `started`).

| Command status | Condition | Command becomes | Step / host run |
| --- | --- | --- | --- |
| `ready` / `offered` | `expires_at + grace` passed | `expired` / `command_expired_undelivered` | step `failed` (**D0: undelivered is failed, not unknown**) |
| `acked` | `expires_at + grace` passed, no `started` | `unknown` / `result_missing` | `unknown` |
| `running` | `deadline_at` passed, no result | `unknown` / `result_timeout` | `unknown` |
| any terminal | a result arrives later | unchanged; the result is stored as an event | unchanged (owner decision: late results never resolve `unknown`) |

An agent that restarts after a crash itself reports `unknown` / `agent_restarted` for a command it was running (never re-run).

### Cancel (`POST /api/v1/runs/{run_id}/cancel`)

Session only; the gate needs `host.read`; the creator needs `run.cancel.own`, anyone else `run.cancel.any`, on every target (a run the caller cannot see is 404).
The hub inserts a `run_cancels` row, `NOTIFY`, and audits `run.cancel` (one row; repeats and finished runs answer `200` and write nothing; `202` = recorded now).
It does not touch the queue. The worker then:

| Situation | Result |
| --- | --- |
| host run `queued` | `cancelled` (`run_cancelled`), never signed |
| step `pending`/`signing` (nothing stored) | step and host run `cancelled` |
| command `ready` | command `cancelled`, **never offered** (the offer is fenced on `status` and on the absence of a cancel) |
| command `offered`/`acked`/`running` | `sign_cancel` -> signed CancelEnvelope stored on the command; the gateway sends `CancelRequest` (resent every 10 s while valid; renewed 20 s before it expires); nothing new is offered |
| the agent's result arrives | the final state is the agent's: `cancelled`, or its normal result when it won the race. A `succeeded` step with later steps -> host `cancelled`, later steps `cancelled`; a `succeeded` **last** step -> host `succeeded` |

New claims skip runs with a cancel request.

### Batch results, read retry and export (NEXT-034, issue #33)

`GET /api/v1/runs/{id}` already returns every host run; the UI shows counts per host state, a per-host status table and an "only failed"
filter from it (no new read endpoint). Two routes were added (session only, no token; migration `00033` adds the audit actions):

- `POST /api/v1/runs/{run_id}/retry` (needs `Idempotency-Key`; gate `run.plan` in some scope). The run must be visible as for `getRun`,
  **finished** (`409 run_not_finished`), of a **D0** task (`422 retry_not_read_only`) and have a `failed`, `unknown` or `blocked` host run
  (`409 nothing_to_retry`). The server then calls the ordinary plan creation (same task version, same bound inputs, ONLY those hosts) and the
  ordinary run creation, so `run.plan` per host, recheck, capabilities and limits are exactly those of a manual run. The original run is not
  changed. Audit `run.retry` (success with `run_id`, `new_run_id`, `plan_id`, `hosts`; refusals with the code).
- `GET /api/v1/runs/{run_id}/export?format=csv|json` (gate `host.read`, visibility of `getRun`). The server builds the file (`internal/runs/batch.go`):
  hosts by alias (never by id), control and format characters removed, 512-rune cells, output values under secret-like names or holding a
  private, loopback or link-local address replaced, CSV cells starting with `=`, `+`, `-`, `@` prefixed with `'`. Audit `run.export` (`run_id`,
  `format`, `hosts`).

Known limits: the retry creates a new plan even when the same key is replayed (the key replays only the run of that new plan; the UI uses one
key per decision and disables the button while busy); a plan whose run creation is refused after the plan was created stays `ready` until it expires.

### run_id, locks

The signer reads `run_id` from `runs` (UNIQUE plan_id) and refuses a plan whose run is not `running` (`run_not_active`). Lock order everywhere:
run, host runs, commands. Per-host lock unchanged (a host run keeps the host until finished, across all its steps).

## Limitations (deliberate)

- `when` and `{output: ...}` parameters are still refused at creation (`runtime_params_unsupported`).
- A plan starts one run. A cancelled or finished run does not free the plan.
- `unknown` is terminal; resolving it needs an owner decision (open question).
- Per-host lock only (no group or fleet locks). A host run holds its host from claim until it is finished.
- The worker role has no audit grant: state changes by the worker are visible in the tables, not in `audit_events`.
- One command in flight per agent; the gateway considers only the oldest open command.
- Typed results: since NEXT-022 `GET /runs/{id}` returns the stored result of each step (`result`, docs/dev/facts.md); the wire payload is still the provisional `{"code","outputs"}` of `sakuraops.agent.core-result/draft1`, checked against the contract's outputs by the gateway.
- No metrics endpoint: counters are in the log at shutdown and in `Stats`.
- A cancel of a command the agent never received is not acknowledged by anyone; the command expires (`command_expired_undelivered`, step `failed`, run reports it) unless an agent result arrives first.

## Live events (NEXT-018b2)

`GET /api/v1/runs/{id}/events` (`text/event-stream`), code `internal/httpserver/runevents.go`, pure logic in
`internal/runs/events.go`, client `frontend/src/lib/runs/stream.ts`, contract in the OpenAPI file (tag `runs`).

**Design: resync, not replay.** There is no event log. The first design question was an append-only `run_events`
table written in the same transactions as every state change; that couples this gate to NEXT-018b part 1 (delivery,
results, cancel all change state) and would need a migration that part 1 also needs. The chosen design needs no
migration and cannot disagree with the API:

1. Every connection starts with a `snapshot` event: the whole run exactly as `GET /runs/{id}` returns it (one
   repeatable-read read, the same visibility rule). `Last-Event-ID` is accepted and **ignored**: a reconnect is a
   resync, so there is no retention window and no "gap" to detect.
2. Then the server reads the run about once a second (`Poll`; PostgreSQL `NOTIFY` is deliberately not used as even a
   wake-up, a notification would add a second code path for a 1 s saving) and sends only the difference: `run.status`,
   `host.status`, `step.status` (state, reason, command status and its reason; `run.status` also carries `cancel_requested_at`; never the envelope, the signature or agent output; the `snapshot` is the whole run as `GET /runs/{id}` returns it and therefore includes the typed `result` of steps that have one, NEXT-022). The
   data of every event is a schema in the OpenAPI file; a test decodes each frame with unknown fields disallowed.
3. **Event ids** are a revision computed from the state: `1 +` the sum of progress ranks of the run, its host runs,
   steps and commands (queued/pending 0 ... terminal 2/2/4/5) plus every host's current step, plus 1 once a cancel was requested (a request moves no state but is a visible change). Because the state machines
   above only move forward, the revision grows with every change the API shows, equal state gives equal ids, and the
   events of one change share an id. `TestRevisionGrowsAlongEveryTransition` walks a whole progression;
   `TestEveryStateHasARank` reads the OpenAPI enums and fails when a state is added (018b part 1 may add some) without
   deciding its rank. A client ignores events whose id is lower than the newest it applied and re-reads the API after a
   terminal state (the UI does both).
4. **No exactly-once.** Delivery is at-least-once in order within one connection; across connections the snapshot is the
   truth. `step.result` is **not sent**: outputs travel only in the snapshot and in `GET /runs/{id}` (NEXT-022); the UI reads the run again when a step ends.

**Security.** Session cookie only (EventSource/fetch send it; a bearer token is 403 `token_not_allowed`, tested). Gate:
`host.read` in some scope, then the visibility of the run (404 before the first byte otherwise, the same answer as for a
missing run). Every `Recheck` (15 s) the session is validated again with `auth.Service.Peek` (same checks as
`Authenticate`, **without** extending the idle expiry, so an open stream cannot keep an idle session alive) and every read
uses the subject as it is now; logout, revocation, expiry, a disabled user or any change of the user's grants (revision)
end the stream with `closed: session_ended`; losing visibility is `not_visible`, losing the permission `forbidden`. A
stream also ends at `MaxLife` (30 min, `lifetime`; the client reconnects) and `Quiesce` (5 s) after the run is terminal
and unchanged (`end`). A transient failure of the session lookup keeps the stream open with the subject it already has (never an
empty one); three consecutive failed rechecks (3 x `Recheck`, 45 s) end it with `unavailable`, so one dropped connection is not a
reconnect storm and a session that cannot be verified is not kept forever. A user who must change the password ends the stream
(`session_ended`). CSP and the other headers are those of every response (tested); `connect-src 'self'` covers it.
Bounds: 5 streams per user and 100 per hub (429 `too_many_streams`, `Retry-After`), counters released on every exit
(tested under churn), one poll per stream per second (about 5 queries), heartbeat comment `: hb` after 15 s of silence.

**Server details.** `WriteTimeout` (30 s) would end any stream and `ReadTimeout` (15 s) would cancel the request
context of a long response, so the handler clears the read deadline and gives every write its own 10 s deadline
(`TestRunEventsOutliveServerTimeouts` runs behind the real timeouts and fails without either). On shutdown
`cmd/sakuraops-server` does **not** cancel request contexts (that aborted POSTs and logins in the middle of their
transaction). `http.Server.RegisterOnShutdown` closes a stream-only signal (`httpserver.WithShutdownSignal`); every open stream
sends `closed: shutdown` and returns, so `Shutdown` does not wait for them while ordinary requests finish
(`TestRunEventsShutdownEndsStreamsButNotRequestsInFlight`, `TestShutdownLetsRequestsInFlightFinish`). `shutdown` is an additive
value of the `closed` reason enum. A first-read failure after the client left is not logged as a fault.

`GET /runs?state=` (additive) filters before paging (a bad value is 400).

**Clients.** The UI and `run-watch` treat the `closed` reasons alike: `lifetime` reconnects at once; `shutdown` and
`unavailable` reconnect with a bounded back-off (the watch gives up after five failures and points at `run-status`);
`session_ended`, `not_visible` and `forbidden` stop (the next read says what is true). Ctrl+C in `run-watch` only stops
watching. `plan --host` finds an alias exactly (case-insensitive) by paging the prefix query until it is found or the list is
exhausted; a near match is never taken. `run-cancel` reports success only when the server recorded a cancel request.
"Anuluj plan" in the plan view asks for a confirmation naming the task, the version and the number of servers.

**Limits.** Polling, not push: a change appears within about a second. A run with many hosts is re-read whole each tick.
Per-host sub-selection and `NOTIFY` are possible later without changing the contract.

## Threats and mitigations

| Threat | Mitigation |
| --- | --- |
| TOCTOU between plan, run and signing | recheck with host locks at creation; the worker rechecks per host before every signature; the signer rechecks again; command validity <= 300 s and <= plan expiry |
| Double execution | one command per step (signer UNIQUE plan/host/step, DB UNIQUE `step_runs.command_id`, `commands.step_run_id`); `command_id` reserved before signing and reused on retry; redelivery of the same id (agent dedup) is 018b |
| Stale / late worker | fence + lease owner on every write, row lock, DB trigger on command insert; two-worker test |
| Idempotency abuse | key scoped to the user; request digest bound to the plan; same key + other plan = 409; one run per plan; key format and size limited; keys never reused across users |
| Queue starvation or runaway | SKIP LOCKED, per-host lock, bounded back-off and attempts, concurrency <= 32, outbox never deleted |
| A compromised worker | cannot sign (no key), cannot write audit, plans, hosts or the journal; can only move queue state it can read and store envelopes (the agent verifies the signature, the signer's journal is the record of what was signed) |
| A compromised hub | cannot update the queue state, cannot read envelopes or signatures, cannot sign |

## Tests

`test/integration/runs_test.go` (real PostgreSQL, the real signer process, the real worker binary): creation and the first signed command
(verified with the library), idempotency (replay, other plan, race of 8 requests, race of 6 keys for one plan), stale plan (suspended,
cancelled, expired) = 409 with reasons, `when`/output refs = 422, permissions and visibility, tokens refused, stale at claim time (no
signer call), no identity = blocked, per-host lock (second run waits queued; the unique index refuses a second running host run), fencing
with two workers (late `Complete`/`Refuse`/`Retry`/`Release`/`Prepare` are no-ops, trigger refuses a stale fence), crash after signing
(same command id, identical envelope, one journal row), expired unstored command, signer down (back-off, then failed), 3 workers x 12 hosts
exactly once, graceful stop, grants of every role, trigger matrix, aggregation table, outbox and command immutability, process: wake-up by
NOTIFY (poll 1 min), SIGTERM, wrong role, loose DSN file. Unit: `internal/worker`, `internal/runs`. Guards: `internal/boundary`.
