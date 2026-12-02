# D0 adapters, typed results and host facts (NEXT-022)

Code: `internal/agent/action` (`osrelease.go`, `facts.go`, `native.go`, `action.go`), `internal/task/availability.go` (which actions are runnable),
`internal/gateway/server` (`resultcheck.go`, `facts.go`) and `internal/gateway/sqlstore/commands.go` (storing facts), `internal/runs/result.go` and
`internal/store/runs.go` (reading results), `internal/hosts` + `internal/store/hosts.go` + `internal/httpserver/hosts.go` (facts), migration
`00019_host_facts.sql`. Contract: `api/openapi/sakuraops.v1.yaml` (`RunStepResult`, `HostFacts`, `getHostFacts`). Agent side: docs/dev/agent.md.
UI: `frontend/src/lib/runs/results.ts`, `RunDetail.svelte`, `frontend/src/lib/hosts/HostFactsCard.svelte`, skr `run-status`.

**What exists:** three real D0 actions run end to end (hub, worker, signer, gateway, agent): `agent.ping@1` and `agent.version@1` (adapter
`agent-native`) and `linux.facts@1` (adapter `linux-common`), their builtin tasks `agent-ping`, `agent-version` and `linux-facts`, typed
results in `GET /runs/{id}`, and the last known facts of a host in `GET /hosts/{id}/facts`. **What does not:** the other 15 builtin tasks have no
adapter and stay non-runnable; no real-distribution VM test was run (NOT RUN, docs/16); no per-host record of what an agent supports (see "Which
actions are runnable"); no profile-driven freshness of facts.

## Which actions are runnable

One place decides: `task.acceptedAction` (`internal/task/availability.go`). It now names the simulator, `agent.ping`, `agent.version` and
`linux.facts`. The catalog, the plan, the run creation and the worker all use `task.Availability`, so the other 15 builtins stay
`adapter_not_accepted` (a plan for them is refused `422 action_unavailable` before anything is signed). `TestAcceptedActionsMatchTheAgentRegistry`
fails when the hub's table and the agent's registry (`action.Default()`) disagree, in either direction.

The agent opts in locally: `allow` in `agent.json` (docs/dev/agent.md). **Default is unchanged: absent = only `sakura.simulator.echo@1`.** An agent
whose allow-list does not name `linux.facts` answers the command `rejected` / `action_not_allowed` (since issue #97 planning refuses such a host earlier, 422 `capability_missing` or `capability_unknown`, docs/dev/capabilities.md); the step fails with that code and no fact appears
(integration test `TestFactsRefusedByTheAgentsLocalPolicy`, lab agents are configured with the four actions). There is **no per-host record of the
agent's capabilities on the hub** (the Hello message carries them, the gateway validates and discards them), so the hub cannot refuse at planning
time an action this particular agent lacks; the agent's own refusal is the control. Persisting capabilities is a possible follow-up (a table and a
plan-time check), not done here.

## Results

The agent reports `{"code","outputs"}` under `result_schema = sakuraops.agent.core-result/draft1` (unchanged wire). "Typed" means: the gateway
checks every output against the action contract (declared name, declared type string/integer/boolean, integers within +-(2^53-1), strings
of at most 1024 bytes without control, format (bidi, zero-width), surrogate or private-use characters, no nesting) before it stores the
result; anything else ends the command `failed` / `result_invalid` with the reason in the stored payload (`rejected`). The hub reads the stored
`result` event that decided the step's command. Migration 00019 gives the hub role `SELECT` on the view `command_results`, not on
`command_events` (other event kinds carry agent-supplied metadata the hub has no reason to read; it still cannot read envelopes or signatures);
migration 00020 adds `commands.result_seq`, set by the gateway in the UPDATE that makes the command terminal, and the view shows only that
event. A late or resent result with another seq (lower or higher) is stored as an event (audit) and never shown; a command that ended without
a result (expiry, unknown) shows none. A plain `CommandEvent` cannot use the kind `result` (the gateway closes the stream with INVALID_FIELD):
only a `CommandResult` passes the contract check and returns it in `GET /runs/{id}` as `host_runs[].steps[].result`:

| Member | Meaning |
| --- | --- |
| `outcome`, `effect`, `code` | as reported; D0: `effect` is `none` or the gateway refused the result |
| `outputs` | only declared names with declared types (JSON string, integer, boolean) |
| `rejected` | present when the gateway did not believe the result; `outputs` is then empty |
| `observed_at` | the agent's clock |
| `received_at` | the hub's clock when the result was stored |
| `hub_measured.offer_to_ack_ms` | measured by the hub only: offer to acknowledgement; absent when a time is missing |

It is the same visibility as the run (404 for a hidden run, the existence-oracle and IDOR matrices cover the route unchanged: it is the same
route). The SSE `snapshot` is the whole run exactly as `GET /runs/{id}`, so it includes results; `step.status` and the other events carry **no**
outputs, and the UI reads the run again when a step ends. `GET /runs` (the list) has no host runs and therefore no results. The planned
`GET /runs/{id}/results` of docs/23 is not added: results are part of the run read (additive, one visibility rule).

## agent.ping: what is measurable

The contract declares `latency_ms` and `last_seen`. The agent cannot know either: it has no clock in common with the hub and no view of the network
or of the hub's bookkeeping. **The agent does not report them** (a missing output is legal, a made-up number is not); the contract is unchanged (a
new action version would be needed to change the outputs, so this is also a documented proposal, not a change). The result carries `agent_version`
and the common outputs. "Challenge/response" (docs/04) is the signed command itself: the agent answers only a command it verified (signature, host,
agent id, nonce, expiry) and the answer is bound to the command id on its own mutually authenticated stream.

What the hub can measure honestly it measures and labels: `hub_measured.offer_to_ack_ms` = time from `offered_at` to `acked_at` on the hub's
clock (a round trip plus the agent's journal write; it is not the time to execute), and `received_at`. The UI and skr print it as "Pomiar huba" with
that caveat. Proposal for later: `agent.ping@2` declaring hub-measured outputs (`rtt_ms`, `last_seen`) filled by the gateway, which owns both
timestamps; needs an owner decision because outputs of an action version are immutable.

## agent.version

`agent_version` is `internal/buildinfo.Version`; `build` is the VCS revision (12 characters), `+modified` for a dirty tree; absent with status
`partial` / `build_unknown` when the binary carries no VCS information. `protocol_compatible` is the agent's protocol check: the transport records
it per session (`action.Protocol`): `true` after a ServerHello OK whose negotiated major is the agent's, `false` after an INCOMPATIBLE_VERSION
refusal, unknown again when the session ends. Unknown (for example `offer-file`, which has no session) is **absent** with `partial` /
`protocol_unknown`; it is never `true` by default.

## linux.facts

Inputs: `/etc/os-release` (only when it does not exist: `/usr/lib/os-release`; a malformed or unreadable primary is never masked by the fallback),
`/proc/uptime`, `/proc/sys/kernel/random/boot_id` through an `fs.FS` (production: `os.DirFS("/")`; tests inject fixtures) and `uname(2)`
(`syscall.Uname`) for kernel and architecture. No process, no shell, no network, no environment, no file outside these. Each file is checked with
`Stat` first and must be regular (a FIFO would block the open); reads are limited (os-release 16 KiB, proc files 256 bytes); the action checks the
context between reads and runs under the contract timeout (30 s).

**os-release is parsed as data** (`ParseOSRelease`), never sourced: blank and `#` lines; `KEY=VALUE`, key `[A-Z_][A-Z0-9_]*`, each key at most once;
unquoted values only from `[A-Za-z0-9._+~/:@%,=-]`; single quotes literal; double quotes decode only `\" \\ \$ \``, and `$`, backticks and `$(...)`
are plain characters (so `NAME="$(rm -rf /)"` of an unused key is inert data and the same text in an unquoted value is a syntax error); no control
characters, valid UTF-8, no CR, at most 16 KiB, 2 KiB per line, 256 lines. Only `ID` and `VERSION_ID` are read; unknown keys are checked for
syntax and ignored. `ID` must be `[a-z0-9._-]{1,64}` and `VERSION_ID` `[A-Za-z0-9._+~-]{1,64}` or the value is refused, never normalised.

Architecture is normalised (`x86_64`/`amd64` -> `amd64`, `aarch64`/`arm64` -> `arm64`, `i386..i686` -> `386`, `armv6l/7l/8l` -> `arm`, `ppc64le`, `s390x`,
`riscv64`); anything else is `arch_unknown`, not passed through.

**Result and errors.** `status` is `ok` when all six facts were read. Otherwise `status` is `partial`, `error_code` holds the first failing code
and the facts that could not be read are **absent** from the outputs. Codes: `os_release_missing`, `os_release_unreadable`, `os_release_not_regular`,
`os_release_empty`, `os_release_too_large`, `os_release_malformed`, `os_id_missing`, `os_id_invalid`, `os_version_missing` (rolling releases without
`VERSION_ID`), `os_version_invalid`, `kernel_invalid`, `uname_failed`, `arch_unknown`, `uptime_unavailable`, `uptime_unparseable`, `boot_id_unavailable`,
`boot_id_invalid` (the UI has Polish wording for each; a test reads the Go constants). A partial reading is still a succeeded command (the agent did
what it could and said what is missing); it is shown as partial and it is **not** recorded as a host fact.

## Host facts

Decision: **stored at ingestion**, not derived at read time. Deriving would mean finding "the latest succeeded `linux.facts` command of the host"
through plan JSON (the hub role cannot read envelopes, and the step row names no action); a small table written in the transaction that already
finishes the command is simpler and cannot disagree with it.

`host_facts` (one row per host; migration 00019): `os_id`, `os_version`, `kernel`, `arch`, `uptime_seconds`, `boot_id` (with the same format rules
as CHECK constraints), `command_id`, `observed_at` (agent clock), `received_at` (hub clock). The gateway writes it in the transaction in which a
`linux.facts@1` result moves the command to `succeeded`, only when `status` is `ok` and all six facts pass `factsFrom` (a failing content rule
skips the fact instead of failing the transaction: a result must never be lost because of its content). The agent's `observed_at` must be a
representable timestamp within 24 h of the hub's clock to become a fact; otherwise the result is stored (an unrepresentable time is left out of
the payload) and no fact is recorded. A late result of a command that already
ended changes nothing. A trigger enforces for every role that the command is `succeeded`, belongs to the same host, and that a newer row (by
`received_at`) is never replaced by an older one. Only the gateway can write (grants listed in the report of this PR and in the golden file).

`GET /api/v1/hosts/{id}/facts` (session or token, `host.read`, same visibility as `GET /hosts/{id}`: hidden, missing and malformed ids are all
`404 not_found`): `{host_id, collected:false}` when nothing was collected (no invented values), else the fields plus `received_at`,
`stale` and `stale_after_seconds`. **Freshness:** stale when `received_at` is older than 24 h (`hosts.FactsStaleAfter`; the hub's clock, not the
agent's). A fixed day, not the profile's `observation_ttl_minutes` (default 60 minutes would mark facts that change at reboots as stale all the time);
a profile-level setting is a possible follow-up. `uptime_seconds` is the uptime at `observed_at`; the card says so.

The host card (`/servers/{id}`) shows the facts with the three states: none yet (how to collect them), fresh, stale (labelled, with the age and the
instruction to run the task again); loading, error, forbidden and stale-fetch use the shared resource states.

## Threats

| Threat | Answer |
| --- | --- |
| Hostile os-release (injection, huge, binary, FIFO, symlink loop) | data-only parser with limits, `Stat` before `Open`, fixed codes, tests incl. fuzz; no shell exists |
| Agent reports a value outside the contract | the gateway refuses the result (`result_invalid`); facts are recorded only after the same format rules as the table |
| A fact for the wrong host or a failed command | trigger on `host_facts` (same host, `succeeded`), written in the finishing transaction |
| Reading another user's results | same route and visibility as the run (404); column-level hub grant; no envelope or signature column |
| Agent text in the terminal or the page | Svelte text interpolation (no raw HTML: the source guard test), skr `sanitizeLine` on every value |
| A fake latency | not reported; hub measurement labelled as hub-measured |

## Tests

Agent: `internal/agent/action/*_test.go` (Ubuntu 24.04 and Oracle Linux 8 fixtures in `testdata/osrelease`, 30+ negative parser cases, fuzz, missing
and empty and oversized and binary files, injection values, symlink loop, FIFO, missing `/proc`, unparseable and negative and NaN uptime, uname
failure, unknown machine, ctx cancel, registry/availability parity), `internal/agent/core/adapters_test.go` (the verified Offer path and the local
policy), `internal/agent/transport` (`TestProtocolCheckFollowsTheSession`). Hub: `internal/gateway/server/facts_test.go`, `internal/runs/result_test.go`,
integration `test/integration/facts_test.go` (real agent process end to end, visibility, refusal by the agent's policy, database invariants and grants,
upgrade 00018 to 00019), the route/grant matrices (golden files). Lab: `TestLab/builtin_d0_adapters_...` (3 real agents, values compared with the
runner's own `/etc/os-release`, `uname`, `/proc`). UI: Vitest (`results.test.ts`, `apply.test.ts`, `live.test.ts`, `hosts.test.ts`, `runCommands.test.ts`),
Playwright `e2e/results-auth.spec.ts` (owner-SQL seam, docs/dev/e2e.md).

## Limits and follow-ups

- Real distributions (Ubuntu 22.04/24.04/26.04, Oracle Linux 8/9, Debian 12/13) and `arm64`: NOT RUN; fixtures are fictional but realistic samples.
- `agent.ping@2` with hub-measured outputs; persisting the agent's capabilities per host; a profile-level freshness setting; facts history (only
  the latest is kept; every result stays in `command_events`).
- Ingestion of facts happens for `linux.facts@1` only; a new version is a new case in `resultcheck.go`.
