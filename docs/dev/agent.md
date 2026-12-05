# The agent core (NEXT-016)

Code: `cmd/sakuraops-agent` (binary), `internal/agent/core` (verification, policy, execution, outbox), `internal/agent/journal` (durable log),
`internal/agent/action` (compiled action registry and the simulator), `internal/agent/config` (configuration, state directory, root refusal).
Design: docs/13-agent-protocol.md, docs/dev/signing.md, docs/05-enrollment.md ("Lokalny układ"), docs/20-threat-model.md.

**What exists:** the logic that decides whether a signed command may run, runs the one simulator action, and remembers everything durably.
Since NEXT-022 three real D0 adapters exist (`agent.ping`, `agent.version`, `linux.facts`: see "Actions" and docs/dev/facts.md).
**What does not:** no listener, ever (since NEXT-017b the agent dials the gateway outbound only, docs/dev/gateway.md), no enrollment (P08; since NEXT-017a the agent can generate its key and CSR and verify a certificate it was given: docs/dev/issuer.md), no other real adapters (P10),
no update; the installer is `deployment/enroll/sakuraops-enroll.sh` (NEXT-025, docs/dev/enroll-script.md); since NEXT-024 the agent ships as a signed deb/rpm with a hardened unit and a skeleton configuration (docs/dev/release.md, ADR-0004); no SSH. `run` starts the core and idles. A guard test keeps `net`, `net/http`, `os/exec` and every hub package out of the binary.

## Binary

```
sakuraops-agent version
sakuraops-agent check      -config PATH     # validate, print a non-secret summary, exit 0/3
sakuraops-agent run        -config PATH     # core + minute ticker for journal retention; SIGINT/SIGTERM = graceful
sakuraops-agent offer-file -config PATH -envelope FILE -signature FILE   # lab hook: one command through the real Offer path
sakuraops-agent keygen-csr -config PATH  # NEXT-017a: new ECDSA P-256 key in <state_dir>/agent.key (0600, never overwritten), CSR on stdout
```

Exit codes: 0 ok, 1 runtime failure (also a rejected offer in `offer-file`), 2 usage, 3 configuration, permission, lock or **root refusal**.
The process sets `umask 077` first. **It refuses to run when its uid or euid is 0, for every subcommand, before it reads the config or touches the state
directory. There is no flag, build tag or environment variable that allows root.** `offer-file` grants no authority (the same verification applies); it exists so
the lab can drive the core with commands from a real signer before the transport exists, and it fails while an agent holds the state directory.

## Configuration: `agent.json`

JSON, not TOML: the standard library parses it and no dependency enters a binary on every host (docs/05 names `agent.toml` as a proposal; ADR-0004 fixes the format as JSON and the path as `/etc/sakuraops/agent.json`). Strict: unknown members, trailing data and files over 64 KiB are refused. The file must be a regular file (not a symlink), not
writable by group or others, owned by root or the agent user. It holds no secret.

| Member | Meaning |
| --- | --- |
| `state_dir` | absolute; default `/var/lib/sakuraops-agent`. Must be a real directory (not a symlink), owned by the agent user, mode exactly `0700` |
| `host_id` | the host's UUID (required); commands for another host are refused (`wrong_host`) |
| `agent_id` | the agent's UUID, empty until enrollment (P08). **Empty = not enrolled = every command and cancel is refused (`not_enrolled`).** Set = the envelope's `agent_id` must equal it (`wrong_agent`), a null `agent_id` is refused |
| `cert_file`, `ca_bundle` | NEXT-017a, optional until enrollment: absolute paths of the agent's client certificate and the pinned CA bundle. Both need `agent_id`; at start the certificate must chain to the bundle, satisfy the agent profile, name exactly this `agent_id` and `host_id`, belong to `<state_dir>/agent.key` and be valid now, otherwise exit 3 before the journal is opened (docs/dev/issuer.md) |
| `gateway` | NEXT-017b, optional (needs `cert_file`): `{"address":"host:port","server_name":"...","server_ca":"/abs/path"}`. The agent connects there over TLS 1.3 with its client certificate, pinned server CA and verified name; no insecure option (docs/dev/gateway.md) |
| `trust_keys` | 1 to 8 pinned public keys: `key_id` (`ed25519:` + 32 hex) and `public_key` (hex of 32 bytes); the key id must match the key. Never taken from the network |
| `allow` | local allow-list of `{action_id, version}`; absent or empty = nothing is allowed (fail closed; it used to default to the simulator, which issue #105 removed; no default adds D0 actions either) An entry the binary does not implement stops the start; so does an entry naming `sakura.simulator.*` while `simulator` is not true. **The real adapters are opt-in:** the packaged `agent.json` and the enroll script (NEXT-037) write exactly six entries: `agent.ping@1`, `agent.version@1`, `linux.facts@1`, `linux.resources@2`, `linux.status@1`, `linux.updates.status@1` (all D0, read-only, no root, no exec; nothing else is added, no simulator). **Existing installs keep their file:** the enroll script never rewrites an existing `agent.json` allow-list (local policy belongs to the host owner), and a host whose list lacks an action is refused by the hub at planning. To add the three newer actions the owner edits `/etc/sakuraops/agent.json` as root, appends `{ "action_id": "linux.resources", "version": 2 }`, `{ "action_id": "linux.status", "version": 1 }` and `{ "action_id": "linux.updates.status", "version": 1 }` to `allow`, runs `sakuraops-agent check -config /etc/sakuraops/agent.json` as `sakuraops-agent`, then `systemctl restart sakuraops-agent`. The unit sandbox (`ProtectSystem=strict`, `ProtectHome`, `ProtectProc=invisible`) leaves everything these adapters read readable; a path that is unreadable on a given host (for example a mount point under `/home`, which `ProtectHome` hides) makes the adapter report `partial` or its documented error code, never a failure of the agent; a command for an action that is not listed is `rejected` / `action_not_allowed` |
| `simulator` | bool, **default false** (issue #105, docs/dev/simulator.md): the test adapter `sakura.simulator.echo@1` is registered only when true; otherwise it does not exist in the process, is never reported in Hello and a signed command for it is `rejected` / `action_unsupported`. For dev, CI and the lab only |
| `max_concurrent` | 1 (the only value in this release) |
| `max_skew_seconds` | 1..30 (default 30); can only tighten the verifier's 30 s |

## Verification order (`Core.Offer`)

1. core closed or draining (`draining`); no `agent_id` configured (`not_enrolled`); kernel clock not synchronised (`clock_unsynchronized`, adjtimex; an unreadable clock counts as unsynchronised);
2. `signing.VerifyCommand` with the pinned trust set, `ExpectHostID`, `ExpectAgentID` + `RequireAgentID`: size, strict JSON, exact members, canonical bytes, key, Ed25519 signature,
   field validation, `D0`, TTL <= 300 s, time window (docs/dev/signing.md). Codes are passed through unchanged. Then the configured skew;
3. same `command_id`: same envelope digest = `duplicate` (stored state and result, never re-executed), another digest = `tamper`; a nonce already used by another command = `replay`;
4. local policy, independent of the hub: action implemented (`action_unsupported`), on the allow-list (`action_not_allowed`), risk D0 (`risk_not_allowed`),
   adapter null or exactly the local adapter id and version (`adapter_unsupported`), params valid against the **shared** contract (`task.ActionContract.CheckParams`, the same
   `constraint` semantics the hub compiles with; `invalid_params`), `timeout_seconds` <= the contract timeout (`timeout_exceeds_contract`);
5. capacity: one active command (`busy`), unacknowledged results below 1000 (`spool_full`), journal below 8 MiB after retention (`journal_full`);
6. journal `accepted` (fsync), then the ack, then execution in a goroutine.

**What is recorded when something is refused.** A failure in steps 1-3 records nothing: an unauthenticated envelope must not spend a nonce. A policy refusal in step 4 of an
*authentic* command **is journaled as `rejected` with its nonce and digest**: it can never be executed later with the same bytes (not after a policy change either), the same
bytes answer `duplicate`/`rejected`/code, and the same nonce under another id is `replay`. The transient refusals of step 5 (`busy`, `spool_full`, `journal_full`) record nothing:
nothing was decided, and the same valid bytes may be offered again until they expire. A signed-but-expired redelivery of a command the agent already knows (identical digest) answers
`duplicate` with the stored status instead of `expired`; identical bytes to a command that was verified once grant nothing and start nothing.

**Concurrency (decision).** At most `max_concurrent` (1) commands are accepted or running. A second offer is **rejected `busy`**, not queued: a queue would have to survive a
restart and age against `expires_at`. The hub retries the same bytes while valid. Offers are serialised internally, so 16 concurrent offers of one command give one `accepted`,
fifteen `duplicate` and one execution (race-tested).

## Journal (`internal/agent/journal`)

State dir files, all `0600`: `journal.lock` (exclusive non-blocking `flock`; a second agent, or `offer-file` against a running agent, exits 3 `journal: state directory is locked`;
a separate file so that the rename in compaction never drops the lock) and `journal.log`: header `sakuraops-journal v1`, then one line per record, `<crc32 hex> <compact JSON>`.
Not bbolt: the need is one ordered log of small transitions replayed at start; an append-only file with fsync adds no dependency (no new licence or supply-chain surface in a binary on every host) and its crash
behaviour is small enough to test completely.

**Durability.** `Append` writes the whole line with one `write(2)` and `fsync(2)`s; it returns only afterwards, and the core acknowledges only after it returned (docs/13: "przed ack accepted").
The directory is fsynced when the file is created and after a rename. **Recovery at open:** a partial or CRC-failing *last* line is a torn write of a record nobody was told about and is
truncated; a bad record in the *middle*, a bad header, a duplicate command or nonce, a transition of a terminal command or an event gap is corruption and the agent **refuses to start**
(`journal: corrupt record`); it never guesses. Compaction (`snap` records of the live commands) writes a temp file, fsyncs, renames and fsyncs the directory.

Record kinds: `cmd` (a verified command became known: `accepted` or `rejected`, with `command_id`, `nonce`, `digest`, action, times), `st` (state transition with at most one event),
`ack` (ResultAck release), `snap` (compaction). The in-memory model is built only by `apply`, at replay and live alike.

### State x event

| State | Event | Next state | Journaled before | Reported |
| --- | --- | --- | --- | --- |
| (new) | verified, policy refuses | `rejected` | yes (`cmd`) | Ack rejected + code; no result |
| (new) | verified, policy ok | `accepted` | yes, then the Ack | Ack accepted |
| `accepted` | executor starts, not expired, not cancelled | `running` | yes, **before** the action starts (event 1 `started`) | event |
| `accepted` | `expires_at` passed before start | `expired` (never run) | yes | result |
| `accepted` | cancel arrived | `cancelled` (`cancelled_before_start`) | yes | result |
| `accepted` | `running` cannot be written | `failed` (`journal_error`), action not started | best effort | result |
| `accepted` | **crash**, restart | `failed` (`agent_restarted`, effect none), or `expired` when past `expires_at`; never started | yes, at open | result |
| `running` | action returns | `succeeded` / `failed` (`action_error`, `action_panic`) | yes, before it is reported | result |
| `running` | deadline = min(`timeout_seconds`, contract timeout) | `timed_out` | yes | result |
| `running` | cancel (context, best effort) | `cancelled` | yes | result |
| `running` | graceful shutdown | `cancelled` (`agent_shutdown`) | yes | result |
| `running` | **crash**, restart | `unknown` (`agent_restarted`, effect `unknown`); **never re-run, never success** | yes, at open | result |
| any terminal | same bytes offered again | unchanged | no | Ack duplicate with state and result |
| terminal | `AckResult(seq)` | unchanged; events <= seq released | yes (`ack`) | -- |
| settled and older than `expires_at` + 1 h | prune | forgotten | compaction | -- |

If the final result cannot be written (disk error, three attempts) the command stays `running` in the journal and becomes `unknown` at the next start: a result is never invented.
`unknown` blocks mutating actions until the hub acknowledges it (`HasUnknown`); there are none yet (D0 only). No claim of exactly-once on the OS.

## Outbox and spool

`Pending(max)` lists unreleased events, oldest command first, `seq` 1.. per command: `started` (seq 1) then `result`; a command that never started has `result` as seq 1. Nothing leaves the
outbox except `AckResult(command_id, highest)` (the ResultAck): `highest` beyond the last event is `ErrAckBeyond`, lower than released is a no-op, release is journaled first.
An unacknowledged result is never pruned. Settled = terminal and acked (or rejected). Settled commands, with their nonce, command id and digest, are kept for **1 h after `expires_at`**
(the verifier accepts an envelope only before `expires_at`; the hour covers a clock step back and docs/13's recovery period) and removed by compaction when the journal exceeds 1 MiB or on `Prune`.
Bounds: 1000 unacknowledged commands (`spool_full`) and 8 MiB journal (`journal_full`); both are refusals, never silent drops.

## Cancel (`Core.Cancel`)

`signing.VerifyCancel` (cancel domain separator: a command signature never verifies as a cancel and the reverse), same trust set, host and agent rules. A cancel for a command the agent does not
know is rejected `unknown_command` and records nothing; for a terminal command it answers `duplicate` + `already_terminal` + the state; for an accepted command that has not started it prevents the start;
for a running one it cancels the context (the simulator honours it; the result is `cancelled`). A cancel starts nothing and is not journaled (repeating it is harmless).

## Actions

The registry is compiled in (`action.Default()`; the binary uses `action.DefaultWith` to connect the transport's protocol check and, only with `"simulator": true`, to register `sakura.simulator.echo@1`; `Default()` has no simulator, issue #105): since NEXT-022
`agent.ping@1`, `agent.version@1` (adapter `agent-native` 1) and `linux.facts@1` (adapter `linux-common` 1). Their design, results and error codes are in docs/dev/facts.md. Each
action honours its context and the contract timeout (30 s for the three) and the local policy (allow-list, adapter id, parameters, `timeout_seconds` <= contract) applies before it
runs; none of them runs a process, uses a shell or the network, or reads anything but `/etc/os-release` (fallback `/usr/lib/os-release`), `/proc/uptime`,
`/proc/sys/kernel/random/boot_id` and `uname(2)`; `TestNoBinaryCanSpawnAProcessOrExposeADebugSurface` keeps `os/exec` out of the binary. Inputs are injectable (`action.Options`: an `fs.FS`, a uname function,
the protocol state), so tests use fixtures and never the host.

The simulator: `sakura.simulator.echo@1` (param `message` <= 256, outputs `echo`, `count` = number of characters, and the common outputs `status`, `error_code`,
`changed=false`, `observed_at`, `adapter_id=simulator`, `adapter_version=1`). Its contract is the hub's `task.BuiltinRegistry` entry, so both sides share one definition (reuse chosen over a second
table; `go list -deps` shows `internal/task` brings `schemas`, `jsonschema`, `yaml` and `x/text` but no hub, database or network code, and `internal/signing` imports it anyway). No `os/exec`, no shell, no file writes outside the state directory.
Failures carry a stable code, never raw error text from the host.

## Mapping to the wire (NEXT-017)

| Core | Wire message |
| --- | --- |
| `Offer(ctx, envelope, signature) Ack` | `CommandOffer` in, `CommandAck` out (`Status` = disposition, `Code`) |
| `Pending(n)`, item `Kind` `started` | `CommandEvent` (`event_seq` = `Seq`) |
| `Pending(n)`, item `Kind` `result` | `CommandResult` (`Outcome`, `Effect`, typed outputs as canonical JSON) |
| `AckResult(id, seq)` | `ResultAck` |
| `Cancel(ctx, envelope, signature) Ack` | `CancelRequest` |
| `Drain()` | `Drain` |
| `Active()` | `Heartbeat.active_command_ids` |
| `Capabilities()` | `Hello` capabilities |

The `key_id` of `CommandOffer` is informational: the verifier reads the key id from inside the signed bytes.

## Certificate renewal (NEXT-027)

With a gateway configured the agent renews its own certificate: every 10 minutes (jittered) it looks at `cert_file`; from two thirds of the certificate's life it calls `AgentHub.Renew` over a
mutual-TLS connection that presents the **current** certificate, with a CSR signed by its **current key** (same key). The new certificate is verified like at start (pinned `ca_bundle`, profile,
this `agent_id` and `host_id`, the key in the state directory, valid now, not ending earlier than the current one) and only then replaces `cert_file` atomically (`secretfile.Replace`: temporary
file, sync, rename); a certificate that fails any check is never written. The stream in use keeps working; the next connection presents the new certificate (credentials are re-read per attempt).
Failures are logged with the stable refusal code and retried with back-off; the directory of `cert_file` must be writable by the agent user (the enrollment puts it in the state directory).
A key that must change needs a new enrollment. Details and limits: [cert-lifecycle.md](cert-lifecycle.md). Local uninstall leaves the state on purpose: de-enrol in the hub first.

## Threats and what answers them

| Threat | Answer |
| --- | --- |
| Replay of a command | nonce + command id + digest journaled before the ack, kept 1 h past expiry; duplicate returns the stored result; window <= 330 s in the verifier |
| Same id, other content | `tamper`, nothing recorded |
| Forged or foreign envelope | pinned trust set from local config, Ed25519 + domain separation, host and agent binding, strict canonical form |
| Crash mid-run | `running` before effect, result before report; restart gives `unknown`, never re-runs |
| Journal tampering by another local user | state dir 0700 owned by the agent, files 0600, symlinks refused, CRC and replay consistency checks. **A local root, or the agent user, can edit it: a CRC is not a MAC; the journal is a recovery record, not evidence** |
| State dir hijack | owner, mode and symlink checks at every start; flock against a second agent |
| Run as root | refused for every subcommand, no override; systemd example drops all capabilities |
| Resource exhaustion | one active command, 1000 unacked, 8 MiB journal, 64 KiB envelope, 64 KiB record, bounded outputs |
| Unsynchronised clock | refuse (`clock_unsynchronized`) |

## Limitations and deferred

- The transport is `internal/agent/transport` (NEXT-017b, docs/dev/gateway.md), no `agent_id` source (P08: it is configured by hand), no key rotation procedure beyond editing `trust_keys` (docs/dev/signing.md), no further real adapters (P10); the agent's capabilities are sent in Hello but the hub does not keep them (docs/dev/facts.md).
- `internal/task` is linked for the contract and the strict decoder; a verification-only package without YAML and JSON Schema would shrink the binary (168 packages today) and is a later refactor.
- A cancel is verified but not journaled; a cancel nonce is not recorded (it is idempotent and starts nothing).
- Compaction runs under the core lock and rewrites the file; fine at 1000 commands, to be revisited for larger spools.
- The kernel clock check reads `adjtimex`; a lab VM without time synchronisation will refuse everything (by design). `systemd` `time-sync.target` ordering is in the example unit.
- Manual QA on a disposable VM with the real signer and systemd unit: NOT RUN (no VM in this environment).
