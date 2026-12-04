# Resource observations: linux.resources@1, host_resources, freshness (NEXT-030, issue #32)

Code: `internal/agent/action/resources.go` (the adapter), `internal/task/builtin_contracts.go` (the contract), `internal/task/availability.go` (accepted
actions), `internal/gateway/server/resources.go` and `resultcheck.go` (ingestion), `internal/gateway/sqlstore/commands.go` (the write),
`internal/hosts` + `internal/store/hosts.go` + `internal/httpserver/hosts.go` (read, freshness), migration `00029_host_resources.sql`.
Contract: `api/openapi/sakuraops.v1.yaml` (`HostResources`, `getHostResources`). UI: `frontend/src/lib/hosts/HostResourcesCard.svelte`,
`frontend/src/lib/api/hostResources.ts`, `frontend/src/lib/hosts/resources.ts`, skr `host-resources` (`frontend/src/lib/skr/resourceCommands.ts`), and the
typed outputs on the run screen and in `run-status` (`frontend/src/lib/runs/results.ts`).

**What exists:** one more real D0 action runs end to end (hub, worker, signer, gateway, agent): `linux.resources@1` (adapter `linux-procfs`), its builtin task
`linux-resources` (already in the catalog as a design entry; now runnable), typed results in `GET /runs/{id}`, and the last observation of a host in
`GET /hosts/{id}/resources`. **What does not:** the other 14 builtin tasks still have no adapter; no real-distribution VM test was run (NOT RUN, docs/16);
no history of observations (only the latest is kept; every result stays in `command_events`); no thresholds or alerts (the profile's `disk_warn_percent`
and `load_warn_per_cpu` are not applied here).

## Decision: one action, not three

The issue title says "resources, disks, uptime". The catalog (docs/04) and `builtin/tasks` already declare ONE task for this, `linux-resources` ("RAM, swap,
dyski, inode, load ... i timestamp"), and docs/04 fixes the builtin catalog at 18 entries. This change reuses it: **`linux.resources@1` covers memory, swap,
load, CPUs, uptime and disks/inodes.** No `linux.disks` or `linux.uptime` action was added (that would change the catalog's size and the profile's pinned
task list, an owner decision). `linux.facts@1` already carries `uptime_seconds` and `boot_id` (host_facts); resources repeat the uptime so one reading is
self-consistent. Proposal if per-mount detail is wanted later: `linux.disks@1` returning a bounded list needs a new output type (the contract today is flat
scalars), so it is a contract change for the owner to decide, not part of this PR.

**The contract was extended before it was ever runnable.** The design-only entry declared six outputs (`mem_total_bytes`, `mem_available_bytes`,
`swap_used_bytes`, `load1_milli`, `disk_max_used_percent`, `inode_max_used_percent`). `linux.resources@1` had no adapter, no accepted status and no stored
result, so adding outputs to version 1 broke no signed plan, task digest (the digest covers the task document, not the contract) or stored result. It now
declares: `mem_total_bytes`, `mem_available_bytes`, `swap_total_bytes`, `swap_used_bytes`, `load1_milli`, `load5_milli`, `load15_milli`, `cpu_count`,
`cpu_model`, `uptime_seconds`, `disk_max_used_percent`, `disk_max_used_mount`, `disk_mounts_count`, `inode_max_used_percent` plus the six common members
(`status`, `error_code`, `changed`, `observed_at`, `adapter_id`, `adapter_version`). From now on version 1 is immutable like every published version; a
further output is `linux.resources@2`. Open question for the owner: confirm this reading of "immutable" (extension of a never-runnable entry).

## The adapter

Inputs, all through an `fs.FS` rooted at `/` (production `os.DirFS("/")`, tests inject fixtures) and one injected `statfs`:

| Value | Source | Bound |
| --- | --- | --- |
| memory, swap | `/proc/meminfo` (`MemTotal`, `MemAvailable`, `SwapTotal`, `SwapFree`; kB to bytes, overflow refused) | 16 KiB |
| load | `/proc/loadavg` (three values times 1000, rounded) | 256 bytes |
| CPU count | `cpuN` lines of `/proc/stat` (the aggregate `cpu` line is not a CPU) | 4 MiB; at most 65536 CPUs |
| CPU model | first `model name` of `/proc/cpuinfo`, printable ASCII, whitespace collapsed; else the explicit string `unknown` (arm has none) | first 64 KiB, 128 characters |
| uptime | `/proc/uptime` (same reader as linux.facts) | 256 bytes |
| disks, inodes | `/proc/self/mountinfo`, then `statfs(2)` on mount points taken from it | first 1 MiB, 4096 lines, **64 filesystems** |

No process, no shell, no network, no environment variable, no write, no root. The action has no parameters, so no path comes from a command; mount
points come from the kernel's own table and are decoded (octal escapes) and refused unless absolute, at most 256 bytes and free of control, format,
private-use or invalid-UTF-8 characters. Each file is `Stat`-checked as regular before it is opened (a FIFO would block); the context is checked between
reads and between `statfs` calls; the run is bounded by the contract timeout (30 s). `statfs` itself runs in its own goroutine with a 5 s deadline, so a hung mount cannot hold the
command. A blocked syscall cannot be interrupted, so a **process-wide gate** (`StatfsGate`) records every call that has not returned: a mount whose call is
still in flight is skipped on later runs (`disk_unreadable`) instead of being called again, and once 4 calls are blocked no `statfs` is started at all
(the disk part is partial; memory, load, CPUs and uptime are still returned). Blocked threads therefore stay bounded (at most 4) across any number of runs,
whatever the filesystem types: the allowlist does not help when an allowlisted fs sits below an NFS/autofs parent or on a suspended ZFS pool. The measurement
is also pinned to the mount point named by mountinfo: it is opened `O_PATH` with `openat2(RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS)` (kernels before 5.6: a
component walk with `O_NOFOLLOW`), `fstat` must report the device `major:minor` of the mountinfo line, and `fstatfs` is called on that handle; a symlink or a
device mismatch is `disk_unreadable`. `golang.org/x/sys/unix` (already in `go.sum`) is now a direct dependency for this.

**Pseudo filesystems are skipped by an explicit allowlist of filesystem types, not a denylist:** only `ext2 ext3 ext4 xfs btrfs f2fs zfs jfs vfat exfat` are
evaluated. `proc`, `sysfs`, `tmpfs`, `devtmpfs`, `cgroup*`, `overlay`, `squashfs`, `fuse*`, `autofs`, `nfs*`, `cifs`, `9p`, `iso9660` and anything unknown are never
touched (image filesystems say nothing about capacity; network and automount filesystems can block). Adding a type is a code change with a test. Mounts of
the same device (bind mounts, a second mount) count once. `disk_max_used_percent` is the fullest evaluated filesystem, **rounded up** as `df` does
(`used*100/(used+avail)`, computed in 128 bits), with its mount point; `inode_max_used_percent` is the fullest among filesystems that report an inode table
(btrfs and vfat report none: unknown, not 0).

### Partial readings and `unknown`

`status` is `ok` when every declared value was read. Otherwise `partial`: `error_code` is the first reason and every value that could not be read is
**absent** from the outputs (never 0, never a guess). A partial result is still a succeeded command (the agent did what it could and said what is missing).
Codes: `meminfo_unavailable`, `meminfo_malformed`, `mem_available_unsupported`, `swap_unsupported`, `loadavg_unavailable`, `loadavg_malformed`,
`cpu_count_unavailable`, `uptime_unavailable`, `uptime_unparseable`, `mountinfo_unavailable`, `mountinfo_malformed`, `mounts_truncated`, `disk_unreadable`,
`disk_stat_invalid`, `no_local_filesystems`, `inodes_unsupported` (the UI has Polish wording for each; a test reads the Go constants). Examples: a kernel
without `MemAvailable` gives total memory and swap but no available memory and `mem_available_unsupported`; a permission error on one mount gives the
others and `disk_unreadable`; a table longer than the bounds gives what was read and `mounts_truncated`; a container root (overlay) gives
`no_local_filesystems` and no disk values. `cpu_model` `unknown` is not an error.

## Hub side

**Stored at ingestion** (as host_facts, docs/dev/facts.md): `host_resources`, one row per host, written by the gateway in the transaction that finishes a
`linux.resources@1` command as `succeeded` (`resourcesFrom`). Unlike facts it also keeps a **partial** reading: `status` `ok|partial`, `error_code`, and
nullable value columns. CHECK constraints make `ok` impossible with a missing value, make `partial` require a code, keep paired values together
(swap total and used; the three loads; disk percent, mount and count) and bound every value; a trigger enforces for every role that the command is
`succeeded`, of the same host, and that a newer row (by `received_at`) is never replaced by an older one. `resourcesFrom` applies the same rules before the
INSERT, so a result that cannot be stored (out of range, `ok` with a missing value, an agent clock more than 24 h from the hub's) is still stored as a
result event and simply is not an observation; it never fails the transaction. A late or resent result of a finished command, and a failed command, change
nothing. Grants (golden file): hub `SELECT`; gateway `SELECT, INSERT, UPDATE(columns)`; nobody deletes.

**Freshness follows the profile**, as the issue asks: `GET /api/v1/hosts/{id}/resources` stale means `received_at` (the hub's clock, not the agent's) older
than the host's **effective `observation_ttl_minutes`** (global default 120, `linux-basic` 60; `profiles.Service.Effective`, resolved with the caller's own
visibility, then `hosts.Service.Resources`). It is judged at read time, so a profile change applies at once; `stale_after_seconds` in the body says which
number was used. This differs on purpose from facts (a fixed 24 h, docs/dev/facts.md): facts change at reboots, resources change by the minute.
`Effective` failing (for example a stored profile that fails its integrity check) makes the route 503 rather than guessing a TTL.

`GET /api/v1/hosts/{id}/resources` (session or token, `host.read`, same visibility as `GET /hosts/{id}`: hidden, missing and malformed ids are all `404
not_found`; anonymous 401): `{host_id, collected:false}` when nothing was stored, else `status`, `error_code`, the values that were read, `observed_at` (agent),
`received_at` (hub), `stale`, `stale_after_seconds`. Additive in the OpenAPI document (a new path and schema; `oasdiff` clean).

## UI and skr

The host card `/servers/{id}` has a second card, "Zasoby serwera", under the facts card, with the same shared states: loading, error, forbidden and
stale-fetch (`ResourceStore`), plus **none yet** (how to collect: run `linux-resources`; the task only reads), **fresh**, **stale** (labelled, with the TTL and
the instruction to run the task again; the old values stay visible) and **partial** (badge and a note naming the reason; every missing value reads "brak
odczytu", never 0). Both times of the reading (agent's clock, hub's clock) are always shown. Memory is shown as used (total minus available) of total in
binary units. The run screen and `run-status` print the same outputs with units. skr: `host-resources <alias|uuid>` resolves the host with the caller's
own visibility, reads the same endpoint and prints the same fields, sanitised line by line. It only reads and starts no task.

## The agent's allow-list stays explicit

An absent allow-list still allows nothing (docs/dev/agent.md). **`linux.resources` version 1 must be added to `allow` explicitly**, like the three NEXT-022
actions. This change does not touch `deployment/package/agent/agent.json`, the installer or the enroll script (`deployment/enroll/sakuraops-enroll.sh`, merged with NEXT-025), which write only
`agent.ping`, `agent.version` and `linux.facts` today: that edit is part of the later P10 integration. Until it is made, an installed agent reports no
`linux.resources@1` in Hello and the hub refuses to plan the task for its hosts (424 `capability_missing`, docs/dev/capabilities.md); the lab agents and the
integration tests list it. The systemd unit's hardening was not changed: `ProcSubset` is not set (the unit already needs `/proc/uptime`), and `statfs` on a
mount point hidden by `ProtectHome=` or `InaccessiblePaths=` is a permission error, reported as `disk_unreadable`, not hidden.

## Threats

| Threat | Answer |
| --- | --- |
| Hostile or odd `/proc` content (huge, malformed, duplicated keys, NaN, overflow, FIFO) | bounded reads, `Stat` before `Open`, parse with explicit ranges, partial result with a code; fuzz targets for mountinfo and meminfo |
| A mount point used as a path to attack the agent | no parameters; points come from mountinfo only, are decoded and checked, only allowlisted fs types are `statfs`'d, at most 64 filesystems; opened without following symlinks and checked against the mountinfo device |
| Hung or network filesystem (also an allowlisted fs below a hung parent) | allowlist; 5 s deadline; process-wide gate: a stuck mount is not called again and at most 4 calls stay blocked; the rest of the reading survives |
| A mount point redirected to another filesystem (symlink, remount) | `openat2` without symlinks, `fstat` device must equal mountinfo's, `fstatfs` on the handle |
| Agent reports values outside the contract | the gateway refuses the result (`result_invalid`) for undeclared or mistyped outputs; observation only after the table's own rules (`resourcesFrom`) |
| An observation for the wrong host or a failed command | trigger (same host, `succeeded`, action `linux.resources@1` read from the envelope), written in the finishing transaction, never from a late result |
| Reading another user's observation | same route rules and visibility as the host (404); column grants; the hub cannot write |
| Mount-point names disclose information (they can contain user names or labels, e.g. `/home/alice`) | the observation is visible to everyone who has `host.read` on the host, as is the host itself; documented, not hidden. Operators should not name mounts after people |
| Agent text in the terminal or the page | `cpu_model` and the mount point are validated on the agent and again on the hub (no control, format, private-use, surrogate or invalid UTF-8), Svelte text interpolation, skr `sanitizeLine` |
| Stale numbers shown as current | freshness on the hub's clock against the profile TTL, labelled, times always shown |

## Tests

Agent: `internal/agent/action/resources_test.go` (normal reading with an exact expected table; over 25 partial cases: each file missing, malformed, oversized, NaN,
negative, duplicate, overflow; swap and MemAvailable absent; statfs permission denied and IO error and nonsense; no inode table; pseudo-filesystem
allowlist with 22 types; malformed and hostile mountinfo lines; a 3000-line table and a 100000-line table bounded; unreadable files through an `fs.FS`;
cancel between reads and between `statfs` calls; `usedPercent` rounding and 64-bit overflow; two fuzz targets), `internal/agent/action/native_test.go`
(registry parity with `task.Availability`). Hub: `internal/gateway/server/resources_test.go` and `resources_gate_test.go` (over 25 refused shapes, the clock window,
the action/version/outcome gate), integration `test/integration/resources_test.go` (a real agent process reads this machine's `/proc`: memory and CPU count
equal the test's own reading; effective TTL and staleness on the hub's clock; 404 matrix and 401; plan refused 424 when the agent did not report the action,
the agent's own `action_not_allowed`; partial readings stored and shown as partial; late and failed results change nothing; table CHECKs, trigger and grants;
upgrade 00028 to 00029 with the privilege matrix diff limited to the new table), `role_grants.golden`. UI: Vitest (`hostResources.test.ts`, `resources.test.ts`,
`resourceCommands.test.ts`, the Go/UI error-code drift test in `results.test.ts`), Playwright `e2e/resources-auth.spec.ts` (owner-SQL seam, none/fresh/stale/partial/
forbidden, axe, skr). Lab: `TestLab/builtin_d0_linux_resources_through_the_full_path` (3 real agents, values compared with the runner's own `/proc`). Mutation
check: removing the pseudo-filesystem filter, the dedup by device, the 64-filesystem bound, the round-up and the statfs gate each fail the unit tests (see the PR).

## Limits and follow-ups

- Real distributions (Ubuntu 22.04/24.04/26.04, Oracle Linux 8/9, Debian 12/13) and `arm64`: NOT RUN; fixtures are fictional but realistic.
- Per-mount detail (`linux.disks`), thresholds/alerts from the profile (`disk_warn_percent`, `load_warn_per_cpu`), history, a scheduled refresh (no scheduler in D0).
- Adding `linux.resources@1` to the packaged `agent.json`, the installer and the enroll script: the later P10 integration.
- zfs `statfs` reports pool-wide numbers per dataset; the dedup is by device id, so several datasets can appear (bounded by 64).
