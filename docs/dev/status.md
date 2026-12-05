# Status and update-audit observations: linux.status@1, linux.updates.status@1 (NEXT-031, NEXT-032, issue #32)

Code: `internal/agent/action/status.go` and `updates.go` (adapters), `internal/task/builtin_contracts.go` (contracts), `internal/task/availability.go`
(accepted actions), `internal/gateway/server/status.go` and `resultcheck.go` (ingestion), `internal/gateway/sqlstore/commands.go` (the write),
`internal/hosts` + `internal/store/hosts.go` + `internal/httpserver/hosts.go` (read, freshness), migration `00032_host_status_updates.sql`
(highest on v2 at merge time was 00031). Contract: `api/openapi/sakuraops.v1.yaml` (`HostStatus`, `getHostStatus`). Tasks `linux-status` v1 and
`linux-updates-status` v1, profile `linux-basic` **version 3** (additive; versions 1 and 2 untouched). UI: `frontend/src/lib/hosts/HostStatusCard.svelte`.

Pattern: as `docs/dev/resources.md`. Both actions are D0, parameterless, read only files that exist on disk, start no process, use no shell, no D-Bus and
no network, write nothing, and work as the non-root sandboxed agent. What an unprivileged reader cannot know is reported as `unsupported` or `unknown`
with a reason code; it is never guessed and never shown as 0.

## Decision: new action ids, not the parameterised design entries

The catalog declares `linux.services.status`, `linux.packages.info`, `linux.reboot.status` (D1) and `linux.certificates.audit`, which take operator-supplied
names or lists, and `linux.updates.audit@1` without cache age. They stay as published and not runnable. Two new parameterless actions with new ids (so `@1`
is their first version) carry the D0 minimum: `linux.status@1` (adapter `linux-status`) and `linux.updates.status@1` (adapter `linux-updates`), with builtin
tasks `linux-status` and `linux-updates-status`. This takes the builtin task count from 18 to 20 and `linux-basic` v3 pins them (it no longer pins
the non-runnable `linux-updates-audit`). docs/04 fixes 18 tasks: **owner decision needed** if the two new tasks should instead be folded elsewhere.
A host created earlier stays on its profile version; see the upgrade steps in docs/dev/resources.md (`PUT /hosts/{id}/profile`, now to version 3).
Agent `allow` must list both actions explicitly (not added to the packaged `agent.json` here; the P10 integration does it).

## linux.status@1

| Output | Source | Notes |
| --- | --- | --- |
| `services_state`, `services_running_count` | cgroup v2: `*.service` directories of `/sys/fs/cgroup/system.slice` whose `cgroup.events` says `populated 1` | at most 2048 units, 512 bytes per file. No cgroup v2: `unsupported` / `cgroup_v2_unavailable`. Unit names are not reported |
| `pkg_manager` | `dpkg` if `/var/lib/dpkg/status` exists; `rpm` if `/var/lib/rpm`, `/usr/lib/sysimage/rpm` or `/etc/redhat-release` exists; else `none` | stat only |
| `packages_state`, `packages_installed_count` | dpkg: stanzas of `/var/lib/dpkg/status` with status `... installed` (streamed, 64 MiB, 1 MiB per line, 200000 packages). rpm: `unsupported` / `rpm_count_unsupported` (the rpm database needs `rpm`, a process) | |
| `reboot_state` | dpkg: `/run/reboot-required` (or `/var/run/...`) exists = `required`, else `not_required`. rpm family: `unknown` / `reboot_unsupported_rpm` (`needs-restarting` is a process) | |

**Not reported, by design:** failed units (they need the systemd manager through D-Bus or `systemctl`; the repo has no exec adapter and none was added),
installed rpm count, key-package versions, certificate expiry (it needs an operator-configured list of paths; the existing `linux.certificates.audit`
takes one and stays a design entry). All are backlog; the host card says so for failed units and certificates.

`status` is `ok` when every part was determined, else `partial` with the first reason in `error_code`. Hence every RHEL-family host is `partial`
(packages unsupported, reboot unknown): honest, and the card shows each part's state.

## linux.updates.status@1 (cache-only)

Never runs apt, dnf or rpm, never refreshes a cache, never touches the network.

| Family | What is derived |
| --- | --- |
| Debian, Ubuntu | installed `name/arch` and version from `/var/lib/dpkg/status` against the highest version of the same `name/arch` in the **uncompressed** `/var/lib/apt/lists/*_Packages` files, compared in dpkg order (epoch, upstream, revision, `~`). `upgradable_count` = packages with a newer cached version; `security_count` = of those, packages whose newest version is listed by a `...-security_...` archive. Bounds: 256 list files, 512 MiB each, 1 GiB total. Compressed lists only: `unknown` / `apt_lists_compressed`; none: `apt_lists_missing` |
| RHEL, Oracle Linux | `cache_age_seconds` from the newest `repomd.xml` under `/var/cache/dnf` (or yum); counts `unknown` / `rpm_db_unreadable` (the installed set is in the rpm database); no cache: `dnf_cache_missing` |

`cache_age_seconds` is the age of `/var/lib/apt/periodic/update-success-stamp` when present, else of the newest list file: a lower bound of the last
refresh, shown as "wiek pamięci podręcznej". Not modelled (so the count can differ from `apt upgrade`): pins and holds, phased updates, held-back or
kept-back packages, new dependencies. `updates_state` is `ok` or `unknown`; counts exist exactly when `ok`.

## Hub side

`host_status` and `host_updates`, one row per host, written by the gateway in the transaction that finishes a succeeded `linux.status@1` /
`linux.updates.status@1` command. `statusFrom` / `updatesFrom` validate untrusted agent output before the INSERT (enums, ranges, a count exists exactly when its
state is `ok`, `ok` forbids unknown parts, security count at most upgradable, error code charset, observation time within 24 h of the hub clock); an invalid
reading is stored as a result event only and is not an observation. The table CHECKs repeat the rules; one trigger function (`host_observation_guard`, per table
parameter) checks that the command is succeeded, of the same host and of the right action at version 1, read from the signed envelope; newer rows by hub
time are never replaced by older. Grants: hub `SELECT`; gateway `SELECT, INSERT, UPDATE(columns)`; nobody deletes (golden file updated).

`GET /api/v1/hosts/{id}/status` (session or token, `host.read`, same visibility as the host; 404 for hidden, missing, malformed; 401 anonymous) returns
`{host_id, system, updates}`; each part is `{collected:false}` or the reading with `stale` (hub clock against the host's effective
`observation_ttl_minutes`) and `stale_after_seconds`.

## UI

Host card `/servers/{id}`: "Usługi, pakiety i aktualizacje" under the resources card, with loading, error, forbidden and stale-fetch states, "none yet" per part
(with a hint when the host's profile is older than `linux-basic` v3), fresh, stale, partial and unknown/unsupported labels, both clocks, and fixed notes
for failed units and certificates. The run screen prints the new outputs with Polish labels. No skr command yet (backlog).

## Threats

| Threat | Answer |
| --- | --- |
| Hostile dpkg status or apt lists (huge, binary, long lines, bad versions) | stat-before-open, size limits, line limit, package and file count limits, context checks every 8192 lines, malformed = `unknown` with a code; fuzz on the version comparator |
| Lying agent | gateway validation, table CHECKs, trigger on action and version, observation time window |
| Cache refresh or install by the audit | none: no process, no network, no write; the adapter has only read access through `fs.FS` |
| Stale numbers shown as current | freshness on the hub clock, labelled; both times shown |
| Information disclosure | counts only; no package or unit names leave the host; same visibility as the host |

## Tests

Agent: `status_test.go`, `updates_test.go` (fixtures through `fstest.MapFS`: dpkg status, apt lists with and without security archive, reboot-required, dnf cache
mtimes, compressed lists, malformed and oversized input, version comparator table plus a fuzz target, cancelled context, outputs against the contract),
`native_test.go` (registry parity). Hub: `internal/gateway/server/status_test.go` (over 25 refused shapes, action and version gate), integration
`test/integration/status_test.go` (a real agent reads this machine; freshness, 404 matrix, 401; capability refusal; table invariants, trigger, grants; upgrade 00031 to 00032),
`role_grants.golden`. UI: Vitest `hostStatus.test.ts`.

## Limits and backlog

- NOT RUN: real Ubuntu 22.04/24.04 and Oracle Linux 8/9 hosts (fixtures are fictional but realistic; the integration test reads the CI machine).
- Backlog: failed units (needs an exec or D-Bus decision), rpm installed count and RHEL reboot answer, certificate expiry for configured paths, key-package versions,
  compressed apt lists, security count for dnf (updateinfo), skr `host-status`, history, scheduling, adding both actions to `agent.json`, the installer and enroll script.
