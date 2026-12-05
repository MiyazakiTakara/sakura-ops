# The local full-stack lab (NEXT-020)

Code: `scripts/lab.sh` (process manager), `test/lab/labctl` and `test/lab/labkit` (Go helper: public-API client, seed, simulated agents, boundary checks), `test/lab/*_test.go`
(build tag `lab`), `mk/lab.mk`. Design context: docs/17-testing.md ("Lab"), docs/20-threat-model.md, docs/dev/compose.md (the Docker stack is the *deployment-shaped*
developer stack; this lab is the *whole-product* one).

The lab runs **everything as separate non-root processes on 127.0.0.1 and Unix sockets**, from the repository's own binaries, with no docker, no root and no system
installation. It exists to answer "does the whole thing work together, and is every boundary where the design says it is" on one machine, repeatably, before the VM
matrix of P09. It is a lab: fictional hosts, throwaway data, nothing here is a production profile.

## Prerequisites

- Linux, `bash`, `curl`, `setsid` and `flock` (util-linux), `go` in `PATH` (the script builds the binaries into the lab directory), `shellcheck` for `make lab-lint`.
- A PostgreSQL **server** binary set (`initdb`, `pg_ctl`, `postgres`, `psql`; developed against 18, which is what the pinned image ships): `SAKURAOPS_LAB_PG_BIN=/usr/lib/postgresql/18/bin`
  (or `-pg-bin`), otherwise `initdb` from `PATH`, otherwise the newest `/usr/lib/postgresql/*/bin`. No server is installed or started by the system; the lab starts its own cluster.
- Never root: `lab.sh` refuses (every component refuses too). The lab directory defaults to `bin/lab/default` (git-ignored); keep the absolute path under 70 characters
  (Unix socket paths are limited to about 107 bytes). Never put it in a shared temporary directory.

## Commands

```
scripts/lab.sh up     [-dir DIR] [-agents N] [-hub-port P] [-gateway-port P] [-enroll-port P] [-pg-bin DIR] [-no-build]   # N real agents (0-20, default 2)
scripts/lab.sh status [-dir DIR]
scripts/lab.sh logs   [-f] [-dir DIR] COMPONENT        # postgres signer issuer gateway worker hub agent-lab-sim-01 ... migrate issue admin
scripts/lab.sh smoke  [-dir DIR]                       # publish a custom two-step task, plan it as the operator, run it on every real agent, assert success
scripts/lab.sh stop|start|kill [-dir DIR] COMPONENT    # one component: graceful stop, (re)start, SIGKILL (fault injection)
scripts/lab.sh down   [-dir DIR] [-purge]              # graceful stop in reverse order; -purge deletes the directory (only one carrying the lab's marker file)
make lab-up lab-smoke lab-down lab-lint                # the same with LAB_DIR=...
make lab-test                                          # the automated scenarios below (starts and removes its own lab)
```

`up` is idempotent and safe to repeat: existing processes are left alone (their executable is checked through `/proc`, so a recycled pid is never signalled), existing keys, secrets
and certificates are kept, roles and migrations are re-applied (both idempotent), the seed only creates what is missing. It refuses a port that something else holds. If it
fails half way it stops what it started and keeps the data and the logs. Two commands on one lab are serialised by a lock.

`up` prints a summary and nothing secret: the hub URL, the administrator's name, the **path** of the 0600 password file, the process ids and the log directory.

### What `up` does

1. initdb of a throwaway cluster (`scram-sha-256`, **`listen_addresses` empty = no TCP at all**, Unix socket in a 0700 directory, `fsync=off` because the data is disposable),
   `pg_stat_statements` when the build has it; a database `sakuraops`.
2. Generated 32-hex passwords for the superuser and the six roles (files 0600, passed to `db/bootstrap/roles.sql` through its `*_PASSWORD_FILE` variables and to the
   superuser's `psql` through a 0600 `.pgpass`; never on a command line or in the environment), DSN files 0600, the migrator, `db/bootstrap/roles.sql`.
3. Signer key (`sakuraops-signer keygen`), issuer CA (`sakuraops-issuer init-ca`), gateway server CA and certificate (`sakuraops-gateway init-tls -name gateway.lab.test,127.0.0.1`, CA key discarded).
4. signer, issuer (Unix sockets 0660, `-allowed-uid` = the lab user), gateway (`127.0.0.1:<port>`, mTLS), worker, hub (`-listen 127.0.0.1:<port>`, `-public-origin http://127.0.0.1:<port>`,
   `-insecure-dev-cookies`, which the hub only accepts on loopback). Every process starts with an empty environment (`env -i`) in its own session.
5. The lab administrator (`sakuraops-server admin bootstrap -password-file`), then the seed through the **public API** as that administrator: the operator `lab-operator`
   (global `operator` role, password in `secrets/operator_password`), hosts `lab-sim-01...` (environment `lab`), their agent identities, and an `agent.json` per host.
6. Certificates for the agents through the **real issuer socket** (`scripts/lab-issue-agent-cert.sh`: `sakuraops-agent keygen-csr` then `sakuraops-issuer request`, so the issuer's
   peer-uid, identity, host, environment, profile and key-reuse checks all apply), then N real `sakuraops-agent` processes (state directory 0700 each, pinned signer key, pinned
   gateway CA and name). It waits until the hub reports every agent `online`.

## What is real and what is simulated

| Part | In the lab |
| --- | --- |
| PostgreSQL, migrations, six roles and their grants | real (local binaries, throwaway cluster, Unix socket only) |
| hub, worker, signer, issuer, gateway, agent | the real binaries as separate processes; the same flags a deployment would use |
| mTLS to the gateway, issuer-signed agent certificates, revocation, fencing, delivery, results | real |
| Hosts | fictional; "host" = a directory and an agent process on this machine |
| **Simulated agents** (`labkit.StartFleet`, used by `make lab-test`) | the real agent **core** (verification, policy, journal, simulator action) and the real **transport** (mTLS to the real gateway), as goroutines of the test process with their own state directories, keys and issuer certificates. Not simulated by anything fake; only the process boundary and the kernel clock check (adjtimex, a property of the real binary) differ |
| Actions | `sakura.simulator.echo@1` (no OS effect; the lab starts every component with `-simulator lab` and its agents with `"simulator": true`, issue #105, docs/dev/simulator.md) and, since NEXT-022, `agent.ping`, `agent.version` and `linux.facts` on the REAL agent processes (their `agent.json` allows them); the simulated fleet stays on the simulator. Other adapters: P10 |
| Browser | not part of the automation (Playwright runs against its own server, docs/dev/e2e.md); a human can use the lab hub, see below |

### Lab-only shortcuts that later stages replace

| Shortcut | Replaced by |
| --- | --- |
| The 3 real agents' hosts become `active` through one `UPDATE sakuraops.hosts` as the cluster's superuser (`scripts/lab.sh`, `labkit.Lab.Activate`). A host that enrolls (`TestLabEnrollment`) becomes `active` by the first accepted mTLS stream, with no superuser | the same enrollment path for them |
| Agent keys and certificates of the 3 real agents and the simulated fleet are produced by the lab script / test through the issuer socket (the issuer accepts the `lab` environment only by default). A separate real agent enrolls through the whole path in `TestLabEnrollment` | enrollment for real hosts (installer NEXT-025) |
| The hub runs with `-insecure-dev-cookies` over plain HTTP, legitimate only because the listener is loopback | TLS in front of the hub and `__Host-` cookies (deployment profiles) |
| Gateway server certificate: generated by `init-tls`, valid 30 days, CA key discarded; agent certificates valid 7 days | the distribution ADR and P08 |
| `fsync=off`, `max_connections=200`, `-poll 1s`, heartbeat 5 s | production defaults (the gateway's recheck interval stays at its default 5 s) |
| One gateway and one worker instance | multi-instance operation is not exercised |

## `make lab-test`: the automated scenarios

`test/lab/*_test.go`, build tag `lab` (so `go test ./...` never starts it). `TestMain` runs `scripts/lab.sh up` in `bin/lab/t<n>` with random free loopback ports and 3 real agents,
and `down -purge` afterwards (`SAKURAOPS_LAB_KEEP=1` keeps it; `SAKURAOPS_LAB_DIR=...` runs against an existing lab with at least 3 agents and removes nothing).
`SAKURAOPS_LAB_FLEET=N` changes the simulated fleet (default 50, at most 100). One ordered test, `TestLab`, with subtests (`-run 'TestLab/revoke'`):

| Subtest | Asserts |
| --- | --- |
| `setup...` | the 3 real agents are `online` in the hub's API; the administrator publishes a custom two-step `sakura.simulator.echo` task (re-confirming the password) |
| `happy_path_three_real_agents` | the operator plans and runs it on all 3 hosts; the run is `succeeded`, every host run and step and command `succeeded`; the agents' result outputs (`echo` = `first`, `second`) are in the stored result events (the public API deliberately shows states, not output values: typed results are NEXT-022); the endpoints the skr terminal uses answer; audit rows `task.publish`, `plan.create`, `run.create` exist and are readable through `GET /api/v1/audit` |
| `builtin_d0_adapters_linux_facts_and_agent_version_through_the_full_path` | NEXT-022: `linux-facts` on all 3 real agents (hub, worker, signer, gateway, agent process): typed `os_id`, `os_version`, `kernel`, `arch`, `boot_id` equal what the RUNNER reads with its own code from `/etc/os-release`, `uname` and `/proc`, uptime within the measured window, `status` ok; `GET /hosts/{id}/facts` shows the same, fresh, for every host (3 `host_facts` rows); `agent-version` reports the binary's own version, build and `protocol_compatible=true`; `agent-ping` has no `latency_ms` or `last_seen` and carries the hub's measurement; a builtin without an adapter (`linux-updates-audit`) is refused at planning |
| `builtin_d0_linux_resources_through_the_full_path` | NEXT-030: `linux-resources` on all 3 real agents: `mem_total_bytes` and `cpu_count` equal what the RUNNER reads from `/proc/meminfo` and `/proc/stat` with its own code; `status` is `ok`, or `partial` with a stated `error_code` (a container root is overlay, which is deliberately not evaluated: then the disk values are absent); `GET /hosts/{id}/resources` shows the same, fresh, with both clocks and the TTL; 3 `host_resources` rows. The lab agents list `linux.resources` in `allow` (`labkit/seed.go`) |
| `builtin_d0_linux_status_and_updates_through_the_full_path` | NEXT-031/032: `linux-status` and `linux-updates-status` on all 3 real agents; package manager, installed package count and reboot state equal what the RUNNER reads (`/var/lib/dpkg/status`, `reboot-required`); `status` is `ok`, or `partial` with the exact `error_code` the runner's state implies (no cgroup v2, no dpkg, apt lists missing or compressed: then no update counts); `GET /hosts/{id}/status` shows the same for both parts, fresh; 3 `host_status` and 3 `host_updates` rows. The lab agents list `linux.status` and `linux.updates.status` in `allow` |
| `TestEveryRegisteredD0ActionHasALabScenario` | NEXT-036: every action the agent registers (`internal/agent/action`) must have its builtin task (`linux.facts` → `linux-facts`) run by `scenario_test.go`; a new adapter without a lab scenario fails `make lab-test` |
| `network_boundary_and_no_root_real_processes` | see below |
| `rbac_negatives` | a viewer cannot plan (403); an operator scoped to one group plans a host of that group (201), a host outside it is 404, a mixed list is 404 (all or nothing); anonymous is 401 |
| `replay_tamper_and_foreign_envelope...` | with the agent stopped, `sakuraops-agent offer-file` feeds the REAL agent core the stored envelope of a finished command (answer `duplicate`, state `succeeded`, not executed again), a flipped signature byte and a flipped envelope byte (`bad_signature`), and another host's envelope (`wrong_host`); the journal still shows exactly one start per command. This uses the agent's own lab hook, not a gateway seam: the gateway's push seam (`-tags gatewaylab`) is in-process only and the real gateway binary never contains it |
| `revoke_identity_mid_lab` | revoking one agent identity closes its stream within the gateway's 5 s recheck bound (asserted at 8 s; measured about 3 s, reason `certificate_revoked`); a new run for that host ends `blocked` (`agent_not_enrolled`); the others run unaffected |
| `kill9_stopped_agent...` | deterministic: the agent is frozen with SIGSTOP, a run is started, the command reaches `offered`, the agent is killed with SIGKILL and restarted; the gateway re-offers the same bytes on the new epoch, the run succeeds and every command started exactly once |
| `kill9_agent_racing_a_run...` | five times: SIGKILL the agent as soon as a command is `acked` or `running`, restart it, wait for the end. Contract: `succeeded` through resend of the journaled result, or `unknown` when it died while running (never success without execution, docs/dev/agent.md); never two starts of one command in the agent journal. The outcome counts are logged (the echo action finishes in microseconds, so the usual window hit is "result journaled, not yet acknowledged") |
| `gateway_down_runs_wait_then_complete` | with the gateway stopped for 8+ s a started run stays non-terminal and no command advances; after the restart the agents reconnect (backoff) and the run succeeds within the command's 120 s validity |
| `simulated_fleet` | 50 simulated agents are created (public API), certified (issuer socket), connected and `online`; a 2-step run across all 50 hosts succeeds; wall time, database transactions/s and statements/s during the run are logged (lab numbers, not an SLA); the boundary checks run again with the fleet connected |

### Network boundary and no-root checks

Implemented in `labkit.CheckProcesses` / `CheckFiles` from `/proc` and the lab directory only (no `ss`, no privileges: sockets are mapped through `/proc/<pid>/fd` inodes to
`/proc/net/{tcp,tcp6,udp,udp6,unix}`), with unit tests that open real loopback, wildcard and UDP sockets and require the checker to see them. They fail the test on:

- any lab process (PostgreSQL's postmaster and all its backends included) with a real or effective uid of 0, or not the lab user;
- **hub**: listening TCP sockets other than exactly `127.0.0.1:<hub port>`; **gateway**: other than exactly `127.0.0.1:<gateway port>`;
- **agent** (real processes and the simulated fleet's process): any listening TCP or UDP socket; any established TCP connection to anywhere but the gateway address (the test process may also hold its API connections to the hub);
- **signer, issuer, worker**: any listening TCP/UDP socket or any TCP connection at all; the signer and issuer must listen on their Unix socket, mode **0660**, owned by the lab user;
- **PostgreSQL**: any TCP/UDP socket, listening or not;
- any listener that is not bound to a loopback address, any UDP socket anywhere;
- no generated password in any component log or in the command line or environment of any lab process, no private key material in a log;
- modes: the lab directory, `secrets/`, `run/`, `logs/`, key and state directories, `pg/`, `pg/sock`, `pg/data` and every agent directory and state directory 0700; `signer.key`, `ca.key`, `server.key`, every
  secret and DSN file, every `agent.key` and `agent.json` 0600.

## `TestLabEnrollment` (NEXT-023)

The lab runs the enrollment listener as its own process, `sakuraops-enroll` (component `enroll`, `-enroll-port`, HTTPS 127.0.0.1, its own certificate `enroll-tls/`, pinned by the agent through `enroll-tls/server-ca.crt`, its own
database role `sakuraops_enroll` and DSN file `secrets/enroll_database_url`); it talks to the issuer socket, whose `-allowed-uid` is the invoking user (everything in the lab runs as it). The hub serves the browser API only (issue #99). `go test -tags lab -run TestLabEnrollment ./test/lab/` (part of `make lab-test`, after `TestLab`) runs the REAL `sakuraops-agent enroll` process with an empty environment:
`full_path_real_agent` (invite through the public API, token in a 0600 file, claim, the fingerprint is read from the AGENT'S OWN OUTPUT and typed into `approve`, certificate from the real issuer, key 0600 and
certificate/config modes checked, then `sakuraops-agent run`: mTLS stream online, enrollment and host `active`, the token absent from every log, the audit trail and the agent output, a second enroll refused),
`wrong_fingerprint_blocks` (422, no identity, no certificate, the waiting agent exits 6 after a revoke) and `expired_invite_is_refused` (a 60 s invite, real wait of 62 s, exit 6 and `invite_expired`).
The network-boundary check expects the hub to listen on exactly one loopback TCP port (the browser API) and `enroll` on exactly one (the enrollment listener).

## Reaching the hub UI for manual QA

The hub listens on `127.0.0.1` only, and login over plain HTTP is accepted only there. From your own machine open a tunnel and browse locally:

```
ssh -N -L 18480:127.0.0.1:18480 <user>@<dev-host>          # the hub port printed by `up` (default 18480)
# browser: http://127.0.0.1:18480   user lab-admin; the password is in <lab dir>/secrets/admin_password (read it on the dev host, never paste it into chat or an issue)
```

The embedded UI exists only if the hub binary was built after `make web-build` (otherwise application routes answer 503 `frontend_not_built`; the API and `/healthz` work).
The manual acceptance list is [`manual-qa.md`](manual-qa.md); the lab gives it real hosts, real agents and real runs to look at. The gateway port stays on the dev host.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `no PostgreSQL binaries found` | set `SAKURAOPS_LAB_PG_BIN` to the directory with `initdb`, `pg_ctl`, `postgres`, `psql` |
| `port 127.0.0.1:N is in use` | `-hub-port` / `-gateway-port`; or an older lab is still up: `scripts/lab.sh down -dir <dir>` |
| `-dir is too long` | Unix socket path limit; use a shorter directory |
| `admin bootstrap failed ... an administrator may exist` | the database already has users but the password file is gone; `down -purge` and start again |
| `certificate for lab-sim-NN failed` | the log is `logs/issue.log`; a key without a certificate (or the reverse) from a half-finished earlier run: delete `agents/lab-sim-NN` and `up` again (the identity is then created anew; the old one stays active in the database, so for a clean slate use `down -purge`) |
| an agent is not `online` | `scripts/lab.sh logs agent-lab-sim-NN`; the gateway log shows the handshake refusal (`logs gateway`); a gateway certificate older than 30 days must be regenerated: `down -purge` |
| the hub answers 503 `frontend_not_built` | build the SPA first (`make web-build`) and `up` again (rebuilds the binary) |
| lab test fails halfway | `SAKURAOPS_LAB_KEEP=1 make lab-test`, then read `bin/lab/t<n>/logs/*.log` and `scripts/lab.sh down -dir ... -purge` |

## Onboarding QA matrix

Which test covers which onboarding scenario (two distributions, unreachable host, wrong CA, fingerprint, expired and replayed token, clone, no root, no listener) and what is NOT RUN: [`lab-qa-onboarding.md`](lab-qa-onboarding.md) (NEXT-028).

## Limits

One machine, one gateway, one worker, one OS. **No VM or OS matrix** (Ubuntu / Oracle Linux, SELinux, systemd units, packaging): that is P09. Enrollment is exercised for one real agent at a time; the installer script (NEXT-025) and updates are not.
No load beyond ~50 simulated agents; the numbers are measurements of this lab, not capacity claims. Browser behaviour is covered by Playwright (docs/dev/e2e.md), not here.
The race with `kill -9` is a race by nature; the deterministic variant (SIGSTOP then SIGKILL) covers the path the race usually misses, and `unknown` after a kill during the one-action execution is
covered by the agent's unit tests rather than forced here.
