# Lab central deployment with Compose (NEXT-046L, #105)

**LAB ONLY. Not production ready. P14 is not complete. The homelab VM was NOT RUN: nobody on the project, human or agent, has run this on the
target Ubuntu 24.04 VM yet; everything below was exercised in CI and locally on disposable runners only.**

This is the design of the whole of #105 and the status of each part. It is a subset of NEXT-046/047 (#36) moved ahead of P09 by the owner
(decision 2026-12-02). It does not close P14 and does not replace the production profile.

| Part | Content | Status |
| --- | --- | --- |
| **A** | Isolated topology (hub, PostgreSQL, one-shot role bootstrap, one-shot migrate, worker, signer, gateway, issuer), per-service identities, secrets and networks, health and start order, lab secret and key generator, CI job `Lab Compose` | **This PR.** Implemented; CI result in the PR. |
| **B** | TLS for the UI with owner-provided certificate files, L4 mTLS passthrough for the gateway, secure first-admin bootstrap, install, update, backup, rollback | Designed here (section "Part B"), **not implemented** |
| **C** | Separate enrollment process (#99) | Designed here (section "Part C"), **not implemented**, blocked on #99 |

Files of part A: `deployment/compose/compose.lab.yaml`, `deployment/docker/lab.Dockerfile` (plus the existing `hub.Dockerfile` targets `hub` and
`migrator` and `postgres.Dockerfile`), `cmd/sakuraops-probe` (the health probe), `scripts/lab-secrets.sh`, `scripts/lab-compose-check.sh`,
`internal/labdeploy` (static policy and its tests), `test/labdeploy/labapi` (CI API probe), `.github/workflows/lab-compose.yml`.

## What it is and what it is not

It is a way to run the real SakuraOps processes on ONE VM as separate, unprivileged, read-only containers with their own database roles,
secrets and networks, so that the owner can look at the product on a dedicated lab VM. It is not:

- a production profile (no TLS in front of the UI yet, no backups yet, no signed release, no pinned image digests of our own images yet);
- a statement that the VM matrix (P09) or the owner's real install was done: that is **NOT RUN**;
- exposure to a network: everything is loopback by default and the file offers no LAN switch.

## Topology

```
                         host (Ubuntu 24.04 lab VM)             nothing listens on 0.0.0.0 of the host
                         ----------------------------------------------------------------------------
   127.0.0.1:8080  --->  [hub_edge: no masquerade]                  127.0.0.1:8443  --->  [gw_edge: no masquerade]
                              |                                                                |
                           +--+--+                                                         +---+---+
                           | hub |  10002                                                  |gateway|  10005
                           +--+--+  plain HTTP :8080 in the container                      +---+---+  mTLS 1.3 :8443, terminated here
                              |                                                                |
                        [db_hub, internal]                                              [db_gateway, internal]
                              |                                                                |
   [db_worker, internal] --- +----------------------- postgres (10001) ------------------------+--- [db_signer, internal]
        |                                      pgdata (named volume)                                         |
     +--+---+            [db_issuer, internal] -----+       [db_setup, internal]: db-bootstrap, migrate  +--+---+
     |worker|  10003                              +--+---+                                              |signer|  10004:10010
     +--+---+                                     |issuer|  10006:10011                                 +--+---+
        |                                         +--+---+                                                 |
        |   Unix socket, volume signer_run (0660, group 10010)                                             |
        +---------------------------------------------------------------------------------------------------+
                                  issuer_run volume: socket reserved for the enrollment process of part C (nobody connects in part A)
```

Rules the picture encodes (all enforced by `internal/labdeploy`, see "Tests"):

- Every database client has its OWN internal network with PostgreSQL. A service therefore reaches PostgreSQL and nothing else: the signer
  cannot resolve or reach the hub, the gateway, the worker or the issuer, and has no route to the internet. (`internal: true` networks have no
  gateway.)
- Only two networks are not internal, `hub_edge` and `gw_edge`, because Docker cannot publish a port from an internal network. IP masquerading is
  off on both (`com.docker.network.bridge.enable_ip_masquerade: "false"`). That removes NAT only, **not routing**: replies from the internet cannot
  come back, so a connection to 1.1.1.1 times out (CI checks exactly that with a throwaway container), but the host and the LAN remain reachable at
  the IP level from these two networks, and nothing here blocks egress by policy. Only the hub and the gateway are on them. A real egress block is a
  host firewall rule in the `DOCKER-USER` chain; that is an owner decision, this repository adds no firewall rule and the scripts never touch one.
- The signer and the issuer have no network listener at all: they serve a Unix socket. The worker reaches the signer through a named volume that holds
  only that socket.

## Ports

| Port | Where | Bound to | Why |
| --- | --- | --- | --- |
| `8080` | hub (plain HTTP in the container) | `127.0.0.1:${SAKURAOPS_LAB_HUB_PORT:-8080}` only | UI and API. Plain HTTP stays on loopback; TLS in front of it is part B. |
| `8443` | gateway (mTLS 1.3, terminated by the gateway) | `127.0.0.1:${SAKURAOPS_LAB_GATEWAY_PORT:-8443}` only | Agent endpoint. LAN exposure is an explicit opt-in, see below. |
| `5432` | PostgreSQL | none (no `ports:`) | Reachable only on the internal `db_*` networks. |
| none | worker, signer, issuer | none | Sockets and outbound database connections only. |

The bind address `127.0.0.1` is written into the file and cannot be changed by an environment variable; that is deliberate. Making a port reachable
from the LAN is **not part of this PR**: it will be a separate override file in part B that (a) requires the TLS front for the UI, (b) refuses plain HTTP
for anything that carries a password or token, and (c) is never applied by the installer unasked. The compose file changes no firewall; the host
firewall is the owner's and is not touched by anything here.

## Identities: user, uid, filesystem, network, secrets

Every container runs with a numeric non-root `user:` that no other service shares, `read_only: true`, `cap_drop: [ALL]`, no `cap_add`,
`no-new-privileges`, no `privileged`, no host network or namespace, no device, no Docker socket, a `pids_limit` and `restart: unless-stopped`
(`restart: "no"` for the two one-shots). The uid numbers are fixed because the secret files are owned by them (next section).

| Service | uid:gid | Writable filesystem | Networks | Secrets (files, 0400, owned by this uid) | Image |
| --- | --- | --- | --- | --- | --- |
| `postgres` | 10001:10001 | volume `pgdata` at `/var/lib/postgresql`; tmpfs `/tmp` and `/var/run/postgresql` (noexec, nosuid) | all six `db_*` | `postgres_password` | derived from the pinned official image, `gosu` removed (`postgres.Dockerfile`) |
| `db-bootstrap` (one-shot) | 10001:10001 | tmpfs `/tmp` | `db_setup` | `postgres_pgpass` (admin password as a `.pgpass` file), the six `*_password` files | same image as `postgres` (it ships `psql`) |
| `migrate` (one-shot) | 10007:10007 | none | `db_setup` | `migrator_database_url` | `hub.Dockerfile` target `migrator` (distroless, one binary) |
| `hub` | 10002:10002 | none | `db_hub`, `hub_edge` | `app_database_url` | `hub.Dockerfile` target `hub` (distroless, embedded UI) |
| `signer` | 10004:10010 | volume `signer_run` (the socket) | `db_signer` | `signer_key`, `signer_database_url` | `lab.Dockerfile` target `signer` (distroless) |
| `issuer` | 10006:10011 | volume `issuer_run` (the socket) | `db_issuer` | `issuer_database_url`, `issuer_ca_key`, `issuer_ca_crt` | `lab.Dockerfile` target `issuer` |
| `gateway` | 10005:10005 | none | `db_gateway`, `gw_edge` | `gateway_database_url`, `gateway_tls_key`, `gateway_tls_crt`, `gateway_client_ca` | `lab.Dockerfile` target `gateway` |
| `worker` | 10003:10003 | none (signer volume mounted read-only) | `db_worker` | `worker_database_url` | `lab.Dockerfile` target `worker` |

uid 10008 is reserved for the enrollment process of part C (it is the one peer uid the issuer accepts, `-allowed-uid 10008`). gid 10010 is the
signer socket group (the signer's primary group, the worker's supplementary group); gid 10011 the issuer socket group (for part C).

The runtime images contain exactly one SakuraOps binary and the probe `sakuraops-probe`; they have no shell, no package manager and no data, key,
certificate or password (CI runs `/bin/sh` in each image and expects it to fail). The binaries are built without build tags: `lab.Dockerfile` fails the
build if `go version -m` reports any tag or the string `gatewaylab` is in a binary, and CI repeats the check on the built images. All base images are
pinned by digest, the same digests as `hub.Dockerfile` (a test fails if the two files drift apart).

`restart: unless-stopped` plus Compose `depends_on` conditions give the start order: `postgres` (healthy) -> `db-bootstrap` (completed successfully) ->
`migrate` (completed successfully) -> `hub`, `signer`, `issuer`, `gateway` -> `worker` (also needs the signer healthy). A failed bootstrap or migration
therefore leaves every service in `created`.

### Health and readiness

| Service | Check | Meaning |
| --- | --- | --- |
| `postgres` | `pg_isready` | accepts connections |
| `hub` | `sakuraops-server -healthcheck` (`/healthz`) | process serving. **Readiness** (`/readyz`: database reachable, schema current) is asserted by the CI job from outside; the container check is liveness only. |
| `signer`, `issuer` | `sakuraops-probe socket PATH` | the Unix socket exists (the process created it only after loading its key, role and configuration) |
| `gateway` | `sakuraops-probe tcp 127.0.0.1:8443` | the TLS listener accepts connections (the process had already verified its certificate, CA bundle, role and schema) |
| `worker` | `sakuraops-probe signer-info SOCKET` | end to end: the worker's own uid and group can reach the signer and get an answer |

Every one of these programs refuses to start (exit 3) on a configuration error, so a healthy container is a configured one.

## Secrets and keys

Compose file secrets outside Swarm are bind mounts that keep the host file's owner and mode and ignore `uid`/`gid`/`mode`. So the isolation is made
on the host: `scripts/lab-secrets.sh` creates **every secret as its own file, mode 0400, owned by the uid of the one service that reads it**. A container
mounts only the files it lists; even if a file were mounted by mistake another uid could not read it. No secret is ever an environment value
(environment variables hold file paths such as `POSTGRES_PASSWORD_FILE`, `PGPASSFILE`, `SAKURAOPS_*_PASSWORD_FILE`).

```
sudo scripts/lab-secrets.sh /srv/sakuraops-lab/secrets        # on the VM, once; the directory must not exist
export SAKURAOPS_LAB_SECRETS_DIR=/srv/sakuraops-lab/secrets
```

- It refuses to overwrite or reuse anything: the directory must not exist, must be outside the repository, and nothing is ever written to an
  existing path. On any failure it removes the directory it created.
- It needs root only to `chown` each file to its service uid. The directory itself (0700) belongs to the user who ran `sudo` (`SUDO_UID`), who can
  run `docker compose` (it only stats the files) but cannot read them.
- Passwords are 32 random bytes in hex from `/dev/urandom`; nothing is derived from, copied from or shared with the dev stack (`make dev-secrets`) or
  any test or e2e fixture. A test greps the output and the files for the known fixture values. Nothing is printed except a count of files; the
  passwords never appear on a command line.
- The keys are made by the repository's own binaries, run from the freshly built lab images as a non-root uid (10007, owner of the staging directory only), with `--pull never`, no network, no capability and a read-only filesystem
  (or from `--bin-dir` in tests).
- **No production or long-lived release key is generated.** The gateway server certificate is valid 90 days, the issuer CA 365 days, the signer key
  is a lab command-signing key. `public/LAB-ONLY.txt` says so. The release signing key of ADR-0004/0005 is an offline owner key and never exists
  here.

| File | Holds | Owner uid | Mounted by |
| --- | --- | --- | --- |
| `postgres_password` | admin password | 10001 | `postgres` |
| `postgres_pgpass` | the admin password as `.pgpass` | 10001 | `db-bootstrap` |
| `migrator_password` ... `worker_password` (six) | role passwords (the bootstrap sets the roles from them) | 10001 | `db-bootstrap` |
| `migrator_database_url` | DSN of `sakuraops_migrator` | 10007 | `migrate` |
| `app_database_url` | DSN of `sakuraops_app` | 10002 | `hub` |
| `signer_database_url` / `issuer_database_url` / `gateway_database_url` / `worker_database_url` | DSN of the matching role | 10004 / 10006 / 10005 / 10003 | the matching service |
| `signer_key` | Ed25519 command-signing key | 10004 | `signer` only |
| `issuer_ca_key`, `issuer_ca_crt` | lab agent CA key and certificate | 10006 | `issuer` only |
| `gateway_tls_key`, `gateway_tls_crt` | gateway server key and certificate | 10005 | `gateway` only |
| `gateway_client_ca` | a copy of the issuer's CA **certificate** (public), the pinned agent CA bundle | 10005 | `gateway` only |
| `public/` (not a secret, not mounted) | `issuer-ca.crt`, `gateway-server-ca.crt` (to pin in `agent.json` `gateway.server_ca`), `signer-key-id.txt`, `LAB-ONLY.txt` | the invoking user | nobody |

### Who holds which key

- **Signer key**: only in `signer_key`, only in the `signer` container. The hub, worker, gateway and issuer have no path to it. The worker asks the
  signer over the socket; the signer checks the peer uid (`SO_PEERCRED`, only 10003) and its own database role.
- **Issuer CA key**: only in `issuer_ca_key`, only in the `issuer` container. The gateway has the CA **certificate** only, as its pinned client CA.
  The hub has neither and, since enrollment is not configured in part A (no `-enroll-*`, no `-issuer-socket`), cannot ask the issuer for anything.
- **Gateway**: its server key and certificate and the client-CA bundle. Two independent roots as in docs/dev/gateway.md: the issuer's agent CA
  (agents -> gateway) and the gateway's server CA (the CA key is discarded by `init-tls`; its certificate is in `public/`).
- **Database passwords**: one per role. The only container that sees all of them is the one-shot `db-bootstrap`, which also holds the admin password
  (it needs both to create the roles). It exits after one `psql` run and is not attached to any network a long-running service uses.

## Database roles

No new role or grant: the existing roles of `db/bootstrap/roles.sql` are used one per service (`sakuraops_migrator`, `sakuraops_app` for the hub,
`sakuraops_signer`, `sakuraops_issuer`, `sakuraops_gateway`, `sakuraops_worker`). Every one of the long-running programs checks `SELECT current_user`
at start and refuses to run as another role (exit 3). PostgreSQL authenticates every network client with `scram-sha-256` (the official image's
`host all all all scram-sha-256` rule); the `trust` rules of the image apply to the postgres container's own loopback and socket only, which a
service cannot reach. CI proves: a wrong password, another role's password and a password of the right role against the wrong role are refused; the
hub's role cannot create objects and cannot read the signer journal.

## Trust model of the lab

What the design relies on, and what it does not claim:

- The **host and the Docker daemon are trusted** and so is everyone who can use `docker` (root-equivalent). Secrets are plain files under a
  directory the owner controls; anyone with root on the VM reads everything. This deployment has no protection against a hostile VM administrator.
- The **separation between services** is: separate uids, separate secret files, separate networks, read-only roots, no capabilities, separate database
  roles. A compromised hub reaches PostgreSQL as `sakuraops_app` only. It cannot read the signer key or the CA key (not mounted, other uid), cannot
  reach the signer or the issuer (no socket, no network) and cannot sign or issue anything. A compromised signer or issuer holds exactly its key and
  its role.
- **Database traffic is not encrypted** (`sslmode=disable` on private internal networks, as in the dev stack). It never leaves the VM's bridge
  networks. TLS to PostgreSQL is a later hardening item, not done.
- The UI is **plain HTTP on loopback** in part A. Use an SSH tunnel (`ssh -L`) from your workstation; do not forward it with a plain proxy. The hub
  is configured with an `https` public origin (`SAKURAOPS_LAB_PUBLIC_ORIGIN`, default `https://127.0.0.1:9443`, the origin of the part B TLS front),
  so its session cookie is `Secure` and `__Host-`: a browser **cannot log in until part B** exists. This is intentional (no password over
  plain HTTP, no `-insecure-dev-cookies`); the CI job logs in with a test client that dials the loopback listener.
- The **gateway is the only agent-facing listener** and terminates TLS 1.3 itself with mutual TLS (docs/dev/gateway.md). Loopback only here.
- **Lab seams are off; the simulator is NOT proven off.** No build tags (no `gatewaylab` seam in any binary), no `-insecure-dev-cookies`, no
  simulator flag. But the product has **no runtime switch** that disables the test simulator. It is refused only for non-lab hosts
  (`simulator_lab_only`) and for hosts that are not active (`host_not_active`). The issuer certifies only `lab` hosts (`-envs` defaults to `lab`),
  so once enrollment exists (part C) every homelab host will be `env=lab` and therefore simulator-eligible. **A hard simulator-off switch is a
  BLOCKER for part C and for any VM install**; it is being implemented in a separate PR (branch `next/simulator-off`). The CI assertion only
  proves that a simulator plan on a fresh `prod` host is refused with `host_not_active`; it is not evidence that the simulator is off.
- Nothing is encrypted at rest beyond what the VM's disk provides; the audit trail, the signer journal and the registry are plain PostgreSQL
  tables.

## Requirements and assumptions

- **Docker Engine 28.0 or newer** (Compose plugin v2.24+). Below 28.0 an L2 neighbour of the host can reach ports published on `127.0.0.1`
  (moby/moby#45610), which would break "HTTP on loopback only". Check with `docker version --format '{{.Server.Version}}'` before the first start;
  `scripts/lab-compose-check.sh preflight` does it and refuses an older engine (CI runs it and prints the version).
- **Secret isolation relies on real uids.** Rootless Docker and `userns-remap` are unsupported: the file owners no longer match the container uids and
  the services fail closed (they cannot read their own secrets). No host user may have a uid in 10001-10011 (it would read that service's secret
  files on the host). `chmod` on a secret file widens access only to containers that already mount it; the directory owner (the user who ran
  `sudo scripts/lab-secrets.sh`) and members of the `docker` group are trusted (docker group = root).

## What is NOT done (part A)

- No TLS for the UI, no LAN access, no reverse proxy, no L4 passthrough in front of the gateway (part B).
- No admin bootstrap procedure (part B); CI creates its administrator with a one-shot container, which is test tooling.
- No install, update, backup, restore or rollback procedure and no pinned digests of the SakuraOps images (part B). `docker compose build` builds from
  the checkout; nothing is published or signed.
- No enrollment process (part C, #99). No agent can enroll against this stack yet; the issuer runs but nobody is allowed to call it.
- No image vulnerability scan of the lab images (the existing scan covers `compose.dev.yaml`); no SBOM for them.
- Not run: a real Ubuntu 24.04 VM install, a browser, a real agent, an L4 proxy, any LAN client, a restore from backup, an upgrade between two
  releases.

## Part B (design, not implemented)

1. **TLS for the UI/API.** Terminate TLS in front of the hub with certificate and key files the owner provides (files, 0400, a new secret owned by the
   TLS front's uid; the lab never generates the UI certificate). The simplest option that keeps the hub image unchanged is one more container, a
   pinned unprivileged reverse proxy (candidate: `nginx-unprivileged`) on a `hub_edge`-like network, published on `127.0.0.1:9443` by default and
   on a LAN address only through the explicit override file (section Ports). It sets HSTS only after the owner confirms HTTPS, forwards only
   Host/proto it controls, strips client-supplied forwarding headers, and has body and timeout limits compatible with SSE. The hub's `-public-origin`
   already names that origin.
2. **Gateway as L4 mTLS passthrough.** Never terminate agent mTLS in a proxy (docs/dev/gateway.md: L7 termination is unsupported and insecure). If the
   gateway must be reachable from the LAN, the same proxy image can carry a `stream {}` TCP passthrough on a dedicated port, or the override file
   publishes the gateway's own port on the chosen address. The gateway keeps seeing the agent's handshake. Idle and keepalive timeouts of the
   passthrough must exceed the heartbeat interval and `-max-connection-age`; this is a real-VM QA item (NOT RUN).
3. **Secure admin bootstrap.** One-shot, from a file, no password in logs or environment: a 0600 file owned by the hub uid (the owner creates it, or
   the installer from `/dev/urandom` with a displayed-once path and no value), consumed by `sakuraops-server admin bootstrap -password-file`, then
   shredded. Interactive TTY alternative: `docker compose run --rm hub admin bootstrap` without `-password-file` (needs a TTY, no echo). Exit code 4 when
   users exist makes it safe to re-run.
4. **Install and update.** Pinned image digests (`image: ...@sha256:`) instead of local tags, written by a `lab-install` script from a reviewed manifest;
   migrations are forward-only (no `down`), so update = (1) backup (2) pull/build pinned images (3) `up` (the `migrate` one-shot runs first) (4)
   readiness check. No firewall, package or system change is ever made by the scripts; they check prerequisites and tell the owner what to do.
5. **Backup and rollback.** Backup: `pg_dump --format=custom` of the `sakuraops` database as the admin role from the `postgres` container into a 0600 file
   outside the volume, plus the secrets directory copied by the owner (it is not in the dump, and the signer and CA keys are irreplaceable for agents
   that trust them). Rollback is non-destructive: stop the stack, **keep** the current volume, restore the dump into a NEW volume/project, start the
   previous images against it; nothing is deleted, and the old volume is removed only by an explicit owner command. CI will run update-with-backup and
   restore-from-backup on the runner; a real VM run stays NOT RUN until the owner provides evidence.

## Part C (design, not implemented)

Blocked on #99 (a separate enrollment process; today `sakuraops-server -enroll-listen ... -issuer-socket ...` runs inside the hub, which is why part A
leaves it unconfigured). The plan: one more container `enroll` (uid 10008, its own database role if #99 defines one, networks `db_enroll` +
`enroll_edge`), the only peer allowed on the issuer socket (`issuer_run` mounted, group 10011), its own TLS key as a secret, its own port on
loopback by default. The hub keeps no path to the issuer. The agent-facing HTTPS enrollment listener is separate from the UI TLS front and from the
gateway. Until then agents cannot be enrolled against this stack.

## Tests

| What | Where | Needs docker | Ran |
| --- | --- | --- | --- |
| Compose and Dockerfile policy (no `0.0.0.0` ports, no privileged, read-only, cap_drop, one uid per service, secrets exactly per service and owned by that service's uid, no env secrets, internal networks, no simulator or lab flag, no tags, pinned bases), with 30 compose and 7 Dockerfile negative mutations | `internal/labdeploy` (`go test ./internal/labdeploy/...`) | no | locally and in CI (`Go`, `Lab Compose`) |
| `docker compose config` of the lab file, and that it does not render without `SAKURAOPS_LAB_SECRETS_DIR` | same package | yes (skipped path logs that docker is absent) | CI only |
| `lab-secrets.sh`: files, modes, no overwrite, outside the repo, nothing printed, no fixture values, fresh randomness, no partial directory on failure | same package (builds the three tools) | no | locally and in CI |
| Health probe | `cmd/sakuraops-probe` | no | locally and in CI |
| Clean start, health, readiness, loopback-only ports (`ss` and `docker port` and a connect on the runner's own address), hardening (inspect and `/proc/PID/status`), per-service secrets (mounts, reads with the service uid, ownership), network isolation (with controls), gateway certificate (right CA, wrong CA, wrong name, TLS 1.2), simulator off and no lab seam, restart and down/up keep data, missing secret, empty signer key, wrong DB password, role limits | `scripts/lab-compose-check.sh`, job `Lab Compose` (`.github/workflows/lab-compose.yml`) | yes | CI only; see the PR for the run |

The job is not a required check; the coordinator decides. `make lab-deploy-test` runs the docker-free tests and ShellCheck.

## Open questions for the owner

1. **Simulator switch.** Decided as a blocker for part C and any VM install (see Trust model); implemented separately on `next/simulator-off`.
2. **UI TLS front.** `nginx-unprivileged` (one image for UI TLS and the optional gateway TCP passthrough) or two components? Who provides the
   certificate files for the UI (the owner's own CA, mkcert-style, or a public name)?
3. **Browser login before part B.** Accept that the lab UI cannot be used in a browser until part B, or allow `-insecure-dev-cookies` over an SSH tunnel
   (needs a loopback listener inside the container and a hub change)? This PR chooses neither.
4. **Image tags and digests.** Part B proposes digests written by an installer from a manifest; where is that manifest published for a lab (no
   registry is used today)?
