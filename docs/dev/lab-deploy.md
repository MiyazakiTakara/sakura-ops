# Lab central deployment with Compose (NEXT-046L, #105)

**LAB ONLY. Not production ready. P14 is not complete. The homelab VM was NOT RUN: nobody on the project, human or agent, has run this on the
target Ubuntu 24.04 VM yet; everything below was exercised in CI and locally on disposable runners only.**

This is the design of the whole of #105 and the status of each part. It is a subset of NEXT-046/047 (#36) moved ahead of P09 by the owner
(decision 2026-12-02). It does not close P14 and does not replace the production profile.

| Part | Content | Status |
| --- | --- | --- |
| **A** | Isolated topology (hub, PostgreSQL, one-shot role bootstrap, one-shot migrate, worker, signer, gateway, issuer), per-service identities, secrets and networks, health and start order, lab secret and key generator, CI job `Lab Compose` | Merged (#112). |
| **B** | TLS front for the UI with owner-provided certificate files, gateway mTLS reachable by plain L4 publishing, scripted first-admin bootstrap, install, update, backup, restore and rollback scripts | Merged (#115). |
| **C** | Separate enrollment process (#99): the `enroll` service, its own database role, its own TLS certificate and port | Merged (#117). |

Files of part C: `cmd/sakuraops-enroll` (the process), migration `00027` (its role), the `enroll` service, networks `db_enroll` and `enroll_edge` and the issuer-socket mount in `compose.lab.yaml`, the `enroll` stage of `lab.Dockerfile`,
the `issuer-info` check of `cmd/sakuraops-probe`, `enroll_*` secrets in `scripts/lab-secrets.sh` / `lab-install.sh`, the step `enroll` of `scripts/lab-compose-check.sh`, and `internal/labdeploy` (`enrollargs.go`).

Files of part B: `cmd/sakuraops-front` (the TLS front), `scripts/lab-install.sh`, `scripts/lab-bootstrap-admin.sh`, and the changes to
`compose.lab.yaml`, `lab.Dockerfile`, `scripts/lab-secrets.sh`, `scripts/lab-compose-check.sh`, `internal/labdeploy`, `test/labdeploy/labapi` and the workflow.

Files of part A: `deployment/compose/compose.lab.yaml`, `deployment/docker/lab.Dockerfile` (plus the existing `hub.Dockerfile` targets `hub` and
`migrator` and `postgres.Dockerfile`), `cmd/sakuraops-probe` (the health probe), `scripts/lab-secrets.sh`, `scripts/lab-compose-check.sh`,
`internal/labdeploy` (static policy and its tests), `test/labdeploy/labapi` (CI API probe), `.github/workflows/lab-compose.yml`.

## What it is and what it is not

It is a way to run the real SakuraOps processes on ONE VM as separate, unprivileged, read-only containers with their own database roles,
secrets and networks, so that the owner can look at the product on a dedicated lab VM. It is not:

- a production profile (no signed release, no registry and no digest of our own images: they are built from the checkout on the VM from base
  images pinned by digest; no monitoring, no log shipping, no TLS to PostgreSQL);
- a statement that the VM matrix (P09) or the owner's real install was done: that is **NOT RUN**;
- exposure to a network: everything is loopback by default; the only LAN switch is the explicit, documented opt-in below, HTTPS and mTLS only.

## Topology

```
                         host (Ubuntu 24.04 lab VM)             nothing listens on 0.0.0.0 of the host
                         ----------------------------------------------------------------------------
   127.0.0.1:9443 (HTTPS) [front_edge: no masquerade]               127.0.0.1:8443 (mTLS)  [gw_edge: no masquerade]
          |                                                                |
       +--+---+  10009                                                +---+---+
       | front|  HTTPS only, owner-provided certificate               |gateway|  10005
       +--+---+                                                       +---+---+  mTLS 1.3 :8443, terminated HERE (Docker only publishes the port)
          |  [front_hub, internal]: plain HTTP :8080                       |
       +--+--+  10002                                              [db_gateway, internal]
       | hub |  publishes NO port                                         |
       +--+--+                                                            |
          |                                                               |
    [db_hub, internal]                                                    |
          |                                                               |
   [db_worker, internal] --- +----------------------- postgres (10001) ---+--- [db_signer, internal]
        |                                      pgdata (named volume)                                         |
     +--+---+            [db_issuer, internal] -----+       [db_setup, internal]: db-bootstrap, migrate  +--+---+
     |worker|  10003                              +--+---+                                              |signer|  10004:10010
     +--+---+                                     |issuer|  10006:10011                                 +--+---+
        |                                         +--+---+                                                 |
        |   Unix socket, volume signer_run (0660, group 10010)                                             |
        +---------------------------------------------------------------------------------------------------+
                                  issuer_run volume: the issuer socket (0660, group 10011); two peers: the enrollment process below (issues for approved enrollment attempts) and the gateway (RENEWS certificates only, NEXT-027)

   127.0.0.1:8444 (HTTPS) [enroll_edge: no masquerade]
          |
      +---+----+  10008 (+ group 10011, read-only issuer_run)
      | enroll |  the agent-facing enrollment listener, its own TLS certificate and database role (sakuraops_enroll)
      +---+----+
          |
    [db_enroll, internal] --- postgres
```

Rules the picture encodes (all enforced by `internal/labdeploy`, see "Tests"):

- Every database client has its OWN internal network with PostgreSQL. A service therefore reaches PostgreSQL and nothing else: the signer
  cannot resolve or reach the hub, the gateway, the worker or the issuer, and has no route to the internet. (`internal: true` networks have no
  gateway.)
- `front_hub` is internal too and holds only the front and the hub (plain HTTP between them); the hub is not on any network with a published port.
- Only three networks are not internal, `front_edge`, `gw_edge` and `enroll_edge`, because Docker cannot publish a port from an internal network. IP masquerading is
  off on all three (`com.docker.network.bridge.enable_ip_masquerade: "false"`). That removes NAT only, **not routing**: replies from the internet cannot
  come back, so a connection to 1.1.1.1 times out (CI checks exactly that with a throwaway container), but the host and the LAN remain reachable at
  the IP level from these networks, and nothing here blocks egress by policy. Only the front, the gateway and the enrollment process are on them (one each). A real egress block is a
  host firewall rule in the `DOCKER-USER` chain; that is an owner decision, this repository adds no firewall rule and the scripts never touch one.
- The signer and the issuer have no network listener at all: they serve a Unix socket. The worker reaches the signer through a named volume that holds
  only that socket.

## Ports

| Port | Where | Bound to | Why |
| --- | --- | --- | --- |
| `9443` | front (HTTPS only) | `${SAKURAOPS_LAB_FRONT_BIND:-127.0.0.1}:${SAKURAOPS_LAB_FRONT_PORT:-9443}` | UI and API. The only way to the hub. |
| `8443` | gateway (mTLS 1.3, terminated by the gateway) | `${SAKURAOPS_LAB_GATEWAY_BIND:-127.0.0.1}:${SAKURAOPS_LAB_GATEWAY_PORT:-8443}` | Agent endpoint. |
| `8444` | enroll (HTTPS, the agent-facing enrollment listener) | `${SAKURAOPS_LAB_ENROLL_BIND:-127.0.0.1}:${SAKURAOPS_LAB_ENROLL_PORT:-8444}` | Enrollment of a host: claim, status, certificate. The agent pins this listener's own CA (`public/enroll-server-ca.crt`). |
| `8080` | hub (plain HTTP) | **not published** | Reachable only by the front over `front_hub`. |
| `5432` | PostgreSQL | none (no `ports:`) | Reachable only on the internal `db_*` networks. |
| none | worker, signer, issuer | none | Sockets and outbound database connections only. |

### LAN opt-in (explicit, owner decision)

The published ports are bound to `127.0.0.1` unless the owner sets **one** of three variables to **one IPv4 address of this machine**:
`SAKURAOPS_LAB_FRONT_BIND`, `SAKURAOPS_LAB_GATEWAY_BIND` and `SAKURAOPS_LAB_ENROLL_BIND` (the ports: `SAKURAOPS_LAB_FRONT_PORT`, `SAKURAOPS_LAB_GATEWAY_PORT`, `SAKURAOPS_LAB_ENROLL_PORT`; three different ones, preflight checks). There is no wildcard (`scripts/lab-install.sh preflight` refuses `0.0.0.0` and anything that
is not a single IPv4 address), the front and the enrollment listener accept only HTTPS and the gateway only mTLS, and plain HTTP is never published at all, so a LAN client can
never send a password or token in clear text to this stack. For a non-loopback front address the owner must also set `SAKURAOPS_LAB_PUBLIC_ORIGIN`
(for example `https://lab-hub.example.test:9443`, lower case, the origin the browser shows) and `SAKURAOPS_LAB_PUBLIC_HOST` (the same host[:port] the
browser sends in `Host`), and the front certificate must cover that name (`lab-secrets.sh --front-name`, or your own certificate files); the front
answers 421 to any other Host, the hub answers 403 to any other Origin, and `preflight` checks that origin and host agree. Nothing here changes a
firewall: letting the LAN reach the port, or not, is the owner's firewall decision. The enrollment listener is the one unauthenticated, internet-style surface of the stack (a host presents a one-time token): opt in only for the time a host
enrolls, and keep the invite short-lived. Its certificate must cover the name the agent uses (`lab-secrets.sh --enroll-name`). Before opting in, read the Trust model below.

## Identities: user, uid, filesystem, network, secrets

Every container runs with a numeric non-root `user:` that no other service shares, `read_only: true`, `cap_drop: [ALL]`, no `cap_add`,
`no-new-privileges`, no `privileged`, no host network or namespace, no device, no Docker socket, a `pids_limit` and `restart: unless-stopped`
(`restart: "no"` for the two one-shots). The uid numbers are fixed because the secret files are owned by them (next section).

| Service | uid:gid | Writable filesystem | Networks | Secrets (files, 0400, owned by this uid) | Image |
| --- | --- | --- | --- | --- | --- |
| `postgres` | 10001:10001 | volume `pgdata` at `/var/lib/postgresql`; tmpfs `/tmp` and `/var/run/postgresql` (noexec, nosuid) | all seven `db_*` | `postgres_password` | derived from the pinned official image, `gosu` removed (`postgres.Dockerfile`) |
| `db-bootstrap` (one-shot) | 10001:10001 | tmpfs `/tmp` | `db_setup` | `postgres_pgpass` (admin password as a `.pgpass` file), the seven `*_password` files | same image as `postgres` (it ships `psql`) |
| `migrate` (one-shot) | 10007:10007 | none | `db_setup` | `migrator_database_url` | `hub.Dockerfile` target `migrator` (distroless, one binary) |
| `hub` | 10002:10002 | none | `db_hub`, `front_hub` | `app_database_url` | `hub.Dockerfile` target `hub` (distroless, embedded UI) |
| `front` | 10009:10009 | none | `front_hub`, `front_edge` | `front_tls_crt`, `front_tls_key` | `lab.Dockerfile` target `front` (distroless, `cmd/sakuraops-front`); no capability: it listens on 9443 |
| `signer` | 10004:10010 | volume `signer_run` (the socket) | `db_signer` | `signer_key`, `signer_database_url` | `lab.Dockerfile` target `signer` (distroless) |
| `issuer` | 10006:10011 | volume `issuer_run` (the socket) | `db_issuer` | `issuer_database_url`, `issuer_ca_key`, `issuer_ca_crt` | `lab.Dockerfile` target `issuer` |
| `gateway` | 10005:10005 | none | `db_gateway`, `gw_edge` | `gateway_database_url`, `gateway_tls_key`, `gateway_tls_crt`, `gateway_client_ca` | `lab.Dockerfile` target `gateway` |
| `worker` | 10003:10003 | none (signer volume mounted read-only) | `db_worker` | `worker_database_url` | `lab.Dockerfile` target `worker` |
| `enroll` | 10008:10008, group 10011 added | none (issuer volume mounted read-only: it only connects to the socket) | `db_enroll`, `enroll_edge` | `enroll_database_url`, `enroll_tls_key`, `enroll_tls_crt` | `lab.Dockerfile` target `enroll` (distroless, `cmd/sakuraops-enroll`); no capability: it listens on 8444 |

The `image:` of every service is `sakuraops-lab-<service>:<git-sha-12>` (`${SAKURAOPS_LAB_TAG:?...}`, no default, set by `lab-install.sh` from the release
manifest; see "Release manifests").

uid 10008 is the enrollment process and uid 10005 the gateway: the two peer uids the issuer accepts (`-allowed-uid 10008,10005`); only 10005 is a renewal peer (`-renew-uid 10005`: it may renew and do nothing else, `info` included), and 10008 may issue only for an approved enrollment attempt and cannot renew. gid 10010 is the
signer socket group (the signer's primary group, the worker's supplementary group); gid 10011 the issuer socket group (the issuer's primary group, the enrollment process's supplementary group).

The runtime images contain exactly one SakuraOps binary and the probe `sakuraops-probe`; they have no shell, no package manager and no data, key,
certificate or password (CI runs `/bin/sh` in each image and expects it to fail). The binaries are built without build tags: `lab.Dockerfile` fails the
build if `go version -m` reports any tag or the string `gatewaylab` is in a binary, and CI repeats the check on the built images. All base images are
pinned by digest, the same digests as `hub.Dockerfile` (a test fails if the two files drift apart).

`restart: unless-stopped` plus Compose `depends_on` conditions give the start order: `postgres` (healthy) -> `db-bootstrap` (completed successfully) ->
`migrate` (completed successfully) -> `hub`, `signer`, `issuer`, `gateway` -> `front` (needs the hub healthy), `worker` (needs the signer healthy), `enroll` (needs the issuer healthy). A failed bootstrap or migration
therefore leaves every service in `created`.

### Health and readiness

| Service | Check | Meaning |
| --- | --- | --- |
| `postgres` | `pg_isready` | accepts connections |
| `hub` | `sakuraops-server -healthcheck` (`/healthz`) | process serving. **Readiness** (`/readyz`: database reachable, schema current) is asserted by the CI job through the front; the container check is liveness only. |
| `front` | `sakuraops-probe tcp 127.0.0.1:9443` | the HTTPS listener accepts connections (certificate and key were validated at start) |
| `signer`, `issuer` | `sakuraops-probe socket PATH` | the Unix socket exists (the process created it only after loading its key, role and configuration) |
| `gateway` | `sakuraops-probe tcp 127.0.0.1:8443` | the TLS listener accepts connections (the process had already verified its certificate, CA bundle, role and schema) |
| `worker` | `sakuraops-probe signer-info SOCKET` | end to end: the worker's own uid and group can reach the signer and get an answer |
| `enroll` | `sakuraops-probe tcp 127.0.0.1:8444` | the HTTPS listener accepts connections (certificate, key, role and issuer socket path were validated at start). The path to the issuer is asserted by CI with `sakuraops-probe issuer-info` (uid 10008 with the group works; without the group, and the worker's or the hub's uid with the group, do not). |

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
| `migrator_password` ... `enroll_password` (seven) | role passwords (the bootstrap sets the roles from them) | 10001 | `db-bootstrap` |
| `migrator_database_url` | DSN of `sakuraops_migrator` | 10007 | `migrate` |
| `app_database_url` | DSN of `sakuraops_app` | 10002 | `hub` |
| `signer_database_url` / `issuer_database_url` / `gateway_database_url` / `worker_database_url` / `enroll_database_url` | DSN of the matching role | 10004 / 10006 / 10005 / 10003 / 10008 | the matching service |
| `signer_key` | Ed25519 command-signing key | 10004 | `signer` only |
| `issuer_ca_key`, `issuer_ca_crt` | lab agent CA key and certificate | 10006 | `issuer` only |
| `gateway_tls_key`, `gateway_tls_crt` | gateway server key and certificate | 10005 | `gateway` only |
| `gateway_client_ca` | a copy of the issuer's CA **certificate** (public), the pinned agent CA bundle | 10005 | `gateway` only |
| `enroll_tls_key`, `enroll_tls_crt` | the enrollment listener's server key and certificate: a lab pair of its OWN (a CA whose key is discarded, valid 90 days; `--enroll-name` sets the names, default `enroll.lab.invalid,127.0.0.1`), never the gateway's | 10008 | `enroll` only |
| `front_tls_crt`, `front_tls_key` | UI certificate chain and key: **owner-provided** (`--front-cert`/`--front-key`) or a lab self-signed pair | 10009 | `front` only |
| `public/` (not a secret, not mounted) | `issuer-ca.crt`, `gateway-server-ca.crt` (to pin in `agent.json` `gateway.server_ca`), `enroll-server-ca.crt` (the CA of the enrollment listener: `sakuraops-agent enroll -controller-ca`), `gateway-server.crt`, `front-ca.crt` (only for the generated UI certificate: import it into the browser), `signer-key-id.txt`, `LAB-ONLY.txt` | the invoking user | nobody |

The UI certificate is **the owner's**: `sudo scripts/lab-secrets.sh --front-cert chain.pem --front-key key.pem DIR` installs the files as given (the front
refuses to start with a pair that does not match, is expired or is not a serverAuth leaf; it holds no copy anywhere else). Without them the script makes a
lab self-signed pair for `localhost,127.0.0.1` (`--front-name` changes the names), valid 90 days, its CA key discarded. A rotation is: new files in a new
secrets directory (or replace the 0400 files as root and keep their owner 10009), then `docker compose restart front`; the front does not reload on its own.

### Who holds which key

- **Signer key**: only in `signer_key`, only in the `signer` container. The hub, worker, gateway and issuer have no path to it. The worker asks the
  signer over the socket; the signer checks the peer uid (`SO_PEERCRED`, only 10003) and its own database role.
- **Issuer CA key**: only in `issuer_ca_key`, only in the `issuer` container. The gateway has the CA **certificate** only, as its pinned client CA.
  The hub has neither and has no issuer socket at all (it mounts no `issuer_run`; the agent-facing listener left the hub, issue #99). The one process that asks the issuer for certificates is the
  enrollment process (uid 10008, the issuer's only `-allowed-uid`, socket group 10011): it holds no CA key and no signing key.
- **Gateway**: its server key and certificate and the client-CA bundle. Two independent roots as in docs/dev/gateway.md: the issuer's agent CA
  (agents -> gateway) and the gateway's server CA (the CA key is discarded by `init-tls`; its certificate is in `public/`).
- **Database passwords**: one per role. The only container that sees all of them is the one-shot `db-bootstrap`, which also holds the admin password
  (it needs both to create the roles). It exits after one `psql` run and is not attached to any network a long-running service uses.

## Database roles

The roles of `db/bootstrap/roles.sql` are used one per service (`sakuraops_migrator`, `sakuraops_app` for the hub,
`sakuraops_signer`, `sakuraops_issuer`, `sakuraops_gateway`, `sakuraops_worker`, and since part C `sakuraops_enroll` for the enrollment process: column-limited writes on the enrollment tables and nothing else,
docs/dev/enrollment.md "The role sakuraops_enroll"). Every one of the long-running programs checks `SELECT current_user`
at start and refuses to run as another role (exit 3). PostgreSQL authenticates every network client with `scram-sha-256` (the official image's
`host all all all scram-sha-256` rule); the `trust` rules of the image apply to the postgres container's own loopback and socket only, which a
service cannot reach. CI proves: a wrong password, another role's password and a password of the right role against the wrong role are refused; the
hub's role cannot create objects and cannot read the signer journal; the enrollment role can read the enrollment tables and is refused users, sessions, the signer journal, commands, hosts, audit reads and a login audit row.

## Trust model of the lab

What the design relies on, and what it does not claim:

- The **host and the Docker daemon are trusted** and so is everyone who can use `docker` (root-equivalent). Secrets are plain files under a
  directory the owner controls; anyone with root on the VM reads everything. This deployment has no protection against a hostile VM administrator.
- The **separation between services** is: separate uids, separate secret files, separate networks, read-only roots, no capabilities, separate database
  roles. A compromised hub reaches PostgreSQL as `sakuraops_app` only. It cannot read the signer key or the CA key (not mounted, other uid), cannot
  reach the signer or the issuer (no socket, no network) and cannot sign or issue anything. A compromised signer or issuer holds exactly its key and
  its role. A compromised enrollment process (the one internet-style, unauthenticated surface) reaches PostgreSQL as `sakuraops_enroll` and the issuer socket, and nothing else: it can claim invites it holds a token for, read the
  enrollment tables and public certificates and ask the issuer to certify a key for an identity that an administrator already APPROVED (the issuer re-checks identity, host and key reuse); it cannot approve, read users or sessions, write hosts or forge audit actions.
- **Database traffic is not encrypted** (`sslmode=disable` on private internal networks, as in the dev stack). It never leaves the VM's bridge
  networks. TLS to PostgreSQL is a later hardening item, not done.
- The UI is served by the **TLS front over HTTPS only**; the hub publishes nothing and plain HTTP never leaves the private `front_hub` network.
  The hub is configured with the https public origin (`SAKURAOPS_LAB_PUBLIC_ORIGIN`, default `https://127.0.0.1:9443`), so its session cookie is
  `Secure`, `HttpOnly`, `SameSite=Strict` and `__Host-` (no `-insecure-dev-cookies`); a browser logs in over the front (CI asserts the cookie
  attributes). The front is TLS 1.2 minimum (1.3 preferred; in 1.2 only ECDHE with AES-GCM or ChaCha20-Poly1305: no CBC, no SHA-1, no static RSA, tested), sends HSTS (`max-age=31536000`) on every response, answers
  421 to a Host other than the public one, refuses Upgrade, limits bodies to 8 MiB, and passes the hub's own security headers (CSP, nosniff,
  frame-ancestors) through untouched.
- **The hub trusts exactly one proxy address: the front.** (Owner decision 2026-12-03; docs/dev/auth.md "Client address resolution".) The front has a
  **fixed address on `front_hub`** (`ipv4_address` `<prefix>.2` in the fixed subnet `<prefix>.0/28`, default prefix `10.250.99`, dynamic addresses only from
  `<prefix>.8/29`), and the hub is started with `-trusted-proxy <prefix>.2`: that one address, nothing else (the labdeploy policy pins both and
  asserts they are equal; the hub itself refuses a CIDR, list, name, wildcard, loopback or multicast value at start). The front deletes **every**
  inbound forwarding or client-address header (including any inbound `X-SakuraOps-Client-IP`) and sets that one header itself, once, from the actual
  TCP peer. The hub honours it only from the front's address; a missing, malformed, repeated or decorated value from the front is a 400 and no
  fallback; a direct request to the hub from any other container with a forged header is ignored and attributed to its own address. The default of the
  hub without the flag is no trusted proxy.
  Effects: the throttle buckets, the audit trail and the session metadata see the **real client address** (CI shows two clients, one limited, the other
  logging in, and the audit rows carrying their addresses). What the address is, depends on how the client reaches the front: a client on another
  address of a LAN opt-in is seen as that address; all clients that arrive through Docker's userland proxy on `127.0.0.1` (the default loopback
  publication) are seen as the proxy's address, one bucket.
  **Misconfiguration:** if `-trusted-proxy` names an address that is not the front's, the hub ignores the front's header and attributes everything to the
  front's address: one shared throttle bucket and the front's address in the audit trail (the pre-existing safe behaviour), plus the front's own limiter
  below. Nothing is ever trusted by accident.
  **Residual risk:** the address is fixed in the compose file, so anyone who can use the Docker API can attach a container with `--ip <prefix>.2` to
  `front_hub` while the front is stopped and send the header as the trusted peer. That is host-root-equivalent access (the same "everyone who can use
  `docker` is trusted" assumption as for the secrets) and gains nothing beyond what that user already has; the static address is not a defence
  against the Docker administrator.
  A second stack beside the first (a restore drill) needs its own front-hub subnet: set `SAKURAOPS_LAB_FRONT_HUB_PREFIX` (preflight checks it is a
  private three-octet prefix; the compose file derives the subnet, the front's address and the hub's flag from it).
- **The front's own per-client limiter stays as defence in depth**, and it is what protects a hub whose `-trusted-proxy` is misconfigured (where every client
  would share the front's address). The hub's
  throttle keeps a per-address bucket (20 failures, then a lock of 30 s doubling to 15 min, counts forgotten after an hour without attempts), persisted
  in the database. The front limits `POST` to `/api/v1/auth/login`, `/auth/reauth` and `/auth/password` **per client address** (the TCP peer as the front
  sees it; IPv4 per address, IPv6 per /64) with a token bucket: 5 attempts, then one more every 5 minutes, the wait doubling (up to 8x) while the client
  keeps trying; a 2xx answer from the hub gives the token back. A refused request gets `429` with `Retry-After` and is not forwarded. The table has 4096
  entries and evicts the least recently used. Clients behind one NAT address, or arriving through one Docker-published loopback port, still share one
  bucket (at the front and at the hub).
  **Recovery from a lockout:** the throttle is in the database (`sakuraops.login_throttle`), not in memory, so restarting the hub does not clear it. A
  lock ends by itself (at most 15 minutes after the last failure, counts are forgotten after an hour), sessions that already exist keep working, and the
  break-glass `sakuraops-server admin restore-admin` does not depend on the throttle. The owner may also delete the rows as the database administrator
  (`docker compose exec postgres psql -U sakuraops_admin -d sakuraops -c "delete from sakuraops.login_throttle"`); no script does that.
  Connection cap: the front serves at most 512 connections at once (`-max-conns`); a slow-read client can hold one for up to the 30 s read timeout
  (60 s idle), so a flood of slow connections can still exhaust the cap: this is a lab front, not a hardened one.
- **Other forwarding headers are not trusted and not sent.** The front deletes `Forwarded`, `X-Forwarded*`, `X-Real-IP`, `Via`, `X-Client-IP`,
  `Client-IP`, `X-Cluster-Client-IP`, `Fastly-Client-IP`, `True-Client-IP`, `X-Original-URL`, `X-Rewrite-URL`, the method-override headers and any inbound
  `X-SakuraOps-Client-IP`, and adds only its own `X-SakuraOps-Client-IP`. No header from the browser reaches the hub's address logic.
- A TLS front is a place where TLS ends: its key sits in one container (uid 10009), a compromise of it sees UI traffic and cookies but holds no
  database credential, no signer key and no CA key, and reaches only the hub (`front_hub`).
- The **gateway is the only agent-facing listener** and terminates TLS 1.3 itself with mutual TLS (docs/dev/gateway.md). It is NOT behind the front or
  any proxy: Docker's port publishing is plain L4, the agent's handshake reaches the gateway untouched, and the client certificate is verified by
  the gateway against its pinned CA and the registry. Putting a stream proxy in front would add a hop without adding anything; it stays out. CI
  proves what a client sees: the gateway's own certificate (not the front's), a rogue or missing client certificate ends in a TLS alert.
- **Lab seams are off; the simulator is off, by a hard switch.** No build tags (no `gatewaylab` seam in any binary), no `-insecure-dev-cookies`. Since
  issue #105 the hub, signer, gateway and worker have `-simulator off|lab` (default off) and the compose file states `-simulator off` on all four
  (policy test `internal/labdeploy`, `scripts/lab-compose-check.sh` on the running containers). With it off a simulator plan is refused before
  any host rule (423 `simulator_disabled`), so an `env=lab`, `active` host (what every enrolled homelab host will be once the issuer certifies
  `lab` hosts) cannot run it either; the CI probe asserts exactly that code. The same applies to run start, the worker, the signer and the gateway
  (docs/dev/simulator.md).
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

## What is NOT done (parts A to C)

- No trusted-proxy handling in the hub (see Trust model), no TLS to PostgreSQL, no hub-side client address behind the front.
- No registry, no signed images, **no signature on the release manifest** (pending owner decision): images are built on the VM from one clean commit
  and recorded by image ID in an on-VM manifest that protects against accidental change only (see "Release manifests"). A build is not claimed to be
  reproducible across machines.
- No automatic rollback: rollback is a documented, owner-run restore into a new project. Nothing deletes data, volumes, backups or secrets.
- Agents enroll against the `enroll` service (part C), but a real host doing it against the VM, and the re-delivery source binding (issue #99, after a trusted-proxy review) and cluster-wide limits (#93), are NOT done. Source addresses seen by the enrollment process behind Docker's published port are Docker's, not the host's (as with the front).
- No image vulnerability scan of the lab images (the existing scan covers `compose.dev.yaml`); no SBOM for them.
- Not run (NOT RUN): a real Ubuntu 24.04 VM install, a real browser (CI uses a Go client with the same cookie rules), a real agent through the
  gateway with a valid client certificate (the existing gateway tests cover that path, not this deployment), any LAN client or opt-in address, a
  real L4 proxy and its idle timeouts, a restore from a backup older than the images (the migrations run forward on start).
- An upgrade between two different releases is covered in CI since #128 by the job `Lab Upgrade Drill` (see "Upgrading from 99142e7" below): the release
  the owner installed, installed with its own scripts on a disposable runner, then the documented update to the commit under test, then the documented
  rollback. It is **not the owner's VM** (a runner with the same Docker engine requirement, loopback only, a throw-away secrets directory) and it is **not
  a substitute for the VM** (it is a required check since 2026-12-04, owner decision on #105); a real VM update is still **NOT RUN**.

## Changing the names in the server certificates

The gateway, enrollment and (lab-made) UI certificates come from `sakuraops-gateway init-tls`: a per-listener lab CA whose key is discarded, so a name cannot be
added to an existing certificate. To change the names later, make new pairs:

```bash
sudo -E scripts/lab-install.sh rekey-server-tls --secrets-dir "$SAKURAOPS_LAB_SECRETS_DIR" --state-dir "$SAKURAOPS_LAB_STATE_DIR" \
  --gateway-name lab-hub.example.internal,192.0.2.10 --enroll-name lab-hub.example.internal,192.0.2.10 [--front-name NAMES] [--i-know-agents-must-repin]
openssl x509 -in "$SAKURAOPS_LAB_SECRETS_DIR/public/gateway-server.crt" -noout -ext subjectAltName
```

* **What changes:** `gateway_tls_key/crt` and `enroll_tls_key/crt` (and `front_tls_key/crt` only with `--front-name`, and only when this install generated the UI certificate:
  an owner-provided one is refused and never touched), `public/gateway-server.crt`, `gateway-server-ca.crt`, `enroll-server-ca.crt` (`front-ca.crt`), and
  `public/enrollment-info.json` (its CA hashes). The names you give are added to the defaults (`gateway.lab.invalid`/`enroll.lab.invalid`/`localhost`, `127.0.0.1`).
  The gateway, enrollment service, the hub (it reads the wizard file at start) and, if rekeyed, the front are recreated; the replaced files are first copied (0400, directory 0700)
  to `<state-dir>.rekey-backups/<timestamp>-<pid>/` and every file is replaced atomically.
* **What does not change:** the issuer CA and its key, the signer key, the database secrets and every other file (a test compares them byte for byte).
* **Agents:** the server CAs change, so every enrolled agent pins a CA that no longer signs the server and must be re-enrolled/re-pinned. The command refuses, changing nothing,
  while any agent identity is `active` unless you pass `--i-know-agents-must-repin`. If the UI certificate was rekeyed, import `public/front-ca.crt` into the browser again.
* It needs root (`sudo -E`, so the `SAKURAOPS_LAB_*` bind and port variables of a LAN opt-in are kept), a healthy stack, and the running images equal to the current manifest.
  Names follow the `lab-secrets.sh` rule (DNS names or IP addresses, comma separated). Nothing is rolled back automatically: on a failure the message names the backup directory.

## Release manifests (lab-only image IDs)

**LAB ONLY. Not a release process, not signed, no registry, no keys.** What it gives the owner on the VM: the stack that runs is exactly the images that
were built from one named commit, and a difference is noticed and stops the stack.

- **Source: a pristine export of the commit, never the working tree.** `lab-install.sh` builds from a temporary detached `git worktree` of the exact
  commit (`git worktree add --detach <tmp> <sha40>`, outside the repository, its HEAD asserted to be that commit, removed afterwards: only that temporary
  directory), with the compose file and Dockerfiles of the export. So uncommitted or hidden changes cannot reach an image, and nothing can change
  between a check and the build. As defence in depth it also refuses to start unless `git status --porcelain --untracked-files=all --ignored=matching`
  is empty (ignored files count: `.git/info/exclude`, global excludes), no tracked file is marked assume-unchanged or skip-worktree
  (`git ls-files -v` lines starting with a lower-case letter or `S`), and the two files compose runs from the checkout (`compose.lab.yaml`,
  `db/bootstrap/roles.sql`) equal the committed ones. The owner checks beforehand that the commit is on `v2/native-agent-blueprint` and has green
  required checks (`--expect-sha` makes the script refuse any other commit). Base images stay pinned by digest in the Dockerfiles.
- **Tags.** Every service image is `sakuraops-lab-<service>:<git-sha-12>` (postgres, migrate, hub, front, signer, issuer, gateway, worker, enroll;
  `db-bootstrap` runs the postgres image). There is no `:local`, no `:latest` and no `:previous`. The compose file has no default for the tag
  (`${SAKURAOPS_LAB_TAG:?...}`), so a hand-made `docker compose up` must be given a tag explicitly; it is then NOT checked against the manifest (the checks live
  in the script). Compose is always run with `--env-file /dev/null` and an explicit project, so a git-ignored `deployment/compose/.env` or a
  `COMPOSE_*` variable cannot change a bind address or the project behind the checks; the script refuses to run while that `.env` exists.
- **Manifest.** After the build the script writes `lab-release.<sha12>.json` into the **state directory** (outside the repository, directory 0700, files
  0600): format, git sha, build time, `go_version_declared` (the Go version named by the pinned build image's comment in the Dockerfile; it is declared, not
  read from the image), the base-image digests, and per service the **image ID** (`sha256:...`, content-addressed) and its tag. A format-1 manifest has
  exactly one valid entry for each of the nine images and every tag carries the manifest's own sha12. The index `lab-release.sha256` records the manifest's
  sha256 and the script **prints it: store it off the VM**. The index line is written first, then the manifest (an atomic `mv -n`): a crash between the two
  leaves an index line without a file, which the next build detects and refuses with the recovery ("delete that one line from the index; the images stay"),
  never the reverse. A manifest is never rewritten: building the same commit again reuses the recorded images (a rebuild would give different IDs).
- **Release identification in the binaries (NEXT-033).** `build` writes one line `<git sha 40> lab-<sha 12>` to `.lab-build-id` in the temporary
  pristine export (after it was asserted clean; the file is not in the repository). `hub.Dockerfile` and `lab.Dockerfile` copy it when present,
  validate it (40 hex, `lab-` + the first 12 of the same commit) and pass it to the Go linker as `-X .../internal/buildinfo.Version=lab-<sha12>` and
  `.Commit=<sha40>` for every binary of the images (only hub, gateway and enroll import `internal/buildinfo`, so only they keep the values); no network, no clock. Without the file (CI scan, dev builds) the binaries report `dev`.
  After the build `lab-install.sh` reads the hub, gateway and enroll binaries out of their images (`docker create` + `docker cp`, the temporary container is removed by
  its own id) and **refuses to write the manifest** when one of them does not contain the commit. The hub reports both in `GET /api/v1/status`
  (`hub.version`, `hub.commit`, the commit shortened to 12 characters) and the dashboard shows them under "Stan instancji". The image IDs of the
  manifest are unchanged in meaning: they are still the IDs of what was built, now of an image that also carries its own commit.
- **Current release.** A pointer file in the state directory holds one release id (12 hex characters): `current` for the default project,
  `current.<project>` for another (a restored project is promoted by its own pointer, never by moving the default one). It must be a private regular file
  (never a symlink) that names a release with a manifest; anything else is refused.
- **Enforcement.** The stack is started with the manifest's tag (`SAKURAOPS_LAB_TAG`). `install`, `update`, `restore`, `start` and `verify` compare
  the image ID of **every container** (including the one-shot bootstrap and migration containers) with the manifest after the start, and `guard_images`
  checks that every image still exists locally under its recorded tag with its recorded ID **immediately before every `docker compose up` and
  `docker compose run`** (a test enforces that no start lacks the guard). The `run --rm` one-shots (bootstrap, migrate) are removed afterwards and are
  never compared; they are covered by the guard right before them. A race between the guard and Docker creating the container remains: anyone with root or
  the docker group can change anything at any time. On a difference in the manifest (not intact: index, mode), the local images (moved or missing) or a
  container (created from another image, or not inspectable) `verify` runs `docker compose stop`, says what differs and refuses; it **deletes nothing**.
  `verify` also refuses (without stopping) containers that are not all running and healthy. A hash you give with `--manifest-sha256` that differs from the file
  is refused **without** stopping a healthy stack (a typo must not take it down, and the stack was just compared with the on-VM manifest), with a message that
  the manifest is not the one you recorded.
- **Restart after a refusal: `scripts/lab-install.sh start`.** It runs the preflight, checks the manifest and the images, starts with `--no-build`, waits
  until healthy and compares the running image IDs. It builds nothing and moves no pointer. Use it after you understand and fixed the cause.
- **Update.** `update` builds the new commit into a **new** manifest and keeps the old ones, after taking the backup. **Restore by release**
  (`restore --release <sha12>`) starts exactly the image IDs of that manifest and refuses when any of them is missing locally (no pull, no build) or
  the manifest does not match its recorded sha256; the restored project gets its own pointer, so `verify --project`, `backup --project`,
  `update --project` and `start --project` work on it. **Promoting** a restored project is deliberately not a rename: run the new stack under its project
  name (and ports), or stop the old stack yourself and use the restored one as it is.
- **`install` on an existing stack.** `install` refuses when the project already has containers or a `<project>_pgdata` volume but no pointer exists (an
  older stack, or a lost state directory): it would migrate without a backup. Nothing is changed. Restore a backup into a new project with a release, or
  recover the state directory.
- **The key tools and the bootstrap.** `lab-secrets.sh --tag REL --state-dir DIR` runs the signer, issuer and gateway images only after comparing each
  with the release manifest; `lab-bootstrap-admin.sh` compares the hub image with the manifest found through `--state-dir` (or
  `SAKURAOPS_LAB_STATE_DIR`) and warns when it has no manifest to compare with (then the image is used by tag only).

**Trust model of the manifest (be exact about what it is).** The manifest lives on the VM. It protects against **accidental** change (a wrong tag, a
stale image, a half-finished update, an edited file) and against a mistake in the procedure. It does **not** protect against anyone with root or the
`docker` group on the VM: they can change the images and the manifest and the index together. The sha256 printed at build time, **stored by the owner off
the VM**, is the only independent reference: give it to `verify --manifest-sha256` and `restore --manifest-sha256` to check the file against it.
**The manifest is not signed.** Signing it with the LAB key (an Ed25519 signature checked on the VM) is a pending owner decision and is NOT implemented;
nothing in this repository signs anything.

**Reproducibility.** The build is NOT claimed to be reproducible across machines. CI runs an observation (`scripts/lab-compose-check.sh repro`: two
`docker buildx` builds of the worker image with `SOURCE_DATE_EPOCH` and `rewrite-timestamp`, compared by manifest digest) and prints the result in the
job log; read it there. Whatever it shows, the manifest holds locally because it records the IDs of the images that were actually built.

## Runbook (part B and the release manifests)

All commands are run from the checkout on the VM by the user who runs Docker (a member of the `docker` group), never as root unless a step says
`sudo`. Nothing here changes a firewall, installs a package or deletes data. **Do not run `docker compose up` by hand**; the scripts do the checks.

### First install (exact steps)

Do the steps in this order, in one terminal as the user that will run Docker (not root). Everything that prints "refused" changed nothing.

```
# 0. Prerequisites (you provide them; the scripts check them and refuse, changing nothing, when one is missing).
#    Ubuntu 24.04, git, and Docker Engine >= 28.0 from Docker's own apt repository (packages docker-ce, docker-ce-cli, containerd.io,
#    docker-buildx-plugin, docker-compose-plugin; see https://docs.docker.com/engine/install/ubuntu/). Rootless Docker and userns-remap are NOT supported.
sudo usermod -aG docker "$USER"            # then LOG OUT AND IN so the group applies
docker version --format '{{.Server.Version}}'        # must be 28.0 or newer
docker compose version --short                       # must be 2.24 or newer
git --version
getent passwd | awk -F: '$3>=10001 && $3<=10011'     # must print NOTHING (no host user with an id in 10001-10011)
getent group  | awk -F: '$3>=10001 && $3<=10011'     # must print NOTHING

# 1. The working area OUTSIDE any checkout (state directory, secrets, backups and the source live below it):
sudo mkdir -p /srv/sakuraops-lab && sudo chown "$USER": /srv/sakuraops-lab

# 2. Get exactly the commit you verified (on v2/native-agent-blueprint, required checks green). SHA is the FULL 40-character commit id.
git clone https://github.com/MiyazakiTakara/sakura-ops.git /srv/sakuraops-lab/src
cd /srv/sakuraops-lab/src
git checkout SHA
git rev-parse HEAD                 # must print SHA
git status --porcelain             # must print nothing

# 3. Build the images from a pristine export of that commit and write the manifest. REL below = the first 12 characters of SHA.
export SAKURAOPS_LAB_STATE_DIR=/srv/sakuraops-lab/state
scripts/lab-install.sh build --expect-sha SHA
#    -> prints "manifest sha256: ...". STORE THAT VALUE OFF THIS VM now (see the list at the end).

# 4. DECIDE THE NAMES NOW, before creating the secrets (certificates carry them; to change them later see "Changing the names in the server certificates", which makes agents re-enroll):
#    - Only this VM, through an SSH tunnel: the defaults are right, add nothing.
#    - Reached by name or address on your LAN: add --gateway-name NAME,IP --enroll-name NAME,IP --front-name NAME,IP (DNS names and/or IP addresses,
#      comma separated, no spaces), or bring your own UI certificate with --front-cert chain.pem --front-key key.pem.
sudo scripts/lab-secrets.sh --tag REL --state-dir "$SAKURAOPS_LAB_STATE_DIR" /srv/sakuraops-lab/secrets      # plus the options chosen above
export SAKURAOPS_LAB_SECRETS_DIR=/srv/sakuraops-lab/secrets
#    The secrets directory is in NO backup and the signer key and the CAs cannot be recreated for agents that trust them. Make an encrypted copy now:
sudo tar --numeric-owner -cpf - -C /srv/sakuraops-lab secrets | gpg --symmetric --cipher-algo AES256 -o /path/on/removable/media/sakuraops-lab-secrets.tar.gpg
#    (the tar contains private keys: only the ENCRYPTED file leaves the VM, never the plain tar)

# 5. Open a NEW terminal (or log in again) and re-export both variables in EVERY new shell, from the checkout:
cd /srv/sakuraops-lab/src
export SAKURAOPS_LAB_STATE_DIR=/srv/sakuraops-lab/state SAKURAOPS_LAB_SECRETS_DIR=/srv/sakuraops-lab/secrets
#    For a LAN opt-in also export the SAKURAOPS_LAB_* bind, port and origin variables of "LAN opt-in" in every shell.

# 6. Preflight, start the manifest's images, wait until healthy, compare the running image IDs with the manifest, mark the release current:
scripts/lab-install.sh install --expect-sha SHA

# 7. The first administrator (once). The password is typed twice on the terminal, no echo (12+ characters):
scripts/lab-bootstrap-admin.sh --username YOURNAME

# 8. Check the running stack against the manifest AND the hash you stored off the VM:
scripts/lab-install.sh verify --manifest-sha256 THE_HASH_YOU_STORED

# 9. Use it from your workstation through an SSH tunnel (the ports are loopback-only by default):
#       ssh -L 9443:127.0.0.1:9443 USER@VM
#    then open https://127.0.0.1:9443/ . If the UI certificate was generated here, first import /srv/sakuraops-lab/secrets/public/front-ca.crt
#    (copy it with scp) into your browser. Agents reach the gateway (8443) and the enrollment endpoint (8444) only if you opted in to the LAN.
```

**Store OFF the VM** (paper, a password manager, removable media): the full SHA; the manifest sha256 of every release (the first at step 3, later ones
printed by `update`); the encrypted secrets tar (step 4) and its passphrase; the administrator's password; the sha256 of every backup manifest you
want to be able to check later.

If a command refuses, read the message: every refusal changes nothing, and after a refusal that STOPPED the stack the supported restart is
`scripts/lab-install.sh start` once the cause is understood.

`scripts/lab-install.sh preflight` (also run by `install`, `update`, `start` and `restore`) refuses to continue, changing nothing, when: the Engine is older than
28.0 or Compose older than 2.24; git is missing; Docker is rootless or uses userns-remap; a host user or group has an id in 10001-10011; a
`deployment/compose/.env` exists; the secrets directory is not 0700 or is inside the repository; a secret file is missing, empty, not 0400 or not owned by its
service uid; an unexpected file is in the directory; the state directory is inside the repository, not 0700, or its current manifest is not intact; a bind
variable is not a single IPv4 address (or is `0.0.0.0`); a port variable is not an integer from 1024 to 65535; the public origin is not
`https://host[:port]`, does not agree with `SAKURAOPS_LAB_PUBLIC_HOST`, or its port is not `SAKURAOPS_LAB_FRONT_PORT`.

### First administrator (one time)

`sakuraops-server admin bootstrap` is the hub's own mechanism (docs/dev/auth.md): it creates a user only when the users table is empty, in one transaction
under an advisory lock, writes one `auth.bootstrap` audit event, never takes the password through argv or the environment, and exits 4 when a user exists.
`scripts/lab-bootstrap-admin.sh` runs it as a one-shot container of the hub image (the hub's uid, read-only root, its own secret only):

- **Terminal (preferred):** `scripts/lab-bootstrap-admin.sh --username alice`; the password is read twice without echo, checked against the policy (12+
  characters, not equal to the name) and hashed (Argon2id). Without a terminal the hub refuses (exit 3).
- **From a file (scripted):** `sudo scripts/lab-bootstrap-admin.sh --secrets-dir "$SAKURAOPS_LAB_SECRETS_DIR" --state-dir "$SAKURAOPS_LAB_STATE_DIR" --username alice --password-file ./pw` with a regular file you own, mode 0600 or
  tighter; root is needed only to hand a private copy to the hub's uid in a 0700 temporary directory that is deleted when the script ends. Delete your
  file afterwards. A world-readable file, a symlink or a missing file is refused (exit 3).
- A second attempt, with any name or password, is refused with exit 4 and changes nothing. The password never appears in a log, an argument, the
  environment or the script output (CI greps all of them).

### Update to a new commit (exact steps)

```
cd /srv/sakuraops-lab/src
git fetch origin
git checkout NEWSHA                # the new verified commit
git rev-parse HEAD                 # must print NEWSHA
git status --porcelain             # must print nothing
export SAKURAOPS_LAB_STATE_DIR=/srv/sakuraops-lab/state SAKURAOPS_LAB_SECRETS_DIR=/srv/sakuraops-lab/secrets
scripts/lab-install.sh update --backup-dir /srv/sakuraops-lab/backups --expect-sha NEWSHA     # add --project NAME for a restored project
#    -> WRITE DOWN the new manifest sha256 and store it OFF the VM next to the first one.
scripts/lab-install.sh verify --manifest-sha256 THE_NEW_HASH
```

`update` runs the preflight, requires a clean tree and a commit different from the current release, verifies that the **running** stack still matches
the current manifest, takes the **backup first** (below), builds the new commit into a **new manifest** (the old manifests, images and tags stay),
runs the role bootstrap and the **forward-only migrations** as one-shots with the new images BEFORE touching any service (a failure stops there, the old
services still run), brings the new release up, waits until healthy, compares the running image IDs with the new manifest and only then marks the new
release current. It prints the schema version (`sakuraops.goose_db_version`) before and after the migrations, the backup, and the rollback command.
**A failed migration can leave the schema partly migrated** (each migration is transactional, a multi-step update is not): the message says so and
shows the versions before and now, the services were not touched and still run the old release, and **restore is the rollback** (below); there is no
`down` migration.

### Upgrading from 99142e7 (the release installed on the owner's lab VM)

`99142e7e31464e33704fac81c34f74cc0d65e5a6` is the release the owner installed with "First install (exact steps)"; the commit is pinned in one place,
`deployment/compose/upgrade-baseline.txt`. To move that stack to a newer commit `NEWSHA` of `v2/native-agent-blueprint` (required checks green), run
"Update to a new commit (exact steps)" above, unchanged:

```
cd /srv/sakuraops-lab/src && git fetch origin && git checkout NEWSHA && git rev-parse HEAD && git status --porcelain     # the last must print nothing
export SAKURAOPS_LAB_STATE_DIR=/srv/sakuraops-lab/state SAKURAOPS_LAB_SECRETS_DIR=/srv/sakuraops-lab/secrets
#    For a LAN opt-in also export the SAKURAOPS_LAB_* bind, port and origin variables of "LAN opt-in" in this shell: without them the stack is recreated on loopback.
scripts/lab-install.sh update --backup-dir /srv/sakuraops-lab/backups --expect-sha NEWSHA
scripts/lab-install.sh verify --manifest-sha256 THE_NEW_HASH      # the hash `update` printed; store it off the VM
```

- **No new secret and no manual step.** The set of secret files, the compose variables and `lab-secrets.sh` are the same as in 99142e7 (the `enroll_*` files
  of part C are already in your secrets directory). Do **not** run `lab-secrets.sh` again. The drill fails with "UPGRADE NEEDS A NEW SECRET" or "MANUAL STEP"
  if a future commit changes that; if it ever does, this section lists the exact commands.
- **Wizard host command (NEXT-029b), still no manual step.** `update` (and `install`, `start`) write two PUBLIC files into `secrets/public/` from what the
  install already has, before the hub starts: `signer-public-key.txt` (`key_id=` and `public_key_hex=`; for a stack made by 99142e7 it is read from the
  EXISTING signer key by the signer image's own `pubkey` command, which prints the public half only, the key is neither changed nor copied) and
  `enrollment-info.json` (see "Enrollment information for the wizard" below). The hub mounts the second one read-only. If a value cannot be derived it is
  left out and the wizard shows the manual path of docs/user/dodawanie-serwera.md instead of a command; the update never fails for that.
- **What changes.** Certificate renewal (NEXT-027) is switched on: the `issuer` container is recreated with `-allowed-uid 10008,10005 -renew-uid 10005`, the
  `gateway` container is recreated with the group `10011` and the read-only issuer socket directory and `-issuer-socket`, so an enrolled agent can renew its
  certificate instead of expiring after the issuer's validity (7 days). The other services are recreated from the new images. The database migrates
  forward: **schema version 28 before** (migration 00028 is the last one in 99142e7) and **the latest migration of NEWSHA after** (30 for 00030 at this
  writing: `00029_cert_renewal.sql` and `00030_gateway_offer_host_lock.sql`; each later migration raises it; `update` prints both numbers).
- **What does not change.** The CA, the signer key, the TLS certificates of the three listeners, every secret file (content, mode, owner), the users, hosts,
  invites, agent identities and certificates, the administrator's password, the old manifest and the old images (kept under their tags). Agents that were
  enrolled with 99142e7 keep their certificates and reconnect to the new gateway (their stream drops while the gateway restarts).
- **Rollback.** Not `down -v`. From a checkout of the old commit (`git checkout 99142e7e31464e33704fac81c34f74cc0d65e5a6`) run `restore --from BACKUP
  --project NEW --release 99142e7e3146 --manifest-sha256 THE_OLD_HASH` as in "Restore and rollback"; the restored project has schema version 28 and
  everything that existed when the update started. The backup and the old release come from the `update` output.
- **What CI proves, and what it does not.** The job `Lab Upgrade Drill` (`scripts/lab-upgrade-drill.sh`) does exactly this on a disposable runner: it
  installs 99142e7 with its own scripts (build, `lab-secrets.sh`, install, bootstrap of the administrator, verify), seeds the administrator, a second user,
  a host with a published task, an issued invite and a **real agent** (built from 99142e7) that enrolls through the enrollment process, is approved and
  connects to the gateway; records the database rows, the signer public key, the issuer CA and the three TLS leaf certificates **as the running application
  reports them**, and the sha256, mode and owner of every secret file; runs the update above with the same directories; and asserts: schema advanced to the
  latest migration, every recorded row present, the administrator logs in with the old password, the invites are as they were, the identities reported by
  the application and the secrets are unchanged, the old agent reconnected to the new gateway, the renewal path is enabled (the gateway renews, may not
  issue; the enrollment process may issue, may not renew), the old manifest and all nine old images retained, the regular `lab-compose-check.sh` steps
  (health, ports, hardening, secrets, networks, gateway TLS, enrollment) pass on the updated stack; then the rollback drill above into a new project
  (old schema, old images, a host created after the update is absent). It does **not** prove: the owner's VM, an agent actually renewing (a certificate
  reaches half of its life only after days; the renewal path is asserted at the issuer's socket and by the real-process integration tests), the browser UI,
  or a LAN opt-in.

### Backup

```
scripts/lab-install.sh backup --backup-dir /srv/sakuraops-lab/backups     # also done by every update
```

`BACKUP_DIR` must be outside the repository (created 0700). Each run makes `BACKUP_DIR/<UTC timestamp>/` (0700) with `db.dump` (`pg_dump --format=custom
--schema=sakuraops` as the admin role, 0600, verified with `pg_restore --list`), `signer_run.tar` and `issuer_run.tar` (the two runtime volumes; they hold
only sockets, so the archives are empty of data and are copied so that the procedure covers them), and `manifest.txt` (the release id and the sha256 of its
manifest, the schema version, the ids of the images the running containers use, sha256 of
every file; the sha256 of the backup manifest itself is printed so you can store it elsewhere). The secrets directory is not included.
**The backup manifest is a corruption check, not a tamper check**: it sits next to the files, so someone who can replace the dump can replace the
manifest too; keep its printed hash elsewhere if you need that. **`pg_restore` runs as the database superuser, so a backup must be protected like a
secret** (0700 directory, 0600 files, never shared, never restored from an untrusted source): a crafted dump can run SQL as the superuser.

### Restore and rollback (non-destructive)

```
# Roll back to the previous release after a bad update: the backup the update printed, the release it printed (OLD = the 12-character id of the OLD release,
# OLDSHA = the full commit the update printed as "git checkout ...").
# The restore runs from a checkout of the OLD release's own commit: the compose file of a newer commit can have other flags and mounts than the old images
# understand (a restore from the newer checkout is refused, before anything is created, with exactly this instruction; the same refusal applies when the release's commit is not in this
# clone, unless you add --skip-commit-check after checking out the matching files yourself).
cd /srv/sakuraops-lab/src && git checkout OLDSHA && git status --porcelain     # the last must print nothing
export SAKURAOPS_LAB_STATE_DIR=/srv/sakuraops-lab/state SAKURAOPS_LAB_SECRETS_DIR=/srv/sakuraops-lab/secrets
docker compose -f deployment/compose/compose.lab.yaml down        # optional; NEVER add -v: the old data volume stays. (Needs SAKURAOPS_LAB_TAG set to any release id.)
export SAKURAOPS_LAB_PUBLIC_ORIGIN=https://127.0.0.1:19443 SAKURAOPS_LAB_PUBLIC_HOST=127.0.0.1:19443 SAKURAOPS_LAB_FRONT_PORT=19443 SAKURAOPS_LAB_GATEWAY_PORT=19444 SAKURAOPS_LAB_ENROLL_PORT=19447 SAKURAOPS_LAB_FRONT_HUB_PREFIX=10.250.98
scripts/lab-install.sh restore --from /srv/sakuraops-lab/backups/20261203T101500Z --project sakuraops-lab-rb1 --release OLD --manifest-sha256 THE_OLD_HASH
scripts/lab-install.sh verify --project sakuraops-lab-rb1       # the restored project has its own pointer (current.sakuraops-lab-rb1)
```

Before restoring, set for the NEW stack the origin, host and ports shown above so that they agree (preflight checks it) and, when the old stack runs beside
it, its own `SAKURAOPS_LAB_FRONT_HUB_PREFIX`. `restore` checks the sha256 of the dump **and of both volume tars** against the backup manifest (corruption
check), the **release manifest** (its sha256 against the index and against `--manifest-sha256`), that **every image of that release exists locally with
exactly the recorded ID** (no pull, no build; a missing or moved image is refused before anything is created), **warns when a release image is not the
image that wrote the backup, refuses to start images whose migrations are older than the backup's schema version**, **refuses a project that already has a
database volume**, starts a NEW project (new volume `<project>_pgdata`), runs the role bootstrap, `pg_restore --clean --if-exists --exit-on-error` into
it, starts the services with that release's tag and compares the running image IDs with its manifest. The old stack and its volume are never touched;
you remove them yourself, deliberately, when you are satisfied (`docker compose -p NAME down -v` is the only command that deletes data, and no script
runs it). Restored data is the state at the time of the backup: anything created after it is not there. Creating the administrator again is not needed
(the users are in the dump).

**Backups made before release manifests** (they record no release): `restore --from BACKUP --project NAME --tag TAG` still works as a compatibility path.
`TAG` must name existing local images `sakuraops-lab-<service>:TAG` (for example ones you tagged by hand with `docker tag`); no manifest is checked, the
script says so in a warning, and the other checks (corruption check, schema version, project must be new) stay. The documented manual alternative is to
check out the commit that wrote the backup, run `build` for it (a new manifest) and use `--release`.

## Enrollment information for the wizard (NEXT-029b)

The "Dodaj serwer" wizard builds the host command from `GET /api/v1/enrollment-config`, which the hub fills from the file named by `-enrollment-info-file`
(docs/dev/add-server-wizard.md, `internal/enrollinfo`). In the lab Compose stack that file is `<secrets>/public/enrollment-info.json`, mounted read-only into
the hub as `/etc/sakuraops-enrollment-info.json` (`internal/labdeploy` pins the flag, the path and the mount). `scripts/lab-install.sh` (`install`, `update`,
`start`; `restore` only when it is missing) runs `scripts/lab-enroll-info.sh` before the hub starts. It reads public material only and writes no secret:

| Value | Derived from |
| --- | --- |
| `controller_url` | `https://HOST:PORT`: HOST is `SAKURAOPS_LAB_AGENT_HOST` if you set it, else `SAKURAOPS_LAB_ENROLL_BIND`, else `127.0.0.1`; PORT is `SAKURAOPS_LAB_ENROLL_PORT` (8444) |
| `gateway_address` | the same for `SAKURAOPS_LAB_GATEWAY_BIND` and `SAKURAOPS_LAB_GATEWAY_PORT` (8443) |
| `gateway_server_name` | the first DNS name (else IP) in `public/gateway-server.crt` (needs `openssl`) |
| `controller_ca_sha256`, `gateway_ca_sha256` | `sha256sum` of `public/enroll-server-ca.crt` and `public/gateway-server-ca.crt` (the wizard asks you to compare with the files on the host) |
| `trust_keys` | `public/signer-public-key.txt` |
| `min_version` | `SAKURAOPS_LAB_MIN_VERSION`, else the previous file's, else `0.2.0-alpha.1` (an anti-downgrade floor: your own signed release must be at least this) |
| `release_key_id`, `verifier_sha256` | `SAKURAOPS_LAB_RELEASE_KEY_ID`, `SAKURAOPS_LAB_VERIFIER_SHA256`, else the previous file's, else left out (the wizard then says the installer will only print them) |

The host name in the URL must be a name or address that the **certificates carry** (`lab-secrets.sh --gateway-name/--enroll-name`); the script cannot know it,
so it uses the address the listeners are published on. When you reach the hub by a DNS name that is in both certificates, `export SAKURAOPS_LAB_AGENT_HOST=NAME`
in the shell that runs `lab-install.sh`; the name is remembered in `public/enrollment-agent-host.txt` (one public line), so a later `update` in a shell without the variable keeps it, and a changed name prints a WARNING naming both (delete that file to go back to the bind address). Invalid values are dropped, never written (the hub refuses to start on a bad file, and the values reach a root command
line). The file is rewritten on every `install`, `update` and `start`; export the variables again, or rely on the kept values above.
Checked by `internal/labdeploy/enrollinfo_script_test.go` (the hub's own parser accepts the output, hostile values are dropped, owner values are kept), by
`scripts/lab-compose-check.sh` (a complete command on a fresh install) and by the Lab Upgrade Drill (a complete command after updating a 99142e7 stack).
**NOT RUN:** the owner's VM and a LAN name.

**Legacy `restore --tag TAG`** (backups from before release manifests): the images carry hand-made tags and the checkout's compose file passes the hub `-enrollment-info-file`, which images older than the wizard (#123) do not know. Run that restore from the checkout whose commit built those tagged images (its compose file has no such flag), as the manual alternative in "Restore and rollback" says.

## Part C: the enrollment process (issue #99)

`enroll` is the agent-facing enrollment listener as its own container (design and role: docs/dev/enrollment.md). In `compose.lab.yaml`: uid 10008, `group_add: ["10011"]`, read-only root, no capability, the issuer socket volume mounted read-only (a
connect needs no write to the volume), networks `db_enroll` (internal, PostgreSQL only) and `enroll_edge` (no masquerade, one published port), its own three secrets, `depends_on` migrate and a healthy issuer. Its whole command line is pinned
(`internal/labdeploy/enrollargs.go`): `serve -listen 0.0.0.0:8444 -tls-cert-file ... -tls-key-file ... -database-url-file ... -issuer-socket /run/sakuraops/issuer/issuer.sock`, and nothing else.

The hub lost the listener (no `-enroll-*` flags, no issuer socket, no port). `-allowed-uid 10008` on the issuer (set since part A) is now meaningful: the process in this container is the only peer.

**Agent side.** The agent enrolls against `https://HOST:${SAKURAOPS_LAB_ENROLL_PORT}` with `-controller-ca public/enroll-server-ca.crt` (the certificate names are `enroll.lab.invalid` and `127.0.0.1` unless `--enroll-name` said
otherwise; the name must match what the agent connects to). The invite is created in the UI (through the front), approved there after the fingerprint on the host's console is compared, and the host then connects to the gateway.

**Upgrading a part A or B stack.** `scripts/lab-install.sh update` re-runs the bootstrap and the migrations before it starts anything, but the new secrets (`enroll_password`, `enroll_database_url`, `enroll_tls_key`, `enroll_tls_crt`)
must exist first and `lab-secrets.sh` never touches an existing directory. Make them with a one-off run of the script into a NEW directory and copy only the four enroll files plus `public/enroll-server-ca.crt` into the existing
secrets directory (as root, `0400`, owner 10001 for `enroll_password` and 10008 for the other three), then run `update`. `preflight` fails with the missing file names until you have done it. No existing secret, volume or backup is changed.

**Backups from before part C.** A backup made by a stack that had no `enroll` container records an empty `image_enroll=`. Restoring it with the compatibility path `--tag TAG` leaves the `enroll` service out (it says so, does not require or fake an image, starts the other services and does not wait for `enroll`): the restored stack is the old one. A release manifest always lists `enroll`; one that does not (never written by this script) would be restored the same way. Checked statically by `TestRestoreSkipsTheEnrollServiceOfAnOlderBackup`.

**Certificate renewal (NEXT-027).** The gateway container joins the issuer's socket group (10011), mounts the socket directory read-only and runs with `-issuer-socket`; the issuer runs with `-renew-uid 10005`, so an enrolled lab agent renews its own certificate over a new mTLS connection (docs/dev/cert-lifecycle.md) instead of expiring after the issuer's validity (7 days by default). `internal/labdeploy` pins `-allowed-uid`, `-renew-uid` and the gateway's `-issuer-socket`, the gateway's one extra group and its read-only mount; `scripts/lab-compose-check.sh` asserts against the running stack that the issuer admits `renew` from the gateway and refuses `issue` and `info` from it, refuses `renew` from the enrollment process, and that the gateway without the socket group cannot reach it (`sakuraops-probe issuer-renew-op` / `issuer-issue-op`: an ephemeral key and a random identity, nothing can be certified). A full renewal inside Compose is covered by the real-process integration test, not by this script.

**Issuer binding.** The Compose issuer has no `-direct-uid`: its enrollment peer (uid 10008) is bound to approved enrollment attempts (migration 00028, docs/dev/issuer.md). `scripts/lab.sh` marks its own uid direct because the lab helper that certifies the simulated agents runs as the same user; that is lab-only and says nothing about the Compose stack (`internal/labdeploy` refuses `-direct-uid` there).

**State and backup.** The enrollment process keeps nothing on disk. Everything it writes is in PostgreSQL (covered by the dump); the issuer volume it mounts holds a socket only. `restore` and `update` therefore list `enroll` among the images
and nothing more.

**CI (`Lab Compose`, step `enroll`): NOT RUN on the owner's VM.** Own certificate verifies against its own CA and name, the gateway's CA and a wrong name are refused, the certificate is not the gateway's, no TLS 1.1; only the three routes
answer (the browser API and `/healthz` are 404, GET is 405, plain HTTP closed); the hub's container listens on 8080 only and mounts no issuer volume; the process connects as `sakuraops_enroll` only; the issuer socket works for uid 10008 with
group 10011 and for no other combination; the enrollment role's real credentials are accepted for the enrollment tables and refused for users, sessions, the signer journal, commands, hosts, audit reads, a login audit row, updates of hosts and
DDL; its password does not open `sakuraops_app`; port, network, secret and hardening checks of the other steps include the new service. A real enrollment through the published port is in `scripts/lab.sh` (`go test -tags lab -run TestLabEnrollment ./test/lab/`),
not in the Compose job.

## Tests

| What | Where | Needs docker | Ran |
| --- | --- | --- | --- |
| Compose and Dockerfile policy (no `0.0.0.0` ports, no privileged, read-only, cap_drop, one uid per service, secrets exactly per service and owned by that service's uid, no env secrets, internal networks, no simulator or lab flag, no tags, pinned bases), with about 60 compose and 7 Dockerfile negative mutations (29 of them for the enrollment process) | `internal/labdeploy` (`go test ./internal/labdeploy/...`) | no | locally and in CI (`Go`, `Lab Compose`) |
| `docker compose config` of the lab file, and that it does not render without `SAKURAOPS_LAB_SECRETS_DIR` | same package | yes (skipped path logs that docker is absent) | CI only |
| `lab-secrets.sh`: files, modes, no overwrite, outside the repo, nothing printed, no fixture values, fresh randomness, no partial directory on failure | same package (builds the three tools) | no | locally and in CI |
| Health probe (including `issuer-info`) | `cmd/sakuraops-probe` | no | locally and in CI |
| TLS front: forwards, strips every forwarding and client-address header and adds none, per-client login limiter (429, bounded table, refund, path variants), AEAD-only TLS 1.2 suites, connection cap, 413, HSTS once, 421 for a wrong Host, refuses Upgrade, TLS 1.2/1.3 only, no plain HTTP, SSE flushing, body limit, plain 502, refusals at start (root, loose key, bad upstream) | `cmd/sakuraops-front` | no | locally and in CI |
| Release manifests against the REAL `lab-install.sh` with a fake `docker` and a throw-away git repository: manifest contents, modes, index, printed hash, reuse on a second build, dirty tree and wrong commit refused, state directory rules (inside the repo, relative, 0755, symlink), `verify` (matching, mismatch of a container or a one-shot, moved tag, missing image, wrong offline hash: all stop the stack and remove nothing), edited or loosened manifest, hostile pointer files, `restore --release` guards (unknown release, missing image, moved tag, wrong hash, edited manifest, corrupted dump) with no docker call that creates anything, every one of the ten containers compared (a mutation that skips one fails), a wrong offline hash refused without stopping, per-project pointers, manifests rewritten with a matching index but a missing, duplicated or foreign-tagged entry, an interrupted build explained and not repaired, a build that provably runs in a pristine export (HEAD asserted, temporary directory removed, no worktree left) and the bypasses of the clean-tree check (`.git/info/exclude`, a global excludes file, skip-worktree, assume-unchanged, `status.showUntrackedFiles=no`, a hidden change to a file compose runs), every `compose up`/`run` preceded by the image guard, `.env` ignored and refused, and a static check that the script has no `:local`, `:previous`, `docker tag`, `docker rmi` or unguarded `compose up` | `internal/labdeploy/release_test.go` | no | locally and in CI |
| Install and bootstrap scripts: usage and refusals without docker (relative or in-repo backup directory, bad project name or tag, restore from a non-backup, bad user name, loose password file), no firewall/package/data-deleting commands in them, the owner table equals `lab-secrets.sh`, owner-provided UI certificate | `internal/labdeploy` | no | locally and in CI |
| Clean start, health, readiness, loopback-only ports (`ss` and `docker port` and a connect on the runner's own address), hardening (inspect and `/proc/PID/status`), per-service secrets (mounts, reads with the service uid, ownership), network isolation (with controls), gateway certificate (right CA, wrong CA, wrong name, TLS 1.2) and **passthrough** (the gateway's own certificate is presented, rogue or missing client certificate gets a TLS alert), the **TLS front** (HTTPS UI, HSTS, hub headers, TLS versions, wrong Host 421, wrong Origin 403, plain HTTP closed, `__Host-` cookie with Secure/HttpOnly/SameSite=Strict), **bootstrap once** (second attempt exit 4, bad password files exit 3, no password in any output), simulator off and no lab seam, restart and down/up keep data, **install preflight refusals, update with backup, restore drill into a second project with EXACTLY the image IDs of the old release (point in time), refusal to overwrite a project, a changed dump or volume tar refused (corruption check), a backup newer than the images refused, port/origin checks, schema version printed before and after, original stack untouched**, the **release manifest** (modes 0700/0600, index hash, git sha, running image IDs equal the manifest, a retagged image, an edited or loosened manifest and a wrong offline hash each refused with the stack stopped and nothing removed, a dirty tree refused, `update` writes a second manifest and keeps the first, `restore --release OLD` starts exactly the old IDs, a manifest with a wrong hash and a missing image are refused), the **per-client limiter** (client A gets 5 wrong logins through and then 429 from the front, client B on another address still logs in, A stays limited), **password-file safety** (symlink and other-owner files refused), missing secret, empty signer key, wrong DB password, role limits | `scripts/lab-compose-check.sh`, job `Lab Compose` (`.github/workflows/lab-compose.yml`) | yes | CI only; see the PR for the run |
| Upgrade from the release the owner installed (`deployment/compose/upgrade-baseline.txt`) to the commit under test with the documented update, a real baseline agent, state, identity and secrets comparison, and the rollback drill | `scripts/lab-upgrade-drill.sh`, `test/labdeploy/labinfo`, `test/labdeploy/labapi`, job `Lab Upgrade Drill` (`.github/workflows/lab-upgrade.yml`) | yes | CI only; see the PR for the run |

`Lab Compose` is a required check on `v2/native-agent-blueprint` (owner decision of 2026-12-03). `Lab Upgrade Drill` is required since 2026-12-04 (owner decision on #105). `make lab-deploy-test` runs the docker-free tests and ShellCheck.

## Open questions for the owner

1. **Simulator switch.** Done (issue #105, docs/dev/simulator.md): off by default in every component and written out in the compose file.
2. **Client address behind the front.** Done (owner decision 2026-12-03): the hub trusts exactly the front's fixed address, see the trust model.
3. **UI TLS front is in-repo Go**, not nginx/Caddy: one static binary on the same distroless base, no new third-party image to pin or scan, about 200
   lines, unit-tested locally. Is an in-repo proxy acceptable for the lab, or should it be replaced by a pinned third-party proxy later?
4. **Image tags and digests.** Our own images have no registry digest; the manifest of a published lab release is still open.
