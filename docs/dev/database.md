# Database: roles, migrations, queries (NEXT-004)

PostgreSQL 18 (image `postgres:18-trixie`, pinned by digest in the integration tests; the
same digest as the dev Compose file in `docs/dev/compose.md`, keep the two in step; the untagged test `TestPostgresDigestMatchesCompose` in
`test/integration/digest_test.go` runs in `make test` and fails, naming both values, when they differ).
Nothing here connects to a real instance: tests start a throwaway container.

## Layout

| Path | Purpose |
| --- | --- |
| `db/bootstrap/roles.sql` | one-time, idempotent, run by a superuser: roles, schema, revokes |
| `db/migrations/NNNNN_name.sql` | goose migrations, embedded into the binaries (`db/migrations` package) |
| `db/queries/*.sql`, `sqlc.yaml` | sqlc queries; generated code is committed in `internal/store/dbgen` |
| `db/sqlc/prelude.sql` | sqlc-only stand-in for the schema and goose table created outside migrations |
| `cmd/sakuraops-migrate` | the migrator: `up`, `status`, `version` (no `down`) |
| `internal/store` | pgx pool for the hub, `SchemaVersion`, `GetInstanceSettings` |

## Roles

| Role | Can | Cannot |
| --- | --- | --- |
| `sakuraops_migrator` | owns schema `sakuraops` and everything in it, runs migrations, owns the goose table | create objects in `public`, superuser, create roles or databases |
| `sakuraops_app` (hub) | `USAGE` on schema, exactly the grants each migration gives it (baseline: `SELECT, UPDATE` on `instance_settings`; 00002: `SELECT, INSERT` on `users` and `audit_events`, full DML on `sessions` and `login_throttle`, no `UPDATE`/`DELETE` on audit), `EXECUTE sakuraops.schema_version()` | any DDL (`CREATE`, `ALTER`, `DROP`, `TRUNCATE`), temp tables, `INSERT`/`DELETE` on settings, read or write the goose table, `SET ROLE` |

- Everything lives in schema `sakuraops`; `CREATE` on `public` is revoked from `PUBLIC`, and
  `PUBLIC` has no `CONNECT` on the database. Both roles are `LOGIN` only (no superuser,
  createdb, createrole, replication, bypassrls).
- There are no default privileges: every migration must `GRANT` what the application needs.
- The hub learns the schema version through the `SECURITY DEFINER` function
  `sakuraops.schema_version()`, so it needs no access to the goose table. This is the one
  place where "app cannot touch the goose table" required an indirection.
- Run the bootstrap once as a superuser, passwords never hardcoded:

  ```
  psql -v ON_ERROR_STOP=1 -d <database> -f db/bootstrap/roles.sql
  ```

  with `SAKURAOPS_MIGRATOR_PASSWORD_FILE` and `SAKURAOPS_APP_PASSWORD_FILE` in the environment
  (files, preferred), or `-v migrator_password=... -v app_password=...` (visible in the process
  list; lab use only). Empty or missing passwords abort the script. Re-running resets the
  passwords and re-applies `NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS LOGIN`
  to both roles, so roles that existed beforehand are hardened too; it is otherwise a no-op.
  If either role is a member (direct or inherited) of a privileged or `pg_*` role, or the two
  roles are members of each other, the script fails with an error and revokes nothing.

- **UPGRADE STEP (NEXT-015b): existing deployments must re-run `db/bootstrap/roles.sql` with a signer password (`SAKURAOPS_SIGNER_PASSWORD_FILE` or `-v signer_password=...`) BEFORE applying migration 00011.** The bootstrap is idempotent. Without the role, 00011 fails with `role sakuraops_signer does not exist: run db/bootstrap/roles.sql (idempotent) before migrating` and changes nothing. The bootstrap now refuses to run without the signer password.
- A third role, `sakuraops_signer` (NEXT-015b), is created by the same bootstrap (`SAKURAOPS_SIGNER_PASSWORD_FILE` / `-v signer_password=...`, required). It reads what the plan recheck reads (column-level) and inserts into the signer journal; grants in docs/dev/signing.md. Run the bootstrap before migration 00011. Migration 00014 (NEXT-015c) adds `SELECT (id, host_id, state)` on `agent_identities` for this role; no new role and no bootstrap step.

- **UPGRADE STEP (NEXT-017a): existing deployments must re-run `db/bootstrap/roles.sql` with an issuer password (`SAKURAOPS_ISSUER_PASSWORD_FILE` or `-v issuer_password=...`) BEFORE applying migration 00012.** Idempotent; without the role, 00012 fails with `role sakuraops_issuer does not exist: run db/bootstrap/roles.sql (idempotent) before migrating` and changes nothing. A fourth role, `sakuraops_issuer`, reads the identity and the minimum of a host and inserts certificates and its journal (docs/dev/issuer.md). The bootstrap now refuses to run without the issuer password.

- **UPGRADE STEP (NEXT-017b): existing deployments must re-run `db/bootstrap/roles.sql` with a gateway password (`SAKURAOPS_GATEWAY_PASSWORD_FILE` or `-v gateway_password=...`) BEFORE applying migration 00013.** Idempotent; without the role, 00013 fails with `role sakuraops_gateway does not exist: run db/bootstrap/roles.sql (idempotent) before migrating` and changes nothing. A fifth role, `sakuraops_gateway`, reads the columns of the revocation lookup and writes only `agent_connections` (docs/dev/gateway.md). The bootstrap now refuses to run without the gateway password.

- **UPGRADE STEP (NEXT-018a): existing deployments must re-run `db/bootstrap/roles.sql` with a worker password (`SAKURAOPS_WORKER_PASSWORD_FILE` or `-v worker_password=...`) BEFORE applying migration 00015.** Idempotent; without the role, 00015 fails with `role sakuraops_worker does not exist: run db/bootstrap/roles.sql (idempotent) before migrating` and changes nothing. A sixth role, `sakuraops_worker`, reads what the plan recheck reads, updates only the state, lease, fence and step columns of the run tables and inserts commands (docs/dev/runs.md). The bootstrap now refuses to run without the worker password. Dev: `scripts/dev-secrets.sh` creates `worker_password` and `worker_database_url`. Rollback is restore from backup (forward-only migrations).
- **UPGRADE STEP (issue #99): existing deployments must re-run `db/bootstrap/roles.sql` with an enroll password (`SAKURAOPS_ENROLL_PASSWORD_FILE` or `-v enroll_password=...`) BEFORE applying migration 00027.** Idempotent; without the role, 00027 fails with `role sakuraops_enroll does not exist: run db/bootstrap/roles.sql (idempotent) before migrating` and changes nothing; the bootstrap refuses to run without the password. A seventh role, `sakuraops_enroll`, belongs to the separate enrollment process (`cmd/sakuraops-enroll`, docs/dev/enrollment.md "The role sakuraops_enroll"): SELECT and column-limited UPDATE on `enrollment_invites`, SELECT, column-limited INSERT and UPDATE on `enrollment_attempts`, SELECT of eight public columns of `agent_certificates`, INSERT of seven columns of `audit_events` (never an actor), and nothing else. Two `SECURITY INVOKER` triggers (`audit_events_enroll_guard`, `enrollment_invites_enroll_guard`) restrict the audit actions and the invite transitions of this role only. The hub (`sakuraops_app`) keeps all its grants; the hub no longer serves the agent-facing listener. Every grant is pinned line by line in `test/integration/testdata/role_grants.golden` and each one is proved necessary by `TestEnrollRoleHoldsExactlyWhatTheFlowNeeds`.

- **Gateway role timeout (not done, review info).** `sakuraops_gateway` can hold `FOR SHARE` locks on `hosts` through the 00030 function, so a role-level `idle_in_transaction_session_timeout` would bound a stuck transaction on the server side; today only the gateway pool's client-side 30 s setting (`internal/store/store.go`) does. `ALTER ROLE ... SET` needs superuser, and migrations run as `sakuraops_migrator` (NOCREATEROLE), so a forward Goose migration cannot do it; it belongs to `db/bootstrap/roles.sql` (as for `sakuraops_enroll`) and needs an owner decision to change the bootstrap. No migration was added for it.
- **Migration 00028 (issue #99 review F1)** gives `sakuraops_issuer` SELECT of exactly five columns (`enrollment_invites`: id, agent_id, state; `enrollment_attempts`: invite_id, key_fingerprint, cert_serial) so that the issuer can bind a certificate to an approved enrollment attempt (docs/dev/issuer.md). No bootstrap step. The bootstrap also sets `CONNECTION LIMIT 16`, a role-level `statement_timeout` and `idle_in_transaction_session_timeout` for `sakuraops_enroll` and withdraws large-object creation from PUBLIC (re-run it on upgrade).

## Transport security (TLS)

Dev and CI connect to a local throwaway container without TLS (`sslmode=disable` on loopback).
That is acceptable only there. Any non-local deployment must use `sslmode=verify-full` with a
CA that signs the server certificate. The code does not enforce this yet; it is a production
gate tracked in #36.

## Migrator

```
sakuraops-migrate [-database-url-file PATH] [-timeout 2m] up|status|version
```

- The URL comes only from `-database-url-file` or `SAKURAOPS_DATABASE_URL_FILE` (a file path),
  never from argv content, and is never printed or logged. Driver errors are logged as a
  classification (`sqlstate`, `network error`, `timeout`) plus the server message for SQL
  errors, never host, user or URL.
- File policy (`internal/dsnfile`): refused unless the mode is 0600 or 0640 (any group write
  or any access for others is refused); group-readable 0640 is accepted with a warning;
  missing, non-regular, empty, or larger than 4 KiB is refused. Checks run on the opened
  descriptor.
- Concurrency: goose `Provider` with a PostgreSQL session advisory lock (polled every second,
  up to 2 minutes), so two migrators started together both exit 0 and each migration is
  applied once.
- Exit codes: `0` ok, `1` database or migration failure or timeout, `2` usage, `3` URL file
  or URL rejected.
- The goose table is `sakuraops.goose_db_version`.

## Policy

- **Forward-only.** Migrations have no `Down` section (a test rejects it) and the migrator has
  no `down` command. Rollback is restore from backup (docs/07-operations.md: backup before
  upgrade; roll back the image only if the schema stays compatible, otherwise restore).
- Migrations are immutable once released; fix forward with a new file.
- Destructive changes need a backup and restore plan in the PR (docs/22-data-model.md).
- Upgrade test: the integration tests apply an earlier version, write data through the
  application role, upgrade, and check the data survived.
  `TestStepwiseUpgradeKeepsData` uses a test-only fixture as the second step; the real stepwise
  case is `TestMigration00002UpgradeFromBaseline` (baseline, data written, upgrade to the real
  `00002_local_auth.sql`, data kept, only 00002 applied).
- The hub requires `schema_version == migrations.LatestVersion()` (compiled in) for `/readyz`.
  A database that is ahead of the binary is not ready either (`schema_ahead`).
- There is **no binary downgrade**. A database migrated by a newer release is refused by an
  older binary; going back means restoring the backup taken before the upgrade, then running
  the older image.

## Hub readiness

`-database-url-file PATH` (optional) gives the hub a pool as `sakuraops_app`; the pool connects
lazily, so the hub starts while the database is down.

| `GET /readyz` | Meaning |
| --- | --- |
| 200 `{"status":"ready","schema_version":N}` | database reachable, schema version equal to the compiled-in version |
| 503 `schema_outdated` | reachable, but not migrated or older than this binary |
| 503 `schema_ahead` | migrated by a newer release; "Database schema is newer than this binary supports." (fail closed, logged with have/need) |
| 503 `db_unavailable` | connection or query failed (details only in the redacted log) |
| 503 `db_not_configured` | started without `-database-url-file` |

Errors use the docs/23 envelope; no DSN or driver text is returned. `/readyz` is a reserved
path and never falls back to the SPA. `/healthz` stays a pure liveness probe.

## Compose wiring

`deployment/compose/compose.dev.yaml` runs the bootstrap, the migrator and the hub in order with
a separate secret file per role; see `docs/dev/compose.md` (secret isolation, scenarios).

## Commands

```
make sqlc               # regenerate internal/store/dbgen
make sqlc-check         # regenerate and fail on drift (CI)
make test-integration   # needs docker; starts and removes its own postgres container
go test -race ./internal/store/...
```

The integration suite starts a container on a random `127.0.0.1` port with random
passwords (env file mode 0600) and tmpfs data, runs the real `roles.sql`, and removes the
container afterwards. Cases: fresh migrate, re-run no-op, stepwise upgrade with data, two
concurrent migrator processes, in-process concurrent runners on a slow migration, application
role denials (DDL, goose table, singleton rows), role attributes, bootstrap idempotency and
password-file variant, singleton and check constraints, `/readyz` (unmigrated, current, newer
binary, database ahead of the binary, container stopped), no connection details in output on wrong
password and refused connection, bootstrap hardening of pre-existing roles, and the hub binary through its flag.

## Not included

- Backups and restore tooling, TLS to PostgreSQL (see Transport security above; the test connections use `sslmode=disable`
  on loopback), connection poolers, row-level security.
- Tables other than `instance_settings`, `users`, `sessions`, `login_throttle` and `audit_events`
  (migration 00002, `docs/dev/auth.md`); the rest of docs/22-data-model.md arrives with
  NEXT-008, 013, 014, 015, 018.
