# Profiles, host profile assignment and effective configuration (NEXT-013c)

Migration `00009_profiles.sql`; design in docs/21-profiles.md, data model in docs/22-data-model.md, permissions in docs/15-permissions.md,
API in `api/openapi/sakuraops.v1.yaml` (tag `profiles`, hosts).

## What exists

- **Builtin `linux-basic` v1** (`builtin/profiles/linux-basic.json`, embedded). JSON, strict (unknown fields refused). It lists the task
  versions by slug and version; the hub resolves the digests from the compiled builtin tasks (`profiles.LoadBuiltins`) and freezes the document
  as RFC 8785 canonical bytes (`task.Canonicalize`, the one canonicalisation of the hub) with its digest.
- **Startup sync** (`builtinSet` in `cmd/sakuraops-server`): tasks first, then profiles, in one retry loop. Same rule as the builtin tasks:
  same slug and version with another digest is `*profiles.BuiltinDriftError` and the hub refuses to start (a release must bump the version);
  builtin ids must stay inside `profiles.ReservedPrefixes` (`linux-`, `sakura-`, `builtin-`, enforced by a CHECK and a unit test).
- **Immutable versions.** Only published versions are stored (no draft table: authoring is post-MVP). A trigger refuses UPDATE, DELETE and
  TRUNCATE for every role; the app role has no such grants. The insert trigger recomputes the digest and cross-checks the document (slug,
  version, name, `policy.max_risk = D0`, defaults ranges, every task reference must be an existing published task version with the same
  digest and risk D0, no duplicates).
- **Content (MVP, deliberately small).** `defaults`: `disk_warn_percent` 50-99, `disk_crit_percent` 51-100 (both or neither, warn below
  crit), `load_warn_per_cpu` 1-64, `observation_ttl_minutes` 5-1440; `policy.max_risk`: only `D0`; `tasks`: pinned refs. The environment is a
  host property and is never changed by a profile. No schedules (docs: none before stage 5), no secrets, no scripts.
- **Host assignment.** `hosts.profile_version_id`, nullable. A new host gets the latest published `linux-basic` in the same statement that
  inserts it. Hosts created before the builtin sync (the sync runs after the migration, so the migration cannot backfill) have no profile
  until an administrator assigns one; the card shows "brak profilu". Assigning (`PUT /api/v1/hosts/{id}/profile`) needs `policy.manage`
  globally, a fresh password confirmation, the host's `If-Match`, bumps `policy_rev` and writes `host.profile_assign` (from and to as
  `slug@version`) in the same transaction; the same version again writes nothing. Publishing a newer profile version never moves a host.
  A retired host is 409 `host_retired`, a retired profile 409 `profile_retired`; the database also refuses a retired profile and a profile
  change without a `policy_rev` bump.
- **Effective config** (`GET /api/v1/hosts/{id}/effective-config`): global defaults (`profiles.GlobalDefaults`) overlaid by the pinned profile
  version, each field with its source (`global_default` or `profile` with slug and version). `tasks` are the profile's pinned refs with
  `runnable` = `task.Availability` and host `active`; reason `adapter_not_accepted` or `host_not_active`. A profile makes nothing runnable.
  The stored bytes are verified against the digest on every read.
- **`GET /hosts?exclude_retired=true`** filters in SQL before paging; the hosts UI uses it instead of hiding retired rows client side.

## Deferred (not implemented, not promised)

Custom profile authoring (draft, validate, publish, retire, and the audit actions `profile.publish`/`profile.retire`), host overrides (only
tightening would be allowed, so they are omitted entirely), group defaults, suggested schedules, Web/Database/Docker presets (inactive
proposals), a profile UI beyond the read-only "Profil" row of the host card. (Plan pinning of the profile version is implemented with plans, NEXT-015a: docs/dev/plans.md.)

## Recovery

Forward-only migration; rollback is restore from backup. Assignment is reversible by a new assignment (a new revision, never a revert of a
revoke). Tests with custom profiles insert them as the owner role, because there is no authoring API.
