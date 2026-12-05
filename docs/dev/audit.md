# Audit history, bounded refusals and retention (NEXT-019)

Status: implemented in migration 00016, `internal/audit`, `internal/store/audit.go`, `GET /api/v1/audit`,
`GET /api/v1/audit/denied`, `sakuraops-server admin audit-prune`, `/admin/audit` and the skr command `audit`.

## What is audited, and where it goes

`audit_events` is the append-only trail (the application role has INSERT and SELECT only). One row per mutation, written in
the same transaction as the mutation (an audit failure fails the mutation, closed). Refused requests are different: a logged
in user can refuse itself 10 000 times a minute, so they are **counted**, not listed one by one (below).

### Event catalogue

`details` holds typed fields only (jsonb object, at most 1 KiB, values short plain strings). The read API returns only the
allow-listed keys of `internal/audit.DetailKeys`; free text of an operator (host description, tags, user names typed into a
form) is not in the list and never leaves the service.

| Action | Meaning | Typed `details` fields |
| --- | --- | --- |
| `auth.login`, `auth.logout`, `auth.bootstrap` | session start/end, first administrator | none (a failed login never stores the typed name) |
| `auth.reauth` | password confirmation on a session (failure rows are individual; the reauth throttle bounds them) | none |
| `auth.unlock`, `auth.break_glass` | login unlock, `admin restore-admin` | none |
| `auth.password_change`, `user.password_reset` | own change, administrator reset | none (`target_user_id` column) |
| `user.create`, `user.disable`, `user.enable` | account lifecycle | none (`target_user_id`) |
| `role.grant`, `role.revoke`, `group.create` | RBAC | `role`, `effect`, `scope`, `group_id` |
| `authz.denied` | a refused state-changing request (forensic codes only, see below) | `permission`, `method` |
| `token.create`, `token.revoke` | API tokens | `permissions`, `expires_in_days`, `token_id` (never the token) |
| `settings.update` | instance settings | `fields` |
| `host.create/update/env_change/retire/suspend/resume/group_add/group_remove/profile_assign` | host registry | `host_id`, `group_id`, `from`, `to`, `reason`, `env`, `profile`, `policy_rev`, `metadata_rev`, `group_revision`, `fields` |
| `task.import/draft_update/draft_delete/publish/retire` | task catalog | `slug`, `version`, `digest`, `risk`, `draft`, `copy_of` |
| `plan.create`, `plan.cancel` | plans | `plan_digest`, `task` |
| `agent.identity_create/cert_issue/revoke/freeze_clear` | agent identities | `agent_id`, `host_id`, `reason`, `certificates_revoked`, `cause`, `freeze_reason` |
| `run.create`, `run.cancel` | runs | `run_id`, `plan_id` |
| `run.retry`, `run.export` | batch results (NEXT-034, migration 00033) | `run_id`, `new_run_id`, `plan_id`, `hosts`, `format` |
| `audit.prune` | retention run (written before the delete, same transaction) | `count`, `denied_count`, `cutoff`, `denied_cutoff`, `older_than_days` |

The action list is a database CHECK (the latest migration is the union of all earlier ones); the UI labels every action in
Polish and a Vitest drift test fails when a migration adds an action without a label.

## Bounded growth of refused requests (design choice)

Options considered: (a) keep one `audit_events` row per refusal but cap per actor and minute and record suppression counts;
(b) aggregate in a separate table. Chosen: **(b)**, table `audit_denied_buckets`, because every refusal stays accounted
exactly (a counter), the history table stays free of noise, and the aggregate has a shorter retention.

* **Routine refusals** (`no_grant`, `reauth_required` on any action, `login_throttled`) are upserted into one bucket per
  `(subject, action, route key, method, code, minute)`: `count`, `first_at`, `last_at`, last `request_id`. The route key is
  the permission name. 10 000 forbidden `POST /hosts` by one viewer are one row (two when the burst crosses a minute) with
  `count = 10000`.
* **Hard cap of rows**: per subject at most 30 distinct buckets per hour; every further refusal increments that subject's
  single `suppressed` row of the hour. Nothing is dropped: the sum of all `count` values equals the number of refusals.
* **Subjects**: `u:<user id>` for a signed-in actor; `n:<network>` for an anonymous source (IPv4 /24, IPv6 /48, or
  `unknown`). Anonymous subjects also share a **global cap of 200** distinct buckets per hour; beyond it one global
  overflow row `n:*`. Today the only anonymous source is a throttled login (counted, not listed, so a flood cannot grow the
  table); other anonymous refusals (401, origin, CSRF without a session) touch no database and are only logged, on purpose:
  recording them would let an anonymous flood consume the connection pool.
* **Forensic refusals stay individual rows** in `audit_events` (`authz.denied`): `explicit_deny`, `token_scope`,
  `subject_invalid`, `stale_revision`, `unknown_permission`. They are capped at 60 per actor per hour; beyond that they are
  counted like routine ones. Failed logins and failed password confirmations (`auth.login`/`auth.reauth` failure) are
  individual rows too; the login and reauth throttles bound them. Conflicts and validation failures of an *allowed*
  mutation (`alias_taken`, `invalid_*`, ...) stay individual: they need the permission, so the actor is privileged.
* **Atomicity**: the decision (update, create under cap, suppress) runs in one transaction under a per-subject advisory
  lock, so concurrent refusals neither lose counts nor exceed the cap.
* **Client address (issue #36)**: the address is the TCP peer. Behind a reverse proxy it is the proxy, so every anonymous
  refusal lands in one network bucket and the per-network separation is meaningless until a trusted-proxy setting exists.
  The read API never shows more than the network; the full address stays in `audit_events.client_addr` (database access only).
* Best effort: a refusal is the answer already given, so a failing counter write is logged, not turned into another error.

## Read API and redaction

* `GET /api/v1/audit` and `GET /api/v1/audit/denied`: `rbac.manage` globally (a global administrator), session only
  (bearer tokens: 403 `token_not_allowed`). No new permission was added: docs/15 has no `audit.read`, and the history names
  users and networks, so it is restricted to the role that already manages them. **Group-scoped readers get nothing**
  (403); a per-host history for group readers is a documented non-goal for the MVP (it would need SQL filtering on
  `details.host_id` against the viewer's visible hosts, plus a decision about showing actor names to non-admins).
* Filters: `action` (prefix), `result`, `actor_id`, `target_user_id`, `host_id` (`details.host_id`), `since` (inclusive),
  `until` (exclusive), `limit` 1-200 (default 50). All are parameters in SQL, shape-checked first (400 on anything else).
* Order and cursor: `(occurred_at, seq)` descending; the cursor is the opaque `(time, seq)` of the last row, so paging is
  stable while rows are inserted (a row written after the first page is not injected into later pages of the same walk).
  There is no total. The scope is applied in the query before paging.
* Redaction: `details` only through the allow-list with a plain-character value check and a secret-shape check (`sot_`
  prefixes, `password`, `bearer`, long opaque strings are dropped); `client_net` is the /24 or /48 network, never the
  address; `request_id` is kept for correlation with logs. Passwords, tokens, CSRF values and envelopes are never stored in
  audit rows, and the API would drop them anyway.
* Reading the history is not itself audited (a read, like all reads in this API).

## Retention and prune runbook

Defaults: `audit_events` 400 days (minimum 90), `audit_denied_buckets` 30 days (minimum 7). No scheduler: the operator runs
the command, e.g. from a monthly cron or by hand.

```
# the database URL file of the MIGRATOR role (the application role has no DELETE and is refused)
sakuraops-server admin audit-prune -database-url-file /path/migrator_url                 # dry run: counts only
sakuraops-server admin audit-prune -database-url-file /path/migrator_url -confirm        # delete
sakuraops-server admin audit-prune ... -older-than 500 -denied-older-than 60 -confirm
```

* One transaction: count the rows to delete (snapshot), insert the `audit.prune` row (count, cutoff), delete. A failing
  delete rolls the `audit.prune` row back too. Rows written after the snapshot are never touched (they have a higher seq).
* The database enforces the minimum for every role, a superuser included: a trigger refuses to delete an audit row younger
  than 90 days or a bucket younger than 7 days, and nobody can TRUNCATE either table. The command refuses shorter values
  earlier with a clear message.
* Nothing references `audit_events` (no inbound foreign key), so retention cannot break active runs, plans, nonces or
  recovery; a future table that references audit would make the delete fail closed (foreign key), not silently dangle.
* Recommendation (no feature): export or back up the audit tables before the first real prune; the delete is not
  reversible except by restore. There is no prune scheduler in the MVP.

## Limitations

* Group-scoped history readers and per-host history for non-administrators: not implemented (follow-up issue).
* Anonymous refusals other than throttled logins are logged only.
* `client_addr` is the proxy address behind a reverse proxy until #36.
* `audit_events` is one table; partitioning is deferred until measured need (docs/22). Indexes: `(occurred_at, seq)`,
  `(details->>'host_id', occurred_at, seq)`, actor, target.
* A database administrator can still alter local audit; external export is a later feature (docs/20).
