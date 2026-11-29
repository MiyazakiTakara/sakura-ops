# 23. REST/OpenAPI contract v1 (draft)

Base /api/v1, JSON UTF-8, strict request schemas and bounded sizes. REST for GUI and skr, SSE for live events, gRPC agent separate, WSS only SSH. No raw shell route. Concrete OpenAPI YAML and generated clients during NEXT-006; table below is normative planning scope, not running endpoints.

## Conventions

Opaque UUID, RFC3339 UTC, integer revisions, cursor pagination `{items,next_cursor}`, sort stable. Error `{code,message,request_id,field_errors:[{path,code,message}]}`; no traceback or cross-scope data. 400 malformed, 401 unauthenticated, 403 forbidden (404 for hidden objects), 409 stale/idempotency conflict, 422 invalid/unsupported, 429 limited, 503 dependency unavailable. Mutations check auth/scope/CSRF for browser, scoped token for CLI, audit; Idempotency-Key for run/create/claim where specified, same key and payload returns existing resource, mismatch 409. ETag/If-Match for mutable resources, immutable published versions. Return 202 only for accepted async job, never success of operation.

| Method / path | Contract / response |
| --- | --- |
| POST /auth/login | username/password, generic invalid, session cookie + CSRF. Implemented (NEXT-007): `/api/v1/auth/login`, see docs/dev/auth.md and the OpenAPI file; 401 `invalid_credentials`, 429 `login_throttled`, 403 `origin_forbidden`/`csrf_invalid` |
| POST /auth/logout; GET /auth/me | revoke; identity/scopes/available features. Implemented so far: `POST /api/v1/auth/logout` and `GET /api/v1/auth/session` (user, CSRF token, expiries); NEXT-008 adds to `user` the active `grants`, the computed `permissions` (global and per group) and `reauth_expires_at` on the session; `is_admin` stays as a deprecated field. Also implemented: `POST /api/v1/auth/reauth` (password confirmation on the session; 403 `reauth_failed`, 429 `login_throttled`). NEXT-012 adds `POST /api/v1/auth/password` (self-service change: session only, CSRF; wrong current password 403 `invalid_credentials`, throttle shared with login 429, policy 422 `new_password`; success revokes ALL sessions and API tokens of the user and returns a NEW session with a new cookie and CSRF token; audited `auth.password_change`) and `must_change_password` on `user`; a user with a temporary password gets 403 `password_change_required` on every route except session, logout and password |
| GET /system/status; GET/PATCH /settings | redacted status; validated config+revision. Implemented (NEXT-010): `GET /api/v1/status` (path differs from the planning name: any signed-in user; hub version/build, database state and schema version, local login configured, server time; only real components, no agents or gateway until they exist), `GET /api/v1/settings` (`host.read` in any scope) and `PATCH /api/v1/settings` (`rbac.manage` global, password confirmation within 5 min, `revision` in the body, 409 `settings_conflict`, 422 `field_errors` for `instance_name`, `timezone` (IANA), `public_url` (https, display only); audited `settings.update`; see docs/dev/auth.md). Revision travels in the body rather than `If-Match` |
| GET/POST /users; PATCH /users/:id; roles/tokens | admin scoped, auth revision and revoke. Implemented (NEXT-008): `GET/POST /api/v1/users`, `PATCH /api/v1/users/{id}` (disable/enable), `POST /api/v1/users/{id}/unlock`, `GET/POST /api/v1/users/{id}/grants`, `DELETE /api/v1/users/{id}/grants/{grant_id}`, `GET/POST /api/v1/groups`, `GET /api/v1/groups/{id}`. Mutations: Admin (`rbac.manage`, global) + password confirmation within 5 min (403 `reauth_required`), recheck and audit in the same transaction; 409 `last_admin`/`username_taken`/`group_exists`/`grant_exists`; 422 with `field_errors`. Group reads are filtered by `host.read` before paging; a foreign group is 404 `not_found`, identical to a missing one. NEXT-012 adds `POST /api/v1/users/{id}/password` (administrator reset: `rbac.manage` global + reauth, recheck and audit `user.password_reset` in the same transaction, bumps the target's revision so its sessions and tokens end, optional `must_change_password` default true, 422 `user_id`/`self` when the administrator targets itself) and the optional `must_change_password` on `POST /users`. Tokens (this PR set): `GET/POST /api/v1/tokens`, `DELETE /api/v1/tokens/{id}` (session only, own tokens, 404 for others'), bearer use on `GET /groups[/{id}]`; see docs/dev/auth.md |
| GET/POST /hosts; GET/PATCH /hosts/:id | filter/paginate; metadata/env/profile ref, If-Match. Implemented (NEXT-013a, without profile ref): `GET/POST /api/v1/hosts`, `GET/PATCH /api/v1/hosts/{id}`, `PUT /api/v1/hosts/{id}/env`. List: keyset on (lower-cased alias, id), filters `state`, `env`, `group_id`, `tag`, `q` (alias prefix), `limit` 1-200, scope filter in SQL before paging, no total. Read `host.read` (sessions and tokens); create/patch `enrollment.manage`; env change also reauth. `ETag` `"m<metadata_rev>-p<policy_rev>"` on every host response; `PATCH` and `PUT env` need `If-Match` (428 `precondition_required`, 412 `precondition_failed`, 400 malformed); 409 `alias_taken`, `host_retired`, `invalid_state`; hidden host 404; mutations session-only. See docs/dev/auth.md "Host registry" |
| POST /hosts/:id/suspend, /retire | explicit reason, revoke effects; no history delete. Implemented (NEXT-013a): `POST /api/v1/hosts/{id}/suspend`, `/resume`, `/retire` (`enrollment.manage` global + reauth; reason is a code from a closed vocabulary; retired is terminal). "Revoke effects" (plans, grants, agent certificates) arrives with those features; for now `policy_rev` is bumped |
| GET /hosts/:id/observations | kind, observed_at, ttl, source and status |
| GET/POST /groups; PATCH /groups/:id | membership preview and revision; scope recheck. Group list/create/read: NEXT-008. Membership (NEXT-013a): `PUT/DELETE /api/v1/hosts/{id}/groups/{group_id}` (`rbac.manage` global + reauth; bumps group `revision` and host `policy_rev`). Membership preview and PATCH /groups remain planned |
| GET/POST /profiles; POST /profiles/:id/versions | draft and immutable publish, effective diff |
| POST /enrollments; GET /enrollments/:id | intended host+diagnostic profile, token shown once, expiry |
| POST /enrollments/:id/claim, /approve, /revoke | claim restricted token/CSR, approval user/fingerprint, revoke |
| POST /enrollments/:id/renew | device authenticated; approved identity only |
| GET /tasks; GET /tasks/:id/versions/:version | catalog/status/inputs/contract refs |
| POST /tasks/validate; POST /tasks/drafts | YAML/JSON content, normalized draft errors, no run |
| POST /tasks/:id/versions | publish authorized immutable version/digest |
| POST /plans; GET /plans/:id | task ref, inputs, explicit hosts/group; resolved target snapshot, risk/blockers/expiry |
| POST /plans/:id/approve | exact plan digest, reason, reauth, approval object |
| POST /runs; GET /runs; GET /runs/:id | plan_id + idempotency, 202; history/detail |
| POST /runs/:id/cancel | request cancel, 202, eventual outcome |
| GET /runs/:id/events | SSE with id and Last-Event-ID, scope recheck; replay from DB or resync code |
| GET /runs/:id/results | per-host/step typed results, paging |
| GET/POST/PATCH /schedules; /pause,/resume | after MVP; task/version/grant/rule/timezone |
| POST /console/execute; /console/complete | bounded command/mode, result and allowed suggestions; same services, no PTY |
| GET/PUT /workspace/:file_id | safe workspace IDs/ETag, max bytes, no arbitrary filesystem |
| GET /audit | scoped redacted history |
| POST /sessions/plan, /:id/approve, /:id/connect, /:id/revoke; GET /sessions | later SSH, grant bound to user/host/account, WSS same-origin |
 
## Przykład planu (fikcyjny)

POST /plans: task_id=system-health, version=1, inputs={}, targets={host_ids:[UUID]}. Group selector mutually exclusive with host_ids. Response plan_id, digest, state=ready/blocked/pending_approval, expires_at, risk, effects, targets [{host_id, alias, capability_status, profile_version, adapter_versions, blockers}], approval_required. Nie przyjmować role/risk/sudo/adapter from user. Zmiana target/inputs wymaga nowego planu. POST /runs z plan_id nie zmienia payloadu.

SSE: event id persisted, event type run.status/host.status/step.status/step.result, JSON sanitized; reconnect Last-Event-ID, brak gwarancji dostawy dokładnie raz, UI dedup. Heartbeat comments, bounds, reauth/revoke, if gap beyond retention request snapshot. Nie streamować sekretów. Status offline jest obserwacją kontaktu agenta, nie awarią OS.

## Kontrakty bezpieczeństwa

API i skr używają tych samych services, nie duplikują reguł. Parser komendy nie jest uprawnieniem. CORS same-origin; no CSRF bypass przez content type. Enrollment i agent mają osobne auth i listener, user nie podaje cert identity jako header. SSH grant jednorazowy i bez URL/token logs, autoryzacja host key i OS osobno. Każdy endpoint ma test pozytywny i cross-scope, 401/403/409/422, schema/limits i audit. Nie wystawiać endpointów niezaimplementowanych.

Implemented subset as OpenAPI: `api/openapi/sakuraops.v1.yaml` (see docs/dev/contracts.md).
