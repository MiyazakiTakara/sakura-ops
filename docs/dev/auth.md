# Local authentication (NEXT-007, part A: backend)

Local users, Argon2id passwords, server-side sessions, CSRF protection, a persistent login
throttle, an audit trail and the first-administrator bootstrap (part A), the browser login and
logout UI (part B, see "Browser UI" below), and (NEXT-008) roles, host-group scope, the
administration API with password re-confirmation and the break-glass. Scoped API tokens
(second NEXT-008 PR) are covered below. Password change, administrator reset, the account page,
the token screen and user administration screen (NEXT-012) are under "Password change and reset"
and "Account and administration screens". Local login never
depends on Keycloak (AGENTS.md).

## Bootstrap the first administrator

Needs a migrated database (`sakuraops-migrate up`) and the URL file of the application role
(`docs/dev/database.md`). Interactive, from a terminal:

```
sakuraops-server admin bootstrap -database-url-file /path/to/app_url -username alice
Password:
Repeat password:
```

- The password is read twice from the terminal without echo, checked against the policy and
  hashed. It is never accepted through argv or the environment and never logged.
- If standard input is not a terminal the command refuses (exit 3). For CI and lab tests only,
  `-password-file PATH` reads it from a file that must be a regular file (a final symlink is
  not followed), owned by the invoking user, mode `0600` or tighter (any group or other bit is
  refused), at most 1 KiB, one trailing newline removed.
- It creates the user only when the `users` table is empty, under a transaction-scoped advisory
  lock, so two concurrent runs create exactly one. Otherwise exit 4 and nothing changes.
  The first user gets an active global `admin` grant in the same transaction (migration 00003
  turned the earlier `users.is_admin` placeholder into such grants and dropped the column).
- Exit codes: 0 created, 1 database or hashing failure, 2 usage, 3 password input or URL file
  refused, 4 users already exist. One audit event `auth.bootstrap` is written in the same transaction.

Password policy (`internal/passwd`): at least 12 characters, at most 256 bytes (bounds the hashing
cost), valid UTF-8, no NUL, not equal to the username. Usernames are ASCII
`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, unique case-insensitively (`username_norm = lower(username)`);
restricting to ASCII avoids Unicode normalisation and look-alike names.

## Run the hub with login

```
bin/sakuraops-server -listen 127.0.0.1:8080 -database-url-file app_url \
    -public-origin https://hub.example.test
```

Login is enabled only when both `-database-url-file` and `-public-origin` are set; without
`-public-origin` the hub logs a warning and `/api/v1/auth/*` answers 503 `auth_not_configured`
(this keeps the existing Compose stack working until the frontend change wires it).

| Flag | Default | Meaning |
| --- | --- | --- |
| `-public-origin` | none | exact browser origin, `https://host[:port]`, lower case, no path |
| `-insecure-dev-cookies` | off | development only, see below |
| `-session-idle-ttl` | 30m | sliding idle timeout (1 minute to the absolute TTL) |
| `-session-absolute-ttl` | 12h | hard lifetime from login (at most 30 days) |
| `-argon2-memory-kib`, `-argon2-time`, `-argon2-threads` | 65536, 3, 2 | cost of NEW hashes |
| `-argon2-concurrency` | 4 | maximum concurrent hash operations |

### Cookie and TLS modes

| Mode | Cookie | When |
| --- | --- | --- |
| default | `__Host-sakuraops_session`; `HttpOnly; Secure; SameSite=Strict; Path=/`, no `Domain` | always for real use; TLS is terminated in front of the hub and the public origin is `https` |
| `-insecure-dev-cookies` | `sakuraops_session`; same, but without `Secure` and without the `__Host-` prefix | only on a loopback listener |

The server refuses to start (exit 1) when `-insecure-dev-cookies` is set and `-listen` is not a
loopback address (`127.0.0.0/8`, `::1`, `localhost`; wildcard and empty hosts are not loopback),
when the public origin is not an `http` loopback origin in that mode, or when the public origin is
not `https` in the default mode. The cookie has no Max-Age: it is a browser-session cookie; the
server enforces the real lifetime. The hub does not terminate TLS itself yet; it relies on a
reverse proxy for that and does not trust forwarding headers: the client address used by
the throttle and the audit trail is the TCP peer, unless one fixed proxy is configured (next section).

Dev example:

```
bin/sakuraops-server -listen 127.0.0.1:8080 -database-url-file app_url \
    -public-origin http://127.0.0.1:8080 -insecure-dev-cookies
```

## Sessions

- Token: 32 bytes from `crypto/rand` (256 bit), base64url. Only `SHA-256(token)` is stored
  (`sessions.token_hash`); the raw token exists in the cookie only. Lookups are by hash.
- Login rotates: a new session is created and the session named by a cookie sent with the login
  request is revoked in the same transaction (reason `rotated`).
- Idle TTL slides with use (the stored deadline is written at most every 30 s), never beyond the
  absolute TTL. Both are checked on the server on every request with an injectable clock in tests.
- A session also stops being valid when its user is disabled or `users.revision` differs from
  the revision recorded at login (password or role change), without a separate revoke step.
- Logout revokes on the server (and audits in the same transaction) and clears the cookie.
  A copy of the cookie is useless afterwards.
- Expired sessions and stale throttle rows are deleted opportunistically after a login, at most
  hourly, 7 days after expiry.

## CSRF and origin

Two layers for every `POST`, `PUT`, `PATCH`, `DELETE` (anything except `GET`, `HEAD`, `OPTIONS`)
below `/api/` (also on unknown paths, so later routes cannot forget it):

1. Origin evidence, before routing and before authentication: `Sec-Fetch-Site`, when present,
   must be `same-origin`; `Origin`, when present, must equal the configured public origin byte for
   byte (`null`, other ports, `http`, suffix tricks fail); with no `Origin` the request is accepted
   only with `Sec-Fetch-Site: same-origin`. No evidence at all is refused. 403 `origin_forbidden`.
2. A CSRF token for session routes: `X-CSRF-Token` must equal `base64url(HMAC-SHA256(key =
   session token, "sakuraops-csrf-v1"))`, compared in constant time. It is derived, so nothing is
   stored (the database holds only `SHA-256(token)`, which does not allow computing it) and it
   is bound to exactly one session. The login response and `GET /api/v1/auth/session` return it.
   403 `csrf_invalid`. A missing session answers 401 first.

Login-CSRF: there is no session and so no token before login. The choice is origin evidence
(layer 1) plus `SameSite=Strict` on the cookie plus `Content-Type: application/json` required
(a cross-site form cannot send it without a CORS preflight, and there is no CORS). A forced
login of the victim into the attacker's account is therefore refused.

Handlers registered in `internal/httpserver` through
`requireSession` get authentication and the CSRF check; `healthz`, `readyz` and the SPA stay public.
The only unauthenticated mutating endpoint is `POST /api/v1/auth/login`.

## Client address resolution (trusted proxy)

Every consumer of the client address (the login, reauth and password throttle, the audit trail, the session metadata, the denial audit) reads ONE
value, `clientAddr(r)`, resolved once in the middleware (`internal/httpserver/clientaddr.go`). Enrollment's own listener (`internal/enrollhttp`) is a
separate listener and does **not** use it: it keeps the TCP peer and trusts nothing.

- **Default: no trusted proxy.** The client is the TCP peer (IPv4-mapped IPv6 normalised to IPv4). No header is ever read.
- **`-trusted-proxy=<ONE IP>`** (owner decision 2026-12-03, see #105 and #36): the hub trusts the header `X-SakuraOps-Client-IP` from the immediate TCP
  peer whose address equals this one address (compared after normalisation), and from nobody else. It is meant for the TLS front of the lab
  deployment at its fixed address on the private `front_hub` network, never for a general proxy: there is no list, no CIDR, no name, no
  automatic trust in any upstream, and `Forwarded`, `X-Forwarded-*`, `X-Real-IP` and every other header are never read. The flag is refused at start
  when it is a CIDR, a range, a list, a host name, a port or zone, `0.0.0.0`, `::`, multicast, link-local (`169.254/16`, `fe80::/10`), the limited broadcast address or **loopback** (loopback would trust every process
  that shares the hub's own network namespace, and whatever a local port forwarder presents as loopback; the trusted proxy is a different
  container with its own address).
- **Strict and fail closed.** From the trusted peer the header must be present exactly once and hold exactly one IP literal (no port, no blanks, no
  list, no zone, not unspecified or multicast, no name). Anything else makes the hub answer **400** `bad_client_address` and log it (a warning with the
  reason class and the number of values, never the value); the request does nothing (no login, no throttle count, no audit row). 400 because the
  request itself is malformed: it lacks the identity the proxy contract requires. There is **no fallback** to the peer address: falling back would
  silently merge every client into one throttle bucket, which is exactly what the setting exists to prevent.
- **Any other peer** (a direct request, another container, a misconfigured address): the header is ignored, the peer is the client. A forged header
  cannot change the client address.
- **Misconfiguration effect.** If the configured address is not the real front's address, the front is "any other peer": its header is ignored and the
  front's own address is the client for everybody. That is the safe state and the behaviour before the setting existed (one shared address bucket,
  the front's address in the audit trail). The lab deployment pins the front's address and the flag to the same value (policy-tested).
- The front sets the header from the actual TCP peer, after deleting every inbound copy and every other forwarding header (docs/dev/lab-deploy.md).
- **The enrollment listener is not part of this.** Since issue #99 the agent-facing enrollment listener is a separate process (`sakuraops-enroll`, docs/dev/enrollment.md), not the hub: it has no trusted-proxy setting, never reads `X-SakuraOps-Client-IP` (nor any forwarding header), and uses the TCP peer address as the source for its per-source limits and audit rows (behind Docker's published port that is Docker's address, as before). Binding the certificate re-delivery to a source address is deferred until the trusted-proxy semantics of that listener are reviewed.

## Throttle

`login_throttle` rows (scope `user` or `addr`, key = SHA-256 of the lower-cased username or of
the address bucket: IPv4 address or IPv6 /64) survive restarts. Each login attempt is counted
when it starts, in one transaction with row locks (address row first), so parallel guesses
cannot all pass a check (test: 24 parallel attempts, exactly the threshold get through). A
successful login clears the user counter and returns its own count on the address. From the
threshold on (5 per username, 20 per address) the subject is locked for 30 s, doubling per
further failure up to 15 min. Attempts made while locked are not counted and do not extend the
lock. Counts decay after 1 h without attempts. A locked attempt answers 429 `login_throttled` with
`Retry-After`, also for a correct password, and identically for unknown usernames.

Accepted trade-off: an attacker can keep a known username locked (at most 15 min at a time)
by failing against it; the address scope limits how fast one address can do that. A lockout does
not affect sessions already established.

## No account enumeration

Unknown user, wrong password, disabled user, user without local password, malformed username,
over-long or NUL-bearing password all return 401 `invalid_credentials` with the same body. For
every case an Argon2id verification runs (a dummy hash with the current parameters for unknown
users), except for passwords over 256 bytes or containing NUL, which are never hashed (they fail
the same way). The audit trail keeps the internal reason (`user_disabled`, `no_local_password`).
A failed login's audit row never stores the typed username (it is often a mistyped password);
`actor_user_id` is set only when the account exists. Throttled attempts are logged, not audited,
so a flood cannot grow the audit table.

## Argon2id parameters

PHC strings `$argon2id$v=19$m=65536,t=3,p=2$<salt>$<key>` (unpadded base64, 16-byte salt, 32-byte
key). Defaults: 64 MiB, 3 passes, 2 lanes (RFC 9106 second recommendation with fewer lanes).
Measured with `go test -run xxx -bench Hash -benchtime 5x ./internal/passwd` on an Intel Xeon
E5-2640 v4 (2.4 GHz, 8 threads): about 147 ms and 64 MiB per hash. Verification bounds the
parameters read from a stored string (memory at most 256 MiB, time at most 10, threads at most
16) so a corrupted row cannot exhaust the hub, and at most `-argon2-concurrency` operations run at
once (4 x 64 MiB at default); when saturated a login waits up to its request context and then
answers 503 `busy`. Hashes carry their parameters, so raising the defaults later does not break
old hashes (`NeedsRehash` is ready for a rehash-on-login change). Re-run the benchmark on the
target hardware before production use and record the result in the PR.

## Audit

`audit_events` (append-only for the application role: `INSERT` and `SELECT` only) records
`auth.login` success and failure, `auth.logout` and `auth.bootstrap` with time, actor (when
known), result, outcome code, client address and request ID. Later migrations add `auth.reauth`,
`auth.unlock`, `auth.break_glass`, `user.*`, `role.*`, `group.create`, `authz.denied`, `token.*`
and (00006) `auth.password_change` and `user.password_reset`. Never a password, token or CSRF
token. A successful login writes the session and its audit row in one transaction: if the audit
write fails, no session is created (fail closed). Failed-login audit writes are best effort and
logged on error. NEXT-008/019 extend actions, details and retention.

## Browser UI (NEXT-007 part B)

Code: `frontend/src/lib/api/auth.ts` (typed calls, tolerant of additional response fields),
`frontend/src/lib/auth/store.svelte.ts` (session state and the shared API client),
`AuthGate.svelte`, `LoginView.svelte`, `messages.ts`, and the account area in
`frontend/src/lib/shell/Shell.svelte`. The GUI never authorises anything: it only decides what to
render, and the server enforces every permission.

States, decided on load by `GET /api/v1/auth/session`:

| Result | State | What the user sees |
| --- | --- | --- |
| 200 | `signed_in` | the shell, the username and a Wyloguj button in the top bar |
| 401 | `signed_out` | the login view (same URL, so the wanted page opens after login) |
| 503 `auth_not_configured` | `auth_not_configured` | the existing prototype shell with the notice "Logowanie nie jest skonfigurowane (tryb deweloperski)"; no account controls |
| anything else (network, 5xx, off-contract body) | `error` | "Nie można sprawdzić sesji" with the request ID and a retry button; never a signed-in shell |

Login form: labelled fields (`autocomplete="username"` and `current-password`), Enter submits, the
button is disabled while the request is pending and a double submit sends one request. The first
field is focused when the view appears; after a failure the password is cleared and focus moves to
the error summary (`role="alert"`). Messages: 401 "Nieprawidłowa nazwa użytkownika lub hasło."
(identical for unknown users); 429 shows the wait time from `Retry-After` (seconds or HTTP date);
503 `busy` and other 503 have their own texts; 403 explains that the request was rejected
(wrong public origin). The password is only in the form field and the request body; it is not
placed in the URL, storage or logs, and the form uses `method="post"` as a fallback.

Session handling:

- The session cookie is `HttpOnly`; scripts never see it. The CSRF token from the login or session
  response is kept only in memory in `AuthStore` (no `localStorage`, `sessionStorage`, cookie or
  URL; a unit test fails if storage or `document.cookie` is written).
- `AuthStore.fetch()` is the shared client for later API calls. It accepts same-origin absolute
  paths only (so the token cannot be sent elsewhere) and adds `X-CSRF-Token` to every method except
  GET, HEAD and OPTIONS.
- A 401 from any API call moves the app to signed-out with the message "Sesja wygasła...". The
  URL is not changed, so after logging in the same page opens. State inside the page and the
  floating terminal session are lost when the shell is replaced by the login view.
- A 403 `csrf_invalid` re-reads the session once, repeats the request once (the server rejects it
  before running anything) and, if it fails again, shows a visible alert instead of retrying.
- Logout is a `POST` with the CSRF header. On success the login view appears with "Wylogowano."
  and focus on the first field. If the server does not confirm (503, network), the session is
  still active (the server keeps the cookie on failure) and the shell shows an alert; nothing
  pretends the user is signed out.
- The session is not polled; expiry is noticed on the next API call or reload. The shell's health
  polling uses public endpoints only.

## Tests

Frontend unit (`cd frontend && npm test`): `src/lib/api/auth.test.ts` (response narrowing,
status mapping, `Retry-After` parsing), `src/lib/auth/store.test.ts` (CSRF header on unsafe methods
only, 401, csrf_invalid flow, login, logout failure, no storage writes), `messages.test.ts`.
Browser tests against the real hub and PostgreSQL: `frontend/e2e/auth.spec.ts`, see `docs/dev/e2e.md`.

Password change and reset: `test/integration/password_test.go` (self change with every refusal, shared throttle,
concurrent changes, fail-closed audit, reset with and without reauth, non-admin, self-reset refusal, temporary
passwords, migration 00006).

Unit: `go test -race ./internal/passwd ./internal/auth ./internal/httpserver ./cmd/sakuraops-server`
(hashing, malformed PHC, fuzz `FuzzParse`, policy, throttle maths, CSRF, origin, flags, bootstrap
command with an injected terminal). Database-backed (real PostgreSQL, build tag `integration`):
`make test-integration` (Docker, as in CI), or without Docker against a throwaway local cluster:

```
SAKURAOPS_IT_LOCAL_PG_BIN=/path/to/postgresql/18/bin go test -tags integration -race ./test/integration
```

This starts `initdb` in a private temp directory, Unix-socket only (`listen_addresses = ''`), scram
authentication, and removes it afterwards. In this local mode four existing Docker-specific tests
cannot pass (`TestBootstrapPasswordFiles` uses `docker cp`; `TestReadyzSchemaStates`,
`TestNoConnectionDetailsOnFailures`, `TestReadyzDatabaseStopped` search output for the TCP host and
port, which are empty on a socket). Everything else, including all NEXT-007 tests, runs.

## RBAC and host-group scope (NEXT-008)

Policy: docs/15-permissions.md (implementation notes there), engine `internal/authz`.

- Roles are fixed permission sets (viewer, operator, approver, admin, remote_access), no hierarchy.
  A user holds any number of grants `(role, effect, scope)`; scope is global or one host group.
  Default deny, an explicit deny grant wins, `rbac.manage`/`task.publish`/`enrollment.manage`/
  `policy.manage` need a global grant. Grants are retired (`revoked_at`), never deleted.
- Every `/api/v1` route declares `Public`, `Self` (any signed-in user acting on its own session)
  or `Needs(permission)`. Registering a route without a declaration panics at startup, and
  `TestRouteTableIsDeclared` (a golden list) and the integration test
  `TestEveryMutatingRouteIsGuarded` (every role, plus a group admin, a denied user and a user
  without roles, against every mutating route) fail when a route is added without review.
  Self-service mutations are exactly `logout` and `reauth`.
- A refused state-changing request writes an `authz.denied` audit row (permission name, method,
  decision code; reads are not audited). Residual risk: an authenticated user can grow the audit
  table by repeatedly hitting forbidden mutations; rate limiting arrives with the CLI/token work.
- The session response carries `grants` and `permissions` (global and per group), computed by the
  same engine; the GUI only displays them. `is_admin` is deprecated and kept for compatibility.
- Host groups (`host_groups`) are the unit of scope. `GET /api/v1/groups` lists only groups where
  the caller holds `host.read`, with the filter inside the SQL query (before order, page and
  cursor); `GET /api/v1/groups/{id}` answers 404 `not_found` for a foreign, denied, missing or
  malformed id alike. Hosts join groups through the host registry (NEXT-013a, "Host registry" below); they plug into
  `authz.InGroups(groupIDs...)`.

### Administration and re-confirmation

`POST /api/v1/auth/reauth {password}` verifies the password of the signed-in user (same throttle
as login, so a stolen session is not a guessing oracle; Argon2id every time) and stores
`sessions.reauth_at`. Administrative mutations (create user, disable/enable, grant, revoke,
unlock, create group) need the `admin` role with a global scope, `reauth_at` within
`-reauth-window` (default 5 minutes, 1 to 15) and the usual cookie, CSRF token and origin.
Reads (`GET /users`, `GET /users/{id}/grants`) need the role but not the confirmation, so the UI
can list before it asks. Every mutation is rechecked inside its transaction under a PostgreSQL
advisory lock (`pg_advisory_xact_lock(7008001)`): the actor still exists and is enabled, has the
revision it authenticated with, still holds `rbac.manage` globally, and its session is live and
freshly confirmed. The audit row commits with the change; if the audit insert fails the change
does not happen (tested by revoking INSERT on the audit table).

- Create user: the administrator chooses the username and an initial password (policy as for
  bootstrap); the user has no role until one is granted. With `must_change_password` the initial
  password is temporary (see "Password change and reset"). Passwords are changed and reset through
  the endpoints described there.
- Grant / revoke / disable / enable / password reset bump `users.revision` of the target, which invalidates
  every session of that user on its next request; disabling and a reset also revoke its sessions on the server.
- Lock-out protection: the last enabled user with an active global `admin` allow grant cannot be
  disabled or lose that grant (409 `last_admin`); a group-scoped admin or a disabled admin does not
  count. The advisory lock makes two concurrent "step down" requests safe (tested: exactly one wins).
- Unlock (`POST /users/{id}/unlock`) clears the per-username throttle counter (not the per-address one).
- `deny` grants are accepted for every role except `admin`.
- Audit rows: actor, `target_user_id`, result, code and a small `details` object with role, scope,
  effect, permission or group id. Never a password, token or free-form request text.

### Break-glass: the last administrator is lost (operator runbook)

Use only when no enabled global administrator can sign in (all disabled, or the credentials are lost). It needs shell
access to the hub host and the database URL file of the application role, the same trust as `admin bootstrap`; it is
not reachable through the network or the browser. An administrator who can still sign in does not need it: use the
screens or the API.

Which command:

| Situation | Command |
| --- | --- |
| The database has no users at all (new installation) | `sakuraops-server admin bootstrap -database-url-file /path/to/app_url -username alice` (interactive password, see above) |
| A user exists but nobody can administer (disabled, role lost) | `sakuraops-server admin restore-admin -database-url-file /path/to/app_url -username alice -confirm alice`, then set a password |
| The administrator forgot the password and another administrator exists | the other one resets it on `/admin/users` (or `POST /users/{id}/password`) |
| The only administrator forgot the password and no other user exists | `restore-admin ... -password-file PATH` (or `-set-password` on a terminal): sets a NEW temporary password in the same step |

Steps for the common case (a user `alice` exists but cannot administer):

1. On the hub host, with the URL file of the application role (mode 0600):
   `sakuraops-server admin restore-admin -database-url-file /path/to/app_url -username alice -confirm alice`.
   `-confirm` must repeat the username exactly; a mismatch exits 3 and changes nothing.
2. The command enables the user, gives it an active global `admin` grant if it has none, bumps its revision (every
   session and token of that user dies) and writes an `auth.break_glass` audit row with no actor, code
   `restore_admin` and client address `local`. Exit codes: 0 done, 2 usage or unknown user, 3 confirmation mismatch or
   URL file refused, 1 failure.
3. By default it sets **no password**. If the password is also lost, add `-password-file PATH` (a regular file,
   not a symlink, owned by you, mode 0600 or tighter, at most 1 KiB, one trailing newline removed: the same checks
   as `admin bootstrap -password-file`) or `-set-password` (prompts twice on a terminal, refuses without one). The
   new password must meet the policy (12 characters, not the username). The password is never accepted through
   argv or the environment and never printed. With it, the command also stores it as a **temporary** password
   (`must_change_password`: the user must choose its own at the next sign-in, see "Temporary passwords"), bumps the
   revision and revokes the user's sessions and API tokens; the audit row's code is `restore_admin_password_reset`
   (no password, no hash in it). Alternatively another administrator resets it on `/admin/users`. On an empty
   installation use `admin bootstrap` instead. Delete the password file afterwards.
4. Sign in, change the temporary password if the reset set one, and review the audit trail (`auth.break_glass`,
   `user.password_reset`, `role.grant`).

Limits, on purpose: without `-password-file` the break-glass sets no password; the break-glass grants no other role and never bypasses the action policy (Admin is not root and
not SSH); it cannot create users; it does not read, print or set any secret; it leaves one audit row per use that the
application role cannot delete (the table is append-only for it). It writes no password to argv, environment or logs.
Treat running it as a security event: record who ran it and why in the operator's own change log.

## Password change and reset (NEXT-012)

### Self-service: `POST /api/v1/auth/password`

Body `{current_password, new_password}`. Session only: an API token is refused with 403
`token_not_allowed`; the usual cookie, CSRF token and origin rules apply. Checks, in this order:

1. Shape: strict JSON, both fields present (422 `current_password`/`required` otherwise).
2. The new password against the policy (`passwd.CheckPolicy`: 12 characters, 256 bytes, UTF-8, no NUL,
   not the username) and against the current value typed in the same request: 422 `invalid_request` with
   `field_errors[0].path = "new_password"` and `code` `password` or `same_as_current`. These are pure
   checks on text the caller supplied; they cost no throttle attempt and reveal nothing about the stored password.
3. The login throttle, shared with login and reauth (same user key and address key). From the threshold on
   the answer is 429 `login_throttled` with `Retry-After`, also for a correct current password; a locked
   subject can be released by an administrator (`unlock`).
4. The current password with Argon2id (a dummy hash when the user, hash or input cannot match, so every wrong
   value takes the same work). A wrong value is **403 `invalid_credentials`** with one generic message. It is
   deliberately not 401: the browser client treats any 401 as "session ended".
5. The new password is hashed, then ONE transaction (user row locked `FOR UPDATE`) re-checks that the user is
   enabled, still at the revision and password hash the request was authenticated and verified under, and that
   the session is live (otherwise 401), and then: stores the hash, clears `must_change_password`, bumps
   `users.revision`, revokes every session of the user (`revoke_reason = 'password'`) and every API token
   (`'password'`), inserts the replacement session bound to the new revision, clears the user throttle,
   refunds the address attempt and appends the `auth.password_change` audit row. If the audit insert fails,
   nothing changes (503; tested by revoking `INSERT`).

Session handling on success: the changing session is **rotated**. The old token is revoked with all the others
and the response (the same body as login: user, `csrf_token`, expiries) comes with a new `Set-Cookie`. The
client must switch to the new `csrf_token`; the SPA does this in `AuthStore.adoptSession`. The new session has
a fresh idle and absolute lifetime, as after a login, and no password confirmation (`reauth_at` is empty; the
user can confirm again if an administrative action needs it). A copy of the old cookie is useless immediately.
API tokens end twice over: their stored revision no longer matches `users.revision` and the rows are retired
(`revoked_at`), so the token list shows them as revoked. Two concurrent changes from one session: exactly one wins
(tested), the other gets 401 or 403.

Audit: `auth.password_change` with `result` success, or failure with `invalid_credentials` (wrong current value) or
`invalid_new_password` (policy or same password; `details.reason` carries the policy code, never the text).
Throttled attempts are logged, not audited. Neither passwords nor hashes ever reach the audit trail or the logs
(tested).

### Administrator reset: `POST /api/v1/users/{id}/password`

Body `{new_password, must_change_password?}` (default `true`). Needs `rbac.manage` globally and a password
confirmation within the window (403 `reauth_required`), like every administrative mutation; a token is refused.
Rechecked in the administration transaction (advisory lock, actor revision, permission, fresh confirmation) and
audited as `user.password_reset` (actor, target, `details.must_change`) in the same transaction. Effects on the
target: new hash, `users.revision` bumped, every session revoked (`'admin'`), every API token revoked, all at once.
The administrator's own session is untouched. It does not clear the target's login lock (use `unlock`).

- An administrator **cannot** use this on its own account: 422 `invalid_request`, path `user_id`, code `self`
  (audited as failure `invalid_self`; checked in the service and again inside the transaction). Its own password
  goes through the self-service path, which proves knowledge of the current one.
- The target must exist (404 `not_found`); the new password follows the same policy, also checked against the
  target's username.
- The response is the `User` after the change, with `must_change_password`.

### Temporary passwords: `must_change_password`

`users.must_change_password` (migration 00006) is set by a reset (default) and optionally when creating a user.
While it is true the user can sign in, but the server refuses every route except `GET /auth/session`,
`POST /auth/logout` and `POST /auth/password` with 403 `password_change_required`. This is declared per route
(`PendingPasswordChangeOK()`, golden-listed in `TestRouteTableIsDeclared`, so a new route is closed by default), and it
includes `reauth` and the token endpoints. No token can exist for a flagged user: the flag is only set together
with a revision bump that kills tokens, and creating tokens needs a session that is not flagged. Changing the
password clears the flag. The session response carries `must_change_password`; the SPA then goes to `/account`.

### Migration 00006

`users.must_change_password boolean NOT NULL DEFAULT false` (existing users are not forced to change anything), the
runtime role may `UPDATE` that column, `'password'` is added to the `revoke_reason` checks of `sessions` and
`api_tokens`, and `auth.password_change` and `user.password_reset` to the audit action check. Forward-only;
rollback is a restore from backup. Tested: upgrade from version 4 keeps data and constraints
(`TestMigration00006UpgradeKeepsData`).

## Account and administration screens (NEXT-012)

Routes (the top bar of the shell links to them; the server enforces everything):

- `/account`: own password change (current, new, repeat; `autocomplete` `current-password` / `new-password`; generic
  errors; success message and focus on it; the user stays signed in on the rotated session) and own API tokens. The
  token list shows name, permissions, expiry, last use and status, never a value. Creating a token asks for the
  password confirmation in a dialog when the server says `reauth_required`, offers only the user's own permissions
  that tokens may carry (`authz.TokenEligible`; the server repeats both checks) and shows the new token once in a
  read-only field with a copy button and a warning; it is not kept in any state after the dialog closes and is not
  in the DOM or the list afterwards. Revoking asks for confirmation. A user with a temporary password sees only the
  password form.
- `/admin/users`: users list with paging, create (optionally temporary password), disable (confirm) and enable,
  reset password (dialog; the target's sessions and tokens end), roles (list, grant with global or host-group
  scope from `GET /groups`, revoke with confirmation) and unlock. Real states: loading, empty, error with retry and
  request ID, forbidden (the server's 403: shown as "Brak dostępu" when a user without `rbac.manage` opens the URL).
  `last_admin` and the other server refusals are explained in Polish. The link "Użytkownicy" is shown only when the
  session's `permissions.global` contains `rbac.manage`: a hint, not a control.
- Dialogs use the native `<dialog>` (`showModal`: inert background, Escape), with Tab wrapped inside and focus
  returned to the opener; destructive confirmations focus "Anuluj" first.
- The password confirmation flow (`lib/account/reauth.svelte.ts`) runs an action, and on 403 `reauth_required` asks
  once, calls `POST /auth/reauth` and repeats the same action once. The password is only in the input and the request.

Code: `frontend/src/lib/api/{client,account,admin}.ts` (typed calls, tolerant narrowing), `lib/account/*`,
`lib/admin/*`, `routes/(app)/account`, `routes/(app)/admin/users`. Tests: Vitest for validation, messages, the
reauth flow, narrowing and the store; Playwright `frontend/e2e/account.spec.ts` (project `chromium-auth`, real hub and
PostgreSQL), see docs/dev/e2e.md.

## Scoped API tokens

For the CLI and scripts. Created and revoked in a browser session only (`POST/GET /api/v1/tokens`,
`DELETE /api/v1/tokens/{id}`; a token cannot create, list or revoke tokens). Creation needs a fresh
password confirmation like an administrative mutation.

- Format `sot_` + 256 random bits (base64url), shown once. Only `SHA-256(token)` is stored
  (`api_tokens.token_hash`); the audit trail records the token id and permissions, never the value.
- Each token has a name, an explicit permission subset and an explicit expiry of 1 to 90 days (CHECK
  in the database too). Every requested permission must be token-eligible (administration,
  enrollment and policy permissions are not) and held by the creator in at least one scope now.
  At most 20 active tokens per user.
- A token is bound to `users.revision`. Disabling the owner, or any grant/revoke/disable/enable
  (revision bump), ends it: tokens must be recreated after a role change. Expired and revoked tokens
  end it as well; `last_used_at` is updated at most once a minute.
- On every request the effective rights are the intersection of the token's permissions and the
  owner's current grants and scopes (`authz.Subject.Limited`), so a token cannot exceed the owner,
  and loses a right the moment the grant is gone.
- Transport: `Authorization: Bearer sot_...` on `/api/` only; the query string is never read. A request
  with both the session cookie and an Authorization header is 400 `ambiguous_credentials`. A bearer
  request needs no CSRF token and no `Origin` (it is not cookie-based), so the origin guard skips
  bearer-only requests, but only routes that declare `WithToken()` accept them; every other route
  (login, session, administration, token management) answers 403 `token_not_allowed`. Today only
  `GET /groups` and `GET /groups/{id}` accept tokens, and no mutating route may (a unit test
  enforces it until the rule is reviewed).
- A malformed, unknown, expired, revoked or owner-disabled token is 401 `unauthenticated` with
  `WWW-Authenticate: Bearer` and no detail.

## Instance settings and service status (NEXT-010)

`GET/PATCH /api/v1/settings` and `GET /api/v1/status` (OpenAPI file, tag `settings` and `system`).

- Read: any signed-in user with `host.read` in at least one scope (the same gate as the group list).
  A user without any role gets 403 `forbidden`; the page shows the forbidden state, not data.
  Not available to API tokens.
- Write: the global administration permission (`rbac.manage`, Admin role), a fresh password
  confirmation (403 `reauth_required`), cookie, CSRF token and origin like every other
  administrative mutation. The recheck of the actor (revision, permission, session, confirmation)
  runs inside the transaction (`store.adminTx`, the same code path as the user administration), and
  the audit row `settings.update` commits with the change. A refusal in the transaction is audited
  as a failure (`reauth_required`, `settings_conflict`, `invalid_<field>`, a policy code); the first
  check in the middleware, as for the other routes, only answers (denials are audited as
  `authz.denied`). Audit details hold the names of the changed fields and the new revision, never
  the values.
- Optimistic concurrency: the body carries `revision`; a different stored revision is 409
  `settings_conflict` and nothing is written. A patch that changes no value writes and audits
  nothing. The advisory lock and `SELECT ... FOR UPDATE` make two writers from one revision
  produce exactly one success (tested).
- Fields: `instance_name` (1 to 100 characters, trimmed, no control characters), `timezone` (IANA
  name, checked with `time.LoadLocation` against the embedded tz database, so the answer does not
  depend on the host image; `Local` and path-like names are refused), `public_url` (`https://`
  only, host required, no credentials, query or fragment, at most 2048 ASCII characters; scheme and
  host are lower-cased and a bare trailing slash dropped; the empty string clears it). Invalid
  values are 422 `invalid_request` with `field_errors` (docs/23 uses 422 for invalid, 400 for
  malformed JSON or unknown fields). The database repeats the shape checks as CHECK constraints
  (migration 00005).
- **`public_url` is display data.** It is NOT the origin that the hub trusts. The Origin check, the
  `__Host-` cookie and the CSRF binding keep using the `-public-origin` flag, read once at start,
  and no setting can change them (tested: an `Origin` equal to a stored public URL is still
  `origin_forbidden`). Aligning the two is an operator decision made at deployment.
- `GET /api/v1/status` (any signed-in user, `Cache-Control: no-store`): hub version and build
  (`dev` unless set with `-ldflags -X .../internal/buildinfo.Version`; commit and dirty flag come from
  the Go build info), database state with the schema version (the same check as `/readyz`, reported
  as a value: `ready`, `unavailable`, `schema_outdated`, `schema_ahead`, `not_configured`), whether
  local login is configured and the server time. There is no list of agents, SSH gateway or
  scheduler because none exists; they will be added to the contract with their implementation.
- Browser: `Ustawienia` shows the read view and, for users whose session lists `rbac.manage` in the
  global permissions, an edit form. That is only a hint; a forged request is refused by the server
  (tested with a viewer). A write answered `reauth_required` opens a modal password dialog, calls
  `POST /api/v1/auth/reauth`, and repeats the same change once.

## Host registry (NEXT-013a)

Backend and API (UI: NEXT-013b, see docs/dev/ux-shell.md "Host registry screens"; profiles: NEXT-013c; agent identity: with enrollment). Migration
00007; design in docs/22-data-model.md and docs/21-profiles.md; permission mapping in docs/15.

- **Model.** A host has an ASCII alias (`^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$`, case-insensitively unique
  for all time, even after retirement), a description (at most 500 characters, no control characters),
  an environment (`lab` or `prod`, chosen explicitly), up to 16 tags (`^[a-z0-9][a-z0-9_.-]{0,31}$`,
  lower-cased on input) and zero or more groups. It is registered `pending` (no agent) and in **no
  group**, so only global readers see it until an administrator adds it to a group. `active` exists in
  the schema but no endpoint sets it; enrollment will. `retired` is terminal (database trigger plus
  service check): no edit, rename, resume or re-grouping, ever.
- **Revisions and ETag.** `metadata_rev` moves with alias, description and tags; `policy_rev` with
  environment, lifecycle state and group membership (docs/21: a change of description or tag need not
  invalidate a plan, a change of policy does). Every host response carries `ETag: "m<meta>-p<policy>"`.
  `PATCH /hosts/{id}` and `PUT /hosts/{id}/env` require it as `If-Match` (one strong tag; missing 428
  `precondition_required`, stale 412 `precondition_failed`, malformed 400). The comparison runs in the
  transaction under the row lock, so racing writers see exactly one winner. A request that changes
  nothing writes nothing and is not audited. Suspend, resume, retire and membership are idempotent by
  state (409 `invalid_state` / `host_retired`, or no-op) rather than by tag.
- **Who can do what.** See docs/15 (table "Rejestr hostów"). Reads: `host.read` scoped per host;
  list and card use one SQL predicate (`ListVisibleHosts`, `GetVisibleHost`) that mirrors `authz.Decide`:
  a deny of any group of the host hides it, a global allow covers hosts in no group, a group allow covers
  members of that group. A hidden host is `404 not_found`, identical to a missing one; a `group_id`
  filter for a group the caller cannot read yields an empty page; the `groups` of a card lists only
  groups the caller may read; there is no total count. Mutations are session only: a bearer token on any
  mutating host route is 403 `token_not_allowed`, and CSRF/Origin apply as everywhere.
- **Recheck.** Mutations run in `permTx` (the generalisation of `adminTx`): advisory lock, actor
  revision, the permission on the installation, session still live, password confirmation within the
  window where the route needs it, and the actor's own `host.read` on the target (an actor denied a
  group of the host gets 404). The audit row is written in the same transaction; if it cannot be
  written nothing commits (503).
- **Audit.** `host.create`, `host.update`, `host.env_change`, `host.retire`, `host.suspend`,
  `host.resume`, `host.group_add`, `host.group_remove`. Details are typed (`host_id`, `group_id`,
  `from`, `to`, `reason`, `fields`, revisions, the normalised alias on create); never the description,
  the tag text or other request values. Refusals (denied, stale, retired, invalid state, not found,
  validation) are recorded best effort as `result=failure` with a fixed code.
- **Reasons.** Suspend and retire take `reason` from a closed vocabulary (`maintenance`,
  `investigation`, `decommissioned`, `replaced`, `registered_in_error`, `other`), not free text, so an
  audit row cannot carry pasted secrets.
- **Environment.** `PUT /hosts/{id}/env` works in both directions (prod to lab included), needs a fresh
  password confirmation and `If-Match`, and bumps `policy_rev`. Choosing a profile never changes it.
- **Not yet.** Effects of suspension/retirement on plans, grants and agent certificates (none exist
  yet; `policy_rev` is the hook), profile assignment, host observations, group PATCH and membership
  preview, an audit read endpoint.
- **Recovery.** The migration is forward-only like the others: roll back by restoring the pre-upgrade
  backup. A host registered by mistake is retired with reason `registered_in_error` (its alias stays
  taken by design); hosts are never deleted through the application role.

## Known limits

- The login view has no "remember me", "forgot password" or Keycloak button; the session is a
  browser-session cookie with the server-enforced idle and absolute limits.
- Behind a reverse proxy the throttle sees the proxy address unless `-trusted-proxy` names that one proxy (see "Client address resolution"). Trust is
  never extended to a list, a subnet or a header from an unconfigured peer.
- The real terminal path of `admin bootstrap` (`term.ReadPassword`) is covered by manual QA only;
  the tests inject the prompt.
- No rehash-on-login yet (`NeedsRehash` is ready). No self-service "forgot my password" by e-mail: a forgotten
  password is an administrator reset (or the break-glass for the last administrator).
- The password change and reset endpoints are not yet rate limited beyond the shared login throttle; a signed-in
  user can still grow the audit table with policy failures (same residual risk as `authz.denied`).
- A request refused by the first check (middleware) for a missing password confirmation is answered
  but not audited; only the in-transaction recheck audits it.
- `authz.denied` rows are written for every refused mutation, so a signed-in user could grow the audit table.
- No native TLS listener.
