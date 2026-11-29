# Local authentication (NEXT-007, part A: backend)

Local users, Argon2id passwords, server-side sessions, CSRF protection, a persistent login
throttle, a minimal audit trail and the first-administrator bootstrap. Roles, groups, scoped
tokens (NEXT-008) and the login page (frontend) are separate changes. Local login never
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
  The first user has `users.is_admin = true`. That column is a placeholder: the RBAC migration
  turns every `is_admin` row into a global admin role grant and drops the column.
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
the throttle and the audit trail is the TCP peer. Behind a proxy that is the proxy until a
trusted-proxy setting exists (limitation, see below).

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
known), result, outcome code, client address and request ID. Never a password, token or CSRF
token. A successful login writes the session and its audit row in one transaction: if the audit
write fails, no session is created (fail closed). Failed-login audit writes are best effort and
logged on error. NEXT-008/019 extend actions, details and retention.

## Tests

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

## Known limits

- No trusted-proxy handling: behind a reverse proxy the throttle sees the proxy address.
- The real terminal path of `admin bootstrap` (`term.ReadPassword`) is covered by manual QA only;
  the tests inject the prompt.
- No password change, user management or rehash-on-login yet (NEXT-008); no admin revoke endpoint.
- No native TLS listener.
