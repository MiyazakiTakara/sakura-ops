-- name: GetUserByNorm :one
SELECT id, username, username_norm, password_hash, disabled, must_change_password, revision
FROM sakuraops.users
WHERE username_norm = $1;

-- name: LockBootstrap :exec
-- Serialises concurrent bootstrap runs for the duration of the transaction.
SELECT pg_advisory_xact_lock(7007001);

-- name: CountUsers :one
SELECT count(*)::bigint FROM sakuraops.users;

-- name: InsertUser :one
INSERT INTO sakuraops.users (username, username_norm, password_hash, must_change_password)
VALUES ($1, $2, $3, $4)
RETURNING id;

-- name: InsertSession :one
INSERT INTO sakuraops.sessions
    (token_hash, user_id, user_revision, created_at, last_seen_at, idle_expires_at, absolute_expires_at)
VALUES ($1, $2, $3, $4, $4, $5, $6)
RETURNING id;

-- name: GetSessionByTokenHash :one
SELECT s.id, s.user_id, s.user_revision, s.created_at, s.last_seen_at, s.idle_expires_at,
       s.absolute_expires_at, s.revoked_at,
       s.reauth_at, u.username, u.disabled, u.must_change_password, u.revision AS current_revision
FROM sakuraops.sessions s
JOIN sakuraops.users u ON u.id = s.user_id
WHERE s.token_hash = $1;

-- name: TouchSession :exec
UPDATE sakuraops.sessions
SET last_seen_at = $2, idle_expires_at = $3
WHERE id = $1 AND revoked_at IS NULL;

-- name: RevokeSessionByID :execrows
UPDATE sakuraops.sessions
SET revoked_at = $2, revoke_reason = $3
WHERE id = $1 AND revoked_at IS NULL;

-- name: RevokeSessionByTokenHash :execrows
UPDATE sakuraops.sessions
SET revoked_at = $2, revoke_reason = $3
WHERE token_hash = $1 AND revoked_at IS NULL;

-- name: DeleteExpiredSessions :execrows
-- Sessions are kept for a grace period after expiry for forensics, then removed.
DELETE FROM sakuraops.sessions WHERE absolute_expires_at < $1;

-- name: EnsureThrottleRow :exec
INSERT INTO sakuraops.login_throttle (scope, key_hash) VALUES ($1, $2)
ON CONFLICT (scope, key_hash) DO NOTHING;

-- name: LockThrottleRow :one
SELECT failures, last_failure_at, locked_until
FROM sakuraops.login_throttle
WHERE scope = $1 AND key_hash = $2
FOR UPDATE;

-- name: UpdateThrottleRow :exec
UPDATE sakuraops.login_throttle
SET failures = $3, last_failure_at = $4, locked_until = $5
WHERE scope = $1 AND key_hash = $2;

-- name: DeleteStaleThrottleRows :execrows
DELETE FROM sakuraops.login_throttle
WHERE COALESCE(locked_until, 'epoch'::timestamptz) < $1
  AND COALESCE(last_failure_at, 'epoch'::timestamptz) < $1;

-- name: InsertAuditEvent :exec
INSERT INTO sakuraops.audit_events
    (occurred_at, actor_user_id, action, result, code, client_addr, request_id, target_user_id, details)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9);
