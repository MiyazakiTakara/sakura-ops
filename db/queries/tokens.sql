-- name: InsertToken :one
INSERT INTO sakuraops.api_tokens (user_id, name, token_hash, permissions, user_revision, created_at, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING id;

-- name: CountActiveTokens :one
SELECT count(*)::bigint FROM sakuraops.api_tokens
WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > $2;

-- name: ListTokens :many
SELECT id, name, permissions, created_at, expires_at, last_used_at, revoked_at
FROM sakuraops.api_tokens
WHERE user_id = $1
ORDER BY created_at DESC, id
LIMIT 100;

-- name: RevokeOwnToken :execrows
UPDATE sakuraops.api_tokens SET revoked_at = $3, revoke_reason = 'user'
WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL;

-- name: GetTokenByHash :one
SELECT t.id, t.user_id, t.permissions, t.user_revision, t.expires_at, t.revoked_at, t.last_used_at,
       u.disabled, u.revision AS current_revision
FROM sakuraops.api_tokens t
JOIN sakuraops.users u ON u.id = t.user_id
WHERE t.token_hash = $1;

-- name: TouchToken :exec
-- At most once a minute per token: usage is informational and must not turn reads into writes.
UPDATE sakuraops.api_tokens SET last_used_at = $2
WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < $2::timestamptz - interval '1 minute');
