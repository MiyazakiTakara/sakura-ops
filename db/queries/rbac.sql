-- name: LockRBAC :exec
-- Serialises every user, role and group mutation (and with it the last-administrator check).
SELECT pg_advisory_xact_lock(7008001);

-- name: ListActiveGrants :many
SELECT id, role, effect, group_id
FROM sakuraops.user_role_grants
WHERE user_id = $1 AND revoked_at IS NULL
ORDER BY created_at, id;

-- name: GetActorState :one
-- Share-locked so the user cannot be disabled or re-versioned while the recheck runs.
SELECT revision, disabled FROM sakuraops.users WHERE id = $1 FOR SHARE;

-- name: GetSessionReauth :one
SELECT reauth_at, revoked_at FROM sakuraops.sessions WHERE id = $1;

-- name: SetSessionReauth :execrows
UPDATE sakuraops.sessions SET reauth_at = $2 WHERE id = $1 AND revoked_at IS NULL;

-- name: ListUsersPage :many
SELECT id, username, username_norm, disabled, must_change_password, revision, created_at
FROM sakuraops.users
WHERE username_norm > @after_norm::text OR (username_norm = @after_norm::text AND id > @after_id::uuid)
ORDER BY username_norm, id
LIMIT @page_limit::int;

-- name: GetUserByID :one
SELECT id, username, username_norm, disabled, must_change_password, revision, created_at FROM sakuraops.users WHERE id = $1;

-- name: GetUserForUpdate :one
SELECT id, username, username_norm, disabled, must_change_password, revision, created_at FROM sakuraops.users WHERE id = $1 FOR UPDATE;

-- name: SetUserDisabled :one
UPDATE sakuraops.users SET disabled = $2, revision = revision + 1, updated_at = $3 WHERE id = $1 RETURNING revision;

-- name: BumpUserRevision :one
UPDATE sakuraops.users SET revision = revision + 1, updated_at = $2 WHERE id = $1 RETURNING revision;

-- name: RevokeUserSessions :execrows
UPDATE sakuraops.sessions SET revoked_at = $2, revoke_reason = 'admin' WHERE user_id = $1 AND revoked_at IS NULL;

-- name: InsertGrant :one
INSERT INTO sakuraops.user_role_grants (user_id, role, effect, group_id, created_at, created_by)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING id;

-- name: GetGrantForUpdate :one
SELECT id, user_id, role, effect, group_id, revoked_at
FROM sakuraops.user_role_grants WHERE id = $1 FOR UPDATE;

-- name: RevokeGrant :execrows
UPDATE sakuraops.user_role_grants SET revoked_at = $2, revoked_by = $3 WHERE id = $1 AND revoked_at IS NULL;

-- name: CountOtherAdminsExcludingGrant :one
-- Enabled users that keep an active global admin allow grant if grant $1 goes away.
SELECT count(DISTINCT u.id)::bigint
FROM sakuraops.user_role_grants g
JOIN sakuraops.users u ON u.id = g.user_id
WHERE g.role = 'admin' AND g.effect = 'allow' AND g.group_id IS NULL AND g.revoked_at IS NULL
  AND NOT u.disabled AND g.id <> $1;

-- name: CountOtherAdminsExcludingUser :one
SELECT count(DISTINCT u.id)::bigint
FROM sakuraops.user_role_grants g
JOIN sakuraops.users u ON u.id = g.user_id
WHERE g.role = 'admin' AND g.effect = 'allow' AND g.group_id IS NULL AND g.revoked_at IS NULL
  AND NOT u.disabled AND u.id <> $1;

-- name: HasActiveGlobalAdmin :one
SELECT EXISTS (SELECT 1 FROM sakuraops.user_role_grants
               WHERE user_id = $1 AND role = 'admin' AND effect = 'allow' AND group_id IS NULL AND revoked_at IS NULL);

-- name: InsertHostGroup :one
INSERT INTO sakuraops.host_groups (name, name_norm, created_at, created_by)
VALUES ($1, $2, $3, $4)
RETURNING id, revision, created_at;

-- name: GetHostGroup :one
SELECT id, name, revision, created_at FROM sakuraops.host_groups WHERE id = $1;

-- name: GroupExists :one
SELECT EXISTS (SELECT 1 FROM sakuraops.host_groups WHERE id = $1);

-- name: ListVisibleGroups :many
-- The visibility filter is part of the WHERE clause, so ordering, paging and any count
-- only ever see rows the caller may see (docs/15: filter before pagination).
SELECT id, name, name_norm, revision, created_at
FROM sakuraops.host_groups
WHERE ((@all_groups::bool AND NOT (id = ANY(@except_groups::uuid[]))) OR id = ANY(@allowed_groups::uuid[]))
  AND (name_norm > @after_norm::text OR (name_norm = @after_norm::text AND id > @after_id::uuid))
ORDER BY name_norm, id
LIMIT @page_limit::int;

-- name: GetVisibleGroup :one
SELECT id, name, revision, created_at
FROM sakuraops.host_groups
WHERE id = @id::uuid
  AND ((@all_groups::bool AND NOT (id = ANY(@except_groups::uuid[]))) OR id = ANY(@allowed_groups::uuid[]));

-- name: ListGrantsForUser :many
SELECT id, role, effect, group_id, created_at
FROM sakuraops.user_role_grants
WHERE user_id = $1 AND revoked_at IS NULL
ORDER BY created_at, id;

-- name: GetUserForPasswordChange :one
-- Row-locked: a concurrent password change, disable or grant waits for this transaction.
SELECT id, disabled, revision, password_hash FROM sakuraops.users WHERE id = $1 FOR UPDATE;

-- name: SetUserPassword :one
-- Bumps the revision: every session and API token of the user bound to the old one ends.
UPDATE sakuraops.users
SET password_hash = $2, password_changed_at = $3, updated_at = $3, must_change_password = $4, revision = revision + 1
WHERE id = $1
RETURNING revision;

-- name: RevokeUserSessionsPassword :execrows
UPDATE sakuraops.sessions SET revoked_at = $2, revoke_reason = 'password' WHERE user_id = $1 AND revoked_at IS NULL;

-- name: RevokeUserTokens :execrows
UPDATE sakuraops.api_tokens SET revoked_at = @revoked_at, revoke_reason = @reason::text WHERE user_id = @user_id AND revoked_at IS NULL;
