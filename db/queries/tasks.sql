-- name: GetTaskBySlug :one
SELECT id, slug, source, created_by, created_at, retired_at, retired_by
FROM sakuraops.tasks WHERE slug = $1;

-- name: GetTaskBySlugForUpdate :one
-- Serialises publishes and the retirement of one task.
SELECT id, slug, source, created_by, created_at, retired_at, retired_by
FROM sakuraops.tasks WHERE slug = $1
FOR UPDATE;

-- name: InsertTask :one
INSERT INTO sakuraops.tasks (slug, source, created_by, created_at)
VALUES ($1, $2, $3, $4)
RETURNING id;

-- name: RetireTask :exec
UPDATE sakuraops.tasks SET retired_at = $2, retired_by = $3 WHERE id = $1 AND retired_at IS NULL;

-- name: InsertTaskVersion :one
INSERT INTO sakuraops.task_versions (task_id, version, name, digest, canonical, risk, capabilities, actions, published_by, published_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
RETURNING id;

-- name: GetTaskVersion :one
SELECT t.slug, t.source, t.retired_at, v.version, v.name, v.digest, v.canonical, v.risk, v.capabilities, v.actions, v.published_by, v.published_at
FROM sakuraops.task_versions v
JOIN sakuraops.tasks t ON t.id = v.task_id
WHERE t.slug = $1 AND v.version = $2;

-- name: GetTaskVersionByDigest :one
SELECT t.slug, t.source, t.retired_at, v.version, v.name, v.digest, v.canonical, v.risk, v.capabilities, v.actions, v.published_by, v.published_at
FROM sakuraops.task_versions v
JOIN sakuraops.tasks t ON t.id = v.task_id
WHERE v.digest = $1;

-- name: LatestTaskVersionNumber :one
SELECT COALESCE(max(version), 0)::integer AS version FROM sakuraops.task_versions WHERE task_id = $1;

-- name: ListTaskVersions :many
SELECT v.version, v.name, v.digest, v.canonical, v.risk, v.capabilities, v.actions, v.published_at, v.published_by
FROM sakuraops.task_versions v
JOIN sakuraops.tasks t ON t.id = v.task_id
WHERE t.slug = $1
ORDER BY v.version DESC;

-- name: ListCatalog :many
-- One row per task with its latest published version. The filters are part of the query so that
-- ordering, paging and the next-page decision only involve matching tasks.
SELECT t.slug, t.source, t.retired_at, v.version, v.name, v.digest, v.canonical, v.risk, v.actions, v.published_at
FROM sakuraops.tasks t
JOIN LATERAL (
    SELECT version, name, digest, canonical, risk, actions, published_at
    FROM sakuraops.task_versions WHERE task_id = t.id
    ORDER BY version DESC LIMIT 1
) v ON true
WHERE t.slug > @after_slug::text
  AND (@source::text = '' OR t.source = @source::text)
  AND (@risk::text = '' OR v.risk = @risk::text)
  AND (@q::text = '' OR t.slug ILIKE '%' || @q::text || '%' ESCAPE '\' OR v.name ILIKE '%' || @q::text || '%' ESCAPE '\')
  AND (@include_retired::boolean OR t.retired_at IS NULL)
ORDER BY t.slug
LIMIT @page_limit::int;

-- name: InsertTaskDraft :one
INSERT INTO sakuraops.task_drafts (owner_id, format, source, slug, version, name, digest, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)
RETURNING id, revision;

-- name: GetTaskDraft :one
SELECT id, owner_id, format, source, revision, slug, version, name, digest, created_at, updated_at
FROM sakuraops.task_drafts WHERE id = $1 AND owner_id = $2;

-- name: GetTaskDraftForUpdate :one
SELECT id, owner_id, format, source, revision, slug, version, name, digest, created_at, updated_at
FROM sakuraops.task_drafts WHERE id = $1 AND owner_id = $2
FOR UPDATE;

-- name: UpdateTaskDraft :one
UPDATE sakuraops.task_drafts
SET format = $3, source = $4, slug = $5, version = $6, name = $7, digest = $8,
    revision = revision + 1, updated_at = $9
WHERE id = $1 AND owner_id = $2
RETURNING revision;

-- name: DeleteTaskDraft :execrows
DELETE FROM sakuraops.task_drafts WHERE id = $1 AND owner_id = $2;

-- name: ListTaskDrafts :many
SELECT id, owner_id, format, source, revision, slug, version, name, digest, created_at, updated_at
FROM sakuraops.task_drafts WHERE owner_id = $1
ORDER BY updated_at DESC, id
LIMIT 100;

-- name: CountTaskDrafts :one
SELECT count(*)::bigint FROM sakuraops.task_drafts WHERE owner_id = $1;

-- name: LockTasks :exec
-- Serialises builtin syncs of concurrently starting hubs.
SELECT pg_advisory_xact_lock(7008002);
