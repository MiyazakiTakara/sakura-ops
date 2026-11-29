-- name: LockProfiles :exec
-- Serialises builtin profile syncs of concurrently starting hubs.
SELECT pg_advisory_xact_lock(7008003);

-- name: GetProfileBySlug :one
SELECT id, slug, source, created_by, created_at, retired_at, retired_by
FROM sakuraops.profiles WHERE slug = $1;

-- name: GetProfileBySlugForUpdate :one
SELECT id, slug, source, created_by, created_at, retired_at, retired_by
FROM sakuraops.profiles WHERE slug = $1
FOR UPDATE;

-- name: InsertProfile :one
INSERT INTO sakuraops.profiles (slug, source, created_by, created_at)
VALUES ($1, $2, $3, $4)
RETURNING id;

-- name: InsertProfileVersion :one
INSERT INTO sakuraops.profile_versions (profile_id, version, name, digest, canonical, published_by, published_at)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING id;

-- name: GetProfileVersion :one
SELECT v.id, p.slug, p.source, p.retired_at, v.version, v.name, v.digest, v.canonical, v.published_by, v.published_at
FROM sakuraops.profile_versions v
JOIN sakuraops.profiles p ON p.id = v.profile_id
WHERE p.slug = $1 AND v.version = $2;

-- name: GetProfileVersionByID :one
SELECT v.id, p.slug, p.source, p.retired_at, v.version, v.name, v.digest, v.canonical, v.published_by, v.published_at
FROM sakuraops.profile_versions v
JOIN sakuraops.profiles p ON p.id = v.profile_id
WHERE v.id = $1;

-- name: ListProfileVersions :many
SELECT v.id, v.version, v.name, v.digest, v.published_at
FROM sakuraops.profile_versions v
JOIN sakuraops.profiles p ON p.id = v.profile_id
WHERE p.slug = $1
ORDER BY v.version DESC;

-- name: ListLatestProfiles :many
-- One row per profile with its latest published version, ordered by slug.
SELECT v.id, p.slug, p.source, p.retired_at, v.version, v.name, v.digest, v.canonical, v.published_by, v.published_at
FROM sakuraops.profiles p
JOIN LATERAL (
    SELECT id, version, name, digest, canonical, published_by, published_at
    FROM sakuraops.profile_versions WHERE profile_id = p.id
    ORDER BY version DESC LIMIT 1
) v ON true
WHERE p.slug > @after_slug::text
  AND (@include_retired::boolean OR p.retired_at IS NULL)
ORDER BY p.slug
LIMIT @page_limit::int;

-- name: ListProfilesForHosts :many
SELECT h.id AS host_id, v.id AS version_id, p.slug, v.version, p.retired_at
FROM sakuraops.hosts h
JOIN sakuraops.profile_versions v ON v.id = h.profile_version_id
JOIN sakuraops.profiles p ON p.id = v.profile_id
WHERE h.id = ANY(@ids::uuid[]);

-- name: AssignHostProfile :one
UPDATE sakuraops.hosts SET profile_version_id = $2, policy_rev = policy_rev + 1, updated_at = $3
WHERE id = $1 RETURNING policy_rev;
