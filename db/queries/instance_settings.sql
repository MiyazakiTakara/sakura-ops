-- name: GetInstanceSettings :one
SELECT instance_name, timezone, public_url, revision, updated_at
FROM sakuraops.instance_settings
WHERE id;

-- name: GetInstanceSettingsForUpdate :one
SELECT instance_name, timezone, public_url, revision, updated_at
FROM sakuraops.instance_settings
WHERE id
FOR UPDATE;

-- name: UpdateInstanceSettings :one
UPDATE sakuraops.instance_settings
SET instance_name = @instance_name,
    timezone      = @timezone,
    public_url    = sqlc.narg('public_url'),
    revision      = revision + 1,
    updated_at    = @updated_at
WHERE id
RETURNING instance_name, timezone, public_url, revision, updated_at;

-- name: SchemaVersion :one
SELECT sakuraops.schema_version()::bigint AS version;
