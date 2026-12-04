-- name: InsertHost :one
-- A new host gets the latest published version of the default profile (NULL when it is not loaded yet
-- or retired: the host then has no profile until one is assigned).
INSERT INTO sakuraops.hosts (alias, alias_norm, description, env, created_at, updated_at, created_by, profile_version_id)
VALUES (@alias, @alias_norm, @description, @env, @created_at, @created_at, @created_by,
        (SELECT v.id FROM sakuraops.profile_versions v JOIN sakuraops.profiles p ON p.id = v.profile_id
          WHERE p.slug = @default_profile::text AND p.retired_at IS NULL ORDER BY v.version DESC LIMIT 1))
RETURNING id;

-- name: InsertHostTag :exec
INSERT INTO sakuraops.host_tags (host_id, tag) VALUES ($1, $2);

-- name: DeleteHostTags :exec
DELETE FROM sakuraops.host_tags WHERE host_id = $1;

-- name: GetHostForUpdate :one
SELECT id, alias, alias_norm, description, env, state, state_reason, suspended_from,
       metadata_rev, policy_rev, created_at, updated_at, retired_at
FROM sakuraops.hosts WHERE id = $1 FOR UPDATE;

-- name: UpdateHostMetadata :one
UPDATE sakuraops.hosts
SET alias = $2, alias_norm = $3, description = $4, metadata_rev = metadata_rev + 1, updated_at = $5
WHERE id = $1
RETURNING metadata_rev;

-- name: BumpHostMetadataRev :one
UPDATE sakuraops.hosts SET metadata_rev = metadata_rev + 1, updated_at = $2 WHERE id = $1 RETURNING metadata_rev;

-- name: SetHostEnv :one
UPDATE sakuraops.hosts SET env = $2, policy_rev = policy_rev + 1, updated_at = $3 WHERE id = $1 RETURNING policy_rev;

-- name: SuspendHost :one
UPDATE sakuraops.hosts
SET state = 'suspended', suspended_from = state, state_reason = @reason::text, policy_rev = policy_rev + 1, updated_at = @at
WHERE id = @id
RETURNING policy_rev;

-- name: ResumeHost :one
UPDATE sakuraops.hosts
SET state = suspended_from, suspended_from = NULL, state_reason = NULL, policy_rev = policy_rev + 1, updated_at = @at
WHERE id = @id
RETURNING policy_rev, state;

-- name: RetireHost :one
UPDATE sakuraops.hosts
SET state = 'retired', suspended_from = NULL, state_reason = @reason::text, retired_at = @at, retired_by = @by,
    policy_rev = policy_rev + 1, updated_at = @at
WHERE id = @id
RETURNING policy_rev;

-- name: BumpHostPolicyRev :one
UPDATE sakuraops.hosts SET policy_rev = policy_rev + 1, updated_at = $2 WHERE id = $1 RETURNING policy_rev;

-- name: InsertHostMember :execrows
INSERT INTO sakuraops.host_group_members (host_id, group_id, added_at, added_by)
VALUES ($1, $2, $3, $4)
ON CONFLICT (host_id, group_id) DO NOTHING;

-- name: DeleteHostMember :execrows
DELETE FROM sakuraops.host_group_members WHERE host_id = $1 AND group_id = $2;

-- name: BumpGroupRevision :one
UPDATE sakuraops.host_groups SET revision = revision + 1 WHERE id = $1 RETURNING revision;

-- name: ListHostGroupIDs :many
SELECT group_id FROM sakuraops.host_group_members WHERE host_id = $1 ORDER BY group_id;

-- name: ListHostTags :many
SELECT tag FROM sakuraops.host_tags WHERE host_id = $1 ORDER BY tag;

-- name: ListVisibleHosts :many
-- The visibility filter is part of the WHERE clause, so ordering, paging and the next-page
-- decision only see hosts the caller may read (docs/15: filter before pagination). It mirrors
-- authz.Decide: a deny of ANY group of the host wins; otherwise a global allow covers every host
-- (also one in no group) and a group allow covers the hosts that are members of that group.
SELECT h.id, h.alias, h.alias_norm, h.description, h.env, h.state, h.state_reason,
       h.metadata_rev, h.policy_rev, h.created_at, h.updated_at, h.retired_at
FROM sakuraops.hosts h
WHERE NOT EXISTS (SELECT 1 FROM sakuraops.host_group_members m
                  WHERE m.host_id = h.id AND m.group_id = ANY(@except_groups::uuid[]))
  AND (@all_groups::bool
       OR EXISTS (SELECT 1 FROM sakuraops.host_group_members m
                  WHERE m.host_id = h.id AND m.group_id = ANY(@allowed_groups::uuid[])))
  AND (@state::text = '' OR h.state = @state::text)
  AND (NOT @exclude_retired::bool OR h.state <> 'retired')
  AND (@env::text = '' OR h.env = @env::text)
  AND (@alias_prefix::text = '' OR h.alias_norm LIKE @alias_prefix::text || '%')
  AND (@tag::text = '' OR EXISTS (SELECT 1 FROM sakuraops.host_tags t WHERE t.host_id = h.id AND t.tag = @tag::text))
  AND (@filter_group::uuid = '00000000-0000-0000-0000-000000000000'::uuid
       OR EXISTS (SELECT 1 FROM sakuraops.host_group_members m WHERE m.host_id = h.id AND m.group_id = @filter_group::uuid))
  AND (h.alias_norm > @after_norm::text OR (h.alias_norm = @after_norm::text AND h.id > @after_id::uuid))
ORDER BY h.alias_norm, h.id
LIMIT @page_limit::int;

-- name: GetVisibleHost :one
SELECT h.id, h.alias, h.alias_norm, h.description, h.env, h.state, h.state_reason,
       h.metadata_rev, h.policy_rev, h.created_at, h.updated_at, h.retired_at, h.profile_version_id
FROM sakuraops.hosts h
WHERE h.id = @id::uuid
  AND NOT EXISTS (SELECT 1 FROM sakuraops.host_group_members m
                  WHERE m.host_id = h.id AND m.group_id = ANY(@except_groups::uuid[]))
  AND (@all_groups::bool
       OR EXISTS (SELECT 1 FROM sakuraops.host_group_members m
                  WHERE m.host_id = h.id AND m.group_id = ANY(@allowed_groups::uuid[])));

-- name: ListTagsForHosts :many
SELECT host_id, tag FROM sakuraops.host_tags WHERE host_id = ANY(@ids::uuid[]) ORDER BY host_id, tag;

-- name: ListVisibleGroupsForHosts :many
-- Only the groups the caller may read are named on a host, so a group-scoped reader learns
-- nothing about other groups the host belongs to.
SELECT m.host_id, g.id AS group_id, g.name
FROM sakuraops.host_group_members m
JOIN sakuraops.host_groups g ON g.id = m.group_id
WHERE m.host_id = ANY(@ids::uuid[])
  AND ((@all_groups::bool AND NOT (g.id = ANY(@except_groups::uuid[]))) OR g.id = ANY(@allowed_groups::uuid[]))
ORDER BY m.host_id, g.name_norm, g.id;

-- name: GetVisibleHostFacts :one
-- The facts of a host the caller may read (same visibility as GetVisibleHost); no row = no such visible host OR no facts yet, which the
-- caller tells apart with GetVisibleHost.
SELECT f.host_id, f.os_id, f.os_version, f.kernel, f.arch, f.uptime_seconds, f.boot_id, f.observed_at, f.received_at
FROM sakuraops.host_facts f
WHERE f.host_id = @id::uuid
  AND NOT EXISTS (SELECT 1 FROM sakuraops.host_group_members m
                  WHERE m.host_id = f.host_id AND m.group_id = ANY(@except_groups::uuid[]))
  AND (@all_groups::bool
       OR EXISTS (SELECT 1 FROM sakuraops.host_group_members m
                  WHERE m.host_id = f.host_id AND m.group_id = ANY(@allowed_groups::uuid[])));

-- name: GetVisibleHostResources :one
-- The last resource observation of a host the caller may read (same visibility as GetVisibleHost); no row = no such visible host OR no
-- observation yet, which the caller tells apart with GetVisibleHost.
SELECT r.host_id, r.status, r.error_code, r.mem_total_bytes, r.mem_available_bytes, r.swap_total_bytes, r.swap_used_bytes, r.load1_milli,
       r.load5_milli, r.load15_milli, r.cpu_count, r.cpu_model, r.uptime_seconds, r.disk_max_used_percent, r.disk_max_used_mount,
       r.disk_mounts_count, r.inode_max_used_percent, r.observed_at, r.received_at
FROM sakuraops.host_resources r
WHERE r.host_id = @id::uuid
  AND NOT EXISTS (SELECT 1 FROM sakuraops.host_group_members m
                  WHERE m.host_id = r.host_id AND m.group_id = ANY(@except_groups::uuid[]))
  AND (@all_groups::bool
       OR EXISTS (SELECT 1 FROM sakuraops.host_group_members m
                  WHERE m.host_id = r.host_id AND m.group_id = ANY(@allowed_groups::uuid[])));

-- name: GetVisibleHostStatus :one
-- The last status observation of a host the caller may read (visibility as GetVisibleHostResources); no row = none yet.
SELECT r.host_id, r.status, r.error_code, r.services_state, r.services_running_count, r.pkg_manager, r.packages_state, r.packages_installed_count,
       r.reboot_state, r.observed_at, r.received_at
FROM sakuraops.host_status r
WHERE r.host_id = @id::uuid
  AND NOT EXISTS (SELECT 1 FROM sakuraops.host_group_members m
                  WHERE m.host_id = r.host_id AND m.group_id = ANY(@except_groups::uuid[]))
  AND (@all_groups::bool
       OR EXISTS (SELECT 1 FROM sakuraops.host_group_members m
                  WHERE m.host_id = r.host_id AND m.group_id = ANY(@allowed_groups::uuid[])));

-- name: GetVisibleHostUpdates :one
SELECT r.host_id, r.status, r.error_code, r.updates_source, r.updates_state, r.upgradable_count, r.security_count, r.cache_age_seconds,
       r.observed_at, r.received_at
FROM sakuraops.host_updates r
WHERE r.host_id = @id::uuid
  AND NOT EXISTS (SELECT 1 FROM sakuraops.host_group_members m
                  WHERE m.host_id = r.host_id AND m.group_id = ANY(@except_groups::uuid[]))
  AND (@all_groups::bool
       OR EXISTS (SELECT 1 FROM sakuraops.host_group_members m
                  WHERE m.host_id = r.host_id AND m.group_id = ANY(@allowed_groups::uuid[])));
