-- name: GetTaskVersionForPlan :one
-- Share-locks the task row so a retirement cannot interleave with the plan insert.
SELECT v.id, t.retired_at, v.digest, v.canonical, v.risk, v.actions
FROM sakuraops.tasks t
JOIN sakuraops.task_versions v ON v.task_id = t.id
WHERE t.slug = @slug::text AND v.version = @version::integer
FOR SHARE OF t;

-- name: LockHostsShare :many
-- Share-locks the target hosts in id order (a fixed order, so concurrent plans cannot deadlock). Every host
-- mutation takes the row FOR UPDATE, so state, environment, membership and profile cannot change under us.
SELECT id, env, state, policy_rev, profile_version_id
FROM sakuraops.hosts
WHERE id = ANY(@ids::uuid[])
ORDER BY id
FOR SHARE;

-- name: ListHostsLive :many
-- The same columns without a lock (the dry-run recheck reads one consistent snapshot).
SELECT id, env, state, policy_rev, profile_version_id
FROM sakuraops.hosts
WHERE id = ANY(@ids::uuid[])
ORDER BY id;

-- name: ListHostGroupMemberships :many
SELECT m.host_id, m.group_id, g.revision
FROM sakuraops.host_group_members m
JOIN sakuraops.host_groups g ON g.id = m.group_id
WHERE m.host_id = ANY(@ids::uuid[])
ORDER BY m.host_id, m.group_id;

-- name: CountReadyPlans :one
SELECT count(*)::bigint FROM sakuraops.plans
WHERE created_by = @creator::uuid AND status = 'ready' AND expires_at > @now::timestamptz;

-- name: InsertPlan :exec
INSERT INTO sakuraops.plans (id, task_version_id, task_digest, inputs, inputs_digest, risk, created_by, created_at, expires_at, canonical, digest)
VALUES (@id, @task_version_id, @task_digest, @inputs, @inputs_digest, @risk, @created_by, @created_at, @expires_at, @canonical, @digest);

-- name: InsertPlanTarget :exec
INSERT INTO sakuraops.plan_targets (plan_id, host_id, host_env, host_state, host_policy_rev, profile_version_id, profile_digest, membership_digest, adapter)
VALUES (@plan_id, @host_id, @host_env, @host_state, @host_policy_rev, @profile_version_id, @profile_digest, @membership_digest, @adapter);

-- name: GetPlanRow :one
SELECT p.id, p.task_version_id, t.slug AS task_slug, v.version AS task_version, p.task_digest, p.inputs, p.inputs_digest, p.risk,
       p.created_by, p.created_at, p.expires_at, p.canonical, p.digest, p.status, p.cancelled_by, p.cancelled_at
FROM sakuraops.plans p
JOIN sakuraops.task_versions v ON v.id = p.task_version_id
JOIN sakuraops.tasks t ON t.id = v.task_id
WHERE p.id = @id::uuid;

-- name: GetPlanRowForUpdate :one
SELECT id, created_by, status FROM sakuraops.plans WHERE id = @id::uuid FOR UPDATE;

-- name: ListPlanTargets :many
SELECT plan_id, host_id, host_env, host_state, host_policy_rev, profile_version_id, profile_digest, membership_digest, adapter
FROM sakuraops.plan_targets
WHERE plan_id = ANY(@ids::uuid[])
ORDER BY plan_id, host_id;

-- name: ListPlansOfCreator :many
-- The creator's own plans, newest first, keyset on (created_at, id). A plan is listed only while the caller
-- may still read EVERY target host (filter before paging; mirrors authz.Decide for host.read: a deny of any
-- group of a host wins, otherwise a global allow or an allow of one of its groups).
SELECT p.id
FROM sakuraops.plans p
WHERE p.created_by = @creator::uuid
  AND (NOT @has_after::bool OR p.created_at < @after_at::timestamptz OR (p.created_at = @after_at::timestamptz AND p.id < @after_id::uuid))
  AND NOT EXISTS (
      SELECT 1 FROM sakuraops.plan_targets t
      WHERE t.plan_id = p.id
        AND (EXISTS (SELECT 1 FROM sakuraops.host_group_members m WHERE m.host_id = t.host_id AND m.group_id = ANY(@except_groups::uuid[]))
             OR NOT (@all_groups::bool
                     OR EXISTS (SELECT 1 FROM sakuraops.host_group_members m WHERE m.host_id = t.host_id AND m.group_id = ANY(@allowed_groups::uuid[])))))
ORDER BY p.created_at DESC, p.id DESC
LIMIT @page_limit::int;

-- name: CancelPlan :exec
UPDATE sakuraops.plans SET status = 'cancelled', cancelled_by = @by::uuid, cancelled_at = @at::timestamptz
WHERE id = @id::uuid AND status = 'ready';

-- name: GetUserDisabled :one
SELECT revision, disabled FROM sakuraops.users WHERE id = $1;

-- name: GetTaskLive :one
-- The current state of the task version a plan was made from (retirement, stored digest and bytes).
SELECT t.retired_at, v.digest, v.canonical, v.actions
FROM sakuraops.task_versions v
JOIN sakuraops.tasks t ON t.id = v.task_id
WHERE v.id = @id::uuid;

-- name: ListHostActionCapabilities :many
-- The action set the agent of each host reported in its latest accepted Hello (issue #97). A host has at most one active identity
-- (agent_identities_one_active_per_host). No row, or a NULL set, means "never reported": planning refuses that fail-closed.
SELECT i.host_id, c.action_capabilities, c.capabilities_reported_at
FROM sakuraops.agent_identities i
JOIN sakuraops.agent_connections c ON c.agent_id = i.id AND c.host_id = i.host_id
WHERE i.host_id = ANY(@ids::uuid[]) AND i.state = 'active';
