-- Delivery, ingestion, progression and cancel (NEXT-018b part 1). Grants and guard triggers: db/migrations/00018_delivery.sql.
-- Time is the database's now() wherever the gateway decides, so the gateway, the worker and the signer's expiry agree on one clock.

-- name: GatewayOpenCommands :many
-- The agent's commands that are not finished, oldest first (the first one is the only one that may be offered).
SELECT command_id, host_id, status, envelope, signature, key_id, expires_at, created_at, offer_epoch, offer_attempts, next_offer_at,
       started_at, deadline_at, cancel_envelope, cancel_signature, cancel_key_id, cancel_expires_at, now()::timestamptz AS db_now
FROM sakuraops.commands
WHERE agent_id = @agent_id::uuid AND status IN ('ready', 'offered', 'acked', 'running')
ORDER BY created_at, command_id
LIMIT @page_limit::int;

-- name: GatewayMarkOffered :one
-- ready|offered -> offered, fenced by the connection row: the stream must still own the agent (epoch, instance, open, not frozen)
-- and the command must have validity left. No row = nothing was marked and nothing may be sent.
UPDATE sakuraops.commands c SET status = 'offered', offer_epoch = @epoch::bigint, offer_attempts = c.offer_attempts + 1,
    offered_at = COALESCE(c.offered_at, now()), next_offer_at = NULL
WHERE c.command_id = @command_id::uuid AND c.agent_id = @agent_id::uuid AND c.status IN ('ready', 'offered')
  AND c.expires_at > now() + make_interval(secs => @margin_secs::int)
  AND c.cancel_envelope IS NULL
  AND EXISTS (SELECT 1 FROM sakuraops.agent_connections a
              WHERE a.agent_id = c.agent_id AND a.epoch = @epoch::bigint AND a.gateway_instance_id = @instance_id::text
                AND a.stream_open AND a.state <> 'frozen')
RETURNING c.offer_attempts;

-- name: GatewayLockOfferContext :one
-- The state a delivery decision rests on, read under locks (issue #106): the command row FOR UPDATE and the agent's connection row
-- FOR SHARE, in one statement. The connection row carries the epoch, the stream owner AND the reported action set, all written by the
-- same UPDATE of an accepted Hello, so what is read here is one consistent version of them; and a Hello (which updates the row) cannot
-- commit a different set between this read and the offer that follows in the same transaction: it waits for the lock. The identity
-- is read without a lock (the gateway has no UPDATE on agent_identities); a revocation is fenced by the revocation watcher as before.
SELECT c.command_id, c.host_id, c.status, c.envelope,
       a.epoch, a.gateway_instance_id, a.stream_open, a.state AS connection_state, a.action_capabilities, a.capabilities_reported_at,
       COALESCE(i.state = 'active', false)::boolean AS identity_active,
       -- NEXT-027 F4: the host state under FOR SHARE (migration 00030): an offer never races a suspension or retirement.
       COALESCE(sakuraops.gateway_host_state_for_offer(c.host_id), '')::text AS host_state
FROM sakuraops.commands c
JOIN sakuraops.agent_connections a ON a.agent_id = c.agent_id
LEFT JOIN sakuraops.agent_identities i ON i.id = c.agent_id
WHERE c.command_id = @command_id::uuid AND c.agent_id = @agent_id::uuid
FOR UPDATE OF c
FOR SHARE OF a;

-- name: GatewayRefuseReadyCommand :execrows
-- A command that was never offered ends as rejected when the agent's reported actions do not contain its action (issue #106). The
-- guard trigger allows ready -> rejected only with a capability_* reason.
UPDATE sakuraops.commands SET status = 'rejected', reason = @reason::text, finished_at = now()
WHERE command_id = @command_id::uuid AND status = 'ready';

-- name: GatewayLockCommand :one
SELECT command_id, agent_id, host_id, status, envelope, offer_epoch, offer_attempts, started_at
FROM sakuraops.commands WHERE command_id = @command_id::uuid FOR UPDATE;

-- name: GatewayOfferedOfAgent :many
-- For an Ack without a command id (a refusal before the envelope could be read): the commands offered on this epoch.
SELECT command_id FROM sakuraops.commands
WHERE agent_id = @agent_id::uuid AND status = 'offered' AND offer_epoch = @epoch::bigint
ORDER BY created_at LIMIT 2;

-- name: GatewayInsertEvent :execrows
INSERT INTO sakuraops.command_events (command_id, seq, kind, payload, received_at)
VALUES (@command_id::uuid, @seq::int, @kind::text, @payload::jsonb, now())
ON CONFLICT (command_id, seq) DO NOTHING;

-- name: GatewayHighestContiguousSeq :one
-- The highest n such that events 1..n are all stored (what a ResultAck may claim).
SELECT COALESCE((SELECT min(g) FROM generate_series(1, (SELECT COALESCE(max(seq), 0) + 1 FROM sakuraops.command_events WHERE command_id = @command_id::uuid)) g
                 WHERE NOT EXISTS (SELECT 1 FROM sakuraops.command_events e WHERE e.command_id = @command_id::uuid AND e.seq = g)) - 1, 0)::int AS highest;

-- name: GatewaySetAcked :execrows
UPDATE sakuraops.commands SET status = 'acked', acked_at = now() WHERE command_id = @command_id::uuid AND status = 'offered';

-- name: GatewaySetRunning :execrows
UPDATE sakuraops.commands SET status = 'running', started_at = now(), deadline_at = now() + make_interval(secs => @deadline_secs::int)
WHERE command_id = @command_id::uuid AND status = 'acked';

-- name: GatewayFinishCommand :execrows
UPDATE sakuraops.commands SET status = @status::text, reason = sqlc.narg(reason)::text, finished_at = now(), result_seq = @result_seq::int
WHERE command_id = @command_id::uuid AND status IN ('acked', 'running');

-- name: GatewayRejectCommand :execrows
UPDATE sakuraops.commands SET status = 'rejected', reason = @reason::text, finished_at = now()
WHERE command_id = @command_id::uuid AND status = 'offered';

-- name: GatewayBackoffOffer :execrows
UPDATE sakuraops.commands SET next_offer_at = now() + make_interval(secs => @delay_secs::int)
WHERE command_id = @command_id::uuid AND status = 'offered';

-- name: GatewayNotifyWorker :exec
SELECT pg_notify('sakuraops_work', '');

-- name: WorkerNotifyDeliver :exec
SELECT pg_notify('sakuraops_deliver', '');

-- name: WorkerPickReconcileRun :one
-- A run that has something for the worker to decide: a cancel request that still has effect, a command that finished (or
-- should be declared finished by time), or a command whose state the step must follow. Row-locked (SKIP LOCKED) so that one
-- worker settles a run at a time; lock order everywhere is run, host runs, commands.
SELECT r.id, r.state
FROM sakuraops.runs r
WHERE r.state IN ('queued', 'running')
  AND EXISTS (
    SELECT 1 FROM sakuraops.host_runs hr
    LEFT JOIN sakuraops.step_runs s ON s.host_run_id = hr.id AND s.step_index = hr.current_step
    LEFT JOIN sakuraops.commands c ON c.step_run_id = s.id
    WHERE hr.run_id = r.id AND hr.state IN ('queued', 'running')
      AND (
        (EXISTS (SELECT 1 FROM sakuraops.run_cancels rc WHERE rc.run_id = r.id)
          AND (hr.state = 'queued'
            OR s.state IN ('pending', 'signing')
            OR c.status = 'ready'
            OR (c.status IN ('offered', 'acked', 'running') AND NOT (c.command_id = ANY(@cooldown::uuid[]))
              AND (c.cancel_envelope IS NULL OR c.cancel_expires_at < @cancel_horizon::timestamptz))))
        OR (hr.state = 'running' AND s.state IN ('ready', 'running')
          AND (c.status IN ('succeeded', 'failed', 'rejected', 'expired', 'cancelled', 'unknown')
            OR (s.state = 'ready' AND c.status = 'running')
            OR (c.status IN ('ready', 'offered', 'acked') AND c.expires_at < @expiry_cutoff::timestamptz)
            OR (c.status = 'running' AND c.deadline_at < @now::timestamptz)))
      )
  )
ORDER BY r.created_at, r.id
FOR UPDATE OF r SKIP LOCKED
LIMIT 1;

-- name: WorkerListHostRunsForUpdate :many
SELECT id, host_id, state, reason, current_step, step_count, fence
FROM sakuraops.host_runs WHERE run_id = @run_id::uuid ORDER BY id FOR UPDATE;

-- name: WorkerListStepsOfRun :many
SELECT s.id, s.host_run_id, s.step_index, s.step_id, s.state, s.reason, s.command_id
FROM sakuraops.step_runs s JOIN sakuraops.host_runs h ON h.id = s.host_run_id
WHERE h.run_id = @run_id::uuid ORDER BY s.host_run_id, s.step_index;

-- name: WorkerListCommandsOfRunForUpdate :many
-- Locks the commands (the gateway updates them under the same row lock); the signed bytes are not read.
SELECT c.command_id, c.step_run_id, c.status, c.reason, c.expires_at, c.deadline_at, c.agent_id,
       (c.cancel_envelope IS NOT NULL)::boolean AS has_cancel, c.cancel_expires_at
FROM sakuraops.commands c JOIN sakuraops.host_runs h ON h.id = c.host_run_id
WHERE h.run_id = @run_id::uuid ORDER BY c.command_id FOR UPDATE OF c;

-- name: WorkerHasCancel :one
SELECT EXISTS (SELECT 1 FROM sakuraops.run_cancels WHERE run_id = @run_id::uuid)::boolean AS cancelled;

-- name: WorkerSetCommandStatus :execrows
-- The worker's own transitions: ready|offered -> expired, ready -> cancelled, offered|acked|running -> unknown.
UPDATE sakuraops.commands SET status = @status::text, reason = @reason::text, finished_at = @now::timestamptz
WHERE command_id = @command_id::uuid AND status = @from_status::text;

-- name: WorkerSetCurrentStep :exec
UPDATE sakuraops.host_runs SET current_step = @current_step::int WHERE id = @id::uuid AND state = 'running';

-- name: WorkerFinishHostRunLocked :exec
-- Finishes a host run the caller holds a row lock on (reconciliation: the lock, not the lease, is the guard).
UPDATE sakuraops.host_runs SET state = @state::text, reason = sqlc.narg(reason)::text, lease_owner = NULL, lease_until = NULL, finished_at = @now::timestamptz
WHERE id = @id::uuid AND state IN ('queued', 'running');

-- name: WorkerFinishQueuedOrRunningRun :execrows
UPDATE sakuraops.runs SET state = @state::text, finished_at = @now::timestamptz WHERE id = @id::uuid AND state IN ('queued', 'running');

-- name: WorkerCancelAllPendingSteps :exec
UPDATE sakuraops.step_runs SET state = 'cancelled', reason = @reason::text, updated_at = @now::timestamptz
WHERE host_run_id = @host_run_id::uuid AND state IN ('pending', 'signing');

-- name: WorkerSetCancelEnvelope :execrows
UPDATE sakuraops.commands SET cancel_requested_at = COALESCE(cancel_requested_at, @now::timestamptz), cancel_envelope = @envelope, cancel_signature = @signature,
    cancel_key_id = @key_id::text, cancel_expires_at = @expires_at::timestamptz
WHERE command_id = @command_id::uuid AND status IN ('offered', 'acked', 'running');

-- name: HubInsertRunCancel :execrows
INSERT INTO sakuraops.run_cancels (run_id, requested_by, requested_at) VALUES (@run_id::uuid, @requested_by::uuid, @requested_at::timestamptz)
ON CONFLICT (run_id) DO NOTHING;

-- name: HubGetRunCancel :one
SELECT requested_at FROM sakuraops.run_cancels WHERE run_id = @run_id::uuid;

-- name: GatewayGetCommand :one
-- Without a lock: the owner and the immutable envelope are all that is used.
SELECT command_id, agent_id, host_id, status, envelope, offer_epoch, offer_attempts, started_at
FROM sakuraops.commands WHERE command_id = @command_id::uuid;

-- name: GatewayUpsertHostFacts :execrows
-- The last known facts of a host (NEXT-022). Called in the transaction that finishes a linux.facts command as succeeded; an older
-- result (by the hub's clock) never replaces a newer one. The table's trigger checks the command is a succeeded one of this host.
INSERT INTO sakuraops.host_facts (host_id, command_id, os_id, os_version, kernel, arch, uptime_seconds, boot_id, observed_at, received_at)
VALUES (@host_id::uuid, @command_id::uuid, @os_id::text, @os_version::text, @kernel::text, @arch::text, @uptime_seconds::bigint, @boot_id::text,
        @observed_at::timestamptz, now())
ON CONFLICT (host_id) DO UPDATE SET command_id = EXCLUDED.command_id, os_id = EXCLUDED.os_id, os_version = EXCLUDED.os_version,
    kernel = EXCLUDED.kernel, arch = EXCLUDED.arch, uptime_seconds = EXCLUDED.uptime_seconds, boot_id = EXCLUDED.boot_id,
    observed_at = EXCLUDED.observed_at, received_at = EXCLUDED.received_at
WHERE sakuraops.host_facts.received_at <= EXCLUDED.received_at;

-- name: GatewayUpsertHostResources :execrows
-- The last resource observation of a host (NEXT-030). Called in the transaction that finishes a linux.resources command as succeeded; an
-- older result (by the hub's clock) never replaces a newer one. A value the agent did not read is NULL. The table's CHECK constraints and
-- trigger enforce the shape and that the command is a succeeded one of this host.
INSERT INTO sakuraops.host_resources (host_id, command_id, status, error_code, mem_total_bytes, mem_available_bytes, swap_total_bytes, swap_used_bytes,
    load1_milli, load5_milli, load15_milli, cpu_count, cpu_model, uptime_seconds, disk_max_used_percent, disk_max_used_mount, disk_mounts_count,
    inode_max_used_percent, observed_at, received_at)
VALUES (@host_id::uuid, @command_id::uuid, @status::text, sqlc.narg('error_code')::text, sqlc.narg('mem_total_bytes')::bigint, sqlc.narg('mem_available_bytes')::bigint,
    sqlc.narg('swap_total_bytes')::bigint, sqlc.narg('swap_used_bytes')::bigint, sqlc.narg('load1_milli')::bigint, sqlc.narg('load5_milli')::bigint,
    sqlc.narg('load15_milli')::bigint, sqlc.narg('cpu_count')::integer, sqlc.narg('cpu_model')::text, sqlc.narg('uptime_seconds')::bigint,
    sqlc.narg('disk_max_used_percent')::smallint, sqlc.narg('disk_max_used_mount')::text, sqlc.narg('disk_mounts_count')::integer,
    sqlc.narg('inode_max_used_percent')::smallint, @observed_at::timestamptz, now())
ON CONFLICT (host_id) DO UPDATE SET command_id = EXCLUDED.command_id, status = EXCLUDED.status, error_code = EXCLUDED.error_code,
    mem_total_bytes = EXCLUDED.mem_total_bytes, mem_available_bytes = EXCLUDED.mem_available_bytes, swap_total_bytes = EXCLUDED.swap_total_bytes,
    swap_used_bytes = EXCLUDED.swap_used_bytes, load1_milli = EXCLUDED.load1_milli, load5_milli = EXCLUDED.load5_milli,
    load15_milli = EXCLUDED.load15_milli, cpu_count = EXCLUDED.cpu_count, cpu_model = EXCLUDED.cpu_model, uptime_seconds = EXCLUDED.uptime_seconds,
    disk_max_used_percent = EXCLUDED.disk_max_used_percent, disk_max_used_mount = EXCLUDED.disk_max_used_mount,
    disk_mounts_count = EXCLUDED.disk_mounts_count, inode_max_used_percent = EXCLUDED.inode_max_used_percent,
    observed_at = EXCLUDED.observed_at, received_at = EXCLUDED.received_at
WHERE sakuraops.host_resources.received_at <= EXCLUDED.received_at;

-- name: GatewayUpsertHostStatus :execrows
-- The last status observation of a host (NEXT-031), written in the transaction that finishes a linux.status command as succeeded. An older
-- result (by the hub's clock) never replaces a newer one. A value the agent did not read is NULL; CHECKs and the trigger enforce the rest.
INSERT INTO sakuraops.host_status (host_id, command_id, status, error_code, services_state, services_running_count, pkg_manager, packages_state,
    packages_installed_count, reboot_state, observed_at, received_at)
VALUES (@host_id::uuid, @command_id::uuid, @status::text, sqlc.narg('error_code')::text, @services_state::text, sqlc.narg('services_running_count')::integer,
    @pkg_manager::text, @packages_state::text, sqlc.narg('packages_installed_count')::integer, @reboot_state::text, @observed_at::timestamptz, now())
ON CONFLICT (host_id) DO UPDATE SET command_id = EXCLUDED.command_id, status = EXCLUDED.status, error_code = EXCLUDED.error_code,
    services_state = EXCLUDED.services_state, services_running_count = EXCLUDED.services_running_count, pkg_manager = EXCLUDED.pkg_manager,
    packages_state = EXCLUDED.packages_state, packages_installed_count = EXCLUDED.packages_installed_count, reboot_state = EXCLUDED.reboot_state,
    observed_at = EXCLUDED.observed_at, received_at = EXCLUDED.received_at
WHERE sakuraops.host_status.received_at <= EXCLUDED.received_at;

-- name: GatewayUpsertHostUpdates :execrows
-- The last update-audit observation of a host (NEXT-032); same rules as GatewayUpsertHostStatus.
INSERT INTO sakuraops.host_updates (host_id, command_id, status, error_code, updates_source, updates_state, upgradable_count, security_count,
    cache_age_seconds, observed_at, received_at)
VALUES (@host_id::uuid, @command_id::uuid, @status::text, sqlc.narg('error_code')::text, @updates_source::text, @updates_state::text,
    sqlc.narg('upgradable_count')::integer, sqlc.narg('security_count')::integer, sqlc.narg('cache_age_seconds')::bigint, @observed_at::timestamptz, now())
ON CONFLICT (host_id) DO UPDATE SET command_id = EXCLUDED.command_id, status = EXCLUDED.status, error_code = EXCLUDED.error_code,
    updates_source = EXCLUDED.updates_source, updates_state = EXCLUDED.updates_state, upgradable_count = EXCLUDED.upgradable_count,
    security_count = EXCLUDED.security_count, cache_age_seconds = EXCLUDED.cache_age_seconds, observed_at = EXCLUDED.observed_at,
    received_at = EXCLUDED.received_at
WHERE sakuraops.host_updates.received_at <= EXCLUDED.received_at;
