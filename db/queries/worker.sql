-- name: WorkerClaimOutbox :one
-- One pending run.start row whose time has come; the row lock is held until the transaction ends (a crash releases it).
SELECT id, ref FROM sakuraops.outbox
WHERE kind = 'run.start' AND state = 'pending' AND next_attempt_at <= @now::timestamptz
ORDER BY next_attempt_at, id
FOR UPDATE SKIP LOCKED
LIMIT 1;

-- name: WorkerLockRun :one
SELECT id, plan_id, state FROM sakuraops.runs WHERE id = @id::uuid FOR UPDATE;

-- name: WorkerStartRun :execrows
UPDATE sakuraops.runs SET state = 'running', started_at = @now::timestamptz WHERE id = @id::uuid AND state = 'queued';

-- name: WorkerFinishRun :execrows
UPDATE sakuraops.runs SET state = @state::text, finished_at = @now::timestamptz WHERE id = @id::uuid AND state = 'running';

-- name: WorkerRunAggregate :one
SELECT COALESCE(sakuraops.run_aggregate(@id::uuid), '')::text AS state;

-- name: WorkerDoneOutbox :exec
UPDATE sakuraops.outbox SET state = 'done', done_at = @now::timestamptz WHERE id = @id::bigint AND state = 'pending';

-- name: WorkerPickHostRun :one
-- The next host run that needs the worker: a queued one on a host with no running host run (the per-host lock), or a running one
-- whose lease ran out while its current step still needs a command (crash recovery). Row-locked and skipped when taken.
SELECT hr.id, hr.run_id, hr.host_id, hr.state
FROM sakuraops.host_runs hr
JOIN sakuraops.runs r ON r.id = hr.run_id
WHERE r.state = 'running'
  AND NOT EXISTS (SELECT 1 FROM sakuraops.run_cancels rc WHERE rc.run_id = hr.run_id)
  AND (hr.next_attempt_at IS NULL OR hr.next_attempt_at <= @now::timestamptz)
  AND ((hr.state = 'queued'
        AND NOT EXISTS (SELECT 1 FROM sakuraops.host_runs x WHERE x.host_id = hr.host_id AND x.state = 'running'))
    OR (hr.state = 'running' AND (hr.lease_until IS NULL OR hr.lease_until < @now::timestamptz)
        AND EXISTS (SELECT 1 FROM sakuraops.step_runs s WHERE s.host_run_id = hr.id AND s.step_index = hr.current_step
                    AND s.state IN ('pending', 'signing'))))
ORDER BY hr.created_at, hr.id
FOR UPDATE OF hr SKIP LOCKED
LIMIT 1;

-- name: WorkerTakeHostRun :one
-- The claim: running state, the lease and the next fence. A second running host run on the same host violates the partial unique index.
UPDATE sakuraops.host_runs
SET state = 'running', lease_owner = @owner::text, lease_until = @lease_until::timestamptz, fence = fence + 1,
    started_at = COALESCE(started_at, @now::timestamptz), next_attempt_at = NULL
WHERE id = @id::uuid AND state IN ('queued', 'running')
RETURNING id, run_id, host_id, fence, current_step, step_count, attempts;

-- name: WorkerLockHostRun :one
-- Locks the host run if (and only if) the caller still holds the claim it believes it holds.
SELECT id, run_id, host_id, fence, current_step, step_count, attempts, state
FROM sakuraops.host_runs
WHERE id = @id::uuid AND fence = @fence::bigint AND lease_owner = @owner::text AND state = 'running'
FOR UPDATE;

-- name: WorkerExtendLease :execrows
UPDATE sakuraops.host_runs SET lease_until = @lease_until::timestamptz
WHERE id = @id::uuid AND fence = @fence::bigint AND lease_owner = @owner::text AND state = 'running';

-- name: WorkerReleaseHostRun :exec
-- Gives the claim back (work done for now, or a retry later). The fence stays; the next claim increments it.
UPDATE sakuraops.host_runs
SET lease_owner = NULL, lease_until = NULL, attempts = @attempts::int, next_attempt_at = sqlc.narg(next_attempt_at)::timestamptz
WHERE id = @id::uuid AND fence = @fence::bigint;

-- name: WorkerFinishHostRun :exec
UPDATE sakuraops.host_runs
SET state = @state::text, reason = @reason::text, lease_owner = NULL, lease_until = NULL, finished_at = @now::timestamptz
WHERE id = @id::uuid AND fence = @fence::bigint AND state = 'running';

-- name: WorkerGetStep :one
SELECT id, step_index, step_id, state, command_id FROM sakuraops.step_runs WHERE host_run_id = @host_run_id::uuid AND step_index = @step_index::int FOR UPDATE;

-- name: WorkerSetStepSigning :exec
UPDATE sakuraops.step_runs SET state = 'signing', command_id = @command_id::uuid, updated_at = @now::timestamptz WHERE id = @id::uuid AND state = 'pending';

-- name: WorkerSetStepState :exec
UPDATE sakuraops.step_runs SET state = @state::text, reason = sqlc.narg(reason)::text, updated_at = @now::timestamptz WHERE id = @id::uuid;

-- name: WorkerInsertCommand :exec
INSERT INTO sakuraops.commands (command_id, step_run_id, host_run_id, plan_id, host_id, agent_id, fence, envelope, signature, key_id, envelope_digest, expires_at, created_at)
VALUES (@command_id, @step_run_id, @host_run_id, @plan_id, @host_id, @agent_id, @fence, @envelope, @signature, @key_id, @envelope_digest, @expires_at, @created_at);

-- name: WorkerGetPlanIDOfRun :one
SELECT plan_id FROM sakuraops.runs WHERE id = @id::uuid;

-- name: WorkerCancelPendingSteps :exec
-- The steps that will never start because their host run ended.
UPDATE sakuraops.step_runs SET state = 'cancelled', reason = @reason::text, updated_at = @now::timestamptz
WHERE host_run_id = @host_run_id::uuid AND state = 'pending';
