-- name: GetRunByKey :one
-- The caller's run for an idempotency key (unique per user).
SELECT id, plan_id, request_digest FROM sakuraops.runs WHERE created_by = @creator::uuid AND idempotency_key = @key::text;

-- name: GetRunByPlan :one
SELECT id FROM sakuraops.runs WHERE plan_id = @plan_id::uuid;

-- name: InsertRun :exec
INSERT INTO sakuraops.runs (id, plan_id, created_by, idempotency_key, request_digest, created_at)
VALUES (@id, @plan_id, @created_by, @idempotency_key, @request_digest, @created_at);

-- name: InsertHostRun :exec
INSERT INTO sakuraops.host_runs (id, run_id, host_id, step_count, created_at)
VALUES (@id, @run_id, @host_id, @step_count, @created_at);

-- name: InsertStepRuns :exec
INSERT INTO sakuraops.step_runs (id, host_run_id, step_index, step_id, created_at, updated_at)
SELECT gen_random_uuid(), @host_run_id::uuid, (s.ord - 1)::int, s.step_id, @now::timestamptz, @now::timestamptz
FROM unnest(@step_ids::text[]) WITH ORDINALITY AS s(step_id, ord);

-- name: InsertOutbox :exec
INSERT INTO sakuraops.outbox (kind, ref, next_attempt_at, created_at) VALUES (@kind, @ref, @now, @now);

-- name: NotifyWork :exec
-- A signal only (delivered when the transaction commits); the queue tables are the source of truth.
SELECT pg_notify('sakuraops_work', '');

-- name: GetRunRow :one
SELECT id, plan_id, created_by, state, created_at, started_at, finished_at FROM sakuraops.runs WHERE id = @id::uuid;

-- name: ListHostRunsOfRun :many
SELECT id, run_id, host_id, state, reason, current_step, step_count, created_at, started_at, finished_at
FROM sakuraops.host_runs WHERE run_id = @run_id::uuid ORDER BY host_id;

-- name: ListStepRunsOfRun :many
-- Step runs with the status of their command and its first result event, WITHOUT the envelope or the signature (the hub never reads them).
-- The result payload was checked against the action's contract by the gateway before it was stored; offered_at and acked_at are the hub's own clock.
SELECT s.id, s.host_run_id, s.step_index, s.step_id, s.state, s.reason, s.command_id,
       c.status AS command_status, c.expires_at AS command_expires_at, c.key_id AS command_key_id, c.reason AS command_reason,
       c.offered_at AS command_offered_at, c.acked_at AS command_acked_at,
       r.payload AS result_payload, r.received_at AS result_received_at
FROM sakuraops.step_runs s
JOIN sakuraops.host_runs h ON h.id = s.host_run_id
LEFT JOIN sakuraops.commands c ON c.step_run_id = s.id
LEFT JOIN LATERAL (SELECT e.payload, e.received_at FROM sakuraops.command_events e
                   WHERE e.command_id = c.command_id AND e.kind = 'result' ORDER BY e.seq LIMIT 1) r ON true
WHERE h.run_id = @run_id::uuid
ORDER BY s.host_run_id, s.step_index;

-- name: ListRunsOfCreator :many
-- The creator's own runs, newest first, keyset on (created_at, id), only while the caller may read EVERY target (as plans).
SELECT r.id
FROM sakuraops.runs r
WHERE r.created_by = @creator::uuid
  AND (@state_filter::text = '' OR r.state = @state_filter::text)
  AND (NOT @has_after::bool OR r.created_at < @after_at::timestamptz OR (r.created_at = @after_at::timestamptz AND r.id < @after_id::uuid))
  AND NOT EXISTS (
      SELECT 1 FROM sakuraops.plan_targets t
      WHERE t.plan_id = r.plan_id
        AND (EXISTS (SELECT 1 FROM sakuraops.host_group_members m WHERE m.host_id = t.host_id AND m.group_id = ANY(@except_groups::uuid[]))
             OR NOT (@all_groups::bool
                     OR EXISTS (SELECT 1 FROM sakuraops.host_group_members m WHERE m.host_id = t.host_id AND m.group_id = ANY(@allowed_groups::uuid[])))))
ORDER BY r.created_at DESC, r.id DESC
LIMIT @page_limit::int;
