-- +goose Up
-- Command delivery, result ingestion, step progression, timeout and cancel (NEXT-018b part 1).
-- Forward-only; rollback is restore from backup (docs/dev/database.md). Design: docs/dev/runs.md, docs/dev/gateway.md,
-- docs/13-agent-protocol.md, docs/dev/signing.md.
--
-- * commands      delivery bookkeeping (offer epoch/attempts/back-off), start and deadline times, a stable reason, and the
--                 signed CancelEnvelope the worker stores for the gateway to deliver. Status transitions are unchanged (00015).
-- * command_events  now written: the gateway inserts, with PK (command_id, seq) = the dedup of resent events and results.
-- * run_cancels   the hub's durable cancel request (the hub never updates the queue): one row per run, append only. The worker
--                 acts on it; the final state of a command comes from the agent's result.
-- * grants        gateway: reads the commands it may deliver and updates only their delivery columns, inserts events.
--                 worker: updates the columns it needs for expiry, unknown and cancel. signer: reads the run of a plan, so
--                 `run_id` in the signed envelope comes from the database, never from the caller.
--
-- No role is created here (roles exist since 00013/00015); no bootstrap change. UPGRADE: apply this migration; running gateways
-- and workers of the previous version keep working but do not deliver (no code path reads the new columns).

ALTER TABLE sakuraops.commands
    ADD COLUMN offer_epoch      bigint      CHECK (offer_epoch >= 1),
    ADD COLUMN offer_attempts   integer     NOT NULL DEFAULT 0 CHECK (offer_attempts >= 0),
    ADD COLUMN next_offer_at    timestamptz,
    ADD COLUMN started_at       timestamptz,
    ADD COLUMN deadline_at      timestamptz,
    ADD COLUMN reason           text        CHECK (reason IS NULL OR reason ~ '^[a-z][a-z0-9_]{0,62}$'),
    ADD COLUMN cancel_requested_at timestamptz,
    ADD COLUMN cancel_envelope  bytea       CHECK (cancel_envelope IS NULL OR octet_length(cancel_envelope) BETWEEN 2 AND 65536),
    ADD COLUMN cancel_signature bytea       CHECK (cancel_signature IS NULL OR octet_length(cancel_signature) = 64),
    ADD COLUMN cancel_key_id    text        CHECK (cancel_key_id IS NULL OR cancel_key_id ~ '^ed25519:[0-9a-f]{32}$'),
    ADD COLUMN cancel_expires_at timestamptz,
    ADD CONSTRAINT commands_cancel_all_or_none CHECK (
        (cancel_envelope IS NULL) = (cancel_signature IS NULL) AND (cancel_envelope IS NULL) = (cancel_key_id IS NULL)
        AND (cancel_envelope IS NULL) = (cancel_expires_at IS NULL) AND (cancel_envelope IS NULL OR cancel_requested_at IS NOT NULL)),
    ADD CONSTRAINT commands_offer_needs_epoch CHECK (status NOT IN ('offered', 'acked', 'running') OR offer_epoch IS NOT NULL),
    ADD CONSTRAINT commands_reason_needed CHECK (status NOT IN ('failed', 'rejected', 'unknown') OR reason IS NOT NULL),
    ADD CONSTRAINT commands_running_needs_start CHECK (status <> 'running' OR (started_at IS NOT NULL AND deadline_at IS NOT NULL));
CREATE INDEX commands_agent_open_idx ON sakuraops.commands (agent_id, created_at, command_id) WHERE status IN ('ready', 'offered', 'acked', 'running');

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION sakuraops.commands_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    env jsonb;
    sr  record;
    hr  record;
    pd  text;
BEGIN
    IF TG_OP = 'DELETE' OR TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'commands are never deleted' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'ready' OR NEW.offered_at IS NOT NULL OR NEW.acked_at IS NOT NULL OR NEW.finished_at IS NOT NULL THEN
            RAISE EXCEPTION 'a command is stored ready' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        IF NEW.envelope_digest <> 'sha256:' || encode(sha256(NEW.envelope), 'hex') THEN
            RAISE EXCEPTION 'envelope_digest does not match the envelope' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        env := convert_from(NEW.envelope, 'UTF8')::jsonb;
        SELECT s.host_run_id AS host_run_id, s.step_id AS step_id, s.command_id AS command_id, s.state AS state INTO sr
            FROM sakuraops.step_runs s WHERE s.id = NEW.step_run_id;
        SELECT h.fence AS fence, h.state AS state, h.host_id AS host_id, ru.plan_id AS plan_id INTO hr
            FROM sakuraops.host_runs h JOIN sakuraops.runs ru ON ru.id = h.run_id WHERE h.id = NEW.host_run_id;
        SELECT digest INTO pd FROM sakuraops.plans WHERE id = NEW.plan_id;
        IF sr.host_run_id IS DISTINCT FROM NEW.host_run_id OR sr.command_id IS DISTINCT FROM NEW.command_id OR sr.state IS DISTINCT FROM 'signing' THEN
            RAISE EXCEPTION 'the command does not match its step run' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        IF hr.fence IS DISTINCT FROM NEW.fence OR hr.state IS DISTINCT FROM 'running' OR hr.host_id IS DISTINCT FROM NEW.host_id
           OR hr.plan_id IS DISTINCT FROM NEW.plan_id THEN
            RAISE EXCEPTION 'the command does not match its host run or its fence is stale' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        IF env->>'command_id' IS DISTINCT FROM NEW.command_id::text OR env->>'plan_id' IS DISTINCT FROM NEW.plan_id::text
           OR env->>'host_id' IS DISTINCT FROM NEW.host_id::text OR env->>'agent_id' IS DISTINCT FROM NEW.agent_id::text
           OR env->>'step_id' IS DISTINCT FROM sr.step_id OR env->>'key_id' IS DISTINCT FROM NEW.key_id
           OR env->>'plan_digest' IS DISTINCT FROM pd
           OR (env->>'expires_at')::timestamptz IS DISTINCT FROM NEW.expires_at THEN
            RAISE EXCEPTION 'the command columns do not match the envelope' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.command_id IS DISTINCT FROM OLD.command_id OR NEW.step_run_id IS DISTINCT FROM OLD.step_run_id
       OR NEW.host_run_id IS DISTINCT FROM OLD.host_run_id OR NEW.plan_id IS DISTINCT FROM OLD.plan_id OR NEW.host_id IS DISTINCT FROM OLD.host_id
       OR NEW.agent_id IS DISTINCT FROM OLD.agent_id OR NEW.fence IS DISTINCT FROM OLD.fence OR NEW.envelope IS DISTINCT FROM OLD.envelope
       OR NEW.signature IS DISTINCT FROM OLD.signature OR NEW.key_id IS DISTINCT FROM OLD.key_id
       OR NEW.envelope_digest IS DISTINCT FROM OLD.envelope_digest OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'a signed command is immutable except its status and times' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF OLD.status IN ('succeeded', 'failed', 'rejected', 'expired', 'cancelled', 'unknown') THEN
        RAISE EXCEPTION 'a finished command is immutable' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.offer_epoch IS NOT NULL AND OLD.offer_epoch IS NOT NULL AND NEW.offer_epoch < OLD.offer_epoch THEN
        RAISE EXCEPTION 'the offer epoch never decreases' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.offer_attempts < OLD.offer_attempts OR (OLD.offer_epoch IS NOT NULL AND NEW.offer_epoch IS NULL) THEN
        RAISE EXCEPTION 'offer bookkeeping never goes back' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF OLD.reason IS NOT NULL AND NEW.reason IS DISTINCT FROM OLD.reason THEN
        RAISE EXCEPTION 'the reason of a command is never changed' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF OLD.started_at IS NOT NULL AND NEW.started_at IS DISTINCT FROM OLD.started_at THEN
        RAISE EXCEPTION 'started_at is never changed' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.status <> OLD.status AND NOT (
           (OLD.status = 'ready'   AND NEW.status IN ('offered', 'expired', 'cancelled'))
        OR (OLD.status = 'offered' AND NEW.status IN ('acked', 'rejected', 'expired', 'cancelled', 'unknown'))
        OR (OLD.status = 'acked'   AND NEW.status IN ('running', 'succeeded', 'failed', 'cancelled', 'unknown'))
        OR (OLD.status = 'running' AND NEW.status IN ('succeeded', 'failed', 'cancelled', 'unknown'))) THEN
        RAISE EXCEPTION 'illegal command transition % -> %', OLD.status, NEW.status USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd


-- The hub's durable request to cancel a run. Append only; the worker turns it into state.
CREATE TABLE sakuraops.run_cancels (
    run_id       uuid        PRIMARY KEY REFERENCES sakuraops.runs (id),
    requested_by uuid        NOT NULL REFERENCES sakuraops.users (id),
    reason_code  text        NOT NULL DEFAULT 'operator_cancel' CHECK (reason_code = 'operator_cancel'),
    requested_at timestamptz NOT NULL
);
CREATE TRIGGER run_cancels_append_only BEFORE UPDATE OR DELETE ON sakuraops.run_cancels FOR EACH ROW EXECUTE FUNCTION sakuraops.append_only_guard();
CREATE TRIGGER run_cancels_no_truncate BEFORE TRUNCATE ON sakuraops.run_cancels FOR EACH STATEMENT EXECUTE FUNCTION sakuraops.append_only_guard();

-- +goose StatementBegin
CREATE FUNCTION sakuraops.run_cancels_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    st text;
BEGIN
    SELECT state INTO st FROM sakuraops.runs WHERE id = NEW.run_id;
    IF st IS NULL OR st NOT IN ('queued', 'running') THEN
        RAISE EXCEPTION 'only a queued or running run can be cancelled' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER run_cancels_guard BEFORE INSERT ON sakuraops.run_cancels FOR EACH ROW EXECUTE FUNCTION sakuraops.run_cancels_guard();
REVOKE ALL ON FUNCTION sakuraops.run_cancels_guard() FROM PUBLIC;

-- Grants. No DELETE anywhere.
-- Hub: records a cancel request and reads it; reads two more (non-secret) command columns.
GRANT SELECT, INSERT ON sakuraops.run_cancels TO sakuraops_app;
GRANT SELECT (reason, started_at) ON sakuraops.commands TO sakuraops_app;

-- Gateway: delivery and ingestion, nothing else. It reads the commands of its agents (envelope and signature included: it
-- delivers them), updates only the delivery/ingestion columns, appends events.
GRANT SELECT (command_id, agent_id, host_id, status, envelope, signature, key_id, expires_at, created_at, offered_at, acked_at,
              offer_epoch, offer_attempts, next_offer_at, started_at, deadline_at, reason,
              cancel_envelope, cancel_signature, cancel_key_id, cancel_expires_at) ON sakuraops.commands TO sakuraops_gateway;
GRANT UPDATE (status, offered_at, acked_at, finished_at, offer_epoch, offer_attempts, next_offer_at, started_at, deadline_at, reason)
    ON sakuraops.commands TO sakuraops_gateway;
GRANT SELECT, INSERT ON sakuraops.command_events TO sakuraops_gateway;

-- Worker: expiry, unknown and cancel of commands; the cancel request.
GRANT UPDATE (status, finished_at, reason, cancel_requested_at, cancel_envelope, cancel_signature, cancel_key_id, cancel_expires_at)
    ON sakuraops.commands TO sakuraops_worker;
GRANT SELECT ON sakuraops.run_cancels TO sakuraops_worker;

-- Signer: the run of a plan, to put its id in the envelope and to refuse commands of a run that is not running.
GRANT SELECT (id, plan_id, state) ON sakuraops.runs TO sakuraops_signer;
