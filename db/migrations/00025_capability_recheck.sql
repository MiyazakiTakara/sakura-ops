-- +goose Up
-- Capability recheck at execution time (issue #106, part of #97; design in docs/dev/capabilities.md). Forward-only; rollback is restore
-- from backup (docs/dev/database.md).
--
-- 1. The worker checks, before it asks the signer to sign a command, that the host's ACTIVE agent identity reported the step's
--    action@version. It needs to read the active identity of a host and its connection row's reported set, and nothing else:
--      agent_identities  (id, host_id, state)                                      -- the same columns the signer and the gateway have
--      agent_connections (agent_id, host_id, action_capabilities, capabilities_reported_at)
--    Column grants, SELECT only. No other role changes: the gateway already reads both tables (it also takes a FOR SHARE lock on the
--    connection row, which its existing column-level UPDATE privilege allows) and writes commands.status/reason.
-- 2. The gateway ends a command that is still `ready` as `rejected` with reason capability_missing or capability_unknown when it
--    refuses to offer it. Until now only `offered` -> `rejected` existed (the agent's answer); `ready` -> `rejected` is allowed here
--    ONLY with these two reasons (the rest of commands_guard is the 00018 text, unchanged). The command stays signed and immutable;
--    the step fails closed with the same reason (worker/decide.go: a rejected command fails its step with the command's reason).

GRANT SELECT (id, host_id, state) ON sakuraops.agent_identities TO sakuraops_worker;
GRANT SELECT (agent_id, host_id, action_capabilities, capabilities_reported_at) ON sakuraops.agent_connections TO sakuraops_worker;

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
        -- Issue #106: the gateway refuses to offer a command whose action the agent no longer reports (never sent, so never "offered").
        OR (OLD.status = 'ready'   AND NEW.status = 'rejected' AND NEW.reason IS NOT NULL AND NEW.reason IN ('capability_missing', 'capability_unknown'))
        OR (OLD.status = 'offered' AND NEW.status IN ('acked', 'rejected', 'expired', 'cancelled', 'unknown'))
        OR (OLD.status = 'acked'   AND NEW.status IN ('running', 'succeeded', 'failed', 'cancelled', 'unknown'))
        OR (OLD.status = 'running' AND NEW.status IN ('succeeded', 'failed', 'cancelled', 'unknown'))) THEN
        RAISE EXCEPTION 'illegal command transition % -> %', OLD.status, NEW.status USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
