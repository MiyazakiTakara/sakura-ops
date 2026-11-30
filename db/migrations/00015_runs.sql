-- +goose Up
-- Runs, host runs, step runs, signed commands, the outbox and the worker role's grants (NEXT-018a).
-- Forward-only; rollback is restore from backup (docs/dev/database.md). Design: docs/dev/runs.md, docs/22-data-model.md,
-- docs/14-workflow-engine.md ("Wykonanie"), docs/dev/signing.md.
--
-- * runs         one per plan (UNIQUE plan_id: a plan starts at most one run), created by the plan's creator with an
--                idempotency key (unique per user) and the digest of the request. queued -> running -> terminal.
-- * host_runs    one per (run, target host): the unit the worker claims. lease_owner/lease_until + a monotonically
--                increasing fence; every worker write is conditional on the fence it claimed with. A PARTIAL UNIQUE
--                INDEX allows one `running` host run per host: the MVP per-host lock (a second run waits queued).
-- * step_runs    one per (host run, step). command_id is reserved BEFORE the signer is called.
-- * commands     the signed envelope as returned by the signer, bound to the step run, the host run's fence and the
--                agent identity; status ready until the gateway delivers it (NEXT-018b).
-- * command_events  table for NEXT-018b (result ingestion): no grants yet.
-- * outbox       durable work signals; run creation inserts `run.start` in the same transaction as the run.
--
-- State machines are enforced by triggers for EVERY role (queued/running/terminal; terminal states are immutable;
-- `unknown` never becomes success; steps run in order; the fence never decreases). See docs/dev/runs.md.
--
-- The role sakuraops_worker is created by db/bootstrap/roles.sql (a migration cannot CREATE ROLE): the migration refuses
-- to run without it. UPGRADE STEP: re-run the bootstrap with a worker password first (docs/dev/database.md).

-- +goose StatementBegin
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sakuraops_worker') THEN
        RAISE EXCEPTION 'role sakuraops_worker does not exist: run db/bootstrap/roles.sql (idempotent) before migrating'
            USING ERRCODE = 'undefined_object';
    END IF;
END $$;
-- +goose StatementEnd

CREATE TABLE sakuraops.runs (
    id              uuid        PRIMARY KEY,
    plan_id         uuid        NOT NULL UNIQUE REFERENCES sakuraops.plans (id),
    created_by      uuid        NOT NULL REFERENCES sakuraops.users (id),
    idempotency_key text        NOT NULL CHECK (idempotency_key ~ '^[A-Za-z0-9._~:-]{8,128}$'),
    request_digest  text        NOT NULL CHECK (request_digest ~ '^sha256:[0-9a-f]{64}$'),
    state           text        NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'running', 'succeeded', 'failed', 'partial', 'cancelled')),
    created_at      timestamptz NOT NULL,
    started_at      timestamptz,
    finished_at     timestamptz,
    CONSTRAINT runs_idempotency UNIQUE (created_by, idempotency_key),
    CONSTRAINT runs_time_shape CHECK (
        (state = 'queued'  AND started_at IS NULL AND finished_at IS NULL)
     OR (state = 'running' AND started_at IS NOT NULL AND finished_at IS NULL)
     OR (state IN ('succeeded', 'failed', 'partial') AND started_at IS NOT NULL AND finished_at IS NOT NULL)
     OR (state = 'cancelled' AND finished_at IS NOT NULL))
);
CREATE INDEX runs_creator_idx ON sakuraops.runs (created_by, created_at DESC, id DESC);

CREATE TABLE sakuraops.host_runs (
    id              uuid        PRIMARY KEY,
    run_id          uuid        NOT NULL REFERENCES sakuraops.runs (id),
    host_id         uuid        NOT NULL REFERENCES sakuraops.hosts (id),
    state           text        NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'running', 'succeeded', 'failed', 'cancelled', 'unknown', 'blocked')),
    reason          text        CHECK (reason IS NULL OR reason ~ '^[a-z][a-z0-9_]{0,62}$'),
    current_step    integer     NOT NULL DEFAULT 0 CHECK (current_step >= 0),
    step_count      integer     NOT NULL CHECK (step_count BETWEEN 1 AND 32),
    lease_owner     text        CHECK (lease_owner ~ '^[A-Za-z0-9._:-]{1,64}$'),
    lease_until     timestamptz,
    fence           bigint      NOT NULL DEFAULT 0 CHECK (fence >= 0),
    attempts        integer     NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at timestamptz,
    created_at      timestamptz NOT NULL,
    started_at      timestamptz,
    finished_at     timestamptz,
    CONSTRAINT host_runs_unique UNIQUE (run_id, host_id),
    CONSTRAINT host_runs_lease_pair CHECK ((lease_owner IS NULL) = (lease_until IS NULL)),
    CONSTRAINT host_runs_step_range CHECK (current_step < step_count),
    CONSTRAINT host_runs_shape CHECK (
        (state = 'queued' AND started_at IS NULL AND finished_at IS NULL AND lease_owner IS NULL)
     OR (state = 'running' AND started_at IS NOT NULL AND finished_at IS NULL)
     OR (state IN ('succeeded', 'failed', 'cancelled', 'unknown', 'blocked') AND finished_at IS NOT NULL AND lease_owner IS NULL)),
    CONSTRAINT host_runs_reason_needed CHECK (state NOT IN ('failed', 'unknown', 'blocked') OR reason IS NOT NULL)
);
-- The MVP per-host lock: at most one running host run per host. A second run on a busy host stays queued.
CREATE UNIQUE INDEX host_runs_one_running_per_host ON sakuraops.host_runs (host_id) WHERE state = 'running';
CREATE INDEX host_runs_claim_idx ON sakuraops.host_runs (created_at, id) WHERE state IN ('queued', 'running');
CREATE INDEX host_runs_run_idx ON sakuraops.host_runs (run_id);

CREATE TABLE sakuraops.step_runs (
    id            uuid        PRIMARY KEY,
    host_run_id   uuid        NOT NULL REFERENCES sakuraops.host_runs (id),
    step_index    integer     NOT NULL CHECK (step_index >= 0),
    step_id       text        NOT NULL CHECK (step_id ~ '^[a-z][a-z0-9_-]{0,62}$'),
    state         text        NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'signing', 'ready', 'running', 'succeeded', 'failed', 'skipped', 'cancelled', 'unknown', 'blocked')),
    reason        text        CHECK (reason IS NULL OR reason ~ '^[a-z][a-z0-9_]{0,62}$'),
    -- Reserved by the worker BEFORE the signer is called, so a retry after a crash asks for the same command.
    command_id    uuid        UNIQUE,
    created_at    timestamptz NOT NULL,
    updated_at    timestamptz NOT NULL,
    CONSTRAINT step_runs_order UNIQUE (host_run_id, step_index),
    CONSTRAINT step_runs_step UNIQUE (host_run_id, step_id),
    CONSTRAINT step_runs_command_needed CHECK (state NOT IN ('signing', 'ready', 'running') OR command_id IS NOT NULL),
    CONSTRAINT step_runs_reason_needed CHECK (state NOT IN ('failed', 'unknown', 'blocked') OR reason IS NOT NULL)
);

CREATE TABLE sakuraops.commands (
    command_id      uuid        PRIMARY KEY,
    step_run_id     uuid        NOT NULL UNIQUE REFERENCES sakuraops.step_runs (id),
    host_run_id     uuid        NOT NULL REFERENCES sakuraops.host_runs (id),
    plan_id         uuid        NOT NULL,
    host_id         uuid        NOT NULL,
    agent_id        uuid        NOT NULL REFERENCES sakuraops.agent_identities (id),
    -- The fence the worker held when it stored the command (checked against the host run by the insert trigger).
    fence           bigint      NOT NULL CHECK (fence >= 1),
    envelope        bytea       NOT NULL CHECK (octet_length(envelope) BETWEEN 2 AND 65536),
    signature       bytea       NOT NULL CHECK (octet_length(signature) = 64),
    key_id          text        NOT NULL CHECK (key_id ~ '^ed25519:[0-9a-f]{32}$'),
    envelope_digest text        NOT NULL CHECK (envelope_digest ~ '^sha256:[0-9a-f]{64}$'),
    expires_at      timestamptz NOT NULL,
    status          text        NOT NULL DEFAULT 'ready' CHECK (status IN ('ready', 'offered', 'acked', 'running', 'succeeded', 'failed', 'rejected', 'expired', 'cancelled', 'unknown')),
    created_at      timestamptz NOT NULL,
    offered_at      timestamptz,
    acked_at        timestamptz,
    finished_at     timestamptz,
    FOREIGN KEY (plan_id, host_id) REFERENCES sakuraops.plan_targets (plan_id, host_id)
);
CREATE INDEX commands_host_run_idx ON sakuraops.commands (host_run_id);
CREATE INDEX commands_status_idx ON sakuraops.commands (status, expires_at) WHERE status IN ('ready', 'offered', 'acked', 'running');

-- Table only: NEXT-018b writes it (result ingestion, event sequence dedup). No role has a grant yet.
CREATE TABLE sakuraops.command_events (
    command_id  uuid        NOT NULL REFERENCES sakuraops.commands (command_id),
    seq         integer     NOT NULL CHECK (seq >= 0),
    kind        text        NOT NULL CHECK (kind ~ '^[a-z][a-z0-9_.]{0,62}$'),
    payload     jsonb       NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(payload) = 'object' AND octet_length(payload::text) <= 8192),
    received_at timestamptz NOT NULL,
    PRIMARY KEY (command_id, seq)
);

CREATE TABLE sakuraops.outbox (
    id              bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind            text        NOT NULL CHECK (kind IN ('run.start', 'command.deliver')),
    ref             uuid        NOT NULL,
    state           text        NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'done', 'dead')),
    attempts        integer     NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at timestamptz NOT NULL,
    created_at      timestamptz NOT NULL,
    done_at         timestamptz,
    CONSTRAINT outbox_unique UNIQUE (kind, ref),
    CONSTRAINT outbox_done_shape CHECK ((state = 'pending') = (done_at IS NULL))
);
CREATE INDEX outbox_pending_idx ON sakuraops.outbox (next_attempt_at, id) WHERE state = 'pending';

-- Aggregation of a run's state from its host runs: NULL while any host run is not terminal.
--   all succeeded -> succeeded; all cancelled -> cancelled; some succeeded and some not -> partial; otherwise failed.
-- (blocked, failed and unknown count as "not succeeded".) Runs as the caller; callers need SELECT on host_runs.
CREATE FUNCTION sakuraops.run_aggregate(p_run uuid) RETURNS text LANGUAGE sql STABLE AS $$
    SELECT CASE
        WHEN count(*) = 0 THEN NULL
        WHEN bool_or(state NOT IN ('succeeded', 'failed', 'cancelled', 'unknown', 'blocked')) THEN NULL
        WHEN bool_and(state = 'succeeded') THEN 'succeeded'
        WHEN bool_and(state = 'cancelled') THEN 'cancelled'
        WHEN bool_or(state = 'succeeded') THEN 'partial'
        ELSE 'failed'
    END
    FROM sakuraops.host_runs WHERE run_id = p_run
$$;

-- +goose StatementBegin
CREATE FUNCTION sakuraops.runs_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    pl record;
    agg text;
BEGIN
    IF TG_OP = 'DELETE' OR TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'runs are never deleted' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'queued' THEN
            RAISE EXCEPTION 'a run is created queued' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        SELECT status, created_by, expires_at INTO pl FROM sakuraops.plans WHERE id = NEW.plan_id;
        IF NOT FOUND OR pl.status <> 'ready' OR pl.created_by <> NEW.created_by OR NEW.created_at >= pl.expires_at THEN
            RAISE EXCEPTION 'a run needs a ready, unexpired plan of the same creator' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        RETURN NEW;
    END IF;
    -- UPDATE
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.plan_id IS DISTINCT FROM OLD.plan_id OR NEW.created_by IS DISTINCT FROM OLD.created_by
       OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key OR NEW.request_digest IS DISTINCT FROM OLD.request_digest
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'a run is immutable except its state and times' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF OLD.state IN ('succeeded', 'failed', 'partial', 'cancelled') THEN
        RAISE EXCEPTION 'a finished run is immutable' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.state <> OLD.state AND NOT ((OLD.state = 'queued' AND NEW.state IN ('running', 'cancelled'))
                                       OR (OLD.state = 'running' AND NEW.state IN ('succeeded', 'failed', 'partial', 'cancelled'))) THEN
        RAISE EXCEPTION 'illegal run transition % -> %', OLD.state, NEW.state USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.state IN ('succeeded', 'failed', 'partial', 'cancelled') THEN
        agg := sakuraops.run_aggregate(NEW.id);
        IF agg IS NULL THEN
            RAISE EXCEPTION 'a run finishes only when every host run is finished' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        IF NEW.state <> 'cancelled' AND NEW.state <> agg THEN
            RAISE EXCEPTION 'the run state % does not match its host runs (%)', NEW.state, agg USING ERRCODE = 'integrity_constraint_violation';
        END IF;
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER runs_guard BEFORE INSERT OR UPDATE OR DELETE ON sakuraops.runs FOR EACH ROW EXECUTE FUNCTION sakuraops.runs_guard();
CREATE TRIGGER runs_no_truncate BEFORE TRUNCATE ON sakuraops.runs FOR EACH STATEMENT EXECUTE FUNCTION sakuraops.runs_guard();

-- The run and its host runs and step runs are one unit: at commit the host runs are exactly the plan's targets and each has
-- step_count step runs.
-- +goose StatementBegin
CREATE FUNCTION sakuraops.runs_complete() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    n integer;
    m integer;
BEGIN
    SELECT count(*) INTO n FROM sakuraops.host_runs h WHERE h.run_id = NEW.id
        AND EXISTS (SELECT 1 FROM sakuraops.plan_targets t WHERE t.plan_id = NEW.plan_id AND t.host_id = h.host_id);
    SELECT count(*) INTO m FROM sakuraops.plan_targets WHERE plan_id = NEW.plan_id;
    IF n <> m OR (SELECT count(*) FROM sakuraops.host_runs WHERE run_id = NEW.id) <> m THEN
        RAISE EXCEPTION 'the host runs do not match the targets of the plan' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF EXISTS (SELECT 1 FROM sakuraops.host_runs h WHERE h.run_id = NEW.id
               AND h.step_count <> (SELECT count(*) FROM sakuraops.step_runs s WHERE s.host_run_id = h.id)) THEN
        RAISE EXCEPTION 'the step runs do not match step_count' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM sakuraops.outbox WHERE kind = 'run.start' AND ref = NEW.id) THEN
        RAISE EXCEPTION 'a run is created together with its outbox row' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE CONSTRAINT TRIGGER runs_complete AFTER INSERT ON sakuraops.runs
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION sakuraops.runs_complete();

-- +goose StatementBegin
CREATE FUNCTION sakuraops.host_runs_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    r record;
BEGIN
    IF TG_OP = 'DELETE' OR TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'host runs are never deleted' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF TG_OP = 'INSERT' THEN
        SELECT ru.state AS state, ru.plan_id AS plan_id INTO r FROM sakuraops.runs ru WHERE ru.id = NEW.run_id;
        IF NOT FOUND OR r.state <> 'queued' THEN
            RAISE EXCEPTION 'a host run is created with its queued run' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        IF NOT EXISTS (SELECT 1 FROM sakuraops.plan_targets t WHERE t.plan_id = r.plan_id AND t.host_id = NEW.host_id) THEN
            RAISE EXCEPTION 'the host is not a target of the plan' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        IF NEW.state <> 'queued' OR NEW.fence <> 0 OR NEW.current_step <> 0 OR NEW.attempts <> 0 OR NEW.reason IS NOT NULL THEN
            RAISE EXCEPTION 'a host run is created queued with fence 0' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        RETURN NEW;
    END IF;
    -- UPDATE
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.run_id IS DISTINCT FROM OLD.run_id OR NEW.host_id IS DISTINCT FROM OLD.host_id
       OR NEW.step_count IS DISTINCT FROM OLD.step_count OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'a host run is immutable except its state, lease, fence and progress' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF OLD.state = 'unknown' AND NEW.state = 'succeeded' THEN
        RAISE EXCEPTION 'an unknown host run never becomes success' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF OLD.state IN ('succeeded', 'failed', 'cancelled', 'unknown', 'blocked') THEN
        RAISE EXCEPTION 'a finished host run is immutable' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.state <> OLD.state AND NOT ((OLD.state = 'queued' AND NEW.state IN ('running', 'cancelled'))
                                       OR (OLD.state = 'running' AND NEW.state IN ('succeeded', 'failed', 'cancelled', 'unknown', 'blocked'))) THEN
        RAISE EXCEPTION 'illegal host run transition % -> %', OLD.state, NEW.state USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.fence < OLD.fence OR NEW.fence > OLD.fence + 1 THEN
        RAISE EXCEPTION 'the fence only increases, by one per claim' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.fence = OLD.fence + 1 AND (NEW.state <> 'running' OR NEW.lease_owner IS NULL) THEN
        RAISE EXCEPTION 'a claim sets a lease and the running state' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.current_step < OLD.current_step THEN
        RAISE EXCEPTION 'a host run never goes back to an earlier step' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER host_runs_guard BEFORE INSERT OR UPDATE OR DELETE ON sakuraops.host_runs FOR EACH ROW EXECUTE FUNCTION sakuraops.host_runs_guard();
CREATE TRIGGER host_runs_no_truncate BEFORE TRUNCATE ON sakuraops.host_runs FOR EACH STATEMENT EXECUTE FUNCTION sakuraops.host_runs_guard();

-- +goose StatementBegin
CREATE FUNCTION sakuraops.step_runs_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    hr record;
BEGIN
    IF TG_OP = 'DELETE' OR TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'step runs are never deleted' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'pending' OR NEW.command_id IS NOT NULL OR NEW.reason IS NOT NULL THEN
            RAISE EXCEPTION 'a step run is created pending' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        SELECT state, step_count INTO hr FROM sakuraops.host_runs WHERE id = NEW.host_run_id;
        IF NOT FOUND OR hr.state <> 'queued' OR NEW.step_index >= hr.step_count THEN
            RAISE EXCEPTION 'a step run is created with its queued host run' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.host_run_id IS DISTINCT FROM OLD.host_run_id OR NEW.step_index IS DISTINCT FROM OLD.step_index
       OR NEW.step_id IS DISTINCT FROM OLD.step_id OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'a step run is immutable except its state' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF OLD.command_id IS NOT NULL AND NEW.command_id IS DISTINCT FROM OLD.command_id THEN
        RAISE EXCEPTION 'the command id of a step is never changed' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF OLD.state = 'unknown' AND NEW.state = 'succeeded' THEN
        RAISE EXCEPTION 'an unknown step never becomes success' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF OLD.state IN ('succeeded', 'failed', 'skipped', 'cancelled', 'unknown', 'blocked') THEN
        RAISE EXCEPTION 'a finished step run is immutable' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.state <> OLD.state AND NOT (
           (OLD.state = 'pending' AND NEW.state IN ('signing', 'blocked', 'failed', 'cancelled', 'skipped'))
        OR (OLD.state = 'signing' AND NEW.state IN ('ready', 'blocked', 'failed', 'cancelled'))
        OR (OLD.state = 'ready'   AND NEW.state IN ('running', 'failed', 'cancelled', 'unknown'))
        OR (OLD.state = 'running' AND NEW.state IN ('succeeded', 'failed', 'cancelled', 'unknown'))) THEN
        RAISE EXCEPTION 'illegal step transition % -> %', OLD.state, NEW.state USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    -- A step is started only after the previous steps have a result, and only while its host run runs.
    IF NEW.state = 'signing' AND OLD.state = 'pending' THEN
        IF EXISTS (SELECT 1 FROM sakuraops.step_runs p WHERE p.host_run_id = NEW.host_run_id AND p.step_index < NEW.step_index
                   AND p.state NOT IN ('succeeded', 'skipped')) THEN
            RAISE EXCEPTION 'a step starts only after the previous step has a result' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        IF NOT EXISTS (SELECT 1 FROM sakuraops.host_runs h WHERE h.id = NEW.host_run_id AND h.state = 'running') THEN
            RAISE EXCEPTION 'a step starts only in a running host run' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER step_runs_guard BEFORE INSERT OR UPDATE OR DELETE ON sakuraops.step_runs FOR EACH ROW EXECUTE FUNCTION sakuraops.step_runs_guard();
CREATE TRIGGER step_runs_no_truncate BEFORE TRUNCATE ON sakuraops.step_runs FOR EACH STATEMENT EXECUTE FUNCTION sakuraops.step_runs_guard();

-- +goose StatementBegin
CREATE FUNCTION sakuraops.commands_guard() RETURNS trigger LANGUAGE plpgsql AS $$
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
CREATE TRIGGER commands_guard BEFORE INSERT OR UPDATE OR DELETE ON sakuraops.commands FOR EACH ROW EXECUTE FUNCTION sakuraops.commands_guard();
CREATE TRIGGER commands_no_truncate BEFORE TRUNCATE ON sakuraops.commands FOR EACH STATEMENT EXECUTE FUNCTION sakuraops.commands_guard();

-- +goose StatementBegin
CREATE FUNCTION sakuraops.append_only_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is append only', TG_TABLE_NAME USING ERRCODE = 'integrity_constraint_violation';
END $$;
-- +goose StatementEnd
CREATE TRIGGER command_events_append_only BEFORE UPDATE OR DELETE ON sakuraops.command_events FOR EACH ROW EXECUTE FUNCTION sakuraops.append_only_guard();
CREATE TRIGGER command_events_no_truncate BEFORE TRUNCATE ON sakuraops.command_events FOR EACH STATEMENT EXECUTE FUNCTION sakuraops.append_only_guard();

-- +goose StatementBegin
CREATE FUNCTION sakuraops.outbox_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' OR TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'outbox rows are never deleted' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'pending' OR NEW.attempts <> 0 THEN
            RAISE EXCEPTION 'an outbox row is created pending' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.kind IS DISTINCT FROM OLD.kind OR NEW.ref IS DISTINCT FROM OLD.ref
       OR NEW.created_at IS DISTINCT FROM OLD.created_at OR OLD.state <> 'pending' THEN
        RAISE EXCEPTION 'an outbox row is immutable once done' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER outbox_guard BEFORE INSERT OR UPDATE OR DELETE ON sakuraops.outbox FOR EACH ROW EXECUTE FUNCTION sakuraops.outbox_guard();
CREATE TRIGGER outbox_no_truncate BEFORE TRUNCATE ON sakuraops.outbox FOR EACH STATEMENT EXECUTE FUNCTION sakuraops.outbox_guard();

REVOKE ALL ON FUNCTION sakuraops.runs_guard(), sakuraops.runs_complete(), sakuraops.host_runs_guard(), sakuraops.step_runs_guard(),
    sakuraops.commands_guard(), sakuraops.append_only_guard(), sakuraops.outbox_guard(), sakuraops.run_aggregate(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sakuraops.run_aggregate(uuid) TO sakuraops_worker;

ALTER TABLE sakuraops.audit_events DROP CONSTRAINT audit_events_action_check;
ALTER TABLE sakuraops.audit_events ADD CONSTRAINT audit_events_action_check CHECK (action IN
    ('auth.login', 'auth.logout', 'auth.bootstrap', 'auth.reauth', 'auth.unlock', 'auth.break_glass',
     'user.create', 'user.disable', 'user.enable', 'role.grant', 'role.revoke', 'group.create', 'authz.denied',
     'token.create', 'token.revoke', 'settings.update', 'auth.password_change', 'user.password_reset',
     'host.create', 'host.update', 'host.env_change', 'host.retire', 'host.suspend', 'host.resume',
     'host.group_add', 'host.group_remove', 'host.profile_assign',
     'task.import', 'task.draft_update', 'task.draft_delete', 'task.publish', 'task.retire',
     'plan.create', 'plan.cancel',
     'agent.identity_create', 'agent.cert_issue', 'agent.revoke', 'agent.freeze_clear',
     'run.create', 'run.cancel'));

-- Grants. No DELETE anywhere.
-- The hub creates runs (INSERT) and reads them; it reads the commands WITHOUT the signed bytes; it never updates the queue.
GRANT SELECT, INSERT ON sakuraops.runs, sakuraops.host_runs, sakuraops.step_runs, sakuraops.outbox TO sakuraops_app;
GRANT SELECT (command_id, step_run_id, host_run_id, plan_id, host_id, agent_id, fence, key_id, envelope_digest, expires_at, status,
              created_at, offered_at, acked_at, finished_at) ON sakuraops.commands TO sakuraops_app;

-- The worker (migration 00011/00014 grants give it the same plan-recheck reads as the signer, repeated here for the worker role).
GRANT SELECT ON sakuraops.plans, sakuraops.plan_targets TO sakuraops_worker;
GRANT SELECT (id, task_id, version, digest, canonical, risk, actions) ON sakuraops.task_versions TO sakuraops_worker;
GRANT SELECT (id, slug, retired_at) ON sakuraops.tasks TO sakuraops_worker;
GRANT SELECT (id, env, state, policy_rev, profile_version_id) ON sakuraops.hosts TO sakuraops_worker;
GRANT SELECT (host_id, group_id) ON sakuraops.host_group_members TO sakuraops_worker;
GRANT SELECT (id, revision) ON sakuraops.host_groups TO sakuraops_worker;
GRANT SELECT (id, revision, disabled) ON sakuraops.users TO sakuraops_worker;
GRANT SELECT (id, user_id, role, effect, group_id, created_at, revoked_at) ON sakuraops.user_role_grants TO sakuraops_worker;
-- The queue: read everything, update only state, lease, fence and progress columns.
GRANT SELECT ON sakuraops.runs, sakuraops.host_runs, sakuraops.step_runs, sakuraops.outbox TO sakuraops_worker;
GRANT UPDATE (state, started_at, finished_at) ON sakuraops.runs TO sakuraops_worker;
GRANT UPDATE (state, reason, current_step, lease_owner, lease_until, fence, attempts, next_attempt_at, started_at, finished_at)
    ON sakuraops.host_runs TO sakuraops_worker;
GRANT UPDATE (state, reason, command_id, updated_at) ON sakuraops.step_runs TO sakuraops_worker;
GRANT UPDATE (state, attempts, next_attempt_at, done_at) ON sakuraops.outbox TO sakuraops_worker;
GRANT SELECT, INSERT ON sakuraops.commands TO sakuraops_worker;
