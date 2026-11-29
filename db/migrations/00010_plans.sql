-- +goose Up
-- Immutable plans with frozen targets (NEXT-015a). Forward-only; rollback is restore from backup
-- (docs/dev/database.md). Design: docs/14-workflow-engine.md ("Wykonanie"), docs/dev/plans.md.
--
-- * plans         one row per plan. The row carries the complete frozen plan document as RFC 8785 canonical
--                 bytes (bytea, never jsonb) and its digest; the insert trigger recomputes the digest and
--                 cross-checks every column against the document, so a row whose digest does not match its bytes
--                 cannot exist. inputs holds the BOUND inputs (defaults applied once, here) as canonical bytes
--                 with their own digest. After the insert only status ready -> cancelled (with cancelled_by and
--                 cancelled_at) may change; DELETE and TRUNCATE are refused for every role. Expiry is a point
--                 in time (expires_at), not a status: nothing has to run to expire a plan.
-- * plan_targets  the frozen snapshot of every target host at planning time, one row per (plan, host). Append
--                 only (no UPDATE, DELETE, TRUNCATE), every insert is cross-checked against the plan document,
--                 and a deferred trigger refuses a plan whose rows do not match the document's target list.
--                 adapter is NULL until the host reports facts and capabilities (a later stage).
--
-- MVP limits: risk is D0 only (CHECK), at most 100 targets per plan (CHECK on the document), time to live
-- 1 minute to 24 hours. The per-user cap on ready plans is enforced by the application under the RBAC lock.
--
-- The audit CHECK is the union of every action known to 00009 plus plan.create and plan.cancel.

CREATE TABLE sakuraops.plans (
    id              uuid        PRIMARY KEY,
    task_version_id uuid        NOT NULL REFERENCES sakuraops.task_versions (id),
    task_digest     text        NOT NULL CHECK (task_digest ~ '^sha256:[0-9a-f]{64}$'),
    -- Canonical JSON object of the bound inputs: every declared input, supplied value or default.
    inputs          bytea       NOT NULL CHECK (octet_length(inputs) BETWEEN 2 AND 65536),
    inputs_digest   text        NOT NULL CHECK (inputs_digest ~ '^sha256:[0-9a-f]{64}$'),
    risk            text        NOT NULL CHECK (risk = 'D0'),
    created_by      uuid        NOT NULL REFERENCES sakuraops.users (id),
    created_at      timestamptz NOT NULL,
    expires_at      timestamptz NOT NULL,
    -- The frozen document and its digest; see docs/dev/plans.md for the format.
    canonical       bytea       NOT NULL CHECK (octet_length(canonical) BETWEEN 2 AND 1048576),
    digest          text        NOT NULL UNIQUE CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
    status          text        NOT NULL DEFAULT 'ready' CHECK (status IN ('ready', 'cancelled')),
    cancelled_by    uuid        REFERENCES sakuraops.users (id),
    cancelled_at    timestamptz,
    CONSTRAINT plans_ttl CHECK (expires_at >= created_at + interval '1 minute' AND expires_at <= created_at + interval '24 hours'),
    CONSTRAINT plans_cancel_triple CHECK ((status = 'cancelled') = (cancelled_at IS NOT NULL) AND (cancelled_at IS NULL) = (cancelled_by IS NULL))
);
CREATE INDEX plans_creator_idx ON sakuraops.plans (created_by, created_at DESC, id DESC);
CREATE INDEX plans_ready_idx ON sakuraops.plans (created_by, expires_at) WHERE status = 'ready';

CREATE TABLE sakuraops.plan_targets (
    plan_id           uuid   NOT NULL REFERENCES sakuraops.plans (id),
    host_id           uuid   NOT NULL REFERENCES sakuraops.hosts (id),
    -- Snapshot of the host at planning time. Only an active host can be planned against.
    host_env          text   NOT NULL CHECK (host_env IN ('lab', 'prod')),
    host_state        text   NOT NULL CHECK (host_state = 'active'),
    host_policy_rev   bigint NOT NULL CHECK (host_policy_rev >= 1),
    -- The pinned profile version and its digest; both NULL for a host that had no profile (only a lab
    -- host and a simulator-only task may be planned that way).
    profile_version_id uuid  REFERENCES sakuraops.profile_versions (id),
    profile_digest    text   CHECK (profile_digest ~ '^sha256:[0-9a-f]{64}$'),
    -- sha256 over the canonical list of [group id, group revision] pairs of the host's groups, sorted by id.
    membership_digest text   NOT NULL CHECK (membership_digest ~ '^sha256:[0-9a-f]{64}$'),
    -- Adapter selection from the host's reported capabilities: NULL until facts exist (a later stage).
    adapter           text   CHECK (adapter IS NULL OR char_length(adapter) BETWEEN 1 AND 64),
    PRIMARY KEY (plan_id, host_id),
    CONSTRAINT plan_targets_profile_pair CHECK ((profile_version_id IS NULL) = (profile_digest IS NULL))
);
CREATE INDEX plan_targets_host_idx ON sakuraops.plan_targets (host_id, plan_id);

-- plans: insert is cross-checked against the canonical document; update only cancels; never deleted.
-- +goose StatementBegin
CREATE FUNCTION sakuraops.plans_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    doc  jsonb;
    tv   record;
    inp  jsonb;
    ids  text[];
BEGIN
    IF TG_OP = 'DELETE' OR TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'plans are never deleted' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF OLD.status = 'ready' AND NEW.status = 'cancelled'
           AND NEW.id IS NOT DISTINCT FROM OLD.id
           AND NEW.task_version_id IS NOT DISTINCT FROM OLD.task_version_id
           AND NEW.task_digest IS NOT DISTINCT FROM OLD.task_digest
           AND NEW.inputs IS NOT DISTINCT FROM OLD.inputs
           AND NEW.inputs_digest IS NOT DISTINCT FROM OLD.inputs_digest
           AND NEW.risk IS NOT DISTINCT FROM OLD.risk
           AND NEW.created_by IS NOT DISTINCT FROM OLD.created_by
           AND NEW.created_at IS NOT DISTINCT FROM OLD.created_at
           AND NEW.expires_at IS NOT DISTINCT FROM OLD.expires_at
           AND NEW.canonical IS NOT DISTINCT FROM OLD.canonical
           AND NEW.digest IS NOT DISTINCT FROM OLD.digest
           AND NEW.cancelled_at IS NOT NULL AND NEW.cancelled_by IS NOT NULL THEN
            RETURN NEW;
        END IF;
        RAISE EXCEPTION 'a plan is immutable; only ready -> cancelled is allowed' USING ERRCODE = 'integrity_constraint_violation';
    END IF;

    -- INSERT
    IF NEW.status <> 'ready' THEN
        RAISE EXCEPTION 'a plan is created ready' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.digest <> 'sha256:' || encode(sha256(NEW.canonical), 'hex') THEN
        RAISE EXCEPTION 'digest does not match the canonical bytes' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.inputs_digest <> 'sha256:' || encode(sha256(NEW.inputs), 'hex') THEN
        RAISE EXCEPTION 'inputs_digest does not match the inputs bytes' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    inp := convert_from(NEW.inputs, 'UTF8')::jsonb;
    IF jsonb_typeof(inp) <> 'object' THEN
        RAISE EXCEPTION 'inputs must be a JSON object' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    doc := convert_from(NEW.canonical, 'UTF8')::jsonb;
    IF jsonb_typeof(doc) <> 'object' OR doc->>'apiVersion' IS DISTINCT FROM 'sakuraops/v1' OR doc->>'kind' IS DISTINCT FROM 'Plan'
       OR doc->>'id' IS DISTINCT FROM NEW.id::text
       OR doc->>'created_by' IS DISTINCT FROM NEW.created_by::text
       OR doc->>'risk' IS DISTINCT FROM NEW.risk
       OR doc->>'inputs_digest' IS DISTINCT FROM NEW.inputs_digest
       OR doc->'task'->>'digest' IS DISTINCT FROM NEW.task_digest
       OR (doc->>'created_at')::timestamptz IS DISTINCT FROM NEW.created_at
       OR (doc->>'expires_at')::timestamptz IS DISTINCT FROM NEW.expires_at THEN
        RAISE EXCEPTION 'canonical document does not match the row' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    SELECT t.slug AS slug, v.version AS version, v.digest AS digest, v.risk AS risk INTO tv
      FROM sakuraops.task_versions v JOIN sakuraops.tasks t ON t.id = v.task_id WHERE v.id = NEW.task_version_id;
    IF NOT FOUND OR tv.digest <> NEW.task_digest OR tv.risk <> NEW.risk
       OR doc->'task'->>'id' IS DISTINCT FROM tv.slug OR (doc->'task'->>'version')::integer IS DISTINCT FROM tv.version THEN
        RAISE EXCEPTION 'plan does not match its task version' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF jsonb_typeof(doc->'targets') <> 'array' OR jsonb_array_length(doc->'targets') NOT BETWEEN 1 AND 100 THEN
        RAISE EXCEPTION 'a plan has 1 to 100 targets' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    -- Targets are sorted by host id (byte order) and distinct.
    SELECT array_agg(e->>'host_id' ORDER BY ord) INTO ids FROM jsonb_array_elements(doc->'targets') WITH ORDINALITY AS t(e, ord);
    IF ids IS DISTINCT FROM ARRAY(SELECT x FROM unnest(ids) AS u(x) ORDER BY x COLLATE "C")
       OR (SELECT count(DISTINCT x) FROM unnest(ids) AS u(x)) <> cardinality(ids) THEN
        RAISE EXCEPTION 'targets must be distinct and sorted by host id' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER plans_guard BEFORE INSERT OR UPDATE OR DELETE ON sakuraops.plans
    FOR EACH ROW EXECUTE FUNCTION sakuraops.plans_guard();
CREATE TRIGGER plans_no_truncate BEFORE TRUNCATE ON sakuraops.plans
    FOR EACH STATEMENT EXECUTE FUNCTION sakuraops.plans_guard();

-- The plan row and its target rows are one unit: when the transaction commits, the rows of plan_targets must
-- be exactly the targets of the document.
-- +goose StatementBegin
CREATE FUNCTION sakuraops.plans_targets_complete() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    doc jsonb;
    n   integer;
BEGIN
    doc := convert_from(NEW.canonical, 'UTF8')::jsonb;
    SELECT count(*) INTO n FROM sakuraops.plan_targets WHERE plan_id = NEW.id;
    IF n <> jsonb_array_length(doc->'targets') THEN
        RAISE EXCEPTION 'the target rows do not match the plan document' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE CONSTRAINT TRIGGER plans_targets_complete AFTER INSERT ON sakuraops.plans
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION sakuraops.plans_targets_complete();

-- plan_targets: append only; every row must be one of the targets of the plan document, field by field.
-- +goose StatementBegin
CREATE FUNCTION sakuraops.plan_targets_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    doc  jsonb;
    tgt  jsonb;
    pdig text;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'plan targets are immutable' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    SELECT convert_from(canonical, 'UTF8')::jsonb INTO doc FROM sakuraops.plans WHERE id = NEW.plan_id;
    IF doc IS NULL THEN
        RAISE EXCEPTION 'unknown plan' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    SELECT e INTO tgt FROM jsonb_array_elements(doc->'targets') AS t(e) WHERE e->>'host_id' = NEW.host_id::text;
    IF tgt IS NULL
       OR tgt->>'env' IS DISTINCT FROM NEW.host_env
       OR tgt->>'state' IS DISTINCT FROM NEW.host_state
       OR (tgt->>'policy_rev')::bigint IS DISTINCT FROM NEW.host_policy_rev
       OR tgt->>'membership_digest' IS DISTINCT FROM NEW.membership_digest
       OR tgt->'profile'->>'version_id' IS DISTINCT FROM NEW.profile_version_id::text
       OR tgt->'profile'->>'digest' IS DISTINCT FROM NEW.profile_digest
       OR tgt->>'adapter' IS DISTINCT FROM NEW.adapter THEN
        RAISE EXCEPTION 'target row does not match the plan document' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.profile_version_id IS NOT NULL THEN
        SELECT digest INTO pdig FROM sakuraops.profile_versions WHERE id = NEW.profile_version_id;
        IF pdig IS DISTINCT FROM NEW.profile_digest THEN
            RAISE EXCEPTION 'profile digest does not match the profile version' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER plan_targets_guard BEFORE INSERT OR UPDATE OR DELETE ON sakuraops.plan_targets
    FOR EACH ROW EXECUTE FUNCTION sakuraops.plan_targets_guard();
CREATE TRIGGER plan_targets_no_truncate BEFORE TRUNCATE ON sakuraops.plan_targets
    FOR EACH STATEMENT EXECUTE FUNCTION sakuraops.plan_targets_guard();

-- Explicit grants. No DELETE anywhere; plans may change only through the cancellation columns.
GRANT SELECT, INSERT ON sakuraops.plans TO sakuraops_app;
GRANT UPDATE (status, cancelled_by, cancelled_at) ON sakuraops.plans TO sakuraops_app;
GRANT SELECT, INSERT ON sakuraops.plan_targets TO sakuraops_app;

ALTER TABLE sakuraops.audit_events DROP CONSTRAINT audit_events_action_check;
ALTER TABLE sakuraops.audit_events ADD CONSTRAINT audit_events_action_check CHECK (action IN
    ('auth.login', 'auth.logout', 'auth.bootstrap', 'auth.reauth', 'auth.unlock', 'auth.break_glass',
     'user.create', 'user.disable', 'user.enable', 'role.grant', 'role.revoke', 'group.create', 'authz.denied',
     'token.create', 'token.revoke', 'settings.update', 'auth.password_change', 'user.password_reset',
     'host.create', 'host.update', 'host.env_change', 'host.retire', 'host.suspend', 'host.resume',
     'host.group_add', 'host.group_remove', 'host.profile_assign',
     'task.import', 'task.draft_update', 'task.draft_delete', 'task.publish', 'task.retire',
     'plan.create', 'plan.cancel'));
