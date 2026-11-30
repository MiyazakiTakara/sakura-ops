-- +goose Up
-- NEXT-019: audit read API, bounded growth of refused requests, retention. Forward-only; rollback is restore from backup
-- (docs/dev/database.md). Design and runbook: docs/dev/audit.md.
--
-- 1. audit_denied_buckets: refused requests (no_grant, reauth_required, login_throttled, and the capped overflow of the
--    forensic codes) are COUNTED per (subject, action, route key, method, code, minute) instead of written one row each.
--    Every denial increments exactly one counter; at most 30 distinct buckets per subject and hour exist, the rest is
--    counted in one "suppressed" row per subject and hour, and anonymous subjects share a global cap. The application
--    role may INSERT and SELECT and UPDATE the counters; it cannot DELETE (only the migrator prunes).
-- 2. audit_events: new action audit.prune, new indexes for the read API, and a guard that makes retention a database
--    fact: no role (superuser included) deletes a row younger than 90 days, and nobody truncates.
-- 3. The action CHECK is the union of every action known to 00013, run.create/run.cancel (NEXT-018a, 00015) and
--    audit.prune.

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
     'run.create', 'run.cancel',
     'audit.prune'));

-- Read API: newest first with a stable (occurred_at, seq) keyset; per-host history by details.host_id; per-actor denials.
CREATE INDEX audit_events_time_seq_idx ON sakuraops.audit_events (occurred_at DESC, seq DESC);
CREATE INDEX audit_events_host_idx ON sakuraops.audit_events ((details ->> 'host_id'), occurred_at DESC, seq DESC)
    WHERE details ? 'host_id';
CREATE INDEX audit_events_denied_actor_idx ON sakuraops.audit_events (actor_user_id, occurred_at)
    WHERE action = 'authz.denied';

-- +goose StatementBegin
CREATE FUNCTION sakuraops.audit_events_retention_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'audit_events cannot be truncated' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.occurred_at > now() - interval '90 days' THEN
        RAISE EXCEPTION 'audit rows younger than 90 days cannot be deleted' USING ERRCODE = 'check_violation';
    END IF;
    RETURN OLD;
END $$;
-- +goose StatementEnd
CREATE TRIGGER audit_events_retention BEFORE DELETE ON sakuraops.audit_events
    FOR EACH ROW EXECUTE FUNCTION sakuraops.audit_events_retention_guard();
CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON sakuraops.audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION sakuraops.audit_events_retention_guard();
REVOKE ALL ON FUNCTION sakuraops.audit_events_retention_guard() FROM PUBLIC;

CREATE TABLE sakuraops.audit_denied_buckets (
    id              bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- 'u:<user uuid>' for a signed-in actor, 'n:<truncated network>' (IPv4 /24, IPv6 /48, or 'unknown') for an anonymous
    -- source, 'n:*' for the global anonymous overflow row.
    subject         text        NOT NULL CHECK (char_length(subject) BETWEEN 3 AND 64),
    actor_user_id   uuid        REFERENCES sakuraops.users (id),
    client_net      text        NOT NULL DEFAULT '' CHECK (char_length(client_net) <= 64),
    kind            text        NOT NULL CHECK (kind IN ('denial', 'suppressed')),
    action          text        NOT NULL DEFAULT '' CHECK (action ~ '^([a-z_]+\.[a-z_]+)?$'),
    route_key       text        NOT NULL DEFAULT '' CHECK (route_key ~ '^[a-z_.]{0,64}$'),
    method          text        NOT NULL DEFAULT '' CHECK (method IN ('', 'POST', 'PUT', 'PATCH', 'DELETE')),
    code            text        NOT NULL CHECK (char_length(code) BETWEEN 1 AND 64),
    bucket_start    timestamptz NOT NULL,
    count           bigint      NOT NULL CHECK (count >= 1),
    first_at        timestamptz NOT NULL,
    last_at         timestamptz NOT NULL,
    last_request_id text        NOT NULL DEFAULT '' CHECK (char_length(last_request_id) <= 64),
    CHECK ((actor_user_id IS NOT NULL AND subject = 'u:' || actor_user_id::text)
        OR (actor_user_id IS NULL AND subject LIKE 'n:%')),
    CHECK (kind = 'denial' OR (action = '' AND route_key = '' AND method = '' AND code = 'suppressed'))
);
CREATE UNIQUE INDEX audit_denied_buckets_key ON sakuraops.audit_denied_buckets
    (subject, kind, action, route_key, method, code, bucket_start);
CREATE INDEX audit_denied_buckets_time_idx ON sakuraops.audit_denied_buckets (bucket_start DESC, id DESC);
CREATE INDEX audit_denied_buckets_actor_idx ON sakuraops.audit_denied_buckets (actor_user_id, bucket_start DESC)
    WHERE actor_user_id IS NOT NULL;

-- +goose StatementBegin
CREATE FUNCTION sakuraops.audit_denied_buckets_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'audit_denied_buckets cannot be truncated' USING ERRCODE = 'insufficient_privilege';
    ELSIF TG_OP = 'DELETE' THEN
        IF OLD.bucket_start > now() - interval '7 days' THEN
            RAISE EXCEPTION 'denied buckets younger than 7 days cannot be deleted' USING ERRCODE = 'check_violation';
        END IF;
        RETURN OLD;
    END IF;
    -- UPDATE: only the counters move, and only up.
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.subject IS DISTINCT FROM OLD.subject OR NEW.actor_user_id IS DISTINCT FROM OLD.actor_user_id
       OR NEW.kind IS DISTINCT FROM OLD.kind OR NEW.action IS DISTINCT FROM OLD.action OR NEW.route_key IS DISTINCT FROM OLD.route_key
       OR NEW.method IS DISTINCT FROM OLD.method OR NEW.code IS DISTINCT FROM OLD.code OR NEW.bucket_start IS DISTINCT FROM OLD.bucket_start
       OR NEW.first_at IS DISTINCT FROM OLD.first_at THEN
        RAISE EXCEPTION 'only the counters of a denied bucket can change' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.count < OLD.count THEN
        RAISE EXCEPTION 'a denied bucket count never decreases' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER audit_denied_buckets_guard BEFORE UPDATE OR DELETE ON sakuraops.audit_denied_buckets
    FOR EACH ROW EXECUTE FUNCTION sakuraops.audit_denied_buckets_guard();
CREATE TRIGGER audit_denied_buckets_no_truncate BEFORE TRUNCATE ON sakuraops.audit_denied_buckets
    FOR EACH STATEMENT EXECUTE FUNCTION sakuraops.audit_denied_buckets_guard();
REVOKE ALL ON FUNCTION sakuraops.audit_denied_buckets_guard() FROM PUBLIC;

GRANT SELECT, INSERT ON sakuraops.audit_denied_buckets TO sakuraops_app;
GRANT UPDATE (count, last_at, last_request_id, client_net) ON sakuraops.audit_denied_buckets TO sakuraops_app;
