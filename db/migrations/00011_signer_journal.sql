-- +goose Up
-- Signer journal (NEXT-015b). Forward-only; rollback is restore from backup (docs/dev/database.md).
-- Design: docs/dev/signing.md, docs/13-agent-protocol.md ("Podpisane zlecenie"), docs/22-data-model.md.
--
-- * signer_journal  one row per signed command: the exact envelope bytes, their digest, the signature, key id, nonce and
--                   validity. Insert-only for the signer role; the table is also the signer's own audit trail
--                   (who asked is not recorded: the signer authenticates the caller by Unix peer credentials only).
--                   command_id is the idempotency key (the same id again returns the stored row); nonce is unique.
--                   (plan_id, host_id) must be a target of the plan (composite foreign key). The insert trigger
--                   recomputes the digest and cross-checks the columns against the envelope.
-- * signer_cancels  one row per signed cancel of a journalled command (several are allowed: a cancel starts nothing
--                   and a first one may expire undelivered).
--
-- Nothing is ever updated, deleted or truncated, by any role. Retention is not implemented in the MVP: a nonce
-- must be kept at least as long as an envelope can be accepted (max 300 s plus skew) and, on the agent side,
-- as long as docs/13 requires; pruning needs its own reviewed change.
--
-- ROLE sakuraops_signer. It is created by db/bootstrap/roles.sql (a migration cannot CREATE ROLE), so the
-- bootstrap must have run (it is idempotent) before this migration; the migration refuses otherwise.

-- +goose StatementBegin
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sakuraops_signer') THEN
        RAISE EXCEPTION 'role sakuraops_signer does not exist: run db/bootstrap/roles.sql (idempotent) before migrating'
            USING ERRCODE = 'undefined_object';
    END IF;
END $$;
-- +goose StatementEnd

CREATE TABLE sakuraops.signer_journal (
    command_id      uuid        PRIMARY KEY,
    nonce           text        NOT NULL UNIQUE CHECK (nonce ~ '^[0-9a-f]{32}$'),
    plan_id         uuid        NOT NULL REFERENCES sakuraops.plans (id),
    host_id         uuid        NOT NULL REFERENCES sakuraops.hosts (id),
    step_id         text        NOT NULL CHECK (step_id ~ '^[a-z][a-z0-9_-]{0,62}$'),
    envelope        bytea       NOT NULL CHECK (octet_length(envelope) BETWEEN 2 AND 65536),
    envelope_digest text        NOT NULL CHECK (envelope_digest ~ '^sha256:[0-9a-f]{64}$'),
    signature       bytea       NOT NULL CHECK (octet_length(signature) = 64),
    key_id          text        NOT NULL CHECK (key_id ~ '^ed25519:[0-9a-f]{32}$'),
    issued_at       timestamptz NOT NULL,
    expires_at      timestamptz NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    -- One command per (plan, host, step), ever: a lost or failed command needs a new plan (docs/13: a new D0 attempt
    -- needs its own plan or retry policy). This is what stops a caller from minting many commands for one step.
    CONSTRAINT signer_journal_one_per_step UNIQUE (plan_id, host_id, step_id),
    CONSTRAINT signer_journal_ttl CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '300 seconds'),
    -- The host must be one of the plan's frozen targets.
    CONSTRAINT signer_journal_target FOREIGN KEY (plan_id, host_id) REFERENCES sakuraops.plan_targets (plan_id, host_id)
);

CREATE TABLE sakuraops.signer_cancels (
    nonce           text        PRIMARY KEY CHECK (nonce ~ '^[0-9a-f]{32}$'),
    command_id      uuid        NOT NULL REFERENCES sakuraops.signer_journal (command_id),
    host_id         uuid        NOT NULL REFERENCES sakuraops.hosts (id),
    reason_code     text        NOT NULL CHECK (reason_code ~ '^[a-z][a-z0-9_]{0,62}$'),
    envelope        bytea       NOT NULL CHECK (octet_length(envelope) BETWEEN 2 AND 65536),
    envelope_digest text        NOT NULL CHECK (envelope_digest ~ '^sha256:[0-9a-f]{64}$'),
    signature       bytea       NOT NULL CHECK (octet_length(signature) = 64),
    key_id          text        NOT NULL CHECK (key_id ~ '^ed25519:[0-9a-f]{32}$'),
    issued_at       timestamptz NOT NULL,
    expires_at      timestamptz NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT signer_cancels_ttl CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '300 seconds')
);
CREATE INDEX signer_cancels_command_idx ON sakuraops.signer_cancels (command_id, issued_at DESC);

-- Append only, for every role. The insert checks the row against the envelope it carries, so a row whose digest or
-- columns disagree with its own bytes cannot exist.
-- +goose StatementBegin
CREATE FUNCTION sakuraops.signer_journal_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    env jsonb;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'the signer journal is append only' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.envelope_digest <> 'sha256:' || encode(sha256(NEW.envelope), 'hex') THEN
        RAISE EXCEPTION 'envelope_digest does not match the envelope' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    env := convert_from(NEW.envelope, 'UTF8')::jsonb;
    IF jsonb_typeof(env) <> 'object'
       OR env->>'command_id' IS DISTINCT FROM NEW.command_id::text
       OR env->>'nonce' IS DISTINCT FROM NEW.nonce
       OR env->>'key_id' IS DISTINCT FROM NEW.key_id
       OR env->>'host_id' IS DISTINCT FROM NEW.host_id::text
       OR (env->>'issued_at')::timestamptz IS DISTINCT FROM NEW.issued_at
       OR (env->>'expires_at')::timestamptz IS DISTINCT FROM NEW.expires_at THEN
        RAISE EXCEPTION 'journal row does not match its envelope' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF TG_TABLE_NAME = 'signer_journal' THEN
        IF env->>'plan_id' IS DISTINCT FROM NEW.plan_id::text OR env->>'step_id' IS DISTINCT FROM NEW.step_id THEN
            RAISE EXCEPTION 'journal row does not match its envelope' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
    ELSE
        IF env->>'reason_code' IS DISTINCT FROM NEW.reason_code THEN
            RAISE EXCEPTION 'cancel row does not match its envelope' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER signer_journal_guard BEFORE INSERT OR UPDATE OR DELETE ON sakuraops.signer_journal
    FOR EACH ROW EXECUTE FUNCTION sakuraops.signer_journal_guard();
CREATE TRIGGER signer_journal_no_truncate BEFORE TRUNCATE ON sakuraops.signer_journal
    FOR EACH STATEMENT EXECUTE FUNCTION sakuraops.signer_journal_guard();
CREATE TRIGGER signer_cancels_guard BEFORE INSERT OR UPDATE OR DELETE ON sakuraops.signer_cancels
    FOR EACH ROW EXECUTE FUNCTION sakuraops.signer_journal_guard();
CREATE TRIGGER signer_cancels_no_truncate BEFORE TRUNCATE ON sakuraops.signer_cancels
    FOR EACH STATEMENT EXECUTE FUNCTION sakuraops.signer_journal_guard();

-- Grants. The hub (sakuraops_app) may read what was signed, never write it; it holds no private key.
-- The signer reads exactly what the plan recheck reads (column-level where a table has secrets or unrelated
-- columns: no password hashes, no session or token data, no host aliases) and appends to its two tables.
GRANT SELECT ON sakuraops.signer_journal, sakuraops.signer_cancels TO sakuraops_app;

GRANT SELECT, INSERT ON sakuraops.signer_journal, sakuraops.signer_cancels TO sakuraops_signer;
GRANT SELECT ON sakuraops.plans, sakuraops.plan_targets TO sakuraops_signer;
GRANT SELECT (id, task_id, version, digest, canonical, risk, actions) ON sakuraops.task_versions TO sakuraops_signer;
GRANT SELECT (id, slug, retired_at) ON sakuraops.tasks TO sakuraops_signer;
GRANT SELECT (id, env, state, policy_rev, profile_version_id) ON sakuraops.hosts TO sakuraops_signer;
GRANT SELECT (host_id, group_id) ON sakuraops.host_group_members TO sakuraops_signer;
GRANT SELECT (id, revision) ON sakuraops.host_groups TO sakuraops_signer;
GRANT SELECT (id, revision, disabled) ON sakuraops.users TO sakuraops_signer;
GRANT SELECT (id, user_id, role, effect, group_id, created_at, revoked_at) ON sakuraops.user_role_grants TO sakuraops_signer;
