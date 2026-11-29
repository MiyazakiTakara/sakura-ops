-- +goose Up
-- Task definitions, immutable TaskVersions and drafts (NEXT-014b). Forward-only; rollback is
-- restore from backup (docs/dev/database.md). Design: docs/dev/tasks.md ("Storage and publishing").
--
-- * tasks          one row per slug (metadata.id). source builtin|custom. Builtin rows are created by the
--                  hub at startup (created_by NULL), custom rows by a publish. Only retired_at/retired_by
--                  may change, once, and never for a builtin.
-- * task_versions  PUBLISHED versions only. Append-only: a trigger refuses UPDATE, DELETE and TRUNCATE for
--                  every role, and the application role holds no such grant. canonical is the exact
--                  RFC 8785 byte string the digest is computed over (bytea, never jsonb: jsonb reorders
--                  keys); the insert trigger recomputes sha256 and cross-checks version, name and slug
--                  against the document, so a row whose digest does not match its bytes cannot exist.
-- * task_drafts    mutable, per-owner scratch space for imported source text. A draft is stored only when its
--                  source compiles; it keeps the author's original text (the published version keeps only the
--                  canonical form). Deleted for good, audited.
--
-- Migration 00007 (hosts, NEXT-013a) adds the host.* audit actions; this migration replaces the audit CHECK with the
-- union of every action known to 00006, those host.* actions and the task.* actions below, so the two
-- migrations may land in either order.

CREATE TABLE sakuraops.tasks (
    id         uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    slug       text        NOT NULL UNIQUE CHECK (slug ~ '^[a-z][a-z0-9_-]{0,62}$' AND slug <> 'validate'),
    source     text        NOT NULL CHECK (source IN ('builtin', 'custom')),
    created_by uuid        REFERENCES sakuraops.users (id),
    created_at timestamptz NOT NULL DEFAULT now(),
    retired_at timestamptz,
    retired_by uuid        REFERENCES sakuraops.users (id),
    CONSTRAINT tasks_creator CHECK ((source = 'builtin') = (created_by IS NULL)),
    CONSTRAINT tasks_retire_pair CHECK ((retired_at IS NULL) = (retired_by IS NULL)),
    -- The builtin namespace: a later release may add any builtin id under these prefixes without meeting a custom task.
    -- Mirrors catalog.ReservedPrefixes (a unit test keeps every embedded builtin id inside it).
    CONSTRAINT tasks_custom_not_in_builtin_namespace CHECK (source = 'builtin' OR slug !~ '^(linux|agent|sakura|builtin)-'),
    CONSTRAINT tasks_builtin_never_retired CHECK (source = 'custom' OR retired_at IS NULL)
);

CREATE TABLE sakuraops.task_versions (
    id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    task_id      uuid        NOT NULL REFERENCES sakuraops.tasks (id),
    version      integer     NOT NULL CHECK (version BETWEEN 1 AND 2147483647),
    name         text        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
    digest       text        NOT NULL UNIQUE CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
    canonical    bytea       NOT NULL CHECK (octet_length(canonical) BETWEEN 2 AND 262144),
    risk         text        NOT NULL CHECK (risk IN ('D0', 'D1', 'Z1', 'Z2')),
    capabilities text[]      NOT NULL,
    -- Sorted distinct action ids of the steps (checked against canonical by the insert trigger). Lets the
    -- catalog tell which tasks are runnable without parsing every document.
    actions      text[]      NOT NULL CHECK (cardinality(actions) BETWEEN 1 AND 32),
    published_by uuid        REFERENCES sakuraops.users (id),
    published_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT task_versions_unique_version UNIQUE (task_id, version)
);

CREATE TABLE sakuraops.task_drafts (
    id         uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id   uuid        NOT NULL REFERENCES sakuraops.users (id),
    format     text        NOT NULL CHECK (format IN ('yaml', 'json')),
    source     text        NOT NULL CHECK (octet_length(source) BETWEEN 1 AND 65536),
    revision   bigint      NOT NULL DEFAULT 1 CHECK (revision >= 1),
    -- Summary of the document at the last write (a draft is only stored when it compiled, so these are
    -- always set). Validity against the current registry and catalog is recomputed on read and on publish.
    slug       text        NOT NULL CHECK (slug ~ '^[a-z][a-z0-9_-]{0,62}$'),
    version    integer     NOT NULL CHECK (version BETWEEN 1 AND 2147483647),
    name       text        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
    digest     text        NOT NULL CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL
);
CREATE INDEX task_drafts_owner_idx ON sakuraops.task_drafts (owner_id, updated_at DESC, id);

-- tasks: only the retirement may change, once; never deleted.
-- +goose StatementBegin
CREATE FUNCTION sakuraops.tasks_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' OR TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'tasks are never deleted' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF OLD.retired_at IS NOT NULL THEN
        RAISE EXCEPTION 'a retired task cannot change' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.slug IS DISTINCT FROM OLD.slug OR NEW.source IS DISTINCT FROM OLD.source
       OR NEW.created_by IS DISTINCT FROM OLD.created_by OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'only the retirement of a task may change' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER tasks_guard BEFORE UPDATE OR DELETE ON sakuraops.tasks
    FOR EACH ROW EXECUTE FUNCTION sakuraops.tasks_guard();
CREATE TRIGGER tasks_no_truncate BEFORE TRUNCATE ON sakuraops.tasks
    FOR EACH STATEMENT EXECUTE FUNCTION sakuraops.tasks_guard();

-- task_versions: append-only, and every insert is cross-checked against its own canonical bytes.
-- +goose StatementBegin
CREATE FUNCTION sakuraops.task_versions_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    doc    jsonb;
    acts   text[];
    t      sakuraops.tasks%ROWTYPE;
    latest integer;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'a published task version is immutable' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.digest <> 'sha256:' || encode(sha256(NEW.canonical), 'hex') THEN
        RAISE EXCEPTION 'digest does not match the canonical bytes' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    doc := convert_from(NEW.canonical, 'UTF8')::jsonb;
    IF doc->>'apiVersion' IS DISTINCT FROM 'sakuraops/v1' OR doc->>'kind' IS DISTINCT FROM 'Task'
       OR (doc->'metadata'->>'version')::integer IS DISTINCT FROM NEW.version
       OR doc->'metadata'->>'name' IS DISTINCT FROM NEW.name THEN
        RAISE EXCEPTION 'canonical document does not match the row' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    SELECT array_agg(DISTINCT s->>'action' ORDER BY s->>'action') INTO acts FROM jsonb_array_elements(doc->'steps') AS s;
    IF acts IS DISTINCT FROM NEW.actions THEN
        RAISE EXCEPTION 'actions do not match the canonical document' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    SELECT * INTO t FROM sakuraops.tasks WHERE id = NEW.task_id;
    IF NOT FOUND OR doc->'metadata'->>'id' IS DISTINCT FROM t.slug THEN
        RAISE EXCEPTION 'canonical document does not belong to this task' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF (t.source = 'builtin') <> (NEW.published_by IS NULL) THEN
        RAISE EXCEPTION 'builtin versions have no publisher, custom versions have one' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF t.retired_at IS NOT NULL THEN
        RAISE EXCEPTION 'a retired task takes no new version' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    SELECT max(version) INTO latest FROM sakuraops.task_versions WHERE task_id = NEW.task_id;
    IF latest IS NOT NULL AND NEW.version <= latest THEN
        RAISE EXCEPTION 'version must be greater than every published version' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER task_versions_guard BEFORE INSERT OR UPDATE OR DELETE ON sakuraops.task_versions
    FOR EACH ROW EXECUTE FUNCTION sakuraops.task_versions_guard();
-- +goose StatementBegin
CREATE FUNCTION sakuraops.task_versions_no_truncate() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'a published task version is immutable' USING ERRCODE = 'integrity_constraint_violation';
END $$;
-- +goose StatementEnd
CREATE TRIGGER task_versions_no_truncate BEFORE TRUNCATE ON sakuraops.task_versions
    FOR EACH STATEMENT EXECUTE FUNCTION sakuraops.task_versions_no_truncate();

-- Explicit grants. No DELETE on tasks or task_versions, no UPDATE on task_versions at all.
GRANT SELECT, INSERT ON sakuraops.tasks TO sakuraops_app;
GRANT UPDATE (retired_at, retired_by) ON sakuraops.tasks TO sakuraops_app;
GRANT SELECT, INSERT ON sakuraops.task_versions TO sakuraops_app;
GRANT SELECT, INSERT, DELETE ON sakuraops.task_drafts TO sakuraops_app;
GRANT UPDATE (format, source, revision, slug, version, name, digest, updated_at) ON sakuraops.task_drafts TO sakuraops_app;

ALTER TABLE sakuraops.audit_events DROP CONSTRAINT audit_events_action_check;
ALTER TABLE sakuraops.audit_events ADD CONSTRAINT audit_events_action_check CHECK (action IN
    ('auth.login', 'auth.logout', 'auth.bootstrap', 'auth.reauth', 'auth.unlock', 'auth.break_glass',
     'user.create', 'user.disable', 'user.enable', 'role.grant', 'role.revoke', 'group.create', 'authz.denied',
     'token.create', 'token.revoke', 'settings.update', 'auth.password_change', 'user.password_reset',
     'host.create', 'host.update', 'host.env_change', 'host.retire', 'host.suspend', 'host.resume',
     'host.group_add', 'host.group_remove',
     'task.import', 'task.draft_update', 'task.draft_delete', 'task.publish', 'task.retire'));
