-- +goose Up
-- Profiles, immutable ProfileVersions and the pinned profile of a host (NEXT-013c). Forward-only; rollback is
-- restore from backup (docs/dev/database.md). Design: docs/21-profiles.md, docs/dev/profiles.md.
--
-- * profiles          one row per slug. source builtin|custom. Builtin rows are created by the hub at startup
--                     (created_by NULL). MVP has only the builtin "linux-basic": there is no authoring API, so the
--                     application never inserts a custom profile (the column exists so the later authoring stage
--                     needs no table change). Only retired_at/retired_by may change, once, never for a builtin.
-- * profile_versions  PUBLISHED versions only (there is no draft table: authoring is post-MVP). Append-only: a
--                     trigger refuses UPDATE, DELETE and TRUNCATE for every role and the application role holds no
--                     such grant. canonical is the exact RFC 8785 byte string the digest is computed over (bytea,
--                     never jsonb); the insert trigger recomputes sha256 and cross-checks version, name and slug,
--                     the typed defaults, the restrictive policy and every pinned task reference (slug, version
--                     and digest must name an existing published task version of risk D0). task_versions is
--                     append-only too, so a verified reference can never dangle.
-- * hosts.profile_version_id  the explicit, pinned profile version of a host. Publishing a newer profile version
--                     never moves a host; only an audited assignment (which bumps policy_rev) does. NULL means "no
--                     profile": hosts created before the builtin profile was loaded (the builtin sync runs after
--                     the migration), until an administrator assigns one.
--
-- The audit CHECK is the union of every action known to 00008 and host.profile_assign. (profile.publish and
-- profile.retire arrive with custom profile authoring; they are not accepted before there is a code path.)

CREATE TABLE sakuraops.profiles (
    id         uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    slug       text        NOT NULL UNIQUE CHECK (slug ~ '^[a-z][a-z0-9_-]{0,62}$'),
    source     text        NOT NULL CHECK (source IN ('builtin', 'custom')),
    created_by uuid        REFERENCES sakuraops.users (id),
    created_at timestamptz NOT NULL DEFAULT now(),
    retired_at timestamptz,
    retired_by uuid        REFERENCES sakuraops.users (id),
    CONSTRAINT profiles_creator CHECK ((source = 'builtin') = (created_by IS NULL)),
    CONSTRAINT profiles_retire_pair CHECK ((retired_at IS NULL) = (retired_by IS NULL)),
    -- The builtin namespace; mirrors profiles.ReservedPrefixes (a unit test keeps every embedded builtin inside it).
    CONSTRAINT profiles_custom_not_in_builtin_namespace CHECK (source = 'builtin' OR slug !~ '^(linux|sakura|builtin)-'),
    CONSTRAINT profiles_builtin_never_retired CHECK (source = 'custom' OR retired_at IS NULL)
);

CREATE TABLE sakuraops.profile_versions (
    id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    profile_id   uuid        NOT NULL REFERENCES sakuraops.profiles (id),
    version      integer     NOT NULL CHECK (version BETWEEN 1 AND 2147483647),
    name         text        NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
    digest       text        NOT NULL UNIQUE CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
    canonical    bytea       NOT NULL CHECK (octet_length(canonical) BETWEEN 2 AND 65536),
    published_by uuid        REFERENCES sakuraops.users (id),
    published_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT profile_versions_unique_version UNIQUE (profile_id, version)
);

-- profiles: only the retirement may change, once; never deleted.
-- +goose StatementBegin
CREATE FUNCTION sakuraops.profiles_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' OR TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'profiles are never deleted' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF OLD.retired_at IS NOT NULL THEN
        RAISE EXCEPTION 'a retired profile cannot change' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.slug IS DISTINCT FROM OLD.slug OR NEW.source IS DISTINCT FROM OLD.source
       OR NEW.created_by IS DISTINCT FROM OLD.created_by OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'only the retirement of a profile may change' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER profiles_guard BEFORE UPDATE OR DELETE ON sakuraops.profiles
    FOR EACH ROW EXECUTE FUNCTION sakuraops.profiles_guard();
CREATE TRIGGER profiles_no_truncate BEFORE TRUNCATE ON sakuraops.profiles
    FOR EACH STATEMENT EXECUTE FUNCTION sakuraops.profiles_guard();

-- profile_versions: append-only, and every insert is cross-checked against its own canonical bytes.
-- +goose StatementBegin
CREATE FUNCTION sakuraops.profile_versions_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    doc      jsonb;
    p        sakuraops.profiles%ROWTYPE;
    latest   integer;
    k        text;
    val      jsonb;
    n        integer;
    ref      jsonb;
    tv       record;
    seen     text[] := '{}';
    warn_pct integer;
    crit_pct integer;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'a published profile version is immutable' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.digest <> 'sha256:' || encode(sha256(NEW.canonical), 'hex') THEN
        RAISE EXCEPTION 'digest does not match the canonical bytes' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    doc := convert_from(NEW.canonical, 'UTF8')::jsonb;
    IF jsonb_typeof(doc) <> 'object' OR doc->>'apiVersion' IS DISTINCT FROM 'sakuraops/v1' OR doc->>'kind' IS DISTINCT FROM 'Profile'
       OR jsonb_typeof(doc->'metadata'->'version') IS DISTINCT FROM 'number'
       OR (doc->'metadata'->>'version')::integer IS DISTINCT FROM NEW.version
       OR doc->'metadata'->>'name' IS DISTINCT FROM NEW.name THEN
        RAISE EXCEPTION 'canonical document does not match the row' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    SELECT * INTO p FROM sakuraops.profiles WHERE id = NEW.profile_id;
    IF NOT FOUND OR doc->'metadata'->>'id' IS DISTINCT FROM p.slug THEN
        RAISE EXCEPTION 'canonical document does not belong to this profile' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF (p.source = 'builtin') <> (NEW.published_by IS NULL) THEN
        RAISE EXCEPTION 'builtin versions have no publisher, custom versions have one' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF p.retired_at IS NOT NULL THEN
        RAISE EXCEPTION 'a retired profile takes no new version' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    SELECT max(version) INTO latest FROM sakuraops.profile_versions WHERE profile_id = NEW.profile_id;
    IF latest IS NOT NULL AND NEW.version <= latest THEN
        RAISE EXCEPTION 'version must be greater than every published version' USING ERRCODE = 'integrity_constraint_violation';
    END IF;

    -- Restrictive policy: only D0 in the MVP.
    IF doc->'policy'->>'max_risk' IS DISTINCT FROM 'D0' THEN
        RAISE EXCEPTION 'policy.max_risk must be D0' USING ERRCODE = 'integrity_constraint_violation';
    END IF;

    -- Typed non-secret defaults: closed key set, integer ranges, warn below crit (both or neither).
    IF doc ? 'defaults' THEN
        IF jsonb_typeof(doc->'defaults') <> 'object' THEN
            RAISE EXCEPTION 'defaults must be an object' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        FOR k, val IN SELECT * FROM jsonb_each(doc->'defaults') LOOP
            IF jsonb_typeof(val) <> 'number' OR val::text !~ '^[0-9]{1,9}$' THEN
                RAISE EXCEPTION 'default % must be an integer', k USING ERRCODE = 'integrity_constraint_violation';
            END IF;
            n := (val::text)::integer;
            IF NOT (   (k = 'disk_warn_percent' AND n BETWEEN 50 AND 99)
                    OR (k = 'disk_crit_percent' AND n BETWEEN 51 AND 100)
                    OR (k = 'load_warn_per_cpu' AND n BETWEEN 1 AND 64)
                    OR (k = 'observation_ttl_minutes' AND n BETWEEN 5 AND 1440)) THEN
                RAISE EXCEPTION 'default % is unknown or out of range', k USING ERRCODE = 'integrity_constraint_violation';
            END IF;
        END LOOP;
        warn_pct := (doc->'defaults'->>'disk_warn_percent')::integer;
        crit_pct := (doc->'defaults'->>'disk_crit_percent')::integer;
        IF (warn_pct IS NULL) <> (crit_pct IS NULL) OR warn_pct >= crit_pct THEN
            RAISE EXCEPTION 'disk_warn_percent and disk_crit_percent are set together and warn is below crit' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
    END IF;

    -- Pinned task references: an existing published task version, the same digest, risk D0, no duplicates;
    -- a builtin profile pins builtin tasks only.
    IF jsonb_typeof(doc->'tasks') IS DISTINCT FROM 'array' OR jsonb_array_length(doc->'tasks') NOT BETWEEN 1 AND 32 THEN
        RAISE EXCEPTION 'tasks must list 1 to 32 pinned task versions' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    FOR ref IN SELECT * FROM jsonb_array_elements(doc->'tasks') LOOP
        IF jsonb_typeof(ref) <> 'object' OR jsonb_typeof(ref->'version') IS DISTINCT FROM 'number' OR ref->>'version' !~ '^[0-9]{1,9}$' THEN
            RAISE EXCEPTION 'malformed task reference' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        SELECT t.source AS source, v.digest AS digest, v.risk AS risk INTO tv
          FROM sakuraops.tasks t JOIN sakuraops.task_versions v ON v.task_id = t.id
         WHERE t.slug = ref->>'id' AND v.version = (ref->>'version')::integer;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'task reference % does not name a published task version', ref->>'id' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        IF tv.digest IS DISTINCT FROM ref->>'digest' THEN
            RAISE EXCEPTION 'task reference % has a digest that does not match the published version', ref->>'id' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        IF tv.risk <> 'D0' THEN
            RAISE EXCEPTION 'task reference % exceeds the policy risk', ref->>'id' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        IF p.source = 'builtin' AND tv.source <> 'builtin' THEN
            RAISE EXCEPTION 'a builtin profile pins builtin tasks only' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        IF (ref->>'id') = ANY (seen) THEN
            RAISE EXCEPTION 'duplicate task reference %', ref->>'id' USING ERRCODE = 'integrity_constraint_violation';
        END IF;
        seen := seen || (ref->>'id');
    END LOOP;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER profile_versions_guard BEFORE INSERT OR UPDATE OR DELETE ON sakuraops.profile_versions
    FOR EACH ROW EXECUTE FUNCTION sakuraops.profile_versions_guard();
-- +goose StatementBegin
CREATE FUNCTION sakuraops.profile_versions_no_truncate() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'a published profile version is immutable' USING ERRCODE = 'integrity_constraint_violation';
END $$;
-- +goose StatementEnd
CREATE TRIGGER profile_versions_no_truncate BEFORE TRUNCATE ON sakuraops.profile_versions
    FOR EACH STATEMENT EXECUTE FUNCTION sakuraops.profile_versions_no_truncate();

-- The pinned profile of a host. NULL = no profile.
ALTER TABLE sakuraops.hosts ADD COLUMN profile_version_id uuid REFERENCES sakuraops.profile_versions (id);
CREATE INDEX hosts_profile_version_idx ON sakuraops.hosts (profile_version_id) WHERE profile_version_id IS NOT NULL;

-- hosts_guard (00007) additionally refuses to point a host at a version of a retired profile. The
-- retired-host and state-transition rules are unchanged.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION sakuraops.hosts_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.state = 'retired' THEN
        RAISE EXCEPTION 'host is retired' USING ERRCODE = '23514', CONSTRAINT = 'hosts_retired_immutable';
    END IF;
    IF NEW.state <> OLD.state AND NOT (
           (OLD.state = 'pending'   AND NEW.state IN ('active', 'suspended', 'retired'))
        OR (OLD.state = 'active'    AND NEW.state IN ('suspended', 'retired'))
        OR (OLD.state = 'suspended' AND (NEW.state = 'retired' OR NEW.state = OLD.suspended_from))
    ) THEN
        RAISE EXCEPTION 'illegal host state transition' USING ERRCODE = '23514', CONSTRAINT = 'hosts_state_transition';
    END IF;
    IF NEW.metadata_rev < OLD.metadata_rev OR NEW.policy_rev < OLD.policy_rev THEN
        RAISE EXCEPTION 'revisions only grow' USING ERRCODE = '23514', CONSTRAINT = 'hosts_revision_monotonic';
    END IF;
    IF NEW.profile_version_id IS NOT NULL AND NEW.profile_version_id IS DISTINCT FROM OLD.profile_version_id AND EXISTS (
           SELECT 1 FROM sakuraops.profile_versions v JOIN sakuraops.profiles p ON p.id = v.profile_id
            WHERE v.id = NEW.profile_version_id AND p.retired_at IS NOT NULL) THEN
        RAISE EXCEPTION 'profile is retired' USING ERRCODE = '23514', CONSTRAINT = 'hosts_profile_retired';
    END IF;
    IF NEW.profile_version_id IS DISTINCT FROM OLD.profile_version_id AND NEW.policy_rev <= OLD.policy_rev THEN
        RAISE EXCEPTION 'a profile change bumps policy_rev' USING ERRCODE = '23514', CONSTRAINT = 'hosts_profile_needs_policy_rev';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd

-- Explicit grants. No DELETE on profiles or profile_versions, no UPDATE on profile_versions at all.
GRANT SELECT, INSERT ON sakuraops.profiles TO sakuraops_app;
GRANT UPDATE (retired_at, retired_by) ON sakuraops.profiles TO sakuraops_app;
GRANT SELECT, INSERT ON sakuraops.profile_versions TO sakuraops_app;
GRANT UPDATE (profile_version_id) ON sakuraops.hosts TO sakuraops_app;

ALTER TABLE sakuraops.audit_events DROP CONSTRAINT audit_events_action_check;
ALTER TABLE sakuraops.audit_events ADD CONSTRAINT audit_events_action_check CHECK (action IN
    ('auth.login', 'auth.logout', 'auth.bootstrap', 'auth.reauth', 'auth.unlock', 'auth.break_glass',
     'user.create', 'user.disable', 'user.enable', 'role.grant', 'role.revoke', 'group.create', 'authz.denied',
     'token.create', 'token.revoke', 'settings.update', 'auth.password_change', 'user.password_reset',
     'host.create', 'host.update', 'host.env_change', 'host.retire', 'host.suspend', 'host.resume',
     'host.group_add', 'host.group_remove', 'host.profile_assign',
     'task.import', 'task.draft_update', 'task.draft_delete', 'task.publish', 'task.retire'));
