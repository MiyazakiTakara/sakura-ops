-- +goose Up
-- RBAC and host-group scope (NEXT-008). Forward-only; rollback is restore from backup
-- (docs/dev/database.md). Design: docs/15-permissions.md, docs/22-data-model.md, docs/dev/auth.md.
--
-- The permission vocabulary and the permission set of each role live in code
-- (internal/authz) and are the single source of truth; the database mirrors only the
-- fixed role names. Grants are never deleted, they are revoked (docs/22: retire, not cascade).

CREATE TABLE sakuraops.roles (
    name        text PRIMARY KEY CHECK (name IN ('viewer', 'operator', 'approver', 'admin', 'remote_access')),
    description text NOT NULL
);

INSERT INTO sakuraops.roles (name, description) VALUES
    ('viewer', 'Read hosts and runs in scope'),
    ('operator', 'Plan and run diagnostics (D0), cancel own runs'),
    ('approver', 'Approve changes in scope; does not plan'),
    ('admin', 'Administer users, roles, groups, policy; no automatic root or SSH access'),
    ('remote_access', 'Open an SSH session to a specific host; needs a separate read grant');

-- Host groups: the unit of scope. Hosts join them with the hosts registry (NEXT-013).
-- revision is bumped by every membership or policy change of the group.
CREATE TABLE sakuraops.host_groups (
    id         uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    name       text        NOT NULL CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'),
    name_norm  text        NOT NULL UNIQUE,
    revision   bigint      NOT NULL DEFAULT 1 CHECK (revision >= 1),
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by uuid        REFERENCES sakuraops.users (id),
    CONSTRAINT host_groups_name_norm_matches CHECK (name_norm = lower(name))
);

-- A user may hold several grants. group_id NULL is the explicit global scope.
-- An effect of 'deny' wins over any allow in the policy engine; denying the admin role
-- is refused so that a deny cannot be used to lock every administrator out.
CREATE TABLE sakuraops.user_role_grants (
    id         uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    uuid        NOT NULL REFERENCES sakuraops.users (id),
    role       text        NOT NULL REFERENCES sakuraops.roles (name),
    effect     text        NOT NULL DEFAULT 'allow' CHECK (effect IN ('allow', 'deny')),
    group_id   uuid        REFERENCES sakuraops.host_groups (id),
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by uuid        REFERENCES sakuraops.users (id),
    revoked_at timestamptz,
    revoked_by uuid        REFERENCES sakuraops.users (id),
    CONSTRAINT grants_no_admin_deny CHECK (effect = 'allow' OR role <> 'admin'),
    CONSTRAINT grants_revoke_pair CHECK (revoked_by IS NULL OR revoked_at IS NOT NULL)
);

CREATE UNIQUE INDEX user_role_grants_active_uniq
    ON sakuraops.user_role_grants (user_id, role, effect, COALESCE(group_id, '00000000-0000-0000-0000-000000000000'::uuid))
    WHERE revoked_at IS NULL;
CREATE INDEX user_role_grants_user_idx ON sakuraops.user_role_grants (user_id) WHERE revoked_at IS NULL;
CREATE INDEX user_role_grants_group_idx ON sakuraops.user_role_grants (group_id) WHERE revoked_at IS NULL;

-- Every is_admin row (the NEXT-007 placeholder) becomes a global admin grant, then the column goes.
INSERT INTO sakuraops.user_role_grants (user_id, role, effect, group_id)
SELECT id, 'admin', 'allow', NULL FROM sakuraops.users WHERE is_admin;
ALTER TABLE sakuraops.users DROP COLUMN is_admin;

-- A recent password confirmation (POST /api/v1/auth/reauth) is recorded on the session.
ALTER TABLE sakuraops.sessions ADD COLUMN reauth_at timestamptz;

-- Audit: more actions plus the target user and a small sanitised detail object
-- (role, scope, effect; never a secret).
ALTER TABLE sakuraops.audit_events DROP CONSTRAINT audit_events_action_check;
ALTER TABLE sakuraops.audit_events ADD CONSTRAINT audit_events_action_check CHECK (action IN
    ('auth.login', 'auth.logout', 'auth.bootstrap', 'auth.reauth', 'auth.unlock', 'auth.break_glass',
     'user.create', 'user.disable', 'user.enable', 'role.grant', 'role.revoke', 'group.create', 'authz.denied'));
ALTER TABLE sakuraops.audit_events ADD COLUMN target_user_id uuid REFERENCES sakuraops.users (id);
ALTER TABLE sakuraops.audit_events ADD COLUMN details jsonb NOT NULL DEFAULT '{}'::jsonb
    CHECK (jsonb_typeof(details) = 'object' AND octet_length(details::text) <= 1024);
CREATE INDEX audit_events_target_idx ON sakuraops.audit_events (target_user_id, seq DESC) WHERE target_user_id IS NOT NULL;

-- Explicit grants. The runtime role may change only what user management needs:
-- no DELETE anywhere here, no rename of users or groups, no rewriting of grants except revoking.
GRANT SELECT ON sakuraops.roles TO sakuraops_app;
GRANT SELECT, INSERT ON sakuraops.host_groups TO sakuraops_app;
GRANT UPDATE (revision) ON sakuraops.host_groups TO sakuraops_app;
GRANT SELECT, INSERT ON sakuraops.user_role_grants TO sakuraops_app;
GRANT UPDATE (revoked_at, revoked_by) ON sakuraops.user_role_grants TO sakuraops_app;
GRANT UPDATE (disabled, password_hash, password_changed_at, revision, updated_at) ON sakuraops.users TO sakuraops_app;
