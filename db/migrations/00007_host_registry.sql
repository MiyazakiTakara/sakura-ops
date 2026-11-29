-- +goose Up
-- Host registry (NEXT-013a). Forward-only; rollback is restore from backup (docs/dev/database.md).
-- Design: docs/22-data-model.md, docs/21-profiles.md, docs/15-permissions.md.
--
-- * hosts: a registered machine. 'pending' means registered with no agent yet; 'active' becomes
--   reachable only through enrollment (a later gate), so no API sets it. 'retired' is terminal.
-- * host_group_members: membership of a host in host groups (the unit of RBAC scope).
-- * host_tags: normalised free labels, never a scope.
-- AgentIdentity/certificate tables arrive with enrollment (docs/22): a host row alone carries no
-- identity and grants no access.
-- Nothing here is ever deleted through the application role: retire, not delete.

CREATE TABLE sakuraops.hosts (
    id             uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    -- ASCII display name, 1-63 chars; alias_norm is its lower-case form and is unique for all
    -- time (a retired host keeps its alias so an identity is never reused).
    alias          text        NOT NULL CHECK (alias ~ '^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$'),
    alias_norm     text        NOT NULL UNIQUE,
    description    text        NOT NULL DEFAULT '' CHECK (char_length(description) <= 500
                               AND description !~ '[\x01-\x1f\x7f-\x9f]'),
    env            text        NOT NULL CHECK (env IN ('lab', 'prod')),
    state          text        NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'active', 'suspended', 'retired')),
    -- Why the host is suspended or retired (a fixed vocabulary, never free text), and the state
    -- a suspended host returns to.
    state_reason   text        CHECK (state_reason IN ('maintenance', 'investigation', 'decommissioned', 'replaced', 'registered_in_error', 'other')),
    suspended_from text        CHECK (suspended_from IN ('pending', 'active')),
    -- metadata_rev: alias, description, tags. policy_rev: environment, lifecycle state, group
    -- membership (everything a plan or a grant depends on; docs/21).
    metadata_rev   bigint      NOT NULL DEFAULT 1 CHECK (metadata_rev >= 1),
    policy_rev     bigint      NOT NULL DEFAULT 1 CHECK (policy_rev >= 1),
    created_at     timestamptz NOT NULL DEFAULT now(),
    created_by     uuid        REFERENCES sakuraops.users (id),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    retired_at     timestamptz,
    retired_by     uuid        REFERENCES sakuraops.users (id),
    CONSTRAINT hosts_alias_norm_matches CHECK (alias_norm = lower(alias)),
    CONSTRAINT hosts_retired_pair CHECK ((state = 'retired') = (retired_at IS NOT NULL)),
    CONSTRAINT hosts_retired_by_needs_at CHECK (retired_by IS NULL OR retired_at IS NOT NULL),
    CONSTRAINT hosts_suspended_fields CHECK ((state = 'suspended') = (suspended_from IS NOT NULL)),
    CONSTRAINT hosts_reason_matches_state CHECK ((state IN ('suspended', 'retired')) = (state_reason IS NOT NULL))
);

CREATE INDEX hosts_alias_idx ON sakuraops.hosts (alias_norm, id);
CREATE INDEX hosts_state_idx ON sakuraops.hosts (state, alias_norm, id);

-- Lifecycle guard in the database as well as in the service: a retired host is immutable (no
-- resurrection, no edit, no policy bump) and only legal state transitions are accepted.
-- +goose StatementBegin
CREATE FUNCTION sakuraops.hosts_guard() RETURNS trigger LANGUAGE plpgsql AS $$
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
    RETURN NEW;
END $$;
-- +goose StatementEnd

CREATE TRIGGER hosts_guard BEFORE UPDATE ON sakuraops.hosts
    FOR EACH ROW EXECUTE FUNCTION sakuraops.hosts_guard();

-- Membership. Changing it bumps host_groups.revision and hosts.policy_rev in the same transaction
-- (done by the service, which also audits it).
CREATE TABLE sakuraops.host_group_members (
    host_id  uuid        NOT NULL REFERENCES sakuraops.hosts (id),
    group_id uuid        NOT NULL REFERENCES sakuraops.host_groups (id),
    added_at timestamptz NOT NULL DEFAULT now(),
    added_by uuid        REFERENCES sakuraops.users (id),
    PRIMARY KEY (host_id, group_id)
);
CREATE INDEX host_group_members_group_idx ON sakuraops.host_group_members (group_id, host_id);

CREATE TABLE sakuraops.host_tags (
    host_id uuid NOT NULL REFERENCES sakuraops.hosts (id),
    tag     text NOT NULL CHECK (tag ~ '^[a-z0-9][a-z0-9_.-]{0,31}$'),
    PRIMARY KEY (host_id, tag)
);
CREATE INDEX host_tags_tag_idx ON sakuraops.host_tags (tag, host_id);

-- Audit: the host actions. The host id travels in the typed details object.
ALTER TABLE sakuraops.audit_events DROP CONSTRAINT audit_events_action_check;
ALTER TABLE sakuraops.audit_events ADD CONSTRAINT audit_events_action_check CHECK (action IN
    ('auth.login', 'auth.logout', 'auth.bootstrap', 'auth.reauth', 'auth.unlock', 'auth.break_glass',
     'user.create', 'user.disable', 'user.enable', 'role.grant', 'role.revoke', 'group.create', 'authz.denied',
     'token.create', 'token.revoke', 'settings.update', 'auth.password_change', 'user.password_reset',
     'host.create', 'host.update', 'host.env_change', 'host.retire', 'host.suspend', 'host.resume',
     'host.group_add', 'host.group_remove'));

-- Explicit grants. No DELETE on hosts and no rewriting of created_* columns. Membership rows and
-- tags are labels, not history (the audit trail records every change), so the runtime role may
-- delete those two only.
GRANT SELECT, INSERT ON sakuraops.hosts TO sakuraops_app;
GRANT UPDATE (alias, alias_norm, description, env, state, state_reason, suspended_from,
              metadata_rev, policy_rev, updated_at, retired_at, retired_by) ON sakuraops.hosts TO sakuraops_app;
GRANT SELECT, INSERT, DELETE ON sakuraops.host_group_members TO sakuraops_app;
GRANT SELECT, INSERT, DELETE ON sakuraops.host_tags TO sakuraops_app;
