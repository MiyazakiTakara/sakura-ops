-- +goose Up
-- Status and update-audit observations of a host (NEXT-031, NEXT-032). Forward-only; rollback is restore from backup (docs/dev/database.md).
-- Design: docs/dev/status.md.
--
-- * host_status   the last known reading of a succeeded `linux.status`@1 command (running services, package manager and installed package
--                 count, reboot state). One row per host, written by the gateway in the SAME transaction that finishes the command (as
--                 host_resources, 00031). `status` is ok|partial; a value that could not be read is NULL and its *_state says
--                 `unsupported` or `unknown` (never a made-up 0).
-- * host_updates  the last known reading of a succeeded `linux.updates.status`@1 command (cache-only update audit: counts and cache age).
--                 `updates_state` is ok|unknown; counts are NULL unless `ok`.
-- * grants        hub (sakuraops_app): SELECT. gateway: SELECT, INSERT and UPDATE of the columns below. Nobody deletes.
--
-- No role is created here. UPGRADE: apply this migration; a running hub or gateway of the previous version neither reads nor writes the tables.

CREATE TABLE sakuraops.host_status (
    host_id                  uuid        PRIMARY KEY REFERENCES sakuraops.hosts (id),
    command_id               uuid        NOT NULL UNIQUE REFERENCES sakuraops.commands (command_id),
    status                   text        NOT NULL CHECK (status IN ('ok', 'partial')),
    error_code               text        CHECK (error_code ~ '^[a-z][a-z0-9_]{0,63}$'),
    services_state           text        NOT NULL CHECK (services_state IN ('ok', 'unsupported', 'unknown')),
    services_running_count   integer     CHECK (services_running_count BETWEEN 0 AND 100000),
    pkg_manager              text        NOT NULL CHECK (pkg_manager IN ('dpkg', 'rpm', 'none')),
    packages_state           text        NOT NULL CHECK (packages_state IN ('ok', 'unsupported', 'unknown')),
    packages_installed_count integer     CHECK (packages_installed_count BETWEEN 0 AND 1000000),
    reboot_state             text        NOT NULL CHECK (reboot_state IN ('required', 'not_required', 'unknown')),
    observed_at              timestamptz NOT NULL,
    received_at              timestamptz NOT NULL,
    CONSTRAINT host_status_services_value CHECK ((services_state = 'ok') = (services_running_count IS NOT NULL)),
    CONSTRAINT host_status_packages_value CHECK ((packages_state = 'ok') = (packages_installed_count IS NOT NULL)),
    CONSTRAINT host_status_shape CHECK (
        (status = 'ok' AND error_code IS NULL AND services_state = 'ok' AND packages_state = 'ok' AND reboot_state <> 'unknown')
        OR (status = 'partial' AND error_code IS NOT NULL))
);

CREATE TABLE sakuraops.host_updates (
    host_id           uuid        PRIMARY KEY REFERENCES sakuraops.hosts (id),
    command_id        uuid        NOT NULL UNIQUE REFERENCES sakuraops.commands (command_id),
    status            text        NOT NULL CHECK (status IN ('ok', 'partial')),
    error_code        text        CHECK (error_code ~ '^[a-z][a-z0-9_]{0,63}$'),
    updates_source    text        NOT NULL CHECK (updates_source IN ('apt', 'dnf', 'none')),
    updates_state     text        NOT NULL CHECK (updates_state IN ('ok', 'unknown')),
    upgradable_count  integer     CHECK (upgradable_count BETWEEN 0 AND 1000000),
    security_count    integer     CHECK (security_count BETWEEN 0 AND 1000000),
    cache_age_seconds bigint      CHECK (cache_age_seconds BETWEEN 0 AND 315360000),
    observed_at       timestamptz NOT NULL,
    received_at       timestamptz NOT NULL,
    CONSTRAINT host_updates_counts_together CHECK ((upgradable_count IS NULL) = (security_count IS NULL)),
    CONSTRAINT host_updates_counts_value CHECK ((updates_state = 'ok') = (upgradable_count IS NOT NULL)),
    CONSTRAINT host_updates_security_le_all CHECK (security_count IS NULL OR security_count <= upgradable_count),
    CONSTRAINT host_updates_shape CHECK (
        (status = 'ok' AND error_code IS NULL AND updates_state = 'ok')
        OR (status = 'partial' AND error_code IS NOT NULL AND updates_state = 'unknown'))
);

-- +goose StatementBegin
CREATE FUNCTION sakuraops.host_observation_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    c record;
    want text := TG_ARGV[0];
BEGIN
    IF TG_OP = 'UPDATE' AND (NEW.host_id IS DISTINCT FROM OLD.host_id OR NEW.received_at < OLD.received_at) THEN
        RAISE EXCEPTION 'host observations only move forward in hub time and never change host' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    -- The action is read from the signed envelope (as host_resources_guard, 00031).
    SELECT host_id, status, convert_from(envelope, 'UTF8')::jsonb->>'action_id' AS action_id,
           convert_from(envelope, 'UTF8')::jsonb->>'action_version' AS action_version
      INTO c FROM sakuraops.commands WHERE command_id = NEW.command_id;
    IF NOT FOUND OR c.host_id <> NEW.host_id OR c.status <> 'succeeded' OR c.action_id IS DISTINCT FROM want OR c.action_version IS DISTINCT FROM '1' THEN
        RAISE EXCEPTION 'host observation comes from a succeeded %@1 command of the same host', want USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER host_status_guard BEFORE INSERT OR UPDATE ON sakuraops.host_status FOR EACH ROW EXECUTE FUNCTION sakuraops.host_observation_guard('linux.status');
CREATE TRIGGER host_updates_guard BEFORE INSERT OR UPDATE ON sakuraops.host_updates FOR EACH ROW EXECUTE FUNCTION sakuraops.host_observation_guard('linux.updates.status');
REVOKE ALL ON FUNCTION sakuraops.host_observation_guard() FROM PUBLIC;

GRANT SELECT ON sakuraops.host_status, sakuraops.host_updates TO sakuraops_app;
GRANT SELECT, INSERT ON sakuraops.host_status, sakuraops.host_updates TO sakuraops_gateway;
GRANT UPDATE (command_id, status, error_code, services_state, services_running_count, pkg_manager, packages_state, packages_installed_count,
              reboot_state, observed_at, received_at) ON sakuraops.host_status TO sakuraops_gateway;
GRANT UPDATE (command_id, status, error_code, updates_source, updates_state, upgradable_count, security_count, cache_age_seconds,
              observed_at, received_at) ON sakuraops.host_updates TO sakuraops_gateway;
