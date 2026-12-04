-- +goose Up
-- Resource observations of a host (NEXT-030). Forward-only; rollback is restore from backup (docs/dev/database.md).
-- Design: docs/dev/resources.md.
--
-- * host_resources  the last known resource reading of a host: one row per host, written by the gateway in the SAME transaction that
--                   finishes a `linux.resources` command as succeeded (as host_facts, 00019). Unlike host_facts it also keeps a PARTIAL
--                   reading: `status` says `ok` (every value read) or `partial` (the agent could not read some values; those columns are
--                   NULL and `error_code` is the first reason, never a guess). A CHECK makes `ok` impossible with a missing value.
--                   `observed_at` is the agent's clock (shown, never used for ordering or freshness); `received_at` is the hub's clock,
--                   and freshness is judged on it against the host's effective observation_ttl_minutes (a read-time decision, so a
--                   profile change applies at once).
-- * grants          hub (sakuraops_app): SELECT. gateway: SELECT, INSERT and UPDATE of the columns below. Nobody deletes.
--
-- No role is created here. UPGRADE: apply this migration; a running hub or gateway of the previous version keeps working (it neither
-- reads nor writes the new table).

CREATE TABLE sakuraops.host_resources (
    host_id                uuid        PRIMARY KEY REFERENCES sakuraops.hosts (id),
    command_id             uuid        NOT NULL UNIQUE REFERENCES sakuraops.commands (command_id),
    status                 text        NOT NULL CHECK (status IN ('ok', 'partial')),
    error_code             text        CHECK (error_code ~ '^[a-z][a-z0-9_]{0,63}$'),
    mem_total_bytes        bigint      CHECK (mem_total_bytes BETWEEN 1 AND 9007199254740991),
    mem_available_bytes    bigint      CHECK (mem_available_bytes BETWEEN 0 AND 9007199254740991),
    swap_total_bytes       bigint      CHECK (swap_total_bytes BETWEEN 0 AND 9007199254740991),
    swap_used_bytes        bigint      CHECK (swap_used_bytes BETWEEN 0 AND 9007199254740991),
    load1_milli            bigint      CHECK (load1_milli BETWEEN 0 AND 10000000),
    load5_milli            bigint      CHECK (load5_milli BETWEEN 0 AND 10000000),
    load15_milli           bigint      CHECK (load15_milli BETWEEN 0 AND 10000000),
    cpu_count              integer     CHECK (cpu_count BETWEEN 1 AND 65536),
    cpu_model              text        CHECK (cpu_model ~ '^[ -~]{1,128}$'),
    uptime_seconds         bigint      CHECK (uptime_seconds BETWEEN 0 AND 3153600000),
    disk_max_used_percent  smallint    CHECK (disk_max_used_percent BETWEEN 0 AND 100),
    disk_max_used_mount    text        CHECK (char_length(disk_max_used_mount) BETWEEN 1 AND 256 AND disk_max_used_mount LIKE '/%'
                                                AND disk_max_used_mount !~ '[[:cntrl:]]'),
    disk_mounts_count      integer     CHECK (disk_mounts_count BETWEEN 1 AND 64),
    inode_max_used_percent smallint    CHECK (inode_max_used_percent BETWEEN 0 AND 100),
    observed_at            timestamptz NOT NULL,
    received_at            timestamptz NOT NULL,
    CONSTRAINT host_resources_used_le_total CHECK (mem_available_bytes IS NULL OR mem_total_bytes IS NULL OR mem_available_bytes <= mem_total_bytes),
    CONSTRAINT host_resources_swap_le_total CHECK (swap_used_bytes IS NULL OR swap_total_bytes IS NULL OR swap_used_bytes <= swap_total_bytes),
    -- A disk reading is all-or-nothing (percent, mount and count together); inodes may be unknown on their own (inodes_unsupported).
    CONSTRAINT host_resources_disk_together CHECK ((disk_max_used_percent IS NULL) = (disk_max_used_mount IS NULL)
                                                   AND (disk_max_used_percent IS NULL) = (disk_mounts_count IS NULL)),
    CONSTRAINT host_resources_inode_needs_disk CHECK (inode_max_used_percent IS NULL OR disk_max_used_percent IS NOT NULL),
    CONSTRAINT host_resources_swap_together CHECK ((swap_total_bytes IS NULL) = (swap_used_bytes IS NULL)),
    CONSTRAINT host_resources_load_together CHECK ((load1_milli IS NULL) = (load5_milli IS NULL) AND (load1_milli IS NULL) = (load15_milli IS NULL)),
    -- `ok` has a value for everything and no error; `partial` names its first reason.
    CONSTRAINT host_resources_status_shape CHECK (
        (status = 'ok' AND error_code IS NULL AND mem_total_bytes IS NOT NULL AND mem_available_bytes IS NOT NULL AND swap_total_bytes IS NOT NULL
            AND load1_milli IS NOT NULL AND cpu_count IS NOT NULL AND cpu_model IS NOT NULL AND uptime_seconds IS NOT NULL
            AND disk_max_used_percent IS NOT NULL AND inode_max_used_percent IS NOT NULL)
        OR (status = 'partial' AND error_code IS NOT NULL))
);

-- +goose StatementBegin
CREATE FUNCTION sakuraops.host_resources_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    c record;
BEGIN
    IF TG_OP = 'UPDATE' AND (NEW.host_id IS DISTINCT FROM OLD.host_id OR NEW.received_at < OLD.received_at) THEN
        RAISE EXCEPTION 'host resources only move forward in hub time and never change host' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    -- The action is read from the signed envelope (the signer's output, checked by the commands triggers): a succeeded command of ANOTHER
    -- action of the same host cannot be the source of an observation.
    SELECT host_id, status, convert_from(envelope, 'UTF8')::jsonb->>'action_id' AS action_id,
           convert_from(envelope, 'UTF8')::jsonb->>'action_version' AS action_version
      INTO c FROM sakuraops.commands WHERE command_id = NEW.command_id;
    IF NOT FOUND OR c.host_id <> NEW.host_id OR c.status <> 'succeeded' OR c.action_id IS DISTINCT FROM 'linux.resources'
       OR c.action_version IS DISTINCT FROM '1' THEN
        RAISE EXCEPTION 'host resources come from a succeeded linux.resources@1 command of the same host' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER host_resources_guard BEFORE INSERT OR UPDATE ON sakuraops.host_resources FOR EACH ROW EXECUTE FUNCTION sakuraops.host_resources_guard();
REVOKE ALL ON FUNCTION sakuraops.host_resources_guard() FROM PUBLIC;

GRANT SELECT ON sakuraops.host_resources TO sakuraops_app;
GRANT SELECT, INSERT ON sakuraops.host_resources TO sakuraops_gateway;
GRANT UPDATE (command_id, status, error_code, mem_total_bytes, mem_available_bytes, swap_total_bytes, swap_used_bytes, load1_milli, load5_milli,
              load15_milli, cpu_count, cpu_model, uptime_seconds, disk_max_used_percent, disk_max_used_mount, disk_mounts_count,
              inode_max_used_percent, observed_at, received_at) ON sakuraops.host_resources TO sakuraops_gateway;
