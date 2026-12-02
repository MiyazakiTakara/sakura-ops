-- +goose Up
-- Typed results and host facts (NEXT-022). Forward-only; rollback is restore from backup (docs/dev/database.md).
-- Design: docs/dev/facts.md.
--
-- * host_facts    the last known facts of a host: one row per host, written by the gateway in the SAME transaction that
--                 finishes a `linux.facts` command as succeeded (so a fact exists only for a command that really succeeded and
--                 only once). The row says which command it came from; the trigger refuses a command of another host, a command
--                 that is not `succeeded`, and an older result (by the hub's clock) replacing a newer one. `observed_at` is the agent's
--                 clock, shown but never used for ordering or freshness.
-- * grants        hub (sakuraops_app): reads host_facts, and the result events of commands through the view command_results (the payload
--                 is bounded to 8 KiB by 00015 and was checked against the action's contract by the gateway); not the events table.
--                 gateway: inserts and updates host_facts. Nobody deletes.
--
-- No role is created here. UPGRADE: apply this migration; a running hub or gateway of the previous version keeps working
-- (it neither reads nor writes the new table).

CREATE TABLE sakuraops.host_facts (
    host_id        uuid        PRIMARY KEY REFERENCES sakuraops.hosts (id),
    command_id     uuid        NOT NULL UNIQUE REFERENCES sakuraops.commands (command_id),
    os_id          text        NOT NULL CHECK (os_id ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
    os_version     text        NOT NULL CHECK (os_version ~ '^[A-Za-z0-9][A-Za-z0-9._+~-]{0,63}$'),
    kernel         text        NOT NULL CHECK (kernel ~ '^[!-~]{1,128}$'),
    arch           text        NOT NULL CHECK (arch IN ('amd64', 'arm64', '386', 'arm', 'ppc64le', 's390x', 'riscv64')),
    uptime_seconds bigint      NOT NULL CHECK (uptime_seconds BETWEEN 0 AND 3153600000),
    boot_id        text        NOT NULL CHECK (boot_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
    -- The agent's clock (the time it read the facts) and the hub's clock (when the result was stored). Freshness is judged by the hub's.
    observed_at    timestamptz NOT NULL,
    received_at    timestamptz NOT NULL
);

-- +goose StatementBegin
CREATE FUNCTION sakuraops.host_facts_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    c record;
BEGIN
    IF TG_OP = 'UPDATE' AND (NEW.host_id IS DISTINCT FROM OLD.host_id OR NEW.received_at < OLD.received_at) THEN
        RAISE EXCEPTION 'host facts only move forward in hub time and never change host' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    SELECT host_id, status INTO c FROM sakuraops.commands WHERE command_id = NEW.command_id;
    IF NOT FOUND OR c.host_id <> NEW.host_id OR c.status <> 'succeeded' THEN
        RAISE EXCEPTION 'host facts come from a succeeded command of the same host' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER host_facts_guard BEFORE INSERT OR UPDATE ON sakuraops.host_facts FOR EACH ROW EXECUTE FUNCTION sakuraops.host_facts_guard();
REVOKE ALL ON FUNCTION sakuraops.host_facts_guard() FROM PUBLIC;

-- Hub: the facts of a host and the RESULT events of its commands, through a view (not the events table: other event kinds carry
-- agent-supplied metadata the hub has no reason to read). 00020 narrows the view to the one result that decided the command.
CREATE VIEW sakuraops.command_results AS
    SELECT command_id, seq, payload, received_at FROM sakuraops.command_events WHERE kind = 'result';
GRANT SELECT ON sakuraops.host_facts TO sakuraops_app;
GRANT SELECT ON sakuraops.command_results TO sakuraops_app;

-- Gateway: writes the facts when it finishes a linux.facts command.
GRANT SELECT, INSERT ON sakuraops.host_facts TO sakuraops_gateway;
GRANT UPDATE (command_id, os_id, os_version, kernel, arch, uptime_seconds, boot_id, observed_at, received_at) ON sakuraops.host_facts TO sakuraops_gateway;
