-- +goose Up
-- Agent action capabilities (issue #97, follow-up of NEXT-022). Forward-only; rollback is restore from backup
-- (docs/dev/database.md). Design: docs/dev/capabilities.md.
--
-- The agent lists the actions its local allow-list accepts in every Hello. The gateway persists the set, and planning refuses a
-- target whose agent does not support an action of the task (the agent still refuses too: this is the early, visible refusal).
--
-- Where: two columns on agent_connections, which is already ONE ROW PER AGENT IDENTITY (agent_id is the key) and is already
-- written by the gateway in the transaction that accepts a Hello, under the row lock. A separate table would need its own
-- grants and a second statement to keep in step with the epoch; the columns reuse the lock, the transaction and the grants.
-- Per identity, not per host: a replaced identity (revoked, then a new one) starts again with no reported set, so a capability
-- set never carries over from one key to another. Planning reads the set of the host's single active identity
-- (agent_identities_one_active_per_host).
--
-- * action_capabilities       sorted, distinct "<action id>@<version>" strings (the "action/" prefix of the wire is dropped).
--                             NULL = never reported (unknown); an empty array = reported, supports nothing. Bounded: at most 128
--                             entries, the wire limit; every entry has the action id and version syntax (checked on the joined
--                             text, so a comma inside an entry is refused as well); the action id of an entry is at most 128 characters, as in the gateway.
-- * capabilities_reported_at  the hub's clock (now()) at the Hello that stored the set; NULL exactly when the set is NULL.
--
-- Integrity: a row is INSERTED without a set (both columns NULL), and the set can change only together with an epoch increase (an
-- accepted Hello); anything else is refused for every role by an ordinary (not SECURITY DEFINER) BEFORE INSERT OR UPDATE trigger,
-- which only looks at NEW and OLD. So a set cannot be planted by an INSERT (the gateway has INSERT on the table) nor by a plain UPDATE.
--
-- Grants: the hub (sakuraops_app) already has SELECT on agent_connections, so it reads the new columns and gets no UPDATE on
-- them. The gateway gets UPDATE on exactly these two columns, no more.

ALTER TABLE sakuraops.agent_connections
    ADD COLUMN action_capabilities text[],
    ADD COLUMN capabilities_reported_at timestamptz,
    ADD CONSTRAINT agent_connections_caps_pair CHECK ((action_capabilities IS NULL) = (capabilities_reported_at IS NULL)),
    ADD CONSTRAINT agent_connections_caps_bounded CHECK (action_capabilities IS NULL OR (
        cardinality(action_capabilities) <= 128
        AND array_position(action_capabilities, NULL) IS NULL
        AND cardinality(string_to_array(array_to_string(action_capabilities, ','), ',')) = cardinality(action_capabilities)
        AND array_to_string(action_capabilities, ',') ~ '^([a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+@[1-9][0-9]{0,8}(,|$))*$'
        AND array_to_string(action_capabilities, ',') !~ '[^@,]{129,}'
        AND octet_length(array_to_string(action_capabilities, ',')) <= 128 * 140));

-- +goose StatementBegin
CREATE FUNCTION sakuraops.agent_connections_caps_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.action_capabilities IS NOT NULL OR NEW.capabilities_reported_at IS NOT NULL THEN
            RAISE EXCEPTION 'a connection row starts without reported capabilities' USING ERRCODE = '23514', CONSTRAINT = 'agent_connections_caps_start_empty';
        END IF;
        RETURN NEW;
    END IF;
    IF (NEW.action_capabilities IS DISTINCT FROM OLD.action_capabilities
        OR NEW.capabilities_reported_at IS DISTINCT FROM OLD.capabilities_reported_at) AND NEW.epoch = OLD.epoch THEN
        RAISE EXCEPTION 'the reported capabilities change only with an accepted Hello' USING ERRCODE = '23514', CONSTRAINT = 'agent_connections_caps_with_epoch';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER agent_connections_caps_guard BEFORE INSERT OR UPDATE ON sakuraops.agent_connections
    FOR EACH ROW EXECUTE FUNCTION sakuraops.agent_connections_caps_guard();
REVOKE ALL ON FUNCTION sakuraops.agent_connections_caps_guard() FROM PUBLIC;

GRANT UPDATE (action_capabilities, capabilities_reported_at) ON sakuraops.agent_connections TO sakuraops_gateway;
