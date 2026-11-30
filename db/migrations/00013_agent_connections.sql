-- +goose Up
-- Agent connection state for the gateway (NEXT-017b). Forward-only; rollback is restore from backup (docs/dev/database.md).
-- Design: docs/dev/gateway.md, docs/13-agent-protocol.md, docs/22-data-model.md.
--
-- agent_connections: ONE row per agent identity, written by the gateway process (role sakuraops_gateway) under a row
-- lock. It is the only state the gateway keeps; the gateway writes no audit_events row (it has no grant on audit_events):
-- this row (and its last_close/last_reject reasons) is the record of what the gateway did, and the hub's operator
-- action on it (clearing a freeze) is audited by the hub.
--
-- * epoch is the fencing token: it increases by one on every ACCEPTED Hello and never decreases (trigger). A stream that
--   holds an older epoch is fenced: its heartbeats update no row and it is closed.
-- * state: connected (a stream is open), disconnected, or frozen (docs/13: two concurrent streams for one certificate
--   freeze new tasks until an operator reviews it). Frozen is sticky: connecting and disconnecting do not unfreeze;
--   only the hub's clear-freeze does, and it is audited. stream_open is the liveness fact, independent of the freeze.
-- * A stream is "live" when stream_open and the last authenticated contact (Hello or heartbeat) is younger than the
--   offline window (90 s, docs/13). A row left open by a crashed gateway is therefore treated as dead after 90 s, and a
--   restarting gateway releases its own rows at once (ReleaseInstance by its stable instance id).
-- * Closed vocabularies for every reason: never free text, never a secret.
--
-- Race with revocation: the guard trigger (SECURITY DEFINER, because the gateway role has no UPDATE on identities/hosts and
-- so cannot lock them itself) takes FOR SHARE on the host and the identity whenever a stream is opened and refuses a
-- retired host or a revoked identity, so no stream is opened after a revoke commits. A revoke that commits later is
-- noticed by the gateway's periodic recheck.
--
-- ROLE sakuraops_gateway is created by db/bootstrap/roles.sql (a migration cannot CREATE ROLE); the bootstrap (idempotent)
-- must have run before this migration, which refuses otherwise. UPGRADE STEP: re-run db/bootstrap/roles.sql with the new
-- gateway password before migrating (docs/dev/gateway.md).

-- +goose StatementBegin
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sakuraops_gateway') THEN
        RAISE EXCEPTION 'role sakuraops_gateway does not exist: run db/bootstrap/roles.sql (idempotent) before migrating'
            USING ERRCODE = 'undefined_object';
    END IF;
END $$;
-- +goose StatementEnd

CREATE TABLE sakuraops.agent_connections (
    agent_id            uuid        PRIMARY KEY,
    host_id             uuid        NOT NULL,
    epoch               bigint      NOT NULL DEFAULT 0 CHECK (epoch >= 0),
    state               text        NOT NULL DEFAULT 'disconnected' CHECK (state IN ('connected', 'disconnected', 'frozen')),
    frozen_reason       text        CHECK (frozen_reason IN ('duplicate_stream')),
    frozen_at           timestamptz,
    stream_open         boolean     NOT NULL DEFAULT false,
    gateway_instance_id text        CHECK (gateway_instance_id ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
    cert_issuer_key_id  text        CHECK (cert_issuer_key_id ~ '^sha256:[0-9a-f]{64}$'),
    cert_serial         text        CHECK (cert_serial ~ '^[0-9a-f]{32}$'),
    boot_id             text        CHECK (length(boot_id) BETWEEN 1 AND 64),
    boot_changed_at     timestamptz,
    agent_version       text        CHECK (length(agent_version) <= 64),
    build_digest        text        CHECK (length(build_digest) <= 128),
    protocol_major      integer     CHECK (protocol_major BETWEEN 0 AND 65535),
    protocol_minor      integer     CHECK (protocol_minor BETWEEN 0 AND 65535),
    -- SHA-256 of the last accepted connection nonce: the same nonce is refused (docs/13: the hub rejects reuse).
    nonce_digest        bytea       CHECK (octet_length(nonce_digest) = 32),
    connected_at        timestamptz,
    last_heartbeat_at   timestamptz,
    last_close_reason   text        CHECK (last_close_reason IN (
        'client_closed', 'heartbeat_timeout', 'certificate_revoked', 'identity_revoked', 'host_retired', 'certificate_expired',
        'fenced', 'duplicate_stream', 'protocol_error', 'backpressure', 'gateway_shutdown', 'lookup_failed')),
    last_close_at       timestamptz,
    last_reject_reason  text        CHECK (last_reject_reason IN (
        'version_incompatible', 'identity_mismatch', 'duplicate_stream', 'invalid_hello', 'handshake_timeout', 'nonce_reuse',
        'not_authorised')),
    last_reject_at      timestamptz,
    created_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT agent_connections_identity FOREIGN KEY (agent_id, host_id) REFERENCES sakuraops.agent_identities (id, host_id),
    CONSTRAINT agent_connections_frozen_fields CHECK ((state = 'frozen') = (frozen_reason IS NOT NULL AND frozen_at IS NOT NULL)),
    CONSTRAINT agent_connections_state_stream CHECK (
        (state = 'connected' AND stream_open) OR (state = 'disconnected' AND NOT stream_open) OR state = 'frozen'),
    CONSTRAINT agent_connections_open_has_instance CHECK (NOT stream_open OR (gateway_instance_id IS NOT NULL AND epoch >= 1)),
    CONSTRAINT agent_connections_reason_pairs CHECK ((last_close_reason IS NULL) = (last_close_at IS NULL)
        AND (last_reject_reason IS NULL) = (last_reject_at IS NULL))
);
CREATE INDEX agent_connections_instance_idx ON sakuraops.agent_connections (gateway_instance_id) WHERE stream_open;

-- Guard. SECURITY DEFINER (owner = migrator, fixed search_path), see the header.
-- +goose StatementBegin
CREATE FUNCTION sakuraops.agent_connections_guard() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = sakuraops, pg_catalog AS $$
DECLARE
    hs text;
    ist text;
BEGIN
    IF TG_OP = 'DELETE' OR TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'agent connection rows are never deleted' USING ERRCODE = '23514', CONSTRAINT = 'agent_connections_no_delete';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.epoch <> 0 OR NEW.stream_open OR NEW.state <> 'disconnected' THEN
            RAISE EXCEPTION 'a connection row starts empty' USING ERRCODE = '23514', CONSTRAINT = 'agent_connections_starts_empty';
        END IF;
        RETURN NEW;
    END IF;
    -- UPDATE
    IF NEW.agent_id <> OLD.agent_id OR NEW.host_id <> OLD.host_id OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'the binding of a connection row is immutable' USING ERRCODE = '23514', CONSTRAINT = 'agent_connections_immutable';
    END IF;
    IF NEW.epoch < OLD.epoch OR NEW.epoch > OLD.epoch + 1 THEN
        RAISE EXCEPTION 'the connection epoch only ever increases, by one' USING ERRCODE = '23514', CONSTRAINT = 'agent_connections_epoch_monotonic';
    END IF;
    IF session_user = 'sakuraops_app' THEN
        -- The hub may do exactly one thing: lift a freeze (the audited operator action). session_user, not current_user: this
        -- function runs as its owner.
        IF OLD.state <> 'frozen' OR NEW.state NOT IN ('connected', 'disconnected') OR NEW.frozen_reason IS NOT NULL OR NEW.frozen_at IS NOT NULL
           OR (NEW.state = 'connected') <> OLD.stream_open OR NEW.epoch <> OLD.epoch OR NEW.stream_open <> OLD.stream_open THEN
            RAISE EXCEPTION 'the hub may only clear a freeze' USING ERRCODE = '23514', CONSTRAINT = 'agent_connections_hub_clear_only';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.epoch = OLD.epoch + 1 THEN
        -- Opening a stream: the host and the identity must be live at this moment (locked, so a revoke cannot slip in).
        SELECT state INTO hs FROM sakuraops.hosts WHERE id = NEW.host_id FOR SHARE;
        IF hs IS NULL OR hs = 'retired' THEN
            RAISE EXCEPTION 'the host is retired' USING ERRCODE = '23514', CONSTRAINT = 'agent_connections_identity_active';
        END IF;
        SELECT state INTO ist FROM sakuraops.agent_identities WHERE id = NEW.agent_id FOR SHARE;
        IF ist IS DISTINCT FROM 'active' THEN
            RAISE EXCEPTION 'the identity is not active' USING ERRCODE = '23514', CONSTRAINT = 'agent_connections_identity_active';
        END IF;
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER agent_connections_guard BEFORE INSERT OR UPDATE OR DELETE ON sakuraops.agent_connections
    FOR EACH ROW EXECUTE FUNCTION sakuraops.agent_connections_guard();
CREATE TRIGGER agent_connections_no_truncate BEFORE TRUNCATE ON sakuraops.agent_connections
    FOR EACH STATEMENT EXECUTE FUNCTION sakuraops.agent_connections_guard();
REVOKE ALL ON FUNCTION sakuraops.agent_connections_guard() FROM PUBLIC;

-- Audit: clearing a freeze is an operator action of the hub.
ALTER TABLE sakuraops.audit_events DROP CONSTRAINT audit_events_action_check;
ALTER TABLE sakuraops.audit_events ADD CONSTRAINT audit_events_action_check CHECK (action IN
    ('auth.login', 'auth.logout', 'auth.bootstrap', 'auth.reauth', 'auth.unlock', 'auth.break_glass',
     'user.create', 'user.disable', 'user.enable', 'role.grant', 'role.revoke', 'group.create', 'authz.denied',
     'token.create', 'token.revoke', 'settings.update', 'auth.password_change', 'user.password_reset',
     'host.create', 'host.update', 'host.env_change', 'host.retire', 'host.suspend', 'host.resume',
     'host.group_add', 'host.group_remove', 'host.profile_assign',
     'task.import', 'task.draft_update', 'task.draft_delete', 'task.publish', 'task.retire',
     'plan.create', 'plan.cancel',
     'agent.identity_create', 'agent.cert_issue', 'agent.revoke', 'agent.freeze_clear'));

-- Grants.
-- The hub reads the state and may lift a freeze (three columns; the trigger allows nothing else for it).
GRANT SELECT ON sakuraops.agent_connections TO sakuraops_app;
GRANT UPDATE (state, frozen_reason, frozen_at) ON sakuraops.agent_connections TO sakuraops_app;

-- The gateway reads exactly what the revocation lookup joins (column level: no certificate DER, no host alias), appends
-- and updates its own table. No DELETE, no audit_events, no DDL, nothing on identities or hosts beyond reads.
GRANT SELECT (id, host_id, state) ON sakuraops.agent_identities TO sakuraops_gateway;
GRANT SELECT (id, state) ON sakuraops.hosts TO sakuraops_gateway;
GRANT SELECT (issuer_key_id, serial, agent_id, host_id, key_fingerprint, not_after, revoked_at, revoked_reason)
    ON sakuraops.agent_certificates TO sakuraops_gateway;
GRANT SELECT, INSERT ON sakuraops.agent_connections TO sakuraops_gateway;
GRANT UPDATE (epoch, state, frozen_reason, frozen_at, stream_open, gateway_instance_id, cert_issuer_key_id, cert_serial,
              boot_id, boot_changed_at, agent_version, build_digest, protocol_major, protocol_minor, nonce_digest,
              connected_at, last_heartbeat_at, last_close_reason, last_close_at, last_reject_reason, last_reject_at)
    ON sakuraops.agent_connections TO sakuraops_gateway;
