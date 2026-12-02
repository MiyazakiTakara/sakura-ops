-- Agent connection state (NEXT-017b). The gateway (sakuraops_gateway) writes; the hub reads and lifts a freeze.
-- Time is the database's now() everywhere, so the gateway, the hub and the freshness test agree on one clock.
-- Grants and the guard trigger are in db/migrations/00013_agent_connections.sql.

-- name: GatewayEnsureConnection :exec
INSERT INTO sakuraops.agent_connections (agent_id, host_id) VALUES (@agent_id, @host_id)
ON CONFLICT (agent_id) DO NOTHING;

-- name: GatewayLockConnection :one
-- live: a stream is recorded open AND the last authenticated contact is younger than the offline window.
SELECT agent_id, epoch, state, stream_open, coalesce(gateway_instance_id, '')::text AS gateway_instance_id,
       coalesce(boot_id, '')::text AS boot_id, nonce_digest,
       coalesce(cert_key_fingerprint, '')::text AS cert_key_fingerprint,
       CAST(stream_open AND coalesce(last_heartbeat_at, connected_at) > now() - make_interval(secs => @offline_secs::int) AS boolean) AS is_live
FROM sakuraops.agent_connections WHERE agent_id = @agent_id FOR UPDATE;

-- name: GatewayOpenStream :one
-- The epoch increases by one (the trigger refuses anything else). A frozen agent stays frozen.
UPDATE sakuraops.agent_connections SET
    epoch = epoch + 1,
    state = CASE WHEN state = 'frozen' THEN 'frozen' ELSE 'connected' END,
    stream_open = true,
    gateway_instance_id = @instance_id,
    cert_issuer_key_id = @issuer_key_id,
    cert_serial = @serial,
    cert_key_fingerprint = @key_fingerprint,
    last_probe_outcome = CASE WHEN @probe_outcome::text = '' THEN last_probe_outcome ELSE @probe_outcome::text END,
    last_probe_at = CASE WHEN @probe_outcome::text = '' THEN last_probe_at ELSE now() END,
    boot_changed_at = CASE WHEN boot_id IS NOT NULL AND boot_id <> @boot_id THEN now() ELSE boot_changed_at END,
    boot_id = @boot_id,
    agent_version = @agent_version,
    build_digest = @build_digest,
    protocol_major = @protocol_major,
    protocol_minor = @protocol_minor,
    nonce_digest = @nonce_digest,
    -- The set of the latest accepted Hello replaces the previous one (issue #97); an empty array means "supports nothing".
    action_capabilities = @action_capabilities::text[],
    capabilities_reported_at = now(),
    connected_at = now(),
    last_heartbeat_at = now()
WHERE agent_id = @agent_id
RETURNING epoch, state;

-- name: GatewayFreeze :exec
-- A frozen agent keeps its original reason and time; the rejection and the probe outcome (when there was one) are recorded.
UPDATE sakuraops.agent_connections SET
    state = 'frozen',
    frozen_reason = CASE WHEN state = 'frozen' THEN frozen_reason ELSE @reason::text END,
    frozen_at = CASE WHEN state = 'frozen' THEN frozen_at ELSE now() END,
    last_reject_reason = @reason::text,
    last_reject_at = now(),
    last_probe_outcome = CASE WHEN @probe_outcome::text = '' THEN last_probe_outcome ELSE @probe_outcome::text END,
    last_probe_at = CASE WHEN @probe_outcome::text = '' THEN last_probe_at ELSE now() END
WHERE agent_id = @agent_id;

-- name: GatewayRecordReject :exec
UPDATE sakuraops.agent_connections SET last_reject_reason = @reason::text, last_reject_at = now() WHERE agent_id = @agent_id;

-- name: GatewayHeartbeat :one
-- Fenced: no row when this stream no longer owns the connection (another epoch, another instance, closed).
UPDATE sakuraops.agent_connections SET last_heartbeat_at = now()
WHERE agent_id = @agent_id AND epoch = @epoch AND gateway_instance_id = @instance_id AND stream_open
RETURNING state;

-- name: GatewayCheckStream :one
-- Read-only fence check for the periodic recheck: does this stream still own the connection, and is the agent frozen.
SELECT state FROM sakuraops.agent_connections
WHERE agent_id = @agent_id AND epoch = @epoch AND gateway_instance_id = @instance_id AND stream_open;

-- name: GatewayCloseStream :execrows
-- Only the owner (epoch and instance) closes; a fenced stream leaves the newer owner's row alone.
UPDATE sakuraops.agent_connections SET
    stream_open = false,
    state = CASE WHEN state = 'frozen' THEN 'frozen' ELSE 'disconnected' END,
    last_close_reason = @reason::text,
    last_close_at = now()
WHERE agent_id = @agent_id AND epoch = @epoch AND gateway_instance_id = @instance_id AND stream_open;

-- name: GatewayReleaseInstance :execrows
-- At gateway start and stop: every stream this instance id left open is closed.
UPDATE sakuraops.agent_connections SET
    stream_open = false,
    state = CASE WHEN state = 'frozen' THEN 'frozen' ELSE 'disconnected' END,
    last_close_reason = 'gateway_shutdown',
    last_close_at = now()
WHERE gateway_instance_id = @instance_id AND stream_open;

-- name: GetAgentConnection :one
-- The hub's read. online: a stream is open and the last authenticated contact is within the offline window.
SELECT agent_id, host_id, epoch, state, coalesce(frozen_reason, '')::text AS frozen_reason, frozen_at, stream_open,
       coalesce(boot_id, '')::text AS boot_id, boot_changed_at,
       coalesce(agent_version, '')::text AS agent_version, protocol_major, protocol_minor,
       connected_at, last_heartbeat_at,
       coalesce(last_close_reason, '')::text AS last_close_reason, last_close_at,
       coalesce(last_reject_reason, '')::text AS last_reject_reason, last_reject_at,
       coalesce(last_probe_outcome, '')::text AS last_probe_outcome, last_probe_at,
       CAST(stream_open AND coalesce(last_heartbeat_at, connected_at) > now() - make_interval(secs => @offline_secs::int) AS boolean) AS is_online
FROM sakuraops.agent_connections WHERE agent_id = @agent_id;

-- name: GetAgentConnectionForUpdate :one
SELECT agent_id, host_id, state,
       CAST(stream_open AND coalesce(last_heartbeat_at, connected_at) > now() - make_interval(secs => @offline_secs::int) AS boolean) AS is_online
FROM sakuraops.agent_connections WHERE agent_id = @agent_id FOR UPDATE;

-- name: ClearAgentFreeze :execrows
-- The state a cleared freeze returns to follows the liveness fact. The guard trigger accepts nothing else from the hub.
UPDATE sakuraops.agent_connections SET
    state = CASE WHEN stream_open THEN 'connected' ELSE 'disconnected' END,
    frozen_reason = NULL, frozen_at = NULL
WHERE agent_id = @agent_id AND state = 'frozen';
