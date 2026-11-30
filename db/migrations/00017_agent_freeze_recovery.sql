-- +goose Up
-- Safe freeze recovery (owner decision 2026-11-30, issue #28; ADR 0003). Forward-only; rollback is restore from backup
-- (docs/dev/database.md). Design: docs/dev/gateway.md "Freeze and recovery", docs/13-agent-protocol.md.
--
-- agent_connections gains
--   cert_key_fingerprint  the SPKI fingerprint of the key that opened the current stream: two streams are "the same identity"
--                         only when the KEY is the same, not merely the agent id (a second certificate with another key is a
--                         conflict, never an automatic takeover);
--   last_probe_outcome/at what the gateway's liveness probe of an older stream found when a second connection of the same
--                         certificate arrived: dead (no answer within the bound: the old stream was closed and fenced),
--                         answered (a real duplicate: the agent is frozen), not_probeable (no way to prove the old stream
--                         dead: another gateway instance, a peer that speaks minor 0, a full queue: frozen).
-- The gateway still writes no audit row (no grant on audit_events): this row is its record. The operator's clear-freeze (hub,
-- audited as agent.freeze_clear with the decision) is the only way to lift a freeze, and the hub now refuses while a stream is live.
--
-- frozen_reason and last_reject_reason gain key_conflict (a live stream of the same agent id with another key).

ALTER TABLE sakuraops.agent_connections
    ADD COLUMN cert_key_fingerprint text CHECK (cert_key_fingerprint ~ '^sha256:[0-9a-f]{64}$'),
    ADD COLUMN last_probe_outcome   text CHECK (last_probe_outcome IN ('dead', 'answered', 'not_probeable')),
    ADD COLUMN last_probe_at        timestamptz,
    ADD CONSTRAINT agent_connections_probe_pair CHECK ((last_probe_outcome IS NULL) = (last_probe_at IS NULL));

ALTER TABLE sakuraops.agent_connections DROP CONSTRAINT agent_connections_frozen_reason_check;
ALTER TABLE sakuraops.agent_connections ADD CONSTRAINT agent_connections_frozen_reason_check
    CHECK (frozen_reason IN ('duplicate_stream', 'key_conflict'));
ALTER TABLE sakuraops.agent_connections DROP CONSTRAINT agent_connections_last_reject_reason_check;
ALTER TABLE sakuraops.agent_connections ADD CONSTRAINT agent_connections_last_reject_reason_check
    CHECK (last_reject_reason IN ('version_incompatible', 'identity_mismatch', 'duplicate_stream', 'key_conflict', 'invalid_hello',
                                  'handshake_timeout', 'nonce_reuse', 'not_authorised'));

GRANT UPDATE (cert_key_fingerprint, last_probe_outcome, last_probe_at) ON sakuraops.agent_connections TO sakuraops_gateway;
