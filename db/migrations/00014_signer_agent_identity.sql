-- +goose Up
-- The signer binds each command to the host's active agent identity (NEXT-015c). Forward-only; rollback is restore from
-- backup (docs/dev/database.md). Design: docs/dev/signing.md, docs/dev/agent.md, docs/13-agent-protocol.md.
--
-- The signer role gets SELECT on three columns of agent_identities (id, host_id, state) and nothing else: no created_by or
-- revoke columns, no agent_certificates, no write of any kind (identities are created and revoked by the hub only). The
-- signer reads the identity in the same repeatable-read snapshot as the plan recheck and puts its id in the envelope's
-- agent_id, which the agent requires to equal its own.
--
-- The role sakuraops_signer exists since 00011 (db/bootstrap/roles.sql); the migration refuses otherwise.

-- +goose StatementBegin
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sakuraops_signer') THEN
        RAISE EXCEPTION 'role sakuraops_signer does not exist: run db/bootstrap/roles.sql (idempotent) before migrating'
            USING ERRCODE = 'undefined_object';
    END IF;
END $$;
-- +goose StatementEnd

GRANT SELECT (id, host_id, state) ON sakuraops.agent_identities TO sakuraops_signer;
