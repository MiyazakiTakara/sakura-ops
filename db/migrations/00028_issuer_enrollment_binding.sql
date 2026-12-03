-- +goose Up
-- The issuer binds a certificate to an approved enrollment attempt (issue #99, review finding F1). Forward-only; rollback is restore
-- from backup (docs/dev/database.md).
--
-- The enrollment process is internet-facing and is the issuer's only peer in the lab Compose stack. Without a binding, code execution
-- in it could ask the issuer for a certificate for ANY active identity with ANY key. The issuer now refuses a bound caller unless, in the
-- same transaction, an enrollment_invites row is `approved` with agent_id = the identity, its attempt's key_fingerprint equals the key of
-- the request, and the attempt has no certificate recorded yet (internal/issuer/service.go, db/queries/agents.sql IssuerGetEnrollmentBinding).
--
-- The issuer reads exactly five columns for it; it gets no UPDATE and no other table, and it still cannot write enrollment state.

GRANT SELECT (id, agent_id, state) ON sakuraops.enrollment_invites TO sakuraops_issuer;
GRANT SELECT (invite_id, key_fingerprint, cert_serial) ON sakuraops.enrollment_attempts TO sakuraops_issuer;
