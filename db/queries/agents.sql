-- Agent identities and certificates (NEXT-017a). The hub reads and revokes; the issuer inserts certificates;
-- the gateway's revocation checker reads. Grants are in db/migrations/00012_agent_identity.sql.

-- name: InsertAgentIdentity :one
INSERT INTO sakuraops.agent_identities (host_id, created_at, created_by)
VALUES (@host_id, @created_at, @created_by)
RETURNING id;

-- name: GetAgentIdentityForUpdate :one
SELECT id, host_id, state, created_at, created_by, revoked_at, revoked_by, revoked_reason
FROM sakuraops.agent_identities WHERE id = $1 FOR UPDATE;

-- name: GetAgentIdentityHost :one
SELECT host_id FROM sakuraops.agent_identities WHERE id = $1;

-- name: GetActiveAgentIdentityOfHostForUpdate :one
SELECT id FROM sakuraops.agent_identities WHERE host_id = $1 AND state = 'active' FOR UPDATE;

-- name: ListAgentIdentitiesOfHost :many
SELECT id, host_id, state, created_at, revoked_at, revoked_reason
FROM sakuraops.agent_identities WHERE host_id = $1 ORDER BY created_at DESC, id LIMIT 50;

-- name: ListAgentCertificatesOfAgent :many
-- The summary only: never the DER, never a key.
SELECT issuer_key_id, serial, key_fingerprint, not_before, not_after, issued_at, revoked_at, revoked_reason
FROM sakuraops.agent_certificates WHERE agent_id = $1 ORDER BY issued_at DESC, serial LIMIT 100;

-- name: CountLiveAgentCertificates :one
SELECT count(*) FROM sakuraops.agent_certificates WHERE agent_id = $1 AND revoked_at IS NULL;

-- name: RevokeAgentIdentity :execrows
-- The trigger agent_identities_guard revokes every certificate of the identity in the same statement.
UPDATE sakuraops.agent_identities
SET state = 'revoked', revoked_at = @at, revoked_by = @by, revoked_reason = @reason::text
WHERE id = @id AND state = 'active';

-- name: IssuerGetIdentity :one
-- What the issuer may read: the identity and the minimum of its host (state, env).
SELECT i.id, i.host_id, i.state, h.state AS host_state, h.env AS host_env
FROM sakuraops.agent_identities i JOIN sakuraops.hosts h ON h.id = i.host_id
WHERE i.id = @id::uuid;

-- name: IssuerGetEnrollmentBinding :one
-- The enrollment an identity was created for (issue #99 review F1): the APPROVED invite whose agent_id it is, and its attempt's claimed key and
-- whether a certificate was already recorded. Exactly the five columns migration 00028 grants the issuer.
SELECT a.key_fingerprint, (a.cert_serial IS NOT NULL)::bool AS issued
FROM sakuraops.enrollment_invites i JOIN sakuraops.enrollment_attempts a ON a.invite_id = i.id
WHERE i.agent_id = @agent_id::uuid AND i.state = 'approved';

-- name: InsertAgentCertificate :exec
INSERT INTO sakuraops.agent_certificates (issuer_key_id, serial, agent_id, host_id, key_fingerprint, not_before, not_after, issued_at, cert_der,
                                          renewed_from_issuer_key_id, renewed_from_serial)
VALUES (@issuer_key_id, @serial, @agent_id, @host_id, @key_fingerprint, @not_before, @not_after, @issued_at, @cert_der,
        sqlc.narg('renewed_from_issuer_key_id'), sqlc.narg('renewed_from_serial'));

-- name: IssuerGetRenewTarget :one
-- The certificate a renewal is bound to (NEXT-027): its agent, host and key, validity, revocation, and the identity and host state. Read in the
-- same transaction as the insert of the successor.
SELECT c.agent_id, c.host_id, c.key_fingerprint, c.not_before, c.not_after, (c.revoked_at IS NOT NULL)::bool AS revoked,
       i.state AS identity_state, h.state AS host_state, h.env AS host_env
FROM sakuraops.agent_certificates c
JOIN sakuraops.agent_identities i ON i.id = c.agent_id
JOIN sakuraops.hosts h ON h.id = c.host_id
WHERE c.issuer_key_id = @issuer_key_id AND c.serial = @serial;

-- name: IssuerGetSuccessor :one
-- The renewal of a certificate, if one exists (a retried renewal gets it back instead of a second one).
SELECT issuer_key_id, serial, key_fingerprint, not_before, not_after, cert_der, (revoked_at IS NOT NULL)::bool AS revoked
FROM sakuraops.agent_certificates
WHERE renewed_from_issuer_key_id = @issuer_key_id AND renewed_from_serial = @serial;

-- name: RevokeAgentCertificateChain :execrows
-- Revoke every still-valid certificate of the agent that carries the SAME KEY as the certificate with this serial: its ancestors and its
-- descendants (a renewal re-certifies the key, so a holder of the key and any one of them must not keep access; NEXT-027 review F1). Already
-- revoked rows are not touched (a revocation is final). The caller holds the host and identity row locks, so no renewal can be inserted
-- concurrently. A key is certified for one agent only (partial unique index), so the lineage never crosses agents.
UPDATE sakuraops.agent_certificates u SET revoked_at = @at, revoked_reason = @reason::text
WHERE u.agent_id = @agent_id AND u.revoked_at IS NULL
  AND u.key_fingerprint = (SELECT c.key_fingerprint FROM sakuraops.agent_certificates c WHERE c.agent_id = @agent_id AND c.serial = @serial LIMIT 1);

-- name: CountAgentCertificatesBySerial :one
SELECT count(*) FROM sakuraops.agent_certificates WHERE agent_id = @agent_id AND serial = @serial;

-- name: InsertIssuerJournal :exec
INSERT INTO sakuraops.issuer_journal (issuer_key_id, serial, agent_id, host_id, key_fingerprint, cert_sha256, not_before, not_after, peer_uid, issued_at)
VALUES (@issuer_key_id, @serial, @agent_id, @host_id, @key_fingerprint, @cert_sha256, @not_before, @not_after, @peer_uid, @issued_at);

-- name: LookupAgentCertificate :one
-- The gateway's revocation lookup: one row by (issuer, serial), joined with the identity and host state.
SELECT c.agent_id, c.host_id, c.key_fingerprint, c.not_after, c.revoked_at, c.revoked_reason,
       i.state AS identity_state, h.state AS host_state
FROM sakuraops.agent_certificates c
JOIN sakuraops.agent_identities i ON i.id = c.agent_id
JOIN sakuraops.hosts h ON h.id = c.host_id
WHERE c.issuer_key_id = @issuer_key_id AND c.serial = @serial;
