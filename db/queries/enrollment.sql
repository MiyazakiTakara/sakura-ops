-- Enrollment invites and attempts (NEXT-023). Grants and guard triggers: db/migrations/00021_enrollment.sql. Only the hub uses them.

-- name: InsertEnrollmentInvite :one
INSERT INTO sakuraops.enrollment_invites (host_id, token_hash, created_at, created_by, expires_at, updated_at)
VALUES (@host_id, @token_hash, @created_at, @created_by, @expires_at, @created_at)
RETURNING id;

-- name: ListDueEnrollmentsOfHost :many
-- Open enrollments of one host whose deadline has passed: the claim deadline before a claim, the attempt's deadline after it.
-- An approved enrollment whose certificate was already issued does not expire: it waits for the agent's connection or a revoke.
SELECT i.id, i.state, i.agent_id
FROM sakuraops.enrollment_invites i
LEFT JOIN sakuraops.enrollment_attempts a ON a.invite_id = i.id
WHERE i.host_id = @host_id::uuid
  AND i.state IN ('issued', 'claimed', 'pending_verification', 'approved')
  AND @now::timestamptz >= COALESCE(a.credential_expires_at, i.expires_at)
  AND NOT (i.state = 'approved' AND a.cert_serial IS NOT NULL)
ORDER BY i.id;

-- name: GetEnrollmentInviteForUpdate :one
-- Locks the invite row only (the attempt row is read, never locked: every writer takes the invite first).
SELECT i.id, i.host_id, i.state, i.created_at, i.created_by, i.expires_at, i.claimed_at, i.pending_at, i.approved_at, i.approved_by,
       i.agent_id, i.activated_at, i.closed_at, i.closed_reason, i.mismatches, i.token_hash,
       a.id AS attempt_id, a.credential_expires_at, a.key_fingerprint, a.source_addr, a.cert_serial
FROM sakuraops.enrollment_invites i
LEFT JOIN sakuraops.enrollment_attempts a ON a.invite_id = i.id
WHERE i.id = @id::uuid
FOR UPDATE OF i;

-- name: GetEnrollmentInviteHost :one
SELECT host_id, agent_id FROM sakuraops.enrollment_invites WHERE id = $1;

-- name: GetVisibleEnrollmentInvite :one
SELECT i.id, i.host_id, i.state, i.created_at, i.created_by, i.expires_at, i.claimed_at, i.approved_at, i.approved_by,
       i.agent_id, i.activated_at, i.closed_at, i.closed_reason, i.mismatches,
       a.id AS attempt_id, a.credential_expires_at, a.key_fingerprint, a.source_addr, a.cert_serial
FROM sakuraops.enrollment_invites i
JOIN sakuraops.hosts h ON h.id = i.host_id
LEFT JOIN sakuraops.enrollment_attempts a ON a.invite_id = i.id
WHERE i.id = @id::uuid
  AND NOT EXISTS (SELECT 1 FROM sakuraops.host_group_members m WHERE m.host_id = h.id AND m.group_id = ANY(@except_groups::uuid[]))
  AND (@all_groups::bool
       OR EXISTS (SELECT 1 FROM sakuraops.host_group_members m WHERE m.host_id = h.id AND m.group_id = ANY(@allowed_groups::uuid[])));

-- name: ListVisibleEnrollmentInvites :many
-- The visibility filter is part of the WHERE clause (filter before pagination), the same predicate as ListVisibleHosts.
-- The state filter is on the stored state; the caller derives expiry, so a filter for "expired" also needs the due rows: the
-- service filters the derived state itself and asks this query without a state.
SELECT i.id, i.host_id, i.state, i.created_at, i.created_by, i.expires_at, i.claimed_at, i.approved_at, i.approved_by,
       i.agent_id, i.activated_at, i.closed_at, i.closed_reason, i.mismatches,
       a.id AS attempt_id, a.credential_expires_at, a.key_fingerprint, a.source_addr, a.cert_serial
FROM sakuraops.enrollment_invites i
JOIN sakuraops.hosts h ON h.id = i.host_id
LEFT JOIN sakuraops.enrollment_attempts a ON a.invite_id = i.id
WHERE NOT EXISTS (SELECT 1 FROM sakuraops.host_group_members m WHERE m.host_id = h.id AND m.group_id = ANY(@except_groups::uuid[]))
  AND (@all_groups::bool
       OR EXISTS (SELECT 1 FROM sakuraops.host_group_members m WHERE m.host_id = h.id AND m.group_id = ANY(@allowed_groups::uuid[])))
  AND (@filter_host::uuid = '00000000-0000-0000-0000-000000000000'::uuid OR i.host_id = @filter_host::uuid)
  AND (NOT @has_cursor::bool OR (i.created_at, i.id) < (@after_at::timestamptz, @after_id::uuid))
ORDER BY i.created_at DESC, i.id DESC
LIMIT @page_limit::int;

-- name: MarkEnrollmentClaimed :execrows
UPDATE sakuraops.enrollment_invites SET state = 'claimed', claimed_at = @at, updated_at = @at
WHERE id = @id AND state = 'issued';

-- name: MarkEnrollmentPending :execrows
UPDATE sakuraops.enrollment_invites SET state = 'pending_verification', pending_at = @at, updated_at = @at
WHERE id = @id AND state = 'claimed';

-- name: InsertEnrollmentAttempt :one
INSERT INTO sakuraops.enrollment_attempts (invite_id, host_id, credential_hash, created_at, credential_expires_at, csr_pem, key_fingerprint, source_addr)
VALUES (@invite_id, @host_id, @credential_hash, @created_at, @credential_expires_at, @csr_pem, @key_fingerprint, @source_addr)
RETURNING id;

-- name: MarkEnrollmentApproved :execrows
UPDATE sakuraops.enrollment_invites
SET state = 'approved', approved_at = @at, approved_by = @by, agent_id = @agent_id, updated_at = @at
WHERE id = @id AND state = 'pending_verification';

-- name: CloseEnrollment :execrows
-- expired, revoked or rejected, with the closed vocabulary; closed_by NULL for a consequence the database or a deadline caused.
UPDATE sakuraops.enrollment_invites
SET state = @state::text, closed_at = @at, closed_reason = @reason::text, closed_by = @by, updated_at = @at
WHERE id = @id AND state IN ('issued', 'claimed', 'pending_verification', 'approved');

-- name: CountEnrollmentMismatch :one
UPDATE sakuraops.enrollment_invites SET mismatches = mismatches + 1, updated_at = @at
WHERE id = @id AND state = 'pending_verification'
RETURNING mismatches;

-- name: GetEnrollmentAttempt :one
SELECT a.id AS attempt_id, a.invite_id, a.host_id, a.credential_hash, a.credential_expires_at, a.csr_pem, a.key_fingerprint, a.cert_serial,
       i.state, i.expires_at, i.agent_id
FROM sakuraops.enrollment_attempts a
JOIN sakuraops.enrollment_invites i ON i.id = a.invite_id
WHERE a.id = @id::uuid;

-- name: LockEnrollmentByAttempt :one
-- The invite row of an attempt, locked, with the attempt's fields (the attempt row itself is read, not locked).
SELECT i.id AS invite_id, i.host_id, i.state, i.expires_at, i.agent_id,
       a.id AS attempt_id, a.credential_expires_at, a.nonce_hash, a.nonce_expires_at, a.cert_serial
FROM sakuraops.enrollment_invites i
JOIN sakuraops.enrollment_attempts a ON a.invite_id = i.id
WHERE a.id = @id::uuid
FOR UPDATE OF i;

-- name: SetEnrollmentNonce :execrows
UPDATE sakuraops.enrollment_attempts SET nonce_hash = @nonce_hash, nonce_expires_at = @expires WHERE id = @id;

-- name: ClearEnrollmentNonce :execrows
UPDATE sakuraops.enrollment_attempts SET nonce_hash = NULL, nonce_expires_at = NULL WHERE id = @id;

-- name: FindAgentCertificateByKey :one
SELECT issuer_key_id, serial, not_before, not_after, cert_der, revoked_at
-- The enrollment certificate: later rows with this key are renewals (NEXT-027).
FROM sakuraops.agent_certificates WHERE agent_id = @agent_id AND key_fingerprint = @key_fingerprint
ORDER BY not_before, serial LIMIT 1;

-- name: RecordEnrollmentCertificate :execrows
UPDATE sakuraops.enrollment_attempts SET cert_issuer_key_id = @issuer_key_id, cert_serial = @serial, cert_issued_at = @at
WHERE id = @id AND cert_serial IS NULL;

-- name: CloseEnrollmentExpired :execrows
-- The expiry of an open enrollment by its deadline. Not CloseEnrollment: it does not touch closed_by (a deadline has no actor), so the
-- separate enrollment process, which holds no grant on that column, may run it (migration 00027).
UPDATE sakuraops.enrollment_invites
SET state = 'expired', closed_at = @at, closed_reason = 'expired', updated_at = @at
WHERE id = @id AND state IN ('issued', 'claimed', 'pending_verification', 'approved');

-- name: InsertSystemAuditEvent :exec
-- An audit row without an actor or a target user (a host holding a token, a deadline). Seven columns, exactly the INSERT grant of
-- sakuraops_enroll (migration 00027), which cannot name actor_user_id or target_user_id.
INSERT INTO sakuraops.audit_events (occurred_at, action, result, code, client_addr, request_id, details)
VALUES ($1, $2, $3, $4, $5, $6, $7);
