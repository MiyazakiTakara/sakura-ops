-- +goose Up
-- The role of the separate enrollment process (issue #99, owner decision of 2026-12-02). Forward-only; rollback is restore from
-- backup (docs/dev/database.md). Design: docs/05-enrollment.md, docs/dev/enrollment.md "The enrollment process".
--
-- The agent-facing, unauthenticated enrollment listener (3 routes) leaves the hub and becomes its own binary, sakuraops-enroll,
-- connecting as sakuraops_enroll. The role is created by db/bootstrap/roles.sql (a migration cannot CREATE ROLE): the migration
-- refuses to run without it. UPGRADE STEP: re-run the bootstrap with an enroll password first (docs/dev/database.md).
--
-- The grants are exactly what the claim, status and certificate routes do (internal/store/enrollment_agent.go) and what the two
-- INVOKER guard triggers they fire read:
--
--   enrollment_invites    SELECT (all columns: the attempts guard reads the row type)
--                         UPDATE (state, claimed_at, pending_at, closed_at, closed_reason, updated_at): the claim
--                         (issued -> claimed -> pending_verification) and the expiry of an unclaimed invite. No INSERT, no
--                         approved_*, agent_id, activated_at, closed_by or mismatches: it cannot approve, activate, reject or
--                         create. The guard trigger (every role) still decides which transition is legal and when.
--   enrollment_attempts   SELECT (all columns: the invites guard reads the row type)
--                         INSERT (the eight columns of a claim; never a nonce or a certificate reference at creation)
--                         UPDATE (nonce_hash, nonce_expires_at, cert_issuer_key_id, cert_serial, cert_issued_at): the proof
--                         of possession challenge and the one-time record of the delivered certificate.
--   agent_certificates    SELECT of the eight public columns the delivery reads (the certificate DER and its identity); the
--                         role never writes a certificate: only the issuer does.
--   audit_events          INSERT of seven columns, never actor_user_id or target_user_id (the caller is a host holding a token,
--                         never a user) and, by the guard below, only the four actions this process writes.
--
-- Two INVOKER triggers (below) narrow the VALUES this role may write (audit actions, invite transitions), which column grants cannot.
--
-- Nothing else: no hosts, agent_identities, agent_connections, users, sessions, tokens, commands, signer or issuer tables, no
-- sequence, no function. The enrollment guards read agent_identities and agent_connections only for the approve and activate
-- transitions, which this role cannot make (the grant above has no column for them), so no read of host or identity state is
-- needed. The two guard functions are SECURITY INVOKER (00024): they run with these grants and nothing more (tested:
-- test/integration/enroll_role_test.go). enrollment_on_connection stays the only DEFINER function and this role never fires it.

-- +goose StatementBegin
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sakuraops_enroll') THEN
        RAISE EXCEPTION 'role sakuraops_enroll does not exist: run db/bootstrap/roles.sql (idempotent) before migrating'
            USING ERRCODE = 'undefined_object';
    END IF;
END $$;
-- +goose StatementEnd

GRANT SELECT ON sakuraops.enrollment_invites TO sakuraops_enroll;
GRANT UPDATE (state, claimed_at, pending_at, closed_at, closed_reason, updated_at) ON sakuraops.enrollment_invites TO sakuraops_enroll;

GRANT SELECT ON sakuraops.enrollment_attempts TO sakuraops_enroll;
GRANT INSERT (invite_id, host_id, credential_hash, created_at, credential_expires_at, csr_pem, key_fingerprint, source_addr)
    ON sakuraops.enrollment_attempts TO sakuraops_enroll;
GRANT UPDATE (nonce_hash, nonce_expires_at, cert_issuer_key_id, cert_serial, cert_issued_at) ON sakuraops.enrollment_attempts TO sakuraops_enroll;

GRANT SELECT (agent_id, key_fingerprint, issuer_key_id, serial, not_before, not_after, cert_der, revoked_at)
    ON sakuraops.agent_certificates TO sakuraops_enroll;

GRANT INSERT (occurred_at, action, result, code, client_addr, request_id, details) ON sakuraops.audit_events TO sakuraops_enroll;

-- A column grant cannot restrict the VALUE of a column. The enrollment process is the one internet-facing writer of the audit trail,
-- so a trigger limits what it may write to the actions it really produces. It applies to this role only (any other role passes
-- unchanged), is SECURITY INVOKER and reads nothing.
-- +goose StatementBegin
CREATE FUNCTION sakuraops.audit_events_enroll_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = sakuraops, pg_catalog AS $$
DECLARE
    want text[];
BEGIN
    IF current_user = 'sakuraops_enroll' THEN
        want := CASE NEW.action
            WHEN 'enrollment.claim'      THEN ARRAY['attempt_id', 'enrollment_id', 'host_id', 'key_fingerprint']
            WHEN 'agent.cert_issue'      THEN ARRAY['agent_id', 'enrollment_id', 'host_id', 'issuer_key_id', 'serial']
            WHEN 'enrollment.cert_fetch' THEN ARRAY['agent_id', 'attempt_id', 'delivery', 'enrollment_id', 'host_id', 'serial']
            WHEN 'enrollment.expire'     THEN ARRAY['enrollment_id', 'from_state', 'host_id']
        END;
        IF want IS NULL THEN
            RAISE EXCEPTION 'permission denied: the enrollment role may only write enrollment audit actions' USING ERRCODE = 'insufficient_privilege';
        END IF;
        -- The row says what happened and when, as this database saw it: the writer's own clock is not trusted, the result and code are the
        -- success the process records, and the details are exactly the keys of the action (a host that does not exist is still possible: the
        -- trail of a compromised process is flooding and wrong ids, never another kind of event or another time).
        IF NEW.result <> 'success' OR NEW.code <> 'ok' OR jsonb_typeof(NEW.details) <> 'object'
           OR ARRAY(SELECT jsonb_object_keys(NEW.details) ORDER BY 1) <> want THEN
            RAISE EXCEPTION 'permission denied: the enrollment role writes only the audit rows its actions define' USING ERRCODE = 'insufficient_privilege';
        END IF;
        NEW.occurred_at := clock_timestamp();
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER audit_events_enroll_guard BEFORE INSERT ON sakuraops.audit_events
    FOR EACH ROW EXECUTE FUNCTION sakuraops.audit_events_enroll_guard();
REVOKE ALL ON FUNCTION sakuraops.audit_events_enroll_guard() FROM PUBLIC;

-- The same for the state machine. The column grant on enrollment_invites cannot say WHICH transition: with UPDATE on state and
-- closed_reason the role could close an open invite as 'host_retired' or 'identity_revoked' (reasons that need no actor) and so cancel
-- an enrollment. The only transitions this process makes are issued -> claimed, claimed -> pending_verification (the claim) and
-- issued -> expired (a claim after the deadline), so only those are allowed for it. Every role still passes enrollment_invites_guard
-- (00021) after this one; for any other role this trigger does nothing.
-- +goose StatementBegin
CREATE FUNCTION sakuraops.enrollment_invites_enroll_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = sakuraops, pg_catalog AS $$
BEGIN
    IF current_user = 'sakuraops_enroll' AND NOT (
           (OLD.state = 'issued' AND NEW.state IN ('claimed', 'expired'))
        OR (OLD.state = 'claimed' AND NEW.state = 'pending_verification')) THEN
        RAISE EXCEPTION 'permission denied: the enrollment role may only claim an invite or expire an unclaimed one' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER enrollment_invites_enroll_guard BEFORE UPDATE ON sakuraops.enrollment_invites
    FOR EACH ROW EXECUTE FUNCTION sakuraops.enrollment_invites_enroll_guard();
REVOKE ALL ON FUNCTION sakuraops.enrollment_invites_enroll_guard() FROM PUBLIC;
