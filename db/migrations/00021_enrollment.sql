-- +goose Up
-- Enrollment: invites, attempts and their state machine (NEXT-023, P08). Forward-only; rollback is restore from backup
-- (docs/dev/database.md). Design: docs/05-enrollment.md, docs/dev/enrollment.md, docs/22-data-model.md.
--
-- * enrollment_invites  one row per invite = one intended host. The token is stored only as SHA-256 (the token is 256 random
--                       bits, so a plain hash is enough; it is shown once and never logged). The state machine
--                         issued -> claimed -> pending_verification -> approved -> active
--                       with the terminal side states expired, revoked and rejected is enforced by a trigger for EVERY role
--                       (a superuser included): a transition that is not in the table, a changed immutable column, a
--                       missing precondition (no attempt, no active identity, no accepted stream) and DELETE/TRUNCATE are
--                       refused. At most ONE open invite exists per host (partial unique index); an invite is consumed by
--                       the single UPDATE issued -> claimed, which can win only once.
-- * enrollment_attempts one row per claim: the CSR (the public key it carries), its fingerprint, the hash of the short-lived
--                       attempt credential (bound to exactly this key: the certificate is issued for this CSR only) and the
--                       single outstanding proof-of-possession challenge. UNIQUE per invite and per key fingerprint.
--
-- 'active' is not written by the hub. A SECURITY DEFINER trigger on agent_connections (the gateway's own row, written only
-- after the mTLS handshake, the revocation lookup and an accepted Hello) moves the approved invite to active and the host from
-- pending to active, with an audit row. The invite trigger demands that proof (an agent_connections row with epoch >= 1 for
-- the agent) for every role.
--
-- Cascades (SECURITY DEFINER, fixed search_path): retiring a host closes its open invites; revoking an identity closes the
-- approved invite it belongs to. Lock order everywhere: host, identity, invite.
--
-- Deadlines are decided by the DATABASE's clock (clock_timestamp()), never by a timestamp the writer supplies: the recorded
-- claimed_at, approved_at and closed_at are the writer's account of when, and the trigger checks them only for order. A writer that
-- back-dates a column cannot revive an expired invite or expire a live one.
--
-- Roles: only sakuraops_app (the hub; both its listeners) gets grants. No other role reads or writes these tables. The hub
-- cannot set an invite active (column grant) and nothing here lets it write a certificate.

CREATE TABLE sakuraops.enrollment_invites (
    id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    host_id       uuid        NOT NULL REFERENCES sakuraops.hosts (id),
    -- SHA-256 of the 256-bit random token. The token itself is never stored.
    token_hash    bytea       NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    state         text        NOT NULL DEFAULT 'issued' CHECK (state IN
                  ('issued', 'claimed', 'pending_verification', 'approved', 'active', 'expired', 'revoked', 'rejected')),
    created_at    timestamptz NOT NULL,
    created_by    uuid        NOT NULL REFERENCES sakuraops.users (id),
    -- The claim deadline. Default 15 minutes, never more than one hour (the service picks; this is the hard bound).
    expires_at    timestamptz NOT NULL,
    claimed_at    timestamptz,
    pending_at    timestamptz,
    approved_at   timestamptz,
    approved_by   uuid        REFERENCES sakuraops.users (id),
    -- The identity created by the approval (never before it).
    agent_id      uuid,
    activated_at  timestamptz,
    closed_at     timestamptz,
    closed_reason text        CHECK (closed_reason IN ('expired', 'fingerprint_mismatch', 'host_retired', 'identity_revoked',
                  'key_compromise', 'host_compromise', 'decommissioned', 'replaced', 'registered_in_error', 'other')),
    closed_by     uuid        REFERENCES sakuraops.users (id),
    -- Fingerprint mismatches at approval; the third one rejects the enrollment.
    mismatches    smallint    NOT NULL DEFAULT 0 CHECK (mismatches BETWEEN 0 AND 3),
    updated_at    timestamptz NOT NULL,
    CONSTRAINT enrollment_invites_id_host UNIQUE (id, host_id),
    CONSTRAINT enrollment_invites_identity FOREIGN KEY (agent_id, host_id) REFERENCES sakuraops.agent_identities (id, host_id),
    CONSTRAINT enrollment_invites_ttl CHECK (expires_at > created_at AND expires_at <= created_at + interval '1 hour'),
    CONSTRAINT enrollment_invites_claimed_fields CHECK (
        (state IN ('claimed', 'pending_verification', 'approved', 'active')) <= (claimed_at IS NOT NULL)),
    CONSTRAINT enrollment_invites_pending_fields CHECK (
        (state IN ('pending_verification', 'approved', 'active')) <= (pending_at IS NOT NULL)),
    CONSTRAINT enrollment_invites_approved_fields CHECK (
        (state IN ('approved', 'active')) <= (approved_at IS NOT NULL AND approved_by IS NOT NULL AND agent_id IS NOT NULL)),
    CONSTRAINT enrollment_invites_active_fields CHECK ((state = 'active') = (activated_at IS NOT NULL)),
    CONSTRAINT enrollment_invites_closed_fields CHECK (
        (state IN ('expired', 'revoked', 'rejected')) = (closed_at IS NOT NULL AND closed_reason IS NOT NULL)),
    CONSTRAINT enrollment_invites_closed_reason_by_state CHECK (
        (state <> 'expired' OR closed_reason = 'expired')
        AND (state <> 'rejected' OR closed_reason = 'fingerprint_mismatch')
        AND (state <> 'revoked' OR closed_reason NOT IN ('expired', 'fingerprint_mismatch'))),
    -- A person revokes (closed_by set) unless the database did it as a consequence (host retired, identity revoked).
    CONSTRAINT enrollment_invites_closed_by CHECK (
        state <> 'revoked' OR ((closed_reason IN ('host_retired', 'identity_revoked')) = (closed_by IS NULL)))
);
-- One OPEN invite per host.
CREATE UNIQUE INDEX enrollment_invites_one_open_per_host ON sakuraops.enrollment_invites (host_id)
    WHERE state IN ('issued', 'claimed', 'pending_verification', 'approved');
CREATE INDEX enrollment_invites_created_idx ON sakuraops.enrollment_invites (created_at DESC, id DESC);
CREATE INDEX enrollment_invites_agent_idx ON sakuraops.enrollment_invites (agent_id) WHERE agent_id IS NOT NULL;

CREATE TABLE sakuraops.enrollment_attempts (
    id                    uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    invite_id             uuid        NOT NULL UNIQUE,
    host_id               uuid        NOT NULL,
    -- SHA-256 of the 256-bit attempt credential. Short-lived and bound to this attempt's key.
    credential_hash       bytea       NOT NULL UNIQUE CHECK (octet_length(credential_hash) = 32),
    created_at            timestamptz NOT NULL,
    credential_expires_at timestamptz NOT NULL,
    -- The request as claimed. Public data (a CSR carries a public key and a signature, never a private key).
    csr_pem               text        NOT NULL CHECK (octet_length(csr_pem) BETWEEN 100 AND 8192),
    -- SHA-256 of the SubjectPublicKeyInfo, 'sha256:' + hex: the same fingerprint the agent prints and the issuer records.
    key_fingerprint       text        NOT NULL UNIQUE CHECK (key_fingerprint ~ '^sha256:[0-9a-f]{64}$'),
    source_addr           text        NOT NULL DEFAULT '' CHECK (char_length(source_addr) <= 64),
    -- The single outstanding proof-of-possession challenge (SHA-256 of the nonce) and its expiry.
    nonce_hash            bytea       CHECK (octet_length(nonce_hash) = 32),
    nonce_expires_at      timestamptz,
    -- What the issuer returned, recorded once.
    cert_issuer_key_id    text        CHECK (cert_issuer_key_id ~ '^sha256:[0-9a-f]{64}$'),
    cert_serial           text        CHECK (cert_serial ~ '^[0-9a-f]{32}$'),
    cert_issued_at        timestamptz,
    CONSTRAINT enrollment_attempts_invite FOREIGN KEY (invite_id, host_id) REFERENCES sakuraops.enrollment_invites (id, host_id),
    CONSTRAINT enrollment_attempts_ttl CHECK (credential_expires_at > created_at AND credential_expires_at <= created_at + interval '2 hours'),
    CONSTRAINT enrollment_attempts_nonce_pair CHECK ((nonce_hash IS NULL) = (nonce_expires_at IS NULL)),
    CONSTRAINT enrollment_attempts_cert_fields CHECK (
        (cert_serial IS NULL) = (cert_issuer_key_id IS NULL) AND (cert_serial IS NULL) = (cert_issued_at IS NULL))
);

-- Invites: the state machine for every role.
-- +goose StatementBegin
CREATE FUNCTION sakuraops.enrollment_invites_guard() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = sakuraops, pg_catalog AS $$
DECLARE
    a sakuraops.enrollment_attempts%ROWTYPE;
    ist text;
    ihost uuid;
    deadline timestamptz;
BEGIN
    IF TG_OP = 'DELETE' OR TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'enrollment invites are never deleted' USING ERRCODE = '23514', CONSTRAINT = 'enrollment_invites_no_delete';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'issued' OR NEW.claimed_at IS NOT NULL OR NEW.agent_id IS NOT NULL OR NEW.mismatches <> 0 THEN
            RAISE EXCEPTION 'an invite starts issued and empty' USING ERRCODE = '23514', CONSTRAINT = 'enrollment_invites_starts_issued';
        END IF;
        RETURN NEW;
    END IF;
    -- UPDATE. What was fixed at creation never changes.
    IF NEW.id <> OLD.id OR NEW.host_id <> OLD.host_id OR NEW.token_hash <> OLD.token_hash OR NEW.created_at <> OLD.created_at
       OR NEW.created_by <> OLD.created_by OR NEW.expires_at <> OLD.expires_at THEN
        RAISE EXCEPTION 'the binding of an invite is immutable' USING ERRCODE = '23514', CONSTRAINT = 'enrollment_invites_immutable';
    END IF;
    -- Set-once columns: once a value is there it stays.
    IF (OLD.claimed_at IS NOT NULL AND NEW.claimed_at IS DISTINCT FROM OLD.claimed_at)
       OR (OLD.pending_at IS NOT NULL AND NEW.pending_at IS DISTINCT FROM OLD.pending_at)
       OR (OLD.approved_at IS NOT NULL AND NEW.approved_at IS DISTINCT FROM OLD.approved_at)
       OR (OLD.approved_by IS NOT NULL AND NEW.approved_by IS DISTINCT FROM OLD.approved_by)
       OR (OLD.agent_id IS NOT NULL AND NEW.agent_id IS DISTINCT FROM OLD.agent_id)
       OR (OLD.activated_at IS NOT NULL AND NEW.activated_at IS DISTINCT FROM OLD.activated_at)
       OR (OLD.closed_at IS NOT NULL AND NEW.closed_at IS DISTINCT FROM OLD.closed_at)
       OR (OLD.closed_reason IS NOT NULL AND NEW.closed_reason IS DISTINCT FROM OLD.closed_reason)
       OR (OLD.closed_by IS NOT NULL AND NEW.closed_by IS DISTINCT FROM OLD.closed_by) THEN
        RAISE EXCEPTION 'a recorded step of an invite cannot change' USING ERRCODE = '23514', CONSTRAINT = 'enrollment_invites_set_once';
    END IF;
    IF NEW.mismatches < OLD.mismatches OR NEW.mismatches > OLD.mismatches + 1 THEN
        RAISE EXCEPTION 'the mismatch counter only grows by one' USING ERRCODE = '23514', CONSTRAINT = 'enrollment_invites_mismatches';
    END IF;
    IF NEW.state = OLD.state THEN
        RETURN NEW; -- the counter and updated_at only
    END IF;
    IF NOT (
           (OLD.state = 'issued'               AND NEW.state IN ('claimed', 'expired', 'revoked'))
        OR (OLD.state = 'claimed'              AND NEW.state IN ('pending_verification', 'expired', 'revoked', 'rejected'))
        OR (OLD.state = 'pending_verification' AND NEW.state IN ('approved', 'expired', 'revoked', 'rejected'))
        OR (OLD.state = 'approved'             AND NEW.state IN ('active', 'expired', 'revoked'))
    ) THEN
        RAISE EXCEPTION 'illegal enrollment state transition' USING ERRCODE = '23514', CONSTRAINT = 'enrollment_invites_transition';
    END IF;
    SELECT * INTO a FROM sakuraops.enrollment_attempts WHERE invite_id = NEW.id;
    IF NEW.state = 'claimed' THEN
        -- The token is consumed by this one transition, and only before the claim deadline.
        IF NEW.claimed_at IS NULL OR NEW.claimed_at < NEW.created_at OR clock_timestamp() >= NEW.expires_at THEN
            RAISE EXCEPTION 'the invite is expired or the claim time is missing' USING ERRCODE = '23514', CONSTRAINT = 'enrollment_invites_claim_deadline';
        END IF;
    ELSIF NEW.state = 'pending_verification' THEN
        IF NOT FOUND OR NEW.pending_at IS NULL OR NEW.pending_at < NEW.claimed_at THEN
            RAISE EXCEPTION 'pending verification needs the claim attempt' USING ERRCODE = '23514', CONSTRAINT = 'enrollment_invites_needs_attempt';
        END IF;
    ELSIF NEW.state = 'approved' THEN
        -- Approval: before the attempt credential expires, with an identity that is active, of this host, created for it.
        IF NOT FOUND OR clock_timestamp() >= a.credential_expires_at OR NEW.approved_at < NEW.pending_at THEN
            RAISE EXCEPTION 'the attempt has expired' USING ERRCODE = '23514', CONSTRAINT = 'enrollment_invites_approve_deadline';
        END IF;
        SELECT state, host_id INTO ist, ihost FROM sakuraops.agent_identities WHERE id = NEW.agent_id;
        IF ist IS DISTINCT FROM 'active' OR ihost IS DISTINCT FROM NEW.host_id THEN
            RAISE EXCEPTION 'approval needs an active identity of the host' USING ERRCODE = '23514', CONSTRAINT = 'enrollment_invites_approve_identity';
        END IF;
    ELSIF NEW.state = 'active' THEN
        -- Only a stream the gateway accepted after mTLS and Hello makes an enrollment active.
        IF NOT EXISTS (SELECT 1 FROM sakuraops.agent_connections c WHERE c.agent_id = NEW.agent_id AND c.host_id = NEW.host_id AND c.epoch >= 1) THEN
            RAISE EXCEPTION 'an enrollment becomes active only after an accepted agent connection' USING ERRCODE = '23514', CONSTRAINT = 'enrollment_invites_active_proof';
        END IF;
    ELSIF NEW.state = 'expired' THEN
        -- Only once the deadline has passed: the claim deadline before a claim, the attempt's deadline after it.
        deadline := CASE WHEN a.id IS NULL THEN NEW.expires_at ELSE a.credential_expires_at END;
        IF OLD.state = 'approved' AND a.cert_serial IS NOT NULL THEN
            RAISE EXCEPTION 'an enrollment whose certificate was issued waits for the connection or a revoke' USING ERRCODE = '23514', CONSTRAINT = 'enrollment_invites_expire_issued';
        END IF;
        IF NEW.closed_at IS NULL OR clock_timestamp() < deadline THEN
            RAISE EXCEPTION 'an enrollment expires only after its deadline' USING ERRCODE = '23514', CONSTRAINT = 'enrollment_invites_expire_early';
        END IF;
    ELSIF NEW.state = 'rejected' AND NEW.mismatches < 3 THEN
        RAISE EXCEPTION 'an enrollment is rejected after three fingerprint mismatches' USING ERRCODE = '23514', CONSTRAINT = 'enrollment_invites_reject_early';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER enrollment_invites_guard BEFORE INSERT OR UPDATE OR DELETE ON sakuraops.enrollment_invites
    FOR EACH ROW EXECUTE FUNCTION sakuraops.enrollment_invites_guard();
CREATE TRIGGER enrollment_invites_no_truncate BEFORE TRUNCATE ON sakuraops.enrollment_invites
    FOR EACH STATEMENT EXECUTE FUNCTION sakuraops.enrollment_invites_guard();

-- Attempts: insert only while the invite is claimed at that very moment; afterwards only the challenge and, once, the issued
-- certificate's reference change.
-- +goose StatementBegin
CREATE FUNCTION sakuraops.enrollment_attempts_guard() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = sakuraops, pg_catalog AS $$
DECLARE
    inv sakuraops.enrollment_invites%ROWTYPE;
BEGIN
    IF TG_OP = 'DELETE' OR TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'enrollment attempts are never deleted' USING ERRCODE = '23514', CONSTRAINT = 'enrollment_attempts_no_delete';
    END IF;
    IF TG_OP = 'INSERT' THEN
        SELECT * INTO inv FROM sakuraops.enrollment_invites WHERE id = NEW.invite_id;
        IF NOT FOUND OR inv.state <> 'claimed' OR inv.host_id <> NEW.host_id OR inv.claimed_at IS DISTINCT FROM NEW.created_at THEN
            RAISE EXCEPTION 'an attempt exists only for an invite claimed in the same step' USING ERRCODE = '23514', CONSTRAINT = 'enrollment_attempts_invite_claimed';
        END IF;
        IF NEW.nonce_hash IS NOT NULL OR NEW.cert_serial IS NOT NULL THEN
            RAISE EXCEPTION 'an attempt starts without a challenge or a certificate' USING ERRCODE = '23514', CONSTRAINT = 'enrollment_attempts_starts_empty';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.id <> OLD.id OR NEW.invite_id <> OLD.invite_id OR NEW.host_id <> OLD.host_id OR NEW.credential_hash <> OLD.credential_hash
       OR NEW.created_at <> OLD.created_at OR NEW.credential_expires_at <> OLD.credential_expires_at OR NEW.csr_pem <> OLD.csr_pem
       OR NEW.key_fingerprint <> OLD.key_fingerprint OR NEW.source_addr <> OLD.source_addr THEN
        RAISE EXCEPTION 'an attempt is bound to its key and cannot change' USING ERRCODE = '23514', CONSTRAINT = 'enrollment_attempts_immutable';
    END IF;
    IF OLD.cert_serial IS NOT NULL AND (NEW.cert_serial IS DISTINCT FROM OLD.cert_serial OR NEW.cert_issuer_key_id IS DISTINCT FROM OLD.cert_issuer_key_id
       OR NEW.cert_issued_at IS DISTINCT FROM OLD.cert_issued_at) THEN
        RAISE EXCEPTION 'the issued certificate is recorded once' USING ERRCODE = '23514', CONSTRAINT = 'enrollment_attempts_cert_once';
    END IF;
    IF NEW.cert_serial IS NOT NULL AND OLD.cert_serial IS NULL THEN
        SELECT * INTO inv FROM sakuraops.enrollment_invites WHERE id = NEW.invite_id;
        IF inv.state <> 'approved' THEN
            RAISE EXCEPTION 'a certificate is recorded only for an approved enrollment' USING ERRCODE = '23514', CONSTRAINT = 'enrollment_attempts_cert_state';
        END IF;
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER enrollment_attempts_guard BEFORE INSERT OR UPDATE OR DELETE ON sakuraops.enrollment_attempts
    FOR EACH ROW EXECUTE FUNCTION sakuraops.enrollment_attempts_guard();
CREATE TRIGGER enrollment_attempts_no_truncate BEFORE TRUNCATE ON sakuraops.enrollment_attempts
    FOR EACH STATEMENT EXECUTE FUNCTION sakuraops.enrollment_attempts_guard();

-- Cascades. SECURITY DEFINER (owner = migrator): the actor of the original statement may not hold the privileges.
-- A retired host closes its open invites (the identity cascade of the retire runs first and may already have closed the approved one).
-- +goose StatementBegin
CREATE FUNCTION sakuraops.enrollment_on_host_change() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = sakuraops, pg_catalog AS $$
DECLARE
    r record;
BEGIN
    IF NEW.state = 'retired' AND OLD.state <> 'retired' THEN
        FOR r IN SELECT id FROM sakuraops.enrollment_invites WHERE host_id = NEW.id AND state IN ('issued', 'claimed', 'pending_verification', 'approved') FOR UPDATE LOOP
            UPDATE sakuraops.enrollment_invites SET state = 'revoked', closed_at = NEW.updated_at, closed_reason = 'host_retired', updated_at = NEW.updated_at WHERE id = r.id;
            INSERT INTO sakuraops.audit_events (occurred_at, actor_user_id, action, result, code, details)
            VALUES (NEW.updated_at, NULL, 'enrollment.revoke', 'success', 'host_retired',
                    jsonb_build_object('enrollment_id', r.id::text, 'host_id', NEW.id::text, 'cause', 'host_retire'));
        END LOOP;
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE TRIGGER enrollment_on_host_change AFTER UPDATE OF state ON sakuraops.hosts
    FOR EACH ROW EXECUTE FUNCTION sakuraops.enrollment_on_host_change();

-- A revoked identity closes the approved enrollment that created it (an active one is history).
-- +goose StatementBegin
CREATE FUNCTION sakuraops.enrollment_on_identity_revoked() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = sakuraops, pg_catalog AS $$
DECLARE
    r record;
BEGIN
    IF NEW.state = 'revoked' AND OLD.state = 'active' THEN
        FOR r IN SELECT id, host_id FROM sakuraops.enrollment_invites WHERE agent_id = NEW.id AND state = 'approved' FOR UPDATE LOOP
            UPDATE sakuraops.enrollment_invites SET state = 'revoked', closed_at = NEW.revoked_at, closed_reason = 'identity_revoked', updated_at = NEW.revoked_at WHERE id = r.id;
            INSERT INTO sakuraops.audit_events (occurred_at, actor_user_id, action, result, code, details)
            VALUES (NEW.revoked_at, NULL, 'enrollment.revoke', 'success', 'identity_revoked',
                    jsonb_build_object('enrollment_id', r.id::text, 'host_id', r.host_id::text, 'agent_id', NEW.id::text, 'cause', 'identity_revoke'));
        END LOOP;
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE TRIGGER enrollment_on_identity_revoked AFTER UPDATE OF state ON sakuraops.agent_identities
    FOR EACH ROW EXECUTE FUNCTION sakuraops.enrollment_on_identity_revoked();

-- Activation: the first stream the gateway accepts for the agent of an approved enrollment. The gateway has no grant on these
-- tables; this trigger is the only way it can matter to them, and only through its own agent_connections row.
-- +goose StatementBegin
CREATE FUNCTION sakuraops.enrollment_on_connection() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = sakuraops, pg_catalog AS $$
DECLARE
    r record;
    now_ timestamptz := clock_timestamp();
BEGIN
    IF NEW.epoch > OLD.epoch THEN
        FOR r IN SELECT id, host_id FROM sakuraops.enrollment_invites WHERE agent_id = NEW.agent_id AND state = 'approved' FOR UPDATE LOOP
            UPDATE sakuraops.enrollment_invites SET state = 'active', activated_at = now_, updated_at = now_ WHERE id = r.id;
            UPDATE sakuraops.hosts SET state = 'active', policy_rev = policy_rev + 1, updated_at = now_ WHERE id = r.host_id AND state = 'pending';
            INSERT INTO sakuraops.audit_events (occurred_at, actor_user_id, action, result, code, details)
            VALUES (now_, NULL, 'enrollment.activate', 'success', 'ok',
                    jsonb_build_object('enrollment_id', r.id::text, 'host_id', r.host_id::text, 'agent_id', NEW.agent_id::text));
        END LOOP;
    END IF;
    RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE TRIGGER enrollment_on_connection AFTER UPDATE ON sakuraops.agent_connections
    FOR EACH ROW EXECUTE FUNCTION sakuraops.enrollment_on_connection();

REVOKE ALL ON FUNCTION sakuraops.enrollment_invites_guard(), sakuraops.enrollment_attempts_guard(), sakuraops.enrollment_on_host_change(),
    sakuraops.enrollment_on_identity_revoked(), sakuraops.enrollment_on_connection() FROM PUBLIC;

-- Audit vocabulary. enrollment.claim and enrollment.cert_fetch (EVERY delivery of the certificate, the first and each repeat) are written by the hub's agent-facing listener (no actor: the
-- caller is a host holding a token or an attempt credential, never a user); activation and the cascades by the triggers above.
ALTER TABLE sakuraops.audit_events DROP CONSTRAINT audit_events_action_check;
ALTER TABLE sakuraops.audit_events ADD CONSTRAINT audit_events_action_check CHECK (action IN
    ('auth.login', 'auth.logout', 'auth.bootstrap', 'auth.reauth', 'auth.unlock', 'auth.break_glass',
     'user.create', 'user.disable', 'user.enable', 'role.grant', 'role.revoke', 'group.create', 'authz.denied',
     'token.create', 'token.revoke', 'settings.update', 'auth.password_change', 'user.password_reset',
     'host.create', 'host.update', 'host.env_change', 'host.retire', 'host.suspend', 'host.resume',
     'host.group_add', 'host.group_remove', 'host.profile_assign',
     'task.import', 'task.draft_update', 'task.draft_delete', 'task.publish', 'task.retire',
     'plan.create', 'plan.cancel',
     'agent.identity_create', 'agent.cert_issue', 'agent.revoke', 'agent.freeze_clear',
     'run.create', 'run.cancel',
     'audit.prune',
     'enrollment.create', 'enrollment.claim', 'enrollment.approve', 'enrollment.revoke', 'enrollment.reject',
     'enrollment.expire', 'enrollment.activate', 'enrollment.cert_fetch'));

-- Grants. Only the hub. The hub cannot set 'active' (no grant on activated_at) and cannot touch a certificate.
GRANT SELECT, INSERT ON sakuraops.enrollment_invites TO sakuraops_app;
GRANT UPDATE (state, claimed_at, pending_at, approved_at, approved_by, agent_id, closed_at, closed_reason, closed_by, mismatches, updated_at)
    ON sakuraops.enrollment_invites TO sakuraops_app;
GRANT SELECT, INSERT ON sakuraops.enrollment_attempts TO sakuraops_app;
GRANT UPDATE (nonce_hash, nonce_expires_at, cert_issuer_key_id, cert_serial, cert_issued_at) ON sakuraops.enrollment_attempts TO sakuraops_app;
