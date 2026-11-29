-- +goose Up
-- Agent identity, agent certificates and the issuer journal (NEXT-017a). Forward-only; rollback is restore from
-- backup (docs/dev/database.md). Design: docs/dev/issuer.md, docs/05-enrollment.md, docs/13-agent-protocol.md, docs/22-data-model.md.
--
-- * agent_identities   one row per agent identity (id = agent_id). A host has at most one ACTIVE identity (partial
--                      unique index); a revoked identity is terminal and a new one can be created for the same host.
--                      The host binding is immutable. Revoking an identity revokes all its certificates in the same
--                      statement (trigger), so no code path can revoke one without the other.
-- * agent_certificates one row per issued certificate: (issuer_key_id, serial) is the key a gateway looks up. Written
--                      ONLY by the issuer process (role sakuraops_issuer, INSERT); the hub may change nothing but the
--                      two revocation columns, once. The row repeats host_id and a composite foreign key ties it to the
--                      identity's own host, so a certificate can never name a host other than its identity's.
-- * issuer_journal     the issuer's own append-only trail of what it issued, for which agent and host, with which key
--                      fingerprint and which peer uid asked. Like signer_journal (00011) it is the issuer's audit
--                      trail; the hub writes identity creation and revocation to audit_events (agent.identity_create,
--                      agent.revoke) because those are operator actions, while issuance is a machine action of a
--                      process that has no audit_events grant.
--
-- Race between issuing and revoking: the certificate insert trigger takes FOR SHARE on the host and the identity
-- (it is SECURITY DEFINER, because the issuer role has no UPDATE privilege and so cannot lock rows itself). A
-- concurrent revoke then either waits for the issuance to commit and revokes the new certificate too (its cascade runs
-- after the lock is released and sees it), or commits first and the issuance is refused. No certificate can be
-- issued to an identity that is revoked when the issuing transaction commits.
--
-- ROLE sakuraops_issuer. It is created by db/bootstrap/roles.sql (a migration cannot CREATE ROLE), so the
-- bootstrap must have run (it is idempotent) before this migration; the migration refuses otherwise.

-- +goose StatementBegin
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sakuraops_issuer') THEN
        RAISE EXCEPTION 'role sakuraops_issuer does not exist: run db/bootstrap/roles.sql (idempotent) before migrating'
            USING ERRCODE = 'undefined_object';
    END IF;
END $$;
-- +goose StatementEnd

CREATE TABLE sakuraops.agent_identities (
    id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    host_id         uuid        NOT NULL REFERENCES sakuraops.hosts (id),
    state           text        NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'revoked')),
    created_at      timestamptz NOT NULL DEFAULT now(),
    created_by      uuid        REFERENCES sakuraops.users (id),
    revoked_at      timestamptz,
    revoked_by      uuid        REFERENCES sakuraops.users (id),
    -- Closed vocabulary, never free text.
    revoked_reason  text        CHECK (revoked_reason IN ('key_compromise', 'host_compromise', 'decommissioned', 'replaced', 'registered_in_error', 'other')),
    CONSTRAINT agent_identities_revoked_fields CHECK (
        (state = 'revoked') = (revoked_at IS NOT NULL) AND (state = 'revoked') = (revoked_reason IS NOT NULL)),
    CONSTRAINT agent_identities_revoked_by_needs_at CHECK (revoked_by IS NULL OR revoked_at IS NOT NULL),
    -- Target of the composite foreign key of agent_certificates.
    CONSTRAINT agent_identities_id_host UNIQUE (id, host_id)
);
-- One active identity per host: the second POST for a host with a live identity is a unique violation.
CREATE UNIQUE INDEX agent_identities_one_active_per_host ON sakuraops.agent_identities (host_id) WHERE state = 'active';
CREATE INDEX agent_identities_host_idx ON sakuraops.agent_identities (host_id, created_at DESC);

CREATE TABLE sakuraops.agent_certificates (
    -- issuer_key_id: sha256: + hex of the SHA-256 of the issuing CA's SubjectPublicKeyInfo (docs/dev/issuer.md).
    issuer_key_id   text        NOT NULL CHECK (issuer_key_id ~ '^sha256:[0-9a-f]{64}$'),
    -- 128 random bits, 32 lower-case hex digits.
    serial          text        NOT NULL CHECK (serial ~ '^[0-9a-f]{32}$'),
    agent_id        uuid        NOT NULL,
    host_id         uuid        NOT NULL,
    -- SHA-256 of the SubjectPublicKeyInfo of the agent's key. Unique: a key is never certified twice.
    key_fingerprint text        NOT NULL UNIQUE CHECK (key_fingerprint ~ '^sha256:[0-9a-f]{64}$'),
    not_before      timestamptz NOT NULL,
    not_after       timestamptz NOT NULL,
    issued_at       timestamptz NOT NULL DEFAULT now(),
    -- The public certificate (DER), as issued: for the audit trail and for re-delivery; never a key.
    cert_der        bytea       NOT NULL CHECK (octet_length(cert_der) BETWEEN 100 AND 4096),
    revoked_at      timestamptz,
    revoked_reason  text        CHECK (revoked_reason IN ('key_compromise', 'host_compromise', 'decommissioned', 'replaced', 'registered_in_error', 'other')),
    PRIMARY KEY (issuer_key_id, serial),
    CONSTRAINT agent_certificates_identity FOREIGN KEY (agent_id, host_id) REFERENCES sakuraops.agent_identities (id, host_id),
    CONSTRAINT agent_certificates_validity CHECK (not_after > not_before AND not_after <= not_before + interval '30 days'),
    CONSTRAINT agent_certificates_revoked_pair CHECK ((revoked_at IS NULL) = (revoked_reason IS NULL))
);
CREATE INDEX agent_certificates_agent_idx ON sakuraops.agent_certificates (agent_id, issued_at DESC);
CREATE INDEX agent_certificates_expiry_idx ON sakuraops.agent_certificates (not_after) WHERE revoked_at IS NULL;

CREATE TABLE sakuraops.issuer_journal (
    id              bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    issuer_key_id   text        NOT NULL CHECK (issuer_key_id ~ '^sha256:[0-9a-f]{64}$'),
    serial          text        NOT NULL CHECK (serial ~ '^[0-9a-f]{32}$'),
    agent_id        uuid        NOT NULL,
    host_id         uuid        NOT NULL,
    key_fingerprint text        NOT NULL CHECK (key_fingerprint ~ '^sha256:[0-9a-f]{64}$'),
    cert_sha256     text        NOT NULL CHECK (cert_sha256 ~ '^sha256:[0-9a-f]{64}$'),
    not_before      timestamptz NOT NULL,
    not_after       timestamptz NOT NULL,
    -- The uid that asked (SO_PEERCRED of the issuer's socket). Not a person: the caller is the hub's process.
    peer_uid        bigint      NOT NULL CHECK (peer_uid >= 0),
    issued_at       timestamptz NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT issuer_journal_one_per_cert UNIQUE (issuer_key_id, serial),
    CONSTRAINT issuer_journal_cert FOREIGN KEY (issuer_key_id, serial) REFERENCES sakuraops.agent_certificates (issuer_key_id, serial)
);

-- Identities. SECURITY DEFINER (owner = migrator, fixed search_path) so that the row locks and the cascade do not
-- depend on the caller's privileges.
-- +goose StatementBegin
CREATE FUNCTION sakuraops.agent_identities_guard() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = sakuraops, pg_catalog AS $$
DECLARE
    hs text;
BEGIN
    IF TG_OP = 'DELETE' OR TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'agent identities are never deleted' USING ERRCODE = '23514', CONSTRAINT = 'agent_identities_no_delete';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'active' THEN
            RAISE EXCEPTION 'an identity starts active' USING ERRCODE = '23514', CONSTRAINT = 'agent_identities_starts_active';
        END IF;
        SELECT state INTO hs FROM sakuraops.hosts WHERE id = NEW.host_id FOR SHARE;
        IF hs IS NOT NULL AND hs NOT IN ('pending', 'active') THEN
            RAISE EXCEPTION 'the host is not eligible for an agent identity' USING ERRCODE = '23514', CONSTRAINT = 'agent_identities_host_state';
        END IF;
        RETURN NEW;
    END IF;
    -- UPDATE
    IF NEW.id <> OLD.id OR NEW.host_id <> OLD.host_id OR NEW.created_at <> OLD.created_at
       OR NEW.created_by IS DISTINCT FROM OLD.created_by THEN
        RAISE EXCEPTION 'the host binding and creation of an identity are immutable' USING ERRCODE = '23514', CONSTRAINT = 'agent_identities_immutable';
    END IF;
    IF OLD.state = 'revoked' THEN
        RAISE EXCEPTION 'a revoked identity is terminal' USING ERRCODE = '23514', CONSTRAINT = 'agent_identities_revoked_terminal';
    END IF;
    IF NEW.state = 'revoked' THEN
        -- Revoking an identity revokes every certificate it has, in this statement's transaction.
        UPDATE sakuraops.agent_certificates SET revoked_at = NEW.revoked_at, revoked_reason = NEW.revoked_reason
         WHERE agent_id = NEW.id AND revoked_at IS NULL;
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER agent_identities_guard BEFORE INSERT OR UPDATE OR DELETE ON sakuraops.agent_identities
    FOR EACH ROW EXECUTE FUNCTION sakuraops.agent_identities_guard();
CREATE TRIGGER agent_identities_no_truncate BEFORE TRUNCATE ON sakuraops.agent_identities
    FOR EACH STATEMENT EXECUTE FUNCTION sakuraops.agent_identities_guard();

-- Certificates: insert only while host and identity are live; afterwards only the revocation pair can change, once.
-- +goose StatementBegin
CREATE FUNCTION sakuraops.agent_certificates_guard() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = sakuraops, pg_catalog AS $$
DECLARE
    hs text;
    ist text;
    ihost uuid;
BEGIN
    IF TG_OP = 'DELETE' OR TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'agent certificates are never deleted' USING ERRCODE = '23514', CONSTRAINT = 'agent_certificates_no_delete';
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.revoked_at IS NOT NULL THEN
            RAISE EXCEPTION 'a certificate is issued unrevoked' USING ERRCODE = '23514', CONSTRAINT = 'agent_certificates_issued_unrevoked';
        END IF;
        -- Lock order: host, then identity (the same order as every other writer).
        SELECT state INTO hs FROM sakuraops.hosts WHERE id = NEW.host_id FOR SHARE;
        IF hs IS NULL OR hs NOT IN ('pending', 'active') THEN
            RAISE EXCEPTION 'the host is not eligible for a certificate' USING ERRCODE = '23514', CONSTRAINT = 'agent_certificates_host_state';
        END IF;
        SELECT state, host_id INTO ist, ihost FROM sakuraops.agent_identities WHERE id = NEW.agent_id FOR SHARE;
        IF ist IS DISTINCT FROM 'active' OR ihost IS DISTINCT FROM NEW.host_id THEN
            RAISE EXCEPTION 'the identity is not active' USING ERRCODE = '23514', CONSTRAINT = 'agent_certificates_identity_active';
        END IF;
        RETURN NEW;
    END IF;
    -- UPDATE: everything but the revocation pair is frozen; a revocation is final.
    IF NEW.issuer_key_id <> OLD.issuer_key_id OR NEW.serial <> OLD.serial OR NEW.agent_id <> OLD.agent_id OR NEW.host_id <> OLD.host_id
       OR NEW.key_fingerprint <> OLD.key_fingerprint OR NEW.not_before <> OLD.not_before OR NEW.not_after <> OLD.not_after
       OR NEW.issued_at <> OLD.issued_at OR NEW.cert_der <> OLD.cert_der THEN
        RAISE EXCEPTION 'an issued certificate is immutable' USING ERRCODE = '23514', CONSTRAINT = 'agent_certificates_immutable';
    END IF;
    IF OLD.revoked_at IS NOT NULL THEN
        RAISE EXCEPTION 'a revoked certificate cannot change' USING ERRCODE = '23514', CONSTRAINT = 'agent_certificates_revoked_final';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER agent_certificates_guard BEFORE INSERT OR UPDATE OR DELETE ON sakuraops.agent_certificates
    FOR EACH ROW EXECUTE FUNCTION sakuraops.agent_certificates_guard();
CREATE TRIGGER agent_certificates_no_truncate BEFORE TRUNCATE ON sakuraops.agent_certificates
    FOR EACH STATEMENT EXECUTE FUNCTION sakuraops.agent_certificates_guard();

-- Journal: append only for every role; the row must agree with the certificate row it describes.
-- +goose StatementBegin
CREATE FUNCTION sakuraops.issuer_journal_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    c sakuraops.agent_certificates%ROWTYPE;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'the issuer journal is append only' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    SELECT * INTO c FROM sakuraops.agent_certificates WHERE issuer_key_id = NEW.issuer_key_id AND serial = NEW.serial;
    IF NOT FOUND
       OR c.agent_id <> NEW.agent_id OR c.host_id <> NEW.host_id OR c.key_fingerprint <> NEW.key_fingerprint
       OR c.not_before <> NEW.not_before OR c.not_after <> NEW.not_after
       OR NEW.cert_sha256 <> 'sha256:' || encode(sha256(c.cert_der), 'hex') THEN
        RAISE EXCEPTION 'journal row does not match its certificate' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER issuer_journal_guard BEFORE INSERT OR UPDATE OR DELETE ON sakuraops.issuer_journal
    FOR EACH ROW EXECUTE FUNCTION sakuraops.issuer_journal_guard();
CREATE TRIGGER issuer_journal_no_truncate BEFORE TRUNCATE ON sakuraops.issuer_journal
    FOR EACH STATEMENT EXECUTE FUNCTION sakuraops.issuer_journal_guard();

REVOKE ALL ON FUNCTION sakuraops.agent_identities_guard(), sakuraops.agent_certificates_guard() FROM PUBLIC;

-- Audit: operator actions on identities. agent.cert_issue is reserved for the enrollment flow (P08), whose hub-side
-- approval is an operator action; the issuer process itself writes no audit_events row (it has no grant) and
-- records every issuance in issuer_journal.
ALTER TABLE sakuraops.audit_events DROP CONSTRAINT audit_events_action_check;
ALTER TABLE sakuraops.audit_events ADD CONSTRAINT audit_events_action_check CHECK (action IN
    ('auth.login', 'auth.logout', 'auth.bootstrap', 'auth.reauth', 'auth.unlock', 'auth.break_glass',
     'user.create', 'user.disable', 'user.enable', 'role.grant', 'role.revoke', 'group.create', 'authz.denied',
     'token.create', 'token.revoke', 'settings.update', 'auth.password_change', 'user.password_reset',
     'host.create', 'host.update', 'host.env_change', 'host.retire', 'host.suspend', 'host.resume',
     'host.group_add', 'host.group_remove', 'host.profile_assign',
     'task.import', 'task.draft_update', 'task.draft_delete', 'task.publish', 'task.retire',
     'plan.create', 'plan.cancel',
     'agent.identity_create', 'agent.cert_issue', 'agent.revoke'));

-- Grants.
-- The hub (sakuraops_app) creates identities, revokes them (the two columns, and through the trigger the certificate
-- revocation pair) and reads everything; it can neither insert nor otherwise change a certificate, so the hub holds
-- no way to mint a certificate and no CA key.
GRANT SELECT, INSERT ON sakuraops.agent_identities TO sakuraops_app;
GRANT UPDATE (state, revoked_at, revoked_by, revoked_reason) ON sakuraops.agent_identities TO sakuraops_app;
GRANT SELECT ON sakuraops.agent_certificates, sakuraops.issuer_journal TO sakuraops_app;
GRANT UPDATE (revoked_at, revoked_reason) ON sakuraops.agent_certificates TO sakuraops_app;

-- The issuer reads the identity and the minimum of the host (state and env: lab-only by default) and appends its two
-- tables. No UPDATE anywhere (so it cannot revoke or un-revoke), no audit_events, no DDL.
GRANT SELECT ON sakuraops.agent_identities TO sakuraops_issuer;
GRANT SELECT (id, state, env) ON sakuraops.hosts TO sakuraops_issuer;
GRANT SELECT, INSERT ON sakuraops.agent_certificates, sakuraops.issuer_journal TO sakuraops_issuer;
