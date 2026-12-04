-- +goose Up
-- Certificate renewal (NEXT-027, issue #31). Forward-only; rollback is restore from backup (docs/dev/database.md). Design: docs/dev/cert-lifecycle.md.
--
-- A renewal certifies the SAME key again (the agent proves possession with a CSR and the issuer binds the request to the presenting
-- certificate's serial). Until now a key was certified once, ever (UNIQUE key_fingerprint). The rule stays for every ISSUANCE and is
-- relaxed only for a RENEWAL ROW, which the database forces to be the direct successor of an unrevoked certificate of the same agent,
-- host and key:
--
-- * renewed_from_*   the predecessor (self-referencing foreign key), set once at insert, immutable.
-- * one successor    a unique index on the predecessor: a certificate is renewed at most once (a lost reply is answered with the same
--                    successor, so a retry is idempotent and the chain does not branch).
-- * key uniqueness   the partial unique index below keeps `agent_certificates_key_fingerprint_key` (same name, same error mapping) for
--                    every row that is not a renewal. A renewal row carries its predecessor's fingerprint (trigger), and the root of
--                    every chain is an issuance, so a fingerprint still belongs to exactly one agent.
--
-- The database enforces what must hold whoever inserts: predecessor unrevoked AND unexpired, new certificate ends later. The half-life rule (renew only from half of
-- the predecessor's life) is policy of the issuer (internal/issuer: renewal_too_early), deliberately not a trigger.
--
-- No new grant: the issuer keeps SELECT, INSERT on the table (TestRoleGrantMatrix is unchanged), the hub keeps UPDATE (revoked_at,
-- revoked_reason); nobody can write the new columns after the insert.

ALTER TABLE sakuraops.agent_certificates
    ADD COLUMN renewed_from_issuer_key_id text CHECK (renewed_from_issuer_key_id ~ '^sha256:[0-9a-f]{64}$'),
    ADD COLUMN renewed_from_serial        text CHECK (renewed_from_serial ~ '^[0-9a-f]{32}$'),
    ADD CONSTRAINT agent_certificates_renewed_pair CHECK ((renewed_from_issuer_key_id IS NULL) = (renewed_from_serial IS NULL)),
    ADD CONSTRAINT agent_certificates_renewed_not_self CHECK (renewed_from_serial IS NULL
        OR (renewed_from_issuer_key_id, renewed_from_serial) <> (issuer_key_id, serial)),
    ADD CONSTRAINT agent_certificates_renewed_from FOREIGN KEY (renewed_from_issuer_key_id, renewed_from_serial)
        REFERENCES sakuraops.agent_certificates (issuer_key_id, serial);

CREATE UNIQUE INDEX agent_certificates_one_successor ON sakuraops.agent_certificates (renewed_from_issuer_key_id, renewed_from_serial)
    WHERE renewed_from_serial IS NOT NULL;

ALTER TABLE sakuraops.agent_certificates DROP CONSTRAINT agent_certificates_key_fingerprint_key;
CREATE UNIQUE INDEX agent_certificates_key_fingerprint_key ON sakuraops.agent_certificates (key_fingerprint) WHERE renewed_from_serial IS NULL;

-- The guard: the 00012 function plus the renewal rules. Lock order stays host, identity, then (new) the predecessor certificate.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION sakuraops.agent_certificates_guard() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = sakuraops, pg_catalog AS $$
DECLARE
    hs text;
    ist text;
    ihost uuid;
    pa uuid;
    ph uuid;
    pf text;
    pr timestamptz;
    pna timestamptz;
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
        -- A suspended host is not revoked (docs/13): its agent may keep its certificate current, so that resume finds a working identity. Only a
        -- renewal is allowed on a suspended host, never a first issuance.
        IF hs IS NULL OR NOT (hs IN ('pending', 'active') OR (hs = 'suspended' AND NEW.renewed_from_serial IS NOT NULL)) THEN
            RAISE EXCEPTION 'the host is not eligible for a certificate' USING ERRCODE = '23514', CONSTRAINT = 'agent_certificates_host_state';
        END IF;
        SELECT state, host_id INTO ist, ihost FROM sakuraops.agent_identities WHERE id = NEW.agent_id FOR SHARE;
        IF ist IS DISTINCT FROM 'active' OR ihost IS DISTINCT FROM NEW.host_id THEN
            RAISE EXCEPTION 'the identity is not active' USING ERRCODE = '23514', CONSTRAINT = 'agent_certificates_identity_active';
        END IF;
        IF NEW.renewed_from_serial IS NOT NULL THEN
            -- A renewal: the direct successor of an unrevoked certificate of the same agent, host and key. The row lock makes a
            -- revocation of the predecessor either happen before (this insert is refused) or wait for this transaction.
            SELECT agent_id, host_id, key_fingerprint, revoked_at, not_after INTO pa, ph, pf, pr, pna FROM sakuraops.agent_certificates
             WHERE issuer_key_id = NEW.renewed_from_issuer_key_id AND serial = NEW.renewed_from_serial FOR SHARE;
            IF NOT FOUND OR pa <> NEW.agent_id OR ph <> NEW.host_id OR pf <> NEW.key_fingerprint OR pr IS NOT NULL
               OR pna <= now() OR NEW.not_after <= pna THEN
                RAISE EXCEPTION 'a renewal needs an unrevoked, unexpired predecessor of the same agent, host and key and must end later' USING ERRCODE = '23514', CONSTRAINT = 'agent_certificates_renewal_predecessor';
            END IF;
        END IF;
        RETURN NEW;
    END IF;
    -- UPDATE: everything but the revocation pair is frozen; a revocation is final.
    IF NEW.issuer_key_id <> OLD.issuer_key_id OR NEW.serial <> OLD.serial OR NEW.agent_id <> OLD.agent_id OR NEW.host_id <> OLD.host_id
       OR NEW.key_fingerprint <> OLD.key_fingerprint OR NEW.not_before <> OLD.not_before OR NEW.not_after <> OLD.not_after
       OR NEW.issued_at <> OLD.issued_at OR NEW.cert_der <> OLD.cert_der
       OR NEW.renewed_from_issuer_key_id IS DISTINCT FROM OLD.renewed_from_issuer_key_id
       OR NEW.renewed_from_serial IS DISTINCT FROM OLD.renewed_from_serial THEN
        RAISE EXCEPTION 'an issued certificate is immutable' USING ERRCODE = '23514', CONSTRAINT = 'agent_certificates_immutable';
    END IF;
    IF OLD.revoked_at IS NOT NULL THEN
        RAISE EXCEPTION 'a revoked certificate cannot change' USING ERRCODE = '23514', CONSTRAINT = 'agent_certificates_revoked_final';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd

-- Audit vocabulary: the operator's revocation of one certificate (and its renewal successors). A renewal itself is the issuer's
-- journal row (issuer_journal), not an audit row: the issuer has no audit grant.
ALTER TABLE sakuraops.audit_events DROP CONSTRAINT audit_events_action_check;
ALTER TABLE sakuraops.audit_events ADD CONSTRAINT audit_events_action_check CHECK (action IN
    ('auth.login', 'auth.logout', 'auth.bootstrap', 'auth.reauth', 'auth.unlock', 'auth.break_glass',
     'user.create', 'user.disable', 'user.enable', 'role.grant', 'role.revoke', 'group.create', 'authz.denied',
     'token.create', 'token.revoke', 'settings.update', 'auth.password_change', 'user.password_reset',
     'host.create', 'host.update', 'host.env_change', 'host.retire', 'host.suspend', 'host.resume',
     'host.group_add', 'host.group_remove', 'host.profile_assign',
     'task.import', 'task.draft_update', 'task.draft_delete', 'task.publish', 'task.retire',
     'plan.create', 'plan.cancel',
     'agent.identity_create', 'agent.cert_issue', 'agent.revoke', 'agent.freeze_clear', 'agent.cert_revoke',
     'run.create', 'run.cancel',
     'audit.prune',
     'enrollment.create', 'enrollment.claim', 'enrollment.approve', 'enrollment.revoke', 'enrollment.reject',
     'enrollment.expire', 'enrollment.activate', 'enrollment.cert_fetch'));
