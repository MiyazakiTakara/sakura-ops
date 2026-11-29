-- +goose Up
-- Scoped API tokens for the CLI and scripts (NEXT-008, part 2). Forward-only.
-- Only SHA-256(token) is stored; the token is shown once at creation. A token carries an
-- explicit permission subset (the vocabulary of internal/authz, token-eligible permissions
-- only), an explicit expiry of at most 90 days, and the user revision it was issued under:
-- it stops working when the user is disabled or the revision changes (docs/15).

CREATE TABLE sakuraops.api_tokens (
    id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id       uuid        NOT NULL REFERENCES sakuraops.users (id),
    name          text        NOT NULL CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$'),
    token_hash    bytea       NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    -- Mirrors Permission.TokenEligible() in internal/authz; administration is session-only.
    permissions   text[]      NOT NULL CHECK (
                      cardinality(permissions) BETWEEN 1 AND 12
                      AND permissions <@ ARRAY['host.read', 'run.plan', 'run.plan.change', 'run.approve', 'run.cancel.own',
                                               'run.cancel.any', 'task.write', 'task.publish', 'ssh.session']::text[]),
    user_revision bigint      NOT NULL,
    created_at    timestamptz NOT NULL,
    expires_at    timestamptz NOT NULL,
    last_used_at  timestamptz,
    revoked_at    timestamptz,
    revoke_reason text        CHECK (revoke_reason IN ('user', 'admin')),
    CONSTRAINT api_tokens_expiry CHECK (expires_at > created_at AND expires_at <= created_at + interval '90 days'),
    CONSTRAINT api_tokens_revoke_pair CHECK ((revoked_at IS NULL) = (revoke_reason IS NULL))
);

CREATE INDEX api_tokens_user_idx ON sakuraops.api_tokens (user_id, created_at DESC);

ALTER TABLE sakuraops.audit_events DROP CONSTRAINT audit_events_action_check;
ALTER TABLE sakuraops.audit_events ADD CONSTRAINT audit_events_action_check CHECK (action IN
    ('auth.login', 'auth.logout', 'auth.bootstrap', 'auth.reauth', 'auth.unlock', 'auth.break_glass',
     'user.create', 'user.disable', 'user.enable', 'role.grant', 'role.revoke', 'group.create', 'authz.denied',
     'token.create', 'token.revoke'));

-- The runtime role creates tokens and may only touch their usage and revocation state.
GRANT SELECT, INSERT ON sakuraops.api_tokens TO sakuraops_app;
GRANT UPDATE (last_used_at, revoked_at, revoke_reason) ON sakuraops.api_tokens TO sakuraops_app;
