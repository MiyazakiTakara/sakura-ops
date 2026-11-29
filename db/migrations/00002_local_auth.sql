-- +goose Up
-- Local authentication (NEXT-007): users, server-side sessions, login throttle state
-- and the append-only audit trail. Forward-only; rollback is restore from backup
-- (docs/dev/database.md). Design: docs/22-data-model.md, docs/dev/auth.md.
--
-- Nothing here stores a plaintext secret: users.password_hash is an Argon2id PHC
-- string, sessions.token_hash is SHA-256 of the cookie token, login_throttle keys are
-- SHA-256 digests. RBAC (roles, scopes, groups) arrives with a later migration.

CREATE TABLE sakuraops.users (
    id                  uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    -- Display form as entered (ASCII only, see the check below) and the case-folded
    -- identity used for uniqueness and lookup.
    username            text        NOT NULL CHECK (username ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'),
    username_norm       text        NOT NULL UNIQUE,
    -- NULL for users that will only sign in through OIDC (docs/15); a NULL hash can never log in locally.
    password_hash       text        CHECK (password_hash IS NULL
                                           OR (password_hash LIKE '$argon2id$%' AND char_length(password_hash) <= 512)),
    disabled            boolean     NOT NULL DEFAULT false,
    -- Placeholder for the first administrator created by `sakuraops-server admin bootstrap`.
    -- The RBAC migration turns every is_admin row into a global admin role grant and drops this column.
    is_admin            boolean     NOT NULL DEFAULT false,
    -- Bumped on password, role or disable changes; a session remembers the value it was created
    -- under and stops being valid when it differs (docs/15: unieważnienie po zmianie).
    revision            bigint      NOT NULL DEFAULT 1 CHECK (revision >= 1),
    password_changed_at timestamptz NOT NULL DEFAULT now(),
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT users_username_norm_matches CHECK (username_norm = lower(username))
);

COMMENT ON TABLE sakuraops.users IS 'Local users. username_norm is lower(username); usernames are ASCII so there is no Unicode normalisation to get wrong.';

CREATE TABLE sakuraops.sessions (
    id                  uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    -- SHA-256 of the 256-bit random cookie token. The token itself is never stored.
    -- The CSRF token is HMAC(token, constant) derived per request, so no CSRF secret is stored either.
    token_hash          bytea       NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    user_id             uuid        NOT NULL REFERENCES sakuraops.users (id),
    user_revision       bigint      NOT NULL,
    created_at          timestamptz NOT NULL,
    last_seen_at        timestamptz NOT NULL,
    idle_expires_at     timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL,
    revoked_at          timestamptz,
    revoke_reason       text        CHECK (revoke_reason IN ('logout', 'rotated', 'admin')),
    CONSTRAINT sessions_expiry_order CHECK (idle_expires_at <= absolute_expires_at AND absolute_expires_at > created_at),
    CONSTRAINT sessions_revoke_pair CHECK ((revoked_at IS NULL) = (revoke_reason IS NULL))
);

CREATE INDEX sessions_user_idx ON sakuraops.sessions (user_id) WHERE revoked_at IS NULL;
CREATE INDEX sessions_absolute_expiry_idx ON sakuraops.sessions (absolute_expires_at);

-- One row per throttle subject. key_hash is SHA-256 of the normalised username
-- (scope 'user') or of the client address bucket (scope 'addr'), so the table never
-- holds an attacker-chosen string or an address in clear text.
CREATE TABLE sakuraops.login_throttle (
    scope           text        NOT NULL CHECK (scope IN ('user', 'addr')),
    key_hash        bytea       NOT NULL CHECK (octet_length(key_hash) = 32),
    failures        integer     NOT NULL DEFAULT 0 CHECK (failures >= 0),
    last_failure_at timestamptz,
    locked_until    timestamptz,
    PRIMARY KEY (scope, key_hash)
);

CREATE INDEX login_throttle_last_failure_idx ON sakuraops.login_throttle (last_failure_at);

-- Minimal append-only audit trail. NEXT-008/019 extend it (more actions, details, retention).
-- The application role has INSERT and SELECT only, so it cannot rewrite history.
-- Never store a password, a token, or the username typed into a failed login (it is
-- often a mistyped password): actor_user_id is set only when the account exists.
CREATE TABLE sakuraops.audit_events (
    seq           bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at   timestamptz NOT NULL,
    actor_user_id uuid        REFERENCES sakuraops.users (id),
    action        text        NOT NULL CHECK (action IN
                  ('auth.login', 'auth.logout', 'auth.bootstrap')),
    result        text        NOT NULL CHECK (result IN ('success', 'failure')),
    code          text        NOT NULL CHECK (char_length(code) BETWEEN 1 AND 64),
    client_addr   text        NOT NULL DEFAULT '' CHECK (char_length(client_addr) <= 64),
    request_id    text        NOT NULL DEFAULT '' CHECK (char_length(request_id) <= 64)
);

CREATE INDEX audit_events_actor_idx ON sakuraops.audit_events (actor_user_id, seq DESC);
CREATE INDEX audit_events_time_idx ON sakuraops.audit_events (occurred_at);

-- Explicit grants (there are no default privileges).
GRANT SELECT, INSERT ON sakuraops.users TO sakuraops_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON sakuraops.sessions TO sakuraops_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON sakuraops.login_throttle TO sakuraops_app;
GRANT SELECT, INSERT ON sakuraops.audit_events TO sakuraops_app;
