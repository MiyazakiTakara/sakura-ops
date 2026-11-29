-- +goose Up
-- Password change and reset (NEXT-012). Forward-only; rollback is restore from backup
-- (docs/dev/database.md). Design: docs/dev/auth.md ("Password change and reset").
--
-- * users.must_change_password: set when an administrator creates a user or resets a password
--   with a temporary one; the user may only change the password (and sign out) until it is cleared.
-- * 'password' revoke reason for sessions and API tokens retired by a password change or reset.
-- * Audit actions auth.password_change (self-service) and user.password_reset (administrator).

ALTER TABLE sakuraops.users ADD COLUMN must_change_password boolean NOT NULL DEFAULT false;
GRANT UPDATE (must_change_password) ON sakuraops.users TO sakuraops_app;

ALTER TABLE sakuraops.sessions DROP CONSTRAINT sessions_revoke_reason_check;
ALTER TABLE sakuraops.sessions ADD CONSTRAINT sessions_revoke_reason_check
    CHECK (revoke_reason IN ('logout', 'rotated', 'admin', 'password'));

ALTER TABLE sakuraops.api_tokens DROP CONSTRAINT api_tokens_revoke_reason_check;
ALTER TABLE sakuraops.api_tokens ADD CONSTRAINT api_tokens_revoke_reason_check
    CHECK (revoke_reason IN ('user', 'admin', 'password'));

ALTER TABLE sakuraops.audit_events DROP CONSTRAINT audit_events_action_check;
ALTER TABLE sakuraops.audit_events ADD CONSTRAINT audit_events_action_check CHECK (action IN
    ('auth.login', 'auth.logout', 'auth.bootstrap', 'auth.reauth', 'auth.unlock', 'auth.break_glass',
     'user.create', 'user.disable', 'user.enable', 'role.grant', 'role.revoke', 'group.create', 'authz.denied',
     'token.create', 'token.revoke', 'settings.update', 'auth.password_change', 'user.password_reset'));
