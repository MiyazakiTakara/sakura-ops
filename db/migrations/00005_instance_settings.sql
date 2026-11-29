-- +goose Up
-- Instance settings API (NEXT-010). Forward-only.
-- Adds the public URL shown to users (display only: it never changes the origin the hub uses for
-- CSRF and cookies, which comes from the -public-origin flag), tightens the existing columns to
-- what the API accepts, and registers the audit action. The application role already holds
-- SELECT and UPDATE on the whole table (00001), so no grant is needed for the new column.

ALTER TABLE sakuraops.instance_settings
    ADD COLUMN public_url text
        CONSTRAINT instance_settings_public_url_form CHECK (
            public_url IS NULL
            OR (char_length(public_url) BETWEEN 9 AND 2048 AND public_url ~ '^https://[^[:space:]?#@]+$')),
    ADD CONSTRAINT instance_settings_timezone_form CHECK (timezone ~ '^[A-Za-z0-9_+/-]+$'),
    ADD CONSTRAINT instance_settings_name_form CHECK (instance_name = btrim(instance_name) AND instance_name !~ '[[:cntrl:]]');

ALTER TABLE sakuraops.audit_events DROP CONSTRAINT audit_events_action_check;
ALTER TABLE sakuraops.audit_events ADD CONSTRAINT audit_events_action_check CHECK (action IN
    ('auth.login', 'auth.logout', 'auth.bootstrap', 'auth.reauth', 'auth.unlock', 'auth.break_glass',
     'user.create', 'user.disable', 'user.enable', 'role.grant', 'role.revoke', 'group.create', 'authz.denied',
     'token.create', 'token.revoke', 'settings.update'));
