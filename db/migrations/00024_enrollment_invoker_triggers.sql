-- +goose Up
-- Enrollment triggers: SECURITY INVOKER where the invoking role already holds every privilege the body needs (issue #99).
-- Forward-only; rollback is restore from backup (docs/dev/database.md).
--
-- 00021 made all five enrollment trigger functions SECURITY DEFINER (owner = migrator). Four of them run in statements of
-- sakuraops_app (the hub), or of the migrator inside the DEFINER connection trigger, and the hub holds every privilege their bodies use, so DEFINER only widened the blast radius of a bug in the
-- body (it would run with the owner's rights). They become INVOKER; the search_path pin and the EXECUTE grants are unchanged
-- (ALTER FUNCTION keeps both):
--
--   enrollment_invites_guard       reads enrollment_attempts, agent_identities (state, host_id), agent_connections (agent_id,
--                                  host_id, epoch): the hub has SELECT on all of them. Also runs as the migrator when the
--                                  gateway's connection trigger (still DEFINER) activates an invite: the owner needs nothing extra.
--   enrollment_attempts_guard      reads enrollment_invites: the hub has SELECT.
--   enrollment_on_host_change      the actor is the hub (only it has UPDATE on hosts.state): SELECT ... FOR UPDATE and UPDATE of
--                                  state, closed_at, closed_reason, updated_at on enrollment_invites, INSERT on audit_events:
--                                  all granted to the hub.
--   enrollment_on_identity_revoked the actor is the hub (only it has UPDATE on agent_identities): the same invite and audit rights.
--
-- enrollment_on_connection STAYS SECURITY DEFINER: its actor is sakuraops_gateway, which by design has no grant on
-- enrollment_invites, hosts or audit_events; the trigger is the only way it may touch them, and only via its own connection row.
--
-- Effect: a role that may write hosts or agent_identities but holds no grant on enrollment_invites or audit_events is now refused
-- (42501) when the cascade fires, instead of the cascade silently acting with the owner's rights.

ALTER FUNCTION sakuraops.enrollment_invites_guard() SECURITY INVOKER;
ALTER FUNCTION sakuraops.enrollment_attempts_guard() SECURITY INVOKER;
ALTER FUNCTION sakuraops.enrollment_on_host_change() SECURITY INVOKER;
ALTER FUNCTION sakuraops.enrollment_on_identity_revoked() SECURITY INVOKER;
