-- +goose Up
-- Batch results (NEXT-034, issue #33). Forward-only; rollback is restore from backup (docs/dev/database.md).
-- Audit vocabulary only: `run.retry` (a new run of the failed hosts of a finished read-only run) and `run.export`
-- (a sanitized CSV/JSON export of a run). No table, column or grant changes.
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
     'run.create', 'run.cancel', 'run.retry', 'run.export',
     'audit.prune',
     'enrollment.create', 'enrollment.claim', 'enrollment.approve', 'enrollment.revoke', 'enrollment.reject',
     'enrollment.expire', 'enrollment.activate', 'enrollment.cert_fetch'));
