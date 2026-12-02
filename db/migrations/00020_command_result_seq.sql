-- +goose Up
-- The result that decided a command (NEXT-022 review, F2). Forward-only; rollback is restore from backup (docs/dev/database.md).
--
-- A command can have several result events (a resend, or a late one after it ended). The hub must show the one the gateway used to
-- finish the command, never another: `commands.result_seq` is set by the gateway in the same UPDATE that makes the command terminal
-- (and a terminal command is immutable, 00015/00018), and the view `command_results` (00019) now shows only that event.
--
-- UPGRADE: apply this migration; commands finished before it have no result_seq and show no result (their events stay stored).

ALTER TABLE sakuraops.commands
    ADD COLUMN result_seq integer CHECK (result_seq >= 1),
    ADD CONSTRAINT commands_result_seq_only_when_finished CHECK (result_seq IS NULL OR status IN ('succeeded', 'failed', 'cancelled', 'unknown'));

CREATE OR REPLACE VIEW sakuraops.command_results AS
    SELECT e.command_id, e.seq, e.payload, e.received_at
    FROM sakuraops.command_events e
    JOIN sakuraops.commands c ON c.command_id = e.command_id AND c.result_seq = e.seq
    WHERE e.kind = 'result';

GRANT UPDATE (result_seq) ON sakuraops.commands TO sakuraops_gateway;
