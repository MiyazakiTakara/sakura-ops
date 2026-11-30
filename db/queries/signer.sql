-- name: GetSignerJournal :one
SELECT command_id, nonce, plan_id, host_id, step_id, envelope, envelope_digest, signature, key_id, issued_at, expires_at
FROM sakuraops.signer_journal WHERE command_id = @command_id::uuid;

-- name: GetSignerJournalByStep :one
SELECT command_id, nonce, plan_id, host_id, step_id, envelope, envelope_digest, signature, key_id, issued_at, expires_at
FROM sakuraops.signer_journal WHERE plan_id = @plan_id::uuid AND host_id = @host_id::uuid AND step_id = @step_id::text;

-- name: InsertSignerJournal :exec
INSERT INTO sakuraops.signer_journal (command_id, nonce, plan_id, host_id, step_id, envelope, envelope_digest, signature, key_id, issued_at, expires_at)
VALUES (@command_id, @nonce, @plan_id, @host_id, @step_id, @envelope, @envelope_digest, @signature, @key_id, @issued_at, @expires_at);

-- name: GetLatestSignerCancel :one
SELECT nonce, command_id, host_id, reason_code, envelope, envelope_digest, signature, key_id, issued_at, expires_at
FROM sakuraops.signer_cancels WHERE command_id = @command_id::uuid
ORDER BY issued_at DESC, nonce DESC LIMIT 1;

-- name: InsertSignerCancel :exec
INSERT INTO sakuraops.signer_cancels (nonce, command_id, host_id, reason_code, envelope, envelope_digest, signature, key_id, issued_at, expires_at)
VALUES (@nonce, @command_id, @host_id, @reason_code, @envelope, @envelope_digest, @signature, @key_id, @issued_at, @expires_at);

-- name: GetSignerActiveAgent :many
-- The active identities of a host (at most one: partial unique index). Column grant of 00014: id, host_id, state.
SELECT id FROM sakuraops.agent_identities WHERE host_id = @host_id::uuid AND state = 'active' ORDER BY id LIMIT 2;

-- name: GetSignerRunOfPlan :one
-- The run a plan started, if any (UNIQUE plan_id). Column grant of 00018: id, plan_id, state. The envelope's run_id comes from here.
SELECT id, state FROM sakuraops.runs WHERE plan_id = @plan_id::uuid;
