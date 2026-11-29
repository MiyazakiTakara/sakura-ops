// Package signer is the logic of the signer process (cmd/sakuraops-signer, NEXT-015b, docs/dev/signing.md).
//
// The signer is the only holder of the Ed25519 private key. It is NOT a generic signing service: a caller names
// only (command_id, plan_id, host_id, step_id) and the signer derives everything else itself from the frozen plan
// in the database: it re-verifies the plan digest, re-runs the plan recheck for that host, resolves the action,
// version and params from the immutable task version and the bound inputs, checks that the action is runnable
// and D0, chooses the times and the nonce, writes the journal row and only then signs. A caller cannot supply
// params, an action, a host outside the plan, a time or a nonce. Everything it cannot derive (params that depend
// on the output of another step, steps behind a condition) it refuses until the run engine exists (P07).
package signer
