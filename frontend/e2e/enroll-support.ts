// Fixtures of the "Dodaj serwer" wizard specs. No agent, enrollment listener or gateway runs in e2e, so the owner of the throwaway database
// writes what they would: the claim (an attempt and the invite's move to pending_verification, in ONE transaction like the listener's),
// the first accepted connection (which the database's own trigger turns into `active`) and the passing of time. Every guard of the schema
// stays enabled except for the ageing helper, which uses the replica role the way the integration tests do. The fingerprint is fictional.
import { randomBytes } from 'node:crypto';
import { ownerSql } from './helpers';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const check = (id: string): string => {
	if (!UUID.test(id)) throw new Error('enroll-support: not a uuid');
	return id;
};

/** A fictional 64-hex key fingerprint (what the host console would print as SHA256:... groups). */
export function fictionalFingerprint(): string {
	return randomBytes(32).toString('hex');
}

/** The console format: `SHA256:` and sixteen groups of four hex digits. */
export const consoleFormat = (hex: string): string => 'SHA256:' + hex.match(/.{4}/g)!.join(' ');

/** What `sakuraops-enroll` does for a claim: consume the invite and store the attempt, atomically. */
export function simulateClaim(
	enrollmentId: string,
	fingerprintHex: string,
	source = '192.0.2.44'
): void {
	const id = check(enrollmentId);
	if (!/^[0-9a-f]{64}$/.test(fingerprintHex) || !/^[0-9a-f.:]{3,45}$/.test(source)) {
		throw new Error('simulateClaim: unexpected argument');
	}
	ownerSql(`
BEGIN;
UPDATE sakuraops.enrollment_invites SET state='claimed', claimed_at=now(), updated_at=now() WHERE id='${id}' AND state='issued';
INSERT INTO sakuraops.enrollment_attempts (invite_id, host_id, credential_hash, created_at, credential_expires_at, csr_pem, key_fingerprint, source_addr)
  SELECT id, host_id, sha256(convert_to('e2e-credential-' || id::text, 'UTF8')), now(), now() + interval '30 minutes', repeat('x', 200),
         'sha256:${fingerprintHex}', '${source}'
  FROM sakuraops.enrollment_invites WHERE id='${id}' AND state='claimed';
UPDATE sakuraops.enrollment_invites SET state='pending_verification', pending_at=now(), updated_at=now() WHERE id='${id}' AND state='claimed';
COMMIT;`);
}

/**
 * The first accepted mTLS stream of the approved agent: the connection row with epoch 1 (the database's own trigger then marks the invite
 * and the host active), and, when `online`, an open stream with a fresh heartbeat so the hub reports the agent `online`.
 */
export function simulateConnection(hostId: string, online = true): void {
	const id = check(hostId);
	ownerSql(`
BEGIN;
INSERT INTO sakuraops.agent_connections (agent_id, host_id)
  SELECT id, host_id FROM sakuraops.agent_identities WHERE host_id='${id}' AND state='active' ON CONFLICT (agent_id) DO NOTHING;
UPDATE sakuraops.agent_connections SET epoch = epoch + 1 WHERE host_id='${id}';
${
	online
		? `UPDATE sakuraops.agent_connections SET state='connected', stream_open=true, gateway_instance_id='e2e-gw', connected_at=now(),
  last_heartbeat_at=now(), agent_version='0.2.0' WHERE host_id='${id}';`
		: ''
}
COMMIT;`);
}

/** Time passes for an invite that was never claimed: its whole life moves back two hours (the replica role skips the immutability guard). */
export function ageUnclaimedInvite(enrollmentId: string): void {
	const id = check(enrollmentId);
	ownerSql(`
SET session_replication_role = replica;
UPDATE sakuraops.enrollment_invites SET created_at = created_at - interval '2 hours', expires_at = expires_at - interval '2 hours',
  updated_at = updated_at - interval '2 hours' WHERE id='${id}' AND state='issued';`);
}
