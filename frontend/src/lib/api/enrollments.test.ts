import { describe, expect, it } from 'vitest';
import type { Requester } from './client';
import {
	approveEnrollment,
	createEnrollment,
	getEnrollmentConfig,
	getHostAgent,
	listHostEnrollments,
	revokeEnrollment,
	toConfig,
	toCreated,
	toEnrollment,
	toHostAgent
} from './enrollments';

const HID = '3f2b6c1e-8a4d-4c5e-9b7a-1d2e3f4a5b6c';
const EID = '9c1d2e3f-4a5b-4c6d-8e7f-0a1b2c3d4e5f';
const UID = '11111111-2222-4333-8444-555555555555';
const TOKEN = 'enr_' + 'A'.repeat(43);

const enr = (more: Record<string, unknown> = {}) => ({
	id: EID,
	host_id: HID,
	state: 'issued',
	created_at: '2026-01-01T00:00:00Z',
	created_by: UID,
	expires_at: '2026-01-01T00:15:00Z',
	mismatches: 0,
	...more
});

function fake(status: number, body: unknown) {
	const seen: { method: string; path: string; body: unknown }[] = [];
	const r: Requester = {
		fetch: async (path, init) => {
			seen.push({
				method: init?.method ?? 'GET',
				path,
				body: init?.body ? JSON.parse(init.body as string) : undefined
			});
			return new Response(JSON.stringify(body), {
				status,
				headers: { 'Content-Type': 'application/json' }
			});
		}
	};
	return { r, seen };
}

describe('toEnrollment', () => {
	it('narrows the contract shape', () => {
		const e = toEnrollment(
			enr({
				state: 'pending_verification',
				claimed_at: '2026-01-01T00:01:00Z',
				mismatches: 2,
				attempt: { id: UID, source_addr: '192.0.2.7', expires_at: '2026-01-01T00:31:00Z' }
			})
		);
		expect(e).toMatchObject({
			state: 'pending_verification',
			mismatches: 2,
			attempt: { sourceAddr: '192.0.2.7' }
		});
		expect(e?.attempt).not.toHaveProperty('keyFingerprint');
	});
	it('keeps the fingerprint only when the hub sent it (after approval)', () => {
		const fp = 'sha256:' + 'a'.repeat(64);
		const e = toEnrollment(
			enr({
				state: 'approved',
				attempt: { id: UID, expires_at: '2026-01-01T00:31:00Z', key_fingerprint: fp }
			})
		);
		expect(e?.attempt?.keyFingerprint).toBe(fp);
	});
	it('rejects a state outside the vocabulary, a bad counter and a malformed attempt', () => {
		expect(toEnrollment(enr({ state: 'connecting' }))).toBeNull();
		expect(toEnrollment(enr({ mismatches: 4 }))).toBeNull();
		expect(toEnrollment(enr({ mismatches: 1.5 }))).toBeNull();
		expect(toEnrollment(enr({ attempt: { id: UID } }))).toBeNull();
		expect(toEnrollment(enr({ id: '' }))).toBeNull();
		expect(toEnrollment('x')).toBeNull();
	});
});

describe('toCreated', () => {
	it('needs a token of the contract shape', () => {
		expect(toCreated({ enrollment: enr(), token: TOKEN })?.token).toBe(TOKEN);
		expect(toCreated({ enrollment: enr(), token: 'enr_short' })).toBeNull();
		expect(toCreated({ enrollment: enr(), token: 'x'.repeat(47) })).toBeNull();
		expect(toCreated({ enrollment: enr() })).toBeNull();
	});
});

describe('toConfig', () => {
	it('reads present values and treats the others as absent (never a default)', () => {
		const c = toConfig({
			command_ready: false,
			missing: ['trust_keys'],
			controller_url: 'https://e.example.test'
		});
		expect(c).toMatchObject({ commandReady: false, missing: ['trust_keys'], trustKeys: [] });
		expect(c?.releaseKeyId).toBeUndefined();
		expect(c?.verifierSha256).toBeUndefined();
	});
	it('reads trust keys', () => {
		const c = toConfig({
			command_ready: true,
			missing: [],
			trust_keys: [{ key_id: 'ed25519:' + 'a'.repeat(32), public_key: '07'.repeat(32) }]
		});
		expect(c?.trustKeys).toEqual([
			{ keyId: 'ed25519:' + 'a'.repeat(32), publicKey: '07'.repeat(32) }
		]);
	});
	it('rejects an unknown missing value and a malformed key', () => {
		expect(toConfig({ command_ready: false, missing: ['password'] })).toBeNull();
		expect(
			toConfig({ command_ready: true, missing: [], trust_keys: [{ key_id: 'x' }] })
		).toBeNull();
		expect(toConfig({ missing: [] })).toBeNull();
	});
});

describe('toHostAgent', () => {
	it('no identity, identity without a connection, and a connection', () => {
		expect(toHostAgent({ host_id: HID, identities: [] })).toEqual({
			hostId: HID,
			hasIdentity: false
		});
		expect(toHostAgent({ host_id: HID, identities: [{ identity: {}, certificates: [] }] })).toEqual(
			{
				hostId: HID,
				hasIdentity: true
			}
		);
		expect(
			toHostAgent({
				host_id: HID,
				identities: [
					{
						identity: {},
						certificates: [],
						connection: { status: 'online', epoch: 1, agent_version: '0.2.0' }
					}
				]
			})
		).toMatchObject({ status: 'online', agentVersion: '0.2.0' });
	});
	it('carries the identity state and prefers the active identity over a revoked first one', () => {
		expect(toHostAgent({ host_id: HID, identities: [{ identity: { state: 'revoked' } }] })).toEqual(
			{ hostId: HID, hasIdentity: true, identityState: 'revoked' }
		);
		expect(
			toHostAgent({
				host_id: HID,
				identities: [
					{ identity: { state: 'revoked' } },
					{ identity: { state: 'active' }, connection: { status: 'online', epoch: 2 } }
				]
			})
		).toMatchObject({ identityState: 'active', status: 'online' });
	});
	it('rejects a status outside the vocabulary', () => {
		expect(
			toHostAgent({ host_id: HID, identities: [{ connection: { status: 'maybe', epoch: 1 } }] })
		).toBeNull();
	});
});

describe('calls', () => {
	it('createEnrollment posts host and ttl only', async () => {
		const { r, seen } = fake(201, { enrollment: enr(), token: TOKEN });
		const res = await createEnrollment(r, HID, 900);
		expect(res.ok).toBe(true);
		expect(seen[0]).toEqual({
			method: 'POST',
			path: '/api/v1/enrollments',
			body: { host_id: HID, ttl_seconds: 900 }
		});
	});
	it('listHostEnrollments asks for one host, newest first, small page', async () => {
		const { r, seen } = fake(200, { items: [enr()] });
		const res = await listHostEnrollments(r, HID);
		expect(res.ok && res.data).toHaveLength(1);
		expect(seen[0]!.path).toBe(`/api/v1/enrollments?host_id=${HID}&limit=5`);
	});
	it('approve sends the fingerprint exactly as given', async () => {
		const { r, seen } = fake(200, enr({ state: 'approved' }));
		await approveEnrollment(r, EID, 'SHA256:ab cd');
		expect(seen[0]).toEqual({
			method: 'POST',
			path: `/api/v1/enrollments/${EID}/approve`,
			body: { fingerprint: 'SHA256:ab cd' }
		});
	});
	it('revoke sends a reason from the closed vocabulary', async () => {
		const { r, seen } = fake(
			200,
			enr({ state: 'revoked', closed_at: 'x', closed_reason: 'registered_in_error' })
		);
		await revokeEnrollment(r, EID, 'registered_in_error');
		expect(seen[0]!.body).toEqual({ reason: 'registered_in_error' });
	});
	it('getEnrollmentConfig and getHostAgent use their paths; a body off the contract is bad_response', async () => {
		const a = fake(200, { command_ready: true, missing: [] });
		expect((await getEnrollmentConfig(a.r)).ok).toBe(true);
		expect(a.seen[0]!.path).toBe('/api/v1/enrollment-config');
		const b = fake(200, { nope: 1 });
		const res = await getHostAgent(b.r, HID);
		expect(res).toMatchObject({ ok: false, code: 'bad_response' });
		expect(b.seen[0]!.path).toBe(`/api/v1/hosts/${HID}/agent`);
	});
	it('a 422 mismatch carries its code', async () => {
		const { r } = fake(422, { code: 'fingerprint_mismatch', message: 'm', request_id: 'r1' });
		expect(await approveEnrollment(r, EID, 'x')).toMatchObject({
			ok: false,
			status: 422,
			code: 'fingerprint_mismatch',
			requestId: 'r1'
		});
	});
});
