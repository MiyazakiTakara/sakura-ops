import { describe, expect, it } from 'vitest';
import {
	addHostToGroup,
	createHost,
	getHost,
	listHosts,
	patchHost,
	removeHostFromGroup,
	resumeHost,
	retireHost,
	setHostEnv,
	suspendHost,
	toHost,
	toHostPage
} from './hosts';
import type { Requester } from './client';

const HID = '3f2b6c1e-8a4d-4c5e-9b7a-1d2e3f4a5b6c';
const GID = '9c1d2e3f-4a5b-4c6d-8e7f-0a1b2c3d4e5f';
const host = {
	id: HID,
	alias: 'lab-web-01',
	description: 'Fictional web host',
	env: 'lab',
	state: 'pending',
	tags: ['web'],
	groups: [{ id: GID, name: 'web' }],
	metadata_rev: 1,
	policy_rev: 1,
	created_at: '2026-01-01T00:00:00Z',
	updated_at: '2026-01-01T00:00:00Z'
};

interface Seen {
	method: string;
	path: string;
	headers: Headers;
	body: unknown;
}
function fake(status: number, body: unknown, headers: Record<string, string> = {}) {
	const seen: Seen[] = [];
	const r: Requester = {
		fetch: async (path, init) => {
			seen.push({
				method: init?.method ?? 'GET',
				path,
				headers: new Headers(init?.headers),
				body: init?.body ? JSON.parse(init.body as string) : undefined
			});
			return new Response(JSON.stringify(body), {
				status,
				headers: { 'Content-Type': 'application/json', ...headers }
			});
		}
	};
	return { r, seen };
}
const err = (code: string) => ({ code, message: 'm', request_id: 'req-9' });

describe('toHost / toHostPage', () => {
	it('narrows the contract shape and drops the revisions', () => {
		const h = toHost(host);
		expect(h).toMatchObject({ id: HID, alias: 'lab-web-01', env: 'lab', state: 'pending' });
		expect(h).not.toHaveProperty('metadata_rev');
		expect(h).not.toHaveProperty('policyRev');
	});
	it('keeps the reason of a suspended host', () => {
		expect(toHost({ ...host, state: 'suspended', state_reason: 'maintenance' })?.stateReason).toBe(
			'maintenance'
		);
	});
	it('rejects values outside the closed vocabularies', () => {
		expect(toHost({ ...host, env: 'staging' })).toBeNull();
		expect(toHost({ ...host, state: 'deleted' })).toBeNull();
		expect(toHost({ ...host, state: 'suspended', state_reason: 'because' })).toBeNull();
		expect(toHost({ ...host, tags: [1] })).toBeNull();
		expect(toHost({ ...host, groups: [{ id: GID }] })).toBeNull();
		expect(toHost({ ...host, alias: '' })).toBeNull();
		expect(toHost('x')).toBeNull();
	});
	it('page: cursor only when non-empty, any bad item rejects the page', () => {
		expect(toHostPage({ items: [host], next_cursor: 'abc' })?.nextCursor).toBe('abc');
		expect(toHostPage({ items: [host], next_cursor: '' })).not.toHaveProperty('nextCursor');
		expect(toHostPage({ items: [host, { id: 1 }] })).toBeNull();
		expect(toHostPage({})).toBeNull();
	});
});

describe('calls', () => {
	it('listHosts sends only the filters that are set, URL-encoded', async () => {
		const { r, seen } = fake(200, { items: [] });
		await listHosts(r, {
			limit: 25,
			state: 'active',
			env: 'prod',
			groupId: GID,
			tag: 'web',
			q: 'lab-'
		});
		const u = new URL(seen[0]!.path, 'http://x');
		expect(u.pathname).toBe('/api/v1/hosts');
		expect(Object.fromEntries(u.searchParams)).toEqual({
			limit: '25',
			state: 'active',
			env: 'prod',
			group_id: GID,
			tag: 'web',
			q: 'lab-'
		});
		await listHosts(r, {});
		expect(new URL(seen[1]!.path, 'http://x').search).toBe('?limit=50');
	});
	it('getHost returns the ETag next to the host', async () => {
		const { r } = fake(200, host, { ETag: '"m1-p1"' });
		const res = await getHost(r, HID);
		expect(res.ok && res.etag).toBe('"m1-p1"');
	});
	it('patchHost sends If-Match and only the given fields', async () => {
		const { r, seen } = fake(200, host, { ETag: '"m2-p1"' });
		const res = await patchHost(r, HID, '"m1-p1"', { description: 'x' });
		expect(seen[0]).toMatchObject({ method: 'PATCH', path: `/api/v1/hosts/${HID}` });
		expect(seen[0]?.headers.get('If-Match')).toBe('"m1-p1"');
		expect(seen[0]?.body).toEqual({ description: 'x' });
		expect(res.ok && res.etag).toBe('"m2-p1"');
	});
	it('a 412 and a 428 surface their codes (never a silent retry)', async () => {
		const a = fake(412, err('precondition_failed'));
		const res = await patchHost(a.r, HID, '"m1-p1"', { alias: 'b' });
		expect(res).toMatchObject({ ok: false, status: 412, code: 'precondition_failed' });
		expect(a.seen).toHaveLength(1);
		const b = fake(428, err('precondition_required'));
		expect(await setHostEnv(b.r, HID, '"m1-p1"', 'prod')).toMatchObject({
			code: 'precondition_required'
		});
	});
	it('env, lifecycle and group calls use the contract paths and bodies', async () => {
		const { r, seen } = fake(200, host, { ETag: '"m1-p2"' });
		await setHostEnv(r, HID, '"m1-p1"', 'prod');
		await suspendHost(r, HID, 'maintenance');
		await resumeHost(r, HID);
		await retireHost(r, HID, 'decommissioned');
		await addHostToGroup(r, HID, GID);
		await removeHostFromGroup(r, HID, GID);
		await createHost(r, { alias: 'lab-web-02', description: '', env: 'lab', tags: [] });
		expect(seen.map((s) => `${s.method} ${s.path}`)).toEqual([
			`PUT /api/v1/hosts/${HID}/env`,
			`POST /api/v1/hosts/${HID}/suspend`,
			`POST /api/v1/hosts/${HID}/resume`,
			`POST /api/v1/hosts/${HID}/retire`,
			`PUT /api/v1/hosts/${HID}/groups/${GID}`,
			`DELETE /api/v1/hosts/${HID}/groups/${GID}`,
			'POST /api/v1/hosts'
		]);
		expect(seen[0]?.headers.get('If-Match')).toBe('"m1-p1"');
		expect(seen[0]?.body).toEqual({ env: 'prod' });
		expect(seen[1]?.body).toEqual({ reason: 'maintenance' });
		expect(seen[2]?.body).toBeUndefined();
		expect(seen[3]?.body).toEqual({ reason: 'decommissioned' });
		expect(seen[1]?.headers.get('If-Match')).toBeNull();
	});
	it('ids are path-encoded', async () => {
		const { r, seen } = fake(404, err('not_found'));
		await getHost(r, '../x?y');
		expect(seen[0]?.path).toBe('/api/v1/hosts/..%2Fx%3Fy');
	});
	it('a 200 that does not match the contract is bad_response', async () => {
		const { r } = fake(200, { id: HID });
		expect(await getHost(r, HID)).toMatchObject({ ok: false, code: 'bad_response' });
	});
});
