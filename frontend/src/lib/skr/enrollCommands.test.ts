import { describe, expect, it } from 'vitest';
import { registry } from './commands';
import type { SkrHost } from './context';
import { History } from './history';
import { SkrSession } from './session';

const ID = '3f2b6c1e-8a4d-4c5e-9b7a-1d2e3f4a5b6c';
const HOST = '5a2b6c1e-8a4d-4c5e-9b7a-1d2e3f4a5b6c';
const TOKEN = 'enr_' + 'A'.repeat(43);
const json = (status: number, body: unknown): Response =>
	new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
const enr = (extra: object = {}) => ({
	id: ID,
	host_id: HOST,
	state: 'pending_verification',
	created_at: '2026-01-01T00:00:00Z',
	expires_at: '2026-01-01T00:15:00Z',
	mismatches: 0,
	attempt: { source_addr: '192.0.2.10', expires_at: '2026-01-01T00:30:00Z' },
	...extra
});

function make(routes: (path: string, method: string, body: string) => Response, answer = true) {
	const history = new History(null);
	const calls: string[] = [];
	const asked: string[] = [];
	const h: SkrHost = {
		mode: 'signed_in',
		username: 'alice',
		globalPermissions: ['enrollment.manage'],
		fetch: async (path, init) => {
			calls.push(`${init?.method ?? 'GET'} ${path}`);
			return routes(path, init?.method ?? 'GET', String(init?.body ?? ''));
		},
		navigate: async () => {},
		logout: async () => true
	};
	const s = new SkrSession(h, {
		history,
		confirm: async (q) => (asked.push(q), answer)
	});
	return { s, calls, asked, history };
}
const run = (s: SkrSession, line: string) => s.run(line, new AbortController().signal);
const text = (o: Awaited<ReturnType<typeof run>>) => (o?.lines ?? []).map((l) => l.text).join('\n');

describe('enrollment commands', () => {
	it('registers the commands of the wizard and the older ones', () => {
		const names = registry.specs.map((s) => s.path.join(' '));
		for (const n of [
			'add-host',
			'create',
			'command',
			'release',
			'list',
			'show',
			'revoke',
			'approve'
		])
			expect(names).toContain(`enrollment ${n}`);
	});

	it('create shows the token once, with the warning, and sends the ttl', async () => {
		const { s, calls } = make((_p, _m, body) => {
			expect(JSON.parse(body)).toEqual({ host_id: HOST, ttl_seconds: 300 });
			return json(201, { enrollment: enr({ state: 'issued', attempt: undefined }), token: TOKEN });
		});
		const o = await run(s, `enrollment create ${HOST} --ttl 300`);
		expect(o?.ok).toBe(true);
		expect(calls).toEqual(['POST /api/v1/enrollments']);
		expect(text(o)).toContain(TOKEN);
		expect(text(o)).toContain('tylko teraz');
		expect(text(o)).toContain('nigdy w adresie URL');
	});

	it('create refuses a bad ttl and a bad host before any request', async () => {
		const { s, calls } = make(() => json(500, {}));
		expect((await run(s, `enrollment create ${HOST} --ttl 5`))?.ok).toBe(false);
		expect((await run(s, 'enrollment create not-a-uuid'))?.ok).toBe(false);
		expect(calls).toEqual([]);
	});

	it('explains a missing password confirmation and changes nothing', async () => {
		const { s } = make(() =>
			json(403, { code: 'reauth_required', message: 'x', request_id: 'r1' })
		);
		const o = await run(s, `enrollment create ${HOST}`);
		expect(o?.ok).toBe(false);
		expect(text(o)).toContain('potwierdzenia hasła');
		expect(text(o)).not.toContain(TOKEN);
	});

	it('list and show never print a token or a fingerprint', async () => {
		const { s } = make((p) => (p.includes('?') ? json(200, { items: [enr()] }) : json(200, enr())));
		const l = await run(s, 'enrollment list');
		expect(text(l)).toContain(ID);
		const o = await run(s, `enrollment show ${ID}`);
		expect(text(o)).toContain('czeka na porównanie');
		expect(text(o)).not.toContain('sha256:');
	});

	it('approve and revoke ask first, and a "no" sends nothing', async () => {
		const { s, calls, asked } = make(() => json(200, enr()), false);
		const fp = 'SHA256:' + 'ab'.repeat(32);
		const a = await run(s, `enrollment approve ${ID} ${fp}`);
		const r = await run(s, `enrollment revoke ${ID}`);
		expect(asked).toHaveLength(2);
		expect(calls).toEqual([]);
		expect(text(a)).toContain('Nic nie zatwierdzono');
		expect(text(r)).toContain('Nic nie zmieniono');
	});

	it('approve sends the typed fingerprint and reports a mismatch as such', async () => {
		const fp = 'sha256:' + 'cd'.repeat(32);
		const { s, calls } = make((_p, _m, body) => {
			expect(JSON.parse(body)).toEqual({ fingerprint: fp });
			return json(422, { code: 'fingerprint_mismatch', message: 'x', request_id: 'r2' });
		});
		const o = await run(s, `enrollment approve ${ID} ${fp}`);
		expect(o?.ok).toBe(false);
		expect(calls).toEqual([`POST /api/v1/enrollments/${ID}/approve`]);
		expect(text(o)).toContain('NIE zgadza się');
	});

	it('approve is not kept in the history (the line holds a typed value)', async () => {
		const { s, history } = make(() => json(200, enr({ state: 'approved' })));
		await run(s, `enrollment approve ${ID} sha256:${'ef'.repeat(32)}`);
		expect(history.entries.join('\n')).not.toContain('ef'.repeat(32));
		expect(history.entries.join('\n')).not.toContain('approve');
	});

	const KEY = { key_id: 'ed25519:' + 'a'.repeat(32), public_key: '07'.repeat(32) };
	const config = (extra: object = {}) => ({
		command_ready: true,
		missing: [],
		controller_url: 'https://enroll.example.test:9444',
		gateway_address: 'gw.example.test:8443',
		gateway_server_name: 'gw.example.test',
		trust_keys: [KEY],
		min_version: '0.2.0',
		...extra
	});

	it('add-host registers a host and points at the next step', async () => {
		const { s, calls } = make((_p, _m, body) => {
			expect(JSON.parse(body)).toEqual({
				alias: 'lab-web-02',
				description: '',
				env: 'prod',
				tags: []
			});
			return json(201, {
				id: HOST,
				alias: 'lab-web-02',
				description: '',
				env: 'prod',
				state: 'pending',
				tags: [],
				groups: [],
				created_at: '2026-01-01T00:00:00Z',
				updated_at: '2026-01-01T00:00:00Z'
			});
		});
		const o = await run(s, 'enrollment add-host lab-web-02 --env prod');
		expect(o?.ok).toBe(true);
		expect(calls).toEqual(['POST /api/v1/hosts']);
		expect(text(o)).toContain(`enrollment create ${HOST}`);
		expect((await run(s, 'enrollment add-host "bad alias"'))?.ok).toBe(false);
		expect((await run(s, 'enrollment add-host ok --env staging'))?.ok).toBe(false);
		expect(calls).toHaveLength(1);
	});

	it('command prints --check first and the install with the host data, never a token', async () => {
		const { s } = make((p) =>
			p === '/api/v1/enrollment-config'
				? json(200, config())
				: json(200, enr({ state: 'issued', attempt: undefined }))
		);
		const o = await run(s, `enrollment command ${ID}`);
		expect(o?.ok).toBe(true);
		const t = text(o);
		expect(t.indexOf('--check')).toBeGreaterThan(-1);
		expect(t.indexOf('--check')).toBeLessThan(t.indexOf(`--host-id ${HOST}`));
		expect(t).toContain(`--invite-id ${ID}`);
		expect(t).toContain(`--trust-key ${KEY.key_id}=${KEY.public_key}`);
		expect(t).not.toMatch(/enr_/);
		expect(t).toContain('identyfikatora klucza wydania'); // no release key configured: said, not invented
		expect(t).not.toMatch(/--release-key-id rel-/);
	});

	it('command refuses a half-filled line and a spent invite', async () => {
		const a = make((p) =>
			p === '/api/v1/enrollment-config'
				? json(200, config({ trust_keys: [], missing: ['trust_keys'], command_ready: false }))
				: json(200, enr({ state: 'issued', attempt: undefined }))
		);
		const o = await run(a.s, `enrollment command ${ID}`);
		expect(o?.ok).toBe(false);
		expect(text(o)).toContain('Nie pokazuję polecenia z lukami');
		expect(text(o)).not.toContain('--host-id');
		const b = make(() => json(200, enr({ state: 'expired' })));
		const p = await run(b.s, `enrollment command ${ID}`);
		expect(p?.ok).toBe(false);
		expect(b.calls).toHaveLength(1); // the configuration was not even asked for
	});

	it('release says explicitly when no release key is configured', async () => {
		const { s } = make(() => json(200, config()));
		const o = await run(s, 'enrollment release');
		expect(text(o)).toContain('Nie skonfigurowano klucza wydania');
		expect(text(o)).not.toContain('rel-ed25519');
		const k = 'rel-ed25519:' + 'c'.repeat(32);
		const { s: s2 } = make(() => json(200, config({ release_key_id: k })));
		expect(text(await run(s2, 'enrollment release'))).toContain(k);
	});

	it('a forbidden user gets the hub refusal for command and release', async () => {
		const { s } = make(() => json(403, { code: 'forbidden', message: 'x', request_id: 'r' }));
		expect((await run(s, `enrollment command ${ID}`))?.ok).toBe(false);
		expect((await run(s, 'enrollment release'))?.ok).toBe(false);
	});
});
