import { describe, expect, it } from 'vitest';
import { registry } from './commands';
import type { SkrHost } from './context';
import { History } from './history';
import { SkrSession } from './session';

const HID = '5a2b6c1e-8a4d-4c5e-9b7a-1d2e3f4a5b6c';
const PID = '3f2b6c1e-8a4d-4c5e-9b7a-1d2e3f4a5b6c';
const json = (status: number, body: unknown): Response =>
	new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
const host = (extra: object = {}) => ({
	id: HID,
	alias: 'web-01',
	description: '',
	env: 'lab',
	state: 'active',
	tags: [],
	groups: [],
	created_at: '2026-01-01T00:00:00Z',
	updated_at: '2026-01-01T00:00:00Z',
	...extra
});
const plan = {
	id: PID,
	status: 'cancelled',
	digest: 'sha256:' + 'a'.repeat(64),
	risk: 'low',
	created_by: 'alice',
	created_at: '2026-01-01T00:00:00Z',
	expires_at: '2026-01-01T00:15:00Z',
	task: { id: 'echo', version: 1, digest: 'sha256:' + 'b'.repeat(64) },
	inputs: {},
	targets: []
};

function make(routes: (path: string, method: string, body: string) => Response, answer = true) {
	const calls: string[] = [];
	const bodies: string[] = [];
	const asked: string[] = [];
	const h: SkrHost = {
		mode: 'signed_in',
		username: 'alice',
		globalPermissions: ['enrollment.manage'],
		fetch: async (path, init) => {
			calls.push(`${init?.method ?? 'GET'} ${path}`);
			bodies.push(String(init?.body ?? ''));
			return routes(path, init?.method ?? 'GET', String(init?.body ?? ''));
		},
		navigate: async () => {},
		logout: async () => true
	};
	const s = new SkrSession(h, {
		history: new History(null),
		confirm: async (q) => (asked.push(q), answer)
	});
	return { s, calls, bodies, asked };
}
const run = (s: SkrSession, line: string) => s.run(line, new AbortController().signal);
const text = (o: Awaited<ReturnType<typeof run>>) => (o?.lines ?? []).map((l) => l.text).join('\n');
const hostRoutes = (after: object) => (p: string, m: string) =>
	m === 'POST'
		? json(200, after)
		: p.includes('?')
			? json(200, { items: [host()] })
			: json(200, host());
const refuse = (status: number, code: string) => (p: string, m: string) =>
	m === 'POST' ? json(status, { code, message: 'x', request_id: 'r1' }) : json(200, host());

describe('lifecycle commands (parity)', () => {
	it('are registered, need a session and name their endpoint', () => {
		for (const n of ['host-suspend', 'host-resume', 'host-retire', 'plan-cancel']) {
			const spec = registry.spec([n]);
			expect(spec?.needsSession).toBe(true);
			expect(spec?.summary).toContain('/api/v1/');
		}
	});

	it('parse: help and bad arguments are caught before any request', async () => {
		const { s, calls } = make(() => json(500, {}));
		expect((await run(s, 'host-suspend --help'))?.lines.length).toBeGreaterThan(0);
		expect((await run(s, 'host-suspend web-01'))?.ok).toBe(false);
		expect((await run(s, 'host-retire web-01 --reason bogus'))?.ok).toBe(false);
		expect((await run(s, 'plan-cancel nope'))?.ok).toBe(false);
		expect(calls).toEqual([]);
	});

	it('suspend resolves the alias, confirms, and posts the reason', async () => {
		const { s, calls, bodies, asked } = make(
			hostRoutes(host({ state: 'suspended', state_reason: 'maintenance' }))
		);
		const o = await run(s, 'host-suspend web-01 --reason maintenance');
		expect(o?.ok).toBe(true);
		expect(asked).toHaveLength(1);
		expect(calls.at(-1)).toBe(`POST /api/v1/hosts/${HID}/suspend`);
		expect(JSON.parse(bodies.at(-1) as string)).toEqual({ reason: 'maintenance' });
		expect(text(o)).toContain('Serwer wstrzymany.');
	});

	it('resume and retire call their endpoints; resume sends no body', async () => {
		const a = make(hostRoutes(host()));
		expect((await run(a.s, `host-resume ${HID}`))?.ok).toBe(true);
		expect(a.calls.at(-1)).toBe(`POST /api/v1/hosts/${HID}/resume`);
		expect(a.bodies.at(-1)).toBe('');
		const b = make(hostRoutes(host({ state: 'retired', state_reason: 'decommissioned' })));
		expect((await run(b.s, 'host-retire web-01 --reason decommissioned'))?.ok).toBe(true);
		expect(b.calls.at(-1)).toBe(`POST /api/v1/hosts/${HID}/retire`);
		expect(b.asked[0]).toContain('nieodwracalne');
	});

	it('a "no" at the confirmation sends nothing', async () => {
		const { s, calls } = make(hostRoutes(host()), false);
		const o = await run(s, 'host-retire web-01 --reason other');
		expect(text(o)).toContain('Nic nie zmieniono');
		expect(calls.some((c) => c.startsWith('POST'))).toBe(false);
	});

	it('renders server RBAC refusal, reauth and conflict without claiming success', async () => {
		const f = await run(make(refuse(403, 'forbidden')).s, `host-suspend ${HID} --reason other`);
		expect(f?.ok).toBe(false);
		expect(text(f)).not.toContain('wstrzymany.');
		const r = await run(make(refuse(403, 'reauth_required')).s, `host-resume ${HID}`);
		expect(r?.ok).toBe(false);
		expect(text(r)).toContain('potwierdzenia hasła');
		const c = await run(make(refuse(409, 'host_retired')).s, `host-resume ${HID}`);
		expect(text(c)).toContain('host_retired');
	});

	it('an unknown alias is reported without any POST', async () => {
		const { s, calls } = make(() => json(200, { items: [] }));
		const o = await run(s, 'host-resume ghost');
		expect(o?.ok).toBe(false);
		expect(calls.some((c) => c.startsWith('POST'))).toBe(false);
	});

	it('plan-cancel confirms, posts, declines and renders refusal', async () => {
		const a = make(() => json(200, plan), true);
		const d = await run(a.s, `plan-cancel ${PID}`);
		expect(a.asked).toHaveLength(1);
		expect(a.calls).toEqual([`POST /api/v1/plans/${PID}/cancel`]);
		expect(d?.ok).not.toBe(false);
		const n = make(() => json(500, {}), false);
		expect(text(await run(n.s, `plan-cancel ${PID}`))).toContain('Nic nie zmieniono');
		expect(n.calls).toEqual([]);
		const f = make(refuse(403, 'forbidden'));
		expect((await run(f.s, `plan-cancel ${PID}`))?.ok).toBe(false);
	});
});
