import { describe, expect, it } from 'vitest';
import { registry } from './commands';
import type { SkrHost } from './context';
import { History } from './history';
import { SkrSession } from './session';

const json = (status: number, body: unknown): Response =>
	new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
const event = (seq: number, extra: object = {}) => ({
	seq,
	occurred_at: '2026-01-01T10:00:00Z',
	action: 'host.create',
	result: 'success',
	code: 'ok',
	client_net: '203.0.113.0/24',
	request_id: 'r',
	details: {},
	actor: { id: 'u1', username: 'alice' },
	...extra
});

function make(routes: (path: string) => Response) {
	const calls: string[] = [];
	const h: SkrHost = {
		mode: 'signed_in',
		username: 'alice',
		globalPermissions: ['rbac.manage'],
		fetch: async (path, init) => {
			calls.push(`${init?.method ?? 'GET'} ${path}`);
			return routes(path);
		},
		navigate: async () => {},
		logout: async () => true
	};
	return { s: new SkrSession(h, { history: new History(null), confirm: async () => true }), calls };
}
const run = (s: SkrSession, line: string) => s.run(line, new AbortController().signal);
const text = (o: Awaited<ReturnType<typeof run>>) => (o?.lines ?? []).map((l) => l.text).join('\n');

describe('audit', () => {
	it('lists the latest events, bounded, read only', async () => {
		const { s, calls } = make(() => json(200, { items: [event(2), event(1)], next_cursor: 'c' }));
		const o = await run(s, 'audit host.');
		expect(o?.ok).toBe(true);
		expect(calls).toEqual(['GET /api/v1/audit?limit=20&action=host.']);
		expect(text(o)).toContain('host.create (Rejestracja serwera)');
		expect(text(o)).toContain('skrócona do 20');
	});
	it('refuses a filter that is not an action prefix, without a request', async () => {
		const { s, calls } = make(() => json(200, { items: [] }));
		for (const line of ['audit HOST%', 'audit "a b"', 'audit host..x']) {
			expect((await run(s, line))?.ok, line).toBe(false);
		}
		expect(calls).toEqual([]);
	});
	it('shows the refusal of a non-administrator as the server answered it', async () => {
		const { s } = make(() => json(403, { code: 'forbidden', message: 'x', request_id: 'rid-1' }));
		const o = await run(s, 'audit');
		expect(o?.ok).toBe(false);
		expect(text(o)).toContain('403');
	});
	it('is a read-only command in the registry', () => {
		const spec = registry.specs.find((x) => x.path.join(' ') === 'audit');
		expect(spec?.permission).toBe('rbac.manage');
	});
});
