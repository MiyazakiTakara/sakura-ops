import { describe, expect, it } from 'vitest';
import { complete } from './complete';
import { registry } from './commands';
import type { SkrHost } from './context';
import { History } from './history';
import { SkrSession } from './session';

const HID = '3f2b6c1e-8a4d-4c5e-9b7a-1d2e3f4a5b6c';
const json = (status: number, body: unknown): Response =>
	new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
const host = (alias: string, extra: object = {}) => ({
	id: HID,
	alias,
	description: 'Fictional',
	env: 'lab',
	state: 'pending',
	tags: ['web'],
	groups: [{ id: 'g1', name: 'web' }],
	metadata_rev: 1,
	policy_rev: 1,
	created_at: '2026-01-01T00:00:00Z',
	updated_at: '2026-01-01T00:00:00Z',
	...extra
});

function make(
	routes: (path: string, method: string) => Response,
	mode: SkrHost['mode'] = 'signed_in'
) {
	const calls: string[] = [];
	const h: SkrHost = {
		mode,
		username: 'alice',
		globalPermissions: ['host.read'],
		fetch: async (path, init) => {
			calls.push(`${init?.method ?? 'GET'} ${path}`);
			return routes(path, init?.method ?? 'GET');
		},
		navigate: async () => {},
		logout: async () => true
	};
	const s = new SkrSession(h, { history: new History(null), confirm: async () => true });
	return { s, calls };
}
const run = (s: SkrSession, line: string) => s.run(line, new AbortController().signal);
const text = (o: Awaited<ReturnType<typeof run>>) => (o?.lines ?? []).map((l) => l.text).join('\n');

describe('hosts', () => {
	it('lists visible hosts, hides retired ones and says so', async () => {
		const { s, calls } = make(() =>
			json(200, {
				items: [host('lab-web-01'), host('lab-old', { state: 'retired', state_reason: 'replaced' })]
			})
		);
		const o = await run(s, 'hosts lab-');
		expect(o?.ok).toBe(true);
		expect(calls).toEqual(['GET /api/v1/hosts?limit=50&q=lab-']);
		expect(text(o)).toContain('ALIAS');
		expect(text(o)).toContain('lab-web-01');
		expect(text(o)).toContain('oczekuje na agenta');
		expect(text(o)).not.toContain('lab-old');
		expect(text(o)).toContain('Ukryto wycofane: 1');
	});
	it('is bounded and tells the list was cut', async () => {
		const { s } = make(() => json(200, { items: [host('a1')], next_cursor: 'c' }));
		expect(text(await run(s, 'hosts'))).toContain('skrócona do 50');
	});
	it('rejects a bad filter before any request', async () => {
		const { s, calls } = make(() => json(200, { items: [] }));
		const o = await run(s, 'hosts ../etc');
		expect(o?.ok).toBe(false);
		expect(calls).toEqual([]);
	});
	it('sanitizes server text', async () => {
		const { s } = make(() => json(200, { items: [host('x', { description: 'a\x1b[31mb' })] }));
		const o = await run(s, 'host 3f2b6c1e-8a4d-4c5e-9b7a-1d2e3f4a5b6c');
		expect(JSON.stringify(o?.lines)).not.toContain('\\u001b');
	});
	it('empty result is an honest message, not a table', async () => {
		const { s } = make(() => json(200, { items: [] }));
		const o = await run(s, 'hosts');
		expect(text(o)).toContain('Brak serwerów');
	});
	it('403 is the server decision', async () => {
		const { s } = make(() => json(403, { code: 'forbidden', message: 'm', request_id: 'req-3' }));
		const o = await run(s, 'hosts');
		expect(o?.ok).toBe(false);
		expect(text(o)).toContain('odmowa dostępu (403)');
	});
	it('needs a session', async () => {
		const { s, calls } = make(() => json(200, { items: [] }), 'dev');
		expect((await run(s, 'hosts'))?.ok).toBe(false);
		expect(calls).toEqual([]);
	});
});

describe('host', () => {
	it('finds an alias case-insensitively through the list endpoint and prints the card', async () => {
		const { s, calls } = make(() =>
			json(200, { items: [host('lab-web-01'), host('lab-web-011')] })
		);
		const o = await run(s, 'host LAB-web-01');
		expect(calls).toEqual(['GET /api/v1/hosts?limit=50&q=lab-web-01']);
		expect(o?.ok).toBe(true);
		expect(text(o)).toContain('Alias:');
		expect(text(o)).toContain('lab-web-01');
		expect(text(o)).toContain('niezarejestrowany');
		expect(text(o)).toContain('oczekuje na agenta');
		expect(text(o)).not.toContain('lab-web-011');
	});
	it('reads by UUID from the card endpoint', async () => {
		const { s, calls } = make(() =>
			json(200, host('lab-web-01', { state: 'suspended', state_reason: 'maintenance' }))
		);
		const o = await run(s, `host ${HID}`);
		expect(calls).toEqual([`GET /api/v1/hosts/${HID}`]);
		expect(text(o)).toContain('Prace serwisowe');
	});
	it('unknown alias and hidden id are both "not found"', async () => {
		const a = make(() => json(200, { items: [host('other')] }));
		expect(text(await run(a.s, 'host nope'))).toContain('nie znaleziono');
		const b = make(() => json(404, { code: 'not_found', message: 'm', request_id: 'r' }));
		expect(text(await run(b.s, `host ${HID}`))).toContain('nie znaleziono');
	});
	it('validates the argument and requires it', async () => {
		const { s, calls } = make(() => json(200, { items: [] }));
		expect((await run(s, 'host "a b"'))?.ok).toBe(false);
		expect((await run(s, 'host'))?.ok).toBe(false);
		expect(calls).toEqual([]);
	});
});

describe('registry and completion', () => {
	it('has only the documented host commands', () => {
		const paths = registry.specs.map((x) => x.path.join(' '));
		expect(paths).toContain('hosts');
		expect(paths).toContain('host');
		// host-resources (NEXT-030) only reads. The lifecycle commands (NEXT-035) mirror the GUI buttons and need confirmation.
		expect(paths.filter((p) => /^host/.test(p))).toEqual([
			'hosts',
			'host',
			'host-resources',
			'host-suspend',
			'host-resume',
			'host-retire'
		]);
	});
	it('Tab completes the command names', async () => {
		const c = await complete('hos', registry);
		expect(c?.candidates).toEqual([
			'host',
			'host-resources',
			'host-resume',
			'host-retire',
			'host-suspend',
			'hosts'
		]);
	});
	it('help describes both commands in Polish', async () => {
		const { s } = make(() => json(200, {}));
		const o = await run(s, 'help host');
		expect(text(o)).toContain('Użycie: host <alias>');
		expect(text(o)).toContain('host.read');
	});
});
