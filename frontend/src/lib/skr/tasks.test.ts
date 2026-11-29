import { describe, expect, it } from 'vitest';
import { complete } from './complete';
import { registry } from './commands';
import type { SkrHost } from './context';
import { History } from './history';
import { SkrSession } from './session';

const DIGEST = `sha256:${'c'.repeat(64)}`;
const json = (status: number, body: unknown): Response =>
	new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
const avail = { runnable: false, reason: 'adapter_not_accepted' };
const item = (slug: string, extra: object = {}) => ({
	slug,
	source: 'builtin',
	name: `Name ${slug}`,
	latest_version: 1,
	digest: DIGEST,
	risk: 'D0',
	availability: avail,
	retired: false,
	published_at: '2026-01-01T00:00:00Z',
	...extra
});
const definition = {
	id: 'linux-facts',
	version: 1,
	name: 'Informacje o systemie',
	digest: DIGEST,
	risk: 'D0',
	capabilities: ['linux.facts'],
	availability: avail,
	inputs: [{ name: 'scope', type: 'string', label: 'Zakres', required: false, default: 'all' }],
	steps: [
		{ id: 'main', action: 'linux.facts', version: 1, conditional: false },
		{ id: 'more', action: 'linux.resources', version: 1, conditional: true }
	],
	document: {
		steps: [
			{ id: 'main' },
			{ id: 'more', when: { left: { output: { step: 'main', field: 'n' } }, op: 'gt', right: 0 } }
		]
	}
};
const taskBody = {
	slug: 'linux-facts',
	source: 'builtin',
	retired: false,
	created_at: '2026-01-01T00:00:00Z',
	versions: [
		{
			version: 2,
			name: 'N',
			digest: DIGEST,
			risk: 'D0',
			capabilities: [],
			availability: avail,
			published_at: 'x'
		},
		{
			version: 1,
			name: 'N',
			digest: DIGEST,
			risk: 'D0',
			capabilities: [],
			availability: avail,
			published_at: 'x'
		}
	]
};
const versionBody = (extra: object = {}) => ({
	slug: 'linux-facts',
	source: 'builtin',
	retired: false,
	published_at: '2026-01-01T00:00:00Z',
	definition: { ...definition, ...extra }
});

function make(
	routes: (path: string) => Response,
	mode: SkrHost['mode'] = 'signed_in'
): { s: SkrSession; calls: string[] } {
	const calls: string[] = [];
	const h: SkrHost = {
		mode,
		username: 'alice',
		globalPermissions: ['host.read'],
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

describe('tasks', () => {
	it('lists the catalog with risk and "not available", read only', async () => {
		const { s, calls } = make(() =>
			json(200, { items: [item('linux-facts'), item('agent-ping')] })
		);
		const o = await run(s, 'tasks');
		expect(o?.ok).toBe(true);
		expect(calls).toEqual(['GET /api/v1/tasks?limit=50']);
		expect(text(o)).toContain('linux-facts');
		expect(text(o)).toContain('wbudowane');
		expect(text(o)).toContain('niedostępne: adapter nieodebrany');
	});
	it('passes a validated filter, rejects an invalid one before any request', async () => {
		const a = make(() => json(200, { items: [] }));
		expect(text(await run(a.s, 'tasks Linux'))).toContain('Brak zadań');
		expect(a.calls).toEqual(['GET /api/v1/tasks?limit=50&q=linux']);
		const b = make(() => json(200, { items: [] }));
		const o = await run(b.s, `tasks ${'a'.repeat(65)}`);
		expect(o?.ok).toBe(false);
		expect(b.calls).toEqual([]);
	});
	it('is bounded and says the list was cut', async () => {
		const { s } = make(() => json(200, { items: [item('a')], next_cursor: 'c' }));
		expect(text(await run(s, 'tasks'))).toContain('skrócona do 50');
	});
	it('sanitizes server text', async () => {
		const { s } = make(() => json(200, { items: [item('x', { name: 'a\x1b[31mb' })] }));
		expect(JSON.stringify((await run(s, 'tasks'))?.lines)).not.toContain('\\u001b');
	});
	it('403 is the server decision; no session sends nothing', async () => {
		const a = make(() => json(403, { code: 'forbidden', message: 'm', request_id: 'req-3' }));
		expect(text(await run(a.s, 'tasks'))).toContain('odmowa dostępu (403)');
		const b = make(() => json(200, { items: [] }), 'dev');
		expect((await run(b.s, 'tasks'))?.ok).toBe(false);
		expect(b.calls).toEqual([]);
	});
});

describe('task', () => {
	const routes = (path: string): Response =>
		path === '/api/v1/tasks/linux-facts'
			? json(200, taskBody)
			: path.startsWith('/api/v1/tasks/linux-facts/versions/')
				? json(200, versionBody())
				: json(404, { code: 'not_found', message: 'm', request_id: 'r' });

	it('shows the newest version by default with risk, availability, inputs and steps', async () => {
		const { s, calls } = make(routes);
		const o = await run(s, 'task linux-facts');
		expect(calls).toEqual([
			'GET /api/v1/tasks/linux-facts',
			'GET /api/v1/tasks/linux-facts/versions/2'
		]);
		const t = text(o);
		expect(t).toContain('Ryzyko:');
		expect(t).toContain('D0 - Diagnostyka');
		expect(t).toContain('niedostępne: adapter nieodebrany');
		expect(t).toContain('Nic nie zostało uruchomione');
		expect(t).toContain('scope');
		expect(t).toContain('linux.facts@1');
		expect(t).toContain('gdy wynik main.n > 0');
		expect(t).toContain('Wersje:');
	});
	it('takes an explicit version', async () => {
		const { s, calls } = make(routes);
		await run(s, 'task linux-facts 1');
		expect(calls[1]).toBe('GET /api/v1/tasks/linux-facts/versions/1');
	});
	it('validates the arguments before any request', async () => {
		const { s, calls } = make(routes);
		for (const line of ['task Bad.Slug', 'task linux-facts 0', 'task linux-facts x', 'task']) {
			expect((await run(s, line))?.ok).toBe(false);
		}
		expect(calls).toEqual([]);
	});
	it('a hidden or missing task is "not found" through the server answer', async () => {
		const { s } = make(routes);
		const o = await run(s, 'task nope');
		expect(o?.ok).toBe(false);
	});
	it('bounds the text of a custom task that holds control sequences', async () => {
		const { s } = make((p) =>
			p === '/api/v1/tasks/x'
				? json(200, { ...taskBody, slug: 'x' })
				: json(200, versionBody({ name: 'n\x1b]0;evil\x07ame' }))
		);
		expect(JSON.stringify((await run(s, 'task x'))?.lines)).not.toContain('\\u001b');
	});
});

describe('registry and completion', () => {
	it('registers exactly two read-only task commands', () => {
		const paths = registry.specs.map((x) => x.path.join(' ')).filter((p) => /^tasks?\b/.test(p));
		expect(paths).toEqual(['tasks', 'task']);
	});
	it('Tab completes the command names', async () => {
		expect((await complete('ta', registry))?.candidates).toEqual(['task', 'tasks']);
	});
	it('help is in Polish and names the permission', async () => {
		const { s } = make(() => json(200, {}));
		const o = await run(s, 'help task');
		expect(text(o)).toContain('Użycie: task <id> [wersja]');
		expect(text(o)).toContain('host.read');
	});
});
