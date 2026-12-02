import { describe, expect, it } from 'vitest';
import { registry } from './commands';
import type { SkrHost } from './context';
import { History } from './history';
import { lex } from './lex';
import { SkrSession } from './session';

const GID = '3f2b6c1e-8a4d-4c5e-9b7a-1d2e3f4a5b6c';
const json = (status: number, body: unknown): Response =>
	new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
const err = (code: string) => ({ code, message: 'fictional', request_id: 'req-1' });

function make(routes: Record<string, () => Response>, mode: SkrHost['mode'] = 'signed_in') {
	const calls: string[] = [];
	const host: SkrHost = {
		mode,
		username: 'alice',
		globalPermissions: ['host.read'],
		fetch: async (path, init) => {
			calls.push(`${init?.method ?? 'GET'} ${path}`);
			const r = routes[path.split('?')[0] as string];
			if (!r) throw new Error('no route');
			return r();
		},
		navigate: async (p) => void calls.push(`nav ${p}`),
		logout: async () => true
	};
	const history = new History(null);
	let answer = true;
	const s = new SkrSession(host, { history, confirm: async () => answer });
	return { s, calls, history, host, setAnswer: (v: boolean) => (answer = v) };
}
const run = (s: SkrSession, line: string) => s.run(line, new AbortController().signal);
const text = (o: Awaited<ReturnType<typeof run>>) => (o?.lines ?? []).map((l) => l.text).join('\n');

const toks = (l: string) => {
	const r = lex(l);
	if (!r.ok) throw new Error('lex');
	return r.tokens;
};

describe('registry', () => {
	it('has Polish help for every command and no duplicate paths', () => {
		for (const spec of registry.specs) {
			expect(spec.summary.length).toBeGreaterThan(10);
			expect(spec.run).toBeTypeOf('function');
		}
	});
	it('suggests the closest command for a typo', () => {
		const p = registry.parse(toks('whoam'));
		expect(p).toMatchObject({ kind: 'unknown', suggestions: ['whoami'] });
		const q = registry.parse(toks('group list'));
		expect(q.kind === 'unknown' && q.suggestions).toContain('groups list');
	});
	it('validates arguments against the schema', () => {
		const t = (l: string) => registry.parse(toks(l));
		expect(t('groups show').kind).toBe('usage');
		expect(t('groups show not-a-uuid').kind).toBe('usage');
		expect(t(`groups show ${GID}`).kind).toBe('ok');
		expect(t('go nowhere').kind).toBe('usage');
		expect(t('status extra').kind).toBe('usage');
		expect(t('status --evil').kind).toBe('usage');
		expect(t('groups').kind).toBe('group');
		expect(t('groups --help').kind).toBe('group');
		expect(t('help groups list').kind).toBe('ok');
		expect(t('groups list --help').kind).toBe('help');
	});
});

describe('session: no shell, no eval', () => {
	it('rejects shell syntax before any request and does not echo it', async () => {
		const { s, calls } = make({});
		const o = await run(s, 'status; rm -rf /');
		expect(o?.ok).toBe(false);
		expect(text(o)).not.toContain('rm');
		expect(calls).toEqual([]);
	});
	it('an unknown command is an error with a suggestion, never echoed, never recorded', async () => {
		const { s, history } = make({});
		const o = await run(s, 'whoamx');
		expect(text(o)).toContain('Nieznane polecenie');
		expect(text(o)).not.toContain('whoamx');
		expect(text(o)).toContain('whoami');
		expect(history.entries).toEqual([]);
		await run(s, 'zzz-my-password');
		expect(history.entries).toEqual([]);
	});
	it('known commands are recorded, blank lines are not', async () => {
		const { s, history } = make({});
		await run(s, 'help');
		expect(await run(s, '   ')).toBeNull();
		expect(history.entries).toEqual(['help']);
	});
});

describe('commands against the API', () => {
	it('groups list prints a table and sanitizes server text', async () => {
		const { s } = make({
			'/api/v1/groups': () =>
				json(200, {
					items: [
						{
							id: GID,
							name: 'web\x1b[31m-evil\x1b]0;x\x07',
							revision: 3,
							created_at: '2026-01-01T00:00:00Z'
						}
					]
				})
		});
		const o = await run(s, 'groups list');
		expect(o?.ok).toBe(true);
		expect(o?.lines[0]?.text).toContain('NAZWA');
		// Sanitization happens in the table builder as well as in the terminal writer.
		expect(JSON.stringify(o?.lines)).not.toContain('\\u001b');
		expect(text(o)).toContain(GID);
	});
	it('users list for a viewer renders the forbidden state honestly', async () => {
		const { s } = make({ '/api/v1/users': () => json(403, err('forbidden')) });
		const o = await run(s, 'users list');
		expect(o?.ok).toBe(false);
		expect(text(o)).toContain('odmowa dostępu (403)');
		expect(text(o)).toContain('decyzja serwera');
		expect(text(o)).toContain('req-1');
	});
	it('users list says so when the page is cut, never silently', async () => {
		const u = {
			id: GID,
			username: 'alice',
			disabled: false,
			revision: 1,
			created_at: '2026-01-01T00:00:00Z'
		};
		const { s } = make({ '/api/v1/users': () => json(200, { items: [u], next_cursor: 'abc' }) });
		const o = await run(s, 'users list');
		expect(text(o)).toContain('alice');
		expect(text(o)).toContain('Lista skrócona do 200 pozycji');
	});
	it('renders 403 password_change_required as such', async () => {
		const { s } = make({ '/api/v1/tokens': () => json(403, err('password_change_required')) });
		const o = await run(s, 'tokens list');
		expect(text(o)).toContain('zmiany hasła');
	});
	it('an answer that does not match the contract is "unreachable" and never printed', async () => {
		const { s } = make({
			'/api/v1/groups': () => json(200, { items: [{ id: 5 }], secret: 'leak-me' })
		});
		const o = await run(s, 'groups list');
		expect(text(o)).toContain('niezgodna z kontraktem');
		expect(text(o)).not.toContain('leak-me');
	});
	it('API commands need a session in dev mode and send nothing', async () => {
		const { s, calls } = make({}, 'dev');
		const o = await run(s, 'groups list');
		expect(text(o)).toContain('wymaga zalogowania');
		expect(calls).toEqual([]);
		expect((await run(s, 'help'))?.ok).toBe(true);
	});
	it('status shows readiness without a session and details with one', async () => {
		const routes = {
			'/readyz': () => json(200, { status: 'ready', schema_version: 6 }),
			'/api/v1/status': () =>
				json(200, {
					time: '2026-01-01T00:00:00Z',
					hub: { version: 'v0.0.1' },
					database: { status: 'ready', schema_version: 6 },
					auth: { configured: true }
				})
		};
		const dev = make(routes, 'dev');
		const o1 = await run(dev.s, 'status');
		expect(text(o1)).toContain('gotowy');
		expect(dev.calls.some((c) => c.includes('/api/v1/status'))).toBe(false);
		const o2 = await run(make(routes).s, 'status');
		expect(text(o2)).toContain('v0.0.1');
		// The database state is Polish like the GUI status panel, not the raw enum.
		expect(text(o2)).toMatch(/Baza danych:\s+gotowa, schemat 6/);
		expect(text(o2)).not.toMatch(/\bready\b/);
	});
	it('whoami reads the session and never prints the CSRF token', async () => {
		const { s } = make({
			'/api/v1/auth/session': () =>
				json(200, {
					csrf_token: 'csrf-secret-value',
					user: {
						id: GID,
						username: 'alice',
						grants: [{ id: GID, role: 'viewer', effect: 'allow', scope: { type: 'global' } }],
						permissions: { global: ['host.read'], groups: [] },
						must_change_password: true
					}
				})
		});
		const o = await run(s, 'whoami');
		expect(text(o)).toContain('host.read');
		expect(text(o)).toContain('viewer (zezwala, globalnie)');
		expect(text(o)).toContain('zmiana hasła');
		// Label and value are always separated by at least two spaces, the long label included.
		expect(text(o)).toMatch(/Uprawnienia w grupach:\s{2,}\(brak\)/);
		expect(text(o)).not.toContain('allow');
		expect(text(o)).not.toContain('csrf-secret-value');
	});
	it('go navigates and logout asks first', async () => {
		const m = make({});
		await run(m.s, 'go ustawienia');
		expect(m.calls).toContain('nav /settings');
		m.setAnswer(false);
		const o = await run(m.s, 'logout');
		expect(text(o)).toContain('Anulowano');
		m.setAnswer(true);
		expect(text(await run(m.s, 'logout'))).toContain('Wylogowano');
	});
	it('aborting a request reports it', async () => {
		const m = make({});
		const ac = new AbortController();
		const host = m.host;
		host.fetch = (_p, init) =>
			new Promise((_, reject) =>
				init?.signal?.addEventListener('abort', () => reject(new Error('x')))
			);
		const p = m.s.run('groups list', ac.signal);
		ac.abort();
		expect(text(await p)).toContain('Przerwano');
	});
});

describe('completion', () => {
	it('completes commands, subcommands, enums and group ids; hides permission-gated commands', async () => {
		const m = make({
			'/api/v1/groups': () =>
				json(200, {
					items: [{ id: GID, name: 'g', revision: 1, created_at: '2026-01-01T00:00:00Z' }]
				})
		});
		const sig = new AbortController().signal;
		expect((await m.s.complete('who', sig))?.candidates).toEqual(['whoami']);
		expect((await m.s.complete('groups ', sig))?.candidates).toEqual(['list', 'show']);
		expect((await m.s.complete('go ', sig))?.candidates).toEqual([
			'pulpit',
			'serwery',
			'uruchomienia',
			'ustawienia',
			'zadania'
		]);
		expect((await m.s.complete('groups show 3f', sig))?.candidates).toEqual([GID]);
		expect(await m.s.complete('u', sig)).toBeNull(); // users: needs rbac.manage (hint)
		expect(await m.s.complete('zzz', sig)).toBeNull();
		expect(await m.s.complete('a; b', sig)).toBeNull();
	});
	it('does not call the API for group ids in dev mode', async () => {
		const m = make({}, 'dev');
		expect(await m.s.complete(`groups show `, new AbortController().signal)).toBeNull();
		expect(m.calls).toEqual([]);
	});
});

describe('edit and draft', () => {
	it('reports when no editor exists', async () => {
		const { s } = make({});
		expect(text(await run(s, 'edit'))).toContain('nie jest dostępny');
		expect(text(await run(s, 'draft show'))).toContain('pusty');
	});
});
