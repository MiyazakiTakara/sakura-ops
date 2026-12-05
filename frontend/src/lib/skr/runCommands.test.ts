import { afterEach, describe, expect, it, vi } from 'vitest';
import { complete } from './complete';
import { registry } from './commands';
import type { SkrHost } from './context';
import { History } from './history';
import { SkrSession } from './session';

const DIGEST = `sha256:${'c'.repeat(64)}`;
const PID = '11111111-1111-4111-8111-111111111111';
const RID = '22222222-2222-4222-8222-222222222222';
const HID = '33333333-3333-4333-8333-333333333333';
const json = (status: number, body: unknown, headers: Record<string, string> = {}): Response =>
	new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json', ...headers }
	});

const runnable = { runnable: true };
const taskBody = {
	slug: 'echo',
	source: 'custom',
	retired: false,
	created_at: 'x',
	versions: [
		{
			version: 1,
			name: 'N',
			digest: DIGEST,
			risk: 'D0',
			capabilities: [],
			availability: runnable,
			published_at: 'x'
		}
	]
};
const versionBody = (extra: object = {}) => ({
	slug: 'echo',
	source: 'custom',
	retired: false,
	published_at: 'x',
	definition: {
		id: 'echo',
		version: 1,
		name: 'Echo',
		digest: DIGEST,
		risk: 'D0',
		capabilities: [],
		availability: runnable,
		inputs: [{ name: 'msg', type: 'string', label: 'M', required: true }],
		steps: [{ id: 'one', action: 'sakura.simulator.echo', version: 1, conditional: false }],
		document: { steps: [{ id: 'one' }] },
		...extra
	}
});
const host = {
	id: HID,
	alias: 'lab-01',
	description: '',
	env: 'lab',
	state: 'active',
	tags: [],
	groups: [],
	created_at: 'x',
	updated_at: 'x'
};
const plan = {
	id: PID,
	status: 'ready',
	task: { id: 'echo', version: 1, digest: DIGEST },
	risk: 'D0',
	inputs: { msg: 'hi' },
	inputs_digest: DIGEST,
	created_by: 'u',
	created_at: '2026-03-04T05:06:07Z',
	expires_at: '2026-03-04T05:21:07Z',
	digest: DIGEST,
	targets: [
		{
			host_id: HID,
			env: 'lab',
			state: 'active',
			policy_rev: 1,
			profile: null,
			membership_digest: DIGEST,
			adapter: null
		}
	]
};
const runBody = (state = 'queued', hostState = 'queued', stepState = 'pending') => ({
	id: RID,
	plan_id: PID,
	created_by: 'u',
	state,
	created_at: '2026-03-04T05:06:07Z',
	host_runs: [
		{
			host_id: HID,
			state: hostState,
			current_step: 0,
			step_count: 1,
			steps: [{ index: 0, step_id: 'one', state: stepState }]
		}
	]
});

interface Call {
	method: string;
	path: string;
	body?: string;
	key?: string;
}
function make(
	routes: (c: Call) => Response,
	o: { confirm?: boolean; mode?: SkrHost['mode'] } = {}
) {
	const calls: Call[] = [];
	const printed: string[] = [];
	const h: SkrHost = {
		mode: o.mode ?? 'signed_in',
		username: 'alice',
		globalPermissions: ['host.read', 'run.plan'],
		fetch: async (path, init) => {
			const hd = new Headers(init?.headers);
			const c: Call = {
				method: init?.method ?? 'GET',
				path,
				body: typeof init?.body === 'string' ? init.body : undefined,
				key: hd.get('Idempotency-Key') ?? undefined
			};
			calls.push(c);
			return routes(c);
		},
		navigate: async () => {},
		logout: async () => true
	};
	const s = new SkrSession(h, {
		history: new History(null),
		confirm: async () => o.confirm ?? true,
		print: (lines) => printed.push(...lines.map((l) => l.text))
	});
	return { s, calls, printed };
}
const run = (s: SkrSession, line: string, signal = new AbortController().signal) =>
	s.run(line, signal);
const text = (o: Awaited<ReturnType<typeof run>>) => (o?.lines ?? []).map((l) => l.text).join('\n');

const planRoutes = (c: Call): Response => {
	if (c.path.startsWith('/api/v1/tasks/echo/versions/1')) return json(200, versionBody());
	if (c.path === '/api/v1/tasks/echo') return json(200, taskBody);
	if (c.path.startsWith('/api/v1/hosts?')) return json(200, { items: [host] });
	if (c.method === 'POST' && c.path === '/api/v1/plans') return json(201, plan);
	return json(404, { code: 'not_found', message: '', request_id: 'r' });
};

describe('plan --host lookup', () => {
	const hostRow = (alias: string, id: string) => ({ ...host, alias, id });
	const ids = (n: number) => `44444444-4444-4444-8444-${String(n).padStart(12, '0')}`;
	it('pages until the exact alias is found and never takes a near match', async () => {
		const first = Array.from({ length: 50 }, (_, i) => hostRow(`lab-01x${i}`, ids(i + 1)));
		const { s, calls } = make((c) => {
			if (c.path.startsWith('/api/v1/hosts?')) {
				return c.path.includes('cursor=c2')
					? json(200, { items: [hostRow('LAB-01', HID)] })
					: json(200, { items: first, next_cursor: 'c2' });
			}
			return planRoutes(c);
		});
		const o = await run(s, 'plan echo --host lab-01 --input msg=hi');
		expect(o?.ok).toBe(true);
		const post = calls.find((c) => c.method === 'POST');
		expect(JSON.parse(post?.body ?? '{}').targets).toEqual({ host_ids: [HID] });
	});
	it('refuses when the exact alias is on no page, even if near matches exist', async () => {
		const { s, calls } = make((c) =>
			c.path.startsWith('/api/v1/hosts?')
				? json(200, { items: [hostRow('lab-010', ids(1))] })
				: planRoutes(c)
		);
		const o = await run(s, 'plan echo --host lab-01 --input msg=hi');
		expect(o?.ok).toBe(false);
		expect(text(o)).toContain('Nie znaleziono serwera');
		expect(calls.some((c) => c.method === 'POST')).toBe(false);
	});
	it('stops on a cursor that does not advance', async () => {
		let n = 0;
		const { s } = make((c) => {
			if (c.path.startsWith('/api/v1/hosts?')) {
				n++;
				return json(200, { items: [hostRow('lab-010', ids(1))], next_cursor: 'same' });
			}
			return planRoutes(c);
		});
		const o = await run(s, 'plan echo --host lab-01 --input msg=hi');
		expect(o?.ok).toBe(false);
		expect(n).toBeLessThanOrEqual(2);
	});
});

describe('plan', () => {
	it('creates a plan from aliases and typed inputs and says nothing ran', async () => {
		const { s, calls } = make(planRoutes);
		const o = await run(s, 'plan echo --host lab-01 --input msg=hi --ttl 600');
		expect(o?.ok).toBe(true);
		const post = calls.find((c) => c.method === 'POST');
		expect(JSON.parse(post?.body ?? '{}')).toEqual({
			task_slug: 'echo',
			task_version: 1,
			inputs: { msg: 'hi' },
			targets: { host_ids: [HID] },
			ttl_seconds: 600
		});
		expect(text(o)).toContain(DIGEST);
		expect(text(o)).toContain('nic nie zostało uruchomione');
		expect(text(o)).toContain(`run ${PID}`);
	});
	it('validates before any request: missing --host, bad alias, unknown option, bad input', async () => {
		const { s, calls } = make(planRoutes);
		for (const line of [
			'plan echo',
			'plan echo --host "a b"',
			'plan echo --host a --bogus 1',
			'plan echo --host a --ttl 5',
			'plan echo --host'
		]) {
			const o = await run(s, line);
			expect(o?.ok, line).toBe(false);
		}
		expect(calls).toEqual([]);
		const o = await run(s, 'plan echo --host lab-01');
		expect(text(o)).toContain('msg');
		const bad = await run(s, 'plan echo --host lab-01 --input nope=1');
		expect(text(bad)).toContain('nie ma wejścia');
	});
	it('refuses a task that is not runnable and a host that is not visible', async () => {
		const a = make((c) =>
			c.path.includes('/versions/')
				? json(
						200,
						versionBody({ availability: { runnable: false, reason: 'adapter_not_accepted' } })
					)
				: planRoutes(c)
		);
		expect(text(await run(a.s, 'plan echo --host lab-01 --input msg=x'))).toContain(
			'nie jest dostępne do planowania'
		);
		expect(a.calls.some((c) => c.method === 'POST')).toBe(false);
		const b = make((c) =>
			c.path.startsWith('/api/v1/hosts?') ? json(200, { items: [] }) : planRoutes(c)
		);
		expect(text(await run(b.s, 'plan echo --host ghost --input msg=x'))).toContain(
			'Nie znaleziono serwera'
		);
	});
	it('words the refusals of the server in Polish', async () => {
		const { s } = make((c) =>
			c.method === 'POST'
				? json(422, {
						code: 'invalid_inputs',
						message: 'x',
						request_id: 'rid1',
						issues: [{ code: 'bad', path: '/inputs/msg', message: 'm' }]
					})
				: planRoutes(c)
		);
		const o = await run(s, 'plan echo --host lab-01 --input msg=x');
		expect(o?.ok).toBe(false);
		expect(text(o)).toContain('Wejścia z błędem: msg');
		expect(text(o)).toContain('Nic nie zostało uruchomione');
	});
	it('needs a session', async () => {
		const { s, calls } = make(planRoutes, { mode: 'signed_out' });
		expect((await run(s, 'plan echo --host a --input msg=x'))?.ok).toBe(false);
		expect(calls).toEqual([]);
	});
});

describe('run', () => {
	const routes = (c: Call): Response => {
		if (c.method === 'POST' && c.path === `/api/v1/plans/${PID}/runs`) return json(201, runBody());
		if (c.path === `/api/v1/plans/${PID}`) return json(200, plan);
		if (c.path.startsWith('/api/v1/hosts/')) return json(200, host);
		return json(404, { code: 'not_found', message: '', request_id: 'r' });
	};
	it('shows the plan, asks, and posts with the deterministic Idempotency-Key', async () => {
		const { s, calls, printed } = make(routes);
		const o = await run(s, `run ${PID}`);
		expect(o?.ok).toBe(true);
		expect(printed.join('\n')).toContain(DIGEST);
		expect(printed.join('\n')).toContain('lab-01');
		const post = calls.find((c) => c.method === 'POST');
		expect(post?.key).toBe(`ui-${PID}`);
		expect(text(o)).toContain('w kolejce');
		expect(text(o)).toContain('nic jeszcze nie zostało wykonane');
	});
	it('does nothing when the confirmation is refused', async () => {
		const { s, calls } = make(routes, { confirm: false });
		const o = await run(s, `run ${PID}`);
		expect(text(o)).toContain('Nic nie zostało uruchomione');
		expect(calls.some((c) => c.method === 'POST')).toBe(false);
	});
	it('explains a stale plan with its reasons and an already-run plan', async () => {
		const stale = make((c) =>
			c.method === 'POST'
				? json(409, {
						code: 'plan_stale',
						message: 'x',
						request_id: 'r',
						reasons: ['host_state_changed']
					})
				: routes(c)
		);
		const o = await run(stale.s, `run ${PID}`);
		expect(o?.ok).toBe(false);
		expect(text(o)).toContain('nowy plan');
		expect(text(o)).toContain('stan serwera zmienił się');
		const again = make((c) =>
			c.method === 'POST'
				? json(409, { code: 'plan_already_run', message: 'x', request_id: 'r' })
				: routes(c)
		);
		expect(text(await run(again.s, `run ${PID}`))).toContain('tylko raz');
	});
	it('refuses a plan that is not ready and a non UUID, with no POST', async () => {
		const { s, calls } = make((c) =>
			c.path === `/api/v1/plans/${PID}` ? json(200, { ...plan, status: 'expired' }) : routes(c)
		);
		expect(text(await run(s, `run ${PID}`))).toContain('wygasł');
		expect((await run(s, 'run abc'))?.ok).toBe(false);
		expect(calls.some((c) => c.method === 'POST')).toBe(false);
	});
});

describe('runs and run-status', () => {
	it('lists runs with a state filter and a bad filter is a usage error', async () => {
		const { s, calls } = make(() =>
			json(200, {
				items: [{ id: RID, plan_id: PID, created_by: 'u', state: 'running', created_at: 'x' }]
			})
		);
		const o = await run(s, 'runs running');
		expect(calls[0]?.path).toBe('/api/v1/runs?limit=20&state=running');
		expect(text(o)).toContain(RID);
		expect(text(o)).toContain('trwa');
		expect((await run(s, 'runs weird'))?.ok).toBe(false);
	});
	it('prints one run per host and step, with reasons in Polish', async () => {
		const body = {
			...runBody('failed', 'blocked', 'blocked'),
			host_runs: [
				{
					...runBody().host_runs[0],
					state: 'blocked',
					reason: 'host_state_changed',
					steps: [{ index: 0, step_id: 'one', state: 'blocked', reason: 'host_state_changed' }]
				}
			]
		};
		const { s } = make((c) =>
			c.path.startsWith('/api/v1/hosts/') ? json(200, host) : json(200, body)
		);
		const o = await run(s, `run-status ${RID}`);
		expect(text(o)).toContain('lab-01');
		expect(text(o)).toContain('zablokowany');
		expect(text(o)).toContain('stan serwera zmienił się');
	});
	it.each([
		['capability_missing', 'zgłosił listę akcji bez tej akcji'],
		['capability_unknown', 'nie zgłosił listy akcji']
	])(
		'run-status shows the execution-time capability reason %s on host, step and command',
		async (code, part) => {
			const body = {
				...runBody('failed', 'blocked', 'blocked'),
				host_runs: [
					{
						...runBody().host_runs[0],
						state: 'failed',
						reason: code,
						steps: [
							{
								index: 0,
								step_id: 'one',
								state: 'failed',
								reason: code,
								command: {
									command_id: '44444444-4444-4444-8444-444444444444',
									status: 'rejected',
									key_id: 'ed25519:00',
									expires_at: 'x',
									reason: code
								}
							}
						]
					}
				]
			};
			const { s } = make((c) =>
				c.path.startsWith('/api/v1/hosts/') ? json(200, host) : json(200, body)
			);
			const o = text(await run(s, `run-status ${RID}`));
			expect(o).toContain(part);
			expect(o).not.toContain('nieznana tej wersji');
		}
	);
});

describe('run-status shows the typed outputs of a step', () => {
	const stepWith = (result: object) => ({
		...runBody('succeeded', 'succeeded', 'succeeded'),
		host_runs: [
			{
				...runBody().host_runs[0],
				state: 'succeeded',
				steps: [
					{
						index: 0,
						step_id: 'main',
						state: 'succeeded',
						command: {
							command_id: '44444444-4444-4444-8444-444444444444',
							status: 'succeeded',
							key_id: 'ed25519:00',
							expires_at: 'x'
						},
						result
					}
				]
			}
		]
	});
	const facts = {
		outcome: 'succeeded',
		effect: 'none',
		received_at: '2026-03-04T05:06:08Z',
		observed_at: '2026-03-04T05:06:07Z',
		outputs: {
			os_id: 'ubuntu',
			os_version: '24.04',
			kernel: '6.8.0-45-generic',
			arch: 'amd64',
			uptime_seconds: 93784,
			boot_id: '0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d',
			status: 'ok',
			error_code: '',
			changed: false,
			adapter_id: 'linux-common',
			adapter_version: '1',
			observed_at: '2026-03-04T05:06:07Z'
		},
		hub_measured: { offer_to_ack_ms: 12 }
	};
	it('prints each output in Polish, with the adapter and the hub measurement labelled as such', async () => {
		const { s } = make((c) =>
			c.path.startsWith('/api/v1/hosts/') ? json(200, host) : json(200, stepWith(facts))
		);
		const t = text(await run(s, `run-status ${RID}`));
		expect(t).toContain('Wynik kroku 1. main');
		expect(t).toMatch(/System:\s+ubuntu/);
		expect(t).toMatch(/Wersja systemu:\s+24\.04/);
		expect(t).toMatch(/Architektura:\s+amd64/);
		expect(t).toMatch(/Czas działania:\s+1 d 2 h 3 min/);
		expect(t).toContain('linux-common 1');
		expect(t).toContain('potwierdzenie przyjęcia po 12 ms (nie czas wykonania)');
		expect(t).not.toContain('Odczyt częściowy');
	});
	it('says a partial reading is partial and shows no value that was not reported', async () => {
		const partial = {
			...facts,
			outputs: { os_id: 'ubuntu', status: 'partial', error_code: 'uptime_unavailable' }
		};
		const { s } = make((c) =>
			c.path.startsWith('/api/v1/hosts/') ? json(200, host) : json(200, stepWith(partial))
		);
		const t = text(await run(s, `run-status ${RID}`));
		expect(t).toContain('Odczyt częściowy');
		expect(t).toContain('brak czasu działania');
		expect(t).not.toContain('Identyfikator rozruchu');
	});
	it('does not show the values of a result the hub refused, and cleans control characters of agent text', async () => {
		const refused = {
			outcome: 'succeeded',
			effect: 'none',
			received_at: 'x',
			rejected: 'output_type_mismatch',
			outputs: {}
		};
		const { s } = make((c) =>
			c.path.startsWith('/api/v1/hosts/') ? json(200, host) : json(200, stepWith(refused))
		);
		const t = text(await run(s, `run-status ${RID}`));
		expect(t).toContain('Hub nie uznał wyniku agenta');
		const evil = { ...facts, outputs: { ...facts.outputs, kernel: 'a\u001b[2Jb\u0007c' } };
		const { s: s2 } = make((c) =>
			c.path.startsWith('/api/v1/hosts/') ? json(200, host) : json(200, stepWith(evil))
		);
		const t2 = text(await run(s2, `run-status ${RID}`));
		expect(t2).not.toContain('\u001b');
		expect(t2).not.toContain('\u0007');
	});
	it('a body whose result is not a typed object is not shown at all', async () => {
		const bad = { ...facts, outputs: { os_id: { nested: 1 } } };
		const { s } = make((c) =>
			c.path.startsWith('/api/v1/hosts/') ? json(200, host) : json(200, stepWith(bad))
		);
		const o = await run(s, `run-status ${RID}`);
		expect(o?.ok).toBe(false);
	});
});

describe('run-watch', () => {
	const sse = (text: string): Response =>
		new Response(
			new ReadableStream({
				start(c) {
					c.enqueue(new TextEncoder().encode(text));
					c.close();
				}
			}),
			{ headers: { 'Content-Type': 'text/event-stream' } }
		);
	it('prints events as they come, ends on end and confirms with a read', async () => {
		let reads = 0;
		const { s, printed } = make((c) => {
			if (c.path.endsWith('/events'))
				return sse(
					`id: 2\nevent: run.status\ndata: {"run_id":"${RID}","state":"succeeded"}\n\nid: 3\nevent: end\ndata: {}\n\n`
				);
			if (c.path.startsWith('/api/v1/hosts/')) return json(200, host);
			reads++;
			return json(200, runBody(reads === 1 ? 'running' : 'succeeded', 'running', 'running'));
		});
		const o = await run(s, `run-watch ${RID}`);
		expect(printed.join('\n')).toContain('uruchomienie: zakończone powodzeniem');
		expect(text(o)).toContain('zakończone powodzeniem');
	});
	it('Ctrl+C stops watching and says the run goes on (never cancels)', async () => {
		const ctl = new AbortController();
		const { s, calls } = make((c) => {
			if (c.path.endsWith('/events')) {
				ctl.abort();
				throw new DOMException('aborted', 'AbortError');
			}
			if (c.path.startsWith('/api/v1/hosts/')) return json(200, host);
			return json(200, runBody('running'));
		});
		const o = await run(s, `run-watch ${RID}`, ctl.signal);
		expect(text(o)).toContain('trwa dalej');
		expect(text(o)).toContain('nie jest anulowanie');
		expect(calls.every((c) => c.method === 'GET')).toBe(true);
	});
});

describe('run-watch reconnects by the reason of the closed frame', () => {
	afterEach(() => vi.useRealTimers());
	const sse = (text: string): Response =>
		new Response(
			new ReadableStream({
				start(c) {
					c.enqueue(new TextEncoder().encode(text));
					c.close();
				}
			}),
			{ headers: { 'Content-Type': 'text/event-stream' } }
		);
	const closed = (reason: string) => `id: 2\nevent: closed\ndata: {"reason":"${reason}"}\n\n`;
	const END = 'id: 3\nevent: end\ndata: {}\n\n';
	function watch(frames: string[]) {
		let opened = 0;
		const m = make((c) => {
			if (c.path.endsWith('/events'))
				return sse(frames[Math.min(opened++, frames.length - 1)] ?? '');
			if (c.path.startsWith('/api/v1/hosts/')) return json(200, host);
			return json(200, runBody('running'));
		});
		return { ...m, opens: () => opened };
	}
	it('reconnects at once after lifetime and goes on', async () => {
		const w = watch([closed('lifetime'), END]);
		const o = await run(w.s, `run-watch ${RID}`);
		expect(w.opens()).toBe(2);
		expect(text(o)).toContain('Koniec śledzenia');
	});
	it('reconnects with a back-off after shutdown and unavailable', async () => {
		vi.useFakeTimers();
		for (const reason of ['shutdown', 'unavailable']) {
			const w = watch([closed(reason), closed(reason), END]);
			const p = run(w.s, `run-watch ${RID}`);
			await vi.advanceTimersByTimeAsync(60_000);
			const o = await p;
			expect(w.opens(), reason).toBe(3);
			expect(text(o), reason).toContain('Koniec śledzenia');
		}
	});
	it('gives up after a bounded number of failures', async () => {
		vi.useFakeTimers();
		const w = watch([closed('shutdown')]);
		const p = run(w.s, `run-watch ${RID}`);
		await vi.advanceTimersByTimeAsync(10 * 60_000);
		const o = await p;
		expect(o?.ok).toBe(false);
		expect(w.opens()).toBeLessThanOrEqual(7);
	});
	it('stops on session_ended, not_visible and forbidden and does not reconnect', async () => {
		for (const reason of ['session_ended', 'not_visible', 'forbidden']) {
			const w = watch([closed(reason), END]);
			const o = await run(w.s, `run-watch ${RID}`);
			expect(w.opens(), reason).toBe(1);
			expect(text(o), reason).toContain('Koniec śledzenia');
		}
	});
	it('Ctrl+C during the back-off only stops watching', async () => {
		vi.useFakeTimers();
		const ctl = new AbortController();
		const w = watch([closed('shutdown')]);
		const p = run(w.s, `run-watch ${RID}`, ctl.signal);
		await vi.advanceTimersByTimeAsync(100);
		ctl.abort();
		const o = await p;
		expect(text(o)).toContain('nie jest anulowanie');
		expect(w.calls.every((c) => c.method === 'GET')).toBe(true);
	});
});

describe('completion and help', () => {
	it('completes the new command names and the options of plan', async () => {
		expect((await complete('run', registry))?.candidates).toEqual([
			'run',
			'run-cancel',
			'run-status',
			'run-watch',
			'runs'
		]);
		expect((await complete('plan', registry))?.candidates).toEqual([
			'plan',
			'plan-cancel',
			'plans'
		]);
		expect((await complete('plan echo --', registry))?.candidates).toEqual([
			'--host',
			'--input',
			'--ttl'
		]);
		expect((await complete('runs ', registry))?.candidates).toContain('running');
	});
	it('help describes plan with its options in Polish', async () => {
		const { s } = make(() => json(200, {}));
		const o = await run(s, 'help plan');
		expect(text(o)).toContain('--host <alias[,alias]>');
		expect(text(o)).toContain('można powtarzać');
		expect(text(await run(s, 'help'))).toContain('run-watch');
	});
});

describe('run-cancel', () => {
	const running = { ...runBody('running', 'running', 'running') };
	it('asks first, posts once, and says it is a request, not the end', async () => {
		const { s, calls } = make((c) =>
			c.method === 'POST'
				? json(202, { ...running, cancel_requested_at: '2026-03-04T05:07:00Z' })
				: json(200, running)
		);
		const o = await run(s, `run-cancel ${RID}`);
		expect(o?.ok).toBe(true);
		expect(text(o)).toContain('Anulowanie zlecone');
		expect(text(o)).toContain('prośba, nie koniec');
		expect(calls.filter((c) => c.method === 'POST').map((c) => c.path)).toEqual([
			`/api/v1/runs/${RID}/cancel`
		]);
	});
	it('does nothing without the confirmation, for a finished run and for a repeated request', async () => {
		const a = make(() => json(200, running), { confirm: false });
		expect(text(await run(a.s, `run-cancel ${RID}`))).toContain('Uruchomienie trwa dalej');
		expect(a.calls.some((c) => c.method === 'POST')).toBe(false);
		const b = make(() => json(200, runBody('succeeded')));
		expect(text(await run(b.s, `run-cancel ${RID}`))).toContain('nie ma czego anulować');
		const c = make(() => json(200, { ...running, cancel_requested_at: '2026-03-04T05:07:00Z' }));
		expect(text(await run(c.s, `run-cancel ${RID}`))).toContain('już zażądane');
		expect(b.calls.concat(c.calls).some((x) => x.method === 'POST')).toBe(false);
	});
	it('does not claim a cancellation when the server recorded none', async () => {
		const { s } = make((c) =>
			c.method === 'POST' ? json(200, runBody('succeeded')) : json(200, running)
		);
		const o = await run(s, `run-cancel ${RID}`);
		expect(o?.ok).toBe(false);
		expect(o?.summary).not.toContain('Anulowanie zlecone');
		expect(text(o)).toContain('Nic do anulowania');
		expect(text(o)).not.toContain('Anulowanie zlecone');
	});
	it('shows the refusal of the server', async () => {
		const { s } = make((c) =>
			c.method === 'POST'
				? json(403, { code: 'forbidden', message: 'x', request_id: 'r' })
				: json(200, running)
		);
		const o = await run(s, `run-cancel ${RID}`);
		expect(o?.ok).toBe(false);
	});
});
