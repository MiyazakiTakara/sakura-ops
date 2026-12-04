import { describe, expect, it } from 'vitest';
import { registry } from './commands';
import type { SkrHost } from './context';
import { History } from './history';
import { resourceLines } from './resourceCommands';
import { SkrSession } from './session';
import { toHostResources } from '../api/hostResources';

const HID = '3f2b6c1e-8a4d-4c5e-9b7a-1d2e3f4a5b6c';
const json = (status: number, body: unknown): Response =>
	new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
const hostBody = {
	id: HID,
	alias: 'lab-web-01',
	description: 'Fictional',
	env: 'lab',
	state: 'active',
	tags: [],
	groups: [],
	metadata_rev: 1,
	policy_rev: 1,
	created_at: '2026-01-01T00:00:00Z',
	updated_at: '2026-01-01T00:00:00Z'
};
const obs = {
	host_id: HID,
	collected: true,
	status: 'ok',
	mem_total_bytes: 8589934592,
	mem_available_bytes: 4294967296,
	swap_total_bytes: 0,
	swap_used_bytes: 0,
	load1_milli: 520,
	load5_milli: 1500,
	load15_milli: 59,
	cpu_count: 4,
	cpu_model: 'Fictional CPU',
	uptime_seconds: 93784,
	disk_max_used_percent: 95,
	disk_max_used_mount: '/data',
	disk_mounts_count: 3,
	inode_max_used_percent: 40,
	observed_at: '2026-03-04T05:06:07Z',
	received_at: '2026-03-04T05:06:08Z',
	stale: false,
	stale_after_seconds: 3600
};

function make(routes: (path: string) => Response, mode: SkrHost['mode'] = 'signed_in') {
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
	const s = new SkrSession(h, { history: new History(null), confirm: async () => true });
	return { s, calls };
}
const run = (s: SkrSession, line: string) => s.run(line, new AbortController().signal);
const text = (o: Awaited<ReturnType<typeof run>>) => (o?.lines ?? []).map((l) => l.text).join('\n');

describe('host-resources', () => {
	it('resolves the alias, reads the observation (GET only) and prints values, freshness and both times', async () => {
		const { s, calls } = make((p) =>
			p.startsWith('/api/v1/hosts?') ? json(200, { items: [hostBody] }) : json(200, obs)
		);
		const o = await run(s, 'host-resources LAB-web-01');
		expect(calls).toEqual([
			'GET /api/v1/hosts?limit=50&q=lab-web-01',
			`GET /api/v1/hosts/${HID}/resources`
		]);
		expect(o?.ok).toBe(true);
		const t = text(o);
		expect(t).toMatch(/Stan danych:\s+aktualne/);
		expect(t).toMatch(/Odczyt:\s+pełny/);
		expect(t).toMatch(/Pamięć RAM \(użyta\):\s+4,0 GiB z 8,0 GiB/);
		expect(t).toMatch(/Obciążenie 1\/5\/15 min:\s+0,52 \/ 1,50 \/ 0,06/);
		expect(t).toMatch(/Najbardziej zapełniony dysk:\s+95% \(\/data\)/);
		expect(t).toContain('Odczytano (zegar agenta):');
		expect(t).toContain('Zapisano w hubie:');
		expect(t).toMatch(/Nieaktualne po:\s+1 h/);
		expect(o?.summary).toBe('Zasoby serwera lab-web-01: aktualne.');
	});
	it('by UUID it asks the card first (so a hidden host is "not found"), then the observation', async () => {
		const { s, calls } = make((p) =>
			p.endsWith('/resources') ? json(200, obs) : json(200, hostBody)
		);
		expect((await run(s, `host-resources ${HID}`))?.ok).toBe(true);
		expect(calls).toEqual([`GET /api/v1/hosts/${HID}`, `GET /api/v1/hosts/${HID}/resources`]);
		const hidden = make(() => json(404, { code: 'not_found', message: 'm', request_id: 'r' }));
		expect(text(await run(hidden.s, `host-resources ${HID}`))).toContain('nie znaleziono');
		const missing = make(() => json(200, { items: [] }));
		expect(text(await run(missing.s, 'host-resources nope'))).toContain('nie znaleziono');
	});
	it('says plainly when nothing was collected and invents nothing', async () => {
		const { s } = make((p) =>
			p.endsWith('/resources') ? json(200, { host_id: HID, collected: false }) : json(200, hostBody)
		);
		const o = await run(s, `host-resources ${HID}`);
		expect(text(o)).toContain('Nie zebrano jeszcze zasobów');
		expect(text(o)).not.toMatch(/GiB|%/);
		expect(o?.summary).toContain('brak odczytu');
	});
	it('labels a stale reading and a partial one, and shows no value for what is missing', async () => {
		const partial = {
			...obs,
			status: 'partial',
			error_code: 'loadavg_malformed',
			stale: true,
			load1_milli: undefined,
			load5_milli: undefined,
			load15_milli: undefined
		};
		const { s } = make((p) =>
			p.endsWith('/resources') ? json(200, partial) : json(200, hostBody)
		);
		const o = await run(s, `host-resources ${HID}`);
		const t = text(o);
		expect(t).toMatch(/Stan danych:\s+nieaktualne/);
		expect(t).toMatch(/Odczyt:\s+częściowy/);
		expect(t).toMatch(/Czego brakuje:\s+.*\(loadavg_malformed\)/);
		expect(t).toMatch(/Obciążenie 1\/5\/15 min:\s+brak odczytu/);
		expect(t).toContain('Odczyt jest nieaktualny');
		expect(o?.summary).toBe('Zasoby serwera lab-web-01: nieaktualne, odczyt częściowy.');
	});
	it('a body that is not the contract is an error, never a made-up success', async () => {
		const { s } = make((p) =>
			p.endsWith('/resources') ? json(200, { host_id: HID }) : json(200, hostBody)
		);
		expect((await run(s, `host-resources ${HID}`))?.ok).toBe(false);
	});
	it('server text from an agent cannot move the cursor: control characters are sanitised', () => {
		const r = toHostResources({
			...obs,
			cpu_model: 'A\u001b[2Jb\u0007c',
			disk_max_used_mount: '/m\u001b]0;x\u0007'
		});
		const lines = r ? resourceLines(r) : [];
		for (const l of lines) expect(l.text).not.toMatch(/[\u0000-\u0008\u000b-\u001f\u007f]/);
	});
	it('validates the argument, requires it and does not call the network on a bad one', async () => {
		const { s, calls } = make(() => json(200, { items: [] }));
		expect((await run(s, 'host-resources "a b"'))?.ok).toBe(false);
		expect((await run(s, 'host-resources'))?.ok).toBe(false);
		expect(calls).toEqual([]);
	});
	it('needs a session, and the help names the permission', async () => {
		const out = make(() => json(200, {}), 'dev');
		expect(text(await run(out.s, 'host-resources x'))).toContain('wymaga zalogowania');
		const { s } = make(() => json(200, {}));
		const h = text(await run(s, 'help host-resources'));
		expect(h).toContain('host.read');
		expect(registry.specs.some((x) => x.path.join(' ') === 'host-resources')).toBe(true);
	});
});
