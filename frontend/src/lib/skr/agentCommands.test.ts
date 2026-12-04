import { describe, expect, it } from 'vitest';
import { registry } from './commands';
import type { SkrHost } from './context';
import { History } from './history';
import { SkrSession } from './session';

const AGENT = '3f2b6c1e-8a4d-4c5e-9b7a-1d2e3f4a5b6c';
const SERIAL = 'ab'.repeat(16);
const json = (status: number, body: unknown): Response =>
	new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

function make(
	routes: (path: string, body: string) => Response,
	answer = true,
	perms = ['enrollment.manage']
) {
	const calls: string[] = [];
	const asked: string[] = [];
	const h: SkrHost = {
		mode: 'signed_in',
		username: 'alice',
		globalPermissions: perms,
		fetch: async (path, init) => {
			calls.push(`${init?.method ?? 'GET'} ${path}`);
			return routes(path, String(init?.body ?? ''));
		},
		navigate: async () => {},
		logout: async () => true
	};
	const s = new SkrSession(h, {
		history: new History(null),
		confirm: async (q) => (asked.push(q), answer)
	});
	return { s, calls, asked };
}
const run = (s: SkrSession, line: string) => s.run(line, new AbortController().signal);
const text = (o: Awaited<ReturnType<typeof run>>) => (o?.lines ?? []).map((l) => l.text).join('\n');

describe('agent lifecycle commands (NEXT-027)', () => {
	it('registers both commands', () => {
		const names = registry.specs.map((s) => s.path.join(' '));
		expect(names).toContain('agent revoke');
		expect(names).toContain('agent cert-revoke');
	});

	it('both ask first, and a "no" sends nothing', async () => {
		const { s, calls, asked } = make(() => json(200, { certificates_revoked: 1 }), false);
		const a = await run(s, `agent revoke ${AGENT}`);
		const c = await run(s, `agent cert-revoke ${AGENT} ${SERIAL}`);
		expect(asked).toHaveLength(2);
		expect(calls).toEqual([]);
		expect(text(a)).toContain('Nic nie zmieniono');
		expect(text(c)).toContain('Nic nie zmieniono');
	});

	it('cert-revoke tells the truth: the whole key lineage goes, recovery is de-enrol then reinstall', async () => {
		const { s, asked } = make(() => json(200, { certificates_revoked: 1 }), false);
		await run(s, `agent cert-revoke ${AGENT} ${SERIAL}`);
		expect(asked).toHaveLength(1);
		expect(asked[0]).toContain('poprzedniki i odnowienia');
		expect(asked[0]).toContain('wyrejestruj agenta');
		expect(asked[0]).toContain('zainstaluj agenta od nowa');
		expect(asked[0]).not.toContain('zostanie zarejestrowany ponownie');
	});

	it('revoke sends the reason and reports what the server revoked', async () => {
		const { s, calls } = make((_p, body) => {
			expect(JSON.parse(body)).toEqual({ reason: 'key_compromise' });
			return json(200, { identity: {}, certificates_revoked: 3, host_policy_rev: 2 });
		});
		const o = await run(s, `agent revoke ${AGENT} --reason key_compromise`);
		expect(o?.ok).toBe(true);
		expect(calls).toEqual([`POST /api/v1/agents/${AGENT}/revoke`]);
		expect(text(o)).toContain('3');
	});

	it('cert-revoke addresses one serial', async () => {
		const { s, calls } = make(() => json(200, { certificates_revoked: 2 }));
		const o = await run(s, `agent cert-revoke ${AGENT} ${SERIAL} --reason other`);
		expect(o?.ok).toBe(true);
		expect(calls).toEqual([`POST /api/v1/agents/${AGENT}/certificates/${SERIAL}/revoke`]);
	});

	it('refuses malformed input before any request', async () => {
		const { s, calls } = make(() => json(200, {}));
		expect((await run(s, 'agent revoke not-a-uuid'))?.ok).toBe(false);
		expect((await run(s, `agent revoke ${AGENT} --reason because`))?.ok).toBe(false);
		expect((await run(s, `agent cert-revoke ${AGENT} nothex`))?.ok).toBe(false);
		expect(calls).toEqual([]);
	});

	it('shows the server decision: reauth, forbidden, already revoked, unknown', async () => {
		for (const [status, code, needle] of [
			[403, 'reauth_required', 'potwierdzenia hasła'],
			[409, 'already_revoked', 'już unieważniony'],
			[404, 'not_found', 'nie']
		] as const) {
			const { s } = make(() => json(status, { code, message: 'x', request_id: 'r1' }));
			const o = await run(s, `agent revoke ${AGENT}`);
			expect(o?.ok).toBe(false);
			expect(text(o).toLowerCase()).toContain(needle.toLowerCase());
		}
	});
});
