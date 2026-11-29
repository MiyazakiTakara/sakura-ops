import { describe, expect, it } from 'vitest';
import type { ApiResult, Requester } from '../api/client';
import { failure } from '../api/client';
import { Reauth } from './reauth.svelte';

function requester(answers: Response[]): { r: Requester; calls: { path: string; body: string }[] } {
	const calls: { path: string; body: string }[] = [];
	return {
		calls,
		r: {
			async fetch(path, init) {
				calls.push({ path, body: String(init?.body ?? '') });
				const a = answers.shift();
				if (!a) throw new Error('unexpected call');
				return a;
			}
		}
	};
}
const reply = (status: number, body?: unknown, h: Record<string, string> = {}) =>
	new Response(body === undefined ? null : JSON.stringify(body), { status, headers: h });
const env = (code: string) => ({ code, message: 'fictional', request_id: 'req-1' });

const ok = (): ApiResult<string> => ({ ok: true, status: 200, data: 'done' });
const needReauth = (): ApiResult<string> => ({ ...failure('reauth_required', 403) });

describe('Reauth.run', () => {
	it('passes a success straight through without asking', async () => {
		const { r, calls } = requester([]);
		const ra = new Reauth(r);
		expect(await ra.run(async () => ok())).toEqual(ok());
		expect(ra.open).toBe(false);
		expect(calls).toHaveLength(0);
	});

	it('passes other failures through without asking', async () => {
		const ra = new Reauth(requester([]).r);
		const f = failure('forbidden', 403);
		expect(await ra.run(async () => f)).toBe(f);
		expect(ra.open).toBe(false);
	});

	it('asks once, confirms, and repeats the action once', async () => {
		const { r, calls } = requester([reply(200, { reauth_expires_at: '2030-01-01T00:00:00Z' })]);
		const ra = new Reauth(r);
		let runs = 0;
		const p = ra.run(async () => (++runs === 1 ? needReauth() : ok()));
		await Promise.resolve();
		await Promise.resolve();
		expect(ra.open).toBe(true);
		expect(await ra.submit('a fictional pass phrase')).toBe(true);
		expect(await p).toEqual(ok());
		expect(runs).toBe(2);
		expect(ra.open).toBe(false);
		expect(calls).toEqual([
			{ path: '/api/v1/auth/reauth', body: JSON.stringify({ password: 'a fictional pass phrase' }) }
		]);
	});

	it('keeps the prompt open after a wrong password, with a generic message', async () => {
		const { r } = requester([reply(403, env('reauth_failed')), reply(200, {})]);
		const ra = new Reauth(r);
		let runs = 0;
		const p = ra.run(async () => (++runs === 1 ? needReauth() : ok()));
		await Promise.resolve();
		await Promise.resolve();
		expect(await ra.submit('wrong wrong wrong')).toBe(false);
		expect(ra.open).toBe(true);
		expect(ra.error).toBe('Nieprawidłowe hasło.');
		expect(runs).toBe(1);
		expect(await ra.submit('right right right')).toBe(true);
		expect(await p).toEqual(ok());
	});

	it('shows the wait time when throttled and does not repeat the action', async () => {
		const { r } = requester([reply(429, env('login_throttled'), { 'Retry-After': '90' })]);
		const ra = new Reauth(r);
		let runs = 0;
		void ra.run(async () => (++runs === 1 ? needReauth() : ok()));
		await Promise.resolve();
		await Promise.resolve();
		await ra.submit('whatever whatever');
		expect(ra.error).toContain('2 min');
		expect(ra.open).toBe(true);
		expect(runs).toBe(1);
	});

	it('cancel resolves as a cancelled failure and the action is not repeated', async () => {
		const ra = new Reauth(requester([]).r);
		let runs = 0;
		const p = ra.run(async () => (++runs, needReauth()));
		await Promise.resolve();
		await Promise.resolve();
		ra.cancel();
		const res = await p;
		expect(res.ok).toBe(false);
		if (!res.ok) expect(res.code).toBe('cancelled');
		expect(runs).toBe(1);
		expect(ra.open).toBe(false);
	});

	it('an empty password is refused without a request', async () => {
		const { r, calls } = requester([]);
		const ra = new Reauth(r);
		void ra.run(async () => needReauth());
		await Promise.resolve();
		await Promise.resolve();
		expect(await ra.submit('')).toBe(false);
		expect(ra.error).toBe('Podaj hasło.');
		expect(calls).toHaveLength(0);
	});
});
