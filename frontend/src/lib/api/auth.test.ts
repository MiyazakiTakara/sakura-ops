import { describe, expect, it } from 'vitest';
import { fetchSession, parseRetryAfter, postLogin, toSessionInfo } from './auth';
import type { Fetcher } from './system';

const json =
	(status: number, body: unknown, headers: Record<string, string> = {}): Fetcher =>
	async () =>
		new Response(JSON.stringify(body), {
			status,
			headers: { 'Content-Type': 'application/json', ...headers }
		});
const env = (code: string) => ({ code, message: 'fictional', request_id: 'req-1' });
const wire = {
	user: { id: 'u1', username: 'alice', is_admin: true },
	csrf_token: 'tok',
	idle_expires_at: '2030-01-01T00:00:00Z',
	absolute_expires_at: '2030-01-01T12:00:00Z'
};

describe('parseRetryAfter', () => {
	it('parses delta-seconds', () => {
		expect(parseRetryAfter('30')).toBe(30);
		expect(parseRetryAfter(' 7 ')).toBe(7);
	});
	it('raises zero to one and caps at a day', () => {
		expect(parseRetryAfter('0')).toBe(1);
		expect(parseRetryAfter('999999999')).toBe(86_400);
	});
	it('parses an HTTP date relative to now', () => {
		const now = Date.parse('2030-01-01T00:00:00Z');
		expect(parseRetryAfter('Tue, 01 Jan 2030 00:01:00 GMT', now)).toBe(60);
		expect(parseRetryAfter('Mon, 31 Dec 2029 00:00:00 GMT', now)).toBe(1);
	});
	it('rejects missing and malformed values', () => {
		expect(parseRetryAfter(null)).toBeNull();
		expect(parseRetryAfter('')).toBeNull();
		expect(parseRetryAfter('-5')).toBeNull();
		expect(parseRetryAfter('1.5')).toBeNull();
		expect(parseRetryAfter('soon')).toBeNull();
		expect(parseRetryAfter('12345678901234')).toBeNull();
	});
});

describe('toSessionInfo permissions', () => {
	it('reads the effective permissions and the temporary-password flag', () => {
		const s = toSessionInfo({
			...wire,
			user: {
				...wire.user,
				must_change_password: true,
				permissions: {
					global: ['rbac.manage', 7],
					groups: [{ group_id: 'g1', permissions: ['host.read'] }, { nope: 1 }]
				}
			}
		});
		expect(s?.mustChangePassword).toBe(true);
		expect(s?.permissions).toEqual({
			global: ['rbac.manage'],
			groups: [{ groupId: 'g1', permissions: ['host.read'] }]
		});
	});
	it('treats malformed permissions as none, never as more', () => {
		expect(
			toSessionInfo({ ...wire, user: { ...wire.user, permissions: 'all' } })?.permissions
		).toEqual({
			global: [],
			groups: []
		});
	});
});

describe('toSessionInfo', () => {
	it('accepts the contract body and ignores additive fields', () => {
		const extra = { ...wire, roles: ['admin'], user: { ...wire.user, display_name: 'x' } };
		expect(toSessionInfo(extra)).toEqual({
			user: { id: 'u1', username: 'alice' },
			csrfToken: 'tok',
			globalPermissions: [],
			permissions: { global: [], groups: [] },
			mustChangePassword: false
		});
	});
	it('reads the global permissions and ignores anything that is not a string list', () => {
		const withPerms = (permissions: unknown) => ({ ...wire, user: { ...wire.user, permissions } });
		expect(
			toSessionInfo(withPerms({ global: ['host.read', 'rbac.manage'], groups: [] }))
				?.globalPermissions
		).toEqual(['host.read', 'rbac.manage']);
		expect(toSessionInfo(withPerms({ global: ['host.read', 3, null] }))?.globalPermissions).toEqual(
			['host.read']
		);
		expect(toSessionInfo(withPerms('rbac.manage'))?.globalPermissions).toEqual([]);
		expect(toSessionInfo(withPerms({ global: 'rbac.manage' }))?.globalPermissions).toEqual([]);
	});
	it('does not require is_admin (it may be removed)', () => {
		const { is_admin: _drop, ...user } = wire.user;
		void _drop;
		expect(toSessionInfo({ ...wire, user })?.user.username).toBe('alice');
	});
	it.each([
		['null', null],
		['no user', { csrf_token: 't' }],
		['empty csrf', { ...wire, csrf_token: '' }],
		['numeric username', { ...wire, user: { id: 'u', username: 1 } }],
		['array', []]
	])('rejects %s', (_n, v) => {
		expect(toSessionInfo(v)).toBeNull();
	});
});

describe('fetchSession', () => {
	it('maps 200 to ok', async () => {
		expect(await fetchSession(json(200, wire))).toEqual({
			kind: 'ok',
			session: {
				user: { id: 'u1', username: 'alice' },
				csrfToken: 'tok',
				globalPermissions: [],
				permissions: { global: [], groups: [] },
				mustChangePassword: false
			}
		});
	});
	it('maps 401 to signed_out', async () => {
		expect(await fetchSession(json(401, env('unauthenticated')))).toEqual({ kind: 'signed_out' });
	});
	it('maps 503 auth_not_configured to not_configured', async () => {
		expect(await fetchSession(json(503, env('auth_not_configured')))).toEqual({
			kind: 'not_configured'
		});
	});
	it('maps other 503 to unavailable with the request id', async () => {
		expect(await fetchSession(json(503, env('auth_unavailable')))).toEqual({
			kind: 'unavailable',
			status: 503,
			requestId: 'req-1'
		});
	});
	it('an off-contract 200 is unavailable, never signed in', async () => {
		expect((await fetchSession(json(200, { ok: true }))).kind).toBe('unavailable');
	});
	it('a non-JSON proxy error is unavailable', async () => {
		const f: Fetcher = async () => new Response('<html>gateway</html>', { status: 502 });
		expect(await fetchSession(f)).toEqual({ kind: 'unavailable', status: 502 });
	});
	it('a network error is unavailable', async () => {
		const f: Fetcher = async () => {
			throw new TypeError('x');
		};
		expect(await fetchSession(f)).toEqual({ kind: 'unavailable' });
	});
	it('sends GET with same-origin credentials and no body', async () => {
		let seen: RequestInit | undefined;
		await fetchSession(async (_u, init) => {
			seen = init;
			return new Response('{}', { status: 401 });
		});
		expect(seen?.method).toBe('GET');
		expect(seen?.credentials).toBe('same-origin');
		expect(seen?.body).toBeUndefined();
	});
});

describe('postLogin', () => {
	it('sends JSON and returns the session on 200', async () => {
		let seen: { url: string; init?: RequestInit } | undefined;
		const f: Fetcher = async (url, init) => {
			seen = { url, init };
			return new Response(JSON.stringify(wire), { status: 200 });
		};
		const r = await postLogin('alice', 'pw-pw-pw-pw-pw', f);
		expect(r.kind).toBe('ok');
		expect(seen?.url).toBe('/api/v1/auth/login'); // no credentials in the URL
		expect(seen?.init?.method).toBe('POST');
		expect(new Headers(seen?.init?.headers).get('Content-Type')).toBe('application/json');
		expect(JSON.parse(String(seen?.init?.body))).toEqual({
			username: 'alice',
			password: 'pw-pw-pw-pw-pw'
		});
	});
	it('401 is invalid_credentials', async () => {
		expect(await postLogin('a', 'b', json(401, env('invalid_credentials')))).toMatchObject({
			kind: 'failed',
			reason: 'invalid_credentials'
		});
	});
	it('429 carries Retry-After seconds', async () => {
		const r = await postLogin('a', 'b', json(429, env('login_throttled'), { 'Retry-After': '31' }));
		expect(r).toMatchObject({ kind: 'failed', reason: 'throttled', retryAfterSec: 31 });
	});
	it('429 without a usable header has no wait time', async () => {
		const r = await postLogin('a', 'b', json(429, env('login_throttled'), { 'Retry-After': 'x' }));
		expect(r).toMatchObject({ kind: 'failed', reason: 'throttled' });
		expect(r).not.toHaveProperty('retryAfterSec');
	});
	it('503 busy, auth_unavailable and auth_not_configured are told apart', async () => {
		expect(await postLogin('a', 'b', json(503, env('busy'), { 'Retry-After': '2' }))).toMatchObject(
			{
				reason: 'busy',
				retryAfterSec: 2
			}
		);
		expect(await postLogin('a', 'b', json(503, env('auth_unavailable')))).toMatchObject({
			reason: 'unavailable'
		});
		expect(await postLogin('a', 'b', json(503, env('auth_not_configured')))).toMatchObject({
			reason: 'not_configured'
		});
	});
	it('403 is forbidden', async () => {
		expect(await postLogin('a', 'b', json(403, env('origin_forbidden')))).toMatchObject({
			reason: 'forbidden'
		});
	});
	it('a network error is unavailable', async () => {
		const f: Fetcher = async () => {
			throw new TypeError('x');
		};
		expect(await postLogin('a', 'b', f)).toMatchObject({ kind: 'failed', reason: 'unavailable' });
	});
	it('a 200 with an off-contract body is a failure', async () => {
		expect(await postLogin('a', 'b', json(200, { user: 1 }))).toMatchObject({ kind: 'failed' });
	});
	it('never puts the password into the result', async () => {
		const r = await postLogin('a', 'secret-pass-123', json(401, env('invalid_credentials')));
		expect(JSON.stringify(r)).not.toContain('secret-pass-123');
	});
});
