import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Fetcher } from '../api/system';
import { AuthStore, CSRF_HEADER, MSG_CSRF_FAILED, MSG_LOGOUT_FAILED } from './store.svelte';

const SESSION = (csrf: string, name = 'alice') => ({
	user: { id: 'u1', username: name, is_admin: false },
	csrf_token: csrf,
	idle_expires_at: '2030-01-01T00:00:00Z',
	absolute_expires_at: '2030-01-01T12:00:00Z'
});
const err = (code: string) => ({ code, message: 'fictional', request_id: 'req-1' });
const reply = (status: number, body?: unknown, headers: Record<string, string> = {}): Response =>
	new Response(body === undefined ? null : JSON.stringify(body), { status, headers });

interface Call {
	url: string;
	method: string;
	csrf: string | null;
}

/** A scripted fetcher: answers come from the queue, every call is recorded. */
function script(...answers: (Response | Error)[]): { f: Fetcher; calls: Call[] } {
	const calls: Call[] = [];
	const f: Fetcher = async (url, init) => {
		calls.push({
			url,
			method: init?.method ?? 'GET',
			csrf: new Headers(init?.headers).get(CSRF_HEADER)
		});
		const a = answers.shift();
		if (!a) throw new Error(`unexpected call ${url}`);
		if (a instanceof Error) throw a;
		return a;
	};
	return { f, calls };
}

async function signedIn(...rest: (Response | Error)[]) {
	const s = script(reply(200, SESSION('csrf-1')), ...rest);
	const store = new AuthStore(s.f);
	await store.bootstrap();
	expect(store.state).toBe('signed_in');
	s.calls.length = 0;
	return { store, ...s };
}

// Storage must never be written; node has none, so install counting stand-ins.
const writes: string[] = [];
const spyStorage = (): Storage =>
	new Proxy({} as Storage, {
		get: (_t, p) => (p === 'setItem' ? (k: string) => writes.push(`set ${k}`) : () => null),
		set: (_t, p) => (writes.push(`prop ${String(p)}`), true)
	});

beforeEach(() => {
	writes.length = 0;
	vi.stubGlobal('localStorage', spyStorage());
	vi.stubGlobal('sessionStorage', spyStorage());
	vi.stubGlobal('document', {
		get cookie() {
			return '';
		},
		set cookie(v: string) {
			writes.push(`cookie ${v}`);
		}
	});
});
afterEach(() => vi.unstubAllGlobals());

describe('bootstrap', () => {
	it('starts loading, then signed in with the username', async () => {
		const { f } = script(reply(200, SESSION('c')));
		const s = new AuthStore(f);
		expect(s.state).toBe('loading');
		await s.bootstrap();
		expect(s.state).toBe('signed_in');
		expect(s.username).toBe('alice');
	});
	it('401 is signed out', async () => {
		const s = new AuthStore(script(reply(401, err('unauthenticated'))).f);
		await s.bootstrap();
		expect(s.state).toBe('signed_out');
		expect(s.signedOutReason).toBeNull();
	});
	it('503 auth_not_configured is the pre-auth mode, not an error', async () => {
		const s = new AuthStore(script(reply(503, err('auth_not_configured'))).f);
		await s.bootstrap();
		expect(s.state).toBe('auth_not_configured');
	});
	it('503 auth_unavailable and network failure are errors with retry, never signed in', async () => {
		const s = new AuthStore(
			script(reply(503, err('auth_unavailable')), new TypeError('x'), reply(200, SESSION('c'))).f
		);
		await s.bootstrap();
		expect(s.state).toBe('error');
		expect(s.errorRequestId).toBe('req-1');
		await s.bootstrap();
		expect(s.state).toBe('error');
		expect(s.errorRequestId).toBeNull();
		await s.bootstrap(); // the retry action
		expect(s.state).toBe('signed_in');
	});
});

describe('permissions and the temporary password flag', () => {
	const withPerms = (csrf: string, perms: string[], must = false) => ({
		...SESSION(csrf),
		user: {
			...SESSION(csrf).user,
			must_change_password: must,
			permissions: { global: perms, groups: [] }
		}
	});
	it('keeps the server-computed permissions as a hint and clears them on sign-out', async () => {
		const s = script(
			reply(200, withPerms('c', ['rbac.manage', 'host.read'])),
			reply(401, err('unauthenticated'))
		);
		const store = new AuthStore(s.f);
		await store.bootstrap();
		expect(store.hasGlobal('rbac.manage')).toBe(true);
		expect(store.hasGlobal('task.publish')).toBe(false);
		await store.bootstrap();
		expect(store.hasGlobal('rbac.manage')).toBe(false);
		expect(store.permissions).toEqual({ global: [], groups: [] });
	});
	it('exposes must_change_password', async () => {
		const store = new AuthStore(script(reply(200, withPerms('c', [], true))).f);
		await store.bootstrap();
		expect(store.mustChangePassword).toBe(true);
	});
	it('adoptSession swaps the CSRF token (rotation after a password change)', async () => {
		const { store, calls } = await signedIn(reply(204));
		store.adoptSession({
			user: { id: 'u1', username: 'alice' },
			csrfToken: 'csrf-rotated',
			globalPermissions: [],
			permissions: { global: [], groups: [] },
			mustChangePassword: false
		});
		await store.fetch('/api/v1/auth/logout', { method: 'POST' });
		expect(calls[0]?.csrf).toBe('csrf-rotated');
	});
});

describe('shared client', () => {
	it('attaches X-CSRF-Token to unsafe methods only', async () => {
		const { store, calls } = await signedIn(
			reply(200, {}),
			reply(200, {}),
			reply(200, {}),
			reply(200, {}),
			reply(200, {}),
			reply(200, {})
		);
		await store.fetch('/api/v1/x');
		await store.fetch('/api/v1/x', { method: 'HEAD' });
		await store.fetch('/api/v1/x', { method: 'POST', body: '{}' });
		await store.fetch('/api/v1/x', { method: 'put', body: '{}' });
		await store.fetch('/api/v1/x', { method: 'PATCH', body: '{}' });
		await store.fetch('/api/v1/x', { method: 'DELETE' });
		expect(calls.map((c) => [c.method, c.csrf])).toEqual([
			['GET', null],
			['HEAD', null],
			['POST', 'csrf-1'],
			['PUT', 'csrf-1'],
			['PATCH', 'csrf-1'],
			['DELETE', 'csrf-1']
		]);
	});
	it('refuses cross-origin and protocol-relative targets, so the token cannot leak', async () => {
		const { store, calls } = await signedIn();
		for (const p of ['https://evil.test/x', '//evil.test/x', 'api/v1/x', '/\\evil.test']) {
			await expect(store.fetch(p, { method: 'POST' })).rejects.toThrow(TypeError);
		}
		expect(calls).toEqual([]);
	});
	it('401 moves to signed out and remembers why; the token is dropped', async () => {
		const { store, calls } = await signedIn(
			reply(401, err('unauthenticated')),
			reply(401, err('unauthenticated'))
		);
		const res = await store.fetch('/api/v1/x');
		expect(res.status).toBe(401);
		expect(store.state).toBe('signed_out');
		expect(store.signedOutReason).toBe('expired');
		expect(store.username).toBeNull();
		await store.fetch('/api/v1/x', { method: 'POST' });
		expect(calls[1]?.csrf).toBeNull();
	});
	it('403 csrf_invalid re-reads the session once and repeats the request once', async () => {
		const { store, calls } = await signedIn(
			reply(403, err('csrf_invalid')),
			reply(200, SESSION('csrf-2')),
			reply(200, { done: true })
		);
		const res = await store.fetch('/api/v1/x', { method: 'POST', body: '{}' });
		expect(res.status).toBe(200);
		expect(calls.map((c) => [c.url, c.csrf])).toEqual([
			['/api/v1/x', 'csrf-1'],
			['/api/v1/auth/session', null],
			['/api/v1/x', 'csrf-2']
		]);
		expect(store.notice).toBeNull();
	});
	it('a second csrf_invalid fails visibly and does not loop', async () => {
		const { store, calls } = await signedIn(
			reply(403, err('csrf_invalid')),
			reply(200, SESSION('csrf-2')),
			reply(403, err('csrf_invalid'))
		);
		const res = await store.fetch('/api/v1/x', { method: 'POST' });
		expect(res.status).toBe(403);
		expect(calls).toHaveLength(3);
		expect(store.notice).toBe(MSG_CSRF_FAILED);
		expect(store.state).toBe('signed_in');
	});
	it('csrf_invalid with a session that is gone ends signed out', async () => {
		const { store } = await signedIn(
			reply(403, err('csrf_invalid')),
			reply(401, err('unauthenticated'))
		);
		await store.fetch('/api/v1/x', { method: 'POST' });
		expect(store.state).toBe('signed_out');
		expect(store.signedOutReason).toBe('expired');
	});
	it('other 403 codes are not retried', async () => {
		const { store, calls } = await signedIn(reply(403, err('forbidden')));
		const res = await store.fetch('/api/v1/x', { method: 'POST' });
		expect(res.status).toBe(403);
		expect(calls).toHaveLength(1);
		expect(store.state).toBe('signed_in');
	});
});

describe('login and logout', () => {
	it('login stores the session in memory only', async () => {
		const { f, calls } = script(
			reply(401, err('unauthenticated')),
			reply(200, SESSION('csrf-9')),
			reply(200, {})
		);
		const s = new AuthStore(f);
		await s.bootstrap();
		const r = await s.login('alice', 'a-long-password');
		expect(r?.kind).toBe('ok');
		expect(s.state).toBe('signed_in');
		await s.fetch('/api/v1/x', { method: 'POST' });
		expect(calls.at(-1)?.csrf).toBe('csrf-9');
	});
	it('a failed login leaves the state signed out', async () => {
		const { f } = script(
			reply(401, err('unauthenticated')),
			reply(401, err('invalid_credentials'))
		);
		const s = new AuthStore(f);
		await s.bootstrap();
		const r = await s.login('alice', 'wrong');
		expect(r).toMatchObject({ kind: 'failed', reason: 'invalid_credentials' });
		expect(s.state).toBe('signed_out');
	});
	it('a double submit sends one attempt', async () => {
		const { f, calls } = script(
			reply(401, err('unauthenticated')),
			reply(401, err('invalid_credentials'))
		);
		const s = new AuthStore(f);
		await s.bootstrap();
		const [a, b] = await Promise.all([s.login('alice', 'x'), s.login('alice', 'x')]);
		expect([a === null, b === null].sort()).toEqual([false, true]);
		expect(calls.filter((c) => c.url.endsWith('/login'))).toHaveLength(1);
	});
	it('logout sends the CSRF header and ends signed out', async () => {
		const { store, calls } = await signedIn(reply(204));
		expect(await store.logout()).toBe(true);
		expect(calls).toEqual([{ url: '/api/v1/auth/logout', method: 'POST', csrf: 'csrf-1' }]);
		expect(store.state).toBe('signed_out');
		expect(store.signedOutReason).toBe('logout');
		expect(store.username).toBeNull();
	});
	it('a failed logout keeps the session and says so', async () => {
		const { store } = await signedIn(reply(503, err('auth_unavailable')));
		expect(await store.logout()).toBe(false);
		expect(store.state).toBe('signed_in');
		expect(store.notice).toBe(MSG_LOGOUT_FAILED);
		expect(store.loggingOut).toBe(false);
	});
	it('a network failure during logout is shown too', async () => {
		const { store } = await signedIn(new TypeError('x'));
		expect(await store.logout()).toBe(false);
		expect(store.state).toBe('signed_in');
		expect(store.notice).toBe(MSG_LOGOUT_FAILED);
	});
	it('logout when the session already expired ends signed out without a notice', async () => {
		const { store } = await signedIn(reply(401, err('unauthenticated')));
		expect(await store.logout()).toBe(true);
		expect(store.state).toBe('signed_out');
		expect(store.notice).toBeNull();
	});
});

describe('no client-side persistence', () => {
	it('a full session never writes storage or document.cookie', async () => {
		const { f } = script(
			reply(401, err('unauthenticated')),
			reply(200, SESSION('csrf-secret-value')),
			reply(200, {}),
			reply(204)
		);
		const s = new AuthStore(f);
		await s.bootstrap();
		await s.login('alice', 'a-long-password');
		await s.fetch('/api/v1/x', { method: 'POST' });
		await s.logout();
		expect(writes).toEqual([]);
	});
});
