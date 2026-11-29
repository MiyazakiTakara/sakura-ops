import { describe, expect, it } from 'vitest';
import {
	getServiceStatus,
	getSettings,
	isInstanceSettings,
	isServiceStatus,
	patchSettings,
	postReauth
} from './settings';
import type { Fetcher } from './system';

const settings = {
	instance_name: 'SakuraOps',
	timezone: 'UTC',
	public_url: '',
	revision: 1,
	updated_at: '2026-01-02T03:04:05Z'
};
const status = {
	time: '2026-01-02T03:04:05Z',
	hub: { version: 'dev' },
	database: { status: 'ready', schema_version: 5 },
	auth: { configured: true }
};
const reply =
	(code: number, body: unknown, headers: Record<string, string> = {}): Fetcher =>
	async () =>
		new Response(typeof body === 'string' ? body : JSON.stringify(body), {
			status: code,
			headers: { 'Content-Type': 'application/json', ...headers }
		});
const err = (code: string, extra: object = {}) => ({
	code,
	message: 'm',
	request_id: 'r1',
	...extra
});

describe('guards', () => {
	it('accept the contract shapes', () => {
		expect(isInstanceSettings(settings)).toBe(true);
		expect(isServiceStatus(status)).toBe(true);
	});
	it('reject extra, missing and mistyped fields', () => {
		expect(isInstanceSettings({ ...settings, agents: 1 })).toBe(false);
		expect(isInstanceSettings({ ...settings, revision: 0 })).toBe(false);
		expect(isInstanceSettings({ ...settings, updated_at: 'yesterday' })).toBe(false);
		expect(isServiceStatus({ ...status, agents: { online: 3 } })).toBe(false);
		expect(isServiceStatus({ ...status, database: { status: 'degraded' } })).toBe(false);
		expect(isServiceStatus({ ...status, hub: {} })).toBe(false);
	});
});

describe('reads', () => {
	it('map 200, 403 and a broken body', async () => {
		expect(await getSettings(reply(200, settings))).toEqual({ ok: true, data: settings });
		expect(await getSettings(reply(403, err('forbidden')))).toMatchObject({
			ok: false,
			kind: 'api',
			status: 403
		});
		expect(await getServiceStatus(reply(200, { nope: 1 }))).toMatchObject({
			ok: false,
			kind: 'unreachable'
		});
	});
});

describe('patchSettings', () => {
	const body = { revision: 1, timezone: 'UTC' };
	it('returns the stored settings', async () => {
		expect(await patchSettings(reply(200, settings), body)).toEqual({ kind: 'ok', settings });
	});
	it('sends JSON with the PATCH method to the settings path only', async () => {
		let seen: { path: string; init?: RequestInit } | null = null;
		await patchSettings(async (path, init) => {
			seen = { path, init };
			return new Response(JSON.stringify(settings));
		}, body);
		expect(seen).toMatchObject({
			path: '/api/v1/settings',
			init: { method: 'PATCH', body: JSON.stringify(body) }
		});
	});
	it.each([
		['reauth_required', 403, err('reauth_required'), { kind: 'reauth_required' }],
		['conflict', 409, err('settings_conflict'), { kind: 'conflict' }],
		['signed out', 401, err('unauthenticated'), { kind: 'signed_out' }],
		['viewer', 403, err('forbidden'), { kind: 'forbidden', code: 'forbidden', requestId: 'r1' }],
		['csrf', 403, err('csrf_invalid'), { kind: 'forbidden', code: 'csrf_invalid', requestId: 'r1' }]
	])('maps %s', async (_n, status, b, want) => {
		expect(await patchSettings(reply(status, b), body)).toEqual(want);
	});
	it('maps 422 to field errors', async () => {
		const fe = [{ path: 'timezone', code: 'timezone', message: 'x' }];
		expect(
			await patchSettings(reply(422, err('invalid_request', { field_errors: fe })), body)
		).toEqual({
			kind: 'invalid',
			fieldErrors: fe,
			requestId: 'r1'
		});
	});
	it('maps 503, a network failure and an HTML body to failed', async () => {
		expect(await patchSettings(reply(503, err('auth_unavailable')), body)).toMatchObject({
			kind: 'failed',
			status: 503
		});
		expect(await patchSettings(async () => Promise.reject(new Error('x')), body)).toEqual({
			kind: 'failed'
		});
		expect(await patchSettings(reply(502, '<html></html>'), body)).toEqual({
			kind: 'failed',
			status: 502,
			code: undefined,
			requestId: undefined
		});
	});
});

describe('postReauth', () => {
	it('maps the outcomes', async () => {
		expect(await postReauth(reply(200, { reauth_expires_at: 'x' }), 'pw')).toEqual({ kind: 'ok' });
		expect(await postReauth(reply(403, err('reauth_failed')), 'pw')).toEqual({
			kind: 'wrong_password'
		});
		expect(
			await postReauth(reply(429, err('login_throttled'), { 'Retry-After': '30' }), 'pw')
		).toEqual({
			kind: 'throttled',
			retryAfterSec: 30
		});
		expect(await postReauth(reply(401, err('unauthenticated')), 'pw')).toEqual({
			kind: 'signed_out'
		});
		expect(await postReauth(reply(503, err('busy')), 'pw')).toMatchObject({ kind: 'failed' });
	});
	it('never puts the password anywhere but the JSON body', async () => {
		let url = '';
		let init: RequestInit | undefined;
		await postReauth(async (u, i) => {
			url = u;
			init = i;
			return new Response('{}');
		}, 'secret-pw');
		expect(url).not.toContain('secret-pw');
		expect(JSON.stringify({ ...init, body: undefined })).not.toContain('secret-pw');
		expect(init?.body).toBe(JSON.stringify({ password: 'secret-pw' }));
	});
});
