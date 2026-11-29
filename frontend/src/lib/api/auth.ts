// Typed calls to the authentication endpoints (operations getSession, login and logout in
// api/openapi/sakuraops.v1.yaml). Responses are narrowed at runtime; unknown extra fields are
// ignored on purpose, so additive server changes (e.g. roles) do not break the sign-in flow.
// Nothing here touches storage, cookies or the URL: the session cookie is HttpOnly and the CSRF
// token lives only in the in-memory store (../auth/store.svelte.ts).
import { readApiError } from './errors';
import type { components } from './schema';
import type { Fetcher } from './system';

export type WireSession = components['schemas']['AuthSession'];

export interface GroupPermissions {
	groupId: string;
	permissions: string[];
}

/** Effective permissions as computed by the server's policy engine; the UI only displays them. */
export interface PermissionView {
	global: string[];
	groups: GroupPermissions[];
}

/** The part of the session the UI relies on. */
export interface SessionInfo {
	user: { id: string; username: string };
	csrfToken: string;
	/** Permissions held globally. Only used to decide which controls to offer; the server decides. */
	globalPermissions: string[];
	/** Global and per-group permissions (token choices); UI hints only, the server enforces. */
	permissions: PermissionView;
	/** The password is a temporary one: only session, logout and password change work. */
	mustChangePassword: boolean;
}

export type SessionResult =
	| { kind: 'ok'; session: SessionInfo }
	/** 401: no valid session. */
	| { kind: 'signed_out' }
	/** 503 auth_not_configured: the hub runs without login (pre-auth prototype mode). */
	| { kind: 'not_configured' }
	/** Network failure, timeout, 5xx or an answer that does not match the contract. */
	| { kind: 'unavailable'; status?: number; requestId?: string };

export type LoginFailure =
	'invalid_credentials' | 'throttled' | 'busy' | 'unavailable' | 'not_configured' | 'forbidden';

export type LoginResult =
	| { kind: 'ok'; session: SessionInfo }
	| { kind: 'failed'; reason: LoginFailure; retryAfterSec?: number; requestId?: string };

export const SESSION_TIMEOUT_MS = 5000;
// Argon2id verification may queue behind other logins; the server bounds the wait itself.
export const LOGIN_TIMEOUT_MS = 20000;

export const SESSION_PATH = '/api/v1/auth/session';
export const LOGIN_PATH = '/api/v1/auth/login';
export const LOGOUT_PATH = '/api/v1/auth/logout';

function isRecord(v: unknown): v is Record<string, unknown> {
	return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function globalPermissions(user: Record<string, unknown>): string[] {
	const perms = user.permissions;
	if (!isRecord(perms) || !Array.isArray(perms.global)) return [];
	return perms.global.filter((p): p is string => typeof p === 'string');
}

/** Tolerant of additional fields; strict about what the UI uses. */
export function toSessionInfo(v: unknown): SessionInfo | null {
	if (!isRecord(v) || !isRecord(v.user)) return null;
	const { id, username } = v.user;
	const csrf = v.csrf_token;
	if (typeof id !== 'string' || id === '') return null;
	if (typeof username !== 'string' || username === '') return null;
	if (typeof csrf !== 'string' || csrf === '') return null;
	const permissions = toPermissionView(v.user.permissions);
	return {
		user: { id, username },
		csrfToken: csrf,
		globalPermissions: globalPermissions(v.user),
		permissions,
		mustChangePassword: v.user.must_change_password === true
	};
}

function stringList(v: unknown): string[] {
	return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
}

/** Tolerant: anything malformed yields no permissions (the UI then shows less, never more). */
export function toPermissionView(v: unknown): PermissionView {
	if (!isRecord(v)) return { global: [], groups: [] };
	const groups: GroupPermissions[] = [];
	if (Array.isArray(v.groups)) {
		for (const g of v.groups) {
			if (isRecord(g) && typeof g.group_id === 'string') {
				groups.push({ groupId: g.group_id, permissions: stringList(g.permissions) });
			}
		}
	}
	return { global: stringList(v.global), groups };
}

/**
 * Parses a Retry-After header: delta-seconds or an HTTP date. Returns whole seconds,
 * at least 1, capped at one day; null when absent or malformed.
 */
export function parseRetryAfter(value: string | null, nowMs: number = Date.now()): number | null {
	if (value === null) return null;
	const v = value.trim();
	let secs: number;
	if (/^\d{1,9}$/.test(v)) {
		secs = Number(v);
	} else {
		const at = Date.parse(v);
		if (!/[A-Za-z]/.test(v) || Number.isNaN(at)) return null;
		secs = Math.ceil((at - nowMs) / 1000);
	}
	return Math.min(Math.max(secs, 1), 86_400);
}

async function readSession(res: Response): Promise<SessionInfo | null> {
	try {
		return toSessionInfo(await res.json());
	} catch {
		return null;
	}
}

export async function fetchSession(
	fetcher: Fetcher = (i, n) => fetch(i, n)
): Promise<SessionResult> {
	let res: Response;
	try {
		res = await fetcher(SESSION_PATH, {
			method: 'GET',
			headers: { Accept: 'application/json' },
			cache: 'no-store',
			credentials: 'same-origin',
			signal: AbortSignal.timeout(SESSION_TIMEOUT_MS)
		});
	} catch {
		return { kind: 'unavailable' };
	}
	if (res.ok) {
		const session = await readSession(res);
		return session ? { kind: 'ok', session } : { kind: 'unavailable', status: res.status };
	}
	if (res.status === 401) return { kind: 'signed_out' };
	const err = await readApiError(res);
	if (res.status === 503 && err?.code === 'auth_not_configured') return { kind: 'not_configured' };
	return { kind: 'unavailable', status: res.status, requestId: err?.request_id || undefined };
}

export async function postLogin(
	username: string,
	password: string,
	fetcher: Fetcher = (i, n) => fetch(i, n)
): Promise<LoginResult> {
	let res: Response;
	try {
		res = await fetcher(LOGIN_PATH, {
			method: 'POST',
			headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
			body: JSON.stringify({ username, password }),
			cache: 'no-store',
			credentials: 'same-origin',
			signal: AbortSignal.timeout(LOGIN_TIMEOUT_MS)
		});
	} catch {
		return { kind: 'failed', reason: 'unavailable' };
	}
	if (res.ok) {
		const session = await readSession(res);
		return session ? { kind: 'ok', session } : { kind: 'failed', reason: 'unavailable' };
	}
	const retry = parseRetryAfter(res.headers.get('Retry-After'));
	const err = await readApiError(res);
	const requestId = err?.request_id || undefined;
	const failed = (reason: LoginFailure, extra: { retryAfterSec?: number } = {}): LoginResult => ({
		kind: 'failed',
		reason,
		requestId,
		...extra
	});
	switch (res.status) {
		case 401:
			return failed('invalid_credentials');
		case 429:
			return failed('throttled', retry === null ? {} : { retryAfterSec: retry });
		case 403:
			return failed('forbidden');
		case 503:
			if (err?.code === 'auth_not_configured') return failed('not_configured');
			if (err?.code === 'busy')
				return failed('busy', retry === null ? {} : { retryAfterSec: retry });
			return failed('unavailable');
		default:
			return failed('unavailable');
	}
}
