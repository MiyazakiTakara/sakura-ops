// Session state of the SPA and the one shared API client.
//
// The browser holds the session only in an HttpOnly cookie that scripts cannot read. The CSRF
// token returned by the server is kept in memory in this object and nowhere else: not in
// localStorage, sessionStorage, cookies, the URL or logs. The GUI does not authorise anything;
// the server enforces every permission. State here only decides what to render.
import {
	fetchSession,
	LOGOUT_PATH,
	postLogin,
	type LoginResult,
	type PermissionView,
	type SessionInfo,
	type SessionResult
} from '../api/auth';
import type { Fetcher } from '../api/system';

export type AuthState = 'loading' | 'signed_in' | 'signed_out' | 'auth_not_configured' | 'error';
export type SignedOutReason = 'expired' | 'logout' | null;

export const CSRF_HEADER = 'X-CSRF-Token';

export const MSG_LOGOUT_FAILED =
	'Nie udało się wylogować. Sesja nadal jest aktywna. Spróbuj ponownie.';
export const MSG_CSRF_FAILED =
	'Serwer odrzucił żądanie (token CSRF). Odśwież stronę; jeśli problem wraca, zaloguj się ponownie.';

const SAFE = new Set(['GET', 'HEAD', 'OPTIONS']);

function isUnsafe(method: string): boolean {
	return !SAFE.has(method.toUpperCase());
}

async function isCsrfInvalid(res: Response): Promise<boolean> {
	if (res.status !== 403) return false;
	try {
		const body: unknown = await res.clone().json();
		return (
			typeof body === 'object' &&
			body !== null &&
			(body as Record<string, unknown>).code === 'csrf_invalid'
		);
	} catch {
		return false;
	}
}

export class AuthStore {
	state = $state<AuthState>('loading');
	username = $state<string | null>(null);
	/** Global permissions of the signed-in user; presentation only, the server enforces. */
	globalPermissions = $state<string[]>([]);
	/** Why the login view is shown, so it can say "session expired" or "signed out". */
	signedOutReason = $state<SignedOutReason>(null);
	/** Request ID of the failed session check, for the error view. */
	errorRequestId = $state<string | null>(null);
	/** A visible problem while signed in (failed logout, rejected CSRF token). */
	notice = $state<string | null>(null);
	loggingOut = $state(false);
	/** Effective permissions from the server; UI hints only (the server enforces everything). */
	permissions = $state<PermissionView>({ global: [], groups: [] });
	/** The password is temporary: the server allows only session, logout and password change. */
	mustChangePassword = $state(false);

	#csrf: string | null = null;
	#fetcher: Fetcher;
	#loginPending = false;

	constructor(fetcher: Fetcher = (i, init) => fetch(i, init)) {
		this.#fetcher = fetcher;
	}

	#apply(r: SessionResult): void {
		switch (r.kind) {
			case 'ok':
				this.#setSession(r.session);
				break;
			case 'signed_out':
				this.#clear('signed_out', null);
				break;
			case 'not_configured':
				this.#clear('auth_not_configured', null);
				break;
			case 'unavailable':
				this.#clear('error', null);
				this.errorRequestId = r.requestId ?? null;
				break;
		}
	}

	/** Whether the signed-in user holds a global permission. A hint for showing links only. */
	hasGlobal(permission: string): boolean {
		return this.state === 'signed_in' && this.globalPermissions.includes(permission);
	}

	/**
	 * Takes over a session the server just issued (the password change rotates it): the new CSRF
	 * token replaces the old one in memory. Only values from a successful server answer belong here.
	 */
	adoptSession(s: SessionInfo): void {
		this.#setSession(s);
	}

	#setSession(s: SessionInfo): void {
		this.#csrf = s.csrfToken;
		this.permissions = s.permissions;
		this.mustChangePassword = s.mustChangePassword;
		this.username = s.user.username;
		this.globalPermissions = s.globalPermissions;
		this.signedOutReason = null;
		this.errorRequestId = null;
		this.state = 'signed_in';
	}

	#clear(next: AuthState, reason: SignedOutReason): void {
		this.#csrf = null;
		this.permissions = { global: [], groups: [] };
		this.mustChangePassword = false;
		this.username = null;
		this.globalPermissions = [];
		this.signedOutReason = reason;
		this.errorRequestId = null;
		this.notice = null;
		this.state = next;
	}

	/** First call on load, and the retry action of the error view. */
	async bootstrap(): Promise<void> {
		this.state = 'loading';
		this.#apply(await fetchSession(this.#fetcher));
	}

	async login(username: string, password: string): Promise<LoginResult | null> {
		if (this.#loginPending) return null; // a double submit never sends two attempts
		this.#loginPending = true;
		try {
			const r = await postLogin(username, password, this.#fetcher);
			if (r.kind === 'ok') {
				this.notice = null;
				this.#setSession(r.session);
			} else if (r.reason === 'not_configured') {
				this.#clear('auth_not_configured', null);
			}
			return r;
		} finally {
			this.#loginPending = false;
		}
	}

	/** Returns true when the session is gone (also when it already was). */
	async logout(): Promise<boolean> {
		if (this.state !== 'signed_in' || this.loggingOut) return false;
		this.loggingOut = true;
		this.notice = null;
		try {
			let res: Response;
			try {
				res = await this.fetch(LOGOUT_PATH, { method: 'POST' });
			} catch {
				this.notice = MSG_LOGOUT_FAILED;
				return false;
			}
			if (res.ok) {
				this.#clear('signed_out', 'logout');
				return true;
			}
			// 401 already moved us to signed-out inside fetch(); anything else means the
			// server kept the session (and the cookie), so say so instead of pretending.
			if (res.status === 401) return true;
			if (this.state === 'signed_in' && this.notice === null) this.notice = MSG_LOGOUT_FAILED;
			return false;
		} finally {
			this.loggingOut = false;
		}
	}

	async #send(path: string, init: RequestInit): Promise<Response> {
		const method = (init.method ?? 'GET').toUpperCase();
		const headers = new Headers(init.headers);
		if (!headers.has('Accept')) headers.set('Accept', 'application/json');
		if (isUnsafe(method) && this.#csrf !== null) headers.set(CSRF_HEADER, this.#csrf);
		return this.#fetcher(path, { ...init, method, headers, credentials: 'same-origin' });
	}

	/**
	 * The shared client for every API call after sign-in. Same-origin paths only, so the CSRF
	 * token can never be sent elsewhere. Attaches X-CSRF-Token to unsafe methods. A 401 moves
	 * the app to signed-out (the URL stays, so the same page returns after login). A 403
	 * csrf_invalid re-reads the session once and repeats the request once (the server rejected it
	 * before running anything); if that fails too the problem is shown, not hidden.
	 */
	async fetch(path: string, init: RequestInit = {}): Promise<Response> {
		if (!path.startsWith('/') || path.startsWith('//') || path.includes('\\')) {
			throw new TypeError('api path must be same-origin and absolute');
		}
		const res = await this.#send(path, init);
		if (res.status === 401) {
			if (this.state === 'signed_in') this.#clear('signed_out', 'expired');
			return res;
		}
		if (!(await isCsrfInvalid(res))) return res;

		const fresh = await fetchSession(this.#fetcher);
		if (fresh.kind === 'signed_out') {
			this.#clear('signed_out', 'expired');
			return res;
		}
		if (fresh.kind !== 'ok') {
			this.notice = MSG_CSRF_FAILED;
			return res;
		}
		this.#setSession(fresh.session);
		const again = await this.#send(path, init);
		if (again.status === 401) {
			this.#clear('signed_out', 'expired');
		} else if (await isCsrfInvalid(again)) {
			this.notice = MSG_CSRF_FAILED;
		}
		return again;
	}
}

export const AUTH_KEY = Symbol('sakuraops.auth');
