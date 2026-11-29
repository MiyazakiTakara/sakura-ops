// Client-side checks that mirror the server rules so the user gets an answer before a request.
// They are a convenience only: the server (internal/passwd, internal/apitoken) decides, and its
// answer is always handled too. Keep the numbers in step with docs/dev/auth.md.

export const MIN_PASSWORD_CHARS = 12;
export const MAX_PASSWORD_BYTES = 256;
export const MAX_USERNAME = 64;
export const MIN_TOKEN_DAYS = 1;
export const MAX_TOKEN_DAYS = 90;
export const DEFAULT_TOKEN_DAYS = 30;

const encoder = new TextEncoder();

/** Characters as the server counts them: Unicode code points. */
export function charCount(s: string): number {
	return [...s].length;
}

export function byteLength(s: string): number {
	return encoder.encode(s).length;
}

/** The policy for a NEW password (not the current one: that is whatever it was). */
export function newPasswordProblem(pw: string, username: string): string | null {
	if (pw === '') return 'Podaj nowe hasło.';
	if (pw.includes('\0')) return 'Hasło nie może zawierać znaku NUL.';
	if (byteLength(pw) > MAX_PASSWORD_BYTES)
		return `Hasło może mieć najwyżej ${MAX_PASSWORD_BYTES} bajtów.`;
	if (charCount(pw) < MIN_PASSWORD_CHARS)
		return `Hasło musi mieć co najmniej ${MIN_PASSWORD_CHARS} znaków.`;
	if (username !== '' && pw.toLowerCase() === username.toLowerCase()) {
		return 'Hasło nie może być takie samo jak nazwa użytkownika.';
	}
	return null;
}

export interface PasswordFormErrors {
	current?: string;
	next?: string;
	confirm?: string;
}

export function validatePasswordChange(
	v: { current: string; next: string; confirm: string },
	username: string
): PasswordFormErrors {
	const e: PasswordFormErrors = {};
	if (v.current === '') e.current = 'Podaj obecne hasło.';
	const np = newPasswordProblem(v.next, username);
	if (np) e.next = np;
	else if (v.next === v.current) e.next = 'Nowe hasło musi różnić się od obecnego.';
	if (v.confirm === '') e.confirm = 'Powtórz nowe hasło.';
	else if (v.confirm !== v.next) e.confirm = 'Powtórzone hasło nie jest takie samo.';
	return e;
}

export const USERNAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

export function usernameProblem(name: string): string | null {
	if (name === '') return 'Podaj nazwę użytkownika.';
	if (!USERNAME_RE.test(name)) {
		return 'Nazwa: 1–64 znaków ASCII (litery, cyfry, „.”, „_”, „-”), zaczyna się od litery lub cyfry.';
	}
	return null;
}

export interface NewUserErrors {
	username?: string;
	password?: string;
}

export function validateNewUser(v: { username: string; password: string }): NewUserErrors {
	const e: NewUserErrors = {};
	const u = usernameProblem(v.username);
	if (u) e.username = u;
	const p = newPasswordProblem(v.password, v.username);
	if (p) e.password = p;
	return e;
}

export const TOKEN_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$/;

export interface TokenFormErrors {
	name?: string;
	days?: string;
	permissions?: string;
}

export function validateToken(v: {
	name: string;
	days: number;
	permissions: string[];
}): TokenFormErrors {
	const e: TokenFormErrors = {};
	if (v.name === '') e.name = 'Podaj nazwę tokenu.';
	else if (!TOKEN_NAME_RE.test(v.name)) {
		e.name =
			'Nazwa: 1–64 znaków ASCII (litery, cyfry, spacja, „.”, „_”, „-”), zaczyna się od litery lub cyfry.';
	}
	if (!Number.isInteger(v.days) || v.days < MIN_TOKEN_DAYS || v.days > MAX_TOKEN_DAYS) {
		e.days = `Ważność: liczba dni od ${MIN_TOKEN_DAYS} do ${MAX_TOKEN_DAYS}.`;
	}
	if (v.permissions.length === 0) e.permissions = 'Wybierz co najmniej jedno uprawnienie.';
	return e;
}

/** Permissions that may never be placed in a token (internal/authz TokenEligible). */
export const NOT_TOKEN_ELIGIBLE: ReadonlySet<string> = new Set([
	'rbac.manage',
	'policy.manage',
	'enrollment.manage'
]);

/**
 * The permissions the user may offer for a new token: those they hold now in at least one scope
 * and that tokens may carry. Sorted for a stable display. The server repeats this check.
 */
export function tokenChoices(perms: {
	global: string[];
	groups: { permissions: string[] }[];
}): string[] {
	const all = new Set<string>(perms.global);
	for (const g of perms.groups) for (const p of g.permissions) all.add(p);
	return [...all].filter((p) => !NOT_TOKEN_ELIGIBLE.has(p)).sort();
}

export function hasGlobal(perms: { global: string[] }, permission: string): boolean {
	return perms.global.includes(permission);
}
