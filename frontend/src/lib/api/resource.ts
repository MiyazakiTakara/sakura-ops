// Page-level data loading states shared by every screen that reads one resource from the API.
// It turns the result of a GET into what a page may render, once, so that no page invents its own
// rules for the states DESIGN.md requires: loading, ok, stale, forbidden, refused (the server
// answered and said no or failed) and unreachable (no usable answer).
//
// A 403 is never softened: data read before it is dropped, never shown as stale, because the
// caller may no longer be allowed to see it. Any other failure keeps the last good data, but only
// as `stale`, so old data cannot pass for current data.
import type { CallResult } from './system';

export type ResourceState<T> =
	| { kind: 'loading' }
	| { kind: 'ok'; data: T; at: number }
	/** The last refresh failed; `data` is the last good value, read at `at`. */
	| { kind: 'stale'; data: T; at: number; failure: Failure }
	| { kind: 'forbidden'; requestId: string }
	/** The server answered with an error envelope (not 403). */
	| { kind: 'refused'; status: number; code: string; requestId: string }
	/** No usable answer: network error, timeout, or a body that does not match the contract. */
	| { kind: 'unreachable'; status?: number };

export type Failure =
	| { kind: 'refused'; status: number; code: string; requestId: string }
	| { kind: 'unreachable'; status?: number };

export const LOADING: ResourceState<never> = { kind: 'loading' };

/** Next state after a load finished. `prev` decides whether old data survives as stale. */
export function reduceResource<T>(
	prev: ResourceState<T>,
	result: CallResult<T>,
	now: number
): ResourceState<T> {
	if (result.ok) return { kind: 'ok', data: result.data, at: now };
	if (result.kind === 'api' && result.status === 403) {
		return { kind: 'forbidden', requestId: result.error.request_id };
	}
	const failure: Failure =
		result.kind === 'api'
			? {
					kind: 'refused',
					status: result.status,
					code: result.error.code,
					requestId: result.error.request_id
				}
			: { kind: 'unreachable', status: result.status };
	const last = lastGood(prev);
	if (last) return { kind: 'stale', data: last.data, at: last.at, failure };
	return { ...failure };
}

function lastGood<T>(s: ResourceState<T>): { data: T; at: number } | null {
	return s.kind === 'ok' || s.kind === 'stale' ? { data: s.data, at: s.at } : null;
}

/** The data a page may show, if any. Stale data is returned: the page must label it. */
export function dataOf<T>(s: ResourceState<T>): T | null {
	return s.kind === 'ok' || s.kind === 'stale' ? s.data : null;
}

/** Operator-facing Polish text for a server error code on a read. Unknown codes fail safe. */
export function explainRefusal(code: string): { summary: string; next: string } {
	switch (code) {
		case 'settings_not_configured':
		case 'auth_not_configured':
		case 'admin_not_configured':
			return {
				summary: 'Ta funkcja nie jest skonfigurowana na tym serwerze.',
				next: 'Uruchom hub z bazą danych i adresem publicznym (docs/dev/auth.md).'
			};
		case 'settings_unavailable':
		case 'auth_unavailable':
			return {
				summary: 'Hub chwilowo nie może odczytać danych.',
				next: 'Sprawdź stan bazy danych w panelu stanu, potem spróbuj ponownie.'
			};
		default:
			return {
				summary: 'Hub odpowiedział błędem.',
				next: 'Spróbuj ponownie; jeśli błąd wraca, sprawdź logi huba, używając identyfikatora żądania.'
			};
	}
}
