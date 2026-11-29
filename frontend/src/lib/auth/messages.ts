// Polish user-facing text for sign-in failures. The server's English message is never shown;
// only a stable reason and, for support, the request ID.
import type { LoginFailure, LoginResult } from '../api/auth';

export const MSG_INVALID = 'Nieprawidłowa nazwa użytkownika lub hasło.';
export const MSG_MISSING = 'Podaj nazwę użytkownika i hasło.';
export const MSG_NOT_CONFIGURED_BANNER = 'Logowanie nie jest skonfigurowane (tryb deweloperski)';

export function formatWait(sec: number): string {
	if (sec < 60) return `${sec} s`;
	const min = Math.ceil(sec / 60);
	return `${min} min`;
}

export function loginMessage(r: Extract<LoginResult, { kind: 'failed' }>): string {
	const wait =
		r.retryAfterSec === undefined
			? 'Spróbuj ponownie za chwilę.'
			: `Spróbuj ponownie za ${formatWait(r.retryAfterSec)}.`;
	const byReason: Record<LoginFailure, string> = {
		invalid_credentials: MSG_INVALID,
		throttled: `Zbyt wiele nieudanych prób logowania. ${wait}`,
		busy: `Serwer jest zajęty weryfikacją haseł. ${wait}`,
		unavailable: 'Logowanie jest chwilowo niedostępne. Spróbuj ponownie.',
		not_configured: 'Logowanie nie jest skonfigurowane na tym serwerze.',
		forbidden:
			'Żądanie logowania zostało odrzucone. Otwórz SakuraOps pod adresem skonfigurowanym przez administratora.'
	};
	return byReason[r.reason];
}
