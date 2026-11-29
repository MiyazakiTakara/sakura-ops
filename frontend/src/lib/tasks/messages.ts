// Polish texts for failed task calls. Task-specific codes first, then the shared account/admin
// mapping (reauth, 403, 429, 503, unreachable). The server's English message is never shown.
import { failureMessage, type Context } from '../account/messages';
import type { ApiFailure } from '../api/client';

/** True for the 412 of a draft changed elsewhere (If-Match mismatch). */
export function isDraftConflict(f: ApiFailure): boolean {
	return f.status === 412 || f.code === 'precondition_failed';
}

export function taskFailureMessage(f: ApiFailure, ctx: Context): string {
	switch (f.code) {
		case 'invalid_task':
		case 'invalid_request':
			if (f.issues && f.issues.length > 0) {
				return ctx === 'task_copy'
					? 'Ten identyfikator nie jest dozwolony. Sprawdź zasady poniżej.'
					: 'Dokument nie przechodzi walidacji. Popraw problemy z listy; nic nie zostało zapisane.';
			}
			break;
		case 'slug_reserved':
			return 'Ten identyfikator jest zarezerwowany dla zadań wbudowanych (linux-, agent-, sakura-, builtin-, validate).';
		case 'task_retired':
			return 'To zadanie zostało wycofane i nie przyjmuje nowych wersji. Wycofania nie można cofnąć.';
		case 'version_conflict':
			return 'Ta wersja jest już opublikowana z inną treścią. Użyj wyższego numeru wersji (metadata.version).';
		case 'version_not_greater':
			return 'Numer wersji musi być większy niż każda opublikowana wersja tego zadania (metadata.version).';
		case 'builtin_immutable':
			return 'Zadania wbudowane są niezmienne. Skopiuj je jako własne i zmieniaj kopię.';
		case 'draft_limit':
			return 'Osiągnięto limit 50 szkiców. Usuń któryś i spróbuj ponownie.';
		case 'payload_too_large':
			return 'Dokument jest za duży. Limit to 64 KiB.';
		case 'precondition_failed':
			return 'Ktoś zmienił ten szkic w międzyczasie (np. w innej karcie). Wczytaj aktualną wersję.';
		case 'precondition_required':
			return 'Brak wersji szkicu w żądaniu. Wczytaj szkic ponownie.';
		case 'integrity_error':
			return 'Hub odmówił pokazania zadania: zapisane dane nie przeszły kontroli integralności. Zgłoś to administratorowi.';
		case 'not_found':
			return 'Nie znaleziono: obiekt nie istnieje albo nie masz do niego dostępu.';
		case 'forbidden':
			return ctx === 'task_publish' || ctx === 'task_retire'
				? 'Brak uprawnień: publikowanie i wycofywanie wymaga uprawnienia task.publish nadanego globalnie. To decyzja serwera.'
				: 'Brak uprawnień: ta operacja wymaga uprawnienia task.write. To decyzja serwera.';
	}
	if (f.status === 403 && f.code !== 'reauth_required' && f.code !== 'password_change_required') {
		return taskFailureMessage({ ...f, code: 'forbidden' }, ctx);
	}
	return failureMessage(f, ctx);
}
