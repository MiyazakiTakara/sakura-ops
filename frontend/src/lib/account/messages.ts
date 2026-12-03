// Polish texts for account and administration outcomes. The server's English message is never
// shown; a stable code is mapped here, and the request ID is offered for support.
import type { ApiFailure } from '../api/client';
import { formatWait } from '../auth/messages';

export type Context =
	| 'password'
	| 'reauth'
	| 'token_list'
	| 'token_create'
	| 'token_revoke'
	| 'users'
	| 'user_create'
	| 'user_update'
	| 'user_reset'
	| 'grants'
	| 'grant_add'
	| 'grant_revoke'
	| 'unlock'
	| 'groups'
	| 'hosts'
	| 'host'
	| 'host_create'
	| 'host_update'
	| 'host_env'
	| 'host_lifecycle'
	| 'agent'
	| 'agent_revoke'
	| 'host_group'
	| 'tasks'
	| 'task'
	| 'task_validate'
	| 'task_save'
	| 'task_publish'
	| 'task_copy'
	| 'task_retire'
	| 'task_delete'
	| 'drafts';

const WORK: Record<Context, string> = {
	password: 'zmienić hasła',
	reauth: 'potwierdzić hasła',
	token_list: 'wczytać tokenów',
	token_create: 'utworzyć tokenu',
	token_revoke: 'unieważnić tokenu',
	users: 'wczytać użytkowników',
	user_create: 'utworzyć użytkownika',
	user_update: 'zmienić stanu konta',
	user_reset: 'zresetować hasła',
	grants: 'wczytać ról',
	grant_add: 'nadać roli',
	grant_revoke: 'cofnąć roli',
	unlock: 'odblokować konta',
	groups: 'wczytać grup',
	hosts: 'wczytać listy serwerów',
	host: 'wczytać serwera',
	host_create: 'dodać serwera',
	host_update: 'zapisać zmian serwera',
	host_env: 'zmienić środowiska serwera',
	host_lifecycle: 'zmienić stanu serwera',
	agent: 'wczytać agenta serwera',
	agent_revoke: 'unieważnić agenta lub certyfikatu',
	host_group: 'zmienić grup serwera',
	tasks: 'wczytać katalogu zadań',
	task: 'wczytać zadania',
	task_validate: 'sprawdzić dokumentu',
	task_save: 'zapisać szkicu',
	task_publish: 'opublikować wersji',
	task_copy: 'skopiować zadania',
	task_retire: 'wycofać zadania',
	task_delete: 'usunąć szkicu',
	drafts: 'wczytać szkiców'
};

/** Text for a failed call. Specific codes first, then the status, then a generic line. */
export function failureMessage(f: ApiFailure, ctx: Context): string {
	const wait = f.retryAfterSec === undefined ? 'za chwilę' : `za ${formatWait(f.retryAfterSec)}`;
	switch (f.code) {
		case 'unreachable':
			return 'Nie można połączyć się z hubem. Sprawdź połączenie i spróbuj ponownie.';
		case 'bad_response':
			return (
				'Hub odpowiedział w nieoczekiwany sposób.' + (f.status >= 500 ? ' Spróbuj ponownie.' : '')
			);
		case 'invalid_credentials':
			return 'Obecne hasło jest nieprawidłowe.';
		case 'reauth_failed':
			return 'Nieprawidłowe hasło.';
		case 'login_throttled':
			return `Zbyt wiele nieudanych prób. Spróbuj ponownie ${wait}.`;
		case 'busy':
			return `Serwer jest zajęty weryfikacją haseł. Spróbuj ponownie ${wait}.`;
		case 'forbidden':
			return 'Brak uprawnień do tej operacji.';
		case 'password_change_required':
			return 'Najpierw zmień hasło tymczasowe w sekcji Konto.';
		case 'reauth_required':
			return 'Potwierdź hasło, aby kontynuować.';
		case 'last_admin':
			return 'Nie można tego zrobić: musi pozostać co najmniej jeden aktywny administrator globalny.';
		case 'username_taken':
			return 'Taka nazwa użytkownika już istnieje.';
		case 'grant_exists':
			return 'Użytkownik ma już identyczną rolę w tym zakresie.';
		case 'token_limit':
			return 'Osiągnięto limit aktywnych tokenów (20). Unieważnij któryś i spróbuj ponownie.';
		case 'alias_taken':
			return 'Ten alias jest już zajęty. Aliasy są zajęte na stałe, także po wycofaniu serwera.';
		case 'host_retired':
			return 'Serwer jest wycofany i nie można go już zmieniać.';
		case 'invalid_state':
			return 'Ta operacja nie jest możliwa w obecnym stanie serwera. Odśwież kartę serwera.';
		case 'precondition_failed':
			return 'Ktoś zmienił ten serwer w międzyczasie. Odśwież kartę i sprawdź aktualne dane.';
		case 'precondition_required':
			return 'Brak wersji serwera w żądaniu. Odśwież kartę i spróbuj ponownie.';
		case 'already_revoked':
			return 'Ta tożsamość agenta albo ten certyfikat jest już unieważniony. Odśwież kartę serwera.';
		case 'not_found':
			return 'Nie znaleziono: obiekt mógł zostać usunięty lub nie masz do niego dostępu.';
		case 'origin_forbidden':
		case 'csrf_invalid':
			return 'Serwer odrzucił żądanie (ochrona przed fałszerstwem). Odśwież stronę i spróbuj ponownie.';
		case 'invalid_request': {
			const fe = f.fieldErrors[0];
			if (fe) return fieldMessage(fe.path, fe.code) ?? 'Dane nie spełniają wymagań serwera.';
			return 'Dane nie spełniają wymagań serwera.';
		}
	}
	if (f.status === 403) return 'Brak uprawnień do tej operacji.';
	if (f.status === 429) return `Zbyt wiele żądań. Spróbuj ponownie ${wait}.`;
	if (f.status === 503) return 'Usługa jest chwilowo niedostępna. Spróbuj ponownie za chwilę.';
	return `Nie udało się ${WORK[ctx]}.`;
}

/** Field-level server errors (422). */
export function fieldMessage(path: string, code: string): string | null {
	if (path === 'new_password' || path === 'password') {
		if (code === 'same_as_current') return 'Nowe hasło musi różnić się od obecnego.';
		return 'Nowe hasło nie spełnia zasad: co najmniej 12 znaków, najwyżej 256 bajtów, nie może być nazwą użytkownika.';
	}
	if (path === 'current_password') return 'Podaj obecne hasło.';
	if (path === 'username') return 'Nieprawidłowa nazwa użytkownika.';
	if (path === 'name') return 'Nieprawidłowa nazwa.';
	if (path === 'alias') {
		return 'Alias: 1–63 znaków, litery ASCII, cyfry, kropka lub myślnik, zaczyna się od litery lub cyfry.';
	}
	if (path === 'description') {
		return 'Opis: najwyżej 500 znaków, bez znaków sterujących.';
	}
	if (path === 'tags' || path.startsWith('tags')) {
		return 'Tagi: najwyżej 16, każdy 1–32 znaków (małe litery, cyfry, kropka, myślnik, podkreślenie).';
	}
	if (path === 'env') return 'Środowisko musi być lab albo prod.';
	if (path === 'reason') return 'Wybierz powód z listy.';
	if (path === 'expires_in_days') return 'Ważność musi mieścić się w zakresie 1–90 dni.';
	if (path === 'permissions' || path.startsWith('permissions')) {
		return 'Wybrane uprawnienia nie są dozwolone dla tokenu albo ich nie posiadasz.';
	}
	if (path === 'user_id' && code === 'self') {
		return 'Własne hasło zmienisz w sekcji Konto, po podaniu obecnego hasła.';
	}
	if (path === 'effect') return 'Roli administratora nie można zablokować.';
	if (path.startsWith('scope')) return 'Nieprawidłowy zakres roli.';
	return null;
}

export function sessionEnded(f: ApiFailure): boolean {
	return f.status === 401;
}

export const ROLE_LABELS: Record<string, string> = {
	viewer: 'Podgląd',
	operator: 'Operator',
	approver: 'Zatwierdzający',
	admin: 'Administrator',
	remote_access: 'Dostęp zdalny'
};

export function roleLabel(role: string): string {
	return ROLE_LABELS[role] ?? role;
}

export const ROLE_ORDER = ['viewer', 'operator', 'approver', 'admin', 'remote_access'] as const;

export const PERMISSION_LABELS: Record<string, string> = {
	'host.read': 'Podgląd hostów i uruchomień',
	'run.plan': 'Planowanie diagnostyki',
	'run.plan.change': 'Planowanie zmian',
	'run.approve': 'Zatwierdzanie zmian',
	'run.cancel.own': 'Anulowanie własnych uruchomień',
	'run.cancel.any': 'Anulowanie dowolnych uruchomień',
	'task.write': 'Import szkiców zadań',
	'task.publish': 'Publikacja zadań',
	'ssh.session': 'Sesja SSH'
};

export function permissionLabel(p: string): string {
	return PERMISSION_LABELS[p] ?? p;
}
