// Presentation rules of the audit history: Polish labels for every action the database accepts
// (a drift test compares ACTION_LABEL with the CHECK list of the latest migration), filter state
// in the URL and the date handling. The server stays the authority for every filter.
import type { AuditQuery } from '../api/audit';

export const ACTION_LABEL: Record<string, string> = {
	'auth.login': 'Logowanie',
	'auth.logout': 'Wylogowanie',
	'auth.bootstrap': 'Utworzenie pierwszego administratora',
	'auth.reauth': 'Potwierdzenie hasłem',
	'auth.unlock': 'Odblokowanie konta',
	'auth.break_glass': 'Odzyskanie dostępu administratora',
	'auth.password_change': 'Zmiana własnego hasła',
	'user.create': 'Utworzenie użytkownika',
	'user.disable': 'Wyłączenie użytkownika',
	'user.enable': 'Włączenie użytkownika',
	'user.password_reset': 'Reset hasła przez administratora',
	'role.grant': 'Nadanie roli',
	'role.revoke': 'Cofnięcie roli',
	'group.create': 'Utworzenie grupy',
	'authz.denied': 'Odmowa uprawnienia',
	'token.create': 'Utworzenie tokenu API',
	'token.revoke': 'Unieważnienie tokenu API',
	'settings.update': 'Zmiana ustawień instancji',
	'host.create': 'Rejestracja serwera',
	'host.update': 'Zmiana danych serwera',
	'host.env_change': 'Zmiana środowiska serwera',
	'host.retire': 'Wycofanie serwera',
	'host.suspend': 'Wstrzymanie serwera',
	'host.resume': 'Wznowienie serwera',
	'host.group_add': 'Dodanie serwera do grupy',
	'host.group_remove': 'Usunięcie serwera z grupy',
	'host.profile_assign': 'Przypięcie profilu do serwera',
	'task.import': 'Import zadania',
	'task.draft_update': 'Zmiana szkicu zadania',
	'task.draft_delete': 'Usunięcie szkicu zadania',
	'task.publish': 'Publikacja wersji zadania',
	'task.retire': 'Wycofanie zadania',
	'plan.create': 'Utworzenie planu',
	'plan.cancel': 'Anulowanie planu',
	'agent.identity_create': 'Utworzenie tożsamości agenta',
	'agent.cert_issue': 'Wydanie certyfikatu agenta',
	'agent.revoke': 'Unieważnienie tożsamości agenta',
	'agent.cert_revoke': 'Unieważnienie certyfikatu agenta',
	'agent.freeze_clear': 'Zdjęcie blokady agenta',
	'run.create': 'Uruchomienie zadania',
	'run.cancel': 'Anulowanie uruchomienia',
	'run.retry': 'Ponowienie nieudanych serwerów uruchomienia',
	'run.export': 'Eksport wyników uruchomienia',
	'audit.prune': 'Usunięcie starej historii audytu',
	'enrollment.create': 'Wystawienie zaproszenia do rejestracji agenta',
	'enrollment.claim': 'Zgłoszenie klucza przez agenta (użycie zaproszenia)',
	'enrollment.approve': 'Zatwierdzenie klucza agenta po porównaniu odcisku',
	'enrollment.revoke': 'Unieważnienie zaproszenia do rejestracji',
	'enrollment.reject': 'Odrzucenie rejestracji po błędnych odciskach',
	'enrollment.expire': 'Wygaśnięcie zaproszenia do rejestracji',
	'enrollment.activate': 'Aktywacja agenta po pierwszym połączeniu',
	'enrollment.cert_fetch': 'Wydanie certyfikatu agentowi (każde pobranie)'
};

export const ACTIONS: readonly string[] = Object.keys(ACTION_LABEL);

/** Families offered as prefix filters (the server matches the prefix). */
export const ACTION_PREFIX_LABEL: Record<string, string> = {
	'auth.': 'Logowanie i konto',
	'user.': 'Użytkownicy',
	'role.': 'Role',
	'host.': 'Serwery',
	'task.': 'Zadania',
	'plan.': 'Plany',
	'run.': 'Uruchomienia',
	'agent.': 'Agenci',
	'enrollment.': 'Rejestracja agentów',
	'token.': 'Tokeny API',
	'audit.': 'Audyt'
};

export function actionLabel(action: string): string {
	return ACTION_LABEL[action] ?? `Nieznane zdarzenie (${action})`;
}

export const RESULT_LABEL = { success: 'Powodzenie', failure: 'Odmowa lub błąd' } as const;

export const CODE_LABEL: Record<string, string> = {
	ok: 'ok',
	no_grant: 'brak uprawnienia',
	explicit_deny: 'jawna odmowa',
	reauth_required: 'wymagane potwierdzenie hasłem',
	token_scope: 'token bez tego uprawnienia',
	stale_revision: 'nieaktualna rewizja uprawnień',
	subject_invalid: 'nieważna sesja',
	invalid_credentials: 'błędne dane logowania',
	login_throttled: 'blokada po zbyt wielu próbach',
	user_disabled: 'konto wyłączone',
	no_local_password: 'konto bez hasła lokalnego',
	suppressed: 'ponad limit (zliczone zbiorczo)'
};

export function codeLabel(code: string): string {
	return CODE_LABEL[code] ?? code;
}

export interface AuditFilters {
	action: string;
	result: '' | 'success' | 'failure';
	host: string;
	actor: string;
	/** Calendar days (UTC) as YYYY-MM-DD; both ends inclusive. */
	from: string;
	to: string;
}

export const NO_FILTERS: AuditFilters = {
	action: '',
	result: '',
	host: '',
	actor: '',
	from: '',
	to: ''
};

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DAY = /^\d{4}-\d{2}-\d{2}$/;

function validDay(v: string): boolean {
	if (!DAY.test(v)) return false;
	const d = new Date(`${v}T00:00:00Z`);
	return !Number.isNaN(d.getTime()) && d.toISOString().startsWith(v);
}

export function checkUuid(
	raw: string
): { ok: true; value: string } | { ok: false; message: string } {
	const v = raw.trim().toLowerCase();
	if (v === '') return { ok: true, value: '' };
	return UUID.test(v)
		? { ok: true, value: v }
		: { ok: false, message: 'Identyfikator UUID, np. 3f2a9c1e-0b4d-4e8a-9c3b-5d6e7f8a9b0c.' };
}

/** Filters from the URL query. Anything that fails its check is dropped, never forwarded. */
export function parseFilters(p: { get(name: string): string | null }): AuditFilters {
	const action = p.get('action') ?? '';
	const result = p.get('result') ?? '';
	const host = checkUuid(p.get('host') ?? '');
	const actor = checkUuid(p.get('actor') ?? '');
	const from = p.get('from') ?? '';
	const to = p.get('to') ?? '';
	return {
		action: action in ACTION_LABEL || action in ACTION_PREFIX_LABEL ? action : '',
		result: result === 'success' || result === 'failure' ? result : '',
		host: host.ok ? host.value : '',
		actor: actor.ok ? actor.value : '',
		from: validDay(from) ? from : '',
		to: validDay(to) ? to : ''
	};
}

export function toSearch(f: AuditFilters): string {
	const p = new URLSearchParams();
	if (f.action) p.set('action', f.action);
	if (f.result) p.set('result', f.result);
	if (f.host) p.set('host', f.host);
	if (f.actor) p.set('actor', f.actor);
	if (f.from) p.set('from', f.from);
	if (f.to) p.set('to', f.to);
	const s = p.toString();
	return s === '' ? '' : `?${s}`;
}

export function anyFilter(f: AuditFilters): boolean {
	return Object.values(f).some((v) => v !== '');
}

/** `from` and `to` are whole UTC days: since is the start of `from`, until the start of the day after `to`. */
export function toApiQuery(f: AuditFilters): AuditQuery {
	const q: AuditQuery = {};
	if (f.action) q.action = f.action;
	if (f.result) q.result = f.result;
	if (f.host) q.hostId = f.host;
	if (f.actor) q.actorId = f.actor;
	if (f.from) q.since = `${f.from}T00:00:00Z`;
	if (f.to) {
		const d = new Date(`${f.to}T00:00:00Z`);
		d.setUTCDate(d.getUTCDate() + 1);
		q.until = d.toISOString().replace('.000Z', 'Z');
	}
	return q;
}

/** True when `from` is after `to` (the server would answer 400). */
export function rangeInverted(f: AuditFilters): boolean {
	return f.from !== '' && f.to !== '' && f.from > f.to;
}

const when = new Intl.DateTimeFormat('pl-PL', {
	dateStyle: 'short',
	timeStyle: 'medium',
	timeZone: 'UTC'
});

export function formatWhen(iso: string): string {
	const d = new Date(iso);
	return Number.isNaN(d.getTime()) ? '—' : `${when.format(d)} UTC`;
}

/** "klucz: wartość" lines of the typed details, sorted by key. */
export function detailLines(details: Record<string, string>): string[] {
	return Object.keys(details)
		.sort()
		.map((k) => `${k}: ${details[k]}`);
}
