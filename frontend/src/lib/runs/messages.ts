// Polish wording of run states, reason codes and failed run/plan calls. The server's English text is never shown.
// Reason codes are stable machine codes of the hub (internal/worker, internal/signerwire, internal/plans);
// messages.test.ts reads those Go sources and fails when a code has no wording here.
import { failureMessage } from '../account/messages';
import type { ApiFailure } from '../api/client';
import type { CommandStatus, HostRunState, RunState, StepState } from '../api/runs';

export const RUN_STATE_LABEL: Record<RunState, string> = {
	queued: 'w kolejce',
	running: 'trwa',
	succeeded: 'zakończone powodzeniem',
	failed: 'nie powiodło się',
	partial: 'częściowo',
	cancelled: 'anulowane'
};

export const RUN_STATE_HELP: Record<RunState, string> = {
	queued: 'Czeka na proces roboczy. Nic jeszcze nie zostało wykonane.',
	running: 'Co najmniej jeden serwer jest w trakcie.',
	succeeded: 'Każdy serwer zakończył się powodzeniem.',
	failed: 'Żaden serwer nie zakończył się powodzeniem.',
	partial: 'Część serwerów zakończyła się powodzeniem, część nie.',
	cancelled: 'Wszystkie serwery zostały anulowane.'
};

export const HOST_STATE_LABEL: Record<HostRunState, string> = {
	queued: 'w kolejce',
	running: 'trwa',
	succeeded: 'powodzenie',
	failed: 'błąd',
	cancelled: 'anulowany',
	unknown: 'nieznany wynik',
	blocked: 'zablokowany'
};

export const STEP_STATE_LABEL: Record<StepState, string> = {
	pending: 'oczekuje',
	signing: 'podpisywanie',
	ready: 'gotowy do wysłania',
	running: 'trwa',
	succeeded: 'powodzenie',
	failed: 'błąd',
	skipped: 'pominięty',
	cancelled: 'anulowany',
	unknown: 'nieznany wynik',
	blocked: 'zablokowany'
};

export const COMMAND_STATUS_LABEL: Record<CommandStatus, string> = {
	ready: 'podpisane, nie wysłane',
	offered: 'zaproponowane agentowi',
	acked: 'przyjęte przez agenta',
	running: 'wykonywane',
	succeeded: 'wykonane',
	failed: 'błąd',
	rejected: 'odrzucone przez agenta',
	expired: 'wygasło',
	cancelled: 'anulowane',
	unknown: 'nieznany wynik'
};

export const TERMINAL_RUN: readonly RunState[] = ['succeeded', 'failed', 'partial', 'cancelled'];
export const isTerminalRun = (s: RunState): boolean => TERMINAL_RUN.includes(s);

/** Reasons of a plan recheck (GET /plans/{id}/check, 409 plan_stale) and of host/step runs that were blocked by it. */
export const PLAN_REASON_LABEL: Record<string, string> = {
	plan_integrity_failed: 'zapisany plan nie przeszedł kontroli integralności',
	cancelled: 'plan został anulowany',
	expired: 'plan wygasł',
	task_retired: 'zadanie zostało wycofane',
	task_digest_mismatch: 'zadanie nie zgadza się z sumą kontrolną z planu',
	action_unavailable: 'akcja zadania nie jest już dostępna',
	simulator_disabled:
		'symulator jest wyłączony na serwerze (ustawienie administratora); polecenie nie zostało wysłane i nic nie zostało wykonane',
	actor_lost_permission: 'autor planu utracił uprawnienie',
	host_state_changed: 'stan serwera zmienił się od utworzenia planu',
	host_policy_changed: 'zasady serwera zmieniły się od utworzenia planu',
	profile_changed: 'profil serwera zmienił się od utworzenia planu',
	membership_changed: 'członkostwo serwera w grupach zmieniło się od utworzenia planu'
};

/** Reasons of blocked or failed host and step runs that do not come from the plan recheck. */
const OTHER_REASON_LABEL: Record<string, string> = {
	plan_stale: 'plan przestał być aktualny, zanim polecenie zostało podpisane',
	command_expired_unstored:
		'podpisane polecenie wygasło, zanim zostało zapisane; potrzebny jest nowy plan',
	signer_reply_invalid: 'odpowiedź podpisującego nie zgadza się z żądaniem',
	signer_unavailable: 'usługa podpisująca jest niedostępna (po kilku próbach)',
	host_run_blocked: 'wcześniejszy krok serwera został zablokowany',
	host_run_failed: 'wcześniejszy krok serwera zakończył się błędem',
	host_run_cancelled: 'serwer został anulowany',
	// Codes of the signer that block a host before anything is sent.
	agent_not_enrolled: 'serwer nie ma aktywnej tożsamości agenta',
	agent_changed: 'tożsamość agenta zmieniła się od utworzenia planu',
	runtime_params_unsupported:
		'krok używa warunku lub wyniku innego kroku, czego uruchomienia jeszcze nie obsługują',
	risk_not_allowed: 'klasa ryzyka zadania nie jest dozwolona',
	action_unsupported: 'akcja nie jest obsługiwana przez podpisującego',
	adapter_unsupported: 'adapter nie jest obsługiwany przez podpisującego',
	// Capabilities rechecked at execution time (issue #106): the worker before signing, the gateway before offering.
	capability_missing:
		'aktywny agent serwera zgłosił listę akcji bez tej akcji; polecenie nie zostało wysłane i nic nie zostało wykonane',
	capability_unknown:
		'aktywny agent serwera nie zgłosił listy akcji, więc nie wiadomo, czy obsłuży akcję; polecenie nie zostało wysłane i nic nie zostało wykonane'
};

/** Codes of the signer wire protocol that surface as `signer_<code>` (failed host run). */
const SIGNER_FAIL_LABEL: Record<string, string> = {
	invalid_request: 'podpisujący odrzucił żądanie jako nieprawidłowe',
	plan_not_found: 'podpisujący nie zna planu',
	host_not_in_plan: 'serwer nie należy do planu',
	step_not_found: 'podpisujący nie zna kroku',
	command_id_conflict: 'identyfikator polecenia jest już użyty',
	step_already_signed: 'krok został już podpisany',
	expired: 'polecenie wygasło',
	unknown_command: 'podpisujący nie zna polecenia',
	reason_not_allowed: 'powód nie jest dozwolony',
	internal_error: 'wewnętrzny błąd podpisującego'
};

/**
 * Reasons of delivery, results, timeouts and cancel (NEXT-018b part 1): what the worker, the gateway and the agent record
 * on a step, a host run or a command. The agent's own rejection codes and the codes of the signature checks it passes
 * through unchanged are listed here too.
 */
const DELIVERY_REASON_LABEL: Record<string, string> = {
	command_expired_undelivered:
		'polecenie wygasło, zanim agent je odebrał; nic nie zostało wykonane',
	result_missing: 'agent potwierdził polecenie, ale nie zaczął go wykonywać w terminie',
	result_timeout: 'agent nie zgłosił wyniku w terminie; wynik jest nieznany',
	result_invalid: 'wynik od agenta nie zgadza się z kontraktem akcji i został odrzucony',
	run_cancelled: 'uruchomienie zostało anulowane',
	run_not_active: 'uruchomienie planu nie jest już aktywne (anulowane lub zakończone)',
	agent_reported_unknown: 'agent zgłosił, że wynik jest nieznany',
	timed_out: 'wykonanie przekroczyło dozwolony czas',
	expired_before_start: 'polecenie wygasło u agenta, zanim zaczęło się wykonywać',
	action_failed: 'akcja zakończyła się błędem',
	unknown_command: 'agent nie zna polecenia, którego dotyczyło żądanie',
	internal_error: 'wewnętrzny błąd komponentu, który odrzucił polecenie',
	// Codes of the agent core
	not_enrolled: 'agent nie jest zarejestrowany i odrzuca każde polecenie',
	draining: 'agent się wyłącza i nie przyjmuje poleceń',
	clock_unsynchronized: 'zegar agenta nie jest zsynchronizowany',
	tamper: 'agent już zna to polecenie z inną treścią i je odrzucił',
	replay: 'agent odrzucił powtórzone polecenie (ponowne użycie jednorazowej wartości)',
	action_not_allowed: 'lokalna polityka agenta nie zezwala na tę akcję',
	invalid_params: 'parametry akcji nie spełniają jej kontraktu',
	timeout_exceeds_contract: 'limit czasu przekracza kontrakt akcji',
	busy: 'agent jest zajęty',
	spool_full: 'kolejka agenta jest pełna',
	journal_full: 'dziennik agenta jest pełny',
	journal_error: 'agent nie mógł zapisać dziennika',
	already_terminal: 'polecenie było już zakończone',
	agent_restarted: 'agent został uruchomiony ponownie w trakcie polecenia',
	action_error: 'akcja agenta zgłosiła błąd',
	action_panic: 'akcja agenta uległa awarii',
	agent_shutdown: 'agent został zatrzymany w trakcie polecenia',
	cancelled: 'polecenie zostało anulowane',
	cancelled_before_start: 'polecenie anulowano, zanim zaczęło się wykonywać',
	timeout: 'wykonanie przekroczyło dozwolony czas',
	// Checks of the signed envelope that the agent repeats (internal/signing)
	oversize: 'koperta polecenia jest za duża',
	malformed: 'koperta polecenia jest nieprawidłowa',
	duplicate_key: 'koperta polecenia powtarza pole',
	float_not_allowed: 'koperta polecenia zawiera liczbę niecałkowitą',
	not_canonical: 'koperta polecenia nie ma postaci kanonicznej',
	unknown_field: 'koperta polecenia zawiera nieznane pole',
	missing_field: 'w kopercie polecenia brakuje pola',
	invalid_field: 'pole koperty polecenia ma zły typ lub zakres',
	unsupported_version: 'wersja protokołu polecenia nie jest obsługiwana',
	unknown_key: 'klucz podpisu nie jest zaufany dla agenta',
	bad_signature: 'podpis polecenia jest nieprawidłowy',
	ttl_too_long: 'ważność polecenia jest zbyt długa',
	not_yet_valid: 'polecenie jeszcze nie obowiązuje (zegary)',
	expired: 'polecenie wygasło',
	params_digest_mismatch: 'suma kontrolna parametrów nie zgadza się',
	wrong_host: 'polecenie jest przeznaczone dla innego serwera',
	wrong_agent: 'polecenie jest przeznaczone dla innego agenta',
	run_required: 'polecenie wymaga identyfikatora uruchomienia',
	adapter_required: 'polecenie wymaga adaptera'
};

/** Prefixes with a state: `host_run_<state>` (steps never started) and `command_<status>` (no code from the agent). */
const PREFIXED: Array<[RegExp, (m: RegExpExecArray) => string]> = [
	[
		/^host_run_(blocked|failed|cancelled|unknown)$/,
		(m) =>
			({
				blocked: 'krok nie został uruchomiony: serwer został zablokowany',
				failed: 'krok nie został uruchomiony: wcześniejszy krok zakończył się błędem',
				cancelled: 'krok nie został uruchomiony: serwer został anulowany',
				unknown: 'krok nie został uruchomiony: wynik wcześniejszego kroku jest nieznany'
			})[m[1] as string] as string
	],
	[
		/^command_(failed|rejected|expired)$/,
		(m) =>
			({
				failed: 'polecenie zakończyło się błędem (agent nie podał kodu)',
				rejected: 'agent odrzucił polecenie (bez kodu)',
				expired: 'polecenie wygasło'
			})[m[1] as string] as string
	]
];

/** Every code that has explicit wording (used by the drift test). */
export const KNOWN_REASONS: ReadonlySet<string> = new Set([
	...Object.keys(PLAN_REASON_LABEL),
	...Object.keys(OTHER_REASON_LABEL),
	...Object.keys(DELIVERY_REASON_LABEL),
	...Object.keys(SIGNER_FAIL_LABEL).map((c) => `signer_${c}`)
]);

/** Wording for a reason code of a host or step run; unknown codes are shown as a code, never as server text. */
export function reasonLabel(code: string): string {
	const known =
		PLAN_REASON_LABEL[code] ??
		OTHER_REASON_LABEL[code] ??
		DELIVERY_REASON_LABEL[code] ??
		PREFIXED.map(([re, f]) =>
			re.test(code) ? f(re.exec(code) as RegExpExecArray) : undefined
		).find(Boolean) ??
		(code.startsWith('signer_') ? SIGNER_FAIL_LABEL[code.slice(7)] : undefined);
	if (known) return known;
	return `przyczyna nieznana tej wersji aplikacji (kod: ${code.replace(/[^a-z0-9_.-]/gi, '?').slice(0, 64)})`;
}

export type RunContext =
	| 'plan_create'
	| 'plan_read'
	| 'plan_cancel'
	| 'plan_check'
	| 'run_create'
	| 'run_read'
	| 'runs_list'
	| 'run_cancel'
	| 'run_retry';

/** Text for a failed plan or run call. */
export function runFailureMessage(f: ApiFailure, ctx: RunContext): string {
	switch (f.code) {
		case 'plan_stale': {
			return 'Plan przestał być aktualny, więc uruchomienie nie zostało utworzone. Utwórz nowy plan.';
		}
		case 'plan_already_run':
			return 'Ten plan już uruchomił przebieg. Plan można uruchomić tylko raz; utwórz nowy.';
		case 'idempotency_conflict':
			return 'Ten klucz idempotencji został użyty dla innego żądania. Odśwież stronę i spróbuj ponownie.';
		case 'idempotency_key_invalid':
			return 'Klucz idempotencji ma nieprawidłowy format.';
		case 'runtime_params_unsupported':
			return reasonLabel('runtime_params_unsupported') + '. Nic nie zostało uruchomione.';
		case 'invalid_inputs':
			return 'Wartości wejść nie pasują do zadania. Popraw pola zaznaczone poniżej.';
		case 'host_not_active':
			return 'Co najmniej jeden wybrany serwer nie jest aktywny.';
		case 'simulator_disabled':
			return (
				'Symulator jest wyłączony na tym serwerze (ustawienie administratora). Zadania z symulatorem nie można planować ani uruchomić' +
				(ctx === 'run_create'
					? '; plan zostaje, ale nie zostanie uruchomiony. Nic nie zostało utworzone.'
					: '. Nic nie zostało utworzone.')
			);
		case 'simulator_lab_only':
			return 'Zadanie z symulatorem można planować tylko na serwerach w środowisku lab.';
		case 'host_without_profile':
		case 'task_not_in_profile':
			return 'Profil serwera nie obejmuje tej wersji zadania.';
		case 'capability_missing':
			return (
				`Agent na wybranym serwerze nie obsługuje akcji ${f.action ?? 'tego zadania'}. ` +
				'Agent zgłosił listę obsługiwanych akcji i tej na niej nie ma. Jeśli ta wersja akcji jest w agencie zaimplementowana, trzeba ją dopisać do lokalnej listy dozwolonych akcji agenta; w przeciwnym razie serwer wymaga zadania w nowszej wersji (profil serwera wskazuje wersję zadania). ' +
				(ctx === 'run_create'
					? 'Uruchomienie nie zostało utworzone; plan pozostaje, ale ten serwer go nie wykona, dopóki agent nie zgłosi akcji.'
					: 'Nic nie zostało utworzone.')
			);
		case 'capability_unknown':
			return (
				`Agent na wybranym serwerze nie zgłosił jeszcze obsługiwanych akcji, więc nie wiadomo, czy obsłuży ${f.action ?? 'akcję tego zadania'}. ` +
				(ctx === 'run_create'
					? 'Uruchomienie nie zostało utworzone: agent musi się najpierw połączyć i zgłosić obsługiwane akcje.'
					: 'Plan nie powstaje, dopóki agent się nie połączy i nie zgłosi akcji. Nic nie zostało utworzone.')
			);
		case 'action_unavailable':
			return 'Akcja zadania nie jest dostępna w tej wersji huba.';
		case 'risk_not_allowed':
			return 'Klasa ryzyka tego zadania nie jest dozwolona w planach.';
		case 'invalid_ttl':
			return 'Czas ważności planu musi mieścić się między 1 minutą a 24 godzinami.';
		case 'plan_limit':
			return 'Za dużo gotowych planów. Anuluj któryś albo poczekaj, aż wygasną.';
		case 'task_retired':
			return 'Zadanie zostało wycofane i nie przyjmuje nowych planów.';
		case 'task_changed':
			return 'Wersja zadania zmieniła się podczas tworzenia planu. Spróbuj ponownie.';
		case 'task_not_found':
			return 'Nie znaleziono tej wersji zadania.';
		case 'too_many_streams':
			return 'Za dużo otwartych podglądów na żywo. Zamknij któryś i spróbuj ponownie.';
		case 'integrity_error':
			return 'Hub odmówił pokazania planu: zapisane dane nie przeszły kontroli integralności. Zgłoś to administratorowi.';
		case 'run_not_finished':
			return 'Uruchomienie jeszcze się nie zakończyło. Ponowić można dopiero zakończone uruchomienie.';
		case 'nothing_to_retry':
			return 'Żaden serwer nie zakończył się błędem ani nie był niedostępny, więc nie ma czego ponawiać.';
		case 'retry_not_read_only':
			return 'Ponawiać można tylko uruchomienia zadań tylko do odczytu (klasa D0).';
		case 'not_found':
			return 'Nie znaleziono: obiekt nie istnieje albo nie masz do niego dostępu.';
		case 'no_targets':
		case 'too_many_targets':
		case 'duplicate_target':
		case 'invalid_target':
			return 'Wybierz od 1 do 100 różnych serwerów.';
	}
	if (f.status === 403 && f.code === 'forbidden' && ctx === 'run_cancel') {
		return 'Brak uprawnień: anulowanie własnego uruchomienia wymaga run.cancel.own, cudzego run.cancel.any, na każdym serwerze uruchomienia. To decyzja serwera.';
	}
	if (f.status === 403 && f.code === 'forbidden' && ctx === 'run_retry') {
		return 'Brak uprawnień: ponowienie wymaga uprawnienia run.plan na każdym ponawianym serwerze. To decyzja serwera.';
	}
	if (f.status === 403 && f.code === 'forbidden') {
		return ctx === 'plan_create' || ctx === 'run_create'
			? 'Brak uprawnień: planowanie i uruchamianie wymaga uprawnienia run.plan na każdym wybranym serwerze, a uruchomić plan może tylko jego autor. To decyzja serwera.'
			: 'Brak uprawnień do tej operacji. To decyzja serwera.';
	}
	const base = failureMessage(f, 'hosts');
	// The shared fallback names the host list; replace it with the right work.
	if (base.startsWith('Nie udało się wczytać listy serwerów')) {
		return `Nie udało się ${WORK[ctx]}.`;
	}
	return base;
}

const WORK: Record<RunContext, string> = {
	plan_create: 'utworzyć planu',
	plan_read: 'wczytać planu',
	plan_cancel: 'anulować planu',
	plan_check: 'sprawdzić planu',
	run_create: 'uruchomić planu',
	run_read: 'wczytać uruchomienia',
	runs_list: 'wczytać listy uruchomień',
	run_cancel: 'anulować uruchomienia',
	run_retry: 'ponowić uruchomienia'
};
