// Polish text for the stable issue codes of the task validator (docs/dev/tasks.md, "Error
// codes"). The server's English `message` is never shown; the code is mapped here, and a code
// this build does not know is shown as the code itself, so a newer hub never hides a problem.
import type { TaskIssue } from '../api/tasks';

export const ISSUE_TEXT: Record<string, string> = {
	// input
	input_too_large: 'Dokument jest większy niż 64 KiB.',
	empty_document: 'Dokument jest pusty (albo zawiera tylko komentarze).',
	bom_not_allowed: 'Dokument zaczyna się od znacznika BOM. Zapisz plik w UTF-8 bez BOM.',
	invalid_utf8: 'Dokument zawiera znaki spoza poprawnego UTF-8.',
	unknown_format: 'Nieznany format dokumentu. Wybierz YAML albo JSON.',
	// decode
	syntax_error: 'Błąd składni: to nie jest poprawny YAML ani JSON.',
	multiple_documents: 'Dokument zawiera więcej niż jedną wartość. Dozwolony jest jeden dokument.',
	trailing_data: 'Po wartości JSON występuje dodatkowy tekst.',
	max_depth_exceeded: 'Zagnieżdżenie jest głębsze niż 16 poziomów.',
	duplicate_key: 'Ten klucz występuje w tym obiekcie więcej niż raz.',
	yaml_alias: 'Aliasy YAML (*nazwa) są niedozwolone.',
	yaml_anchor: 'Kotwice YAML (&nazwa) są niedozwolone.',
	yaml_merge_key: 'Klucz scalający YAML (<<) jest niedozwolony.',
	yaml_tag_not_allowed: 'Znaczniki typu YAML (np. !!str) są niedozwolone, także jawne.',
	non_string_key:
		'Klucz musi być tekstem, nie liczbą, wartością logiczną, null ani złożonym kluczem.',
	float_not_allowed:
		'Liczby ułamkowe i zapis wykładniczy (1.0, 1e3) są niedozwolone. Użyj liczby całkowitej.',
	nan_inf_not_allowed: 'NaN i nieskończoność są niedozwolone.',
	timestamp_not_allowed:
		'Zwykła data i czas YAML są niedozwolone. Ujmij wartość w cudzysłów, aby była tekstem.',
	ambiguous_scalar:
		'Niejednoznaczna wartość (np. yes, no, on, off, y, n, ~, pusta wartość, 1:30). Ujmij ją w cudzysłów.',
	invalid_integer:
		'Niepoprawna liczba całkowita (szesnastkowa, ósemkowa, z plusem, z podkreśleniem albo z zerem na początku).',
	invalid_number: 'Niepoprawna liczba JSON (zero na początku albo -0).',
	integer_out_of_range: 'Liczba jest poza zakresem ±(2^53−1).',
	invalid_string: 'Tekst zawiera znak NUL albo niepoprawny znak zastępczy Unicode.',
	unsupported_yaml_node: 'Ten element YAML nie jest obsługiwany przez model zadania.',
	// schema
	schema_violation:
		'Wartość nie spełnia schematu zadania (wzorzec, stała, lista wartości, minimum lub maksimum).',
	invalid_type: 'Zły typ wartości w tym miejscu.',
	missing_field: 'Brakuje wymaganego pola.',
	unknown_field: 'Pole nie należy do schematu zadania.',
	forbidden_field:
		'To pole jest zabronione w definicji zadania (hosts, risk, sudo, become, command, executable, adapter, credential, approval, disable_validation).',
	limit_exceeded:
		'Przekroczono limit: najwyżej 32 kroki albo 32 wejścia, albo za wiele właściwości.',
	// semantic
	duplicate_step_id: 'Identyfikator kroku jest użyty więcej niż raz.',
	unknown_action: 'Nieznana akcja. Akcje są wbudowane w hub i nie można ich dodawać z dokumentu.',
	unknown_action_version: 'Ta wersja akcji nie istnieje.',
	unknown_param: 'Akcja nie ma takiego parametru.',
	missing_param: 'Brakuje wymaganego parametru akcji.',
	type_mismatch: 'Wartość, domyślna wartość, odwołanie albo porównanie ma zły typ.',
	param_constraint:
		'Wartość łamie ograniczenia parametru akcji (lista dozwolonych, długość, liczba elementów, zakres).',
	unknown_input: 'Odwołanie do wejścia, którego nie zdefiniowano.',
	unknown_step: 'Odwołanie do kroku, który nie istnieje.',
	unknown_output_field: 'Odwołanie do pola wyniku, którego ten krok nie zwraca.',
	forward_reference:
		'Odwołanie do tego samego kroku albo do kroku późniejszego. Można odwoływać się tylko do wcześniejszych.',
	ordering_requires_integer: 'Porównania gt, gte, lt, lte wymagają liczb całkowitych.',
	enum_not_allowed_for_list:
		'Lista wartości (enum) nie jest dozwolona dla wejścia typu string_list.',
	default_not_in_enum: 'Wartość domyślna nie należy do listy dozwolonych wartości wejścia.',
	input_enum_not_allowed:
		'Lista wartości wejścia dopuszcza wartość, której parametr akcji nie przyjmuje.',
	secret_like_input:
		'Nazwa wejścia wygląda na sekret (hasło, token, klucz). Sekretów nie podaje się w zadaniu.',
	secret_like_value: 'Wartość wygląda na poświadczenie. Sekretów nie umieszcza się w zadaniu.',
	// any
	too_many_issues: 'Za dużo problemów: pokazano pierwsze 20. Popraw je i sprawdź ponownie.',
	internal_error:
		'Błąd wewnętrzny walidatora. Zgłoś go administratorowi z identyfikatorem żądania.',
	// binding of input values when a plan is created (not produced by validation of a document)
	missing_input: 'Brakuje wartości wymaganego wejścia.',
	not_in_enum: 'Wartość wejścia nie należy do listy dozwolonych wartości.',
	// added by the catalog service on a draft and on publish
	invalid_slug:
		'Identyfikator zadania jest niepoprawny: małe litery ASCII, cyfry, myślnik lub podkreślenie, zaczyna się od litery (do 63 znaków).',
	reserved_slug:
		'Ten identyfikator jest zarezerwowany dla zadań wbudowanych (linux-, agent-, sakura-, builtin-, validate).',
	task_retired: 'To zadanie zostało wycofane i nie przyjmuje nowych wersji.',
	version_conflict: 'Ta wersja jest już opublikowana z inną treścią. Użyj wyższego numeru wersji.',
	version_not_greater: 'Numer wersji musi być większy niż każda opublikowana wersja tego zadania.'
};

/** The Polish text for a code; an unknown code is shown as it is. */
export function issueText(code: string): string {
	return isKnownIssue(code) ? (ISSUE_TEXT[code] as string) : `Nieznany kod problemu: ${code}`;
}

/** Whether this build has Polish text for the code. */
export function isKnownIssue(code: string): boolean {
	return Object.hasOwn(ISSUE_TEXT, code);
}

/** "wiersz 4, kolumna 7", or "" when the issue has no position. */
export function positionText(i: TaskIssue): string {
	if (i.line === undefined) return '';
	return i.column === undefined ? `wiersz ${i.line}` : `wiersz ${i.line}, kolumna ${i.column}`;
}

/** Issues in document order (those without a position last), so the list reads like the text. */
export function sortIssues(list: readonly TaskIssue[]): TaskIssue[] {
	return [...list].sort((a, b) => {
		const la = a.line ?? Infinity;
		const lb = b.line ?? Infinity;
		return la - lb || (a.column ?? 0) - (b.column ?? 0);
	});
}
