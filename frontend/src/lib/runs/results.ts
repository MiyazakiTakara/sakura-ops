// How the typed outputs of a step are shown (run screen and skr). Names and values come from the agent through the hub, which
// checked them against the action's contract; they are still data, never markup (Svelte escapes text, skr sanitises lines).
// Unknown output names are shown under their own name rather than hidden: an operator sees everything the agent reported.
import type { OutputValue, StepResult } from '../api/runs';
import { formatDate } from '../account/format';

export const OUTPUT_LABEL: Record<string, string> = {
	os_id: 'System',
	os_version: 'Wersja systemu',
	kernel: 'Jądro',
	arch: 'Architektura',
	uptime_seconds: 'Czas działania',
	boot_id: 'Identyfikator rozruchu',
	mem_total_bytes: 'Pamięć RAM',
	mem_available_bytes: 'Pamięć dostępna',
	swap_total_bytes: 'Swap (rozmiar)',
	swap_used_bytes: 'Swap (użyty)',
	load1_milli: 'Obciążenie 1 min',
	load5_milli: 'Obciążenie 5 min',
	load15_milli: 'Obciążenie 15 min',
	cpu_count: 'Procesory (liczba)',
	cpu_model: 'Model procesora',
	disk_max_used_percent: 'Najbardziej zapełniony dysk',
	disk_max_used_mount: 'Punkt montowania tego dysku',
	disk_mounts_count: 'Sprawdzone systemy plików',
	inode_max_used_percent: 'Największe użycie i-węzłów',
	services_state: 'Usługi (stan odczytu)',
	services_running_count: 'Działające usługi',
	pkg_manager: 'Menedżer pakietów',
	packages_state: 'Pakiety (stan odczytu)',
	packages_installed_count: 'Zainstalowane pakiety',
	reboot_state: 'Restart systemu',
	updates_source: 'Źródło aktualizacji',
	updates_state: 'Aktualizacje (stan odczytu)',
	upgradable_count: 'Pakiety do aktualizacji',
	security_count: 'W tym bezpieczeństwa',
	cache_age_seconds: 'Wiek pamięci podręcznej',
	agent_version: 'Wersja agenta',
	build: 'Kompilacja agenta',
	protocol_compatible: 'Zgodność protokołu',
	status: 'Odczyt',
	error_code: 'Czego brakuje',
	changed: 'Zmiana na serwerze'
};

/** Members the contract adds to every action; shown in a fixed order, after the action's own outputs. */
const ORDER = [
	'os_id',
	'os_version',
	'kernel',
	'arch',
	'uptime_seconds',
	'boot_id',
	'mem_total_bytes',
	'mem_available_bytes',
	'swap_total_bytes',
	'swap_used_bytes',
	'load1_milli',
	'load5_milli',
	'load15_milli',
	'cpu_count',
	'cpu_model',
	'disk_max_used_percent',
	'disk_max_used_mount',
	'disk_mounts_count',
	'inode_max_used_percent',
	'services_state',
	'services_running_count',
	'pkg_manager',
	'packages_state',
	'packages_installed_count',
	'reboot_state',
	'updates_source',
	'updates_state',
	'upgradable_count',
	'security_count',
	'cache_age_seconds',
	'agent_version',
	'build',
	'protocol_compatible',
	'status',
	'error_code',
	'changed'
];
/** Not shown as rows: folded into the adapter line or into the times of the result. */
const FOLDED = new Set(['adapter_id', 'adapter_version', 'observed_at']);

/** Why an output is missing: error codes of the adapters (internal/agent/action). messages for unknown codes fail safe. */
export const ERROR_CODE_LABEL: Record<string, string> = {
	os_release_missing: 'brak pliku os-release',
	os_release_unreadable: 'nie można odczytać pliku os-release',
	os_release_not_regular: 'os-release nie jest zwykłym plikiem',
	os_release_empty: 'plik os-release jest pusty',
	os_release_too_large: 'plik os-release jest zbyt duży',
	os_release_malformed: 'plik os-release ma niepoprawną składnię',
	os_id_missing: 'os-release nie podaje ID systemu',
	os_id_invalid: 'ID systemu w os-release ma niedozwolone znaki',
	os_version_missing: 'os-release nie podaje wersji systemu',
	os_version_invalid: 'wersja systemu w os-release ma niedozwolone znaki',
	kernel_invalid: 'wersja jądra ma niedozwolone znaki',
	uname_failed: 'nie udało się odczytać uname',
	arch_unknown: 'nieznana architektura',
	uptime_unavailable: 'brak czasu działania (/proc/uptime)',
	uptime_unparseable: 'czasu działania nie da się odczytać',
	boot_id_unavailable: 'brak identyfikatora rozruchu',
	boot_id_invalid: 'identyfikator rozruchu ma niepoprawny format',
	meminfo_unavailable: 'nie można odczytać /proc/meminfo',
	meminfo_malformed: '/proc/meminfo ma niepoprawną zawartość',
	mem_available_unsupported: 'jądro nie podaje dostępnej pamięci (MemAvailable)',
	swap_unsupported: 'jądro nie podaje informacji o swapie',
	loadavg_unavailable: 'nie można odczytać /proc/loadavg',
	loadavg_malformed: '/proc/loadavg ma niepoprawną zawartość',
	cpu_count_unavailable: 'nie można policzyć procesorów (/proc/stat)',
	mountinfo_unavailable: 'nie można odczytać listy zamontowanych systemów plików',
	mountinfo_malformed: 'część wpisów listy systemów plików była niepoprawna i została pominięta',
	mounts_truncated: 'lista systemów plików jest zbyt długa; sprawdzono tylko jej początek',
	disk_unreadable: 'nie można odczytać użycia części systemów plików',
	disk_stat_invalid: 'system plików zwrócił niespójne dane o użyciu',
	no_local_filesystems: 'nie znaleziono lokalnych systemów plików do sprawdzenia',
	inodes_unsupported: 'żaden system plików nie podaje liczby i-węzłów',
	cgroup_v2_unavailable: 'system nie ma hierarchii cgroup v2; liczby usług nie da się odczytać',
	cgroup_unreadable: 'nie można odczytać drzewa cgroup usług',
	dpkg_status_unreadable: 'nie można odczytać bazy dpkg',
	dpkg_status_malformed: 'baza dpkg ma niepoprawną zawartość',
	rpm_count_unsupported: 'liczby pakietów rpm nie da się odczytać bez uruchamiania rpm',
	package_manager_unknown: 'nie rozpoznano menedżera pakietów',
	reboot_unsupported_rpm:
		'potrzeby restartu w rodzinie RHEL nie da się sprawdzić bez uruchamiania procesu',
	reboot_unreadable: 'nie można sprawdzić pliku wymagającego restartu',
	apt_lists_missing: 'brak list pakietów apt w pamięci podręcznej',
	apt_lists_compressed: 'listy pakietów apt są skompresowane; nie są odczytywane',
	apt_lists_unreadable: 'nie można odczytać list pakietów apt',
	apt_lists_too_large: 'listy pakietów apt przekraczają dopuszczalny rozmiar',
	dnf_cache_missing: 'brak pamięci podręcznej dnf',
	rpm_db_unreadable:
		'liczby aktualizacji nie da się wyznaczyć bez bazy rpm (podano tylko wiek pamięci podręcznej)',
	protocol_unknown: 'agent nie zna jeszcze wyniku negocjacji protokołu',
	build_unknown: 'kompilacja bez informacji o rewizji'
};

/** Why the hub refused to believe a result (internal/gateway/server/resultcheck.go). */
export const REJECTED_LABEL: Record<string, string> = {
	result_schema_unsupported: 'nieobsługiwany schemat wyniku',
	result_not_json_object: 'wynik nie jest obiektem JSON',
	result_code_invalid: 'niepoprawny kod w wyniku',
	envelope_unreadable: 'nie można odczytać polecenia',
	action_unknown: 'nieznana akcja',
	output_not_declared: 'wynik zawiera wartość, której kontrakt akcji nie przewiduje',
	output_type_mismatch: 'wartość wyniku ma zły typ',
	output_type_unsupported: 'nieobsługiwany typ wartości',
	output_value_invalid: 'wartość zawiera znaki sterujące lub formatujące',
	result_too_large: 'wynik jest zbyt duży',
	effect_not_allowed_for_d0: 'agent zgłosił zmianę w poleceniu tylko do odczytu',
	outcome_unsupported: 'nieobsługiwany rodzaj wyniku'
};

export function rejectedLabel(code: string): string {
	return REJECTED_LABEL[code] ?? 'wynik odrzucony';
}

export function errorCodeLabel(code: string): string {
	return ERROR_CODE_LABEL[code] ?? 'odczyt niepełny';
}

/** Binary units, one decimal: 8589934592 -> "8,0 GiB". */
export function formatBytes(n: number): string {
	if (!Number.isFinite(n) || n < 0) return '—';
	const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
	let v = n;
	let i = 0;
	while (v >= 1024 && i < units.length - 1) {
		v /= 1024;
		i++;
	}
	return i === 0 ? `${n} B` : `${v.toFixed(1).replace('.', ',')} ${units[i]}`;
}

/** 520 -> "0,52". */
export function formatLoad(milli: number): string {
	return Number.isFinite(milli) && milli >= 0 ? (milli / 1000).toFixed(2).replace('.', ',') : '—';
}

/** 93784 -> "1 d 2 h 3 min"; under a minute "42 s". */
export function formatUptime(totalSeconds: number): string {
	if (!Number.isFinite(totalSeconds) || totalSeconds < 0) return '—';
	const s = Math.floor(totalSeconds);
	const d = Math.floor(s / 86400);
	const h = Math.floor((s % 86400) / 3600);
	const m = Math.floor((s % 3600) / 60);
	if (d === 0 && h === 0 && m === 0) return `${s} s`;
	return [d > 0 ? `${d} d` : '', h > 0 || d > 0 ? `${h} h` : '', `${m} min`]
		.filter(Boolean)
		.join(' ');
}

export interface OutputRow {
	key: string;
	label: string;
	value: string;
	/** Machine value shown in monospace (identifiers, versions) rather than as prose. */
	code: boolean;
}

function valueText(k: string, v: OutputValue): { text: string; code: boolean } {
	switch (k) {
		case 'uptime_seconds':
			return { text: typeof v === 'number' ? formatUptime(v) : String(v), code: false };
		case 'mem_total_bytes':
		case 'mem_available_bytes':
		case 'swap_total_bytes':
		case 'swap_used_bytes':
			return { text: typeof v === 'number' ? formatBytes(v) : String(v), code: false };
		case 'load1_milli':
		case 'load5_milli':
		case 'load15_milli':
			return { text: typeof v === 'number' ? formatLoad(v) : String(v), code: false };
		case 'cache_age_seconds':
			return { text: typeof v === 'number' ? formatUptime(v) : String(v), code: false };
		case 'disk_max_used_percent':
		case 'inode_max_used_percent':
			return { text: typeof v === 'number' ? `${v}%` : String(v), code: false };
		case 'protocol_compatible':
			return { text: v === true ? 'tak' : v === false ? 'nie' : String(v), code: false };
		case 'changed':
			return { text: v === true ? 'tak' : v === false ? 'nie' : String(v), code: false };
		case 'status':
			return {
				text: v === 'ok' ? 'pełny' : v === 'partial' ? 'częściowy' : String(v),
				code: false
			};
		case 'error_code':
			return typeof v === 'string' && v !== ''
				? { text: `${errorCodeLabel(v)} (${v})`, code: false }
				: { text: '—', code: false };
		default:
			return { text: typeof v === 'string' && v === '' ? '—' : String(v), code: true };
	}
}

/** The rows of a result: the contract's own outputs first in a fixed order, then any other name, sorted. */
export function outputRows(r: StepResult): OutputRow[] {
	const names = Object.keys(r.outputs).filter((k) => !FOLDED.has(k));
	const known = ORDER.filter((k) => names.includes(k));
	const rest = names.filter((k) => !ORDER.includes(k)).sort();
	return [...known, ...rest]
		.filter((k) => !(k === 'error_code' && r.outputs[k] === ''))
		.map((k) => {
			const v = valueText(k, r.outputs[k] as OutputValue);
			return { key: k, label: OUTPUT_LABEL[k] ?? k, value: v.text, code: v.code };
		});
}

/** "agent-native 1", from the adapter members, or null when the agent did not report them. */
export function adapterText(r: StepResult): string | null {
	const id = r.outputs['adapter_id'];
	const ver = r.outputs['adapter_version'];
	return typeof id === 'string' && id !== ''
		? `${id}${typeof ver === 'string' ? ` ${ver}` : ''}`
		: null;
}

export function observedText(r: StepResult): string {
	return r.observedAt ? formatDate(r.observedAt) : '—';
}
