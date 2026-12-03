// Presentation rules of the task catalog and editor screens: Polish labels, URL filter state and
// the client-side hints that mirror the server rules. The server stays the authority: every check
// here only saves a round trip, and every value is validated again by the hub.
import type { Availability, CatalogQuery, TaskRisk, TaskSource, TaskStep } from '../api/tasks';
import { TASK_RISKS, TASK_SOURCES } from '../api/tasks';

export const RISK_LABEL: Record<TaskRisk, string> = {
	D0: 'D0 – diagnostyka',
	D1: 'D1 – odczyt uprzywilejowany',
	Z1: 'Z1 – ograniczona zmiana',
	Z2: 'Z2 – możliwy przestój'
};

/** What a risk class means, in words (docs/04-task-catalog.md). Never colour alone. */
export const RISK_EXPLAIN: Record<TaskRisk, string> = {
	D0: 'Diagnostyka bez uprawnień administratora: tylko odczyt.',
	D1: 'Dodatkowy odczyt uprzywilejowany albo jawna zmiana pamięci podręcznej.',
	Z1: 'Ograniczona zmiana na serwerze, bez planowanego przestoju.',
	Z2: 'Zmiana, która może spowodować przestój albo mieć duży wpływ.'
};

export const SOURCE_LABEL: Record<TaskSource, string> = {
	builtin: 'wbudowane',
	custom: 'własne'
};

export const NOT_RUNNABLE = 'niedostępne: adapter nieodebrany';
export const NOT_RUNNABLE_WHY =
	'Zadanie można przeglądać i kopiować, ale nie da się go uruchomić: brakuje zaakceptowanego adaptera dla jego akcji.';
/** The operator switched the simulator off (hub default, issue #105): a different state from a missing adapter, so a different label. */
export const SIMULATOR_OFF = 'niedostępne: symulator wyłączony na serwerze';
export const SIMULATOR_OFF_WHY =
	'Zadanie można przeglądać i kopiować, ale nie da się go zaplanować ani uruchomić: symulator jest wyłączony na tym serwerze (ustawienie administratora, nie brak adaptera).';
export const RUNNABLE_LABEL = 'dostępne do uruchomienia';

/** Why a task is not runnable, in words (never colour alone). */
export function notRunnableWhy(a: Availability): string {
	return a.blocked_by === 'simulator_disabled' ? SIMULATOR_OFF_WHY : NOT_RUNNABLE_WHY;
}

export function availabilityLabel(a: Availability): string {
	if (a.runnable) return RUNNABLE_LABEL;
	return a.blocked_by === 'simulator_disabled' ? SIMULATOR_OFF : NOT_RUNNABLE;
}

/** The slug pattern of the API (TaskSlug). */
export const SLUG_RE = /^[a-z][a-z0-9_-]{0,62}$/;
/** Ids that belong to builtin tasks (docs/dev/tasks.md, "Reserved namespace") and the API word. */
export const RESERVED_PREFIXES = ['linux-', 'agent-', 'sakura-', 'builtin-'] as const;
export const RESERVED_WORDS = ['validate'] as const;

export type Checked<T> = { ok: true; value: T } | { ok: false; message: string };

/**
 * A hint for the slug of a copy. The server is authoritative (it also knows every builtin id);
 * this only avoids a round trip for the reserved prefixes.
 */
export function checkSlug(raw: string): Checked<string> {
	const v = raw.trim();
	if (v === '') return { ok: false, message: 'Podaj identyfikator nowego zadania.' };
	if (!SLUG_RE.test(v)) {
		return {
			ok: false,
			message:
				'Identyfikator: 1–63 znaków, małe litery ASCII, cyfry, myślnik lub podkreślenie, zaczyna się od litery.'
		};
	}
	if (
		RESERVED_PREFIXES.some((p) => v.startsWith(p)) ||
		(RESERVED_WORDS as readonly string[]).includes(v)
	) {
		return {
			ok: false,
			message: `Identyfikator zarezerwowany dla zadań wbudowanych: nie może zaczynać się od ${RESERVED_PREFIXES.join(', ')} ani być słowem „validate”.`
		};
	}
	return { ok: true, value: v };
}

export interface TaskFilters {
	source: TaskSource | '';
	risk: TaskRisk | '';
	q: string;
	retired: boolean;
}

export const NO_FILTERS: TaskFilters = { source: '', risk: '', q: '', retired: false };

/** What the server accepts for `q`: at most 64 characters, no control characters. */
export function checkQuery(raw: string): Checked<string> {
	const v = raw.trim().toLowerCase();
	if ([...v].length > 64 || /[\u0000-\u001f\u007f-\u009f]/.test(v)) {
		return { ok: false, message: 'Szukany tekst: najwyżej 64 znaki, bez znaków sterujących.' };
	}
	return { ok: true, value: v };
}

/** Filters from the URL query. Anything that does not pass the checks is dropped, never forwarded. */
export function parseFilters(p: { get(name: string): string | null }): TaskFilters {
	const source = p.get('source') ?? '';
	const risk = p.get('risk') ?? '';
	const q = checkQuery(p.get('q') ?? '');
	return {
		source: (TASK_SOURCES as readonly string[]).includes(source) ? (source as TaskSource) : '',
		risk: (TASK_RISKS as readonly string[]).includes(risk) ? (risk as TaskRisk) : '',
		q: q.ok ? q.value : '',
		retired: p.get('retired') === '1'
	};
}

/** Query string for the URL ('' when nothing is set, otherwise starting with '?'). */
export function toSearch(f: TaskFilters): string {
	const p = new URLSearchParams();
	if (f.source) p.set('source', f.source);
	if (f.risk) p.set('risk', f.risk);
	if (f.q) p.set('q', f.q);
	if (f.retired) p.set('retired', '1');
	const s = p.toString();
	return s === '' ? '' : `?${s}`;
}

export function toApiQuery(f: TaskFilters): CatalogQuery {
	return {
		...(f.source ? { source: f.source } : {}),
		...(f.risk ? { risk: f.risk } : {}),
		...(f.q ? { q: f.q } : {}),
		...(f.retired ? { includeRetired: true } : {})
	};
}

export function anyFilter(f: TaskFilters): boolean {
	return f.source !== '' || f.risk !== '' || f.q !== '' || f.retired;
}

/** Path of a version page. */
export function versionPath(slug: string, version: number): string {
	return `/tasks/${encodeURIComponent(slug)}/versions/${version}`;
}

/** A version number from the URL: a positive integer in the API range, else null. */
export function parseVersion(raw: string | undefined): number | null {
	if (raw === undefined || !/^[1-9][0-9]{0,9}$/.test(raw)) return null;
	const n = Number(raw);
	return n <= 2147483647 ? n : null;
}

/** Digest shortened for a table: `sha256:` plus the first 12 hex characters. */
export function shortDigest(d: string): string {
	return d.length > 19 ? `${d.slice(0, 19)}…` : d;
}

function isRec(v: unknown): v is Record<string, unknown> {
	return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function operand(v: unknown): string {
	if (isRec(v) && isRec(v.input) && typeof v.input.name === 'string')
		return `wejście ${v.input.name}`;
	if (isRec(v) && typeof v.input === 'string') return `wejście ${v.input}`;
	if (isRec(v) && isRec(v.output))
		return `wynik ${String(v.output.step)}.${String(v.output.field)}`;
	return JSON.stringify(v) ?? '?';
}

const OP: Record<string, string> = {
	eq: '=',
	ne: '≠',
	gt: '>',
	gte: '≥',
	lt: '<',
	lte: '≤'
};

/** A short, honest summary of a step's `when` from the canonical document ("zawsze" without one). */
export function whenSummary(doc: Record<string, unknown>, stepId: string): string {
	const steps = doc.steps;
	if (!Array.isArray(steps)) return 'zawsze';
	const s = steps.find((x) => isRec(x) && x.id === stepId);
	if (!isRec(s) || !isRec(s.when)) return 'zawsze';
	const w = s.when;
	const op = typeof w.op === 'string' ? (OP[w.op] ?? w.op) : '?';
	return `gdy ${operand(w.left)} ${op} ${operand(w.right)}`;
}

export function stepLabel(s: TaskStep): string {
	return `${s.action}@${s.version}`;
}

/** Pretty JSON of the canonical model (the form shown on the version page). */
export function prettyDocument(doc: Record<string, unknown>): string {
	return JSON.stringify(doc, null, 2);
}
