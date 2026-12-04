// Presentation rules of the host registry screens: Polish labels, URL filter state and the
// client-side checks that mirror the server charset. The server stays the authority: every check
// here only saves a round trip and every value is validated again by the hub.
import type { Host, HostEnv, HostQuery, HostReason, HostState } from '../api/hosts';
import { HOST_ENVS, HOST_REASONS, HOST_STATES } from '../api/hosts';
import { HOST_REASONS_FOR_FILTER, type AttentionReason } from '../dashboard/attention';

export const STATE_LABEL: Record<HostState, string> = {
	pending: 'oczekuje na agenta',
	active: 'aktywny',
	suspended: 'wstrzymany',
	retired: 'wycofany'
};

export const ENV_LABEL: Record<HostEnv, string> = { lab: 'lab', prod: 'prod' };

export const REASON_LABEL: Record<HostReason, string> = {
	maintenance: 'Prace serwisowe',
	investigation: 'Analiza incydentu',
	decommissioned: 'Wycofanie z użytku',
	replaced: 'Zastąpiony innym serwerem',
	registered_in_error: 'Dodany omyłkowo',
	other: 'Inny powód'
};

export const ALIAS_RE = /^[a-z0-9][a-z0-9.-]{0,62}$/;
export const TAG_RE = /^[a-z0-9][a-z0-9_.-]{0,31}$/;
export const MAX_TAGS = 16;
export const MAX_DESCRIPTION = 500;

export type Checked<T> = { ok: true; value: T } | { ok: false; message: string };

/** Alias prefix typed in the search box: trimmed, lower-cased, charset of the server. */
export function checkAliasPrefix(raw: string): Checked<string> {
	const v = raw.trim().toLowerCase();
	if (v === '') return { ok: true, value: '' };
	return ALIAS_RE.test(v)
		? { ok: true, value: v }
		: {
				ok: false,
				message:
					'Szukany początek aliasu: litery, cyfry, kropka i myślnik (maks. 63 znaki), zaczyna się od litery lub cyfry.'
			};
}

/** An alias for a new host or a rename: same charset, case kept as typed (the server compares lower case). */
export function checkAlias(raw: string): Checked<string> {
	const v = raw.trim();
	if (v === '') return { ok: false, message: 'Podaj alias serwera.' };
	return /^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$/.test(v)
		? { ok: true, value: v }
		: {
				ok: false,
				message:
					'Alias: 1–63 znaków, litery ASCII, cyfry, kropka lub myślnik, zaczyna się od litery lub cyfry.'
			};
}

export function checkDescription(raw: string): Checked<string> {
	const v = raw.trim();
	if ([...v].length > MAX_DESCRIPTION || /[\u0000-\u001f\u007f-\u009f]/.test(v)) {
		return { ok: false, message: 'Opis: najwyżej 500 znaków, bez znaków sterujących.' };
	}
	return { ok: true, value: v };
}

/** Tags typed as a comma or space separated list; lower-cased, de-duplicated, sorted. */
export function checkTags(raw: string): Checked<string[]> {
	const parts = raw
		.split(/[\s,]+/)
		.map((t) => t.trim().toLowerCase())
		.filter((t) => t !== '');
	const uniq = [...new Set(parts)].sort();
	if (uniq.length > MAX_TAGS) return { ok: false, message: `Tagów może być najwyżej ${MAX_TAGS}.` };
	const bad = uniq.find((t) => !TAG_RE.test(t));
	if (bad !== undefined) {
		return {
			ok: false,
			message:
				'Tag: 1–32 znaków, małe litery, cyfry, kropka, myślnik lub podkreślenie, zaczyna się od litery lub cyfry.'
		};
	}
	return { ok: true, value: uniq };
}

export interface HostFilters {
	state: HostState | '';
	env: HostEnv | '';
	group: string;
	tag: string;
	q: string;
	/** Only hosts with this attention reason (decided client-side from the same reads as the dashboard). */
	attention: AttentionReason | '';
	/** Show retired hosts although no state filter asks for them. */
	retired: boolean;
}

export const NO_FILTERS: HostFilters = {
	state: '',
	env: '',
	group: '',
	tag: '',
	q: '',
	attention: '',
	retired: false
};

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Filters from the URL query. Anything that does not pass the checks is dropped, never forwarded. */
export function parseFilters(p: { get(name: string): string | null }): HostFilters {
	const state = p.get('state') ?? '';
	const env = p.get('env') ?? '';
	const group = p.get('group') ?? '';
	const tag = (p.get('tag') ?? '').toLowerCase();
	const q = checkAliasPrefix(p.get('q') ?? '');
	const attention = p.get('attention') ?? '';
	return {
		state: (HOST_STATES as readonly string[]).includes(state) ? (state as HostState) : '',
		env: (HOST_ENVS as readonly string[]).includes(env) ? (env as HostEnv) : '',
		group: UUID.test(group) ? group.toLowerCase() : '',
		tag: TAG_RE.test(tag) ? tag : '',
		q: q.ok ? q.value : '',
		attention: (HOST_REASONS_FOR_FILTER as readonly string[]).includes(attention)
			? (attention as AttentionReason)
			: '',
		retired: p.get('retired') === '1'
	};
}

/** Query string for the URL ('' when nothing is set, otherwise starting with '?'). */
export function toSearch(f: HostFilters): string {
	const p = new URLSearchParams();
	if (f.state) p.set('state', f.state);
	if (f.env) p.set('env', f.env);
	if (f.group) p.set('group', f.group);
	if (f.tag) p.set('tag', f.tag);
	if (f.q) p.set('q', f.q);
	if (f.attention) p.set('attention', f.attention);
	if (f.retired) p.set('retired', '1');
	const s = p.toString();
	return s === '' ? '' : `?${s}`;
}

export function toApiQuery(f: HostFilters): HostQuery {
	return {
		...(f.state ? { state: f.state } : {}),
		...(f.env ? { env: f.env } : {}),
		...(f.group ? { groupId: f.group } : {}),
		...(f.tag ? { tag: f.tag } : {}),
		...(f.q ? { q: f.q } : {}),
		// Retired hosts are hidden by the server, so paging never meets an "empty" page of them.
		...(showsRetired(f) ? {} : { excludeRetired: true })
	};
}

/** Whether retired hosts belong on screen for these filters. */
export function showsRetired(f: HostFilters): boolean {
	return f.retired || f.state === 'retired';
}

export function visibleHosts(items: readonly Host[], f: HostFilters): Host[] {
	return showsRetired(f) ? [...items] : items.filter((h) => h.state !== 'retired');
}

export function anyFilter(f: HostFilters): boolean {
	return (
		f.state !== '' ||
		f.env !== '' ||
		f.group !== '' ||
		f.tag !== '' ||
		f.q !== '' ||
		f.attention !== '' ||
		f.retired
	);
}

/** Text for the empty cells of the card: never a bare dash without a reason. */
export const NO_DESCRIPTION = 'Brak opisu';
export const NO_TAGS = 'Brak tagów';
export const NO_PROFILE = 'brak profilu';
export const NO_GROUPS = 'Brak grup';

export { HOST_REASONS };

export interface FilterText {
	q: string;
	tag: string;
}

export interface TextSync {
	text: FilterText;
	dirty: { q: boolean; tag: boolean };
	/** Commits this component started that the URL has not reflected yet, oldest first. */
	pending: FilterText[];
}

/**
 * How the filter inputs follow a URL change. A change that answers one of the component's own
 * commits (found in `pending`) never clobbers a field the user has typed into since; anything
 * else (browser back, a reset from outside) replaces both fields and drops the pending commits.
 */
export function followUrl(
	incoming: FilterText,
	local: FilterText,
	dirty: { q: boolean; tag: boolean },
	pending: readonly FilterText[]
): TextSync {
	const i = pending.findIndex((p) => p.q === incoming.q && p.tag === incoming.tag);
	if (i < 0) return { text: { ...incoming }, dirty: { q: false, tag: false }, pending: [] };
	return {
		text: { q: dirty.q ? local.q : incoming.q, tag: dirty.tag ? local.tag : incoming.tag },
		dirty: { ...dirty },
		pending: pending.slice(i + 1)
	};
}
