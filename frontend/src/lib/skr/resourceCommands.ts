// skr command for the resource observation of a host (NEXT-030): host-resources. It calls the same endpoint as the host card
// (GET /api/v1/hosts/{id}/resources) and only reads: it starts no task and changes nothing. Every value is data from an agent and is
// sanitised before it reaches the terminal (sanitizeLine), whatever the hub checked already.
import { toHostResources, type HostResources } from '../api/hostResources';
import { ALIAS_RE } from '../hosts/model';
import {
	diskText,
	formatPercent,
	loadText,
	memoryUsed,
	MISSING,
	partialReason,
	swapUsed,
	timesText,
	ttlText,
	uptimeText
} from '../hosts/resources';
import { apiGet, failure, getHostPage, getHostView } from './api';
import type { SkrContext } from './context';
import type { CommandOutput, CommandSpec, OutLine } from './registry';
import { UUID } from './registry';
import { sanitizeLine } from './text';

const ok = (lines: OutLine[], summary: string): CommandOutput => ({ ok: true, lines, summary });
const kv = (k: string, v: string): OutLine => ({
	text: `${k.padEnd(Math.max(30, k.length + 2))}${sanitizeLine(v, 300)}`
});
const NEEDS_LOGIN: CommandOutput = {
	ok: false,
	lines: [
		{ text: 'To polecenie wymaga zalogowania.', tone: 'warn' },
		{
			text: 'Ten hub działa bez kont (tryb deweloperski) albo sesja się skończyła; zaloguj się w aplikacji.',
			tone: 'muted'
		}
	],
	summary: 'Polecenie wymaga zalogowania.'
};
const BAD_ALIAS: CommandOutput = {
	ok: false,
	lines: [
		{
			text: 'Alias: litery ASCII, cyfry, kropka i myślnik (maks. 63 znaki), zaczyna się od litery lub cyfry; albo UUID serwera.',
			tone: 'error'
		}
	],
	summary: 'Nieprawidłowy alias.'
};

/** The lines of an observation: the values, what is missing, and both times. Pure, so it is tested without a network. */
export function resourceLines(r: HostResources): OutLine[] {
	if (!r.collected) {
		return [
			{
				text: 'Nie zebrano jeszcze zasobów tego serwera. Uruchom zadanie linux-resources (plan, potem run); polecenie host-resources tylko czyta.',
				tone: 'muted'
			}
		];
	}
	const t = timesText(r);
	const lines: OutLine[] = [
		kv('Stan danych:', r.stale ? 'nieaktualne' : 'aktualne'),
		kv('Odczyt:', r.status === 'ok' ? 'pełny' : 'częściowy')
	];
	if (r.status === 'partial') lines.push(kv('Czego brakuje:', partialReason(r)));
	lines.push(
		kv('Pamięć RAM (użyta):', memoryUsed(r)),
		kv('Swap (użyty):', swapUsed(r)),
		kv('Obciążenie 1/5/15 min:', loadText(r)),
		kv(
			'Procesory:',
			r.cpuCount === undefined
				? MISSING
				: `${r.cpuCount}${r.cpuModel === undefined || r.cpuModel === 'unknown' ? ' (model nieznany)' : ` ${r.cpuModel}`}`
		),
		kv('Czas działania (z odczytu):', uptimeText(r)),
		kv('Najbardziej zapełniony dysk:', diskText(r)),
		kv('I-węzły (największe użycie):', formatPercent(r.inodeMaxUsedPercent)),
		kv('Odczytano (zegar agenta):', t.observed),
		kv('Zapisano w hubie:', t.received),
		kv('Nieaktualne po:', ttlText(r.staleAfterSeconds))
	);
	if (r.stale) {
		lines.push({
			text: 'Odczyt jest nieaktualny; uruchom zadanie linux-resources ponownie.',
			tone: 'warn'
		});
	}
	return lines;
}

export const RESOURCE_SPECS: CommandSpec<SkrContext>[] = [
	{
		path: ['host-resources'],
		summary:
			'Ostatnie zasoby serwera (RAM, swap, obciążenie, procesory, dysk, i-węzły) z datą odczytu i oceną aktualności (GET /api/v1/hosts/{id}/resources). Tylko odczyt; nie uruchamia zadania.',
		args: [
			{
				name: 'alias',
				help: 'alias serwera albo jego identyfikator UUID',
				required: true,
				kind: 'word'
			}
		],
		permission: 'host.read',
		needsSession: true,
		async run(a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const key = (a.alias as string).toLowerCase();
			let id = key;
			let alias = key;
			if (!UUID.test(key)) {
				if (!ALIAS_RE.test(key)) return BAD_ALIAS;
				// An exact alias sorts first among the aliases that start with it, so page one holds it.
				const p = await getHostPage(ctx, key, 50);
				if (!p.ok) return failure('host-resources', p);
				const found = p.data.items.find((h) => h.alias.toLowerCase() === key);
				if (!found) {
					return {
						ok: false,
						lines: [
							{
								text: 'host-resources: nie znaleziono serwera o takim aliasie (albo nie masz do niego dostępu).',
								tone: 'error'
							}
						],
						summary: 'host-resources: nie znaleziono.'
					};
				}
				id = found.id;
				alias = found.alias;
			} else {
				const h = await getHostView(ctx, key);
				if (!h.ok) return failure('host-resources', h);
				alias = h.data.alias;
			}
			const r = await apiGet(
				ctx,
				`/api/v1/hosts/${encodeURIComponent(id)}/resources`,
				toHostResources
			);
			if (!r.ok) return failure('host-resources', r);
			const head = `Zasoby serwera ${sanitizeLine(alias, 63)}`;
			if (!r.data.collected) return ok(resourceLines(r.data), `${head}: brak odczytu.`);
			const state = r.data.stale ? 'nieaktualne' : 'aktualne';
			const part = r.data.status === 'partial' ? ', odczyt częściowy' : '';
			return ok(resourceLines(r.data), `${head}: ${state}${part}.`);
		}
	}
];
