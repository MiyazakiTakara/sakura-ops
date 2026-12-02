// skr commands for plans and runs (NEXT-018b2): plan, plans, run, runs, run-status, run-watch. Each one calls the same
// REST endpoints as the screens; there is no other path to execution. `run` asks for a confirmation and uses the
// deterministic Idempotency-Key of its plan, so a retry can never start a second run. `run-watch` follows the event
// stream; Ctrl+C stops WATCHING, it never cancels the run. `run-cancel` is the explicit, confirmed request to cancel.
import type { Host } from '../api/hosts';
import {
	canRequestCancel,
	RUN_STATES,
	runKey,
	type Run,
	type RunStep,
	type StepResult
} from '../api/runs';
import {
	getHostPage,
	getHostView,
	getPlanPage,
	getPlanView,
	getRunPage,
	getRunView,
	postRunCancel,
	getTaskVersionView,
	getTaskView,
	postPlan,
	postRun,
	failure,
	table,
	type ApiResult
} from './api';
import type { SkrContext } from './context';
import type { CommandOutput, CommandSpec, OutLine } from './registry';
import { UUID } from './registry';
import { parseHostAliases, parseInputs, parseTtl } from './planArgs';
import { sanitizeLine } from './text';
import { parseVersion, SLUG_RE, availabilityLabel } from '../tasks/model';
import { formatTime } from '../shell/status';
import {
	COMMAND_STATUS_LABEL,
	HOST_STATE_LABEL,
	isTerminalRun,
	PLAN_REASON_LABEL,
	reasonLabel,
	RUN_STATE_LABEL,
	STEP_STATE_LABEL
} from '../runs/messages';
import { adapterText, outputRows, rejectedLabel } from '../runs/results';
import { readRunStream, type LiveEvent } from '../runs/stream';
import { PLAN_STATUS_LABEL } from '../runs/model';
import { runFailureMessage } from '../runs/messages';

const ok = (lines: OutLine[], summary: string): CommandOutput => ({ ok: true, lines, summary });
const bad = (message: string, summary = 'Nieprawidłowe argumenty.'): CommandOutput => ({
	ok: false,
	lines: [{ text: message, tone: 'error' }],
	summary
});
const kv = (k: string, v: string): OutLine => ({
	text: `${k.padEnd(Math.max(24, k.length + 2))}${sanitizeLine(v, 300)}`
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
const ROWS = 20;
const BAD_ID: CommandOutput = bad(
	'Identyfikator musi być UUID (małe litery); pokaże go „plans” albo „runs”.'
);

/** Output of a failed plan or run call: Polish wording for the codes of these endpoints, the shared text for the rest. */
function refusal(what: string, r: Exclude<ApiResult<unknown>, { ok: true }>): CommandOutput {
	if (r.kind !== 'api') return failure(what, r);
	const known = runFailureMessage(
		{ ok: false, status: r.status, code: r.code, fieldErrors: [] },
		'run_create'
	);
	const generic = r.status === 403 || r.status === 401 || r.status === 404 || r.status >= 500;
	if (generic && !['plan_limit', 'integrity_error'].includes(r.code)) return failure(what, r);
	const lines: OutLine[] = [{ text: `${what}: ${known}`, tone: 'error' }];
	const b = r.body as { issues?: Array<{ path?: unknown }>; reasons?: unknown } | undefined;
	if (Array.isArray(b?.issues)) {
		const paths = b.issues.flatMap((i) =>
			typeof i.path === 'string' ? [i.path.replace(/^\/inputs\//, '')] : []
		);
		if (paths.length > 0)
			lines.push({ text: `Wejścia z błędem: ${paths.join(', ')}.`, tone: 'muted' });
	}
	if (Array.isArray(b?.reasons)) {
		for (const x of b.reasons)
			if (typeof x === 'string')
				lines.push({ text: `  - ${PLAN_REASON_LABEL[x] ?? reasonLabel(x)}`, tone: 'muted' });
	}
	lines.push({
		text: `Nic nie zostało uruchomione (kod: ${sanitizeLine(r.code, 64)}, identyfikator żądania: ${sanitizeLine(r.requestId, 64)}).`,
		tone: 'muted'
	});
	return { ok: false, lines, summary: `${what}: odmowa.` };
}

async function hostName(ctx: SkrContext, cache: Map<string, string>, id: string): Promise<string> {
	const hit = cache.get(id);
	if (hit) return hit;
	const r = await getHostView(ctx, id);
	const name = r.ok ? r.data.alias : id.slice(0, 8);
	cache.set(id, name);
	return name;
}

/** The typed outputs of one step. Values come from the agent: kv() strips control characters and bounds the length. */
function resultLines(s: RunStep): OutLine[] {
	const r = s.result as StepResult;
	const out: OutLine[] = [
		{ text: '' },
		{ text: `Wynik kroku ${s.index + 1}. ${sanitizeLine(s.stepId, 63)}:`, tone: 'head' }
	];
	if (r.rejected) {
		out.push({
			text: `  Hub nie uznał wyniku agenta: ${rejectedLabel(r.rejected)} (${sanitizeLine(r.rejected, 63)}). Wartości nie są pokazywane.`,
			tone: 'error'
		});
	} else {
		const rows = outputRows(r);
		if (r.outputs['status'] === 'partial')
			out.push({
				text: '  Odczyt częściowy: brakujących wartości nie ma poniżej i żadna nie została zgadnięta.',
				tone: 'warn'
			});
		if (rows.length === 0)
			out.push({ text: '  Agent nie zgłosił żadnych wartości.', tone: 'muted' });
		for (const row of rows) out.push(kv(`  ${row.label}:`, row.value));
	}
	const ad = adapterText(r);
	if (ad) out.push(kv('  Adapter:', ad));
	out.push(kv('  Wynik zapisany:', r.receivedAt), kv('  Zegar agenta:', r.observedAt ?? '-'));
	if (r.offerToAckMs !== undefined)
		out.push(
			kv('  Pomiar huba:', `potwierdzenie przyjęcia po ${r.offerToAckMs} ms (nie czas wykonania)`)
		);
	return out;
}

function runLines(run: Run, names: Map<string, string>): OutLine[] {
	const lines: OutLine[] = [
		kv('Uruchomienie:', run.id),
		kv('Stan:', RUN_STATE_LABEL[run.state]),
		kv('Plan:', run.planId),
		kv('Utworzone:', run.createdAt),
		kv('Rozpoczęte:', run.startedAt ?? '-'),
		kv('Zakończone:', run.finishedAt ?? '-')
	];
	if (run.cancelRequestedAt) {
		lines.push(kv('Anulowanie zażądane:', run.cancelRequestedAt));
		if (!isTerminalRun(run.state))
			lines.push({
				text: 'To prośba, nie koniec: polecenia, które agent już ma, kończą się jego wynikiem.',
				tone: 'warn'
			});
	}
	if (run.state === 'queued')
		lines.push({ text: 'Czeka w kolejce: nic jeszcze nie zostało wykonane.', tone: 'warn' });
	for (const h of run.hostRuns ?? []) {
		lines.push(
			{ text: '' },
			{
				text: `Serwer ${names.get(h.hostId) ?? h.hostId.slice(0, 8)}: ${HOST_STATE_LABEL[h.state]}${h.reason ? ` (${reasonLabel(h.reason)})` : ''}`,
				tone: 'head'
			}
		);
		lines.push(
			...table(
				['KROK', 'STAN', 'POLECENIE', 'PRZYCZYNA'],
				h.steps.map((s) => [
					`${s.index + 1}. ${s.stepId}`,
					STEP_STATE_LABEL[s.state],
					s.command
						? COMMAND_STATUS_LABEL[s.command.status] +
							(s.command.reason ? ` (${reasonLabel(s.command.reason)})` : '')
						: '-',
					s.reason ? reasonLabel(s.reason) : '-'
				])
			)
		);
		for (const s of h.steps) if (s.result) lines.push(...resultLines(s));
	}
	return lines;
}

function eventLine(e: LiveEvent, names: Map<string, string>): OutLine | null {
	const t = formatTime(Date.now());
	const n = (id: string): string => names.get(id) ?? id.slice(0, 8);
	switch (e.type) {
		case 'run.status':
			return {
				text: `${t}  uruchomienie: ${RUN_STATE_LABEL[e.state as Run['state']] ?? sanitizeLine(e.state, 20)}`,
				tone: 'head'
			};
		case 'host.status':
			return {
				text: `${t}  serwer ${n(e.hostId)}: ${HOST_STATE_LABEL[e.state as keyof typeof HOST_STATE_LABEL] ?? sanitizeLine(e.state, 20)}${e.reason ? ` (${reasonLabel(e.reason)})` : ''}`
			};
		case 'step.status':
			return {
				text: `${t}  serwer ${n(e.hostId)}, krok ${e.index + 1} ${sanitizeLine(e.stepId, 63)}: ${STEP_STATE_LABEL[e.state as keyof typeof STEP_STATE_LABEL] ?? sanitizeLine(e.state, 20)}${e.command ? `, polecenie: ${COMMAND_STATUS_LABEL[e.command.status]}` : ''}`,
				tone: 'muted'
			};
	}
	return null;
}

/** `closed` reasons after which the watch ends: the next read of the run says what is true (401, 404). Others reconnect. */
const STOP_WATCHING = new Set(['session_ended', 'not_visible', 'forbidden']);

const sleep = (ms: number, signal: AbortSignal): Promise<void> =>
	new Promise((resolve) => {
		const t = setTimeout(resolve, ms);
		signal.addEventListener('abort', () => (clearTimeout(t), resolve()), { once: true });
	});

const MAX_ALIAS_PAGES = 200;
async function findHostByAlias(ctx: SkrContext, alias: string): Promise<ApiResult<Host | null>> {
	const want = alias.toLowerCase();
	let cursor: string | undefined;
	for (let page = 0; page < MAX_ALIAS_PAGES; page++) {
		const p = await getHostPage(ctx, want, 50, cursor);
		if (!p.ok) return p;
		const h = p.data.items.find((x) => x.alias.toLowerCase() === want);
		if (h) return { ok: true, data: h };
		const next = p.data.nextCursor;
		if (!next || next === cursor) break;
		cursor = next;
	}
	return { ok: true, data: null };
}

export const RUN_SPECS: CommandSpec<SkrContext>[] = [
	{
		path: ['plan'],
		summary:
			'Tworzy plan zadania na wskazanych serwerach i pokazuje jego sumę kontrolną oraz wygaśnięcie (POST /api/v1/plans). Niczego nie uruchamia; uruchomienie to osobne polecenie run.',
		args: [
			{ name: 'zadanie', help: 'identyfikator zadania (slug)', required: true, kind: 'word' },
			{ name: 'wersja', help: 'numer wersji (domyślnie najnowsza)', required: false, kind: 'word' }
		],
		options: [
			{ name: 'host', value: 'alias[,alias]', help: 'serwery docelowe (aliasy)', required: true },
			{
				name: 'input',
				value: 'nazwa=wartość',
				help: 'wartość wejścia; listy po przecinku',
				repeatable: true
			},
			{ name: 'ttl', value: 'sekundy', help: 'czas ważności planu, 60-86400 (domyślnie 900)' }
		],
		permission: 'run.plan',
		needsSession: true,
		async run(a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const slug = a.zadanie as string;
			if (!SLUG_RE.test(slug))
				return bad(
					'Identyfikator zadania: małe litery ASCII, cyfry, myślnik lub podkreślenie, zaczyna się od litery (maks. 63 znaki).'
				);
			let wanted: number | null = null;
			if (a.wersja !== undefined) {
				wanted = parseVersion(a.wersja);
				if (wanted === null) return bad('Wersja: liczba całkowita od 1 do 2147483647.');
			}
			const aliases = parseHostAliases(a.host as string);
			if (!aliases.ok) return bad(aliases.message);
			const ttl = parseTtl(a.ttl);
			if (!ttl.ok) return bad(ttl.message);
			const t = await getTaskView(ctx, slug);
			if (!t.ok) return failure('plan', t);
			const n = wanted ?? t.data.versions.reduce((m, v) => Math.max(m, v.version), 0);
			if (n === 0) return failure('plan', { ok: false, kind: 'unreachable' });
			const v = await getTaskVersionView(ctx, slug, n);
			if (!v.ok) return failure('plan', v);
			const def = v.data.definition;
			if (!def.availability.runnable || v.data.retired) {
				return {
					ok: false,
					lines: [
						{
							text: `Zadanie ${slug} w wersji ${n} nie jest dostępne do planowania (${v.data.retired ? 'wycofane' : availabilityLabel(def.availability)}).`,
							tone: 'warn'
						},
						{ text: 'Nic nie zostało utworzone.', tone: 'muted' }
					],
					summary: 'Zadanie niedostępne do planowania.'
				};
			}
			const inputs = parseInputs(def.inputs, a.input);
			if (!inputs.ok) return bad(inputs.message);
			const ids: string[] = [];
			const names = new Map<string, string>();
			for (const alias of aliases.value) {
				// The API has no exact lookup: the prefix query lists candidates in alias order, so page until the alias is
				// equal (case-insensitively) or the list is exhausted. A near match is never taken.
				const found = await findHostByAlias(ctx, alias);
				if (!found.ok) return failure('plan', found);
				const h = found.data;
				if (!h)
					return bad(
						`Nie znaleziono serwera „${alias}” (nie istnieje albo nie masz do niego dostępu).`,
						'Nie znaleziono serwera.'
					);
				ids.push(h.id);
				names.set(h.id, h.alias);
			}
			const r = await postPlan(ctx, {
				task_slug: slug,
				task_version: n,
				inputs: inputs.value,
				targets: { host_ids: ids },
				...(ttl.value === undefined ? {} : { ttl_seconds: ttl.value })
			});
			if (!r.ok) return refusal('plan', r);
			const p = r.data;
			return ok(
				[
					kv('Plan:', p.id),
					kv('Zadanie:', `${p.task.id}, wersja ${p.task.version}`),
					kv('Suma kontrolna:', p.digest),
					kv('Wygasa:', p.expiresAt),
					kv(
						'Serwery:',
						p.targets.map((x) => names.get(x.hostId) ?? x.hostId.slice(0, 8)).join(', ')
					),
					{ text: '' },
					{
						text: `Plan jest tylko zamrożonym zamiarem; nic nie zostało uruchomione. Aby uruchomić: run ${p.id}`,
						tone: 'muted'
					}
				],
				`Plan utworzony, ${p.targets.length} serwerów, nic nie uruchomiono.`
			);
		}
	},
	{
		path: ['plans'],
		summary:
			'Twoje plany: identyfikator, zadanie, stan i wygaśnięcie (GET /api/v1/plans). Tylko odczyt.',
		args: [],
		permission: 'host.read',
		needsSession: true,
		async run(_a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const r = await getPlanPage(ctx, ROWS);
			if (!r.ok) return failure('plans', r);
			if (r.data.items.length === 0)
				return ok([{ text: 'Nie masz planów.', tone: 'muted' }], 'Brak planów.');
			const lines = table(
				['PLAN', 'ZADANIE', 'STAN', 'WYGASA', 'SERWERY'],
				r.data.items.map((p) => [
					p.id,
					`${p.task.id}@${p.task.version}`,
					PLAN_STATUS_LABEL[p.status],
					p.expiresAt,
					String(p.targets.length)
				])
			);
			if (r.data.nextCursor !== undefined)
				lines.push({ text: `Lista skrócona do ${ROWS} pozycji.`, tone: 'warn' });
			return ok(lines, `Plany: ${r.data.items.length}.`);
		}
	},
	{
		path: ['run'],
		summary:
			'Kolejkuje uruchomienie gotowego planu po potwierdzeniu (POST /api/v1/plans/{id}/runs). Plan można uruchomić tylko raz; ponowienie polecenia nie utworzy drugiego uruchomienia.',
		args: [{ name: 'plan', help: 'identyfikator planu (UUID)', required: true, kind: 'id' }],
		permission: 'run.plan',
		needsSession: true,
		async run(a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const id = (a.plan as string).toLowerCase();
			if (!UUID.test(id)) return BAD_ID;
			const p = await getPlanView(ctx, id);
			if (!p.ok) return failure('run', p);
			if (p.data.status !== 'ready') {
				return {
					ok: false,
					lines: [
						{
							text: `Plan jest w stanie „${PLAN_STATUS_LABEL[p.data.status]}” i nie można go uruchomić.`,
							tone: 'warn'
						},
						{ text: 'Nic nie zostało uruchomione.', tone: 'muted' }
					],
					summary: 'Plan nie jest gotowy.'
				};
			}
			const names = new Map<string, string>();
			for (const t of p.data.targets) await hostName(ctx, names, t.hostId);
			const lines: OutLine[] = [
				kv('Plan:', p.data.id),
				kv('Zadanie:', `${p.data.task.id}, wersja ${p.data.task.version}`),
				kv('Suma kontrolna:', p.data.digest),
				kv('Wygasa:', p.data.expiresAt),
				kv(
					'Serwery:',
					[...p.data.targets.map((t) => names.get(t.hostId) ?? t.hostId.slice(0, 8))].join(', ')
				)
			];
			ctx.print?.(lines);
			const q = `Uruchomić ten plan na ${p.data.targets.length} ${p.data.targets.length === 1 ? 'serwerze' : 'serwerach'}? Wpisz „tak”, aby potwierdzić.`;
			if (!(await ctx.confirm(q)))
				return ok([{ text: 'Anulowano. Nic nie zostało uruchomione.' }], 'Uruchomienie anulowane.');
			const r = await postRun(ctx, id, runKey(id));
			if (!r.ok) return refusal('run', r);
			return ok(
				[
					kv('Uruchomienie:', r.data.id),
					kv('Stan:', RUN_STATE_LABEL[r.data.state]),
					{ text: 'Uruchomienie jest w kolejce; nic jeszcze nie zostało wykonane.', tone: 'muted' },
					{ text: `Podgląd: run-status ${r.data.id}  lub  run-watch ${r.data.id}`, tone: 'muted' }
				],
				'Uruchomienie w kolejce.'
			);
		}
	},
	{
		path: ['runs'],
		summary:
			'Twoje uruchomienia, od najnowszego; opcjonalnie tylko w danym stanie (GET /api/v1/runs). Tylko odczyt.',
		args: [
			{ name: 'stan', help: RUN_STATES.join(' | '), required: false, kind: { oneOf: RUN_STATES } }
		],
		permission: 'host.read',
		needsSession: true,
		async run(a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const r = await getRunPage(ctx, a.stan ?? '', ROWS);
			if (!r.ok) return failure('runs', r);
			if (r.data.items.length === 0)
				return ok(
					[
						{
							text: a.stan ? 'Brak uruchomień w tym stanie.' : 'Nie masz uruchomień.',
							tone: 'muted'
						}
					],
					'Brak uruchomień.'
				);
			const lines = table(
				['URUCHOMIENIE', 'STAN', 'UTWORZONE', 'ZAKOŃCZONE'],
				r.data.items.map((x) => [x.id, RUN_STATE_LABEL[x.state], x.createdAt, x.finishedAt ?? '-'])
			);
			if (r.data.nextCursor !== undefined)
				lines.push({ text: `Lista skrócona do ${ROWS} pozycji; użyj filtra stanu.`, tone: 'warn' });
			return ok(lines, `Uruchomienia: ${r.data.items.length}.`);
		}
	},
	{
		path: ['run-status'],
		summary:
			'Jednorazowy stan uruchomienia: serwery i kroki (GET /api/v1/runs/{id}). Tylko odczyt.',
		args: [{ name: 'id', help: 'identyfikator uruchomienia (UUID)', required: true, kind: 'id' }],
		permission: 'host.read',
		needsSession: true,
		async run(a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const id = (a.id as string).toLowerCase();
			if (!UUID.test(id)) return BAD_ID;
			const r = await getRunView(ctx, id);
			if (!r.ok) return failure('run-status', r);
			const names = new Map<string, string>();
			for (const h of r.data.hostRuns ?? []) await hostName(ctx, names, h.hostId);
			return ok(runLines(r.data, names), `Uruchomienie: ${RUN_STATE_LABEL[r.data.state]}.`);
		}
	},
	{
		path: ['run-cancel'],
		summary:
			'Zleca anulowanie uruchomienia po potwierdzeniu (POST /api/v1/runs/{id}/cancel). To prośba: serwery w kolejce kończą od razu, polecenia, które agent już ma, kończą się jego wynikiem.',
		args: [{ name: 'id', help: 'identyfikator uruchomienia (UUID)', required: true, kind: 'id' }],
		permission: 'run.cancel.own',
		needsSession: true,
		async run(a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const id = (a.id as string).toLowerCase();
			if (!UUID.test(id)) return BAD_ID;
			const cur = await getRunView(ctx, id);
			if (!cur.ok) return failure('run-cancel', cur);
			if (!canRequestCancel(cur.data)) {
				return ok(
					[
						{
							text:
								cur.data.cancelRequestedAt && !isTerminalRun(cur.data.state)
									? 'Anulowanie jest już zażądane.'
									: `Uruchomienie jest w stanie „${RUN_STATE_LABEL[cur.data.state]}”; nie ma czego anulować.`
						}
					],
					'Nie ma czego anulować.'
				);
			}
			if (
				!(await ctx.confirm(
					`Anulować to uruchomienie (${RUN_STATE_LABEL[cur.data.state]})? Wpisz „tak”, aby potwierdzić.`
				))
			) {
				return ok(
					[{ text: 'Anulowano polecenie. Uruchomienie trwa dalej.' }],
					'Anulowanie nie zostało zlecone.'
				);
			}
			const r = await postRunCancel(ctx, id);
			if (!r.ok) return refusal('run-cancel', r);
			if (!r.data.cancelRequestedAt) {
				// The server recorded no request (the run finished in the meantime): never claim one.
				return {
					ok: false,
					lines: [
						{
							text: 'Nic do anulowania: uruchomienie zakończyło się, zanim prośba dotarła.',
							tone: 'warn'
						}
					],
					summary: 'Nic do anulowania.'
				};
			}
			return ok(
				[
					{ text: 'Anulowanie zlecone.' },
					{
						text: 'To prośba, nie koniec. Stan zobaczysz poleceniem run-status lub run-watch.',
						tone: 'muted'
					}
				],
				'Anulowanie zlecone.'
			);
		}
	},
	{
		path: ['run-watch'],
		summary:
			'Śledzi uruchomienie na żywo (GET /api/v1/runs/{id}/events). Ctrl+C kończy ŚLEDZENIE; nie anuluje uruchomienia.',
		args: [{ name: 'id', help: 'identyfikator uruchomienia (UUID)', required: true, kind: 'id' }],
		permission: 'host.read',
		needsSession: true,
		async run(a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const id = (a.id as string).toLowerCase();
			if (!UUID.test(id)) return BAD_ID;
			const first = await getRunView(ctx, id);
			if (!first.ok) return failure('run-watch', first);
			const names = new Map<string, string>();
			for (const h of first.data.hostRuns ?? []) await hostName(ctx, names, h.hostId);
			ctx.print?.([
				...runLines(first.data, names),
				{ text: '' },
				{ text: 'Śledzę zmiany. Ctrl+C kończy śledzenie; uruchomienie trwa dalej.', tone: 'muted' }
			]);
			let last = first.data;
			let fails = 0;
			while (!ctx.signal.aborted) {
				const end = await readRunStream(
					ctx.host,
					id,
					(e) => {
						if (e.type === 'snapshot') fails = 0;
						const l = eventLine(e, names);
						if (l) ctx.print?.([l]);
						if (e.type === 'run.status') last = { ...last, state: e.state as Run['state'] };
					},
					ctx.signal
				);
				if (end.kind === 'aborted' || ctx.signal.aborted) {
					return ok(
						[
							{
								text: 'Przerwano śledzenie. Uruchomienie trwa dalej (to nie jest anulowanie).',
								tone: 'warn'
							}
						],
						'Śledzenie przerwane; uruchomienie trwa.'
					);
				}
				if (
					end.kind === 'ended' ||
					(end.kind === 'closed' && STOP_WATCHING.has(end.reason)) ||
					(end.kind === 'http' && end.status !== 429 && end.status < 500)
				)
					break;
				if (end.kind === 'closed' && end.reason === 'lifetime') {
					// The connection reached its maximum age: a plain reconnect, not a failure.
					fails = 0;
					continue;
				}
				// shutdown, unavailable (and anything unknown), 429, 5xx, a dropped line: back off, bounded.
				if (++fails > 5)
					return {
						ok: false,
						lines: [{ text: 'Podgląd na żywo jest niedostępny. Użyj run-status.', tone: 'error' }],
						summary: 'Podgląd na żywo niedostępny.'
					};
				await sleep(Math.min(8000, 1000 * 2 ** fails), ctx.signal);
			}
			if (ctx.signal.aborted)
				return ok(
					[
						{
							text: 'Przerwano śledzenie. Uruchomienie trwa dalej (to nie jest anulowanie).',
							tone: 'warn'
						}
					],
					'Śledzenie przerwane; uruchomienie trwa.'
				);
			// The final word is the API's, not the stream's.
			const done = await getRunView(ctx, id);
			if (!done.ok) return failure('run-watch', done);
			last = done.data;
			return ok(
				[
					{
						text: `Koniec śledzenia. Stan: ${RUN_STATE_LABEL[last.state]}${isTerminalRun(last.state) ? '' : ' (uruchomienie jeszcze trwa)'}.`
					}
				],
				`Uruchomienie: ${RUN_STATE_LABEL[last.state]}.`
			);
		}
	}
];
