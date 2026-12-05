// The skr command set. Every command is a compiled-in definition that calls an existing API
// endpoint (or does something purely local: help, clear, history, go, logout). There is no
// command that runs a program, reads a file or reaches another origin. Mutations: logout, and
// plan/run (runCommands.ts; run asks for a confirmation). Mutations that need re-authentication are not offered.
import {
	failure,
	getAuditPage,
	getGroup,
	getGroupPage,
	getHostPage,
	getHostView,
	getReady,
	getSessionView,
	getSettingsView,
	getStatusView,
	getTaskPage,
	getTaskVersionView,
	getTaskView,
	getTokens,
	getUserPage,
	table
} from './api';
import type { SkrContext } from './context';
import {
	Registry,
	UUID,
	usageLine,
	type CommandOutput,
	type CommandSpec,
	type OutLine
} from './registry';
import type { Host } from '../api/hosts';
import { actionLabel } from '../audit/model';
import { ALIAS_RE, ENV_LABEL, REASON_LABEL, STATE_LABEL } from '../hosts/model';
import {
	checkQuery,
	parseVersion,
	RISK_EXPLAIN,
	SLUG_RE,
	SOURCE_LABEL,
	availabilityLabel,
	stepLabel,
	whenSummary
} from '../tasks/model';
import { sanitizeLine } from './text';
import { RUN_SPECS } from './runCommands';
import { ENROLL_SPECS } from './enrollCommands';
import { RESOURCE_SPECS } from './resourceCommands';
import { LIFECYCLE_SPECS } from './lifecycleCommands';

export const PLACES = {
	pulpit: '/',
	serwery: '/servers',
	zadania: '/tasks',
	uruchomienia: '/runs',
	ustawienia: '/settings'
};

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

const HOST_ROWS = 50;
const AUDIT_ROWS = 20;
const AUDIT_PREFIX = /^[a-z_]{1,32}(\.[a-z_]{0,32})?$/;
const BAD_ALIAS: CommandOutput = {
	ok: false,
	lines: [
		{
			text: 'Alias: litery ASCII, cyfry, kropka i myślnik (maks. 63 znaki), zaczyna się od litery lub cyfry.',
			tone: 'error'
		}
	],
	summary: 'Nieprawidłowy alias.'
};

const TASK_ROWS = 50;
const BAD_SLUG: CommandOutput = {
	ok: false,
	lines: [
		{
			text: 'Identyfikator zadania: małe litery ASCII, cyfry, myślnik lub podkreślenie, zaczyna się od litery (maks. 63 znaki).',
			tone: 'error'
		}
	],
	summary: 'Nieprawidłowy identyfikator zadania.'
};

const ok = (lines: OutLine[], summary: string): CommandOutput => ({ ok: true, lines, summary });
// At least two spaces between label and value, however long the label is.
const kv = (k: string, v: string): OutLine => ({
	text: `${k.padEnd(Math.max(24, k.length + 2))}${sanitizeLine(v, 300)}`
});

// Same wording as the status panel in the GUI (StatusPanel.svelte), never the raw enum.
const DB_STATUS_PL: Record<string, string> = {
	ready: 'gotowa',
	not_configured: 'nieskonfigurowana',
	unavailable: 'niedostępna',
	schema_outdated: 'schemat starszy, niż wymaga hub',
	schema_ahead: 'schemat nowszy, niż zna hub'
};

function timestamp(s: string | undefined): string {
	return s === undefined ? '-' : s;
}

const specs: CommandSpec<SkrContext>[] = [
	{
		path: ['help'],
		summary: 'Pokazuje dostępne polecenia albo opis jednego z nich.',
		args: [
			{ name: 'polecenie', help: 'nazwa polecenia', required: false, kind: 'word' },
			{ name: 'podpolecenie', help: 'drugie słowo polecenia', required: false, kind: 'word' }
		],
		needsSession: false,
		async run(a, ctx) {
			return helpFor(
				[a.polecenie, a.podpolecenie].filter((x): x is string => x !== undefined),
				ctx
			);
		}
	},
	{
		path: ['clear'],
		summary: 'Czyści ekran terminala (jak Ctrl+L). Nie wysyła żądań.',
		args: [],
		needsSession: false,
		async run() {
			return { ok: true, lines: [], summary: 'Ekran wyczyszczony.', clear: true };
		}
	},
	{
		path: ['history'],
		summary:
			'Pokazuje historię poleceń tego użytkownika (z tej karty przeglądarki); "history clear" ją usuwa.',
		args: [
			{
				name: 'akcja',
				help: 'clear usuwa historię (pamięć i sessionStorage)',
				required: false,
				kind: { oneOf: ['clear'] }
			}
		],
		needsSession: false,
		async run(a, ctx) {
			if (a.akcja === 'clear') {
				ctx.history.clear();
				return ok([{ text: 'Historia usunięta.' }], 'Historia usunięta.');
			}
			const e = ctx.history.entries;
			if (e.length === 0) {
				return ok([{ text: 'Historia jest pusta.', tone: 'muted' }], 'Historia jest pusta.');
			}
			return ok(
				e.map((l, i) => ({ text: `${String(i + 1).padStart(4)}  ${sanitizeLine(l)}` })),
				`Historia: ${e.length} poleceń.`
			);
		}
	},
	{
		path: ['whoami'],
		summary: 'Pokazuje zalogowanego użytkownika, jego role i uprawnienia (z sesji serwera).',
		args: [],
		needsSession: true,
		async run(_a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const r = await getSessionView(ctx);
			if (!r.ok) return failure('whoami', r);
			const s = r.data;
			const lines: OutLine[] = [
				kv('Użytkownik:', s.username),
				kv('Uprawnienia globalne:', s.global.length ? s.global.join(', ') : '(brak)')
			];
			if (s.groups.length === 0) lines.push(kv('Uprawnienia w grupach:', '(brak)'));
			for (const g of s.groups) {
				lines.push(kv(`  grupa ${g.groupId.slice(0, 8)}…`, g.permissions.join(', ') || '(brak)'));
			}
			if (s.grants.length === 0) lines.push(kv('Role:', '(brak)'));
			for (const g of s.grants) lines.push(kv('Rola:', `${g.role} (${g.effect}, ${g.scope})`));
			if (s.mustChangePassword) {
				lines.push({ text: 'Wymagana zmiana hasła: otwórz Konto w aplikacji.', tone: 'warn' });
			}
			lines.push({
				text: 'Uprawnienia policzył serwer; ten sam silnik egzekwuje GUI i skr.',
				tone: 'muted'
			});
			return ok(
				lines,
				`Zalogowano jako ${sanitizeLine(s.username, 60)}; uprawnień globalnych: ${s.global.length}.`
			);
		}
	},
	{
		path: ['status'],
		summary:
			'Stan instancji: gotowość huba i, po zalogowaniu, szczegóły (GET /readyz, GET /api/v1/status).',
		args: [],
		needsSession: false,
		async run(_a, ctx) {
			const lines: OutLine[] = [];
			let good = true;
			const ready = await getReady(ctx);
			if (ready.ok) {
				lines.push(kv('Gotowość:', `gotowy, schemat bazy ${ready.data.schema_version}`));
			} else if (ready.kind === 'api') {
				good = false;
				lines.push({
					text: `Gotowość: niegotowy (${sanitizeLine(ready.code, 60)}, status ${ready.status})`,
					tone: 'warn'
				});
			} else if (ready.kind === 'aborted') {
				return failure('status', ready);
			} else {
				return failure('status', ready);
			}
			if (ctx.host.mode !== 'signed_in') {
				lines.push({ text: 'Szczegóły huba wymagają zalogowania.', tone: 'muted' });
				return {
					ok: good,
					lines,
					summary: good ? 'Hub gotowy; szczegóły wymagają zalogowania.' : 'Hub niegotowy.'
				};
			}
			const st = await getStatusView(ctx);
			if (!st.ok) {
				return {
					...failure('Szczegóły huba', st),
					lines: [...lines, ...failure('Szczegóły huba', st).lines]
				};
			}
			const d = st.data;
			lines.push(
				kv(
					'Wersja huba:',
					`${d.hub.version}${d.hub.commit ? ` (${d.hub.commit.slice(0, 12)})` : ''}`
				),
				kv(
					'Baza danych:',
					`${DB_STATUS_PL[d.database.status] ?? 'nieznany'}${d.database.schema_version !== undefined ? `, schemat ${d.database.schema_version}` : ''}`
				),
				kv('Logowanie lokalne:', d.auth.configured ? 'skonfigurowane' : 'nieskonfigurowane'),
				kv('Czas serwera:', d.time)
			);
			return {
				ok: good,
				lines,
				summary: good ? `Hub gotowy, wersja ${sanitizeLine(d.hub.version, 40)}.` : 'Hub niegotowy.'
			};
		}
	},
	{
		path: ['settings', 'show'],
		summary: 'Pokazuje ustawienia instancji (GET /api/v1/settings). Edycja jest w GUI.',
		args: [],
		permission: 'host.read',
		needsSession: true,
		async run(_a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const r = await getSettingsView(ctx);
			if (!r.ok) return failure('settings show', r);
			const s = r.data;
			return ok(
				[
					kv('Nazwa instancji:', s.instance_name),
					kv('Strefa czasowa:', s.timezone),
					kv('Adres publiczny:', s.public_url === '' ? '(nie ustawiono)' : s.public_url),
					kv('Rewizja:', String(s.revision)),
					kv('Zmieniono:', s.updated_at)
				],
				`Ustawienia: ${sanitizeLine(s.instance_name, 60)}, rewizja ${s.revision}.`
			);
		}
	},
	{
		path: ['groups', 'list'],
		summary: 'Lista grup hostów widocznych dla Ciebie (GET /api/v1/groups).',
		args: [],
		needsSession: true,
		async run(_a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const r = await getGroupPage(ctx);
			if (!r.ok) return failure('groups list', r);
			const items = r.data.items;
			if (items.length === 0) {
				return ok([{ text: 'Brak grup widocznych dla tego konta.', tone: 'muted' }], 'Brak grup.');
			}
			const lines = table(
				['ID', 'NAZWA', 'REWIZJA'],
				items.map((g) => [g.id, g.name, String(g.revision)])
			);
			if (r.data.next_cursor !== undefined) {
				lines.push({ text: 'Lista skrócona do 200 pozycji; są kolejne strony.', tone: 'warn' });
			}
			return ok(lines, `Grupy: ${items.length}.`);
		}
	},
	{
		path: ['groups', 'show'],
		summary: 'Szczegóły jednej grupy (GET /api/v1/groups/{id}).',
		args: [
			{
				name: 'id',
				help: 'identyfikator UUID grupy (Tab podpowiada)',
				required: true,
				kind: 'id',
				complete: 'groupId'
			}
		],
		needsSession: true,
		async run(a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const r = await getGroup(ctx, a.id as string);
			if (!r.ok) return failure('groups show', r);
			const g = r.data;
			return ok(
				[
					kv('ID:', g.id),
					kv('Nazwa:', g.name),
					kv('Rewizja:', String(g.revision)),
					kv('Utworzono:', g.created_at)
				],
				`Grupa ${sanitizeLine(g.name, 60)}, rewizja ${g.revision}.`
			);
		}
	},
	{
		path: ['hosts'],
		summary:
			'Lista serwerów widocznych dla Ciebie, opcjonalnie od początku aliasu (GET /api/v1/hosts). Tylko odczyt; zmiany są w GUI.',
		args: [
			{
				name: 'filtr',
				help: 'początek aliasu: litery, cyfry, kropka, myślnik',
				required: false,
				kind: 'word'
			}
		],
		permission: 'host.read',
		needsSession: true,
		async run(a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const q = (a.filtr ?? '').toLowerCase();
			if (q !== '' && !ALIAS_RE.test(q)) return BAD_ALIAS;
			const r = await getHostPage(ctx, q, HOST_ROWS);
			if (!r.ok) return failure('hosts', r);
			const live = r.data.items.filter((h) => h.state !== 'retired');
			const hidden = r.data.items.length - live.length;
			if (live.length === 0) {
				const lines: OutLine[] = [
					{
						text:
							q === ''
								? 'Brak serwerów widocznych dla tego konta.'
								: 'Brak serwerów o takim początku aliasu.',
						tone: 'muted'
					}
				];
				if (hidden > 0) lines.push({ text: `Ukryto wycofane: ${hidden}.`, tone: 'muted' });
				return ok(lines, 'Brak serwerów.');
			}
			const lines = table(
				['ALIAS', 'ŚRODOWISKO', 'STAN', 'GRUPY', 'TAGI'],
				live.map((h) => [
					h.alias,
					ENV_LABEL[h.env],
					STATE_LABEL[h.state],
					h.groups.map((g) => g.name).join(',') || '-',
					h.tags.join(',') || '-'
				])
			);
			if (hidden > 0) lines.push({ text: `Ukryto wycofane: ${hidden}.`, tone: 'muted' });
			if (r.data.nextCursor !== undefined) {
				lines.push({
					text: `Lista skrócona do ${HOST_ROWS} pozycji; zawęź filtr albo użyj widoku Serwery.`,
					tone: 'warn'
				});
			}
			return ok(lines, `Serwery: ${live.length}.`);
		}
	},
	{
		path: ['audit'],
		summary:
			'Ostatnie zdarzenia audytu, opcjonalnie od początku nazwy zdarzenia, np. host. albo auth.login (GET /api/v1/audit). Tylko dla administratora, tylko odczyt, najwyżej 20 wierszy.',
		args: [
			{
				name: 'filtr',
				help: 'początek nazwy zdarzenia: małe litery, kropka, podkreślenie',
				required: false,
				kind: 'word'
			}
		],
		permission: 'rbac.manage',
		needsSession: true,
		async run(a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const q = (a.filtr ?? '').toLowerCase();
			if (q !== '' && !AUDIT_PREFIX.test(q)) {
				return {
					ok: false,
					lines: [
						{
							text: 'Filtr: początek nazwy zdarzenia, małe litery ASCII, kropka lub podkreślenie (np. host. albo auth.login).',
							tone: 'error'
						}
					],
					summary: 'Nieprawidłowy filtr audytu.'
				};
			}
			const r = await getAuditPage(ctx, q, AUDIT_ROWS);
			if (!r.ok) return failure('audit', r);
			if (r.data.items.length === 0) {
				return ok(
					[{ text: 'Brak zdarzeń audytu pasujących do filtra.', tone: 'muted' }],
					'Brak zdarzeń.'
				);
			}
			const lines = table(
				['CZAS (UTC)', 'ZDARZENIE', 'WYNIK', 'UŻYTKOWNIK', 'KOD'],
				r.data.items.map((e) => [
					e.occurredAt.replace('T', ' ').replace(/(\.\d+)?Z$/, ''),
					`${e.action} (${actionLabel(e.action)})`,
					e.result === 'success' ? 'ok' : 'odmowa',
					e.actor?.username ?? '-',
					e.code
				])
			);
			if (r.data.nextCursor !== undefined) {
				lines.push({
					text: `Lista skrócona do ${AUDIT_ROWS} zdarzeń; użyj widoku Audyt, żeby przejrzeć starsze.`,
					tone: 'warn'
				});
			}
			return ok(lines, `Zdarzenia audytu: ${r.data.items.length}.`);
		}
	},
	{
		path: ['host'],
		summary:
			'Karta jednego serwera po aliasie albo UUID (GET /api/v1/hosts). Tylko odczyt; zmiany są w GUI.',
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
			const key = a.alias as string;
			const byId = UUID.test(key);
			if (!byId && !ALIAS_RE.test(key.toLowerCase())) return BAD_ALIAS;
			let host: Host;
			if (byId) {
				const r = await getHostView(ctx, key);
				if (!r.ok) return failure('host', r);
				host = r.data;
			} else {
				// An exact alias sorts first among the aliases that start with it, so page one holds it.
				const r = await getHostPage(ctx, key.toLowerCase(), HOST_ROWS);
				if (!r.ok) return failure('host', r);
				const found = r.data.items.find((h) => h.alias.toLowerCase() === key.toLowerCase());
				if (!found) {
					return {
						ok: false,
						lines: [
							{
								text: 'host: nie znaleziono serwera o takim aliasie (albo nie masz do niego dostępu).',
								tone: 'error'
							}
						],
						summary: 'host: nie znaleziono.'
					};
				}
				host = found;
			}
			const lines: OutLine[] = [
				kv('Alias:', host.alias),
				kv('ID:', host.id),
				kv('Opis:', host.description === '' ? '(brak opisu)' : host.description),
				kv('Środowisko:', ENV_LABEL[host.env]),
				kv(
					'Stan:',
					STATE_LABEL[host.state] +
						(host.stateReason ? ` (powód: ${REASON_LABEL[host.stateReason]})` : '')
				),
				kv('Agent:', 'niezarejestrowany (brak zarejestrowanego agenta)'),
				kv('Grupy:', host.groups.map((g) => g.name).join(', ') || '(brak)'),
				kv('Tagi:', host.tags.join(', ') || '(brak)'),
				kv('Dodano:', host.createdAt),
				kv('Zmieniono:', host.updatedAt)
			];
			if (host.retiredAt) lines.push(kv('Wycofano:', host.retiredAt));
			return ok(lines, `Serwer ${sanitizeLine(host.alias, 63)}, ${STATE_LABEL[host.state]}.`);
		}
	},
	{
		path: ['tasks'],
		summary:
			'Katalog zadań: identyfikator, źródło, wersja, ryzyko i dostępność; opcjonalnie fragment identyfikatora lub nazwy (GET /api/v1/tasks). Tylko odczyt; nic nie jest uruchamiane.',
		args: [
			{
				name: 'filtr',
				help: 'fragment identyfikatora lub nazwy (do 64 znaków)',
				required: false,
				kind: 'word'
			}
		],
		permission: 'host.read',
		needsSession: true,
		async run(a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const c = checkQuery(a.filtr ?? '');
			if (!c.ok) {
				return {
					ok: false,
					lines: [{ text: c.message, tone: 'error' }],
					summary: 'Nieprawidłowy filtr.'
				};
			}
			const r = await getTaskPage(ctx, c.value, TASK_ROWS);
			if (!r.ok) return failure('tasks', r);
			if (r.data.items.length === 0) {
				return ok(
					[
						{
							text:
								c.value === '' ? 'Katalog zadań jest pusty.' : 'Brak zadań pasujących do filtra.',
							tone: 'muted'
						}
					],
					'Brak zadań.'
				);
			}
			const lines = table(
				['ID', 'ŹRÓDŁO', 'WERSJA', 'RYZYKO', 'DOSTĘPNOŚĆ'],
				r.data.items.map((t) => [
					t.slug,
					SOURCE_LABEL[t.source],
					String(t.latestVersion),
					t.risk,
					availabilityLabel(t.availability)
				])
			);
			if (r.data.nextCursor !== undefined) {
				lines.push({
					text: `Lista skrócona do ${TASK_ROWS} pozycji; zawęź filtr albo użyj widoku Zadania.`,
					tone: 'warn'
				});
			}
			return ok(lines, `Zadania: ${r.data.items.length}.`);
		}
	},
	{
		path: ['task'],
		summary:
			'Karta zadania po identyfikatorze, opcjonalnie z numerem wersji (domyślnie najnowsza): ryzyko, dostępność, wejścia i kroki (GET /api/v1/tasks). Tylko odczyt.',
		args: [
			{ name: 'id', help: 'identyfikator zadania (slug)', required: true, kind: 'word' },
			{ name: 'wersja', help: 'numer wersji (liczba całkowita ≥ 1)', required: false, kind: 'word' }
		],
		permission: 'host.read',
		needsSession: true,
		async run(a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const slug = a.id as string;
			if (!SLUG_RE.test(slug)) return BAD_SLUG;
			let wanted: number | null = null;
			if (a.wersja !== undefined) {
				wanted = parseVersion(a.wersja);
				if (wanted === null) {
					return {
						ok: false,
						lines: [{ text: 'Wersja: liczba całkowita od 1 do 2147483647.', tone: 'error' }],
						summary: 'Nieprawidłowa wersja.'
					};
				}
			}
			const t = await getTaskView(ctx, slug);
			if (!t.ok) return failure('task', t);
			const newest = t.data.versions.reduce((m, v) => Math.max(m, v.version), 0);
			const n = wanted ?? newest;
			if (n === 0) return failure('task', { ok: false, kind: 'unreachable' });
			const v = await getTaskVersionView(ctx, slug, n);
			if (!v.ok) return failure('task', v);
			const d = v.data.definition;
			const lines: OutLine[] = [
				kv('Identyfikator:', d.id),
				kv('Nazwa:', d.name),
				kv('Źródło:', SOURCE_LABEL[v.data.source] + (v.data.retired ? ' (wycofane)' : '')),
				kv('Wersja:', `${d.version} (opublikowano ${v.data.publishedAt})`),
				kv('Wersje:', t.data.versions.map((x) => x.version).join(', ')),
				kv('Ryzyko:', `${d.risk} - ${RISK_EXPLAIN[d.risk]}`),
				kv('Dostępność:', availabilityLabel(d.availability)),
				kv('Możliwości:', d.capabilities.join(', ') || '(brak)'),
				kv('Skrót:', d.digest)
			];
			if (!d.availability.runnable) {
				lines.push(
					{
						text: 'To zadanie nie jest dostępne do uruchomienia (brak adaptera).',
						tone: 'warn'
					},
					{ text: 'Nic nie zostało uruchomione.', tone: 'warn' }
				);
			}
			lines.push({ text: '' }, { text: 'Wejścia:', tone: 'head' });
			if (d.inputs.length === 0) lines.push({ text: '  (brak)', tone: 'muted' });
			else {
				lines.push(
					...table(
						['NAZWA', 'TYP', 'WYMAGANE', 'DOMYŚLNA'],
						d.inputs.map((i) => [
							i.name,
							i.type,
							i.required ? 'tak' : 'nie',
							i.default === undefined
								? '-'
								: Array.isArray(i.default)
									? i.default.join(',')
									: String(i.default)
						])
					)
				);
			}
			lines.push({ text: '' }, { text: 'Kroki:', tone: 'head' });
			lines.push(
				...table(
					['KROK', 'AKCJA@WERSJA', 'WARUNEK'],
					d.steps.map((s) => [s.id, stepLabel(s), whenSummary(d.document, s.id)])
				)
			);
			return ok(lines, `Zadanie ${sanitizeLine(d.id, 63)}, wersja ${d.version}, ryzyko ${d.risk}.`);
		}
	},
	{
		path: ['users', 'list'],
		summary: 'Lista użytkowników (tylko administrator; GET /api/v1/users).',
		args: [],
		permission: 'rbac.manage',
		needsSession: true,
		async run(_a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const r = await getUserPage(ctx);
			if (!r.ok) return failure('users list', r);
			const items = r.data.items;
			const lines = table(
				['UŻYTKOWNIK', 'STATUS', 'REWIZJA', 'UTWORZONO'],
				items.map((u) => [
					u.username,
					u.disabled ? 'wyłączony' : 'aktywny',
					String(u.revision),
					u.created_at
				])
			);
			if (r.data.next_cursor !== undefined) {
				lines.push({ text: 'Lista skrócona do 200 pozycji; są kolejne strony.', tone: 'warn' });
			}
			return ok(lines, `Użytkownicy: ${items.length}.`);
		}
	},
	{
		path: ['tokens', 'list'],
		summary:
			'Twoje tokeny API: nazwa, uprawnienia, ważność (GET /api/v1/tokens). Wartości tokenów nie są pokazywane.',
		args: [],
		needsSession: true,
		async run(_a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const r = await getTokens(ctx);
			if (!r.ok) return failure('tokens list', r);
			const now = Date.now();
			const items = r.data.items;
			if (items.length === 0) {
				return ok([{ text: 'Nie masz tokenów.', tone: 'muted' }], 'Brak tokenów.');
			}
			const state = (t: (typeof items)[number]): string =>
				t.revoked_at !== undefined
					? 'unieważniony'
					: Date.parse(t.expires_at) <= now
						? 'wygasły'
						: 'aktywny';
			return ok(
				table(
					['NAZWA', 'STATUS', 'WYGASA', 'OSTATNIE UŻYCIE', 'UPRAWNIENIA'],
					items.map((t) => [
						t.name,
						state(t),
						t.expires_at,
						timestamp(t.last_used_at),
						t.permissions.join(',')
					])
				),
				`Tokeny: ${items.length}.`
			);
		}
	},
	{
		path: ['edit'],
		summary:
			'Otwiera edytor wielowierszowy (CodeMirror) na lokalnym szkicu tej karty. Ctrl+S zapisuje szkic; nic nie jest wysyłane na serwer.',
		args: [],
		needsSession: false,
		async run(_a, ctx) {
			if (!ctx.edit) {
				return {
					ok: false,
					lines: [{ text: 'Edytor nie jest dostępny w tym oknie.', tone: 'warn' }],
					summary: 'Edytor niedostępny.'
				};
			}
			const r = await ctx.edit(ctx.draft.text);
			ctx.draft.text = r.text;
			return ok(
				[
					{
						text: r.saved
							? 'Edytor zamknięty. Szkic zapisany w tej karcie (draft show).'
							: 'Edytor zamknięty bez zmian.'
					}
				],
				r.saved ? 'Edytor zamknięty, szkic zapisany.' : 'Edytor zamknięty bez zmian.'
			);
		}
	},
	{
		path: ['draft', 'show'],
		summary: 'Wypisuje lokalny szkic z edytora (tylko pamięć tej karty).',
		args: [],
		needsSession: false,
		async run(_a, ctx) {
			if (ctx.draft.text === '') {
				return ok([{ text: 'Szkic jest pusty. Użyj: edit', tone: 'muted' }], 'Szkic jest pusty.');
			}
			const lines = ctx.draft.text.split(/\r\n|\r|\n/).slice(0, 200);
			return ok(
				lines.map((l) => ({ text: sanitizeLine(l) })),
				`Szkic: ${lines.length} wierszy.`
			);
		}
	},
	{
		path: ['go'],
		summary: 'Przechodzi do widoku aplikacji: pulpit, serwery, zadania, uruchomienia, ustawienia.',
		args: [
			{
				name: 'miejsce',
				help: 'pulpit | serwery | zadania | uruchomienia | ustawienia',
				required: true,
				kind: { oneOf: Object.keys(PLACES) }
			}
		],
		needsSession: false,
		async run(a, ctx) {
			const place = a.miejsce as keyof typeof PLACES;
			await ctx.host.navigate(PLACES[place]);
			return ok([{ text: `Przejście do: ${place}.` }], `Otwarto widok ${place}.`);
		}
	},
	{
		path: ['logout'],
		summary: 'Wylogowuje (po potwierdzeniu) i kończy sesję na serwerze.',
		args: [],
		needsSession: false,
		async run(_a, ctx) {
			if (ctx.host.mode !== 'signed_in') {
				return {
					ok: false,
					lines: [{ text: 'Nie jesteś zalogowany.', tone: 'warn' }],
					summary: 'Nie jesteś zalogowany.'
				};
			}
			if (!(await ctx.confirm('Wylogować i zakończyć sesję? (tak/nie)'))) {
				return ok([{ text: 'Anulowano. Sesja trwa.' }], 'Wylogowanie anulowane.');
			}
			if (await ctx.host.logout()) {
				ctx.history.clear();
				return ok([{ text: 'Wylogowano.' }], 'Wylogowano.');
			}
			return {
				ok: false,
				lines: [{ text: 'Nie udało się wylogować. Sesja nadal jest aktywna.', tone: 'error' }],
				summary: 'Wylogowanie nie powiodło się.'
			};
		}
	}
];

// Old-style spellings from docs/09-terminal.md with identical meaning.
const ALIASES: Record<string, string> = {
	'show status': 'status',
	'show groups': 'groups list',
	'show settings': 'settings show',
	'show tokens': 'tokens list'
};

/** The plan and run commands sit after the task commands (the help list follows the order of the registry). */
function withRunCommands(list: CommandSpec<SkrContext>[]): CommandSpec<SkrContext>[] {
	const at = list.findIndex((s) => s.path.join(' ') === 'users list');
	return [
		...list.slice(0, at),
		...RUN_SPECS,
		...ENROLL_SPECS,
		...RESOURCE_SPECS,
		...LIFECYCLE_SPECS,
		...list.slice(at)
	];
}

export const registry = new Registry<SkrContext>(withRunCommands(specs), ALIASES);

/** Commands whose usage the user may see as available (permission hint only; the server decides). */
export function helpFor(topic: readonly string[], ctx: SkrContext): CommandOutput {
	if (topic.length === 0) {
		const held = new Set(ctx.host.globalPermissions);
		const lines: OutLine[] = [
			{ text: 'Polecenia skr (help <polecenie> opisuje jedno z nich):', tone: 'head' }
		];
		for (const s of registry.specs) {
			const hint =
				s.permission && ctx.host.mode === 'signed_in' && !held.has(s.permission)
					? `  [zwykle wymaga: ${s.permission}]`
					: '';
			lines.push({
				text: `  ${s.path.join(' ').padEnd(14)} ${s.summary.split(/[.(;]/)[0]?.trim()}${hint}`
			});
		}
		lines.push(
			{
				text: 'Skróty: Tab uzupełnia, Góra/Dół historia, Ctrl+R szukanie, Ctrl+L czyści, Ctrl+C przerywa,',
				tone: 'muted'
			},
			{
				text: 'Ctrl+] wychodzi z terminala. Cudzysłowy: "a b" lub \'a b\'; nie jest to powłoka.',
				tone: 'muted'
			}
		);
		return { ok: true, lines, summary: `Pomoc: ${registry.specs.length} poleceń.` };
	}
	const spec = registry.spec(topic);
	if (spec) return describe(spec);
	const children = registry.children(topic);
	if (children.length > 0) {
		return {
			ok: true,
			lines: [
				{ text: `${topic.join(' ')}: podpolecenia`, tone: 'head' },
				...children.map((c) => ({ text: `  ${topic.join(' ')} ${c}` }))
			],
			summary: `${topic.join(' ')}: ${children.length} podpoleceń.`
		};
	}
	return unknownOutput(registry.suggest(topic));
}

export function describe(spec: CommandSpec<SkrContext>): CommandOutput {
	const lines: OutLine[] = [
		{ text: `Użycie: ${usageLine(spec)}`, tone: 'head' },
		{ text: spec.summary }
	];
	for (const a of spec.args) {
		lines.push({ text: `  <${a.name}>  ${a.help}${a.required ? '' : ' (opcjonalnie)'}` });
	}
	for (const o of spec.options ?? []) {
		lines.push({
			text: `  --${o.name} <${o.value}>  ${o.help}${o.required ? '' : ' (opcjonalnie)'}${o.repeatable ? ', można powtarzać' : ''}`
		});
	}
	if (spec.permission)
		lines.push({
			text: `Zwykle wymaga uprawnienia: ${spec.permission} (decyduje serwer).`,
			tone: 'muted'
		});
	if (spec.needsSession) lines.push({ text: 'Wymaga zalogowania.', tone: 'muted' });
	return { ok: true, lines, summary: `Pomoc dla ${spec.path.join(' ')}.` };
}

export function unknownOutput(suggestions: readonly string[]): CommandOutput {
	const lines: OutLine[] = [
		// The input is deliberately not echoed: a mistyped secret must not be repeated on screen,
		// in the live region or anywhere else.
		{ text: 'Nieznane polecenie.', tone: 'error' }
	];
	if (suggestions.length > 0) {
		lines.push({ text: `Czy chodziło o: ${suggestions.join(', ')}?`, tone: 'muted' });
	}
	lines.push({
		text: 'Wpisz help, aby zobaczyć polecenia. skr nie uruchamia poleceń systemu.',
		tone: 'muted'
	});
	return { ok: false, lines, summary: 'Nieznane polecenie.' };
}
