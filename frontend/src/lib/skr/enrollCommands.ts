// skr commands for agent enrollment (NEXT-023): enrollment create | list | show | revoke | approve. Each one calls the same REST
// endpoints as any other client; the server decides (enrollment.manage globally and a recent password confirmation). The terminal
// cannot confirm a password: when the server answers reauth_required the command says so and changes nothing.
// `create` prints the one-time token ONCE with a warning; `approve` and `revoke` ask for a confirmation first. The approval
// compares what the operator types with the fingerprint printed on the HOST'S console: this terminal never shows the claimed
// key's fingerprint before approval, on purpose.
import { apiGet, apiPost, failure, table, type ApiResult } from './api';
import type { SkrContext } from './context';
import type { CommandOutput, CommandSpec, OutLine } from './registry';
import { UUID } from './registry';
import { sanitizeLine } from './text';
import { toConfig, toEnrollment } from '../api/enrollments';
import { toHost } from '../api/hosts';
import { checkAlias } from '../hosts/model';
import { releaseGuide } from '../enroll/messages';
import { buildCommands, MISSING_LABEL } from '../enroll/model';

interface Enrollment {
	id: string;
	host_id: string;
	state: string;
	created_at: string;
	expires_at: string;
	mismatches: number;
	agent_id?: string;
	closed_reason?: string;
	attempt?: { source_addr?: string; expires_at: string; key_fingerprint?: string };
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
	typeof v === 'object' && v !== null && !Array.isArray(v);
const isEnrollment = (v: unknown): v is Enrollment =>
	isRecord(v) &&
	typeof v.id === 'string' &&
	typeof v.host_id === 'string' &&
	typeof v.state === 'string' &&
	typeof v.created_at === 'string' &&
	typeof v.expires_at === 'string' &&
	typeof v.mismatches === 'number';
const asEnrollment = (v: unknown): Enrollment | null => (isEnrollment(v) ? v : null);
const asPage = (v: unknown): { items: Enrollment[] } | null =>
	isRecord(v) && Array.isArray(v.items) && v.items.every(isEnrollment)
		? { items: v.items as Enrollment[] }
		: null;
const asRevoked = (v: unknown): { n: number } | null =>
	isRecord(v) && typeof v.certificates_revoked === 'number' ? { n: v.certificates_revoked } : null;
const SERIAL = /^[0-9a-f]{32}$/;
const asCreated = (v: unknown): { enrollment: Enrollment; token: string } | null =>
	isRecord(v) && isEnrollment(v.enrollment) && typeof v.token === 'string'
		? { enrollment: v.enrollment, token: v.token }
		: null;

export const ENROLLMENT_STATE_LABEL: Record<string, string> = {
	issued: 'wystawione, czeka na agenta',
	claimed: 'zgłoszone',
	pending_verification: 'czeka na porównanie odcisku klucza',
	approved: 'zatwierdzone, agent pobiera certyfikat',
	active: 'aktywne (agent połączony)',
	expired: 'wygasło',
	revoked: 'unieważnione',
	rejected: 'odrzucone po błędnych odciskach'
};

const REASONS = [
	'registered_in_error',
	'key_compromise',
	'host_compromise',
	'decommissioned',
	'replaced',
	'other'
] as const;

const ok = (lines: OutLine[], summary: string): CommandOutput => ({ ok: true, lines, summary });
const bad = (message: string): CommandOutput => ({
	ok: false,
	lines: [{ text: message, tone: 'error' }],
	summary: 'Nieprawidłowe argumenty.'
});
const kv = (k: string, v: string): OutLine => ({
	text: `${k.padEnd(Math.max(24, k.length + 2))}${sanitizeLine(v, 300)}`
});
const NEEDS_LOGIN: CommandOutput = {
	ok: false,
	lines: [{ text: 'To polecenie wymaga zalogowania.', tone: 'warn' }],
	summary: 'Polecenie wymaga zalogowania.'
};
const BAD_ID = bad('Identyfikator musi być UUID (małe litery); pokaże go „enrollment list”.');

/** The server's decision, with the one case a terminal can explain: a missing password confirmation. */
function refusal(what: string, r: Exclude<ApiResult<unknown>, { ok: true }>): CommandOutput {
	if (r.kind === 'api' && r.status === 403 && r.code === 'reauth_required') {
		return {
			ok: false,
			lines: [
				{
					text: `${what}: serwer wymaga świeżego potwierdzenia hasła (403 reauth_required).`,
					tone: 'warn'
				},
				{
					text: 'Terminal nie potwierdza haseł. Potwierdź hasło w aplikacji (Konto) i powtórz polecenie. Nic nie zostało zmienione.',
					tone: 'muted'
				}
			],
			summary: `${what}: potwierdź hasło w aplikacji.`
		};
	}
	if (r.kind === 'api' && r.status === 422 && r.code === 'fingerprint_mismatch') {
		return {
			ok: false,
			lines: [
				{
					text: `${what}: odcisk NIE zgadza się z kluczem zgłoszonym przez agenta. Nie zatwierdzono.`,
					tone: 'error'
				},
				{
					text: 'Porównaj z odciskiem wypisanym na konsoli tego serwera (nie z żadnym innym kanałem). Trzecia pomyłka odrzuca zgłoszenie.',
					tone: 'muted'
				}
			],
			summary: `${what}: odcisk się nie zgadza.`
		};
	}
	if (r.kind === 'api' && r.status === 409) {
		const msg: Record<string, string> = {
			invite_exists: 'ten serwer ma już otwarte zaproszenie; unieważnij je najpierw',
			identity_exists: 'ten serwer ma już aktywną tożsamość agenta',
			invalid_state: 'ta operacja nie jest dozwolona w obecnym stanie zgłoszenia lub serwera',
			enrollment_expired: 'zgłoszenie wygasło; wystaw nowe zaproszenie',
			enrollment_rejected:
				'zgłoszenie odrzucone po trzech błędnych odciskach; wystaw nowe zaproszenie',
			host_retired: 'serwer jest wycofany',
			already_revoked: 'tożsamość albo certyfikat jest już unieważniony'
		};
		return {
			ok: false,
			lines: [
				{
					text: `${what}: ${msg[r.code] ?? 'konflikt'} (kod: ${sanitizeLine(r.code, 64)}).`,
					tone: 'error'
				}
			],
			summary: `${what}: konflikt.`
		};
	}
	return failure(what, r);
}

function show(e: Enrollment): OutLine[] {
	const lines = [
		kv('Zgłoszenie:', e.id),
		kv('Serwer:', e.host_id),
		kv('Stan:', ENROLLMENT_STATE_LABEL[e.state] ?? sanitizeLine(e.state, 40)),
		kv('Utworzone:', e.created_at),
		kv('Zaproszenie ważne do:', e.expires_at)
	];
	if (e.agent_id) lines.push(kv('Agent:', e.agent_id));
	if (e.closed_reason) lines.push(kv('Powód zamknięcia:', e.closed_reason));
	if (e.mismatches > 0) lines.push(kv('Błędne odciski:', `${e.mismatches} z 3`));
	if (e.attempt) {
		lines.push(kv('Zgłoszenie z adresu:', e.attempt.source_addr ?? '-'));
		lines.push(kv('Zgłoszenie ważne do:', e.attempt.expires_at));
	}
	if (e.state === 'pending_verification')
		lines.push({
			text: 'Odczytaj odcisk klucza z konsoli serwera i zatwierdź: enrollment approve <id> <odcisk>. Panel go nie pokazuje celowo.',
			tone: 'muted'
		});
	return lines;
}

export const ENROLL_SPECS: CommandSpec<SkrContext>[] = [
	{
		path: ['enrollment', 'add-host'],
		summary:
			'Krok 1 kreatora „Dodaj serwer”: rejestruje serwer bez agenta (POST /api/v1/hosts). Dalej: enrollment create <serwer>.',
		args: [
			{
				name: 'alias',
				help: 'alias serwera (litery ASCII, cyfry, kropka, myślnik)',
				required: true,
				kind: 'word'
			}
		],
		options: [{ name: 'env', value: 'lab|prod', help: 'środowisko (domyślnie lab)' }],
		permission: 'enrollment.manage',
		needsSession: true,
		async run(a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const alias = checkAlias(a.alias as string);
			if (!alias.ok) return bad(alias.message);
			const env = a.env ?? 'lab';
			if (env !== 'lab' && env !== 'prod') return bad('--env: lab albo prod.');
			const r = await apiPost(
				ctx,
				'/api/v1/hosts',
				{ alias: alias.value, description: '', env, tags: [] },
				toHost
			);
			if (!r.ok) {
				if (r.kind === 'api' && r.status === 409 && r.code === 'alias_taken')
					return bad('Ten alias jest już zajęty (aliasy są zajęte na stałe).');
				return refusal('enrollment add-host', r);
			}
			return ok(
				[
					{ text: 'Serwer zarejestrowany (oczekuje na agenta).', tone: 'ok' },
					kv('Identyfikator serwera:', r.data.id),
					kv('Alias:', r.data.alias),
					kv('Środowisko:', r.data.env),
					{ text: `Dalej: enrollment create ${r.data.id}`, tone: 'muted' }
				],
				'Serwer zarejestrowany.'
			);
		}
	},
	{
		path: ['enrollment', 'create'],
		summary:
			'Wystawia jednorazowe zaproszenie do rejestracji agenta dla serwera (POST /api/v1/enrollments). Token jest pokazany RAZ.',
		args: [{ name: 'host', help: 'identyfikator serwera (UUID)', required: true, kind: 'id' }],
		options: [
			{
				name: 'ttl',
				value: 'sekundy',
				help: 'ważność zaproszenia, 60-3600 (domyślnie 900 = 15 minut)'
			}
		],
		permission: 'enrollment.manage',
		needsSession: true,
		async run(a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const host = (a.host as string).toLowerCase();
			if (!UUID.test(host)) return BAD_ID;
			const body: Record<string, unknown> = { host_id: host };
			if (a.ttl !== undefined) {
				if (!/^[0-9]{2,4}$/.test(a.ttl)) return bad('--ttl to liczba sekund od 60 do 3600.');
				body.ttl_seconds = Number(a.ttl);
			}
			const r = await apiPost(ctx, '/api/v1/enrollments', body, asCreated);
			if (!r.ok) return refusal('enrollment create', r);
			return ok(
				[
					{ text: 'Zaproszenie wystawione.', tone: 'ok' },
					kv('Identyfikator zaproszenia:', r.data.enrollment.id),
					kv('Ważne do:', r.data.enrollment.expires_at),
					{ text: '' },
					{ text: `TOKEN (pokazany tylko teraz): ${r.data.token}`, tone: 'warn' },
					{
						text: 'UWAGA: tokenu nie da się odczytać ponownie ani odzyskać; serwer przechowuje tylko jego skrót. Przekaż go na serwer plikiem (tryb 0600) albo wpisz przy pytaniu agenta, nigdy w adresie URL, argumencie ani zmiennej środowiskowej. Wyczyść ekran po przekazaniu (polecenie clear).',
						tone: 'warn'
					},
					{
						text: `Polecenie dla serwera (bez tokenu) pokaże: enrollment command ${r.data.enrollment.id}`,
						tone: 'muted'
					}
				],
				'Zaproszenie wystawione. Token jest pokazany tylko raz.'
			);
		}
	},
	{
		path: ['enrollment', 'list'],
		summary:
			'Lista zaproszeń, najnowsze pierwsze (GET /api/v1/enrollments). Bez tokenów i odcisków.',
		args: [],
		permission: 'enrollment.manage',
		needsSession: true,
		async run(_a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const r = await apiGet(ctx, '/api/v1/enrollments?limit=20', asPage);
			if (!r.ok) return refusal('enrollment list', r);
			if (r.data.items.length === 0)
				return ok([{ text: 'Brak zaproszeń.', tone: 'muted' }], 'Brak zaproszeń.');
			return ok(
				table(
					['ZGŁOSZENIE', 'SERWER', 'STAN', 'WAŻNE DO'],
					r.data.items.map((e) => [
						e.id,
						e.host_id.slice(0, 8),
						ENROLLMENT_STATE_LABEL[e.state] ?? sanitizeLine(e.state, 40),
						e.expires_at
					])
				),
				`${r.data.items.length} zaproszeń.`
			);
		}
	},
	{
		path: ['enrollment', 'show'],
		summary: 'Szczegóły zgłoszenia (GET /api/v1/enrollments/{id}).',
		args: [{ name: 'id', help: 'identyfikator zgłoszenia (UUID)', required: true, kind: 'id' }],
		permission: 'enrollment.manage',
		needsSession: true,
		async run(a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const id = (a.id as string).toLowerCase();
			if (!UUID.test(id)) return BAD_ID;
			const r = await apiGet(ctx, `/api/v1/enrollments/${id}`, asEnrollment);
			if (!r.ok) return refusal('enrollment show', r);
			return ok(
				show(r.data),
				`Zgłoszenie: ${ENROLLMENT_STATE_LABEL[r.data.state] ?? r.data.state}.`
			);
		}
	},
	{
		path: ['enrollment', 'command'],
		summary:
			'Pokazuje polecenia do uruchomienia na serwerze (najpierw --check, potem instalacja) zbudowane z danych huba (GET /api/v1/enrollment-config). Bez tokenu: instalator prosi o niego na terminalu.',
		args: [{ name: 'id', help: 'identyfikator zgłoszenia (UUID)', required: true, kind: 'id' }],
		permission: 'enrollment.manage',
		needsSession: true,
		async run(a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const id = (a.id as string).toLowerCase();
			if (!UUID.test(id)) return BAD_ID;
			const e = await apiGet(ctx, `/api/v1/enrollments/${id}`, toEnrollment);
			if (!e.ok) return refusal('enrollment command', e);
			if (e.data.state !== 'issued')
				return bad(
					`To zaproszenie ma stan „${ENROLLMENT_STATE_LABEL[e.data.state] ?? e.data.state}”: polecenie dotyczy tylko zaproszenia czekającego na agenta. Wystaw nowe: enrollment create <serwer>.`
				);
			const c = await apiGet(ctx, '/api/v1/enrollment-config', toConfig);
			if (!c.ok) return refusal('enrollment command', c);
			const cmd = buildCommands(c.data, e.data.hostId, e.data.id);
			const lines: OutLine[] = [];
			const block = (title: string, text: string | null, missing: string[]): void => {
				lines.push({ text: title, tone: 'ok' });
				if (text === null) {
					lines.push({
						text: `Niepełne: hub nie ma wartości (${missing.map((m) => MISSING_LABEL[m] ?? m).join(', ')}). Nie pokazuję polecenia z lukami.`,
						tone: 'error'
					});
					return;
				}
				for (const l of text.split('\n')) lines.push({ text: l });
			};
			block('1. Sprawdzenie (niczego nie zmienia):', cmd.check, cmd.missingForCheck);
			lines.push({ text: '' });
			block('2. Instalacja i rejestracja:', cmd.install, cmd.missing);
			lines.push({ text: '' });
			lines.push({
				text: 'Token nie jest częścią polecenia: instalator zapyta o niego na terminalu (bez echa). Odcisk klucza odczytaj z konsoli serwera i zatwierdź: enrollment approve <id> <odcisk>.',
				tone: 'muted'
			});
			for (const n of cmd.notes) lines.push({ text: n, tone: 'warn' });
			return {
				ok: cmd.install !== null,
				lines,
				summary: cmd.install !== null ? 'Polecenia gotowe.' : 'Polecenia niepełne.'
			};
		}
	},
	{
		path: ['enrollment', 'release'],
		summary:
			'Pokazuje, jak zweryfikować wydanie przed instalacją: identyfikator klucza wydania i skrót weryfikatora z konfiguracji huba albo informację, że ich nie skonfigurowano.',
		args: [],
		permission: 'enrollment.manage',
		needsSession: true,
		async run(_a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const c = await apiGet(ctx, '/api/v1/enrollment-config', toConfig);
			if (!c.ok) return refusal('enrollment release', c);
			const g = releaseGuide(c.data);
			const lines: OutLine[] = [
				{ text: g.keyStatement, tone: g.keyConfigured ? 'ok' : 'warn' },
				{ text: g.verifierStatement, tone: g.verifierConfigured ? 'ok' : 'warn' },
				{ text: '' },
				{ text: 'Na serwerze (nic nie zmieniają):' },
				...g.commands.map((l): OutLine => ({ text: `  ${l}` })),
				{ text: '' },
				...g.compare.map((l): OutLine => ({ text: l, tone: 'muted' }))
			];
			return ok(
				lines,
				g.keyConfigured ? 'Klucz wydania skonfigurowany.' : 'Brak klucza wydania w konfiguracji.'
			);
		}
	},
	{
		path: ['enrollment', 'revoke'],
		summary:
			'Unieważnia otwarte zgłoszenie; zatwierdzone także unieważnia tożsamość agenta (POST /api/v1/enrollments/{id}/revoke). Pyta o potwierdzenie.',
		args: [{ name: 'id', help: 'identyfikator zgłoszenia (UUID)', required: true, kind: 'id' }],
		options: [
			{
				name: 'reason',
				value: 'powód',
				help: `jeden z: ${REASONS.join(', ')} (domyślnie registered_in_error)`
			}
		],
		permission: 'enrollment.manage',
		needsSession: true,
		async run(a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const id = (a.id as string).toLowerCase();
			if (!UUID.test(id)) return BAD_ID;
			const reason = a.reason ?? 'registered_in_error';
			if (!(REASONS as readonly string[]).includes(reason))
				return bad(`--reason: jeden z ${REASONS.join(', ')}.`);
			if (
				!(await ctx.confirm(
					'Unieważnić to zgłoszenie? Zatwierdzone zgłoszenie traci też tożsamość agenta i certyfikaty. Wpisz „tak”, aby potwierdzić.'
				))
			)
				return ok([{ text: 'Anulowano polecenie. Nic nie zmieniono.' }], 'Nic nie zmieniono.');
			const r = await apiPost(ctx, `/api/v1/enrollments/${id}/revoke`, { reason }, asEnrollment);
			if (!r.ok) return refusal('enrollment revoke', r);
			return ok(
				[{ text: 'Zgłoszenie unieważnione.', tone: 'ok' }, ...show(r.data)],
				'Zgłoszenie unieważnione.'
			);
		}
	},
	{
		path: ['enrollment', 'approve'],
		summary:
			'Zatwierdza klucz agenta po wpisaniu odcisku z KONSOLI serwera; serwer porównuje go z kluczem zgłoszonym (POST /api/v1/enrollments/{id}/approve). Pyta o potwierdzenie.',
		args: [
			{ name: 'id', help: 'identyfikator zgłoszenia (UUID)', required: true, kind: 'id' },
			{
				name: 'fingerprint',
				help: 'odcisk klucza z konsoli serwera (SHA256:... w cudzysłowie, jeśli ze spacjami)',
				required: true,
				kind: 'word'
			}
		],
		permission: 'enrollment.manage',
		needsSession: true,
		sensitive: true,
		async run(a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const id = (a.id as string).toLowerCase();
			if (!UUID.test(id)) return BAD_ID;
			if (
				!(await ctx.confirm(
					'Zatwierdzić klucz agenta? Odcisk musi pochodzić z konsoli samego serwera. Wpisz „tak”, aby potwierdzić.'
				))
			)
				return ok(
					[{ text: 'Anulowano polecenie. Nic nie zatwierdzono.' }],
					'Nic nie zatwierdzono.'
				);
			const r = await apiPost(
				ctx,
				`/api/v1/enrollments/${id}/approve`,
				{ fingerprint: a.fingerprint },
				asEnrollment
			);
			if (!r.ok) return refusal('enrollment approve', r);
			return ok(
				[
					{ text: 'Odcisk zgodny. Klucz zatwierdzony; agent pobierze certyfikat.', tone: 'ok' },
					...show(r.data)
				],
				'Klucz zatwierdzony.'
			);
		}
	},
	{
		path: ['agent', 'revoke'],
		summary:
			'Wyrejestrowuje agenta (de-enroll): unieważnia jego tożsamość i WSZYSTKIE certyfikaty, zamyka połączenie (POST /api/v1/agents/{id}/revoke). Serwer zostaje na liście; ponowna instalacja wymaga nowego zaproszenia i nowego klucza. Pyta o potwierdzenie.',
		args: [{ name: 'agent', help: 'identyfikator agenta (UUID)', required: true, kind: 'id' }],
		options: [
			{
				name: 'reason',
				value: 'powód',
				help: `jeden z: ${REASONS.join(', ')} (domyślnie decommissioned)`
			}
		],
		permission: 'enrollment.manage',
		needsSession: true,
		async run(a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const id = (a.agent as string).toLowerCase();
			if (!UUID.test(id)) return BAD_ID;
			const reason = a.reason ?? 'decommissioned';
			if (!(REASONS as readonly string[]).includes(reason))
				return bad(`--reason: jeden z ${REASONS.join(', ')}.`);
			if (
				!(await ctx.confirm(
					'Wyrejestrować agenta? To nieodwracalne: tożsamość i wszystkie certyfikaty zostaną unieważnione, połączenie zamknięte. Wpisz „tak”, aby potwierdzić.'
				))
			)
				return ok([{ text: 'Anulowano polecenie. Nic nie zmieniono.' }], 'Nic nie zmieniono.');
			const r = await apiPost(ctx, `/api/v1/agents/${id}/revoke`, { reason }, asRevoked);
			if (!r.ok) return refusal('agent revoke', r);
			return ok(
				[
					{ text: 'Agent wyrejestrowany.', tone: 'ok' },
					kv('Unieważnione certyfikaty:', String(r.data.n)),
					{
						text: 'Na serwerze odinstaluj pakiet agenta dopiero po tym kroku; ponowna instalacja: nowe zaproszenie i nowy klucz.',
						tone: 'muted'
					}
				],
				'Agent wyrejestrowany.'
			);
		}
	},
	{
		path: ['agent', 'cert-revoke'],
		summary:
			'Unieważnia certyfikaty KLUCZA, do którego należy podany certyfikat (jego poprzedników i odnowienia: odnowienie nie zmienia klucza); tożsamość pozostaje aktywna (POST /api/v1/agents/{id}/certificates/{serial}/revoke). Przy ujawnionym kluczu użyj agent revoke. Pyta o potwierdzenie.',
		args: [
			{ name: 'agent', help: 'identyfikator agenta (UUID)', required: true, kind: 'id' },
			{
				name: 'serial',
				help: 'numer seryjny certyfikatu (32 znaki hex)',
				required: true,
				kind: 'word'
			}
		],
		options: [
			{
				name: 'reason',
				value: 'powód',
				help: `jeden z: ${REASONS.join(', ')} (domyślnie other)`
			}
		],
		permission: 'enrollment.manage',
		needsSession: true,
		async run(a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const id = (a.agent as string).toLowerCase();
			if (!UUID.test(id)) return BAD_ID;
			const serial = (a.serial as string).toLowerCase();
			if (!SERIAL.test(serial)) return bad('Numer seryjny to 32 znaki szesnastkowe.');
			const reason = a.reason ?? 'other';
			if (!(REASONS as readonly string[]).includes(reason))
				return bad(`--reason: jeden z ${REASONS.join(', ')}.`);
			if (
				!(await ctx.confirm(
					'Unieważnić wszystkie certyfikaty tego klucza (ten, jego poprzedniki i odnowienia)? Otwarte połączenie z nim zostanie zamknięte. Wpisz „tak”, aby potwierdzić.'
				))
			)
				return ok([{ text: 'Anulowano polecenie. Nic nie zmieniono.' }], 'Nic nie zmieniono.');
			const r = await apiPost(
				ctx,
				`/api/v1/agents/${id}/certificates/${serial}/revoke`,
				{ reason },
				asRevoked
			);
			if (!r.ok) return refusal('agent cert-revoke', r);
			return ok(
				[
					{ text: 'Certyfikat unieważniony.', tone: 'ok' },
					kv('Unieważnione certyfikaty:', String(r.data.n))
				],
				'Certyfikat unieważniony.'
			);
		}
	}
];
