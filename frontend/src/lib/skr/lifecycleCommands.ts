// skr commands that close the GUI/skr parity gap for host lifecycle and plans (NEXT-035): host-suspend, host-resume, host-retire,
// plan-cancel. Each one calls the same REST endpoint as the matching button (POST /api/v1/hosts/{id}/suspend|resume|retire,
// POST /api/v1/plans/{id}/cancel), so the server applies the same RBAC and audit. The server also asks for a fresh password
// confirmation; a terminal cannot give one, so a reauth_required answer is explained and nothing is changed.
// Every command asks for a typed confirmation first and never prints tokens or session data.
import { toHost, HOST_REASONS, type Host, type HostReason } from '../api/hosts';
import { toPlan } from '../api/plans';
import { ALIAS_RE, REASON_LABEL, STATE_LABEL } from '../hosts/model';
import { apiPost, failure, getHostPage, getHostView, type ApiResult } from './api';
import type { SkrContext } from './context';
import type { CommandOutput, CommandSpec, OutLine } from './registry';
import { UUID } from './registry';
import { sanitizeLine } from './text';

const ok = (lines: OutLine[], summary: string): CommandOutput => ({ ok: true, lines, summary });
const bad = (message: string): CommandOutput => ({
	ok: false,
	lines: [{ text: message, tone: 'error' }],
	summary: 'Nieprawidłowe argumenty.'
});
const NEEDS_LOGIN: CommandOutput = {
	ok: false,
	lines: [{ text: 'To polecenie wymaga zalogowania.', tone: 'warn' }],
	summary: 'Polecenie wymaga zalogowania.'
};
const BAD_ALIAS = bad(
	'Alias: litery ASCII, cyfry, kropka i myślnik (maks. 63 znaki), zaczyna się od litery lub cyfry; albo UUID serwera.'
);
const CANCELLED: CommandOutput = ok(
	[{ text: 'Anulowano polecenie. Nic nie zmieniono.' }],
	'Nic nie zmieniono.'
);

/** The server's decision; the one case a terminal can explain is a missing password confirmation. */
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
	if (r.kind === 'api' && r.status === 409) {
		return {
			ok: false,
			lines: [
				{
					text: `${what}: operacja nie jest dozwolona w obecnym stanie (kod: ${sanitizeLine(r.code, 64)}).`,
					tone: 'error'
				}
			],
			summary: `${what}: konflikt.`
		};
	}
	return failure(what, r);
}

async function resolveHost(
	ctx: SkrContext,
	what: string,
	key: string
): Promise<{ host: Host } | { out: CommandOutput }> {
	const k = key.toLowerCase();
	if (UUID.test(k)) {
		const r = await getHostView(ctx, k);
		return r.ok ? { host: r.data } : { out: failure(what, r) };
	}
	if (!ALIAS_RE.test(k)) return { out: BAD_ALIAS };
	const p = await getHostPage(ctx, k, 50);
	if (!p.ok) return { out: failure(what, p) };
	const found = p.data.items.find((h) => h.alias.toLowerCase() === k);
	if (!found) {
		return {
			out: {
				ok: false,
				lines: [
					{
						text: `${what}: nie znaleziono serwera o takim aliasie (albo nie masz do niego dostępu).`,
						tone: 'error'
					}
				],
				summary: `${what}: nie znaleziono.`
			}
		};
	}
	return { host: found };
}

const ARG_HOST = {
	name: 'alias',
	help: 'alias serwera albo jego identyfikator UUID',
	required: true,
	kind: 'word'
} as const;
const OPT_REASON = {
	name: 'reason',
	value: 'powód',
	help: `jeden z: ${HOST_REASONS.join(', ')}`,
	required: true
} as const;

function hostChange(
	verb: 'suspend' | 'resume' | 'retire',
	summary: string,
	question: (h: Host) => string,
	done: string
): CommandSpec<SkrContext> {
	const what = `host-${verb}`;
	return {
		path: [what],
		summary,
		args: [ARG_HOST],
		options: verb === 'resume' ? [] : [OPT_REASON],
		permission: 'enrollment.manage',
		needsSession: true,
		async run(a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const reason = a.reason;
			if (verb !== 'resume' && !(HOST_REASONS as readonly string[]).includes(reason ?? ''))
				return bad(`--reason: jeden z ${HOST_REASONS.join(', ')}.`);
			const res = await resolveHost(ctx, what, a.alias as string);
			if ('out' in res) return res.out;
			const h = res.host;
			if (!(await ctx.confirm(question(h)))) return CANCELLED;
			const r = await apiPost(
				ctx,
				`/api/v1/hosts/${encodeURIComponent(h.id)}/${verb}`,
				verb === 'resume' ? undefined : { reason: reason as HostReason },
				toHost
			);
			if (!r.ok) return refusal(what, r);
			const after = r.data;
			return ok(
				[
					{ text: done, tone: 'ok' },
					{
						text: `Serwer ${sanitizeLine(after.alias, 63)}: stan ${STATE_LABEL[after.state]}${
							after.stateReason ? ` (powód: ${REASON_LABEL[after.stateReason]})` : ''
						}.`
					},
					{
						text: 'Plany i zgody powiązane z wcześniejszą wersją polityki przestały być ważne.',
						tone: 'muted'
					}
				],
				done
			);
		}
	};
}

export const LIFECYCLE_SPECS: CommandSpec<SkrContext>[] = [
	hostChange(
		'suspend',
		'Wstrzymuje serwer z powodem (POST /api/v1/hosts/{id}/suspend). Wymaga świeżego potwierdzenia hasła w aplikacji. Pyta o potwierdzenie.',
		(h) =>
			`Wstrzymać serwer ${sanitizeLine(h.alias, 63)}? Plany i zgody powiązane z poprzednią wersją polityki przestaną być ważne. Wpisz „tak”, aby potwierdzić.`,
		'Serwer wstrzymany.'
	),
	hostChange(
		'resume',
		'Wznawia wstrzymany serwer (POST /api/v1/hosts/{id}/resume). Wymaga świeżego potwierdzenia hasła w aplikacji. Pyta o potwierdzenie.',
		(h) => `Wznowić serwer ${sanitizeLine(h.alias, 63)}? Wpisz „tak”, aby potwierdzić.`,
		'Serwer wznowiony.'
	),
	hostChange(
		'retire',
		'Wycofuje serwer NIEODWRACALNIE z powodem (POST /api/v1/hosts/{id}/retire); alias zostaje zajęty. Wymaga świeżego potwierdzenia hasła w aplikacji. Pyta o potwierdzenie.',
		(h) =>
			`Wycofać serwer ${sanitizeLine(h.alias, 63)}? To nieodwracalne: nie wznowisz go ani nie zmienisz. Wpisz „tak”, aby potwierdzić.`,
		'Serwer wycofany.'
	),
	{
		path: ['plan-cancel'],
		summary:
			'Anuluje plan po potwierdzeniu (POST /api/v1/plans/{id}/cancel). Anulowany plan nie może zostać uruchomiony. Nie anuluje uruchomień: do tego służy run-cancel.',
		args: [{ name: 'plan', help: 'identyfikator planu (UUID)', required: true, kind: 'id' }],
		permission: 'run.cancel.own',
		needsSession: true,
		async run(a, ctx) {
			if (ctx.host.mode !== 'signed_in') return NEEDS_LOGIN;
			const id = (a.plan as string).toLowerCase();
			if (!UUID.test(id)) return bad('Identyfikator musi być UUID; pokaże go „plans”.');
			if (!(await ctx.confirm('Anulować ten plan? Wpisz „tak”, aby potwierdzić.')))
				return CANCELLED;
			const r = await apiPost(ctx, `/api/v1/plans/${id}/cancel`, undefined, toPlan);
			if (!r.ok) return refusal('plan-cancel', r);
			return ok([{ text: 'Plan anulowany.', tone: 'ok' }], 'Plan anulowany.');
		}
	}
];
