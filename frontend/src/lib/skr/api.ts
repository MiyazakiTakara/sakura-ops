// Typed reads for skr commands. Each call goes through the shared client (SkrHost.fetch, i.e. the
// auth store: same-origin only, cookie, CSRF on unsafe methods). Responses are narrowed against
// the contract; a body that does not match is "unreachable" and never printed.
import { isApiError, isReadiness, type Readiness } from '../api/errors';
import {
	isInstanceSettings,
	isServiceStatus,
	type InstanceSettings,
	type ServiceStatus
} from '../api/settings';
import { toAuditPage, type AuditPage } from '../api/audit';
import { toHost, toHostPage, type Host, type HostPage } from '../api/hosts';
import {
	toCatalogPage,
	toTask,
	toTaskVersion,
	type CatalogPage,
	type Task,
	type TaskVersion
} from '../api/tasks';
import { toPlan, toPlanPage, type Plan, type PlanPage } from '../api/plans';
import { toRun, toRunPage, type Run, type RunPage } from '../api/runs';
import type { components } from '../api/schema';
import type { SkrContext } from './context';
import type { CommandOutput, OutLine } from './registry';
import { sanitizeLine, stringWidth } from './text';

export type HostGroup = components['schemas']['HostGroup'];
export type UserRow = components['schemas']['User'];
export type TokenRow = components['schemas']['Token'];

export type ApiResult<T> =
	| { ok: true; data: T }
	| { ok: false; kind: 'api'; status: number; code: string; requestId: string; body?: unknown }
	| { ok: false; kind: 'unreachable'; status?: number }
	| { ok: false; kind: 'aborted' };

const TIMEOUT_MS = 8000;

function isRecord(v: unknown): v is Record<string, unknown> {
	return typeof v === 'object' && v !== null && !Array.isArray(v);
}
function str(v: unknown): v is string {
	return typeof v === 'string';
}
function time(v: unknown): v is string {
	return typeof v === 'string' && !Number.isNaN(Date.parse(v));
}

export function isHostGroup(v: unknown): v is HostGroup {
	return (
		isRecord(v) &&
		str(v.id) &&
		v.id !== '' &&
		str(v.name) &&
		typeof v.revision === 'number' &&
		time(v.created_at)
	);
}
export function isGroupPage(v: unknown): v is { items: HostGroup[]; next_cursor?: string } {
	return (
		isRecord(v) &&
		Array.isArray(v.items) &&
		v.items.every(isHostGroup) &&
		(v.next_cursor === undefined || str(v.next_cursor))
	);
}
function isUser(v: unknown): v is UserRow {
	return (
		isRecord(v) &&
		str(v.id) &&
		str(v.username) &&
		typeof v.disabled === 'boolean' &&
		typeof v.revision === 'number' &&
		time(v.created_at)
	);
}
export function isUserPage(v: unknown): v is { items: UserRow[]; next_cursor?: string } {
	return (
		isRecord(v) &&
		Array.isArray(v.items) &&
		v.items.every(isUser) &&
		(v.next_cursor === undefined || str(v.next_cursor))
	);
}
function isToken(v: unknown): v is TokenRow {
	return (
		isRecord(v) &&
		str(v.id) &&
		str(v.name) &&
		Array.isArray(v.permissions) &&
		v.permissions.every(str) &&
		time(v.created_at) &&
		time(v.expires_at) &&
		(v.last_used_at === undefined || time(v.last_used_at)) &&
		(v.revoked_at === undefined || time(v.revoked_at))
	);
}
export function isTokenList(v: unknown): v is { items: TokenRow[] } {
	return isRecord(v) && Array.isArray(v.items) && v.items.every(isToken);
}

export interface SessionView {
	username: string;
	grants: Array<{ role: string; effect: string; scope: string }>;
	global: string[];
	groups: Array<{ groupId: string; permissions: string[] }>;
	mustChangePassword: boolean;
}

/** Narrows GET /api/v1/auth/session; deliberately drops csrf_token and anything not displayed. */
export function toSessionView(v: unknown): SessionView | null {
	if (!isRecord(v) || !isRecord(v.user) || !str(v.user.username)) return null;
	const u = v.user;
	const username: string = v.user.username;
	const perms = isRecord(u.permissions) ? u.permissions : {};
	const global: string[] = Array.isArray(perms.global)
		? (perms.global as unknown[]).filter(str)
		: [];
	const groups = Array.isArray(perms.groups)
		? (perms.groups as unknown[]).flatMap((g) =>
				isRecord(g) && str(g.group_id) && Array.isArray(g.permissions)
					? [{ groupId: g.group_id, permissions: g.permissions.filter(str) }]
					: []
			)
		: [];
	const grants = Array.isArray(u.grants)
		? (u.grants as unknown[]).flatMap((g) => {
				if (!isRecord(g) || !str(g.role) || !str(g.effect) || !isRecord(g.scope)) return [];
				const scope =
					g.scope.type === 'group' && str(g.scope.group_id)
						? `grupa ${g.scope.group_id}`
						: 'globalnie';
				// The effect is shown in Polish like the labels around it; unknown values pass through.
				const effect =
					g.effect === 'allow' ? 'zezwala' : g.effect === 'deny' ? 'zabrania' : g.effect;
				return [{ role: g.role, effect, scope }];
			})
		: [];
	return { username, grants, global, groups, mustChangePassword: u.must_change_password === true };
}

const by =
	<T>(guard: (v: unknown) => v is T) =>
	(v: unknown): T | null =>
		guard(v) ? v : null;

export async function apiGet<T>(
	ctx: SkrContext,
	path: string,
	parse: (v: unknown) => T | null
): Promise<ApiResult<T>> {
	let res: Response;
	try {
		res = await ctx.host.fetch(path, {
			method: 'GET',
			cache: 'no-store',
			signal: AbortSignal.any([ctx.signal, AbortSignal.timeout(TIMEOUT_MS)])
		});
	} catch {
		return ctx.signal.aborted ? { ok: false, kind: 'aborted' } : { ok: false, kind: 'unreachable' };
	}
	let body: unknown;
	try {
		body = await res.json();
	} catch {
		return { ok: false, kind: 'unreachable', status: res.status };
	}
	if (res.ok) {
		const data = parse(body);
		return data !== null
			? { ok: true, data }
			: { ok: false, kind: 'unreachable', status: res.status };
	}
	return isApiError(body)
		? {
				ok: false,
				kind: 'api',
				status: res.status,
				code: body.code,
				requestId: body.request_id,
				body
			}
		: { ok: false, kind: 'unreachable', status: res.status };
}

export const getGroupPage = (ctx: SkrContext) =>
	apiGet(ctx, '/api/v1/groups?limit=200', by(isGroupPage));
export const getGroup = (ctx: SkrContext, id: string) =>
	apiGet(ctx, `/api/v1/groups/${encodeURIComponent(id)}`, by(isHostGroup));
/** A page of hosts (at most `limit` rows), optionally narrowed by a validated alias prefix and continued from a cursor. */
export const getHostPage = (
	ctx: SkrContext,
	q: string,
	limit: number,
	cursor?: string
): Promise<ApiResult<HostPage>> =>
	apiGet(
		ctx,
		`/api/v1/hosts?limit=${limit}${q ? `&q=${encodeURIComponent(q)}` : ''}${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`,
		toHostPage
	);
/** Latest audit events (at most `limit`), optionally narrowed by a validated action prefix. Administrators only. */
export const getAuditPage = (
	ctx: SkrContext,
	prefix: string,
	limit: number
): Promise<ApiResult<AuditPage>> =>
	apiGet(
		ctx,
		`/api/v1/audit?limit=${limit}${prefix ? `&action=${encodeURIComponent(prefix)}` : ''}`,
		toAuditPage
	);
export const getHostView = (ctx: SkrContext, id: string): Promise<ApiResult<Host>> =>
	apiGet(ctx, `/api/v1/hosts/${encodeURIComponent(id)}`, toHost);
/** First page of the task catalog (retired tasks are not listed), narrowed by a validated text. */
export const getTaskPage = (
	ctx: SkrContext,
	q: string,
	limit: number
): Promise<ApiResult<CatalogPage>> =>
	apiGet(
		ctx,
		`/api/v1/tasks?limit=${limit}${q ? `&q=${encodeURIComponent(q)}` : ''}`,
		toCatalogPage
	);
export const getTaskView = (ctx: SkrContext, slug: string): Promise<ApiResult<Task>> =>
	apiGet(ctx, `/api/v1/tasks/${encodeURIComponent(slug)}`, toTask);
export const getTaskVersionView = (
	ctx: SkrContext,
	slug: string,
	version: number
): Promise<ApiResult<TaskVersion>> =>
	apiGet(ctx, `/api/v1/tasks/${encodeURIComponent(slug)}/versions/${version}`, toTaskVersion);
export const getUserPage = (ctx: SkrContext) =>
	apiGet(ctx, '/api/v1/users?limit=200', by(isUserPage));
export const getTokens = (ctx: SkrContext) => apiGet(ctx, '/api/v1/tokens', by(isTokenList));
export const getSettingsView = (ctx: SkrContext): Promise<ApiResult<InstanceSettings>> =>
	apiGet(ctx, '/api/v1/settings', by(isInstanceSettings));
export const getStatusView = (ctx: SkrContext): Promise<ApiResult<ServiceStatus>> =>
	apiGet(ctx, '/api/v1/status', by(isServiceStatus));
export const getReady = (ctx: SkrContext): Promise<ApiResult<Readiness>> =>
	apiGet(ctx, '/readyz', by(isReadiness));
export const getSessionView = (ctx: SkrContext): Promise<ApiResult<SessionView>> =>
	apiGet(ctx, '/api/v1/auth/session', toSessionView);

/** Plain-text output for a failed call. 403 is reported as the server's decision, not softened. */
export function failure(what: string, r: Exclude<ApiResult<unknown>, { ok: true }>): CommandOutput {
	const id = (x: string): string => sanitizeLine(x, 80);
	if (r.kind === 'aborted') {
		return {
			ok: false,
			lines: [{ text: 'Przerwano.', tone: 'warn' }],
			summary: `${what}: przerwano.`
		};
	}
	if (r.kind === 'unreachable') {
		return {
			ok: false,
			lines: [
				{
					text: `${what}: brak odpowiedzi serwera lub odpowiedź niezgodna z kontraktem.`,
					tone: 'error'
				},
				{ text: 'Nic nie zostało zmienione. Spróbuj ponownie za chwilę.', tone: 'muted' }
			],
			summary: `${what}: serwer nie odpowiada.`
		};
	}
	const ref = `kod: ${id(r.code)}, identyfikator żądania: ${id(r.requestId)}`;
	if (r.status === 403 && r.code === 'password_change_required') {
		return {
			ok: false,
			lines: [
				{ text: `${what}: serwer wymaga najpierw zmiany hasła (403).`, tone: 'warn' },
				{
					text: `Otwórz „Konto” w aplikacji i zmień hasło; do tego czasu polecenia API są odrzucane (${ref}).`,
					tone: 'muted'
				}
			],
			summary: `${what}: najpierw zmień hasło w widoku Konto.`
		};
	}
	if (r.status === 403) {
		return {
			ok: false,
			lines: [
				{
					text: `${what}: odmowa dostępu (403). Serwer nie pozwala temu kontu na tę operację.`,
					tone: 'warn'
				},
				{ text: `To decyzja serwera, nie błąd terminala (${ref}).`, tone: 'muted' }
			],
			summary: `${what}: brak uprawnień, odmowa serwera.`
		};
	}
	if (r.status === 401) {
		return {
			ok: false,
			lines: [{ text: `${what}: sesja wygasła. Zaloguj się ponownie (${ref}).`, tone: 'warn' }],
			summary: `${what}: sesja wygasła.`
		};
	}
	if (r.status === 404) {
		return {
			ok: false,
			lines: [{ text: `${what}: nie znaleziono (${ref}).`, tone: 'error' }],
			summary: `${what}: nie znaleziono.`
		};
	}
	return {
		ok: false,
		lines: [
			{ text: `${what}: serwer odrzucił żądanie, status ${r.status} (${ref}).`, tone: 'error' }
		],
		summary: `${what}: błąd ${r.status}.`
	};
}

/** Left-aligned table with a header row; widths count terminal cells. */
export function table(headers: readonly string[], rows: readonly (readonly string[])[]): OutLine[] {
	const cells = rows.map((r) => r.map((c) => sanitizeLine(c, 120)));
	const width = headers.map((h, i) =>
		Math.max(widthOf(h), ...cells.map((r) => widthOf(r[i] ?? '')))
	);
	const fmt = (r: readonly string[]): string =>
		r
			.map((c, i) => (i === r.length - 1 ? c : c + ' '.repeat((width[i] as number) - widthOf(c))))
			.join('  ')
			.trimEnd();
	return [{ text: fmt(headers), tone: 'head' }, ...cells.map((r) => ({ text: fmt(r) }))];
}

const widthOf = stringWidth;

/** POST with a JSON body (the shared client adds the CSRF header). Same narrowing and failure shape as apiGet. */
export async function apiPost<T>(
	ctx: SkrContext,
	path: string,
	body: unknown,
	parse: (v: unknown) => T | null,
	headers: Record<string, string> = {}
): Promise<ApiResult<T>> {
	let res: Response;
	try {
		res = await ctx.host.fetch(path, {
			method: 'POST',
			headers: { 'Content-Type': 'application/json', ...headers },
			body: JSON.stringify(body),
			cache: 'no-store',
			signal: AbortSignal.any([ctx.signal, AbortSignal.timeout(TIMEOUT_MS)])
		});
	} catch {
		return ctx.signal.aborted ? { ok: false, kind: 'aborted' } : { ok: false, kind: 'unreachable' };
	}
	let parsed: unknown;
	try {
		parsed = await res.json();
	} catch {
		return { ok: false, kind: 'unreachable', status: res.status };
	}
	if (res.ok) {
		const data = parse(parsed);
		return data !== null
			? { ok: true, data }
			: { ok: false, kind: 'unreachable', status: res.status };
	}
	// Refusals of plans and runs carry extra members (issues, reasons, host_id): only the stable code is required.
	return isRecord(parsed) && str(parsed.code) && parsed.code !== '' && str(parsed.request_id)
		? {
				ok: false,
				kind: 'api',
				status: res.status,
				code: parsed.code,
				requestId: parsed.request_id,
				body: parsed
			}
		: { ok: false, kind: 'unreachable', status: res.status };
}

export const getPlanView = (ctx: SkrContext, id: string): Promise<ApiResult<Plan>> =>
	apiGet(ctx, `/api/v1/plans/${encodeURIComponent(id)}`, toPlan);
export const getPlanPage = (ctx: SkrContext, limit: number): Promise<ApiResult<PlanPage>> =>
	apiGet(ctx, `/api/v1/plans?limit=${limit}`, toPlanPage);
export const getRunPage = (
	ctx: SkrContext,
	state: string,
	limit: number
): Promise<ApiResult<RunPage>> =>
	apiGet(
		ctx,
		`/api/v1/runs?limit=${limit}${state ? `&state=${encodeURIComponent(state)}` : ''}`,
		toRunPage
	);
export const getRunView = (ctx: SkrContext, id: string): Promise<ApiResult<Run>> =>
	apiGet(ctx, `/api/v1/runs/${encodeURIComponent(id)}`, toRun);
export const postRunCancel = (ctx: SkrContext, id: string): Promise<ApiResult<Run>> =>
	apiPost(ctx, `/api/v1/runs/${encodeURIComponent(id)}/cancel`, {}, toRun);
export const postPlan = (ctx: SkrContext, body: unknown): Promise<ApiResult<Plan>> =>
	apiPost(ctx, '/api/v1/plans', body, toPlan);
export const postRun = (ctx: SkrContext, planId: string, key: string): Promise<ApiResult<Run>> =>
	apiPost(ctx, `/api/v1/plans/${encodeURIComponent(planId)}/runs`, {}, toRun, {
		'Idempotency-Key': key
	});
