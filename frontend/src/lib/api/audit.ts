// Audit history reads (operations listAudit, listAuditDenied). Needs a global administrator; the
// server answers 403 for everyone else. Bodies are narrowed against the contract: a row that does
// not match is never rendered.
import { call, isRecord, type ApiResult, type Requester } from './client';

export interface AuditActor {
	id: string;
	username?: string;
}

export interface AuditEvent {
	seq: number;
	occurredAt: string;
	action: string;
	result: 'success' | 'failure';
	code: string;
	actor?: AuditActor;
	target?: AuditActor;
	clientNet: string;
	requestId: string;
	details: Record<string, string>;
}

export interface AuditPage {
	items: AuditEvent[];
	nextCursor?: string;
}

export interface AuditQuery {
	limit?: number;
	cursor?: string;
	action?: string;
	result?: 'success' | 'failure';
	actorId?: string;
	hostId?: string;
	since?: string;
	until?: string;
}

export interface DeniedBucket {
	id: number;
	kind: 'denial' | 'suppressed';
	bucketStart: string;
	actor?: AuditActor;
	clientNet: string;
	action: string;
	routeKey: string;
	method: string;
	code: string;
	count: number;
	firstAt: string;
	lastAt: string;
}

export interface DeniedPage {
	items: DeniedBucket[];
	nextCursor?: string;
}

function toActor(v: unknown): AuditActor | undefined | null {
	if (v === undefined) return undefined;
	if (!isRecord(v) || typeof v.id !== 'string' || v.id === '') return null;
	if (v.username !== undefined && typeof v.username !== 'string') return null;
	return { id: v.id, ...(typeof v.username === 'string' ? { username: v.username } : {}) };
}

const isStr = (v: unknown): v is string => typeof v === 'string';

export function toAuditEvent(v: unknown): AuditEvent | null {
	if (!isRecord(v)) return null;
	const { seq, occurred_at, action, result, code, client_net, request_id, details } = v;
	if (typeof seq !== 'number' || !isStr(occurred_at) || !isStr(action) || action === '')
		return null;
	if (result !== 'success' && result !== 'failure') return null;
	if (!isStr(code) || !isStr(client_net) || !isStr(request_id) || !isRecord(details)) return null;
	const actor = toActor(v.actor);
	const target = toActor(v.target_user);
	if (actor === null || target === null) return null;
	const d: Record<string, string> = {};
	for (const [k, x] of Object.entries(details)) {
		if (!isStr(x)) return null;
		d[k] = x;
	}
	return {
		seq,
		occurredAt: occurred_at,
		action,
		result,
		code,
		...(actor ? { actor } : {}),
		...(target ? { target } : {}),
		clientNet: client_net,
		requestId: request_id,
		details: d
	};
}

export function toAuditPage(v: unknown): AuditPage | null {
	if (!isRecord(v) || !Array.isArray(v.items)) return null;
	const items: AuditEvent[] = [];
	for (const it of v.items) {
		const e = toAuditEvent(it);
		if (!e) return null;
		items.push(e);
	}
	return {
		items,
		...(typeof v.next_cursor === 'string' && v.next_cursor !== ''
			? { nextCursor: v.next_cursor }
			: {})
	};
}

export function toBucket(v: unknown): DeniedBucket | null {
	if (!isRecord(v)) return null;
	const { id, kind, bucket_start, client_net, action, route_key, method, code, count } = v;
	if (typeof id !== 'number' || (kind !== 'denial' && kind !== 'suppressed')) return null;
	if (!isStr(bucket_start) || !isStr(client_net) || !isStr(action) || !isStr(route_key))
		return null;
	if (!isStr(method) || !isStr(code) || typeof count !== 'number') return null;
	if (!isStr(v.first_at) || !isStr(v.last_at)) return null;
	const actor = toActor(v.actor);
	if (actor === null) return null;
	return {
		id,
		kind,
		bucketStart: bucket_start,
		...(actor ? { actor } : {}),
		clientNet: client_net,
		action,
		routeKey: route_key,
		method,
		code,
		count,
		firstAt: v.first_at,
		lastAt: v.last_at
	};
}

export function toDeniedPage(v: unknown): DeniedPage | null {
	if (!isRecord(v) || !Array.isArray(v.items)) return null;
	const items: DeniedBucket[] = [];
	for (const it of v.items) {
		const b = toBucket(it);
		if (!b) return null;
		items.push(b);
	}
	return {
		items,
		...(typeof v.next_cursor === 'string' && v.next_cursor !== ''
			? { nextCursor: v.next_cursor }
			: {})
	};
}

export function auditSearch(q: AuditQuery): string {
	const p = new URLSearchParams({ limit: String(q.limit ?? 50) });
	if (q.cursor) p.set('cursor', q.cursor);
	if (q.action) p.set('action', q.action);
	if (q.result) p.set('result', q.result);
	if (q.actorId) p.set('actor_id', q.actorId);
	if (q.hostId) p.set('host_id', q.hostId);
	if (q.since) p.set('since', q.since);
	if (q.until) p.set('until', q.until);
	return p.toString();
}

export function listAudit(r: Requester, q: AuditQuery = {}): Promise<ApiResult<AuditPage>> {
	return call(r, 'GET', `/api/v1/audit?${auditSearch(q)}`, { parse: toAuditPage });
}

export function listDenied(
	r: Requester,
	q: Pick<AuditQuery, 'limit' | 'cursor' | 'actorId' | 'since' | 'until'> = {}
): Promise<ApiResult<DeniedPage>> {
	return call(r, 'GET', `/api/v1/audit/denied?${auditSearch(q)}`, { parse: toDeniedPage });
}
