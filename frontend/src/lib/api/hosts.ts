// Host registry calls (operations listHosts, createHost, getHost, updateHost, setHostEnv,
// suspendHost, resumeHost, retireHost, addHostToGroup, removeHostFromGroup). The server authorises
// and validates everything; the narrowing here only makes sure a body that does not match the
// contract is never rendered. Revisions are not kept: the ETag header is what a write needs.
import { call, isRecord, type ApiResult, type Requester } from './client';

export const HOST_ENVS = ['lab', 'prod'] as const;
export type HostEnv = (typeof HOST_ENVS)[number];
export const HOST_STATES = ['pending', 'active', 'suspended', 'retired'] as const;
export type HostState = (typeof HOST_STATES)[number];
export const HOST_REASONS = [
	'maintenance',
	'investigation',
	'decommissioned',
	'replaced',
	'registered_in_error',
	'other'
] as const;
export type HostReason = (typeof HOST_REASONS)[number];

export interface HostGroupRef {
	id: string;
	name: string;
}

export interface HostProfileRef {
	versionId: string;
	slug: string;
	version: number;
	/** The profile was retired after the assignment; the assignment stays. */
	retired: boolean;
}

export interface Host {
	id: string;
	alias: string;
	description: string;
	env: HostEnv;
	state: HostState;
	stateReason?: HostReason;
	tags: string[];
	groups: HostGroupRef[];
	/** Absent: the host has no profile. */
	profile?: HostProfileRef;
	createdAt: string;
	updatedAt: string;
	retiredAt?: string;
}

export interface HostPage {
	items: Host[];
	nextCursor?: string;
}

export interface HostQuery {
	limit?: number;
	cursor?: string;
	state?: HostState;
	env?: HostEnv;
	groupId?: string;
	tag?: string;
	q?: string;
	/** Leave retired hosts out (server side, before paging). */
	excludeRetired?: boolean;
}

function oneOf<T extends string>(list: readonly T[], v: unknown): v is T {
	return typeof v === 'string' && (list as readonly string[]).includes(v);
}

export function toHost(v: unknown): Host | null {
	if (!isRecord(v)) return null;
	const { id, alias, description, env, state, tags, groups, created_at, updated_at } = v;
	if (typeof id !== 'string' || id === '' || typeof alias !== 'string' || alias === '') return null;
	if (typeof description !== 'string') return null;
	if (!oneOf(HOST_ENVS, env) || !oneOf(HOST_STATES, state)) return null;
	if (!Array.isArray(tags) || !tags.every((t) => typeof t === 'string')) return null;
	if (!Array.isArray(groups)) return null;
	if (typeof created_at !== 'string' || typeof updated_at !== 'string') return null;
	const refs: HostGroupRef[] = [];
	for (const g of groups) {
		if (!isRecord(g) || typeof g.id !== 'string' || typeof g.name !== 'string') return null;
		refs.push({ id: g.id, name: g.name });
	}
	if (v.state_reason !== undefined && !oneOf(HOST_REASONS, v.state_reason)) return null;
	if (v.retired_at !== undefined && typeof v.retired_at !== 'string') return null;
	let profile: HostProfileRef | undefined;
	if (v.profile !== undefined) {
		const pr = v.profile;
		if (
			!isRecord(pr) ||
			typeof pr.version_id !== 'string' ||
			typeof pr.slug !== 'string' ||
			typeof pr.version !== 'number' ||
			typeof pr.retired !== 'boolean'
		)
			return null;
		profile = { versionId: pr.version_id, slug: pr.slug, version: pr.version, retired: pr.retired };
	}
	return {
		id,
		alias,
		description,
		env,
		state,
		tags: tags as string[],
		groups: refs,
		...(profile ? { profile } : {}),
		createdAt: created_at,
		updatedAt: updated_at,
		...(v.state_reason !== undefined ? { stateReason: v.state_reason as HostReason } : {}),
		...(v.retired_at !== undefined ? { retiredAt: v.retired_at as string } : {})
	};
}

export function toHostPage(v: unknown): HostPage | null {
	if (!isRecord(v) || !Array.isArray(v.items)) return null;
	const items: Host[] = [];
	for (const it of v.items) {
		const h = toHost(it);
		if (!h) return null;
		items.push(h);
	}
	return {
		items,
		...(typeof v.next_cursor === 'string' && v.next_cursor !== ''
			? { nextCursor: v.next_cursor }
			: {})
	};
}

const enc = encodeURIComponent;

export function listHosts(r: Requester, q: HostQuery = {}): Promise<ApiResult<HostPage>> {
	const p = new URLSearchParams({ limit: String(q.limit ?? 50) });
	if (q.cursor) p.set('cursor', q.cursor);
	if (q.state) p.set('state', q.state);
	if (q.env) p.set('env', q.env);
	if (q.groupId) p.set('group_id', q.groupId);
	if (q.tag) p.set('tag', q.tag);
	if (q.q) p.set('q', q.q);
	if (q.excludeRetired) p.set('exclude_retired', 'true');
	return call(r, 'GET', `/api/v1/hosts?${p}`, { parse: toHostPage });
}

export function getHost(r: Requester, id: string): Promise<ApiResult<Host>> {
	return call(r, 'GET', `/api/v1/hosts/${enc(id)}`, { parse: toHost });
}

export function createHost(
	r: Requester,
	input: { alias: string; description: string; env: HostEnv; tags: string[] }
): Promise<ApiResult<Host>> {
	return call(r, 'POST', '/api/v1/hosts', { body: input, parse: toHost });
}

export function patchHost(
	r: Requester,
	id: string,
	etag: string,
	patch: { alias?: string; description?: string; tags?: string[] }
): Promise<ApiResult<Host>> {
	return call(r, 'PATCH', `/api/v1/hosts/${enc(id)}`, {
		body: patch,
		headers: { 'If-Match': etag },
		parse: toHost
	});
}

export function setHostEnv(
	r: Requester,
	id: string,
	etag: string,
	env: HostEnv
): Promise<ApiResult<Host>> {
	return call(r, 'PUT', `/api/v1/hosts/${enc(id)}/env`, {
		body: { env },
		headers: { 'If-Match': etag },
		parse: toHost
	});
}

export function suspendHost(
	r: Requester,
	id: string,
	reason: HostReason
): Promise<ApiResult<Host>> {
	return call(r, 'POST', `/api/v1/hosts/${enc(id)}/suspend`, { body: { reason }, parse: toHost });
}

export function resumeHost(r: Requester, id: string): Promise<ApiResult<Host>> {
	return call(r, 'POST', `/api/v1/hosts/${enc(id)}/resume`, { parse: toHost });
}

export function retireHost(r: Requester, id: string, reason: HostReason): Promise<ApiResult<Host>> {
	return call(r, 'POST', `/api/v1/hosts/${enc(id)}/retire`, { body: { reason }, parse: toHost });
}

export function addHostToGroup(
	r: Requester,
	id: string,
	groupId: string
): Promise<ApiResult<Host>> {
	return call(r, 'PUT', `/api/v1/hosts/${enc(id)}/groups/${enc(groupId)}`, { parse: toHost });
}

export function removeHostFromGroup(
	r: Requester,
	id: string,
	groupId: string
): Promise<ApiResult<Host>> {
	return call(r, 'DELETE', `/api/v1/hosts/${enc(id)}/groups/${enc(groupId)}`, { parse: toHost });
}

export const FACTS_ARCHS = ['amd64', 'arm64', '386', 'arm', 'ppc64le', 's390x', 'riscv64'] as const;

/**
 * The last known facts of a host (GET /api/v1/hosts/{id}/facts). `collected: false` means no linux.facts command has
 * succeeded completely yet: there is nothing else to show and nothing is invented.
 */
export type HostFacts =
	| { collected: false; hostId: string }
	| {
			collected: true;
			hostId: string;
			osId: string;
			osVersion: string;
			kernel: string;
			arch: string;
			/** Uptime at `observedAt`, not now. */
			uptimeSeconds: number;
			bootId: string;
			/** The agent's clock. */
			observedAt: string;
			/** The hub's clock; freshness is judged by it. */
			receivedAt: string;
			stale: boolean;
			staleAfterSeconds: number;
	  };

export function toHostFacts(v: unknown): HostFacts | null {
	if (!isRecord(v) || typeof v.host_id !== 'string' || v.host_id === '') return null;
	if (v.collected === false) return { collected: false, hostId: v.host_id };
	if (v.collected !== true) return null;
	const s = (x: unknown): x is string => typeof x === 'string' && x !== '';
	const { os_id, os_version, kernel, arch, boot_id, observed_at, received_at } = v;
	if (
		!s(os_id) ||
		!s(os_version) ||
		!s(kernel) ||
		!s(boot_id) ||
		!s(observed_at) ||
		!s(received_at)
	)
		return null;
	if (!oneOf(FACTS_ARCHS, arch)) return null;
	const up = v.uptime_seconds;
	const after = v.stale_after_seconds;
	if (typeof up !== 'number' || !Number.isInteger(up) || up < 0) return null;
	if (typeof after !== 'number' || !Number.isInteger(after) || after <= 0) return null;
	if (typeof v.stale !== 'boolean') return null;
	return {
		collected: true,
		hostId: v.host_id,
		osId: os_id,
		osVersion: os_version,
		kernel,
		arch,
		uptimeSeconds: up,
		bootId: boot_id,
		observedAt: observed_at,
		receivedAt: received_at,
		stale: v.stale,
		staleAfterSeconds: after
	};
}

export function getHostFacts(r: Requester, id: string): Promise<ApiResult<HostFacts>> {
	return call(r, 'GET', `/api/v1/hosts/${enc(id)}/facts`, { parse: toHostFacts });
}
