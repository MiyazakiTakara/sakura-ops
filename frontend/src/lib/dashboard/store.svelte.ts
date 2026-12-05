// Loads the sources of the dashboard and the host list's attention filter, each with its own
// resource state (loading / ok / stale / forbidden / refused / unreachable), so one failing source
// never hides the others and old data is only ever shown as stale. GET only: a retry repeats no
// mutation. The sources are the existing, server-authorised endpoints; there is no aggregate
// endpoint yet, so the number of hosts read in detail is bounded (and the bound is shown).
import { getHostAgent, type HostAgent } from '../api/agents';
import type { ApiFailure, Requester } from '../api/client';
import type { CallResult } from '../api/system';
import { listRecentEnrollments, type Enrollment } from '../api/enrollments';
import { listHosts, type Host } from '../api/hosts';
import { getHostResources, type HostResources } from '../api/hostResources';
import { LOADING, dataOf, reduceResource, type ResourceState } from '../api/resource';
import { listRuns, type Run } from '../api/runs';
import { toCallResult } from '../hosts/adapt';
import { computeAttention, type AttentionItem } from './attention';

/** Hosts read per page and the pages read (the dashboard reads at most MAX_HOSTS). */
export const HOST_PAGE = 100;
export const MAX_HOSTS = 200;
/** Active hosts whose agent record is read (one request each), and how many run at once. */
export const MAX_AGENT_READS = 60;
const AGENT_CONCURRENCY = 5;

export interface HostsData {
	items: Host[];
	/** More hosts exist than were read. */
	truncated: boolean;
}
export interface AgentsData {
	byHost: Record<string, HostAgent | undefined>;
	/** Active hosts whose agent could not be read (any error). */
	failed: number;
	/** Active hosts left unread because of MAX_AGENT_READS. */
	skipped: number;
}

export interface ResourcesData {
	byHost: Record<string, HostResources | undefined>;
	/** Active hosts whose observation could not be read (any error). */
	failed: number;
}

export type SourceId = 'hosts' | 'agents' | 'invites' | 'runs';

export class DashboardStore {
	hosts = $state<ResourceState<HostsData>>(LOADING);
	agents = $state<ResourceState<AgentsData>>(LOADING);
	resources = $state<ResourceState<ResourcesData>>(LOADING);
	/** Null: not requested because the session hints that the account has no enrollment.manage. */
	invites = $state<ResourceState<Enrollment[]> | null>(LOADING);
	runs = $state<ResourceState<Run[]>>(LOADING);
	now = $state(Date.now());
	refreshing = $state(false);

	#r: Requester;
	#canInvites: () => boolean;
	#gen = 0;

	constructor(r: Requester, canInvites: () => boolean) {
		this.#r = r;
		this.#canInvites = canInvites;
	}

	readonly items = $derived.by<AttentionItem[]>(() => {
		const hosts = dataOf(this.hosts);
		if (!hosts) return [];
		return computeAttention({
			hosts: hosts.items,
			agents: dataOf(this.agents)?.byHost ?? {},
			resources: dataOf(this.resources)?.byHost ?? {},
			enrollments: this.invites ? (dataOf(this.invites) ?? null) : null,
			runs: dataOf(this.runs),
			now: this.now
		});
	});

	/** Reads every source again. Failed sources keep their last good data as stale. */
	async load(): Promise<void> {
		const gen = ++this.#gen;
		this.refreshing = true;
		try {
			const wantInvites = this.#canInvites();
			if (!wantInvites) this.invites = null;
			else if (this.invites === null) this.invites = LOADING;
			const [hostsRes] = await Promise.all([
				this.#loadHosts(gen),
				this.#loadRuns(gen),
				wantInvites ? this.#loadInvites(gen) : Promise.resolve()
			]);
			if (gen !== this.#gen) return;
			await Promise.all([this.#loadAgents(gen, hostsRes), this.#loadResources(gen, hostsRes)]);
		} finally {
			if (gen === this.#gen) {
				this.now = Date.now();
				this.refreshing = false;
			}
		}
	}

	async #loadHosts(gen: number): Promise<Host[] | null> {
		const items: Host[] = [];
		let cursor: string | undefined;
		let truncated = false;
		for (;;) {
			const res = await listHosts(this.#r, {
				limit: HOST_PAGE,
				excludeRetired: true,
				...(cursor ? { cursor } : {})
			});
			if (gen !== this.#gen) return null;
			if (!res.ok) {
				this.hosts = reduceResource(this.hosts, toCallResult(res), Date.now());
				return null;
			}
			items.push(...res.data.items);
			cursor = res.data.nextCursor;
			if (!cursor) break;
			if (items.length >= MAX_HOSTS) {
				truncated = true;
				break;
			}
		}
		this.hosts = reduceResource(this.hosts, { ok: true, data: { items, truncated } }, Date.now());
		return items;
	}

	async #loadRuns(gen: number): Promise<void> {
		const res = await listRuns(this.#r, { limit: 50 });
		if (gen !== this.#gen) return;
		this.runs = reduceResource(
			this.runs,
			res.ok ? { ok: true as const, data: res.data.items } : toCallResult(res),
			Date.now()
		);
	}

	async #loadInvites(gen: number): Promise<void> {
		const res = await listRecentEnrollments(this.#r, 100);
		if (gen !== this.#gen) return;
		this.invites = reduceResource(this.invites ?? LOADING, toCallResult(res), Date.now());
	}

	async #loadAgents(gen: number, hosts: Host[] | null): Promise<void> {
		if (hosts === null) {
			// Hosts failed: agents cannot be matched to anything. Keep what is there, as stale if it was good.
			return;
		}
		const active = hosts.filter((h) => h.state === 'active');
		const todo = active.slice(0, MAX_AGENT_READS);
		const byHost: Record<string, HostAgent | undefined> = {};
		let failed = 0;
		let firstFailure: ApiFailure | null = null;
		let next = 0;
		const worker = async (): Promise<void> => {
			while (next < todo.length) {
				const h = todo[next++]!;
				const res = await getHostAgent(this.#r, h.id);
				if (gen !== this.#gen) return;
				if (res.ok) byHost[h.id] = res.data;
				else {
					failed++;
					firstFailure ??= res;
				}
			}
		};
		await Promise.all(Array.from({ length: Math.min(AGENT_CONCURRENCY, todo.length) }, worker));
		if (gen !== this.#gen) return;
		const skipped = active.length - todo.length;
		const data: AgentsData = { byHost, failed, skipped };
		// Every read failed: the source failed (403 stays forbidden). Some failed: the data is shown, the count is stated.
		const res: CallResult<AgentsData> =
			todo.length > 0 && failed === todo.length && firstFailure
				? toCallResult<AgentsData>(firstFailure)
				: { ok: true, data };
		this.agents = reduceResource(this.agents, res, Date.now());
	}

	/** The last stored observation of each active host (one GET each, like the agents). A failure leaves that host without an item. */
	async #loadResources(gen: number, hosts: Host[] | null): Promise<void> {
		if (hosts === null) return;
		const todo = hosts.filter((h) => h.state === 'active').slice(0, MAX_AGENT_READS);
		const byHost: Record<string, HostResources | undefined> = {};
		let failed = 0;
		let firstFailure: ApiFailure | null = null;
		let next = 0;
		const worker = async (): Promise<void> => {
			while (next < todo.length) {
				const h = todo[next++]!;
				const res = await getHostResources(this.#r, h.id);
				if (gen !== this.#gen) return;
				if (res.ok) byHost[h.id] = res.data;
				else {
					failed++;
					firstFailure ??= res;
				}
			}
		};
		await Promise.all(Array.from({ length: Math.min(AGENT_CONCURRENCY, todo.length) }, worker));
		if (gen !== this.#gen) return;
		const res: CallResult<ResourcesData> =
			todo.length > 0 && failed === todo.length && firstFailure
				? toCallResult<ResourcesData>(firstFailure)
				: { ok: true, data: { byHost, failed } };
		this.resources = reduceResource(this.resources, res, Date.now());
	}
}
