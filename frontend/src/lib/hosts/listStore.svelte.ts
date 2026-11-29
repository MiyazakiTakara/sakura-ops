// Reactive list of hosts for /servers and the skr-independent GUI. Loads are GET only, so a retry
// never repeats a mutation. Every filter, "retired hidden by default" included (exclude_retired),
// is applied by the server before paging, so a page is never empty while more pages exist.
import { listHosts, type Host } from '../api/hosts';
import type { Requester } from '../api/client';
import { LOADING, reduceResource, type ResourceState } from '../api/resource';
import { toCallResult } from './adapt';
import { toApiQuery, type HostFilters } from './model';

export interface HostListData {
	items: Host[];
	next?: string;
}

export const PAGE_SIZE = 50;

export class HostList {
	state = $state<ResourceState<HostListData>>(LOADING);
	refreshing = $state(false);
	loadingMore = $state(false);
	moreFailed = $state(false);

	#r: Requester;
	#filters: HostFilters;
	#gen = 0;

	constructor(r: Requester, filters: HostFilters) {
		this.#r = r;
		this.#filters = filters;
	}

	/** Shows loading and reads the first page for new filters. */
	async reset(filters: HostFilters): Promise<void> {
		this.#filters = filters;
		this.state = LOADING;
		this.moreFailed = false;
		await this.#first();
	}

	/** Re-reads the first page, keeping the last good data (as stale) when it fails. */
	async refresh(): Promise<void> {
		this.moreFailed = false;
		await this.#first();
	}

	async #first(): Promise<void> {
		const gen = ++this.#gen;
		this.refreshing = true;
		try {
			const res = await listHosts(this.#r, { ...toApiQuery(this.#filters), limit: PAGE_SIZE });
			if (gen !== this.#gen) return;
			this.state = reduceResource(
				this.state,
				toCallResult(
					res.ok ? { ...res, data: { items: res.data.items, next: res.data.nextCursor } } : res
				),
				Date.now()
			);
		} finally {
			if (gen === this.#gen) this.refreshing = false;
		}
	}

	/** Appends the next page. */
	async more(): Promise<void> {
		const s = this.state;
		if (s.kind !== 'ok' || !s.data.next || this.loadingMore) return;
		const gen = this.#gen;
		this.loadingMore = true;
		this.moreFailed = false;
		try {
			await this.#append(gen);
		} finally {
			this.loadingMore = false;
		}
	}

	async #append(gen: number): Promise<void> {
		const s = this.state;
		if (s.kind !== 'ok' || !s.data.next) return;
		const res = await listHosts(this.#r, {
			...toApiQuery(this.#filters),
			limit: PAGE_SIZE,
			cursor: s.data.next
		});
		if (gen !== this.#gen) return;
		if (!res.ok) {
			this.moreFailed = true;
			return;
		}
		const have = new Set(s.data.items.map((h) => h.id));
		this.state = {
			kind: 'ok',
			at: Date.now(),
			data: {
				items: [...s.data.items, ...res.data.items.filter((h) => !have.has(h.id))],
				next: res.data.nextCursor
			}
		};
	}
}
