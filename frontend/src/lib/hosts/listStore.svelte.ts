// Reactive list of hosts for /servers and the skr-independent GUI. Loads are GET only, so a retry
// never repeats a mutation. Filters are applied by the server; the only client-side filter is the
// "retired hidden by default" rule, because the API has no "not retired" state filter. When that
// rule hides a whole page while more pages exist, the next pages are fetched (bounded) so the user
// is not shown an empty list that is not really empty.
import { listHosts, type Host } from '../api/hosts';
import type { Requester } from '../api/client';
import { LOADING, reduceResource, type ResourceState } from '../api/resource';
import { toCallResult } from './adapt';
import { showsRetired, toApiQuery, visibleHosts, type HostFilters } from './model';

export interface HostListData {
	items: Host[];
	next?: string;
}

export const PAGE_SIZE = 50;
const MAX_AUTO_PAGES = 5;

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
			await this.#fillHidden(gen);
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
			await this.#fillHidden(gen);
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

	async #fillHidden(gen: number): Promise<void> {
		if (showsRetired(this.#filters)) return;
		for (let i = 0; i < MAX_AUTO_PAGES; i++) {
			const s = this.state;
			if (gen !== this.#gen || s.kind !== 'ok' || !s.data.next) return;
			if (visibleHosts(s.data.items, this.#filters).length > 0) return;
			await this.#append(gen);
			if (this.moreFailed) return;
		}
	}
}
