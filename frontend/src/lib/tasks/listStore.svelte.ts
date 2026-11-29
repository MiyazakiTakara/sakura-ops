// Reactive catalog list for /tasks. Loads are GET only, so a retry never repeats a mutation.
// Every filter is applied by the server (including retired tasks, which it hides by default); the
// cursor of the last page decides whether "Pokaż więcej" exists. A response that arrives for an
// older filter set is dropped (generation counter).
import type { Requester } from '../api/client';
import { LOADING, reduceResource, type ResourceState } from '../api/resource';
import { listTasks, type CatalogItem } from '../api/tasks';
import { toCallResult } from '../hosts/adapt';
import { toApiQuery, type TaskFilters } from './model';

export interface CatalogData {
	items: CatalogItem[];
	next?: string;
}

export const PAGE_SIZE = 50;

export class TaskList {
	state = $state<ResourceState<CatalogData>>(LOADING);
	refreshing = $state(false);
	loadingMore = $state(false);
	moreFailed = $state(false);

	#r: Requester;
	#filters: TaskFilters;
	#gen = 0;

	constructor(r: Requester, filters: TaskFilters) {
		this.#r = r;
		this.#filters = filters;
	}

	/** Shows loading and reads the first page for new filters. */
	async reset(filters: TaskFilters): Promise<void> {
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
			const res = await listTasks(this.#r, { ...toApiQuery(this.#filters), limit: PAGE_SIZE });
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
			const res = await listTasks(this.#r, {
				...toApiQuery(this.#filters),
				limit: PAGE_SIZE,
				cursor: s.data.next
			});
			if (gen !== this.#gen) return;
			if (!res.ok) {
				this.moreFailed = true;
				return;
			}
			const have = new Set(s.data.items.map((t) => t.slug));
			this.state = {
				kind: 'ok',
				at: Date.now(),
				data: {
					items: [...s.data.items, ...res.data.items.filter((t) => !have.has(t.slug))],
					next: res.data.nextCursor
				}
			};
		} finally {
			this.loadingMore = false;
		}
	}
}
