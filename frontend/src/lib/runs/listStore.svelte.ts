// Reactive list of the caller's runs for /runs. GET only; the state filter is applied by the server before paging.
import type { Requester } from '../api/client';
import { LOADING, reduceResource, type ResourceState } from '../api/resource';
import { listRuns, type Run, type RunState } from '../api/runs';
import { toCallResult } from '../hosts/adapt';

export interface RunListData {
	items: Run[];
	next?: string;
}

export const PAGE_SIZE = 50;

export class RunList {
	state = $state<ResourceState<RunListData>>(LOADING);
	refreshing = $state(false);
	loadingMore = $state(false);
	moreFailed = $state(false);

	#r: Requester;
	#filter: RunState | undefined;
	#gen = 0;

	constructor(r: Requester, filter?: RunState) {
		this.#r = r;
		this.#filter = filter;
	}

	async reset(filter?: RunState): Promise<void> {
		this.#filter = filter;
		this.state = LOADING;
		this.moreFailed = false;
		await this.#first();
	}

	async refresh(): Promise<void> {
		this.moreFailed = false;
		await this.#first();
	}

	async #first(): Promise<void> {
		const gen = ++this.#gen;
		this.refreshing = true;
		try {
			const res = await listRuns(this.#r, { state: this.#filter, limit: PAGE_SIZE });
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

	async more(): Promise<void> {
		const s = this.state;
		if (s.kind !== 'ok' || !s.data.next || this.loadingMore) return;
		const gen = this.#gen;
		this.loadingMore = true;
		this.moreFailed = false;
		try {
			const res = await listRuns(this.#r, {
				state: this.#filter,
				limit: PAGE_SIZE,
				cursor: s.data.next
			});
			if (gen !== this.#gen) return;
			if (!res.ok) {
				this.moreFailed = true;
				return;
			}
			const have = new Set(s.data.items.map((x) => x.id));
			this.state = {
				kind: 'ok',
				at: Date.now(),
				data: {
					items: [...s.data.items, ...res.data.items.filter((x) => !have.has(x.id))],
					next: res.data.nextCursor
				}
			};
		} finally {
			this.loadingMore = false;
		}
	}
}
