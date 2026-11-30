// Reactive paged list for the audit screens: first page, "Pokaż więcej" appends, a failed refresh
// keeps the last good data as stale (resource.ts). GET only, so a retry never repeats a mutation.
import type { ApiResult } from '../api/client';
import { LOADING, reduceResource, type ResourceState } from '../api/resource';
import { toCallResult } from '../hosts/adapt';

export interface Paged<T> {
	items: T[];
	next?: string;
}

export class PagedStore<T> {
	state = $state<ResourceState<Paged<T>>>(LOADING);
	refreshing = $state(false);
	loadingMore = $state(false);
	moreFailed = $state(false);

	#fetch: (cursor: string | undefined) => Promise<ApiResult<{ items: T[]; nextCursor?: string }>>;
	#key: (x: T) => string;
	#gen = 0;

	constructor(
		fetchPage: (
			cursor: string | undefined
		) => Promise<ApiResult<{ items: T[]; nextCursor?: string }>>,
		key: (x: T) => string
	) {
		this.#fetch = fetchPage;
		this.#key = key;
	}

	/** Shows loading and reads the first page (new filters). */
	async reset(
		fetchPage?: (
			cursor: string | undefined
		) => Promise<ApiResult<{ items: T[]; nextCursor?: string }>>
	): Promise<void> {
		if (fetchPage) this.#fetch = fetchPage;
		this.state = LOADING;
		this.moreFailed = false;
		await this.refresh();
	}

	async refresh(): Promise<void> {
		const gen = ++this.#gen;
		this.moreFailed = false;
		this.refreshing = true;
		try {
			const res = await this.#fetch(undefined);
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
			const res = await this.#fetch(s.data.next);
			if (gen !== this.#gen) return;
			if (!res.ok) {
				this.moreFailed = true;
				return;
			}
			const have = new Set(s.data.items.map(this.#key));
			this.state = {
				kind: 'ok',
				at: Date.now(),
				data: {
					items: [...s.data.items, ...res.data.items.filter((x) => !have.has(this.#key(x)))],
					next: res.data.nextCursor
				}
			};
		} finally {
			this.loadingMore = false;
		}
	}
}
