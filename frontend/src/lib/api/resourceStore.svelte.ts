// Reactive holder of one API resource. All the state rules live in resource.ts; this class only
// runs the load and keeps the latest state. Loads are GET only, so repeating one is always safe.
import { LOADING, reduceResource, type ResourceState } from './resource';
import type { CallResult } from './system';

export class ResourceStore<T> {
	state = $state<ResourceState<T>>(LOADING);
	/** A load is in flight (the previous state stays visible meanwhile). */
	refreshing = $state(false);
	#load: () => Promise<CallResult<T>>;

	constructor(load: () => Promise<CallResult<T>>) {
		this.#load = load;
	}

	async refresh(): Promise<void> {
		if (this.refreshing) return;
		this.refreshing = true;
		try {
			const result = await this.#load();
			this.state = reduceResource(this.state, result, Date.now());
		} finally {
			this.refreshing = false;
		}
	}

	/** Replaces the state after a successful write whose response carries the new value. */
	set(data: T): void {
		this.state = { kind: 'ok', data, at: Date.now() };
	}
}
