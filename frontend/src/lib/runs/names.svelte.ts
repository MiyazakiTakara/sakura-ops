// Host aliases for screens that only hold host ids (plans and runs list ids). Resolved with GET /hosts/{id}, four at a
// time; a host the caller cannot read (or a failed read) falls back to the short id, never to a guess.
import type { Requester } from '../api/client';
import { getHost } from '../api/hosts';

export class HostNames {
	map = $state<Record<string, string>>({});

	name = (id: string): string => this.map[id] ?? id.slice(0, 8);

	async resolve(r: Requester, ids: readonly string[]): Promise<void> {
		const todo = [...new Set(ids)].filter((h) => !(h in this.map));
		for (let i = 0; i < todo.length; i += 4) {
			await Promise.all(
				todo.slice(i, i + 4).map(async (h) => {
					const res = await getHost(r, h);
					this.map[h] = res.ok ? res.data.alias : h.slice(0, 8);
				})
			);
		}
	}
}
