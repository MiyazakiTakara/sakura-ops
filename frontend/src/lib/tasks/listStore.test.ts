import { describe, expect, it } from 'vitest';
import type { Requester } from '../api/client';
import { TaskList } from './listStore.svelte';
import { NO_FILTERS } from './model';

const item = (slug: string) => ({
	slug,
	source: 'builtin',
	name: slug,
	latest_version: 1,
	digest: `sha256:${'a'.repeat(64)}`,
	risk: 'D0',
	availability: { runnable: false, reason: 'adapter_not_accepted' },
	retired: false,
	published_at: '2026-01-01T00:00:00Z'
});

function server(pages: Array<{ status?: number; items?: unknown[]; next?: string }>) {
	const paths: string[] = [];
	const r: Requester = {
		fetch: async (path) => {
			paths.push(path);
			const p = pages[Math.min(paths.length - 1, pages.length - 1)]!;
			const status = p.status ?? 200;
			const body =
				status === 200
					? { items: p.items ?? [], ...(p.next ? { next_cursor: p.next } : {}) }
					: { code: status === 403 ? 'forbidden' : 'oops', message: 'm', request_id: 'r1' };
			return new Response(JSON.stringify(body), {
				status,
				headers: { 'Content-Type': 'application/json' }
			});
		}
	};
	return { r, paths };
}

describe('TaskList', () => {
	it('sends the filters to the server, including retired', async () => {
		const { r, paths } = server([{ items: [item('a')] }]);
		const l = new TaskList(r, NO_FILTERS);
		await l.reset({ source: 'custom', risk: 'Z1', q: 'ab', retired: true });
		expect(l.state.kind).toBe('ok');
		for (const part of ['source=custom', 'risk=Z1', 'q=ab', 'include_retired=true']) {
			expect(paths[0]).toContain(part);
		}
	});

	it('appends the next page with the cursor and de-duplicates', async () => {
		const { r, paths } = server([
			{ items: [item('a'), item('b')], next: 'c1' },
			{ items: [item('b'), item('c')] }
		]);
		const l = new TaskList(r, NO_FILTERS);
		await l.reset(NO_FILTERS);
		await l.more();
		expect(paths[1]).toContain('cursor=c1');
		if (l.state.kind !== 'ok') throw new Error('not ok');
		expect(l.state.data.items.map((t) => t.slug)).toEqual(['a', 'b', 'c']);
		expect(l.state.data.next).toBeUndefined();
	});

	it('a failed next page keeps the list and says so', async () => {
		const { r } = server([{ items: [item('a')], next: 'c1' }, { status: 500 }]);
		const l = new TaskList(r, NO_FILTERS);
		await l.reset(NO_FILTERS);
		await l.more();
		expect(l.moreFailed).toBe(true);
		expect(l.state.kind).toBe('ok');
	});

	it('403 is forbidden, never stale data', async () => {
		const { r } = server([{ items: [item('a')] }, { status: 403 }]);
		const l = new TaskList(r, NO_FILTERS);
		await l.reset(NO_FILTERS);
		await l.refresh();
		expect(l.state.kind).toBe('forbidden');
	});

	it('another failure after a good read is stale', async () => {
		const { r } = server([{ items: [item('a')] }, { status: 500 }]);
		const l = new TaskList(r, NO_FILTERS);
		await l.reset(NO_FILTERS);
		await l.refresh();
		expect(l.state.kind).toBe('stale');
	});
});
