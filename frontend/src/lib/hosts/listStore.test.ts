import { describe, expect, it } from 'vitest';
import type { Requester } from '../api/client';
import { HostList } from './listStore.svelte';
import { NO_FILTERS } from './model';

const mk = (alias: string, state = 'active') => ({
	id: `00000000-0000-4000-8000-${alias.padStart(12, '0')}`,
	alias,
	description: '',
	env: 'lab',
	state,
	tags: [],
	groups: [],
	metadata_rev: 1,
	policy_rev: 1,
	created_at: '2026-01-01T00:00:00Z',
	updated_at: '2026-01-01T00:00:00Z'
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

describe('HostList', () => {
	it('loads the first page with the filters in the query', async () => {
		const { r, paths } = server([{ items: [mk('a1')] }]);
		const l = new HostList(r, NO_FILTERS);
		await l.reset({ ...NO_FILTERS, q: 'a', env: 'lab' });
		expect(l.state.kind).toBe('ok');
		expect(paths[0]).toContain('q=a');
		expect(paths[0]).toContain('env=lab');
	});
	it('appends the next page and de-duplicates', async () => {
		const { r, paths } = server([
			{ items: [mk('a1')], next: 'c2' },
			{ items: [mk('a1'), mk('a2')] }
		]);
		const l = new HostList(r, NO_FILTERS);
		await l.reset(NO_FILTERS);
		await l.more();
		expect(paths[1]).toContain('cursor=c2');
		expect(l.state.kind === 'ok' && l.state.data.items.map((h) => h.alias)).toEqual(['a1', 'a2']);
		expect(l.state.kind === 'ok' && l.state.data.next).toBeUndefined();
	});
	it('fetches on when the retired-hidden rule empties a page that has a successor', async () => {
		const { r, paths } = server([
			{ items: [mk('r1', 'retired')], next: 'c2' },
			{ items: [mk('a2')] }
		]);
		const l = new HostList(r, NO_FILTERS);
		await l.reset(NO_FILTERS);
		expect(paths).toHaveLength(2);
		expect(l.state.kind === 'ok' && l.state.data.items).toHaveLength(2);
	});
	it('does not auto-fetch when retired hosts are shown', async () => {
		const { r, paths } = server([{ items: [mk('r1', 'retired')], next: 'c2' }]);
		const l = new HostList(r, NO_FILTERS);
		await l.reset({ ...NO_FILTERS, retired: true });
		expect(paths).toHaveLength(1);
	});
	it('403 is forbidden and drops data; other failures keep it as stale', async () => {
		const { r } = server([{ items: [mk('a1')] }, { status: 500 }, { status: 403 }]);
		const l = new HostList(r, NO_FILTERS);
		await l.reset(NO_FILTERS);
		await l.refresh();
		expect(l.state.kind).toBe('stale');
		await l.refresh();
		expect(l.state.kind).toBe('forbidden');
	});
	it('a failed second page is flagged and keeps the first page', async () => {
		const { r } = server([{ items: [mk('a1')], next: 'c2' }, { status: 500 }]);
		const l = new HostList(r, NO_FILTERS);
		await l.reset(NO_FILTERS);
		await l.more();
		expect(l.moreFailed).toBe(true);
		expect(l.state.kind === 'ok' && l.state.data.items).toHaveLength(1);
	});
	it('a new filter shows loading, not the old list as stale', async () => {
		const { r } = server([{ items: [mk('a1')] }, { status: 500 }]);
		const l = new HostList(r, NO_FILTERS);
		await l.reset(NO_FILTERS);
		await l.reset({ ...NO_FILTERS, q: 'b' });
		expect(l.state.kind).toBe('refused');
	});
});

describe('HostList auto-fetch stops cleanly', () => {
	it('after 5 extra pages of only retired hosts it stops and keeps the cursor', async () => {
		const { r, paths } = server([{ items: [mk('r1', 'retired')], next: 'c' }]);
		const l = new HostList(r, NO_FILTERS);
		await l.reset(NO_FILTERS);
		expect(paths).toHaveLength(6);
		expect(l.state.kind === 'ok' && l.state.data.next).toBe('c');
		expect(l.moreFailed).toBe(false);
	});
});
