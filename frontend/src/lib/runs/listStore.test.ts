import { describe, expect, it } from 'vitest';
import { RunList } from './listStore.svelte';

const item = (id: string) => ({
	id,
	plan_id: 'p',
	created_by: 'u',
	state: 'queued',
	created_at: '2026-03-04T05:06:07Z'
});
const json = (b: unknown, status = 200): Response =>
	new Response(JSON.stringify(b), { status, headers: { 'Content-Type': 'application/json' } });

describe('RunList', () => {
	it('sends the state filter, pages with the cursor and drops duplicates', async () => {
		const seen: string[] = [];
		const l = new RunList(
			{
				fetch: async (path: string) => {
					seen.push(path);
					return path.includes('cursor=c1')
						? json({ items: [item('b'), item('a')] })
						: json({ items: [item('a')], next_cursor: 'c1' });
				}
			},
			'running'
		);
		await l.reset('running');
		await l.more();
		expect(seen[0]).toContain('state=running');
		expect(seen[1]).toContain('cursor=c1');
		expect(seen[1]).toContain('state=running');
		const s = l.state;
		expect(s.kind === 'ok' && s.data.items.map((x) => x.id)).toEqual(['a', 'b']);
	});
	it('keeps the last page as stale when a refresh fails and reports forbidden', async () => {
		let n = 0;
		const l = new RunList({
			fetch: async () => (n++ === 0 ? json({ items: [item('a')] }) : json({ code: 'x' }, 500))
		});
		await l.reset();
		await l.refresh();
		expect(l.state.kind).toBe('stale');
		const f = new RunList({
			fetch: async () => json({ code: 'forbidden', message: '', request_id: 'r' }, 403)
		});
		await f.reset();
		expect(f.state.kind).toBe('forbidden');
	});
});
