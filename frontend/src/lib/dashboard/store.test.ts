import { describe, expect, it } from 'vitest';
import type { Requester } from '../api/client';
import { DashboardStore, MAX_AGENT_READS } from './store.svelte';

const host = (n: number, state = 'active') => ({
	id: `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`,
	alias: `h${n}`,
	description: '',
	env: 'lab',
	state,
	tags: [],
	groups: [],
	created_at: '2026-01-01T00:00:00Z',
	updated_at: '2026-01-01T00:00:00Z'
});

const json = (status: number, body: unknown) =>
	new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
const err = (status: number) =>
	json(status, { code: status === 403 ? 'forbidden' : 'oops', message: 'm', request_id: 'r1' });

function hub(routes: {
	hosts?: () => Response;
	agent?: (id: string) => Response;
	invites?: () => Response;
	runs?: () => Response;
}) {
	const paths: string[] = [];
	const r: Requester = {
		fetch: async (path) => {
			paths.push(path);
			if (path.startsWith('/api/v1/hosts?')) return routes.hosts?.() ?? json(200, { items: [] });
			const m = /^\/api\/v1\/hosts\/([^/]+)\/agent$/.exec(path);
			if (m) return routes.agent?.(m[1]!) ?? json(200, { host_id: m[1], identities: [] });
			if (path.startsWith('/api/v1/enrollments'))
				return routes.invites?.() ?? json(200, { items: [] });
			if (path.startsWith('/api/v1/runs')) return routes.runs?.() ?? json(200, { items: [] });
			return err(404);
		}
	};
	return { r, paths };
}

describe('DashboardStore', () => {
	it('reads every source and derives items from real answers', async () => {
		const { r } = hub({ hosts: () => json(200, { items: [host(1, 'suspended')] }) });
		const s = new DashboardStore(r, () => true);
		await s.load();
		expect(s.hosts.kind).toBe('ok');
		expect(s.invites?.kind).toBe('ok');
		expect(s.items.map((i) => i.reason)).toEqual(['suspended']);
	});

	it('does not call the invite endpoint without the permission hint', async () => {
		const { r, paths } = hub({});
		const s = new DashboardStore(r, () => false);
		await s.load();
		expect(s.invites).toBeNull();
		expect(paths.some((p) => p.startsWith('/api/v1/enrollments'))).toBe(false);
	});

	it('keeps the other sources when one is forbidden, and never shows forbidden data as stale', async () => {
		const { r } = hub({
			hosts: () => json(200, { items: [host(1, 'suspended')] }),
			invites: () => err(403),
			runs: () => err(500)
		});
		const s = new DashboardStore(r, () => true);
		await s.load();
		expect(s.invites?.kind).toBe('forbidden');
		expect(s.runs.kind).toBe('refused');
		expect(s.items).toHaveLength(1);
	});

	it('shows hosts forbidden as forbidden with no items', async () => {
		const { r } = hub({ hosts: () => err(403) });
		const s = new DashboardStore(r, () => true);
		await s.load();
		expect(s.hosts.kind).toBe('forbidden');
		expect(s.items).toEqual([]);
	});

	it('marks the host list stale (not ok) when a refresh fails after a good read', async () => {
		let fail = false;
		const { r } = hub({ hosts: () => (fail ? err(500) : json(200, { items: [host(1)] })) });
		const s = new DashboardStore(r, () => true);
		await s.load();
		fail = true;
		await s.load();
		expect(s.hosts.kind).toBe('stale');
	});

	it('counts agent reads that failed and bounds the reads', async () => {
		const many = Array.from({ length: MAX_AGENT_READS + 3 }, (_, i) => host(i + 1));
		const { r, paths } = hub({
			hosts: () => json(200, { items: many }),
			agent: (id) => (id.endsWith('1') ? err(500) : json(200, { host_id: id, identities: [] }))
		});
		const s = new DashboardStore(r, () => true);
		await s.load();
		expect(paths.filter((p) => p.endsWith('/agent'))).toHaveLength(MAX_AGENT_READS);
		expect(s.agents.kind).toBe('ok');
		if (s.agents.kind === 'ok') {
			expect(s.agents.data.skipped).toBe(3);
			expect(s.agents.data.failed).toBeGreaterThan(0);
		}
	});

	it('turns an agent source into forbidden when every read is refused with 403', async () => {
		const { r } = hub({
			hosts: () => json(200, { items: [host(1), host(2)] }),
			agent: () => err(403)
		});
		const s = new DashboardStore(r, () => true);
		await s.load();
		expect(s.agents.kind).toBe('forbidden');
	});
});
