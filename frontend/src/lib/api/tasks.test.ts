import { describe, expect, it } from 'vitest';
import type { Requester } from './client';
import {
	copyVersion,
	createDraft,
	deleteDraft,
	getDraft,
	getTask,
	getTaskVersion,
	listDrafts,
	listTasks,
	publishDraft,
	replaceDraft,
	retireTask,
	toDefinition,
	toDraft,
	validateTask
} from './tasks';

const DIGEST = `sha256:${'b'.repeat(64)}`;
const avail = { runnable: false, reason: 'adapter_not_accepted' };
const definition = {
	id: 'my-task',
	version: 1,
	name: 'Moje',
	digest: DIGEST,
	risk: 'D0',
	capabilities: ['linux.facts'],
	availability: avail,
	inputs: [{ name: 'scope', type: 'string', label: 'Zakres', required: false, default: 'all' }],
	steps: [{ id: 'main', action: 'linux.facts', version: 1, conditional: false }],
	document: { apiVersion: 'sakuraops/v1' }
};
const draft = {
	id: '3f2b6c1e-8a4d-4c5e-9b7a-1d2e3f4a5b6c',
	format: 'yaml',
	revision: 3,
	slug: 'my-task',
	version: 1,
	name: 'Moje',
	digest: DIGEST,
	created_at: '2026-01-01T00:00:00Z',
	updated_at: '2026-01-01T00:00:00Z',
	source: 'x',
	published: false,
	validation: { ok: true, issues: [], definition }
};

interface Seen {
	method: string;
	path: string;
	headers: Headers;
	body: unknown;
}
function fake(status: number, body: unknown, headers: Record<string, string> = {}) {
	const seen: Seen[] = [];
	const r: Requester = {
		fetch: async (path, init) => {
			seen.push({
				method: init?.method ?? 'GET',
				path,
				headers: new Headers(init?.headers),
				body: init?.body ? JSON.parse(init.body as string) : undefined
			});
			return new Response(status === 204 ? null : JSON.stringify(body), {
				status,
				headers: { 'Content-Type': 'application/json', ...headers }
			});
		}
	};
	return { r, seen };
}

describe('parsers', () => {
	it('accepts a definition and keeps the canonical document', () => {
		expect(toDefinition(definition)?.inputs[0]?.default).toBe('all');
	});
	it('rejects a malformed digest, risk, a runnable=false without reason and bad inputs', () => {
		expect(toDefinition({ ...definition, digest: 'sha256:xyz' })).toBeNull();
		expect(toDefinition({ ...definition, risk: 'D9' })).toBeNull();
		expect(toDefinition({ ...definition, availability: { runnable: false } })).toBeNull();
		expect(
			toDefinition({
				...definition,
				inputs: [{ name: 'a', type: 'float', label: '', required: true }]
			})
		).toBeNull();
		expect(toDefinition({ ...definition, document: [] })).toBeNull();
	});
	it('keeps blocked_by simulator_disabled on a task that is not runnable, and refuses it anywhere else (issue #105)', () => {
		const off = {
			runnable: false,
			reason: 'adapter_not_accepted',
			blocked_by: 'simulator_disabled'
		};
		expect(toDefinition({ ...definition, availability: off })?.availability).toEqual(off);
		// runnable and blocked at once, or another blocker: a malformed answer, never shown
		expect(
			toDefinition({
				...definition,
				availability: { runnable: true, blocked_by: 'simulator_disabled' }
			})
		).toBeNull();
		expect(
			toDefinition({ ...definition, availability: { ...off, blocked_by: 'other' } })
		).toBeNull();
	});
	it('rejects a draft whose validation does not match the contract', () => {
		expect(toDraft(draft)?.revision).toBe(3);
		expect(toDraft({ ...draft, validation: { ok: true } })).toBeNull();
		expect(toDraft({ ...draft, format: 'toml' })).toBeNull();
	});
});

describe('reads', () => {
	it('lists the catalog with every filter and a cursor', async () => {
		const { r, seen } = fake(200, { items: [], next_cursor: 'n' });
		const res = await listTasks(r, {
			source: 'builtin',
			risk: 'D0',
			q: 'a b',
			includeRetired: true,
			cursor: 'c',
			limit: 10
		});
		expect(res.ok && res.data.nextCursor).toBe('n');
		const u = new URL(seen[0]!.path, 'http://x');
		expect(Object.fromEntries(u.searchParams)).toEqual({
			limit: '10',
			cursor: 'c',
			source: 'builtin',
			risk: 'D0',
			q: 'a b',
			include_retired: 'true'
		});
	});
	it('escapes the slug in the path and reads the version ETag', async () => {
		const { r, seen } = fake(
			200,
			{
				slug: 'my-task',
				source: 'custom',
				retired: false,
				published_at: '2026-01-01T00:00:00Z',
				definition
			},
			{ ETag: `"${DIGEST}"` }
		);
		const res = await getTaskVersion(r, 'a/b', 2);
		expect(seen[0]!.path).toBe('/api/v1/tasks/a%2Fb/versions/2');
		expect(res.ok && res.etag).toBe(`"${DIGEST}"`);
		await getTask(fake(200, {}).r, 'x'); // a body that does not match is bad_response, not a crash
	});
	it('a body that does not match the contract is bad_response', async () => {
		const res = await getTask(fake(200, { slug: 1 }).r, 'x');
		expect(!res.ok && res.code).toBe('bad_response');
	});
});

describe('writes', () => {
	it('validate sends format and source and returns issues with positions', async () => {
		const body = {
			ok: false,
			issues: [{ code: 'unknown_field', path: '/steps/0/foo', line: 7, column: 5, message: 'm' }]
		};
		const { r, seen } = fake(200, body);
		const res = await validateTask(r, 'json', '{}');
		expect(seen[0]!.method).toBe('POST');
		expect(seen[0]!.path).toBe('/api/v1/tasks/validate');
		expect(seen[0]!.body).toEqual({ format: 'json', source: '{}' });
		expect(res.ok && res.data.issues[0]).toMatchObject({ line: 7, column: 5 });
	});

	it('a cancelled validation is "cancelled", not "unreachable"', async () => {
		const ac = new AbortController();
		const r: Requester = {
			fetch: (_p, init) =>
				new Promise((_res, rej) =>
					init?.signal?.addEventListener('abort', () => rej(new DOMException('x', 'AbortError')))
				)
		};
		const p = validateTask(r, 'yaml', 'a', ac.signal);
		ac.abort();
		const res = await p;
		expect(!res.ok && res.code).toBe('cancelled');
	});

	it('422 invalid_task carries the issues', async () => {
		const { r } = fake(422, {
			code: 'invalid_task',
			message: 'm',
			request_id: 'req-1',
			issues: [{ code: 'missing_field', path: '/metadata', message: 'm', line: 3 }]
		});
		const res = await createDraft(r, 'yaml', 'x');
		expect(res.ok).toBe(false);
		if (!res.ok) {
			expect(res.status).toBe(422);
			expect(res.code).toBe('invalid_task');
			expect(res.requestId).toBe('req-1');
			expect(res.issues?.[0]?.code).toBe('missing_field');
		}
	});

	it('a 422 whose issues are malformed is not trusted', async () => {
		const { r } = fake(422, { code: 'invalid_task', message: 'm', request_id: 'r', issues: [1] });
		const res = await createDraft(r, 'yaml', 'x');
		expect(!res.ok && res.code).toBe('bad_response');
	});

	it('PUT and publish send If-Match exactly as received', async () => {
		const a = fake(200, draft, { ETag: '"d4"' });
		const res = await replaceDraft(a.r, draft.id, '"d3"', 'yaml', 'x');
		expect(a.seen[0]!.method).toBe('PUT');
		expect(a.seen[0]!.headers.get('If-Match')).toBe('"d3"');
		expect(res.ok && res.etag).toBe('"d4"');

		const b = fake(201, {
			slug: 'my-task',
			source: 'custom',
			retired: false,
			published_at: 'x',
			definition
		});
		const p = await publishDraft(b.r, draft.id, '"d4"');
		expect(b.seen[0]!.path).toBe(`/api/v1/task-drafts/${draft.id}/publish`);
		expect(b.seen[0]!.headers.get('If-Match')).toBe('"d4"');
		expect(p.ok && p.status).toBe(201);
	});

	it('412 and 428 are plain failures with their code', async () => {
		const e412 = await replaceDraft(
			fake(412, { code: 'precondition_failed', message: 'm', request_id: 'r' }).r,
			draft.id,
			'"d1"',
			'yaml',
			'x'
		);
		expect(!e412.ok && e412.status).toBe(412);
		const e428 = await publishDraft(
			fake(428, { code: 'precondition_required', message: 'm', request_id: 'r' }).r,
			draft.id,
			''
		);
		expect(!e428.ok && e428.code).toBe('precondition_required');
	});

	it('copy, retire, delete and the drafts list use the documented endpoints', async () => {
		const c = fake(201, draft, { ETag: '"d1"' });
		await copyVersion(c.r, 'linux-facts', 1, 'my-copy');
		expect(c.seen[0]).toMatchObject({
			method: 'POST',
			path: '/api/v1/tasks/linux-facts/versions/1/copy',
			body: { slug: 'my-copy' }
		});
		const t = fake(200, {
			slug: 'my-task',
			source: 'custom',
			retired: true,
			created_at: 'x',
			versions: []
		});
		const rr = await retireTask(t.r, 'my-task');
		expect(t.seen[0]).toMatchObject({ method: 'POST', path: '/api/v1/tasks/my-task/retire' });
		expect(rr.ok && rr.data.retired).toBe(true);
		const d = fake(204, null);
		expect((await deleteDraft(d.r, draft.id)).ok).toBe(true);
		expect(d.seen[0]!.method).toBe('DELETE');
		const l = fake(200, { items: [] });
		expect((await listDrafts(l.r)).ok).toBe(true);
		const g = fake(200, draft, { ETag: '"d3"' });
		expect((await getDraft(g.r, draft.id)).ok).toBe(true);
	});
});
