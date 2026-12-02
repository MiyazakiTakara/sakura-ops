import { describe, expect, it } from 'vitest';
import { readRunStream, SseParser, toLiveEvent, type LiveEvent } from './stream';

describe('SseParser', () => {
	it('parses frames split at any byte, with CRLF and heartbeats', () => {
		const text =
			'retry: 3000\n\n: hb\n\nid: 4\r\nevent: run.status\r\ndata: {"a":1}\r\n\r\nid: 5\nevent: end\ndata: {}\n\n';
		for (let cut = 1; cut < text.length; cut++) {
			const p = new SseParser();
			const got = [...p.push(text.slice(0, cut)), ...p.push(text.slice(cut))];
			expect(got.map((f) => [f.id, f.event])).toEqual([
				[4, 'run.status'],
				[5, 'end']
			]);
		}
	});
	it('ignores a non numeric id and joins data lines', () => {
		const p = new SseParser();
		const [f] = p.push('id: x1\nevent: e\ndata: a\ndata: b\n\n');
		expect(f).toEqual({ id: null, event: 'e', data: 'a\nb' });
	});
	it('refuses oversized lines and events', () => {
		expect(() => new SseParser().push('data: ' + 'x'.repeat(70_000) + '\n')).toThrow();
		const p = new SseParser();
		expect(() => {
			for (let i = 0; i < 10; i++) p.push('data: ' + 'x'.repeat(60_000) + '\n');
		}).toThrow();
	});
});

describe('toLiveEvent', () => {
	it('types the four events and treats garbage as unknown', () => {
		expect(
			toLiveEvent({ id: 1, event: 'run.status', data: '{"run_id":"r","state":"running"}' }).type
		).toBe('run.status');
		expect(
			toLiveEvent({
				id: 1,
				event: 'host.status',
				data: '{"host_id":"h","state":"running","current_step":0,"step_count":1}'
			}).type
		).toBe('host.status');
		expect(
			toLiveEvent({
				id: 1,
				event: 'step.status',
				data: '{"host_id":"h","index":0,"step_id":"s","state":"ready"}'
			}).type
		).toBe('step.status');
		expect(toLiveEvent({ id: 1, event: 'closed', data: '{"reason":"not_visible"}' })).toMatchObject(
			{ type: 'closed', reason: 'not_visible' }
		);
		expect(toLiveEvent({ id: 1, event: 'run.status', data: '{"state":5}' }).type).toBe('unknown');
		expect(toLiveEvent({ id: 1, event: 'run.status', data: 'not json' }).type).toBe('unknown');
		expect(toLiveEvent({ id: 1, event: 'whatever', data: '{}' }).type).toBe('unknown');
	});
});

function streamOf(
	parts: string[],
	status = 200,
	type = 'text/event-stream',
	headers: Record<string, string> = {}
): Response {
	const enc = new TextEncoder();
	const body = new ReadableStream<Uint8Array>({
		start(c) {
			for (const p of parts) c.enqueue(enc.encode(p));
			c.close();
		}
	});
	return new Response(body, { status, headers: { 'Content-Type': type, ...headers } });
}

describe('readRunStream', () => {
	const run = (
		res: Response | Error
	): Promise<[LiveEvent[], Awaited<ReturnType<typeof readRunStream>>]> => {
		const got: LiveEvent[] = [];
		return readRunStream(
			{
				fetch: async () => {
					if (res instanceof Error) throw res;
					return res;
				}
			},
			'r',
			(e) => got.push(e),
			new AbortController().signal
		).then((end) => [got, end]);
	};
	it('ends on end and on closed', async () => {
		const [ev, end] = await run(
			streamOf(['id: 1\nevent: snapshot\ndata: {}\n\nid: 2\nevent: end\ndata: {}\n\n'])
		);
		expect(end).toEqual({ kind: 'ended' });
		expect(ev.map((e) => e.type)).toEqual(['snapshot', 'end']);
		expect(
			(await run(streamOf(['event: closed\ndata: {"reason":"session_ended"}\n\n'])))[1]
		).toEqual({ kind: 'closed', reason: 'session_ended' });
	});
	it('reports http failures, a wrong content type, a drop and a network error', async () => {
		expect(
			(await run(new Response('{}', { status: 429, headers: { 'Retry-After': '7' } })))[1]
		).toEqual({ kind: 'http', status: 429, retryAfterSec: 7 });
		expect((await run(new Response('{}', { status: 401 })))[1]).toEqual({
			kind: 'http',
			status: 401
		});
		expect((await run(streamOf([], 200, 'text/html')))[1]).toEqual({ kind: 'http', status: 0 });
		expect((await run(streamOf(['id: 1\nevent: snapshot\ndata: {}\n\n'])))[1]).toEqual({
			kind: 'dropped'
		});
		expect((await run(new Error('net')))[1]).toEqual({ kind: 'dropped' });
	});
});
