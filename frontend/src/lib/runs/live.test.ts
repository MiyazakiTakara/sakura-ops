import { describe, expect, it } from 'vitest';
import { backoffMs, LiveRun } from './live.svelte';

const run = (state: string, host = 'queued') => ({
	id: 'r1',
	plan_id: 'p1',
	created_by: 'u1',
	state,
	created_at: '2026-03-04T05:06:07Z',
	host_runs: [
		{
			host_id: 'h1',
			state: host,
			current_step: 0,
			step_count: 1,
			steps: [{ index: 0, step_id: 'one', state: 'pending' }]
		}
	]
});
const json = (b: unknown, status = 200): Response =>
	new Response(JSON.stringify(b), { status, headers: { 'Content-Type': 'application/json' } });
const sse = (text: string): Response => {
	const enc = new TextEncoder();
	return new Response(
		new ReadableStream({
			start(c) {
				c.enqueue(enc.encode(text));
				c.close();
			}
		}),
		{ headers: { 'Content-Type': 'text/event-stream' } }
	);
};
const until = async (f: () => boolean): Promise<void> => {
	for (let i = 0; i < 200 && !f(); i++) await new Promise((r) => setTimeout(r, 5));
	expect(f()).toBe(true);
};

describe('backoffMs', () => {
	it('doubles up to 30 s with bounded jitter', () => {
		expect(backoffMs(1, () => 0.5)).toBe(1000);
		expect(backoffMs(3, () => 0.5)).toBe(4000);
		expect(backoffMs(20, () => 0.5)).toBe(30000);
		expect(backoffMs(2, () => 0)).toBe(1500);
		expect(backoffMs(2, () => 1)).toBe(2500);
	});
});

describe('LiveRun', () => {
	it('applies events, confirms a terminal state with a GET, and ends', async () => {
		let gets = 0;
		const l = new LiveRun(
			{
				fetch: async (path: string) => {
					if (path.endsWith('/events')) {
						return sse(
							`id: 3\nevent: snapshot\ndata: ${JSON.stringify(run('queued'))}\n\n` +
								'id: 4\nevent: run.status\ndata: {"run_id":"r1","state":"failed"}\n\n'
						);
					}
					gets++;
					return json(gets === 1 ? run('queued') : run('failed', 'blocked'));
				}
			},
			'r1',
			{ sleep: async () => undefined }
		);
		l.start();
		await until(() => l.link === 'ended');
		expect(l.run?.state).toBe('failed');
		// the authoritative GET replaced the streamed view
		expect(l.run?.hostRuns?.[0]?.state).toBe('blocked');
		expect(l.said).toContain('nie powiodło się');
		expect(l.said).toContain('zablokowany');
		l.stop();
	});

	it('falls back to polling and reconnects after drops, never claiming it is live', async () => {
		let streams = 0;
		let gets = 0;
		const l = new LiveRun(
			{
				fetch: async (path: string) => {
					if (path.endsWith('/events')) {
						streams++;
						throw new Error('down');
					}
					gets++;
					return json(run(gets >= 5 ? 'succeeded' : 'running'));
				}
			},
			'r1',
			{ sleep: async () => undefined }
		);
		l.start();
		await until(() => l.link === 'ended' || streams >= 4);
		expect(['polling', 'reconnecting', 'ended']).toContain(l.link);
		expect(l.link).not.toBe('live');
		expect(gets).toBeGreaterThan(2);
		l.stop();
	});

	it('stops when the run is no longer visible (404)', async () => {
		const l = new LiveRun(
			{ fetch: async () => json({ code: 'not_found', message: '', request_id: 'x' }, 404) },
			'r1'
		);
		l.start();
		await until(() => l.link === 'stopped');
		expect(l.state.kind).toBe('refused');
		l.stop();
	});

	it('reads the run again when a step ends, so its outputs appear without waiting for the end of the run', async () => {
		const step = (state: string, result?: object) => ({
			index: 0,
			step_id: 'one',
			state,
			command: { command_id: 'c1', status: state, key_id: 'ed25519:00', expires_at: 'x' },
			...(result ? { result } : {})
		});
		const body = (stepState: string, result?: object) => ({
			...run('running', 'running'),
			host_runs: [{ ...run('running', 'running').host_runs[0], steps: [step(stepState, result)] }]
		});
		const res = {
			outcome: 'succeeded',
			effect: 'none',
			received_at: 't',
			outputs: { os_id: 'ubuntu' }
		};
		let gets = 0;
		const l = new LiveRun(
			{
				fetch: async (path: string) => {
					if (path.endsWith('/events'))
						return sse(
							`id: 3\nevent: snapshot\ndata: ${JSON.stringify(body('running'))}\n\n` +
								'id: 4\nevent: step.status\ndata: {"run_id":"r1","host_id":"h1","index":0,"step_id":"one","state":"succeeded","command":{"command_id":"c1","status":"succeeded","key_id":"ed25519:00","expires_at":"x"}}\n\n'
						);
					gets++;
					return json(gets === 1 ? body('running') : body('succeeded', res));
				}
			},
			'r1',
			{ sleep: () => new Promise((r) => setTimeout(r, 5)) }
		);
		l.start();
		await until(() => l.run?.hostRuns?.[0]?.steps[0]?.result?.outputs['os_id'] === 'ubuntu');
		expect(gets).toBeGreaterThanOrEqual(2);
		l.stop();
	});
});
