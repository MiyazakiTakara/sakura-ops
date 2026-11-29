import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { failure, type ApiResult } from '../api/client';
import type { Validation } from '../api/tasks';
import { Validator, type ValidationState } from './validator';

const okRes = (id: string): ApiResult<Validation> => ({
	ok: true,
	status: 200,
	data: { ok: false, issues: [{ code: id, path: '', message: '' }] }
});

/** A fake endpoint whose answers the test releases by hand; it honours the abort signal. */
function endpoint() {
	const started: Array<{ source: string; signal: AbortSignal; release: () => void }> = [];
	const fn = (_f: 'yaml' | 'json', source: string, signal: AbortSignal) =>
		new Promise<ApiResult<Validation>>((resolve) => {
			const entry = { source, signal, release: () => resolve(okRes(source)) };
			started.push(entry);
			signal.addEventListener('abort', () => resolve(failure('cancelled')));
		});
	return { fn, started };
}

describe('Validator', () => {
	beforeEach(() => vi.useFakeTimers());
	afterEach(() => vi.useRealTimers());

	function make(delay = 100) {
		const ep = endpoint();
		const states: ValidationState[] = [];
		const v = new Validator(ep.fn, (s) => states.push(s), delay);
		return { ep, states, v };
	}

	it('waits for the debounce and sends one request for a burst of edits', async () => {
		const { ep, v } = make();
		v.schedule('yaml', 'a');
		v.schedule('yaml', 'ab');
		v.schedule('yaml', 'abc');
		await vi.advanceTimersByTimeAsync(99);
		expect(ep.started).toHaveLength(0);
		await vi.advanceTimersByTimeAsync(1);
		expect(ep.started.map((s) => s.source)).toEqual(['abc']);
	});

	it('aborts the request in flight when the text changes and ignores its answer', async () => {
		const { ep, states, v } = make();
		v.schedule('yaml', 'old');
		await vi.advanceTimersByTimeAsync(100);
		const first = ep.started[0]!;
		v.schedule('yaml', 'new');
		expect(first.signal.aborted).toBe(true);
		await vi.advanceTimersByTimeAsync(100);
		expect(ep.started.map((s) => s.source)).toEqual(['old', 'new']);
		first.release(); // too late: must not be shown
		ep.started[1]!.release();
		await vi.advanceTimersByTimeAsync(0);
		const done = states.filter((s) => s.kind === 'done');
		expect(done).toHaveLength(1);
		expect(done[0]).toMatchObject({ result: { issues: [{ code: 'new' }] } });
		expect(v.maxInFlight).toBe(1);
	});

	it('never has two requests in flight, even for an immediate check over a slow one', async () => {
		const { ep, v } = make();
		v.schedule('yaml', 'one');
		await vi.advanceTimersByTimeAsync(100);
		void v.now('yaml', 'two');
		await vi.advanceTimersByTimeAsync(0);
		ep.started[1]?.release();
		await vi.advanceTimersByTimeAsync(0);
		expect(v.maxInFlight).toBe(1);
	});

	it('an empty text is idle and sends nothing', async () => {
		const { ep, states, v } = make();
		v.schedule('yaml', '  \n');
		await vi.advanceTimersByTimeAsync(500);
		expect(ep.started).toHaveLength(0);
		expect(states.at(-1)).toEqual({ kind: 'idle' });
	});

	it('reports a failed call (403, network) as failed, not as valid', async () => {
		const states: ValidationState[] = [];
		const v = new Validator(
			async () => failure('forbidden', 403),
			(s) => states.push(s),
			10
		);
		v.schedule('json', '{}');
		await vi.advanceTimersByTimeAsync(10);
		expect(states.at(-1)).toEqual({ kind: 'failed', status: 403, code: 'forbidden' });
	});

	it('dispose stops the timer and aborts the request', async () => {
		const { ep, v } = make();
		v.schedule('yaml', 'x');
		await vi.advanceTimersByTimeAsync(100);
		v.dispose();
		expect(ep.started[0]!.signal.aborted).toBe(true);
		v.schedule('yaml', 'y');
		v.dispose();
		await vi.advanceTimersByTimeAsync(500);
		expect(ep.started).toHaveLength(1);
	});
});
