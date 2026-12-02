import { describe, expect, it } from 'vitest';
import type { Run } from '../api/runs';
import { announcement, applyEvent, needsResult } from './apply';
import type { LiveEvent } from './stream';

const snapshot = {
	id: 'r1',
	plan_id: 'p1',
	created_by: 'u1',
	state: 'queued',
	created_at: '2026-03-04T05:06:07Z',
	host_runs: [
		{
			host_id: 'h1',
			state: 'queued',
			current_step: 0,
			step_count: 1,
			steps: [{ index: 0, step_id: 'one', state: 'pending' }]
		}
	]
};

function first(): Run {
	const a = applyEvent(null, 0, { type: 'snapshot', id: 5, raw: snapshot });
	if (!a) throw new Error('snapshot not applied');
	return a.run;
}

describe('applyEvent', () => {
	it('a snapshot builds the run and takes its revision', () => {
		const a = applyEvent(null, 0, { type: 'snapshot', id: 5, raw: snapshot });
		expect(a?.rev).toBe(5);
		expect(a?.run.hostRuns?.[0]?.steps[0]?.state).toBe('pending');
	});
	it('rejects a snapshot that is not the contract (no host runs, bad state)', () => {
		expect(
			applyEvent(null, 0, { type: 'snapshot', id: 1, raw: { ...snapshot, host_runs: undefined } })
		).toBeNull();
		expect(
			applyEvent(null, 0, { type: 'snapshot', id: 1, raw: { ...snapshot, state: 'weird' } })
		).toBeNull();
	});
	it('applies run, host and step changes in order', () => {
		let run = first();
		let rev = 5;
		const evs: LiveEvent[] = [
			{ type: 'run.status', id: 6, state: 'running', startedAt: '2026-03-04T05:06:08Z' },
			{
				type: 'host.status',
				id: 6,
				hostId: 'h1',
				state: 'running',
				currentStep: 0,
				stepCount: 1,
				startedAt: '2026-03-04T05:06:08Z'
			},
			{
				type: 'step.status',
				id: 7,
				hostId: 'h1',
				index: 0,
				stepId: 'one',
				state: 'ready',
				command: { commandId: 'c1', status: 'ready', keyId: 'k', expiresAt: '2026-03-04T05:08:00Z' }
			}
		];
		for (const e of evs) {
			const a = applyEvent(run, rev, e);
			expect(a?.changed).toBe(true);
			run = (a as NonNullable<typeof a>).run;
			rev = (a as NonNullable<typeof a>).rev;
		}
		expect(run.state).toBe('running');
		expect(run.startedAt).toBeDefined();
		expect(run.hostRuns?.[0]?.state).toBe('running');
		expect(run.hostRuns?.[0]?.steps[0]?.command?.status).toBe('ready');
		expect(rev).toBe(7);
	});
	it('ignores events older than the newest applied one (duplicates and late frames)', () => {
		const run = first();
		const a = applyEvent(run, 9, { type: 'run.status', id: 8, state: 'failed' });
		expect(a?.changed).toBe(false);
		expect(a?.run.state).toBe('queued');
	});
	it('ignores unknown states, unknown hosts and non-state events', () => {
		const run = first();
		expect(applyEvent(run, 5, { type: 'run.status', id: 6, state: 'exploded' })).toBeNull();
		expect(
			applyEvent(run, 5, {
				type: 'step.status',
				id: 6,
				hostId: 'zz',
				index: 0,
				stepId: 'one',
				state: 'ready'
			})
		).toBeNull();
		expect(applyEvent(run, 5, { type: 'unknown', id: 6 })).toBeNull();
		expect(applyEvent(null, 0, { type: 'run.status', id: 1, state: 'running' })).toBeNull();
	});
	it('a repeated snapshot (reconnect) resyncs', () => {
		const run = first();
		const a = applyEvent(run, 5, {
			type: 'snapshot',
			id: 5,
			raw: { ...snapshot, state: 'running' }
		});
		expect(a?.run.state).toBe('running');
	});
});

describe('announcement', () => {
	const lab = (s: string): string => s;
	it('announces run state changes and finished hosts, not progress', () => {
		const a = first();
		const b: Run = { ...a, state: 'running' };
		expect(announcement(a, b, lab, lab, (x) => x)).toBe('Uruchomienie: running.');
		const c: Run = {
			...b,
			hostRuns: [{ ...(b.hostRuns as NonNullable<Run['hostRuns']>)[0]!, state: 'running' }]
		};
		expect(announcement(b, c, lab, lab, (x) => x)).toBeNull();
		const d: Run = {
			...b,
			hostRuns: [{ ...(b.hostRuns as NonNullable<Run['hostRuns']>)[0]!, state: 'failed' }]
		};
		expect(announcement(c, d, lab, lab, (x) => x)).toBe('Serwer h1: failed.');
		expect(announcement(null, a, lab, lab, (x) => x)).toBeNull();
	});
});

describe('cancel request and command reason', () => {
	it('a run.status with cancel_requested_at is applied and announced; the reason of a command travels with its step', () => {
		const run = first();
		const a = applyEvent(run, 5, {
			type: 'run.status',
			id: 6,
			state: 'queued',
			cancelRequestedAt: '2026-03-04T05:07:00Z'
		});
		expect(a?.run.cancelRequestedAt).toBe('2026-03-04T05:07:00Z');
		expect(
			announcement(
				run,
				a!.run,
				(s) => s,
				(s) => s,
				(x) => x
			)
		).toBe('Zażądano anulowania uruchomienia.');
		const b = applyEvent(a!.run, 6, {
			type: 'step.status',
			id: 7,
			hostId: 'h1',
			index: 0,
			stepId: 'one',
			state: 'failed',
			reason: 'command_failed',
			command: {
				commandId: 'c',
				status: 'failed',
				keyId: 'k',
				expiresAt: 'x',
				reason: 'result_timeout'
			}
		});
		expect(b?.run.hostRuns?.[0]?.steps[0]?.command?.reason).toBe('result_timeout');
	});
});

describe('results in live events', () => {
	const cmd = {
		command_id: 'c1',
		status: 'succeeded',
		key_id: 'ed25519:00',
		expires_at: '2026-03-04T05:08:07Z'
	};
	const withResult = {
		...snapshot,
		state: 'running',
		host_runs: [
			{
				...snapshot.host_runs[0],
				state: 'running',
				steps: [
					{
						index: 0,
						step_id: 'one',
						state: 'running',
						command: { ...cmd, status: 'running' },
						result: {
							outcome: 'succeeded',
							effect: 'none',
							received_at: 't',
							outputs: { os_id: 'ubuntu' }
						}
					}
				]
			}
		]
	};
	const stepEvent = (state: string, commandId = 'c1'): LiveEvent => ({
		type: 'step.status',
		id: 9,
		hostId: 'h1',
		index: 0,
		stepId: 'one',
		state,
		command: { commandId, status: 'succeeded', keyId: 'ed25519:00', expiresAt: 'x' }
	});
	it('a result the view has survives an event for the same command', () => {
		const a = applyEvent(null, 0, { type: 'snapshot', id: 5, raw: withResult });
		const b = applyEvent(a?.run ?? null, 5, stepEvent('succeeded'));
		expect(b?.run.hostRuns?.[0]?.steps[0]?.result?.outputs['os_id']).toBe('ubuntu');
	});
	it('a result never moves to another command', () => {
		const a = applyEvent(null, 0, { type: 'snapshot', id: 5, raw: withResult });
		const b = applyEvent(a?.run ?? null, 5, stepEvent('succeeded', 'other'));
		expect(b?.run.hostRuns?.[0]?.steps[0]?.result).toBeUndefined();
	});
	it('asks for a read when a step ended and the view has no result yet, and only then', () => {
		const a = applyEvent(null, 0, { type: 'snapshot', id: 5, raw: snapshot });
		const e = stepEvent('succeeded');
		const b = applyEvent(a?.run ?? null, 5, e);
		expect(needsResult(b?.run ?? null, e)).toBe(true);
		expect(needsResult(b?.run ?? null, stepEvent('running'))).toBe(false);
		// A step that failed in the agent also has a result to read (its code), so it asks for one too.
		expect(needsResult(b?.run ?? null, stepEvent('failed'))).toBe(true);
		expect(needsResult(b?.run ?? null, stepEvent('cancelled'))).toBe(false);
		const c = applyEvent(null, 0, { type: 'snapshot', id: 5, raw: withResult });
		const d = applyEvent(c?.run ?? null, 5, e);
		expect(needsResult(d?.run ?? null, e)).toBe(false);
		expect(needsResult(null, e)).toBe(false);
		expect(needsResult(b?.run ?? null, { type: 'run.status', id: 1, state: 'failed' })).toBe(false);
	});
});
