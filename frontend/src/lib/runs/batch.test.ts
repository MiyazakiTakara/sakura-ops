import { describe, expect, it } from 'vitest';
import type { HostRunState, Run, RunHost } from '../api/runs';
import { exportPath, isFinishedRun, retryRun } from '../api/runs';
import { filterHosts, hostCounts, retryOffer } from './batch';

const host = (id: string, state: HostRunState): RunHost => ({
	hostId: id,
	state,
	currentStep: 0,
	stepCount: 1,
	steps: []
});
const hosts = [
	host('a', 'succeeded'),
	host('b', 'failed'),
	host('c', 'blocked'),
	host('d', 'cancelled'),
	host('e', 'succeeded')
];

describe('batch helpers', () => {
	it('counts per state, omitting empty ones', () => {
		expect(hostCounts(hosts)).toEqual([
			{ state: 'succeeded', count: 2 },
			{ state: 'failed', count: 1 },
			{ state: 'blocked', count: 1 },
			{ state: 'cancelled', count: 1 }
		]);
	});
	it('"failed" keeps failed, unknown and blocked hosts only', () => {
		expect(filterHosts(hosts, 'failed').map((h) => h.hostId)).toEqual(['b', 'c']);
		expect(filterHosts(hosts, 'all')).toHaveLength(5);
	});
	it('offers a retry only for a finished run with hosts to run again', () => {
		const run = (state: Run['state'], hs: RunHost[]): Pick<Run, 'state' | 'hostRuns'> => ({
			state,
			hostRuns: hs
		});
		expect(retryOffer(run('partial', hosts))).toBe(2);
		expect(retryOffer(run('running', hosts))).toBe(0);
		expect(retryOffer(run('queued', hosts))).toBe(0);
		expect(retryOffer(run('succeeded', [host('a', 'succeeded')]))).toBe(0);
		expect(retryOffer(run('cancelled', [host('a', 'cancelled')]))).toBe(0);
		expect(isFinishedRun('failed')).toBe(true);
	});
});

describe('retry and export calls', () => {
	it('retry is a POST with the Idempotency-Key and an empty JSON body', async () => {
		let seen: { method?: string; url?: string; key?: string | null; body?: string } = {};
		const req = {
			fetch: async (url: string, init?: RequestInit) => {
				seen = {
					method: init?.method,
					url,
					key: new Headers(init?.headers).get('Idempotency-Key'),
					body: String(init?.body)
				};
				return new Response('{}', { status: 400 });
			}
		};
		const res = await retryRun(req, 'r1', 'key-0001-abcd');
		expect(res.ok).toBe(false);
		expect(seen.method).toBe('POST');
		expect(seen.url).toBe('/api/v1/runs/r1/retry');
		expect(seen.key).toBe('key-0001-abcd');
		expect(seen.body).toBe('{}');
	});
	it('export path is a same-origin GET URL with an encoded id', () => {
		expect(exportPath('a/b', 'csv')).toBe('/api/v1/runs/a%2Fb/export?format=csv');
	});
});
