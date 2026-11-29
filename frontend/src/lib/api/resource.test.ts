import { describe, expect, it } from 'vitest';
import { dataOf, explainRefusal, LOADING, reduceResource, type ResourceState } from './resource';
import type { CallResult } from './system';

const ok = <T>(data: T): CallResult<T> => ({ ok: true, data });
const api = (status: number, code: string): CallResult<string> => ({
	ok: false,
	kind: 'api',
	status,
	error: { code, message: 'm', request_id: 'req-1' }
});
const down: CallResult<string> = { ok: false, kind: 'unreachable' };

describe('reduceResource', () => {
	it('loading becomes ok on success', () => {
		expect(reduceResource<string>(LOADING, ok('a'), 10)).toEqual({ kind: 'ok', data: 'a', at: 10 });
	});
	it('a failure without earlier data is refused or unreachable, not stale', () => {
		expect(reduceResource<string>(LOADING, api(503, 'db_unavailable'), 1)).toEqual({
			kind: 'refused',
			status: 503,
			code: 'db_unavailable',
			requestId: 'req-1'
		});
		expect(reduceResource<string>(LOADING, down, 1)).toEqual({ kind: 'unreachable' });
	});
	it('a failed refresh keeps the last good data only as stale, with the failure and its age', () => {
		const prev: ResourceState<string> = { kind: 'ok', data: 'a', at: 5 };
		expect(reduceResource(prev, down, 99)).toEqual({
			kind: 'stale',
			data: 'a',
			at: 5,
			failure: { kind: 'unreachable' }
		});
		const again = reduceResource(reduceResource(prev, down, 99), api(500, 'internal'), 120);
		expect(again).toMatchObject({
			kind: 'stale',
			data: 'a',
			at: 5,
			failure: { kind: 'refused', status: 500 }
		});
	});
	it('recovers from stale on the next success', () => {
		const stale = reduceResource<string>({ kind: 'ok', data: 'a', at: 5 }, down, 9);
		expect(reduceResource(stale, ok('b'), 20)).toEqual({ kind: 'ok', data: 'b', at: 20 });
	});
	it('403 is forbidden and drops earlier data instead of keeping it as stale', () => {
		const prev: ResourceState<string> = { kind: 'ok', data: 'secret', at: 5 };
		const next = reduceResource(prev, api(403, 'forbidden'), 9);
		expect(next).toEqual({ kind: 'forbidden', requestId: 'req-1' });
		expect(dataOf(next)).toBeNull();
	});
});

describe('dataOf', () => {
	it('returns data for ok and stale only', () => {
		expect(dataOf({ kind: 'ok', data: 1, at: 0 })).toBe(1);
		expect(dataOf<number>(LOADING)).toBeNull();
		expect(dataOf<number>({ kind: 'unreachable' })).toBeNull();
	});
});

describe('explainRefusal', () => {
	it('knows the not-configured and unavailable codes and fails safe on others', () => {
		expect(explainRefusal('settings_not_configured').summary).toMatch(/nie jest skonfigurowana/);
		expect(explainRefusal('settings_unavailable').summary).toMatch(/nie może odczytać/);
		expect(explainRefusal('???').summary).toMatch(/błędem/);
	});
});
