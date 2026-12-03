import { describe, expect, it } from 'vitest';
import {
	anyFilter,
	checkQuery,
	checkSlug,
	NO_FILTERS,
	NOT_RUNNABLE,
	notRunnableWhy,
	availabilityLabel,
	parseFilters,
	parseVersion,
	RISK_EXPLAIN,
	RISK_LABEL,
	shortDigest,
	toApiQuery,
	toSearch,
	versionPath,
	whenSummary
} from './model';
import { TASK_RISKS } from '../api/tasks';

describe('checkSlug', () => {
	it('accepts a valid custom id', () => {
		expect(checkSlug(' moje-zadanie_2 ')).toEqual({ ok: true, value: 'moje-zadanie_2' });
	});
	it.each(['linux-x', 'agent-x', 'sakura-x', 'builtin-x', 'validate'])(
		'hints at the reserved namespace: %s',
		(s) => {
			const r = checkSlug(s);
			expect(r.ok).toBe(false);
			if (!r.ok) expect(r.message).toContain('zarezerwowany');
		}
	);
	it.each(['', '1abc', 'Abc', 'a b', 'a.b', 'ą', 'a'.repeat(64)])('rejects the shape: %j', (s) => {
		expect(checkSlug(s).ok).toBe(false);
	});
	it('a prefix inside the id is fine', () => {
		expect(checkSlug('my-linux-task').ok).toBe(true);
	});
});

describe('filters', () => {
	it('drops anything invalid from the URL, never forwards it', () => {
		const p = new URLSearchParams('source=weird&risk=D9&q=%00x&retired=2');
		expect(parseFilters(p)).toEqual(NO_FILTERS);
	});
	it('round-trips through the URL and the API query', () => {
		const f = { source: 'custom', risk: 'D0', q: 'abc', retired: true } as const;
		expect(parseFilters(new URLSearchParams(toSearch(f)))).toEqual(f);
		expect(toApiQuery(f)).toEqual({
			source: 'custom',
			risk: 'D0',
			q: 'abc',
			includeRetired: true
		});
		expect(toSearch(NO_FILTERS)).toBe('');
		expect(anyFilter(NO_FILTERS)).toBe(false);
		expect(anyFilter({ ...NO_FILTERS, retired: true })).toBe(true);
	});
	it('limits the text like the server', () => {
		expect(checkQuery('A'.repeat(65)).ok).toBe(false);
		expect(checkQuery('a\u0001').ok).toBe(false);
		expect(checkQuery(' Abc ')).toEqual({ ok: true, value: 'abc' });
	});
});

describe('labels', () => {
	it('every risk class has a Polish name and an explanation in words', () => {
		for (const r of TASK_RISKS) {
			expect(RISK_LABEL[r]).toContain(r);
			expect(RISK_EXPLAIN[r].length).toBeGreaterThan(20);
		}
	});
	it('says plainly that a task that is not runnable is unavailable', () => {
		expect(availabilityLabel({ runnable: false, reason: 'adapter_not_accepted' })).toBe(
			NOT_RUNNABLE
		);
		expect(NOT_RUNNABLE).toBe('niedostępne: adapter nieodebrany');
	});
	it('labels the simulator switch as its own state, not as a missing adapter (issue #105)', () => {
		const off = {
			runnable: false,
			reason: 'adapter_not_accepted',
			blocked_by: 'simulator_disabled'
		} as const;
		expect(availabilityLabel(off)).toBe('niedostępne: symulator wyłączony na serwerze');
		expect(availabilityLabel(off)).not.toBe(NOT_RUNNABLE);
		expect(notRunnableWhy(off)).toContain('symulator jest wyłączony');
		expect(notRunnableWhy({ runnable: false, reason: 'adapter_not_accepted' })).toContain(
			'adaptera'
		);
	});
});

describe('versions and digests', () => {
	it('parses a version from the URL', () => {
		expect(parseVersion('3')).toBe(3);
		for (const bad of ['0', '01', '-1', '1.5', 'x', '2147483648', undefined]) {
			expect(parseVersion(bad as string | undefined)).toBeNull();
		}
	});
	it('builds an escaped path and shortens digests', () => {
		expect(versionPath('a-b', 2)).toBe('/tasks/a-b/versions/2');
		expect(shortDigest(`sha256:${'a'.repeat(64)}`)).toBe(`sha256:${'a'.repeat(12)}…`);
	});
});

describe('whenSummary', () => {
	const doc = {
		steps: [
			{ id: 'a', action: 'x' },
			{
				id: 'b',
				when: { left: { output: { step: 'a', field: 'n' } }, op: 'gt', right: 0 }
			},
			{ id: 'c', when: { left: { input: 'scope' }, op: 'eq', right: 'all' } }
		]
	};
	it('says always for a step without a condition', () => {
		expect(whenSummary(doc, 'a')).toBe('zawsze');
		expect(whenSummary(doc, 'missing')).toBe('zawsze');
	});
	it('summarises outputs, inputs and operators', () => {
		expect(whenSummary(doc, 'b')).toBe('gdy wynik a.n > 0');
		expect(whenSummary(doc, 'c')).toBe('gdy wejście scope = "all"');
	});
});
