import { describe, expect, it } from 'vitest';
import type { Host } from '../api/hosts';
import {
	anyFilter,
	checkAlias,
	checkAliasPrefix,
	checkDescription,
	checkTags,
	NO_FILTERS,
	parseFilters,
	showsRetired,
	followUrl,
	toApiQuery,
	toSearch,
	visibleHosts
} from './model';

const GID = '9c1d2e3f-4a5b-4c6d-8e7f-0a1b2c3d4e5f';
const h = (alias: string, state: Host['state']): Host => ({
	id: alias,
	alias,
	description: '',
	env: 'lab',
	state,
	tags: [],
	groups: [],
	createdAt: '',
	updatedAt: ''
});

describe('alias prefix', () => {
	it('lower-cases and trims', () => {
		expect(checkAliasPrefix('  Lab-WEB ')).toEqual({ ok: true, value: 'lab-web' });
		expect(checkAliasPrefix('')).toEqual({ ok: true, value: '' });
	});
	it('rejects what the server would reject', () => {
		for (const bad of ['-lab', '.x', 'a b', 'a_b', 'łódź', 'a/b', 'a'.repeat(64), '%']) {
			expect(checkAliasPrefix(bad).ok, bad).toBe(false);
		}
		expect(checkAliasPrefix('a'.repeat(63)).ok).toBe(true);
	});
});

describe('alias, description and tags', () => {
	it('keeps the typed case of an alias but checks the charset', () => {
		expect(checkAlias(' Lab-01 ')).toEqual({ ok: true, value: 'Lab-01' });
		expect(checkAlias('').ok).toBe(false);
		expect(checkAlias('a b').ok).toBe(false);
	});
	it('description: 500 characters, no control characters', () => {
		expect(checkDescription('x'.repeat(500)).ok).toBe(true);
		expect(checkDescription('x'.repeat(501)).ok).toBe(false);
		expect(checkDescription('a\x07b').ok).toBe(false);
		expect(checkDescription('a\nb').ok).toBe(false);
	});
	it('tags: split, lower-case, de-duplicate, sort, validate', () => {
		expect(checkTags('Web, db  web')).toEqual({ ok: true, value: ['db', 'web'] });
		expect(checkTags('')).toEqual({ ok: true, value: [] });
		expect(checkTags('bad tag!').ok).toBe(false);
		expect(checkTags(Array.from({ length: 17 }, (_, i) => `t${i}`).join(',')).ok).toBe(false);
		expect(checkTags('_x').ok).toBe(false);
	});
});

describe('URL filters', () => {
	it('round-trips', () => {
		const f = {
			state: 'active',
			env: 'prod',
			group: GID,
			tag: 'web',
			q: 'lab-',
			attention: '',
			retired: true
		} as const;
		const s = toSearch(f);
		expect(parseFilters(new URLSearchParams(s))).toEqual(f);
	});
	it('empty filters give an empty search', () => {
		expect(toSearch(NO_FILTERS)).toBe('');
		expect(anyFilter(NO_FILTERS)).toBe(false);
	});
	it('drops invalid values instead of forwarding them', () => {
		const f = parseFilters(
			new URLSearchParams({
				state: 'gone',
				env: 'x',
				group: 'not-a-uuid',
				tag: 'Bad Tag',
				q: '../etc'
			})
		);
		expect(f).toEqual(NO_FILTERS);
	});
	it('maps to the API query without empty keys', () => {
		expect(toApiQuery({ ...NO_FILTERS, q: 'a', group: GID })).toEqual({
			q: 'a',
			groupId: GID,
			excludeRetired: true
		});
		expect(toApiQuery({ ...NO_FILTERS, retired: true })).toEqual({});
		expect(toApiQuery({ ...NO_FILTERS, state: 'retired' })).toEqual({ state: 'retired' });
	});
});

describe('retired hosts', () => {
	const list = [h('a', 'active'), h('b', 'retired'), h('c', 'pending')];
	it('are hidden by default', () => {
		expect(visibleHosts(list, NO_FILTERS).map((x) => x.alias)).toEqual(['a', 'c']);
	});
	it('are shown by the toggle or by an explicit retired state filter', () => {
		expect(visibleHosts(list, { ...NO_FILTERS, retired: true })).toHaveLength(3);
		expect(showsRetired({ ...NO_FILTERS, state: 'retired' })).toBe(true);
		expect(showsRetired({ ...NO_FILTERS, state: 'active' })).toBe(false);
	});
});

describe('followUrl', () => {
	const none = { q: false, tag: false };
	it('keeps text typed after an own commit when that commit arrives (clear, then type a tag)', () => {
		const r = followUrl({ q: '', tag: '' }, { q: '', tag: 'edge' }, { q: false, tag: true }, [
			{ q: '', tag: '' }
		]);
		expect(r.text).toEqual({ q: '', tag: 'edge' });
		expect(r.pending).toEqual([]);
	});
	it('keeps a typed q while an earlier commit of the tag arrives', () => {
		const r = followUrl({ q: 'a', tag: 'x' }, { q: 'ab', tag: 'x' }, { q: true, tag: false }, [
			{ q: 'a', tag: 'x' }
		]);
		expect(r.text).toEqual({ q: 'ab', tag: 'x' });
	});
	it('follows an own commit for a field that is not dirty', () => {
		const r = followUrl({ q: 'a', tag: '' }, { q: 'A ', tag: '' }, none, [{ q: 'a', tag: '' }]);
		expect(r.text).toEqual({ q: 'a', tag: '' });
	});
	it('an older pending commit is consumed with the one that arrives', () => {
		const r = followUrl({ q: 'b', tag: '' }, { q: 'b', tag: '' }, none, [
			{ q: 'a', tag: '' },
			{ q: 'b', tag: '' },
			{ q: 'c', tag: '' }
		]);
		expect(r.pending).toEqual([{ q: 'c', tag: '' }]);
	});
	it('a change from outside (browser back) replaces typed text and drops pending commits', () => {
		const r = followUrl({ q: 'old', tag: '' }, { q: 'new', tag: 'typed' }, { q: true, tag: true }, [
			{ q: 'new', tag: 'typed' }
		]);
		expect(r).toEqual({ text: { q: 'old', tag: '' }, dirty: none, pending: [] });
	});
});
