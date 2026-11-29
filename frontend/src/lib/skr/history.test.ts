import { describe, expect, it } from 'vitest';
import { History, type KeyValueStore } from './history';

function memStore(): KeyValueStore & { data: Map<string, string> } {
	const data = new Map<string, string>();
	return {
		data,
		getItem: (k) => data.get(k) ?? null,
		setItem: (k, v) => void data.set(k, v),
		removeItem: (k) => void data.delete(k)
	};
}

describe('History', () => {
	it('keeps order, collapses consecutive duplicates, ignores blanks', () => {
		const h = new History(null);
		for (const l of ['a', 'a', '  ', 'b', 'a']) h.add(l);
		expect(h.entries).toEqual(['a', 'b', 'a']);
	});
	it('persists per user in the given store and restores it', () => {
		const s = memStore();
		const h = new History('alice', s);
		h.add('status');
		expect(new History('alice', s).entries).toEqual(['status']);
		expect(new History('bob', s).entries).toEqual([]);
	});
	it('memory only without a user (nothing is written)', () => {
		const s = memStore();
		new History(null, s).add('status');
		expect(s.data.size).toBe(0);
	});
	it('clear removes memory and storage', () => {
		const s = memStore();
		const h = new History('alice', s);
		h.add('status');
		h.clear();
		expect(h.entries).toEqual([]);
		expect(s.data.size).toBe(0);
	});
	it('ignores a corrupted stored value and non-string entries', () => {
		const s = memStore();
		s.setItem('sakuraops.skr.history.v1:alice', '{not json');
		expect(new History('alice', s).entries).toEqual([]);
		s.setItem('sakuraops.skr.history.v1:alice', JSON.stringify(['ok', 5, null]));
		expect(new History('alice', s).entries).toEqual(['ok']);
	});
	it('survives a store that throws', () => {
		const bad: KeyValueStore = {
			getItem: () => {
				throw new Error('blocked');
			},
			setItem: () => {
				throw new Error('quota');
			},
			removeItem: () => {
				throw new Error('blocked');
			}
		};
		const h = new History('alice', bad);
		h.add('x');
		expect(h.entries).toEqual(['x']);
		h.clear();
	});
	it('search finds the newest match at or before an index', () => {
		const h = new History(null);
		['groups list', 'status', 'groups show'].forEach((l) => h.add(l));
		expect(h.search('groups', 2)).toBe(2);
		expect(h.search('groups', 1)).toBe(0);
		expect(h.search('zzz', 2)).toBe(-1);
		expect(h.search('', 2)).toBe(-1);
	});
});
