import { describe, expect, it } from 'vitest';
import {
	clampState,
	loadWindowState,
	saveWindowState,
	storageKey,
	type WindowState
} from './windowState';

function mem() {
	const d = new Map<string, string>();
	return {
		d,
		getItem: (k: string) => d.get(k) ?? null,
		setItem: (k: string, v: string) => void d.set(k, v)
	};
}
const S: WindowState = {
	x: 10,
	y: 20,
	w: 500,
	h: 300,
	open: true,
	minimized: false,
	maximized: true
};

describe('windowState', () => {
	it('round-trips per user', () => {
		const m = mem();
		saveWindowState('alice', S, m);
		expect(loadWindowState('alice', m)).toEqual(S);
		expect(loadWindowState('bob', m)).toBeNull();
		expect(storageKey('a b')).not.toBe(storageKey('a%20b'.replace('%20', ' ') + 'x'));
	});
	it('stores nothing but geometry and flags', () => {
		const m = mem();
		saveWindowState('alice', S, m);
		expect(Object.keys(JSON.parse([...m.d.values()][0] as string)).sort()).toEqual([
			'h',
			'maximized',
			'minimized',
			'open',
			'w',
			'x',
			'y'
		]);
	});
	it('rejects corrupt or hostile values', () => {
		const m = mem();
		for (const v of [
			'{',
			'null',
			'[]',
			'{"x":"1","y":1,"w":1,"h":1}',
			'{"x":1e99,"y":1,"w":1,"h":1}'
		]) {
			m.d.set(storageKey('u'), v);
			expect(loadWindowState('u', m)).toBeNull();
		}
	});
	it('clamps into the viewport and above the minimum size', () => {
		expect(clampState({ ...S, x: 5000, y: -4, w: 9000, h: 10 }, 1000, 700)).toMatchObject({
			x: 0,
			y: 0,
			w: 1000,
			h: 160
		});
		expect(clampState({ ...S, x: 900, w: 300 }, 1000, 700).x).toBe(700);
	});
});
