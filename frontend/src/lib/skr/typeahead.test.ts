import { describe, expect, it } from 'vitest';
import { MAX_CHARS, MAX_LINES, TypeAhead } from './typeahead';

function drain(t: TypeAhead): string[] {
	const out: string[] = [];
	for (let it = t.next(); it; it = t.next()) out.push(it.kind === 'enter' ? '<enter>' : it.data);
	return out;
}

describe('TypeAhead', () => {
	it('keeps keys and Enter in order', () => {
		const t = new TypeAhead();
		for (const k of 'help') expect(t.push(k)).toBe('queued');
		t.push('\r');
		for (const k of 'ab') t.push(k);
		expect(drain(t)).toEqual(['help', '<enter>', 'ab']);
		expect(t.isEmpty).toBe(true);
	});

	it('splits lines at every Enter', () => {
		const t = new TypeAhead();
		t.push('a');
		t.push('\r');
		t.push('b');
		t.push('\r');
		expect(drain(t)).toEqual(['a', '<enter>', 'b', '<enter>']);
	});

	it('queues a multi-character chunk as text with line breaks turned into spaces', () => {
		const t = new TypeAhead();
		t.push('ab\rcd');
		expect(drain(t)).toEqual(['ab cd']);
	});

	it('queues a paste as one item without control sequences or line breaks', () => {
		const t = new TypeAhead();
		t.pushPaste('x\x1b[31my\nz');
		expect(drain(t)).toEqual(['xy z']);
	});

	it('ignores Tab, Ctrl+L, Backspace, arrows and other control keys', () => {
		const t = new TypeAhead();
		for (const k of ['\t', '\x0c', '\x7f', '\b', '\x1b[A', '\x1b', '\x04', '\x12'])
			expect(t.push(k)).toBe('ignored');
		expect(t.isEmpty).toBe(true);
		expect(t.takeOverflow()).toBe(false);
	});

	it('reports Ctrl+C as interrupt and never queues it', () => {
		const t = new TypeAhead();
		t.push('a');
		expect(t.push('\x03')).toBe('interrupt');
		expect(t.length).toBe(1);
		t.clear();
		expect(t.isEmpty).toBe(true);
	});

	it('bounds characters, drops the excess and reports overflow once', () => {
		const t = new TypeAhead();
		t.pushPaste('a'.repeat(MAX_CHARS - 1));
		expect(t.push('b')).toBe('queued');
		expect(t.push('c')).toBe('overflow');
		expect(t.push('d')).toBe('overflow');
		expect(t.takeOverflow()).toBe(true);
		expect(t.takeOverflow()).toBe(false);
		const all = drain(t).join('');
		expect(Array.from(all)).toHaveLength(MAX_CHARS);
		expect(all.endsWith('b')).toBe(true);
	});

	it('truncates a paste that crosses the limit', () => {
		const t = new TypeAhead();
		expect(t.pushPaste('z'.repeat(MAX_CHARS + 50))).toBe('overflow');
		expect(Array.from(drain(t).join(''))).toHaveLength(MAX_CHARS);
		expect(t.takeOverflow()).toBe(true);
	});

	it('bounds lines', () => {
		const t = new TypeAhead();
		for (let i = 0; i < MAX_LINES; i++) expect(t.push('\r')).toBe('queued');
		expect(t.push('\r')).toBe('overflow');
		expect(t.takeOverflow()).toBe(true);
		expect(drain(t)).toHaveLength(MAX_LINES);
	});

	it('frees room as items are replayed', () => {
		const t = new TypeAhead();
		for (let i = 0; i < MAX_LINES; i++) t.push('\r');
		t.next();
		expect(t.push('\r')).toBe('queued');
	});

	it('clear (confirm prompt or Ctrl+C) discards everything and keeps the overflow notice', () => {
		const t = new TypeAhead();
		t.push('y');
		t.push('\r');
		for (let i = 0; i < MAX_LINES; i++) t.push('\r');
		t.clear();
		expect(t.isEmpty).toBe(true);
		expect(t.next()).toBeUndefined();
		expect(t.push('\r')).toBe('queued'); // counters were reset too
		expect(t.takeOverflow()).toBe(true);
	});

	it('counts code points, not UTF-16 units', () => {
		const t = new TypeAhead();
		t.pushPaste('😀'.repeat(MAX_CHARS));
		expect(t.takeOverflow()).toBe(false);
		t.push('x');
		expect(t.takeOverflow()).toBe(true);
	});
});
