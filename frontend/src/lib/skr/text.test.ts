import { describe, expect, it } from 'vitest';
import { cellWidth, layoutLine, sanitizeLine, sanitizeLines, stringWidth } from './text';

describe('cellWidth', () => {
	it('narrow, wide, combining and control', () => {
		expect(cellWidth('a')).toBe(1);
		expect(cellWidth('ł')).toBe(1);
		expect(cellWidth('日')).toBe(2);
		expect(cellWidth('한')).toBe(2);
		expect(cellWidth('😀')).toBe(2);
		expect(cellWidth('́')).toBe(0);
		expect(cellWidth('‍')).toBe(0);
		expect(cellWidth('️')).toBe(0);
		expect(cellWidth('\x1b')).toBe(0);
	});
	it('string width sums cells', () => {
		expect(stringWidth('a日é')).toBe(4);
	});
});

describe('layoutLine', () => {
	it('wraps a wide character that does not fit in the last column', () => {
		const l = layoutLine(0, ['a', 'b', 'c', '日'], 4);
		expect(l.at[3]).toEqual({ row: 1, col: 0 });
		expect(l.end).toEqual({ row: 1, col: 2 });
	});
	it('a full row puts the end cursor on the next row', () => {
		const l = layoutLine(0, ['a', 'b'], 2);
		expect(l.lastRow).toBe(0);
		expect(l.end).toEqual({ row: 1, col: 0 });
	});
});

describe('sanitizeLine', () => {
	it('removes CSI, OSC, DCS and stray ESC', () => {
		expect(sanitizeLine('a\x1b[31mred\x1b[0mb')).toBe('aredb');
		expect(sanitizeLine('x\x1b]0;evil title\x07y')).toBe('xy');
		expect(sanitizeLine('x\x1b]8;;http://e\x1b\\link\x1b]8;;\x1b\\y')).toBe('xlinky');
		expect(sanitizeLine('p\x1bPq#0;2;0;0;0\x1b\\q')).toBe('pq');
		expect(sanitizeLine('k\x1bc\x1b(Bz')).toBe('kz');
	});
	it('removes C1 sequences and controls, bidi and zero-width characters', () => {
		expect(sanitizeLine('a\x9b31mb\x07c\x00d')).toBe('abcd');
		expect(sanitizeLine('a‮b​c⁦d')).toBe('abcd');
	});
	it('never leaves ESC, a newline or any control character', () => {
		const nasty = '\x1b[2J\x1b[H\r\n\x1b]52;c;ZXZpbA==\x07\x1b[?1049h\u0085x';
		const out = sanitizeLine(nasty);
		expect(out).not.toMatch(/[\p{C}]/u);
		expect(out).toBe('x');
	});
	it('replaces a tab by a space and truncates long input', () => {
		expect(sanitizeLine('a\tb')).toBe('a b');
		const out = sanitizeLine('x'.repeat(5000), 100);
		expect(Array.from(out).length).toBe(100);
		expect(out.endsWith('…')).toBe(true);
	});
	it('keeps Polish, CJK and emoji text', () => {
		expect(sanitizeLine('zażółć 日本 😀')).toBe('zażółć 日本 😀');
	});
	it('splits multi-line text into sanitized lines', () => {
		expect(sanitizeLines('a\x1b[1m\r\nb\rc')).toEqual(['a', 'b', 'c']);
	});
});
