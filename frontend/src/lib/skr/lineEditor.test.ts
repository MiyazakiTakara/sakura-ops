import { describe, expect, it } from 'vitest';
import { History, MAX_HISTORY } from './history';
import { LineEditor, MAX_LINE_LENGTH } from './lineEditor';

const UP = '\x1b[A';
const DOWN = '\x1b[B';
const LEFT = '\x1b[D';

function setup(lines: string[] = []): { e: LineEditor; h: History } {
	const h = new History(null);
	for (const l of lines) h.add(l);
	return { e: new LineEditor(h), h };
}
const editor = (): LineEditor => setup().e;

describe('editing', () => {
	it('inserts, moves the cursor and deletes', () => {
		const e = editor();
		e.feed('helo');
		e.feed(LEFT);
		e.feed('l');
		expect(e.line).toBe('hello');
		e.feed('\x7f');
		expect(e.line).toBe('helo');
		e.feed('\x01');
		expect(e.cursor).toBe(0);
		e.feed('\x1b[3~');
		expect(e.line).toBe('elo');
	});

	it('submits and resets the buffer; the editor itself never records history', () => {
		const { e, h } = setup();
		e.feed('help');
		expect(e.feed('\r')).toContainEqual({ type: 'submit', line: 'help' });
		expect(e.line).toBe('');
		expect(h.entries).toEqual([]);
	});

	it('Ctrl+L requests a clear without touching the buffer', () => {
		const e = editor();
		e.feed('abc');
		expect(e.feed('\x0c')).toEqual([{ type: 'clear' }]);
		expect(e.line).toBe('abc');
	});

	it('edits by user-perceived character: a base letter with its mark moves and deletes as one', () => {
		const e = editor();
		e.feed('xe');
		e.feed('\u0301'); // combining acute joins the e
		e.feed('y');
		expect(e.cursor).toBe(3);
		e.feed(LEFT);
		e.feed(LEFT);
		expect(e.cursor).toBe(1);
		e.feed('\x1b[3~'); // Delete removes e + mark together
		expect(e.line).toBe('xy');
	});

	it('wide characters count once each', () => {
		const e = editor();
		e.feed('日本');
		e.feed('\x7f');
		expect(e.line).toBe('日');
		expect(e.cursor).toBe(1);
	});
});

describe('history navigation', () => {
	it('navigates up and down and restores the draft', () => {
		const { e } = setup(['help', 'status']);
		e.feed('dra');
		e.feed(UP);
		expect(e.line).toBe('status');
		e.feed(UP);
		expect(e.line).toBe('help');
		e.feed(UP);
		expect(e.line).toBe('help');
		e.feed(DOWN);
		expect(e.line).toBe('status');
		e.feed(DOWN);
		expect(e.line).toBe('dra');
		expect(e.feed(DOWN)).toEqual([{ type: 'bell' }]);
	});

	it('Up with empty history only rings the bell', () => {
		expect(editor().feed(UP)).toEqual([{ type: 'bell' }]);
	});
});

describe('Ctrl+R reverse search', () => {
	it('finds the newest match, then older ones, and Enter accepts without running', () => {
		const { e } = setup(['groups list', 'status', 'groups show x']);
		e.feed('\x12');
		expect(e.searching).toEqual({ query: '', found: true });
		e.feed('g');
		e.feed('r');
		expect(e.line).toBe('groups show x');
		e.feed('\x12');
		expect(e.line).toBe('groups list');
		const fx = e.feed('\r');
		expect(fx.some((f) => f.type === 'submit')).toBe(false);
		expect(e.searching).toBeNull();
		expect(e.line).toBe('groups list');
	});

	it('Ctrl+G cancels and restores the draft; no match is reported', () => {
		const { e } = setup(['status']);
		e.feed('dr');
		e.feed('\x12');
		e.feed('z');
		expect(e.searching).toEqual({ query: 'z', found: false });
		e.feed('\x07');
		expect(e.searching).toBeNull();
		expect(e.line).toBe('dr');
	});

	it('is a bell with an empty history', () => {
		expect(editor().feed('\x12')).toEqual([{ type: 'bell' }]);
	});
});

describe('tab and paste', () => {
	it('a lone Tab at the end asks for completion; elsewhere it rings', () => {
		const e = editor();
		e.feed('he');
		expect(e.feed('\t')).toEqual([{ type: 'complete' }]);
		e.feed(LEFT);
		expect(e.feed('\t')).toEqual([{ type: 'bell' }]);
	});

	it('a multi-character chunk can neither submit nor complete: line breaks and tabs are spaces', () => {
		const { e } = setup();
		const fx = e.feed('help\nlogout\tx');
		expect(fx.some((f) => f.type === 'submit' || f.type === 'complete')).toBe(false);
		expect(e.line).toBe('help logout x');
	});

	it('paste strips control sequences and turns line breaks into spaces', () => {
		const e = editor();
		e.paste('\x1b[31mRED\x1b[0m\x1b[2J\nnext\x1b]0;title\x07');
		expect(e.line).toBe('RED next');
	});

	it('applyCompletion replaces from the given index', () => {
		const e = editor();
		e.feed('groups sh');
		e.applyCompletion(7, 'show ');
		expect(e.line).toBe('groups show ');
	});
});

describe('input hardening', () => {
	it('caps the line at the maximum length', () => {
		const e = editor();
		e.feed('a'.repeat(MAX_LINE_LENGTH + 100));
		expect(e.line.length).toBe(MAX_LINE_LENGTH);
	});

	it('drops control characters and unknown escape sequences', () => {
		const e = editor();
		e.feed('a\x00\x07\x1b\x1b[31mb\x1b]0;title\x07c‮​d');
		expect(e.line).not.toMatch(/\p{C}/u);
	});

	it('never produces a submitted line containing control characters', () => {
		const e = editor();
		const fx = e.feed('x\x1b[2Jy\x9bz');
		expect(e.line).not.toMatch(/\p{C}/u);
		expect(fx.every((f) => f.type !== 'submit')).toBe(true);
	});

	it('survives a truncated escape sequence', () => {
		const e = editor();
		e.feed('ab\x1b[');
		expect(e.line).toBe('ab');
	});

	it('history is bounded', () => {
		const h = new History(null);
		for (let i = 0; i < MAX_HISTORY + 20; i++) h.add(`cmd${i}`);
		expect(h.entries.length).toBe(MAX_HISTORY);
		expect(h.entries[0]).toBe('cmd20');
	});
});
