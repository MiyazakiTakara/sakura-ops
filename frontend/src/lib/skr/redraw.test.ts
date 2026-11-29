import { describe, expect, it } from 'vitest';
import { INITIAL_REDRAW, redrawSequence, reflowedState, toLineEnd } from './redraw';

const base = { promptAnsi: 'P', promptWidth: 6, cols: 10 };

describe('redrawSequence', () => {
	it('single row: carriage return, erase to end of screen, text, cursor column', () => {
		const [seq, st] = redrawSequence({ ...base, line: 'ab', cursor: 1 }, INITIAL_REDRAW);
		expect(seq).toBe('\r\x1b[JPab\r\x1b[7C');
		expect(st).toEqual({ cursorRow: 0, endRow: 0, extra: false });
	});

	it('wrapped line: tracks the end row and puts the cursor on the right row', () => {
		// 6 + 8 = 14 cells over 10 columns: two rows, cursor at the end (row 1, col 4).
		const [seq, st] = redrawSequence({ ...base, line: 'abcdefgh', cursor: 8 }, INITIAL_REDRAW);
		expect(seq).toBe('\r\x1b[JPabcdefgh\r\x1b[4C');
		expect(st).toEqual({ cursorRow: 1, endRow: 1, extra: false });
	});

	it('moves up to the first row before repainting and erases the old rows', () => {
		const [seq] = redrawSequence(
			{ ...base, line: '', cursor: 0 },
			{ cursorRow: 2, endRow: 2, extra: false }
		);
		expect(seq.startsWith('\x1b[2A\r\x1b[J')).toBe(true);
	});

	it('cursor in the middle of a wrapped line moves back up', () => {
		const [seq, st] = redrawSequence({ ...base, line: 'abcdefgh', cursor: 1 }, INITIAL_REDRAW);
		expect(seq).toBe('\r\x1b[JPabcdefgh\x1b[1A\r\x1b[7C');
		expect(st).toEqual({ cursorRow: 0, endRow: 1, extra: false });
	});

	it('text that fills the row exactly puts the cursor on a new row', () => {
		const [seq, st] = redrawSequence({ ...base, line: 'abcd', cursor: 4 }, INITIAL_REDRAW);
		expect(seq).toBe('\r\x1b[JPabcd\r\n\r');
		expect(st).toEqual({ cursorRow: 1, endRow: 1, extra: true });
	});

	it('a wide character that does not fit in the last column moves to the next row', () => {
		// 6 + 3 narrow = 9 cells of 10; a wide glyph needs 2, so it wraps and leaves a blank cell.
		const [seq, st] = redrawSequence({ ...base, line: 'abc\u65e5', cursor: 4 }, INITIAL_REDRAW);
		expect(seq).toBe('\r\x1b[JPabc\u65e5\r\x1b[2C');
		expect(st).toEqual({ cursorRow: 1, endRow: 1, extra: false });
	});

	it('combining marks take no cell: the cursor follows the base letter', () => {
		const [seq] = redrawSequence({ ...base, line: 'e\u0301x', cursor: 2 }, INITIAL_REDRAW);
		expect(seq).toBe('\r\x1b[JPe\u0301x\r\x1b[8C');
	});
});

describe('toLineEnd', () => {
	it('moves down to the last drawn row', () => {
		expect(toLineEnd({ cursorRow: 0, endRow: 2, extra: false })).toEqual([
			'\x1b[2B',
			{ cursorRow: 2, endRow: 2, extra: false }
		]);
		expect(toLineEnd({ cursorRow: 1, endRow: 1, extra: false })[0]).toBe('');
	});
});

describe('reflowedState', () => {
	const wrapped = (set: number[]) => (i: number) => set.includes(i);
	it('finds the logical line around the cursor after the terminal reflowed it', () => {
		// Lines 5,6,7 are one logical line (6 and 7 continue it); the cursor is on line 6.
		expect(reflowedState(wrapped([6, 7]), 6, false)).toEqual({
			cursorRow: 1,
			endRow: 2,
			extra: false
		});
	});
	it('the extra row below a full last row is not part of the group', () => {
		expect(reflowedState(wrapped([6]), 7, true)).toEqual({ cursorRow: 2, endRow: 2, extra: true });
	});
});
