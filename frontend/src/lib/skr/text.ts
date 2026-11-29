// Text helpers shared by the line editor, the redraw logic and the output path.
// Pure functions: no DOM, no xterm.
//
// Cell widths follow the Unicode 11 table that xterm.js uses once the unicode11 addon is active
// (TerminalPane loads it): East Asian Wide/Fullwidth and emoji presentation are two cells,
// combining marks, variation selectors, ZWJ and other format characters are zero cells.
// If this ever disagrees with the terminal, the cursor would be drawn on the wrong column; the
// e2e test "wide and combining glyphs" compares it against the real xterm cursor.

const WIDE_RANGES: ReadonlyArray<readonly [number, number]> = [
	[0x1100, 0x115f],
	[0x231a, 0x231b],
	[0x2329, 0x232a],
	[0x23e9, 0x23ec],
	[0x23f0, 0x23f0],
	[0x23f3, 0x23f3],
	[0x25fd, 0x25fe],
	[0x2614, 0x2615],
	[0x2648, 0x2653],
	[0x267f, 0x267f],
	[0x2693, 0x2693],
	[0x26a1, 0x26a1],
	[0x26aa, 0x26ab],
	[0x26bd, 0x26be],
	[0x26c4, 0x26c5],
	[0x26ce, 0x26ce],
	[0x26d4, 0x26d4],
	[0x26ea, 0x26ea],
	[0x26f2, 0x26f3],
	[0x26f5, 0x26f5],
	[0x26fa, 0x26fa],
	[0x26fd, 0x26fd],
	[0x2705, 0x2705],
	[0x270a, 0x270b],
	[0x2728, 0x2728],
	[0x274c, 0x274c],
	[0x274e, 0x274e],
	[0x2753, 0x2755],
	[0x2757, 0x2757],
	[0x2795, 0x2797],
	[0x27b0, 0x27b0],
	[0x27bf, 0x27bf],
	[0x2b1b, 0x2b1c],
	[0x2b50, 0x2b50],
	[0x2b55, 0x2b55],
	[0x2e80, 0x303e],
	[0x3041, 0x33ff],
	[0x3400, 0x4dbf],
	[0x4e00, 0xa4cf],
	[0xa960, 0xa97f],
	[0xac00, 0xd7a3],
	[0xf900, 0xfaff],
	[0xfe10, 0xfe19],
	[0xfe30, 0xfe6f],
	[0xff00, 0xff60],
	[0xffe0, 0xffe6],
	[0x1f004, 0x1f004],
	[0x1f0cf, 0x1f0cf],
	[0x1f18e, 0x1f18e],
	[0x1f191, 0x1f19a],
	[0x1f200, 0x1f320],
	[0x1f32d, 0x1f335],
	[0x1f337, 0x1f37c],
	[0x1f37e, 0x1f393],
	[0x1f3a0, 0x1f3ca],
	[0x1f3cf, 0x1f3d3],
	[0x1f3e0, 0x1f3f0],
	[0x1f3f4, 0x1f3f4],
	[0x1f3f8, 0x1f43e],
	[0x1f440, 0x1f440],
	[0x1f442, 0x1f4fc],
	[0x1f4ff, 0x1f53d],
	[0x1f54b, 0x1f54e],
	[0x1f550, 0x1f567],
	[0x1f57a, 0x1f57a],
	[0x1f595, 0x1f596],
	[0x1f5a4, 0x1f5a4],
	[0x1f5fb, 0x1f64f],
	[0x1f680, 0x1f6c5],
	[0x1f6cc, 0x1f6cc],
	[0x1f6d0, 0x1f6d2],
	[0x1f6d5, 0x1f6d7],
	[0x1f6eb, 0x1f6ec],
	[0x1f6f4, 0x1f6fc],
	[0x1f7e0, 0x1f7eb],
	[0x1f90c, 0x1f93a],
	[0x1f93c, 0x1f945],
	[0x1f947, 0x1f9ff],
	[0x1fa70, 0x1fa7c],
	[0x1fa80, 0x1fa88],
	[0x1fa90, 0x1fabd],
	[0x1fabf, 0x1fac5],
	[0x1face, 0x1fadb],
	[0x1fae0, 0x1fae8],
	[0x1faf0, 0x1faf8],
	[0x20000, 0x2fffd],
	[0x30000, 0x3fffd]
];

const ZERO_WIDTH = /^[\p{Mn}\p{Me}\p{Cf}]$/u;

/** Terminal cells taken by one code point (0, 1 or 2). Control characters count as 0. */
export function cellWidth(cp: string): 0 | 1 | 2 {
	const c = cp.codePointAt(0);
	if (c === undefined || c < 0x20 || (c >= 0x7f && c < 0xa0)) return 0;
	if (c < 0x300) return 1;
	if (ZERO_WIDTH.test(cp)) return 0;
	// Binary search over the sorted wide ranges.
	let lo = 0;
	let hi = WIDE_RANGES.length - 1;
	while (lo <= hi) {
		const mid = (lo + hi) >> 1;
		const [a, b] = WIDE_RANGES[mid] as readonly [number, number];
		if (c < a) hi = mid - 1;
		else if (c > b) lo = mid + 1;
		else return 2;
	}
	return 1;
}

const segmenter =
	typeof Intl !== 'undefined' && 'Segmenter' in Intl
		? new Intl.Segmenter(undefined, { granularity: 'grapheme' })
		: null;

/** User-perceived characters: a base letter with its combining marks, an emoji sequence, ... */
export function graphemes(s: string): string[] {
	if (!segmenter) return Array.from(s);
	return Array.from(segmenter.segment(s), (x) => x.segment);
}

export function stringWidth(s: string): number {
	let w = 0;
	for (const ch of s) w += cellWidth(ch);
	return w;
}

export interface Cell {
	row: number;
	col: number;
}

export interface Layout {
	/** Where the cursor sits when it is before code point i (i = chars.length: after the last). */
	at: Cell[];
	/** Last row that actually holds a drawn cell. */
	lastRow: number;
	/** Where the next character would land (a full last row moves this to column 0 of the next row). */
	end: Cell;
}

/**
 * Lays out the prompt followed by the characters over `cols` columns the way a terminal with
 * auto-wrap does, including the rule that a double-width character that does not fit in the last
 * column moves to the next row (leaving the last cell blank). Zero-width characters stay in the
 * cell of the preceding one.
 */
export function layoutLine(promptWidth: number, chars: readonly string[], cols: number): Layout {
	const width = Math.max(2, cols);
	let row = 0;
	let col = 0; // may equal width: the terminal has a pending wrap
	let lastRow = 0;
	// Puts one cell run of width w and returns where it starts.
	const place = (w: number): Cell => {
		if (col + w > width) {
			row++;
			col = 0;
		}
		const start = { row, col };
		col += w;
		lastRow = row;
		return start;
	};
	const pending = (): Cell => (col >= width ? { row: row + 1, col: 0 } : { row, col });
	if (promptWidth > 0) place(promptWidth);
	const at: Cell[] = [];
	for (const ch of chars) {
		const w = stringWidth(ch); // a cluster is the sum of its code points, as the terminal counts
		at.push(w > 0 ? place(w) : pending());
	}
	const end = pending();
	at.push(end);
	return { at, lastRow, end };
}

// Control sequences are removed, not interpreted. Order matters: whole sequences first, then
// any stray control or format character.
const OSC = /\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?/g; // ESC ] ... BEL or ST
const DCS_LIKE = /\x1b[PX^_][^\x1b]*(?:\x1b\\)?/g; // DCS, SOS, PM, APC
const CSI = /\x1b\[[0-?]*[ -/]*[@-~]?/g;
const ESC_OTHER = /\x1b[ -/]*[0-~]?/g;
const C1_CSI = /\x9b[0-?]*[ -/]*[@-~]?/g;
const C1_STRINGS = /[\x90\x98\x9d\x9e\x9f][^\x07\x9c]*(?:\x07|\x9c)?/g;

/** Replaces tabs by a space; everything else matched is removed. */
const UNSAFE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}\p{Co}\p{Cn}]/gu;

/**
 * Makes one line of untrusted text (server data, error messages, user input echoed back) safe to
 * write to the terminal: ESC/CSI/OSC/DCS and C1 sequences are removed whole, then any remaining
 * control, bidirectional/format, line-separator, surrogate, private-use or unassigned code point is
 * dropped. A tab becomes one space. The result can contain neither ESC nor a newline.
 */
export function sanitizeLine(input: string, maxLength = 2000): string {
	let s = input.length > maxLength * 4 ? input.slice(0, maxLength * 4) : input;
	s = s
		.replace(OSC, '')
		.replace(DCS_LIKE, '')
		.replace(CSI, '')
		.replace(C1_STRINGS, '')
		.replace(C1_CSI, '')
		.replace(ESC_OTHER, '')
		.replace(/\t/g, ' ')
		.replace(UNSAFE, '');
	const chars = Array.from(s);
	return chars.length > maxLength ? `${chars.slice(0, maxLength - 1).join('')}…` : s;
}

/** Splits untrusted multi-line text into sanitized lines (CR, LF and CRLF all separate lines). */
export function sanitizeLines(input: string, maxLines = 200): string[] {
	const lines = input.split(/\r\n|\r|\n/).slice(0, maxLines);
	return lines.map((l) => sanitizeLine(l));
}
