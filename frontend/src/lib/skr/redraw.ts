// Terminal escape sequences that repaint the prompt line when it wraps over several rows.
// Pure functions: no DOM, no xterm. The geometry comes from layoutLine (text.ts), which counts
// terminal cells (wide and combining characters) and the auto-wrap rules of a terminal.

import { graphemes, layoutLine } from './text';

export interface RedrawState {
	/** Rows below the first row of the prompt line where the cursor currently is. */
	cursorRow: number;
	/** Rows below the first row of the prompt line where the drawn text ends. */
	endRow: number;
	/** True when the cursor row exists only because a newline was written after a full last row. */
	extra: boolean;
}

export const INITIAL_REDRAW: RedrawState = { cursorRow: 0, endRow: 0, extra: false };

export interface RedrawInput {
	promptAnsi: string;
	promptWidth: number;
	line: string;
	cursor: number; // in graphemes (user-perceived characters)
	cols: number;
}

export function redrawSequence(input: RedrawInput, prev: RedrawState): [string, RedrawState] {
	const { promptAnsi, promptWidth, line, cursor, cols } = input;
	const chars = graphemes(line);
	const lay = layoutLine(promptWidth, chars, cols);
	let out = '';
	if (prev.cursorRow > 0) out += `\x1b[${prev.cursorRow}A`;
	out += `\r\x1b[J${promptAnsi}${line}`;

	let endRow = lay.lastRow;
	let extra = false;
	const target = lay.at[Math.min(Math.max(cursor, 0), chars.length)] ?? lay.end;
	if (target.row > endRow) {
		// The text fills its last row exactly and the cursor belongs on the next one.
		out += '\r\n';
		endRow = target.row;
		extra = true;
	} else if (endRow > target.row) {
		out += `\x1b[${endRow - target.row}A`;
	}
	out += '\r';
	if (target.col > 0) out += `\x1b[${target.col}C`;
	return [out, { cursorRow: target.row, endRow, extra }];
}

/** Moves from the cursor row to the last row of the drawn line; call before writing output below it. */
export function toLineEnd(prev: RedrawState): [string, RedrawState] {
	const down = prev.endRow - prev.cursorRow;
	return [
		down > 0 ? `\x1b[${down}B` : '',
		{ cursorRow: prev.endRow, endRow: prev.endRow, extra: prev.extra }
	];
}

/**
 * Where the drawn line sits after the terminal itself reflowed it (a resize). `isWrapped(i)` tells
 * whether buffer line i continues the line above; `cursorLine` is the buffer line of the cursor.
 * The prompt line is the group of wrapped lines around the cursor; when the previous drawing needed
 * an extra row (text filling the last row), that separate empty row below the group holds the cursor.
 */
export function reflowedState(
	isWrapped: (line: number) => boolean,
	cursorLine: number,
	extra: boolean
): RedrawState {
	const afterGroup = extra && cursorLine > 0 && !isWrapped(cursorLine);
	const anchor = afterGroup ? cursorLine - 1 : cursorLine;
	let first = anchor;
	while (first > 0 && isWrapped(first)) first--;
	let last = anchor;
	while (isWrapped(last + 1)) last++;
	if (afterGroup) {
		const rows = last - first + 1;
		return { cursorRow: rows, endRow: rows, extra: true };
	}
	return { cursorRow: cursorLine - first, endRow: last - first, extra: false };
}
