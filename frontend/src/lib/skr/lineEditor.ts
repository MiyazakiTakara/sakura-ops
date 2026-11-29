// Pure line-editing state machine of the skr terminal. No DOM, no xterm, no network: it turns
// raw terminal input into effects. History lives in History (history.ts); completion is requested
// with an effect and applied by the caller once the (possibly asynchronous) answer is known.
import type { History } from './history';
import { graphemes } from './text';

export const MAX_LINE_LENGTH = 512;
export const PROMPT = 'skr > ';

export type Effect =
	| { type: 'redraw' }
	| { type: 'submit'; line: string }
	| { type: 'clear' }
	| { type: 'complete' }
	| { type: 'interrupt' }
	| { type: 'print'; lines: string[] }
	| { type: 'bell' };

// Any control, format (bidi, zero-width), private-use or unassigned code point.
const NON_PRINTABLE = /\p{C}/u;

export class LineEditor {
	private chars: string[] = [];
	private pos = 0;
	private historyIndex: number | null = null;
	private draft = '';
	// Ctrl+R reverse search: query and the index of the current match in the history.
	private search: { query: string; match: number; saved: string } | null = null;

	constructor(private readonly history: History) {}

	get line(): string {
		return this.chars.join('');
	}

	get cursor(): number {
		return this.pos;
	}

	/** Non-null while Ctrl+R search is active. `found` is false when nothing matches the query. */
	get searching(): { query: string; found: boolean } | null {
		return this.search
			? { query: this.search.query, found: this.search.query === '' || this.search.match >= 0 }
			: null;
	}

	/** Feed one chunk of terminal input (a key, an escape sequence or typed text). */
	feed(data: string): Effect[] {
		const effects: Effect[] = [];
		const cps = Array.from(data);
		// A chunk of several characters is typed text (IME, fast typing), never a command stream:
		// newlines and tabs inside it are spaces, so one chunk can never submit or complete.
		const single = cps.length === 1;
		let i = 0;
		while (i < cps.length) {
			const ch = cps[i] as string;
			if (ch === '\x1b') {
				i = this.consumeEscape(cps, i, effects);
				continue;
			}
			i++;
			this.handleChar(ch, effects, single);
		}
		return effects;
	}

	/** Inserts pasted text: control sequences are dropped, line breaks and tabs become spaces. */
	paste(text: string): Effect[] {
		this.leaveSearch();
		const out: Effect[] = [];
		const cleaned = text
			.replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b\[[0-?]*[ -/]*[@-~]?|\x1b[ -/]*[0-~]?/g, '')
			.replace(/[\r\n\t]+/g, ' ');
		let changed = false;
		for (const ch of cleaned) {
			if (NON_PRINTABLE.test(ch)) continue;
			if (this.codePoints() + Array.from(ch).length > MAX_LINE_LENGTH) {
				out.push({ type: 'bell' });
				break;
			}
			this.insertText(ch);
			changed = true;
		}
		if (changed) {
			this.historyIndex = null;
			out.push({ type: 'redraw' });
		}
		return out;
	}

	private handleChar(ch: string, out: Effect[], single: boolean): void {
		if (this.search && this.handleSearchChar(ch, out)) return;
		switch (ch) {
			case '\r':
			case '\n':
				if (single) return this.submit(out);
				return this.insert(' ', out);
			case '\x7f':
			case '\b':
				return this.backspace(out);
			case '\t':
				if (!single) return this.insert(' ', out);
				if (this.pos !== this.chars.length) {
					out.push({ type: 'bell' });
					return;
				}
				out.push({ type: 'complete' });
				return;
			case '\x0c':
				out.push({ type: 'clear' });
				return;
			case '\x12': // Ctrl+R
				this.startSearch(out);
				return;
			case '\x03': // Ctrl+C: abandon the current line (or interrupt a running command)
				this.chars = [];
				this.pos = 0;
				this.historyIndex = null;
				out.push({ type: 'interrupt' });
				return;
			case '\x01':
				this.pos = 0;
				out.push({ type: 'redraw' });
				return;
			case '\x05':
				this.pos = this.chars.length;
				out.push({ type: 'redraw' });
				return;
			case '\x15':
				this.chars.splice(0, this.pos);
				this.pos = 0;
				out.push({ type: 'redraw' });
				return;
		}
		if (NON_PRINTABLE.test(ch)) {
			return; // other control/format characters are dropped, never echoed
		}
		this.insert(ch, out);
	}

	private insert(ch: string, out: Effect[]): void {
		if (this.codePoints() + Array.from(ch).length > MAX_LINE_LENGTH) {
			out.push({ type: 'bell' });
			return;
		}
		this.insertText(ch);
		this.historyIndex = null;
		out.push({ type: 'redraw' });
	}

	// Edits work on user-perceived characters, so a combining mark joins its base letter, an emoji
	// sequence moves as one unit and Backspace removes the whole unit.
	private insertText(text: string): void {
		const before = this.chars.slice(0, this.pos).join('') + text;
		const after = this.chars.slice(this.pos).join('');
		this.chars = graphemes(before + after);
		this.pos = graphemes(before).length;
	}

	private codePoints(): number {
		return Array.from(this.line).length;
	}

	/** Returns true when the character was consumed by the search mode. */
	private handleSearchChar(ch: string, out: Effect[]): boolean {
		const s = this.search as NonNullable<typeof this.search>;
		switch (ch) {
			case '\x12': // next older match
				this.searchFrom(s.match >= 0 ? s.match - 1 : this.history.entries.length - 1, out);
				return true;
			case '\x07': // Ctrl+G
			case '\x03': // Ctrl+C
				this.cancelSearch(out);
				return true;
			case '\r':
			case '\n':
			case '\t':
				this.leaveSearch(); // accept the match into the line, do not run it
				out.push({ type: 'redraw' });
				return true;
			case '\x7f':
			case '\b':
				s.query = Array.from(s.query).slice(0, -1).join('');
				this.searchFrom(this.history.entries.length - 1, out);
				return true;
		}
		if (NON_PRINTABLE.test(ch)) return true;
		if (Array.from(s.query).length >= 64) {
			out.push({ type: 'bell' });
			return true;
		}
		s.query += ch;
		this.searchFrom(this.history.entries.length - 1, out);
		return true;
	}

	private startSearch(out: Effect[]): void {
		if (this.history.entries.length === 0) {
			out.push({ type: 'bell' });
			return;
		}
		this.search = { query: '', match: -1, saved: this.line };
		out.push({ type: 'redraw' });
	}

	private searchFrom(from: number, out: Effect[]): void {
		const s = this.search as NonNullable<typeof this.search>;
		const idx = s.query === '' ? -1 : this.history.search(s.query, from);
		s.match = idx;
		if (idx >= 0) this.setLine(this.history.entries[idx] as string);
		else if (s.query === '') this.setLine(s.saved);
		out.push({ type: 'redraw' });
	}

	private cancelSearch(out: Effect[]): void {
		if (!this.search) return;
		this.setLine(this.search.saved);
		this.search = null;
		out.push({ type: 'redraw' });
	}

	private leaveSearch(): void {
		this.search = null;
	}

	/** Consumes an escape sequence starting at cps[start]; returns the next index. */
	private consumeEscape(cps: string[], start: number, out: Effect[]): number {
		let i = start + 1;
		const next = cps[i];
		if (next === undefined) {
			return i;
		}
		if (next !== '[' && next !== 'O') {
			return i + 1; // unknown two-character escape: dropped
		}
		i++;
		let params = '';
		while (i < cps.length && /[0-9;]/.test(cps[i] as string) && params.length < 16) {
			params += cps[i];
			i++;
		}
		const final = cps[i];
		if (final === undefined) {
			return i;
		}
		i++;
		const key = params + final;
		if (this.search) this.leaveSearch(); // any navigation key accepts the found line
		switch (key) {
			case 'A':
				this.historyMove(-1, out);
				break;
			case 'B':
				this.historyMove(1, out);
				break;
			case 'C':
				if (this.pos < this.chars.length) this.pos++;
				out.push({ type: 'redraw' });
				break;
			case 'D':
				if (this.pos > 0) this.pos--;
				out.push({ type: 'redraw' });
				break;
			case 'H':
			case '1~':
				this.pos = 0;
				out.push({ type: 'redraw' });
				break;
			case 'F':
			case '4~':
				this.pos = this.chars.length;
				out.push({ type: 'redraw' });
				break;
			case '3~':
				if (this.pos < this.chars.length) {
					this.chars.splice(this.pos, 1);
					out.push({ type: 'redraw' });
				}
				break;
			default:
				out.push({ type: 'redraw' }); // leaving search mode changes the prompt
				break; // unknown sequences are consumed and ignored
		}
		return i;
	}

	private backspace(out: Effect[]): void {
		if (this.pos === 0) return;
		this.chars.splice(this.pos - 1, 1);
		this.pos--;
		this.historyIndex = null;
		out.push({ type: 'redraw' });
	}

	private submit(out: Effect[]): void {
		const line = this.line;
		this.chars = [];
		this.pos = 0;
		this.historyIndex = null;
		this.draft = '';
		out.push({ type: 'submit', line });
	}

	private historyMove(dir: -1 | 1, out: Effect[]): void {
		const h = this.history.entries;
		if (h.length === 0) {
			out.push({ type: 'bell' });
			return;
		}
		if (dir === -1) {
			if (this.historyIndex === null) {
				this.draft = this.line;
				this.historyIndex = h.length - 1;
			} else if (this.historyIndex > 0) {
				this.historyIndex--;
			} else {
				out.push({ type: 'bell' });
				return;
			}
		} else {
			if (this.historyIndex === null) {
				out.push({ type: 'bell' });
				return;
			}
			if (this.historyIndex < h.length - 1) {
				this.historyIndex++;
			} else {
				this.historyIndex = null;
				this.setLine(this.draft);
				out.push({ type: 'redraw' });
				return;
			}
		}
		this.setLine(h[this.historyIndex as number] as string);
		out.push({ type: 'redraw' });
	}

	private setLine(text: string): void {
		this.chars = graphemes(Array.from(text).slice(0, MAX_LINE_LENGTH).join(''));
		this.pos = this.chars.length;
	}

	/**
	 * Replaces the text from UTF-16 index `start` to the end of the line by `text` (a completed
	 * word). The caller adds a trailing space itself when the word is complete.
	 */
	applyCompletion(start: number, text: string): void {
		const line = this.line;
		this.setLine(line.slice(0, start) + text);
		this.historyIndex = null;
	}
}
