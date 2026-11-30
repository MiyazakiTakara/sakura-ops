// Bounded type-ahead for the skr terminal: input typed while a command is running is kept and
// replayed, in order, when the prompt returns (as if typed then). Pure and DOM-free.
//
// Safety rules (see docs/dev/terminal.md):
//  - the buffer is bounded (MAX_CHARS characters, MAX_LINES Enter presses); the excess is dropped
//    and `takeOverflow()` reports it once, so the terminal can say so instead of losing keys silently;
//  - Ctrl+C is never queued: it reports 'interrupt' and the caller clears the buffer (an interrupt
//    discards pending input, like a real terminal);
//  - the caller discards the buffer when a confirmation prompt opens, so queued text can never
//    answer a question that did not exist when it was typed;
//  - only printable text and Enter are queued. Escape sequences (arrows), Tab, Ctrl+L, Backspace and
//    other control keys while busy are ignored, never queued.

export const MAX_CHARS = 1024;
export const MAX_LINES = 8;

export type QueueItem =
	{ kind: 'text'; data: string } | { kind: 'paste'; data: string } | { kind: 'enter' };

export type PushResult = 'queued' | 'overflow' | 'interrupt' | 'ignored';

// Anything that is not printable text: controls, DEL, C1, line/paragraph separators.
const CONTROL = /[\p{Cc}\p{Zl}\p{Zp}]/u;
const ESC_SEQ = /\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b\[[0-?]*[ -/]*[@-~]?|\x1b[ -/]*[0-~]?/g;

export class TypeAhead {
	private items: QueueItem[] = [];
	private chars = 0;
	private lines = 0;
	private overflowed = false;

	get length(): number {
		return this.items.length;
	}
	get isEmpty(): boolean {
		return this.items.length === 0;
	}

	/** One chunk from the terminal input (a key, or typed text of several characters). */
	push(data: string): PushResult {
		if (data === '\x03') return 'interrupt';
		if (data === '\r' || data === '\n') return this.enter();
		if (data.startsWith('\x1b')) return 'ignored';
		if (data.length === 1 && CONTROL.test(data)) return 'ignored'; // Tab, Ctrl+L, Backspace, ...
		// A multi-character chunk is typed text (IME, fast typing): line breaks and tabs become spaces.
		return this.text(data.replace(/[\r\n\t]+/g, ' '), 'text');
	}

	/** Pasted text: control sequences are stripped and line breaks become spaces, as in the editor. */
	pushPaste(text: string): PushResult {
		return this.text(text.replace(ESC_SEQ, '').replace(/[\r\n\t]+/g, ' '), 'paste');
	}

	private enter(): PushResult {
		if (this.lines >= MAX_LINES) {
			this.overflowed = true;
			return 'overflow';
		}
		this.lines++;
		this.items.push({ kind: 'enter' });
		return 'queued';
	}

	private text(raw: string, kind: 'text' | 'paste'): PushResult {
		let kept = '';
		for (const ch of raw) {
			if (CONTROL.test(ch)) continue;
			if (this.chars + Array.from(kept).length >= MAX_CHARS) {
				this.overflowed = true;
				break;
			}
			kept += ch;
		}
		if (kept === '') return this.overflowed && raw !== '' ? 'overflow' : 'ignored';
		this.chars += Array.from(kept).length;
		const last = this.items.at(-1);
		if (kind === 'text' && last?.kind === 'text') last.data += kept;
		else this.items.push({ kind, data: kept });
		return this.overflowed ? 'overflow' : 'queued';
	}

	/** Takes the oldest item to replay, or undefined. */
	next(): QueueItem | undefined {
		const it = this.items.shift();
		if (!it) return undefined;
		if (it.kind === 'enter') this.lines--;
		else this.chars -= Array.from(it.data).length;
		return it;
	}

	/** Discards everything pending (Ctrl+C, confirmation prompt). Does not touch the overflow flag. */
	clear(): void {
		this.items = [];
		this.chars = 0;
		this.lines = 0;
	}

	/** True once if input was dropped since the last call; resets the flag. */
	takeOverflow(): boolean {
		const o = this.overflowed;
		this.overflowed = false;
		return o;
	}
}
