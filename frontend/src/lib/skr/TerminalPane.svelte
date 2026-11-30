<script lang="ts">
	// The skr terminal: xterm.js renders text, LineEditor edits the line, SkrSession interprets it.
	// This component is imported lazily (TerminalHost), so xterm.js stays out of the main bundle.
	// It writes only text it built itself: server data goes through sanitizeLine first, and input
	// is never forwarded anywhere except to the command registry.
	import { FitAddon } from '@xterm/addon-fit';
	import { Unicode11Addon } from '@xterm/addon-unicode11';
	import { Terminal } from '@xterm/xterm';
	import '@xterm/xterm/css/xterm.css';
	import { onMount, tick } from 'svelte';
	import type ScratchEditorType from './ScratchEditor.svelte';
	import { commonPrefix } from './complete';
	import type { SkrHost } from './context';
	import { History } from './history';
	import { LineEditor, PROMPT, type Effect } from './lineEditor';
	import {
		INITIAL_REDRAW,
		redrawSequence,
		reflowedState,
		toLineEnd,
		type RedrawState
	} from './redraw';
	import type { CommandOutput, OutLine, Tone } from './registry';
	import { SkrSession } from './session';
	import { sanitizeLine, stringWidth } from './text';
	import { TypeAhead } from './typeahead';

	interface Props {
		host: SkrHost;
	}
	let { host }: Props = $props();

	const uid = $props.id();
	let termEl: HTMLDivElement;
	let instance: Terminal | undefined;

	/** Moves keyboard focus into the terminal input (or the editor while it is open). */
	export function focus(): void {
		instance?.focus();
	}

	const RESET = '\x1b[0m';
	// DESIGN.md colour tokens; the codes are built here, never taken from data.
	const TONE: Record<Tone, string> = {
		normal: '',
		head: '\x1b[1m',
		muted: '\x1b[38;2;185;193;203m',
		ok: '\x1b[38;2;152;207;168m',
		warn: '\x1b[38;2;233;188;131m',
		error: '\x1b[38;2;240;160;160m'
	};
	const PROMPT_ON = '\x1b[38;2;152;207;168m';
	const CLEAR_SCREEN = '\x1b[2J\x1b[3J\x1b[H';

	let live = $state('');
	let editing = $state<{
		text: string;
		done: (r: { saved: boolean; text: string }) => void;
	} | null>(null);
	let EditorComp = $state<typeof ScratchEditorType | null>(null);

	async function announce(message: string): Promise<void> {
		live = '';
		await tick();
		live = message;
	}

	onMount(() => {
		const term = new Terminal({
			convertEol: false,
			cursorBlink: !window.matchMedia('(prefers-reduced-motion: reduce)').matches,
			allowProposedApi: true, // term.unicode (cell widths)
			fontFamily: 'ui-monospace, "Cascadia Mono", "DejaVu Sans Mono", monospace',
			fontSize: 14,
			scrollback: 1000,
			theme: { background: '#101820', foreground: '#f0f2f5', cursor: '#d9a0b7' }
		});
		instance = term;
		const fit = new FitAddon();
		term.loadAddon(fit);
		term.loadAddon(new Unicode11Addon());
		term.unicode.activeVersion = '11'; // the width table lineLayout (text.ts) mirrors
		term.open(termEl);
		fit.fit();
		if (term.textarea) {
			term.textarea.setAttribute('aria-label', 'Wiersz poleceń skr');
			term.textarea.setAttribute('lang', 'pl');
		}

		const history = new History(host.username);
		const editor = new LineEditor(history);
		let abort: AbortController | null = null;
		let busy = false;
		let pendingConfirm: ((yes: boolean) => void) | null = null;
		let drawn: RedrawState = INITIAL_REDRAW;
		// Keys typed while a command runs wait here and are replayed when the prompt returns.
		const typeAhead = new TypeAhead();
		const DROPPED: OutLine = {
			text: 'Pominięto znaki wpisane podczas wykonywania polecenia.',
			tone: 'muted'
		};

		const session = new SkrSession(host, {
			history,
			print: (lines) => emit(lines),
			confirm: (question, signal) =>
				new Promise<boolean>((resolve) => {
					const finish = (yes: boolean): void => {
						pendingConfirm = null;
						resolve(yes);
					};
					signal.addEventListener('abort', () => finish(false), { once: true });
					// Text typed before the question existed must never answer it.
					const dropped = !typeAhead.isEmpty || typeAhead.takeOverflow();
					typeAhead.clear();
					const q: OutLine = { text: question, tone: 'warn' };
					writeLines(dropped ? [DROPPED, q] : [q]);
					pendingConfirm = finish;
					redraw();
				}),
			edit: (text, signal) =>
				new Promise((resolve) => {
					void import('./ScratchEditor.svelte').then(async (m) => {
						EditorComp = m.default;
						const done = (r: { saved: boolean; text: string }): void => {
							editing = null;
							void tick().then(() => {
								fit.fit();
								term.focus();
							});
							resolve(r);
						};
						signal.addEventListener('abort', () => done({ saved: false, text }), { once: true });
						editing = { text, done };
					});
				})
		});

		const promptText = (): string => {
			if (pendingConfirm) return '? ';
			const s = editor.searching;
			if (s) return `(szukaj${s.found || s.query === '' ? '' : ', brak'}: ${s.query}) `;
			return PROMPT;
		};

		const redraw = (): void => {
			if (busy && !pendingConfirm) return;
			const text = promptText();
			const colour = pendingConfirm ? TONE.warn : PROMPT_ON;
			const [seq, next] = redrawSequence(
				{
					promptAnsi: `${colour}${text}${RESET}`,
					promptWidth: stringWidth(text),
					line: editor.line,
					cursor: editor.cursor,
					cols: term.cols
				},
				drawn
			);
			drawn = next;
			term.write(seq);
		};

		// Output goes below the (possibly wrapped) prompt line; afterwards the cursor is at column 0
		// of a fresh row and the next redraw starts there.
		const below = (): void => {
			const [seq] = toLineEnd(drawn);
			term.write(seq);
			drawn = INITIAL_REDRAW;
		};

		// Every line passes through sanitizeLine: this is the one place text reaches the terminal.
		function emit(lines: readonly OutLine[]): void {
			for (const l of lines) {
				const colour = TONE[l.tone ?? 'normal'];
				term.write(`${colour}${sanitizeLine(l.text)}${colour ? RESET : ''}\r\n`);
			}
		}

		function writeLines(lines: readonly OutLine[]): void {
			below();
			term.write('\r\n');
			emit(lines);
		}

		const clearScreen = (): void => {
			term.write(CLEAR_SCREEN);
			drawn = INITIAL_REDRAW;
		};

		const interrupt = (): void => {
			if (busy) {
				abort?.abort();
				return;
			}
			below();
			term.write('\r\n^C\r\n');
			redraw();
		};

		async function runLine(line: string): Promise<void> {
			below();
			term.write('\r\n');
			busy = true;
			abort = new AbortController();
			let out: CommandOutput | null;
			try {
				out = await session.run(line, abort.signal);
			} finally {
				busy = false;
				abort = null;
			}
			if (out) {
				if (out.clear) clearScreen();
				else emit(out.lines);
				void announce(
					out.summary ??
						(out.ok === false ? 'Polecenie zakończone błędem.' : 'Polecenie zakończone.')
				);
			}
			if (typeAhead.takeOverflow()) emit([DROPPED]);
			redraw();
			replay();
		}

		// The prompt is back: type the queued input now, in order, as if typed at this moment. An Enter
		// starts the next command (busy again), which pauses the replay until that one finishes.
		function replay(): void {
			while (!busy && !pendingConfirm && !editing) {
				const it = typeAhead.next();
				if (!it) return;
				apply(
					it.kind === 'paste'
						? editor.paste(it.data)
						: editor.feed(it.kind === 'enter' ? '\r' : it.data)
				);
			}
		}

		async function runComplete(): Promise<void> {
			await completeLine();
			if (typeAhead.takeOverflow()) {
				writeLines([DROPPED]);
				redraw();
			}
			replay();
		}

		async function completeLine(): Promise<void> {
			const line = editor.line;
			busy = true;
			abort = new AbortController();
			let c;
			try {
				c = await session.complete(line, abort.signal);
			} finally {
				busy = false;
				abort = null;
			}
			if (editor.line !== line) return; // the user kept typing while the answer was loading
			const candidates = (c?.candidates ?? []).filter((x) => sanitizeLine(x) === x);
			if (!c || candidates.length === 0) return;
			const typed = line.slice(c.start);
			if (candidates.length === 1) {
				editor.applyCompletion(c.start, `${candidates[0]} `);
				redraw();
				return;
			}
			const common = commonPrefix(candidates);
			if (common.length > typed.length) {
				editor.applyCompletion(c.start, common);
				redraw();
				return;
			}
			const shown = candidates.slice(0, 40);
			writeLines([
				{ text: shown.join('  ') + (candidates.length > 40 ? '  …' : ''), tone: 'muted' }
			]);
			redraw();
		}

		const apply = (effects: Effect[]): void => {
			for (const e of effects) {
				switch (e.type) {
					case 'redraw':
						redraw();
						break;
					case 'bell':
						break;
					case 'print':
						writeLines(e.lines.map((text) => ({ text })));
						redraw();
						break;
					case 'interrupt':
						interrupt();
						break;
					case 'clear':
						clearScreen();
						redraw();
						break;
					case 'complete':
						if (!pendingConfirm) void runComplete();
						break;
					case 'submit':
						if (pendingConfirm) {
							const answer = e.line.trim().toLocaleLowerCase('pl') === 'tak';
							below();
							term.write('\r\n');
							pendingConfirm(answer);
						} else {
							void runLine(e.line);
						}
						break;
				}
			}
		};

		const sub = term.onData((data) => {
			if (busy && !pendingConfirm) {
				// Ctrl+C interrupts and discards pending input; printable text and Enter wait in the
				// bounded type-ahead buffer; other keys are ignored.
				if (typeAhead.push(data) === 'interrupt') {
					typeAhead.clear();
					abort?.abort();
				}
				return;
			}
			apply(editor.feed(data));
		});

		// Paste never goes through the key path: control sequences are stripped and line breaks
		// become spaces, so pasted text can neither submit a line nor move the cursor around.
		const onPaste = (ev: ClipboardEvent): void => {
			ev.preventDefault();
			ev.stopPropagation();
			if (busy && !pendingConfirm) {
				typeAhead.pushPaste(ev.clipboardData?.getData('text/plain') ?? '');
				return;
			}
			apply(editor.paste(ev.clipboardData?.getData('text/plain') ?? ''));
		};
		termEl.addEventListener('paste', onPaste, true);

		term.write(`${TONE.head}SakuraOps skr${RESET}\r\n`);
		const who =
			host.mode === 'signed_in' && host.username
				? `Zalogowano jako ${sanitizeLine(host.username, 60)}. `
				: '';
		term.write(`${TONE.muted}${who}Wpisz help, aby zobaczyć polecenia.${RESET}\r\n`);
		if (host.mode !== 'signed_in') {
			term.write(`${TONE.warn}Brak sesji: polecenia API wymagają zalogowania.${RESET}\r\n`);
		}
		redraw();

		// After a width change the terminal has reflowed the wrapped input line itself; the redraw
		// state is rebuilt from the real buffer so the repaint starts on the right row.
		let lastCols = term.cols;
		const ro = new ResizeObserver(() => {
			if (termEl.offsetWidth === 0 || termEl.offsetHeight === 0) return; // hidden (editor open)
			fit.fit();
			if (term.cols === lastCols) return;
			lastCols = term.cols;
			if (busy && !pendingConfirm) return;
			term.write('', () => {
				const b = term.buffer.active;
				drawn = reflowedState(
					(i) => b.getLine(i)?.isWrapped ?? false,
					b.baseY + b.cursorY,
					drawn.extra
				);
				redraw();
			});
		});
		ro.observe(termEl);

		return () => {
			abort?.abort();
			editing?.done({ saved: false, text: editing.text });
			termEl.removeEventListener('paste', onPaste, true);
			ro.disconnect();
			sub.dispose();
			instance = undefined;
			term.dispose();
		};
	});
</script>

<span id="{uid}-label" class="visually-hidden">
	Terminal skr. Wpisz help, aby zobaczyć polecenia. Tab uzupełnia, strzałki w górę i w dół
	przywołują historię. Naciśnij Ctrl+] albo Escape, aby opuścić terminal i wrócić do paska tytułu
	okna.
</span>
<div class="wrap">
	<div
		class="term"
		bind:this={termEl}
		hidden={editing !== null}
		role="group"
		aria-label="Terminal skr"
		aria-describedby="{uid}-label"
	></div>
	{#if editing && EditorComp}
		{@const Editor = EditorComp}
		<Editor initial={editing.text} onclose={editing.done} />
	{/if}
	<div class="visually-hidden" role="status" aria-live="polite" aria-atomic="true">{live}</div>
</div>

<style>
	.visually-hidden {
		position: absolute;
		width: 1px;
		height: 1px;
		overflow: hidden;
		clip-path: inset(50%);
		white-space: nowrap;
	}
	.wrap {
		flex: 1;
		min-width: 0;
		min-height: 0;
		display: flex;
	}
	.term {
		flex: 1;
		min-width: 0;
		padding: var(--space-2);
		background: var(--terminal);
		overflow: hidden;
	}
	.term[hidden] {
		display: none;
	}
</style>
