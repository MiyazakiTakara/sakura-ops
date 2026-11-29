<script lang="ts">
	// The CodeMirror 6 editor of the task editor screen (YAML or JSON). This file is the lazy chunk:
	// the route imports it with import() only when the editor screen opens, so no CodeMirror byte is
	// in the first load. It edits text in memory and reports it through callbacks; saving,
	// validation and publishing are the page's business and always go to the server.
	//
	// Keyboard: Tab is NOT bound to indentation (basicSetup leaves it to the browser), so Tab always
	// leaves the editor; indent with Ctrl+] and Ctrl+[ (Cmd on macOS). Ctrl+S saves the draft and
	// Ctrl+Enter validates now.
	import { json } from '@codemirror/lang-json';
	import { yaml } from '@codemirror/lang-yaml';
	import { syntaxHighlighting } from '@codemirror/language';
	import { Compartment, EditorState, Prec, StateEffect, StateField } from '@codemirror/state';
	import { Decoration, EditorView, keymap, type DecorationSet } from '@codemirror/view';
	import { basicSetup } from 'codemirror';
	import { onMount } from 'svelte';
	import { editorHighlight, editorTheme } from '../skr/editorTheme';
	import type { TaskFormat } from '../api/tasks';

	interface Props {
		value: string;
		format: TaskFormat;
		label: string;
		/** Called with the whole text after every edit. */
		onchange?: (text: string) => void;
		/** Ctrl+S / Cmd+S. The browser's own "save page" is suppressed. */
		onsave?: () => void;
		/** Ctrl+Enter / Cmd+Enter. */
		onvalidate?: () => void;
	}

	let { value, format, label, onchange, onsave, onvalidate }: Props = $props();
	let host: HTMLDivElement;
	let view: EditorView | undefined;
	const lang = new Compartment();

	const setIssueLines = StateEffect.define<number[]>();
	const issueLine = Decoration.line({ class: 'cm-issue-line' });
	const issueField = StateField.define<DecorationSet>({
		create: () => Decoration.none,
		update(deco, tr) {
			let next = deco.map(tr.changes);
			for (const e of tr.effects) {
				if (!e.is(setIssueLines)) continue;
				const doc = tr.state.doc;
				const lines = [...new Set(e.value)]
					.filter((n) => n >= 1 && n <= doc.lines)
					.sort((a, b) => a - b);
				next = Decoration.set(lines.map((n) => issueLine.range(doc.line(n).from)));
			}
			return next;
		},
		provide: (f) => EditorView.decorations.from(f)
	});
	const issueTheme = EditorView.baseTheme({
		'.cm-issue-line': {
			backgroundColor: 'rgb(240 160 160 / 14%)',
			borderLeft: '3px solid var(--danger)',
			textDecoration: 'underline wavy var(--danger) 1px'
		}
	});

	const language = (f: TaskFormat) => (f === 'json' ? json() : yaml());

	export function focus(): void {
		view?.focus();
	}

	export function getText(): string {
		return view ? view.state.doc.toString() : value;
	}

	/** Replaces the whole text (format conversion, reload after a conflict). Fires onchange. */
	export function setText(text: string): void {
		if (!view) return;
		view.dispatch({ changes: { from: 0, to: view.state.doc.length, insert: text } });
	}

	/** Puts the cursor at a 1-based line and column, scrolls it into view and focuses the editor. */
	export function goTo(line: number, column = 1): void {
		if (!view) return;
		const doc = view.state.doc;
		const l = doc.line(Math.min(Math.max(line, 1), doc.lines));
		const pos = l.from + Math.min(Math.max(column - 1, 0), l.length);
		view.dispatch({
			selection: { anchor: pos },
			effects: EditorView.scrollIntoView(pos, { y: 'center' })
		});
		view.focus();
	}

	/** Marks the lines the server complained about (decoration only; the issue list is the text). */
	export function mark(lines: number[]): void {
		view?.dispatch({ effects: setIssueLines.of(lines) });
	}

	$effect(() => {
		const f = format;
		view?.dispatch({ effects: lang.reconfigure(language(f)) });
	});

	onMount(() => {
		view = new EditorView({
			parent: host,
			state: EditorState.create({
				doc: value,
				extensions: [
					basicSetup,
					lang.of(language(format)),
					editorTheme,
					issueTheme,
					issueField,
					syntaxHighlighting(editorHighlight),
					EditorView.contentAttributes.of({ 'aria-label': label }),
					// High precedence: basicSetup binds Mod-Enter (insert blank line) already.
					Prec.high(
						keymap.of([
							{
								key: 'Mod-s',
								preventDefault: true,
								run: () => {
									onsave?.();
									return true;
								}
							},
							{
								key: 'Mod-Enter',
								preventDefault: true,
								run: () => {
									onvalidate?.();
									return true;
								}
							}
						])
					),
					EditorView.updateListener.of((u) => {
						if (u.docChanged) onchange?.(u.state.doc.toString());
					})
				]
			})
		});
		return () => {
			view?.destroy();
			view = undefined;
		};
	});
</script>

<div class="te-cm" bind:this={host} data-testid="task-editor"></div>

<style>
	.te-cm {
		height: min(32rem, 60vh);
		min-height: 14rem;
		border: 1px solid var(--control-border);
		border-radius: var(--radius-control);
		overflow: hidden;
	}
</style>
