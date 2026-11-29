<script lang="ts">
	import { yaml } from '@codemirror/lang-yaml';
	import { HighlightStyle, syntaxHighlighting } from '@codemirror/language';
	import { EditorState } from '@codemirror/state';
	import { EditorView, keymap } from '@codemirror/view';
	import { tags as t } from '@lezer/highlight';
	import { basicSetup } from 'codemirror';
	import { onMount } from 'svelte';

	interface Props {
		value: string;
		label: string;
		/** Called with the whole text after every edit. */
		onchange?: (text: string) => void;
		/** Ctrl+S / Cmd+S. The browser's own "save page" is suppressed; nothing leaves the page. */
		onsave?: (text: string) => void;
		/** Fill the parent's height instead of the fixed 18rem of the spike page. */
		fill?: boolean;
	}

	let { value, label, onchange, onsave, fill = false }: Props = $props();
	let host: HTMLDivElement;
	let view: EditorView | undefined;

	export function focus(): void {
		view?.focus();
	}

	const theme = EditorView.theme(
		{
			'&': { backgroundColor: 'var(--terminal)', color: 'var(--text)', height: '100%' },
			'.cm-content': { fontFamily: 'var(--font-mono)', caretColor: 'var(--accent)' },
			'.cm-gutters': {
				backgroundColor: 'var(--panel)',
				color: 'var(--muted)',
				border: 'none'
			},
			'.cm-activeLine': { backgroundColor: 'rgb(255 255 255 / 5%)' },
			'&.cm-focused': { outline: '2px solid var(--accent)' }
		},
		{ dark: true }
	);

	// Token colours from the DESIGN.md palette; the default highlight style is made for light
	// backgrounds and fails WCAG AA contrast on the dark editor.
	const highlight = HighlightStyle.define([
		{ tag: [t.propertyName, t.keyword, t.definition(t.propertyName)], color: '#d9a0b7' },
		{ tag: [t.string, t.content], color: '#98cfa8' },
		{ tag: [t.number, t.bool, t.null, t.atom], color: '#e9bc83' },
		{ tag: [t.comment, t.lineComment], color: '#b9c1cb', fontStyle: 'italic' },
		{ tag: [t.meta, t.typeName, t.labelName], color: '#e9bc83' },
		{ tag: [t.punctuation, t.separator, t.brace, t.squareBracket], color: '#f0f2f5' }
	]);

	onMount(() => {
		view = new EditorView({
			parent: host,
			state: EditorState.create({
				doc: value,
				extensions: [
					basicSetup,
					yaml(),
					theme,
					syntaxHighlighting(highlight),
					EditorView.contentAttributes.of({ 'aria-label': label }),
					keymap.of([
						{
							key: 'Mod-s',
							preventDefault: true,
							run: (v) => {
								onsave?.(v.state.doc.toString());
								return true;
							}
						}
					]),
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

<div class="editor" class:fill bind:this={host}></div>

<style>
	.editor {
		height: 18rem;
		border: 1px solid var(--control-border);
		border-radius: var(--radius-control);
		overflow: hidden;
	}
	.editor.fill {
		height: 100%;
		min-height: 0;
		border: none;
		border-radius: 0;
		flex: 1;
	}
</style>
