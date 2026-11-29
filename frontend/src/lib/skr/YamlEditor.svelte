<script lang="ts">
	import { yaml } from '@codemirror/lang-yaml';
	import { syntaxHighlighting } from '@codemirror/language';
	import { EditorState } from '@codemirror/state';
	import { EditorView, keymap } from '@codemirror/view';
	import { basicSetup } from 'codemirror';
	import { onMount } from 'svelte';
	import { editorHighlight, editorTheme } from './editorTheme';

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

	onMount(() => {
		view = new EditorView({
			parent: host,
			state: EditorState.create({
				doc: value,
				extensions: [
					basicSetup,
					yaml(),
					editorTheme,
					syntaxHighlighting(editorHighlight),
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
