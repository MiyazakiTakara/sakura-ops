<script lang="ts">
	// The multi-line editor of skr (docs/09-terminal.md). CodeMirror 6, loaded only when the
	// `edit` command opens it. It edits a local scratch buffer of this browser tab: nothing is
	// sent anywhere and nothing is stored (no localStorage, no server) until a real workspace API
	// exists. Ctrl+S keeps the text for the rest of the session; closing with unsaved changes asks.
	import { onMount } from 'svelte';
	import YamlEditor from './YamlEditor.svelte';

	interface Props {
		initial: string;
		/** Called with the saved text (or the initial one) when the editor closes. */
		onclose: (result: { saved: boolean; text: string }) => void;
	}

	let { initial, onclose }: Props = $props();
	// svelte-ignore state_referenced_locally
	let saved = $state(initial);
	// svelte-ignore state_referenced_locally
	let current = $state(initial);
	let confirmDiscard = $state(false);
	let note = $state('');
	let editor = $state<YamlEditor>();
	let discardButton = $state<HTMLButtonElement>();

	const dirty = $derived(current !== saved);

	function save(text: string = current): void {
		saved = text;
		current = text;
		confirmDiscard = false;
		note = 'Zapisano w szkicu tej karty. Nic nie zostało wysłane na serwer.';
	}

	function close(): void {
		if (dirty && !confirmDiscard) {
			confirmDiscard = true;
			note = 'Są niezapisane zmiany.';
			queueMicrotask(() => discardButton?.focus());
			return;
		}
		onclose({ saved: saved !== initial, text: saved });
	}

	onMount(() => editor?.focus());
</script>

<div class="scratch" role="group" aria-label="Edytor szkicu">
	<div class="bar">
		<button type="button" onclick={() => save()}>Zapisz (Ctrl+S)</button>
		{#if confirmDiscard}
			<button type="button" bind:this={discardButton} onclick={close}>
				Odrzuć zmiany i zamknij
			</button>
			<button
				type="button"
				onclick={() => {
					confirmDiscard = false;
					note = '';
					editor?.focus();
				}}
			>
				Wróć do edycji
			</button>
		{:else}
			<button type="button" onclick={close}>Zamknij edytor</button>
		{/if}
		<span class="state" role="status" aria-live="polite">
			{note || (dirty ? 'Niezapisane zmiany' : 'Bez zmian')}
		</span>
	</div>
	<div class="area">
		<YamlEditor
			bind:this={editor}
			value={initial}
			label="Edytor szkicu (YAML lub tekst)"
			fill
			onchange={(t) => {
				current = t;
				if (confirmDiscard) confirmDiscard = false;
			}}
			onsave={save}
		/>
	</div>
</div>

<style>
	.scratch {
		flex: 1;
		min-width: 0;
		min-height: 0;
		display: flex;
		flex-direction: column;
		background: var(--terminal);
	}
	.bar {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-2);
		background: var(--panel);
	}
	.bar button {
		font: inherit;
		color: var(--text);
		background: var(--elevated);
		border: 1px solid var(--control-border);
		border-radius: var(--radius-control);
		padding: var(--space-1) var(--space-3);
		min-height: 32px;
		cursor: pointer;
	}
	.state {
		color: var(--muted);
		font-size: 0.875rem;
	}
	.area {
		flex: 1;
		min-height: 0;
		display: flex;
	}
</style>
