<script lang="ts">
	// A block of text the operator copies (a command, a token). It is a read-only text field, so it is focusable and selectable by keyboard and is
	// never interpreted as HTML. The copy button reports its
	// own outcome in a polite live region: success, or an honest failure (the clipboard needs a secure context and a user gesture),
	// after which the text can still be selected by hand because the block is focusable.
	let {
		label,
		text,
		testid,
		large = false
	}: { label: string; text: string; testid: string; large?: boolean } = $props();

	let result = $state<'' | 'ok' | 'failed'>('');
	const id = $props.id();
	// Enough rows for the wrapped text at a typical width; the field stays resizable and scrolls when the estimate is short.
	const rows = $derived(
		Math.min(
			20,
			text.split('\n').reduce((n, l) => n + Math.max(1, Math.ceil(l.length / 56)), 0)
		)
	);

	async function copy(): Promise<void> {
		try {
			await navigator.clipboard.writeText(text);
			result = 'ok';
		} catch {
			result = 'failed';
		}
	}
</script>

<div class="ew-block">
	<p id="{id}-l"><strong>{label}</strong></p>
	<textarea
		class="ew-code"
		class:ew-token={large}
		readonly
		spellcheck="false"
		wrap="soft"
		{rows}
		aria-labelledby="{id}-l"
		data-testid={testid}
		value={text}></textarea>
	<div class="ew-row">
		<button type="button" class="acc-btn acc-btn-sm" onclick={copy} data-testid="{testid}-copy">
			Kopiuj: {label}
		</button>
		<span role="status" data-testid="{testid}-copy-result">
			{#if result === 'ok'}Skopiowano do schowka.{:else if result === 'failed'}Schowek jest
				niedostępny. Zaznacz tekst ręcznie (pole jest aktywne klawiaturą).{/if}
		</span>
	</div>
</div>
