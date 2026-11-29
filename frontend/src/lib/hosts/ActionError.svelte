<script lang="ts">
	// Failure of a write inside a dialog. A lost If-Match race (412) offers a reload and never a
	// retry with the old version: the user must look at what the other person changed.
	let {
		message,
		requestId = null,
		conflict = false,
		onrefresh,
		el = $bindable()
	}: {
		message: string;
		requestId?: string | null;
		conflict?: boolean;
		onrefresh?: () => void;
		el?: HTMLElement;
	} = $props();
</script>

<div class="acc-notice err" role="alert" tabindex="-1" bind:this={el} data-testid="host-error">
	<p>{message}</p>
	{#if requestId}<p class="acc-detail">Identyfikator żądania: {requestId}</p>{/if}
	{#if conflict && onrefresh}
		<div class="acc-actions">
			<button type="button" class="acc-btn acc-btn-sm" onclick={onrefresh}>
				Odśwież dane serwera
			</button>
		</div>
	{/if}
</div>
