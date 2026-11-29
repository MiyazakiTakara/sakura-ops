<script lang="ts">
	// Confirmation of a destructive action. The safe choice (cancel) comes first, so it is the
	// element focused when the dialog opens; Enter does not confirm by accident.
	import Dialog from './Dialog.svelte';

	let {
		title,
		message,
		confirmLabel,
		pending = false,
		error = null,
		onconfirm,
		oncancel
	}: {
		title: string;
		message: string;
		confirmLabel: string;
		pending?: boolean;
		error?: string | null;
		onconfirm: () => void;
		oncancel: () => void;
	} = $props();
</script>

<Dialog {title} onclose={() => !pending && oncancel()}>
	<p>{message}</p>
	{#if error}
		<p class="acc-notice err" role="alert">{error}</p>
	{/if}
	<div class="acc-actions">
		<button type="button" class="acc-btn" disabled={pending} onclick={oncancel}>Anuluj</button>
		<button type="button" class="acc-btn acc-btn-danger" disabled={pending} onclick={onconfirm}>
			{pending ? 'Trwa…' : confirmLabel}
		</button>
	</div>
</Dialog>
