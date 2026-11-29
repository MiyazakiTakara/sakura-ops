<script lang="ts">
	// Shown above data that could not be refreshed. The data below it is the last good read and is
	// never presented as current (DESIGN.md: stale must not look like fresh).
	import { formatTime } from './status';

	let { at, busy = false, onretry }: { at: number; busy?: boolean; onretry: () => void } = $props();
</script>

<div class="stale" role="status" data-testid="resource-stale">
	<p>
		<strong>Dane nieaktualne.</strong> Ostatni udany odczyt: {formatTime(at)}. Ostatnie odświeżenie
		nie powiodło się.
	</p>
	<button type="button" onclick={onretry} disabled={busy}>
		{busy ? 'Wczytywanie…' : 'Odśwież'}
	</button>
</div>

<style>
	.stale {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-3);
		background: var(--panel);
		border-left: 3px solid var(--warning);
		border-radius: var(--radius-panel);
		padding: var(--space-3) var(--space-4);
		max-width: 48rem;
		margin: 0 0 var(--space-4);
	}
	p {
		margin: 0;
	}
	button {
		font: inherit;
		min-height: 44px;
		padding: var(--space-2) var(--space-4);
		background: transparent;
		color: var(--text);
		border: 1px solid var(--control-border);
		border-radius: var(--radius-control);
		cursor: pointer;
	}
	button:disabled {
		cursor: progress;
		color: var(--muted);
	}
</style>
