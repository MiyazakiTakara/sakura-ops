<script lang="ts">
	// A real timestamp: relative text, absolute local time in the title, the instant in datetime.
	import { formatAbsolute, formatRelative } from './time';

	let { iso, now }: { iso: string; now: number } = $props();
	const rel = $derived(formatRelative(iso, now));
	const absolute = $derived(formatAbsolute(iso));
</script>

{#if rel && absolute}
	<time datetime={iso} title={absolute}>{rel}</time>
{:else}
	<span>brak poprawnej daty</span>
{/if}
