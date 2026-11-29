<script lang="ts">
	import { page } from '$app/state';
</script>

<svelte:head>
	<title>Nie znaleziono strony — SakuraOps</title>
</svelte:head>

<h1>Nie znaleziono strony</h1>
<section class="empty" aria-labelledby="nf-heading" data-testid="not-found">
	<h2 id="nf-heading">404</h2>
	<p>
		Strona <code>{page.url.pathname}</code> nie istnieje w tej wersji. Użyj nawigacji albo wróć do
		<a href="/">Pulpitu</a>.
	</p>
</section>

<style>
	h1 {
		font-size: 1.375rem;
		margin: 0 0 var(--space-4);
	}
	.empty {
		background: var(--panel);
		border-radius: var(--radius-panel);
		padding: var(--space-4);
		max-width: 48rem;
	}
	h2 {
		margin: 0 0 var(--space-2);
		font-size: 1.125rem;
		color: var(--warning);
	}
	p {
		margin: 0;
		color: var(--muted);
		overflow-wrap: anywhere;
	}
	code {
		font-family: var(--font-mono);
		font-size: 0.875rem;
	}
	a {
		color: var(--accent);
	}
</style>
