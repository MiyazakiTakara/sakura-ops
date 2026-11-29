<script lang="ts">
	import StatusPanel from '../../lib/shell/StatusPanel.svelte';
</script>

<svelte:head>
	<title>Pulpit — SakuraOps</title>
</svelte:head>

<h1>Pulpit</h1>
<p class="lead">
	Stan instancji pochodzi z odpowiedzi huba. Serwery, zadania i historia uruchomień pojawią się po
	wdrożeniu odpowiednich API; do tego czasu ich sekcje mówią wprost, że są puste.
</p>
<StatusPanel />

<style>
	h1 {
		font-size: 1.375rem;
		margin: 0 0 var(--space-2);
	}
	.lead {
		color: var(--muted);
		max-width: 48rem;
		margin: 0 0 var(--space-4);
	}
</style>
