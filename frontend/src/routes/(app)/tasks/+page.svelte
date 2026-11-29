<script lang="ts">
	import NotAvailable from '../../../lib/shell/NotAvailable.svelte';
</script>

<NotAvailable
	title="Zadania"
	reason="Katalog zadań, plany i historia uruchomień nie są jeszcze wdrożone: hub nie ma API zadań. Nic nie zostało uruchomione."
>
	<p class="coming">
		Tu pojawi się katalog zadań w jednym formacie, plan z podglądem skutków przed uruchomieniem oraz
		historia uruchomień. Nic nie zostanie wykonane bez jawnego planu.
	</p>
</NotAvailable>

<style>
	.coming {
		margin: var(--space-3) 0 0;
		color: var(--muted);
	}
</style>
