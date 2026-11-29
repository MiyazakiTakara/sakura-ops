<script lang="ts">
	import NotAvailable from '../../../lib/shell/NotAvailable.svelte';
</script>

<NotAvailable
	title="Serwery"
	reason="Rejestr serwerów nie jest jeszcze wdrożony: hub nie ma API serwerów ani agentów, więc nie ma czego wyświetlić. Nie sprawdzono żadnego serwera."
>
	<p class="coming">
		Tu pojawi się lista serwerów z grupami, stanem połączenia agenta i obserwacjami z czasem ich
		odczytu. Serwery będzie można dodać dopiero po wdrożeniu rejestracji agentów.
	</p>
</NotAvailable>

<style>
	.coming {
		margin: var(--space-3) 0 0;
		color: var(--muted);
	}
</style>
