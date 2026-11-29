<script lang="ts">
	import { getContext } from 'svelte';
	import { AUTH_KEY, type AuthStore } from '../../../lib/auth/store.svelte';
	import SettingsPanel from '../../../lib/settings/SettingsPanel.svelte';
	import StatusPanel from '../../../lib/shell/StatusPanel.svelte';

	const auth = getContext<AuthStore>(AUTH_KEY);
</script>

<svelte:head>
	<title>Ustawienia — SakuraOps</title>
</svelte:head>

<h1>Ustawienia</h1>
{#if auth.state === 'auth_not_configured'}
	<section class="na" aria-labelledby="na-h" data-testid="settings-unavailable">
		<h2 id="na-h">Niedostępne</h2>
		<p>
			Ustawienia instancji są zapisane w bazie danych i wymagają zalogowanego użytkownika. Ten hub
			działa bez bazy i kont (tryb deweloperski), więc nie ma czego odczytać ani zmienić.
			Skonfiguruj bazę i logowanie, aby je zobaczyć (docs/dev/auth.md).
		</p>
	</section>
{:else}
	<SettingsPanel />
{/if}
<StatusPanel detailed />

<style>
	h1 {
		font-size: 1.375rem;
		margin: 0 0 var(--space-4);
	}
	.na {
		margin-bottom: var(--space-4);
		max-width: 48rem;
		background: var(--panel);
		border-radius: var(--radius-panel);
		padding: var(--space-4);
	}
	h2 {
		font-size: 1.125rem;
		margin: 0 0 var(--space-2);
		color: var(--warning);
	}
	p {
		margin: 0;
		color: var(--muted);
	}
</style>
