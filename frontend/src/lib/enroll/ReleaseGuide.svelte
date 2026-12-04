<script lang="ts">
	// How to verify the release before running the installer (docs/dev/release.md, docs/dev/enroll-script.md). Every value comes from the
	// hub's enrollment information file. A value that was not configured is said to be missing: the panel never invents a key id.
	import CommandBlock from './CommandBlock.svelte';
	import { releaseGuide } from './messages';
	import type { ConfigState } from './wizardStore.svelte';

	let { config, onretry }: { config: ConfigState; onretry: () => void } = $props();
	const guide = $derived(config.kind === 'ok' ? releaseGuide(config.config) : null);
</script>

<section class="ew-card" aria-labelledby="rg-h" data-testid="release-guide">
	<h2 id="rg-h">Weryfikacja wydania przed instalacją</h2>
	{#if config.kind === 'loading'}
		<p role="status">Wczytywanie konfiguracji wydania…</p>
	{:else if config.kind === 'forbidden'}
		<p class="acc-notice err" role="alert" data-testid="release-forbidden">
			Brak uprawnień do odczytu konfiguracji rejestracji (wymaga enrollment.manage). To decyzja
			serwera.
		</p>
	{:else if config.kind === 'error'}
		<div class="acc-notice err" role="alert" data-testid="release-error">
			<p>
				Nie udało się wczytać konfiguracji wydania (kod: <code>{config.code}</code>). Nie pokazuję
				żadnych wartości.
			</p>
			<div class="acc-actions">
				<button type="button" class="acc-btn acc-btn-sm" onclick={onretry}>Spróbuj ponownie</button>
			</div>
		</div>
	{:else if guide}
		<p class="acc-lead">
			Instalator sam sprawdza podpis wydania, ale zaufanie zaczyna się od plików, które kładziesz na
			serwerze: weryfikator i klucz publiczny musisz dostać kanałem niezależnym od tego panelu.
		</p>
		<p
			class="acc-notice {guide.keyConfigured ? '' : 'warn'}"
			data-testid="release-key"
			data-configured={guide.keyConfigured}
		>
			{guide.keyStatement}
		</p>
		<p
			class="acc-notice {guide.verifierConfigured ? '' : 'warn'}"
			data-testid="release-verifier"
			data-configured={guide.verifierConfigured}
		>
			{guide.verifierStatement}
		</p>
		<CommandBlock
			label="Polecenia weryfikacji (nic nie zmieniają)"
			text={guide.commands.join('\n')}
			testid="release-commands"
		/>
		{#each guide.notes as n (n)}
			<p class="acc-notice warn" data-testid="release-note">{n}</p>
		{/each}
		<ul class="ew-list">
			{#each guide.compare as line (line)}<li>{line}</li>{/each}
		</ul>
		{#if config.kind === 'ok' && (config.config.controllerCaSha256 || config.config.gatewayCaSha256)}
			<h3>Certyfikaty CA, które host przypina</h3>
			<dl class="hs-dl" data-testid="release-ca">
				{#if config.config.controllerCaSha256}
					<dt>Plik controller-ca.crt (SHA-256)</dt>
					<dd><code>{config.config.controllerCaSha256}</code></dd>
				{/if}
				{#if config.config.gatewayCaSha256}
					<dt>Plik gateway-ca.crt (SHA-256)</dt>
					<dd><code>{config.config.gatewayCaSha256}</code></dd>
				{/if}
			</dl>
			<p class="acc-detail">
				Porównaj z wynikiem <code>sha256sum</code> tych plików na serwerze. Pliki CA też dostarcz kanałem
				niezależnym od panelu.
			</p>
		{/if}
	{/if}
</section>
