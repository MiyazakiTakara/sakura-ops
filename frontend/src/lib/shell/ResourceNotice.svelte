<script lang="ts">
	// The non-data states of a page that reads one resource: loading, forbidden, refused and
	// unreachable. `ok` and `stale` are rendered by the page itself (it owns the data); the stale
	// banner is `StaleBanner` below. No state here is a security boundary.
	import { explainRefusal, type ResourceState } from '../api/resource';

	let {
		state,
		what,
		busy = false,
		onretry
	}: {
		state: ResourceState<unknown>;
		/** Genitive-free noun phrase used in the sentences, e.g. "ustawień instancji". */
		what: string;
		busy?: boolean;
		onretry: () => void;
	} = $props();

	const refusal = $derived(state.kind === 'refused' ? explainRefusal(state.code) : null);
</script>

{#if state.kind === 'loading'}
	<p class="box" role="status" data-testid="resource-loading">Wczytywanie {what}…</p>
{:else if state.kind === 'forbidden'}
	<section class="box denied" aria-labelledby="forbidden-heading" data-testid="resource-forbidden">
		<h2 id="forbidden-heading">Brak uprawnień</h2>
		<p>
			Twoje konto nie ma uprawnienia do odczytu {what}. To decyzja serwera, nie błąd połączenia.
			Poproś administratora o odpowiednią rolę.
		</p>
		{#if state.requestId}<p class="detail">
				Identyfikator żądania: <code>{state.requestId}</code>
			</p>{/if}
	</section>
{:else if state.kind === 'refused' || state.kind === 'unreachable'}
	<div class="box failed" role="alert" data-testid="resource-error">
		{#if refusal && state.kind === 'refused'}
			<p><strong>Nie udało się wczytać {what}.</strong> {refusal.summary}</p>
			<p>Następny krok: {refusal.next}</p>
			<p class="detail">
				Kod: <code>{state.code}</code>, identyfikator żądania: <code>{state.requestId}</code>
			</p>
		{:else}
			<p><strong>Nie udało się wczytać {what}.</strong> Brak poprawnej odpowiedzi huba.</p>
			<p>Następny krok: sprawdź, czy hub działa i czy przeglądarka ma z nim połączenie.</p>
		{/if}
		<button type="button" class="secondary" onclick={onretry} disabled={busy}>
			{busy ? 'Wczytywanie…' : 'Spróbuj ponownie'}
		</button>
	</div>
{/if}

<style>
	.box {
		background: var(--panel);
		border-radius: var(--radius-panel);
		padding: var(--space-4);
		max-width: 48rem;
		margin: 0 0 var(--space-4);
		border-left: 3px solid var(--muted);
	}
	.box p {
		margin: 0 0 var(--space-2);
	}
	.denied {
		border-left-color: var(--warning);
	}
	.denied h2 {
		margin: 0 0 var(--space-2);
		font-size: 1.125rem;
		color: var(--warning);
	}
	.failed {
		border-left-color: var(--danger);
	}
	.detail {
		color: var(--muted);
		font-size: 0.875rem;
	}
	code {
		font-family: var(--font-mono);
	}
	.secondary {
		font: inherit;
		min-height: 44px;
		padding: var(--space-2) var(--space-4);
		background: transparent;
		color: var(--text);
		border: 1px solid var(--control-border);
		border-radius: var(--radius-control);
		cursor: pointer;
	}
	.secondary:disabled {
		cursor: progress;
		color: var(--muted);
	}
</style>
