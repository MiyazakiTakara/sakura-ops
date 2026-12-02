<script lang="ts">
	// The last known facts of a host: the operating system, kernel, architecture, uptime and boot id read by its agent
	// (the latest succeeded linux.facts command). Nothing here is measured by the browser or invented: no facts yet is
	// said as such, old facts are labelled stale, and the time of the reading is always shown. The server decides who may
	// see them (the same visibility as the host itself).
	import { onMount } from 'svelte';
	import { formatDate } from '../account/format';
	import { getHostFacts, type HostFacts } from '../api/hosts';
	import { ResourceStore } from '../api/resourceStore.svelte';
	import type { AuthStore } from '../auth/store.svelte';
	import ResourceNotice from '../shell/ResourceNotice.svelte';
	import StaleBanner from '../shell/StaleBanner.svelte';
	import { formatUptime } from '../runs/results';
	import { toCallResult } from './adapt';

	let { auth, hostId }: { auth: AuthStore; hostId: string } = $props();

	// svelte-ignore state_referenced_locally
	const store = new ResourceStore<HostFacts>(async () =>
		toCallResult(await getHostFacts(auth, hostId))
	);
	const s = $derived(store.state);
	const facts = $derived(s.kind === 'ok' || s.kind === 'stale' ? s.data : null);

	onMount(() => void store.refresh());

	/** Uptime at the time of the reading plus the time that passed since, so an old reading is not shown as the present. */
	const hint = (f: Extract<HostFacts, { collected: true }>): string =>
		`Czas działania z chwili odczytu (${formatDate(f.observedAt)}); od tego czasu serwer mógł zostać uruchomiony ponownie.`;
</script>

<section class="hs-card" aria-labelledby="hf-h" data-testid="host-facts">
	<div class="hs-head">
		<h2 id="hf-h">Informacje o systemie</h2>
		{#if facts && facts.collected}
			<span class="acc-badge" data-testid="facts-freshness" data-stale={facts.stale}>
				{facts.stale ? 'nieaktualne' : 'aktualne'}
			</span>
		{/if}
	</div>

	{#if s.kind === 'stale'}
		<StaleBanner at={s.at} busy={store.refreshing} onretry={() => store.refresh()} />
	{/if}

	{#if facts === null}
		<ResourceNotice
			state={s}
			what="informacji o systemie"
			busy={store.refreshing}
			onretry={() => store.refresh()}
		/>
	{:else if !facts.collected}
		<p class="acc-lead" data-testid="facts-none">
			Nie zebrano jeszcze informacji o tym serwerze. Uruchom zadanie „Informacje o systemie”
			(linux-facts); wynik pojawi się tutaj.
		</p>
	{:else}
		{#if facts.stale}
			<p class="acc-notice warn" data-testid="facts-stale-note">
				Ostatni odczyt jest starszy niż {Math.round(facts.staleAfterSeconds / 3600)} h. Uruchom zadanie
				„Informacje o systemie” ponownie, żeby je odświeżyć.
			</p>
		{/if}
		<dl class="hs-dl">
			<dt>System</dt>
			<dd data-fact="os_id"><code>{facts.osId}</code> <code>{facts.osVersion}</code></dd>
			<dt>Jądro</dt>
			<dd data-fact="kernel"><code>{facts.kernel}</code></dd>
			<dt>Architektura</dt>
			<dd data-fact="arch"><code>{facts.arch}</code></dd>
			<dt>Czas działania</dt>
			<dd data-fact="uptime">
				{formatUptime(facts.uptimeSeconds)}
				<span class="hs-none">{hint(facts)}</span>
			</dd>
			<dt>Identyfikator rozruchu</dt>
			<dd data-fact="boot_id"><code>{facts.bootId}</code></dd>
			<dt>Odczytano (zegar agenta)</dt>
			<dd data-fact="observed_at">{formatDate(facts.observedAt)}</dd>
			<dt>Zapisano w hubie</dt>
			<dd data-fact="received_at">{formatDate(facts.receivedAt)}</dd>
		</dl>
	{/if}
	<div class="acc-actions">
		<button
			type="button"
			class="acc-btn"
			disabled={store.refreshing}
			onclick={() => store.refresh()}
		>
			Odśwież
		</button>
	</div>
</section>
