<script lang="ts">
	// The last known resource observation of a host: memory, swap, load, CPUs, uptime and the fullest local filesystem, read by its agent
	// (the latest succeeded linux.resources command; read only). Nothing here is measured by the browser or invented: no reading yet is
	// said as such, an old reading is labelled stale (the hub's clock against the host's observation_ttl_minutes), a partial reading
	// lists what could not be read and shows no value for it, and both times of the reading are always shown. The server decides who may
	// see it (the same visibility as the host itself).
	import { onMount } from 'svelte';
	import { getHostResources, type HostResources } from '../api/hostResources';
	import { ResourceStore } from '../api/resourceStore.svelte';
	import type { AuthStore } from '../auth/store.svelte';
	import ResourceNotice from '../shell/ResourceNotice.svelte';
	import StaleBanner from '../shell/StaleBanner.svelte';
	import { toCallResult } from './adapt';
	import {
		diskText,
		formatPercent,
		loadText,
		memoryUsed,
		partialReason,
		swapUsed,
		timesText,
		ttlText,
		uptimeText,
		MISSING,
		needsLinuxBasicV2
	} from './resources';

	let {
		auth,
		hostId,
		profile
	}: { auth: AuthStore; hostId: string; profile?: { slug: string; version: number } } = $props();

	// svelte-ignore state_referenced_locally
	const store = new ResourceStore<HostResources>(async () =>
		toCallResult(await getHostResources(auth, hostId))
	);
	const s = $derived(store.state);
	const res = $derived(s.kind === 'ok' || s.kind === 'stale' ? s.data : null);

	onMount(() => void store.refresh());
</script>

<section class="hs-card" aria-labelledby="hr-h" data-testid="host-resources">
	<div class="hs-head">
		<h2 id="hr-h">Zasoby serwera</h2>
		{#if res && res.collected}
			<span class="acc-badge" data-testid="resources-freshness" data-stale={res.stale}>
				{res.stale ? 'nieaktualne' : 'aktualne'}
			</span>
			{#if res.status === 'partial'}
				<span class="acc-badge" data-testid="resources-partial">odczyt częściowy</span>
			{/if}
		{/if}
	</div>

	{#if s.kind === 'stale'}
		<StaleBanner at={s.at} busy={store.refreshing} onretry={() => store.refresh()} />
	{/if}

	{#if res === null}
		<ResourceNotice
			state={s}
			what="zasobów serwera"
			busy={store.refreshing}
			onretry={() => store.refresh()}
		/>
	{:else if !res.collected && needsLinuxBasicV2(profile)}
		<p class="acc-lead" data-testid="resources-needs-profile">
			Ten serwer ma profil <code>{profile?.slug}@{profile?.version}</code>, który nie obejmuje
			zadania „Sprawdź zasoby”. Wymaga profilu <code>linux-basic</code> w wersji 2: administrator z
			uprawnieniem zarządzania politykami przypisuje go (z potwierdzeniem hasła) poleceniem API
			<code>PUT /api/v1/hosts/{hostId}/profile</code>; interfejs nie ma jeszcze tej akcji.
		</p>
	{:else if !res.collected}
		<p class="acc-lead" data-testid="resources-none">
			Nie zebrano jeszcze zasobów tego serwera. Uruchom zadanie „Sprawdź zasoby” (linux-resources);
			wynik pojawi się tutaj. Zadanie tylko czyta; nic nie zmienia na serwerze.
		</p>
	{:else}
		{#if res.stale}
			<p class="acc-notice warn" data-testid="resources-stale-note">
				Ostatni odczyt jest starszy niż {ttlText(res.staleAfterSeconds)} (ustawienie profilu serwera).
				Uruchom zadanie „Sprawdź zasoby” ponownie, żeby go odświeżyć.
			</p>
		{/if}
		{#if res.status === 'partial'}
			<p class="acc-notice warn" data-testid="resources-partial-note">
				Agent nie odczytał wszystkich wartości: {partialReason(res)}. Brakujące wartości są
				oznaczone „{MISSING}”; żadna nie jest zgadywana.
			</p>
		{/if}
		<dl class="hs-dl">
			<dt>Pamięć RAM (użyta)</dt>
			<dd data-res="memory">{memoryUsed(res)}</dd>
			<dt>Swap (użyty)</dt>
			<dd data-res="swap">{swapUsed(res)}</dd>
			<dt>Obciążenie (1 / 5 / 15 min)</dt>
			<dd data-res="load">{loadText(res)}</dd>
			<dt>Procesory</dt>
			<dd data-res="cpu">
				{res.cpuCount === undefined ? MISSING : res.cpuCount}
				{#if res.cpuModel !== undefined && res.cpuModel !== 'unknown'}
					<code>{res.cpuModel}</code>
				{:else if res.cpuModel === 'unknown'}
					<span class="hs-none">(model nieznany)</span>
				{/if}
			</dd>
			<dt>Czas działania</dt>
			<dd data-res="uptime">
				{uptimeText(res)}
				<span class="hs-none">z chwili odczytu</span>
			</dd>
			<dt>Najbardziej zapełniony dysk</dt>
			<dd data-res="disk">{diskText(res)}</dd>
			<dt>I-węzły (największe użycie)</dt>
			<dd data-res="inodes">{formatPercent(res.inodeMaxUsedPercent)}</dd>
			<dt>Odczytano (zegar agenta)</dt>
			<dd data-res="observed_at">{timesText(res).observed}</dd>
			<dt>Zapisano w hubie</dt>
			<dd data-res="received_at">{timesText(res).received}</dd>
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
