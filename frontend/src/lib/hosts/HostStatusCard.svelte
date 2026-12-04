<script lang="ts">
	// The last known service, package, reboot and update-audit observations of a host, read by its agent (the latest succeeded
	// linux.status and linux.updates.status commands; read only, from files and caches already on disk: nothing is refreshed or
	// installed). Nothing here is measured by the browser or invented: no reading yet is said as such, an old reading is labelled stale
	// (the hub's clock against the host's observation_ttl_minutes), and a part the agent cannot determine on this system is labelled
	// unsupported or unknown with its reason, never shown as 0. The server decides who may see it (the host's own visibility).
	import { onMount } from 'svelte';
	import { getHostStatus, type HostStatus } from '../api/hostStatus';
	import { ResourceStore } from '../api/resourceStore.svelte';
	import type { AuthStore } from '../auth/store.svelte';
	import ResourceNotice from '../shell/ResourceNotice.svelte';
	import StaleBanner from '../shell/StaleBanner.svelte';
	import { formatDate } from '../account/format';
	import { toCallResult } from './adapt';
	import { ttlText } from './resources';
	import {
		ageText,
		needsLinuxBasicV3,
		packagesText,
		rebootText,
		reasonText,
		servicesText,
		sourceText,
		updatesText
	} from './status';

	let {
		auth,
		hostId,
		profile
	}: { auth: AuthStore; hostId: string; profile?: { slug: string; version: number } } = $props();

	// svelte-ignore state_referenced_locally
	const store = new ResourceStore<HostStatus>(async () =>
		toCallResult(await getHostStatus(auth, hostId))
	);
	const s = $derived(store.state);
	const rep = $derived(s.kind === 'ok' || s.kind === 'stale' ? s.data : null);

	onMount(() => void store.refresh());
</script>

<section class="hs-card" aria-labelledby="hst-h" data-testid="host-observations">
	<div class="hs-head">
		<h2 id="hst-h">Usługi, pakiety i aktualizacje</h2>
	</div>

	{#if s.kind === 'stale'}
		<StaleBanner at={s.at} busy={store.refreshing} onretry={() => store.refresh()} />
	{/if}

	{#if rep === null}
		<ResourceNotice
			state={s}
			what="stanu usług i pakietów"
			busy={store.refreshing}
			onretry={() => store.refresh()}
		/>
	{:else}
		<h3 class="hs-sub">Stan systemu</h3>
		{#if !rep.system.collected}
			{#if needsLinuxBasicV3(profile)}
				<p class="acc-lead" data-testid="status-needs-profile">
					Ten serwer ma profil <code>{profile?.slug}@{profile?.version}</code>, który nie obejmuje
					zadań „Sprawdź usługi, pakiety i restart” ani „Sprawdź aktualizacje”. Wymaga profilu
					<code>linux-basic</code> w wersji 3 (przypisanie:
					<code>PUT /api/v1/hosts/{hostId}/profile</code>, uprawnienie zarządzania politykami i
					potwierdzenie hasła).
				</p>
			{:else}
				<p class="acc-lead" data-testid="status-none">
					Nie zebrano jeszcze stanu systemu. Uruchom zadanie „Sprawdź usługi, pakiety i restart”
					(linux-status); zadanie tylko czyta.
				</p>
			{/if}
		{:else}
			<p>
				<span class="acc-badge" data-testid="status-freshness" data-stale={rep.system.stale}>
					{rep.system.stale ? 'nieaktualne' : 'aktualne'}
				</span>
				{#if rep.system.status === 'partial'}
					<span class="acc-badge" data-testid="status-partial">odczyt częściowy</span>
				{/if}
			</p>
			{#if rep.system.stale}
				<p class="acc-notice warn" data-testid="status-stale-note">
					Ostatni odczyt jest starszy niż {ttlText(rep.system.staleAfterSeconds)}. Uruchom zadanie
					ponownie, żeby go odświeżyć.
				</p>
			{/if}
			{#if rep.system.status === 'partial'}
				<p class="acc-notice warn" data-testid="status-partial-note">
					Agent nie określił wszystkich wartości: {reasonText(rep.system)}. Wartości nieobsługiwane
					lub nieznane są oznaczone wprost; żadna nie jest zgadywana.
				</p>
			{/if}
			<dl class="hs-dl">
				<dt>Usługi systemd</dt>
				<dd data-st="services">{servicesText(rep.system)}</dd>
				<dt>Usługi w stanie błędu</dt>
				<dd data-st="failed">niedostępne bez uprawnień do menedżera systemd</dd>
				<dt>Zainstalowane pakiety</dt>
				<dd data-st="packages">{packagesText(rep.system)}</dd>
				<dt>Restart systemu</dt>
				<dd data-st="reboot">{rebootText(rep.system)}</dd>
				<dt>Certyfikaty</dt>
				<dd data-st="certs">niedostępne (wymagają skonfigurowanej listy ścieżek)</dd>
				<dt>Odczytano (zegar agenta)</dt>
				<dd data-st="observed_at">{formatDate(rep.system.observedAt)}</dd>
				<dt>Zapisano w hubie</dt>
				<dd data-st="received_at">{formatDate(rep.system.receivedAt)}</dd>
			</dl>
		{/if}

		<h3 class="hs-sub">Aktualizacje (tylko z pamięci podręcznej)</h3>
		{#if !rep.updates.collected}
			{#if !needsLinuxBasicV3(profile)}
				<p class="acc-lead" data-testid="updates-none">
					Nie zebrano jeszcze audytu aktualizacji. Uruchom zadanie „Sprawdź aktualizacje z pamięci
					podręcznej” (linux-updates-status); nie odświeża list i niczego nie instaluje.
				</p>
			{/if}
		{:else}
			<p>
				<span class="acc-badge" data-testid="updates-freshness" data-stale={rep.updates.stale}>
					{rep.updates.stale ? 'nieaktualne' : 'aktualne'}
				</span>
				{#if rep.updates.updatesState !== 'ok'}
					<span class="acc-badge" data-testid="updates-unknown">liczby nieznane</span>
				{/if}
			</p>
			{#if rep.updates.stale}
				<p class="acc-notice warn" data-testid="updates-stale-note">
					Ostatni odczyt jest starszy niż {ttlText(rep.updates.staleAfterSeconds)}.
				</p>
			{/if}
			{#if rep.updates.status === 'partial'}
				<p class="acc-notice warn" data-testid="updates-partial-note">
					Nie da się podać liczby aktualizacji: {reasonText(rep.updates)}.
				</p>
			{/if}
			<dl class="hs-dl">
				<dt>Dostępne aktualizacje</dt>
				<dd data-up="count">{updatesText(rep.updates)}</dd>
				<dt>Źródło</dt>
				<dd data-up="source">{sourceText(rep.updates)}</dd>
				<dt>Wiek pamięci podręcznej</dt>
				<dd data-up="age">{ageText(rep.updates.cacheAgeSeconds)}</dd>
				<dt>Odczytano (zegar agenta)</dt>
				<dd data-up="observed_at">{formatDate(rep.updates.observedAt)}</dd>
				<dt>Zapisano w hubie</dt>
				<dd data-up="received_at">{formatDate(rep.updates.receivedAt)}</dd>
			</dl>
		{/if}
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
