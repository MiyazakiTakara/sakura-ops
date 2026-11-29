<script lang="ts">
	// Host registry list. The server scopes the list to what the account may read; nothing here
	// decides visibility. "Dodaj serwer" is shown when the session reports enrollment.manage, but
	// that is a hint: the server authorises the call and a 403 is shown as such.
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { getContext, onMount, tick, untrack } from 'svelte';
	import '../../../lib/account/account.css';
	import ReauthDialog from '../../../lib/account/ReauthDialog.svelte';
	import { Reauth } from '../../../lib/account/reauth.svelte';
	import { listGroups, type Group } from '../../../lib/api/admin';
	import type { Host } from '../../../lib/api/hosts';
	import { dataOf } from '../../../lib/api/resource';
	import { AUTH_KEY, type AuthStore } from '../../../lib/auth/store.svelte';
	import AddHostDialog from '../../../lib/hosts/AddHostDialog.svelte';
	import '../../../lib/hosts/hosts.css';
	import HostFilters from '../../../lib/hosts/HostFilters.svelte';
	import { HostList } from '../../../lib/hosts/listStore.svelte';
	import HostTable from '../../../lib/hosts/HostTable.svelte';
	import {
		anyFilter,
		NO_FILTERS,
		parseFilters,
		showsRetired,
		toSearch,
		visibleHosts,
		type HostFilters as Filters
	} from '../../../lib/hosts/model';
	import NotAvailable from '../../../lib/shell/NotAvailable.svelte';
	import ResourceNotice from '../../../lib/shell/ResourceNotice.svelte';
	import StaleBanner from '../../../lib/shell/StaleBanner.svelte';

	const auth = getContext<AuthStore>(AUTH_KEY);
	const reauth = new Reauth(auth);
	const list = new HostList(auth, NO_FILTERS);

	const filters = $derived(parseFilters(page.url.searchParams));
	const key = $derived(toSearch(filters));
	const canAdd = $derived(auth.hasGlobal('enrollment.manage'));
	const data = $derived(dataOf(list.state));
	const shown = $derived(data ? visibleHosts(data.items, filters) : []);
	const hiddenRetired = $derived(
		data && !showsRetired(filters) ? data.items.length - shown.length : 0
	);
	const stale = $derived(list.state.kind === 'stale' ? list.state : null);

	let groups = $state<Group[]>([]);
	let adding = $state(false);
	let created = $state<Host | null>(null);
	let statusEl = $state<HTMLElement>();

	$effect(() => {
		void key;
		const f = filters;
		if (auth.state !== 'signed_in') return;
		untrack(() => void list.reset(f));
	});

	onMount(async () => {
		if (auth.state !== 'signed_in') return;
		const g = await listGroups(auth);
		if (g.ok) groups = g.data;
	});

	function setFilters(f: Filters): void {
		void goto(`/servers${toSearch(f)}`, { replace: true, reset: false });
	}

	async function afterCreate(h: Host): Promise<void> {
		adding = false;
		created = h;
		await list.refresh();
		await tick();
		statusEl?.focus();
	}
</script>

<svelte:head>
	<title>Serwery — SakuraOps</title>
</svelte:head>

{#if auth.state !== 'signed_in'}
	<NotAvailable
		title="Serwery"
		reason="Rejestr serwerów wymaga logowania, a ten hub działa bez kont albo bez bazy danych, więc nie ma czego wyświetlić. Nie sprawdzono żadnego serwera."
	/>
{:else}
	<div class="hs-page">
		<div class="hs-head">
			<h1>Serwery</h1>
			{#if canAdd}
				<div class="acc-actions">
					<button type="button" class="acc-btn acc-btn-primary" onclick={() => (adding = true)}>
						Dodaj serwer
					</button>
				</div>
			{/if}
		</div>

		{#if created}
			<p
				class="acc-notice"
				role="status"
				tabindex="-1"
				bind:this={statusEl}
				data-testid="host-created"
			>
				Dodano serwer {created.alias} (oczekuje na agenta).
				<a href={`/servers/${encodeURIComponent(created.id)}`}>Otwórz kartę serwera</a>
			</p>
		{/if}

		{#if list.state.kind === 'forbidden'}
			<ResourceNotice
				state={list.state}
				what="listy serwerów"
				busy={list.refreshing}
				onretry={() => list.refresh()}
			/>
		{:else}
			<HostFilters {filters} {groups} onchange={setFilters} />

			{#if stale}
				<StaleBanner at={stale.at} busy={list.refreshing} onretry={() => list.refresh()} />
			{/if}

			{#if list.state.kind === 'loading'}
				<ResourceNotice state={list.state} what="listy serwerów" onretry={() => list.refresh()} />
			{:else if data === null}
				<ResourceNotice
					state={list.state}
					what="listy serwerów"
					busy={list.refreshing}
					onretry={() => list.refresh()}
				/>
			{:else}
				<p class="hs-count" role="status" data-testid="hosts-count">
					Wyświetlono: {shown.length}
					{shown.length === 1 ? 'serwer' : 'serwerów'}{data.next
						? '. Są kolejne strony.'
						: '.'}{hiddenRetired > 0 ? ` Ukryto wycofane: ${hiddenRetired}.` : ''}
				</p>
				{#if shown.length === 0 && data.next}
					<section class="hs-card" aria-labelledby="hs-only-h" data-testid="hosts-only-hidden">
						<h2 id="hs-only-h">Wczytane strony zawierają tylko wycofane serwery</h2>
						<p class="acc-lead">
							Kolejne strony mogą zawierać pozostałe serwery. Użyj „Pokaż więcej” albo włącz „Pokaż
							wycofane”.
						</p>
					</section>
				{:else if shown.length === 0}
					<section class="hs-card" aria-labelledby="hs-empty-h" data-testid="hosts-empty">
						{#if anyFilter(filters)}
							<h2 id="hs-empty-h">Brak wyników</h2>
							<p class="acc-lead">
								Żaden serwer widoczny dla tego konta nie pasuje do filtrów.{hiddenRetired > 0
									? ' Wycofane serwery są ukryte; włącz „Pokaż wycofane”.'
									: ''}
							</p>
							<button type="button" class="acc-btn" onclick={() => setFilters(NO_FILTERS)}>
								Wyczyść filtry
							</button>
						{:else}
							<h2 id="hs-empty-h">Brak serwerów</h2>
							<p class="acc-lead">
								{canAdd
									? 'Nie dodano jeszcze żadnego serwera.'
									: 'To konto nie widzi żadnego serwera. Zakres widoczności ustala administrator przez grupy.'}
							</p>
							{#if canAdd}
								<button
									type="button"
									class="acc-btn acc-btn-primary"
									onclick={() => (adding = true)}
								>
									Dodaj pierwszy serwer
								</button>
							{/if}
						{/if}
					</section>
				{:else}
					<HostTable
						hosts={shown}
						caption="Serwery widoczne dla Twojego konta, alfabetycznie po aliasie"
					/>
				{/if}
				{#if data.next}
					<div class="hs-more">
						{#if list.moreFailed}
							<p class="acc-notice err" role="alert">
								Nie udało się wczytać kolejnych serwerów. Lista powyżej jest kompletna do tego
								miejsca.
							</p>
						{/if}
						<button
							type="button"
							class="acc-btn"
							disabled={list.loadingMore}
							onclick={() => list.more()}
						>
							{list.loadingMore ? 'Wczytywanie…' : 'Pokaż więcej'}
						</button>
					</div>
				{/if}
			{/if}
		{/if}
	</div>

	{#if adding}
		<AddHostDialog {auth} {reauth} oncreated={afterCreate} oncancel={() => (adding = false)} />
	{/if}
	<ReauthDialog {reauth} />
{/if}
