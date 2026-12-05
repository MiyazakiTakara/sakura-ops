<script lang="ts">
	// Host registry list. The server scopes the list to what the account may read; nothing here
	// decides visibility. "Dodaj serwer" is shown when the session reports enrollment.manage, but
	// that is a hint: the server authorises the call and a 403 is shown as such.
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { getContext, onMount, untrack } from 'svelte';
	import '../../../lib/account/account.css';
	import { listGroups, type Group } from '../../../lib/api/admin';
	import { dataOf } from '../../../lib/api/resource';
	import { AUTH_KEY, type AuthStore } from '../../../lib/auth/store.svelte';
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
	import { reasonsByHost, REASON_LABEL } from '../../../lib/dashboard/attention';
	import { DashboardStore } from '../../../lib/dashboard/store.svelte';
	import NotAvailable from '../../../lib/shell/NotAvailable.svelte';
	import ResourceNotice from '../../../lib/shell/ResourceNotice.svelte';
	import StaleBanner from '../../../lib/shell/StaleBanner.svelte';

	const auth = getContext<AuthStore>(AUTH_KEY);
	const list = new HostList(auth, NO_FILTERS);
	// Read only when the "Wymaga uwagi" filter is set: the same reads as the dashboard, so the filter matches it.
	const dash = new DashboardStore(auth, () => auth.hasGlobal('enrollment.manage'));

	const filters = $derived(parseFilters(page.url.searchParams));
	const key = $derived(toSearch(filters));
	// A primitive: the effect below re-runs when the attention reason changes, not on every other filter edit.
	const attention = $derived(filters.attention);
	const canAdd = $derived(auth.hasGlobal('enrollment.manage'));
	const data = $derived(dataOf(list.state));
	const reasons = $derived(reasonsByHost(dash.items));
	const shown = $derived.by(() => {
		const v = data ? visibleHosts(data.items, filters) : [];
		const want = filters.attention;
		return want ? v.filter((h) => reasons.get(h.id)?.has(want)) : v;
	});
	const attentionReady = $derived(
		filters.attention === '' || (dash.hosts.kind !== 'loading' && !dash.refreshing)
	);
	const stale = $derived(list.state.kind === 'stale' ? list.state : null);

	let groups = $state<Group[]>([]);

	$effect(() => {
		if (attention !== '' && auth.state === 'signed_in') untrack(() => void dash.load());
	});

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
					<a class="acc-btn acc-btn-primary" href="/servers/add">Dodaj serwer</a>
				</div>
			{/if}
		</div>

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
				{#if filters.attention !== ''}
					{#if !attentionReady}
						<p class="acc-notice" role="status" data-testid="attention-filter-loading">
							Sprawdzanie powodów „{REASON_LABEL[filters.attention]}”…
						</p>
					{:else if dash.hosts.kind === 'refused' || dash.hosts.kind === 'unreachable' || dash.hosts.kind === 'forbidden'}
						<p class="acc-notice err" role="alert" data-testid="attention-filter-error">
							Nie udało się sprawdzić powodów uwagi, więc filtr „Wymaga uwagi” nie jest wiarygodny.
							<button type="button" class="acc-btn acc-btn-sm" onclick={() => dash.load()}>
								Spróbuj ponownie
							</button>
						</p>
					{:else}
						<p class="acc-lead" data-testid="attention-filter-note">
							Filtr: {REASON_LABEL[filters.attention]}. Powody liczone z tych samych odczytów co
							Pulpit (ograniczonych do pierwszych serwerów, gdy jest ich bardzo dużo).
						</p>
					{/if}
				{/if}
				<p class="hs-count" role="status" data-testid="hosts-count">
					Wyświetlono: {shown.length}
					{shown.length === 1 ? 'serwer' : 'serwerów'}{data.next ? '. Są kolejne strony.' : '.'}
				</p>
				{#if shown.length === 0}
					<section class="hs-card" aria-labelledby="hs-empty-h" data-testid="hosts-empty">
						{#if anyFilter(filters)}
							<h2 id="hs-empty-h">Brak wyników</h2>
							<p class="acc-lead">
								Żaden serwer widoczny dla tego konta nie pasuje do filtrów.{!showsRetired(filters)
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
								<a class="acc-btn acc-btn-primary" href="/servers/add">Dodaj pierwszy serwer</a>
							{/if}
						{/if}
					</section>
				{:else}
					<HostTable
						hosts={shown}
						reasons={filters.attention !== '' ? reasons : undefined}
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
{/if}
