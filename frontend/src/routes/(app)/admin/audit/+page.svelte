<script lang="ts">
	// Audit history. The link is shown only to a global administrator, but that is a hint: the server
	// answers 403 to everyone else and this page then shows the forbidden state. Filters live in the
	// URL; every filter is applied by the server before paging.
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { getContext, untrack } from 'svelte';
	import '../../../../lib/account/account.css';
	import { listAudit, listDenied } from '../../../../lib/api/audit';
	import { dataOf } from '../../../../lib/api/resource';
	import AuditFilters from '../../../../lib/audit/AuditFilters.svelte';
	import AuditTable from '../../../../lib/audit/AuditTable.svelte';
	import '../../../../lib/audit/audit.css';
	import DeniedTable from '../../../../lib/audit/DeniedTable.svelte';
	import {
		anyFilter,
		NO_FILTERS,
		parseFilters,
		rangeInverted,
		toApiQuery,
		toSearch,
		type AuditFilters as Filters
	} from '../../../../lib/audit/model';
	import { PagedStore } from '../../../../lib/audit/pagedStore.svelte';
	import { AUTH_KEY, type AuthStore } from '../../../../lib/auth/store.svelte';
	import '../../../../lib/hosts/hosts.css';
	import NotAvailable from '../../../../lib/shell/NotAvailable.svelte';
	import ResourceNotice from '../../../../lib/shell/ResourceNotice.svelte';
	import StaleBanner from '../../../../lib/shell/StaleBanner.svelte';

	const PAGE = 50;
	const auth = getContext<AuthStore>(AUTH_KEY);
	const filters = $derived(parseFilters(page.url.searchParams));
	const key = $derived(toSearch(filters));

	const events = new PagedStore(
		(cursor) => listAudit(auth, { ...toApiQuery(NO_FILTERS), limit: PAGE, cursor }),
		(e) => String(e.seq)
	);
	const denied = new PagedStore(
		(cursor) => listDenied(auth, { limit: PAGE, cursor }),
		(b) => String(b.id)
	);

	const data = $derived(dataOf(events.state));
	const stale = $derived(events.state.kind === 'stale' ? events.state : null);
	const deniedData = $derived(dataOf(denied.state));
	const inverted = $derived(rangeInverted(filters));

	$effect(() => {
		void key;
		const f = filters;
		if (auth.state !== 'signed_in' || rangeInverted(f)) return;
		untrack(
			() =>
				void events.reset((cursor) => listAudit(auth, { ...toApiQuery(f), limit: PAGE, cursor }))
		);
	});

	$effect(() => {
		if (auth.state !== 'signed_in') return;
		untrack(() => void denied.refresh());
	});

	function setFilters(f: Filters): void {
		void goto(`/admin/audit${toSearch(f)}`, { replace: true, reset: false });
	}
</script>

<svelte:head>
	<title>Historia audytu — SakuraOps</title>
</svelte:head>

{#if auth.state !== 'signed_in'}
	<NotAvailable
		title="Historia audytu"
		reason="Historia audytu wymaga logowania, a ten hub działa bez kont albo bez bazy danych, więc nie ma czego wyświetlić."
	/>
{:else}
	<div class="hs-page">
		<div class="hs-head"><h1>Historia audytu</h1></div>
		<p class="au-note">
			Zapis jest tylko do odczytu i obejmuje wyłącznie zdarzenia z typowanymi polami; adresy
			klientów są skrócone do sieci. Odrzucone żądania (brak uprawnienia, wymagane potwierdzenie
			hasłem, zablokowane logowania) są zliczane osobno poniżej.
		</p>

		{#if events.state.kind === 'forbidden'}
			<ResourceNotice
				state={events.state}
				what="historii audytu"
				busy={events.refreshing}
				onretry={() => events.refresh()}
			/>
		{:else}
			<AuditFilters {filters} onchange={setFilters} />

			{#if stale}
				<StaleBanner at={stale.at} busy={events.refreshing} onretry={() => events.refresh()} />
			{/if}

			{#if inverted}
				<p class="acc-notice warn" role="status">
					Zakres dat jest odwrócony, więc lista nie została wczytana.
				</p>
			{:else if events.state.kind === 'loading'}
				<ResourceNotice
					state={events.state}
					what="historii audytu"
					onretry={() => events.refresh()}
				/>
			{:else if data === null}
				<ResourceNotice
					state={events.state}
					what="historii audytu"
					busy={events.refreshing}
					onretry={() => events.refresh()}
				/>
			{:else}
				<p class="hs-count" role="status" data-testid="audit-count">
					Wyświetlono: {data.items.length}
					{data.items.length === 1 ? 'zdarzenie' : 'zdarzeń'}{data.next
						? '. Są starsze strony.'
						: '.'}
				</p>
				{#if data.items.length === 0}
					<section class="hs-card" aria-labelledby="au-empty-h" data-testid="audit-empty">
						{#if anyFilter(filters)}
							<h2 id="au-empty-h">Brak wyników</h2>
							<p class="acc-lead">Żadne zdarzenie nie pasuje do filtrów.</p>
							<button type="button" class="acc-btn" onclick={() => setFilters(NO_FILTERS)}>
								Wyczyść filtry
							</button>
						{:else}
							<h2 id="au-empty-h">Brak zdarzeń</h2>
							<p class="acc-lead">
								Historia jest pusta albo została w całości przeniesiona poza hub.
							</p>
						{/if}
					</section>
				{:else}
					<AuditTable events={data.items} caption="Zdarzenia audytu, od najnowszych" />
				{/if}
				{#if data.next}
					<div class="hs-more">
						{#if events.moreFailed}
							<p class="acc-notice err" role="alert">
								Nie udało się wczytać starszych zdarzeń. Lista powyżej jest kompletna do tego
								miejsca.
							</p>
						{/if}
						<button
							type="button"
							class="acc-btn"
							disabled={events.loadingMore}
							onclick={() => events.more()}
						>
							{events.loadingMore ? 'Wczytywanie…' : 'Pokaż więcej'}
						</button>
					</div>
				{/if}
			{/if}

			<section class="hs-page" aria-labelledby="au-denied-h">
				<h2 id="au-denied-h">Odrzucone żądania (zliczone)</h2>
				{#if deniedData === null}
					<ResourceNotice
						state={denied.state}
						what="liczników odrzuconych żądań"
						busy={denied.refreshing}
						onretry={() => denied.refresh()}
					/>
				{:else if deniedData.items.length === 0}
					<p class="au-note" data-testid="denied-empty">Nie zliczono żadnych odrzuconych żądań.</p>
				{:else}
					<DeniedTable
						buckets={deniedData.items}
						caption="Odrzucone żądania na użytkownika i minutę, od najnowszych"
					/>
					{#if deniedData.next}
						<div class="hs-more">
							{#if denied.moreFailed}
								<p class="acc-notice err" role="alert">
									Nie udało się wczytać kolejnych liczników.
								</p>
							{/if}
							<button
								type="button"
								class="acc-btn"
								disabled={denied.loadingMore}
								onclick={() => denied.more()}
							>
								{denied.loadingMore ? 'Wczytywanie…' : 'Pokaż więcej liczników'}
							</button>
						</div>
					{/if}
				{/if}
			</section>
		{/if}
	</div>
{/if}
