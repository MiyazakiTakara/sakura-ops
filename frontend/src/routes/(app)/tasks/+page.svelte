<script lang="ts">
	// Task catalog: the latest published version of every task, builtin and custom. Read-only; no
	// task can be run (availability says why). "Nowe zadanie" and the draft list are shown from the
	// session's permissions as a hint only: the server authorises every call.
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { getContext, untrack } from 'svelte';
	import '../../../lib/account/account.css';
	import { dataOf } from '../../../lib/api/resource';
	import { AUTH_KEY, type AuthStore } from '../../../lib/auth/store.svelte';
	import '../../../lib/hosts/hosts.css';
	import DraftList from '../../../lib/tasks/DraftList.svelte';
	import { TaskList } from '../../../lib/tasks/listStore.svelte';
	import {
		anyFilter,
		NO_FILTERS,
		parseFilters,
		RISK_EXPLAIN,
		RISK_LABEL,
		toSearch,
		type TaskFilters as Filters
	} from '../../../lib/tasks/model';
	import TaskFilters from '../../../lib/tasks/TaskFilters.svelte';
	import TaskTable from '../../../lib/tasks/TaskTable.svelte';
	import '../../../lib/tasks/tasks.css';
	import { TASK_RISKS } from '../../../lib/api/tasks';
	import NotAvailable from '../../../lib/shell/NotAvailable.svelte';
	import ResourceNotice from '../../../lib/shell/ResourceNotice.svelte';
	import StaleBanner from '../../../lib/shell/StaleBanner.svelte';

	const auth = getContext<AuthStore>(AUTH_KEY);
	const list = new TaskList(auth, NO_FILTERS);

	const filters = $derived(parseFilters(page.url.searchParams));
	const key = $derived(toSearch(filters));
	const canWrite = $derived(auth.hasGlobal('task.write'));
	const drafts = $derived(canWrite && page.url.searchParams.get('widok') === 'szkice');
	const data = $derived(dataOf(list.state));
	const stale = $derived(list.state.kind === 'stale' ? list.state : null);

	$effect(() => {
		void key;
		const f = filters;
		if (auth.state !== 'signed_in' || drafts) return;
		untrack(() => void list.reset(f));
	});

	function setFilters(f: Filters): void {
		void goto(`/tasks${toSearch(f)}`, { replace: true, reset: false });
	}
</script>

<svelte:head>
	<title>Zadania — SakuraOps</title>
</svelte:head>

{#if auth.state !== 'signed_in'}
	<NotAvailable
		title="Zadania"
		reason="Katalog zadań wymaga logowania, a ten hub działa bez kont albo bez bazy danych, więc nie ma czego wyświetlić. Nic nie zostało uruchomione."
	/>
{:else}
	<div class="hs-page">
		<div class="hs-head">
			<h1>Zadania</h1>
			{#if canWrite}
				<div class="acc-actions">
					<a class="acc-btn acc-btn-primary" href="/tasks/drafts/new">Nowe zadanie</a>
				</div>
			{/if}
		</div>

		<p class="acc-notice warn ts-banner" data-testid="not-runnable-banner">
			Uruchamianie jest ograniczone: plan można utworzyć tylko dla zadania z zaakceptowanym
			adapterem (dziś wyłącznie symulator, na serwerach lab). Pozostałe zadania są do przeglądania,
			kopiowania i tworzenia własnych definicji.
		</p>

		{#if canWrite}
			<nav aria-label="Widok zadań">
				<ul class="ts-tabs">
					<li>
						<a href="/tasks" aria-current={drafts ? undefined : 'page'}>Katalog</a>
					</li>
					<li>
						<a href="/tasks?widok=szkice" aria-current={drafts ? 'page' : undefined}>Moje szkice</a>
					</li>
				</ul>
			</nav>
		{/if}

		{#if drafts}
			<DraftList {auth} />
		{:else if list.state.kind === 'forbidden'}
			<ResourceNotice
				state={list.state}
				what="katalogu zadań"
				busy={list.refreshing}
				onretry={() => list.refresh()}
			/>
		{:else}
			<TaskFilters {filters} onchange={setFilters} />

			<details class="hs-card ts-legend">
				<summary>Co znaczą klasy ryzyka</summary>
				<dl>
					{#each TASK_RISKS as r (r)}
						<dt>{RISK_LABEL[r]}</dt>
						<dd>{RISK_EXPLAIN[r]}</dd>
					{/each}
				</dl>
			</details>

			{#if stale}
				<StaleBanner at={stale.at} busy={list.refreshing} onretry={() => list.refresh()} />
			{/if}

			{#if list.state.kind === 'loading'}
				<ResourceNotice state={list.state} what="katalogu zadań" onretry={() => list.refresh()} />
			{:else if data === null}
				<ResourceNotice
					state={list.state}
					what="katalogu zadań"
					busy={list.refreshing}
					onretry={() => list.refresh()}
				/>
			{:else}
				<p class="hs-count" role="status" data-testid="tasks-count">
					Wyświetlono: {data.items.length}
					{data.items.length === 1 ? 'zadanie' : 'zadań'}{data.next ? '. Są kolejne strony.' : '.'}
				</p>
				{#if data.items.length === 0}
					<section class="hs-card" aria-labelledby="ts-empty-h" data-testid="tasks-empty">
						{#if anyFilter(filters)}
							<h2 id="ts-empty-h">Brak wyników</h2>
							<p class="acc-lead">Żadne zadanie nie pasuje do filtrów.</p>
							<button type="button" class="acc-btn" onclick={() => setFilters(NO_FILTERS)}>
								Wyczyść filtry
							</button>
						{:else}
							<h2 id="ts-empty-h">Brak zadań</h2>
							<p class="acc-lead">
								Katalog jest pusty. Zadania wbudowane ładuje hub przy starcie; jeśli ich nie ma,
								sprawdź logi huba.
							</p>
						{/if}
					</section>
				{:else}
					<TaskTable
						items={data.items}
						caption="Katalog zadań: najnowsza opublikowana wersja każdego zadania, alfabetycznie po identyfikatorze"
					/>
				{/if}
				{#if data.next}
					<div class="hs-more">
						{#if list.moreFailed}
							<p class="acc-notice err" role="alert">
								Nie udało się wczytać kolejnych zadań. Lista powyżej jest kompletna do tego miejsca.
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
