<script lang="ts">
	// The caller's own runs, newest first, with a state filter kept in the URL (?stan=). Loading, empty, error, forbidden
	// and stale are real states; a run is a link to its live page.
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { getContext, untrack } from 'svelte';
	import { formatDate } from '../../../lib/account/format';
	import '../../../lib/account/account.css';
	import { dataOf } from '../../../lib/api/resource';
	import { RUN_STATES } from '../../../lib/api/runs';
	import { AUTH_KEY, type AuthStore } from '../../../lib/auth/store.svelte';
	import '../../../lib/hosts/hosts.css';
	import { RunList } from '../../../lib/runs/listStore.svelte';
	import { RUN_STATE_LABEL } from '../../../lib/runs/messages';
	import { parseRunState, planPath, runPath } from '../../../lib/runs/model';
	import '../../../lib/runs/runs.css';
	import NotAvailable from '../../../lib/shell/NotAvailable.svelte';
	import ResourceNotice from '../../../lib/shell/ResourceNotice.svelte';
	import StaleBanner from '../../../lib/shell/StaleBanner.svelte';

	const auth = getContext<AuthStore>(AUTH_KEY);
	const list = new RunList(auth);
	const filter = $derived(parseRunState(page.url.searchParams.get('stan')));
	const data = $derived(dataOf(list.state));
	const stale = $derived(list.state.kind === 'stale' ? list.state : null);

	$effect(() => {
		const f = filter;
		if (auth.state !== 'signed_in') return;
		untrack(() => void list.reset(f));
	});

	function setFilter(v: string): void {
		void goto(v ? `/runs?stan=${encodeURIComponent(v)}` : '/runs', {
			replace: true,
			reset: false
		});
	}
</script>

<svelte:head><title>Uruchomienia — SakuraOps</title></svelte:head>

{#if auth.state !== 'signed_in'}
	<NotAvailable
		title="Uruchomienia"
		reason="Uruchomienia wymagają logowania, a ten hub działa bez kont albo bez bazy danych."
	/>
{:else}
	<div class="hs-page">
		<div class="hs-head"><h1>Uruchomienia</h1></div>
		<p class="acc-lead">
			Twoje uruchomienia planów, od najnowszego. Uruchomienie zaczyna się od planu w widoku zadania.
		</p>

		<div class="hs-filters">
			<div class="hs-field">
				<label for="run-state-filter">Stan uruchomienia</label>
				<select
					id="run-state-filter"
					class="acc-input"
					value={filter ?? ''}
					onchange={(e) => setFilter(e.currentTarget.value)}
				>
					<option value="">Wszystkie</option>
					{#each RUN_STATES as s (s)}<option value={s}>{RUN_STATE_LABEL[s]}</option>{/each}
				</select>
			</div>
		</div>

		{#if stale}<StaleBanner
				at={stale.at}
				busy={list.refreshing}
				onretry={() => list.refresh()}
			/>{/if}

		{#if data === null}
			<ResourceNotice
				state={list.state}
				what="listy uruchomień"
				busy={list.refreshing}
				onretry={() => list.refresh()}
			/>
		{:else}
			<p class="hs-count" role="status" data-testid="runs-count">
				Wyświetlono: {data.items.length}{data.next ? '. Są kolejne strony.' : '.'}
			</p>
			{#if data.items.length === 0}
				<section class="hs-card" aria-labelledby="rl-empty-h" data-testid="runs-empty">
					{#if filter}
						<h2 id="rl-empty-h">Brak wyników</h2>
						<p class="acc-lead">
							Żadne Twoje uruchomienie nie jest w stanie „{RUN_STATE_LABEL[filter]}”.
						</p>
						<button type="button" class="acc-btn" onclick={() => setFilter('')}>
							Wyczyść filtr
						</button>
					{:else}
						<h2 id="rl-empty-h">Brak uruchomień</h2>
						<p class="acc-lead">
							Nie uruchomiono jeszcze żadnego planu. Zacznij od <a class="hs-link" href="/tasks">
								katalogu zadań
							</a>.
						</p>
					{/if}
				</section>
			{:else}
				<div class="hs-table-wrap">
					<table class="hs-table" data-testid="runs-table">
						<caption>Twoje uruchomienia, od najnowszego</caption>
						<thead>
							<tr>
								<th scope="col">Uruchomienie</th>
								<th scope="col">Stan</th>
								<th scope="col">Utworzone</th>
								<th scope="col">Zakończone</th>
								<th scope="col">Plan</th>
							</tr>
						</thead>
						<tbody>
							{#each data.items as r (r.id)}
								<tr data-testid="run-row" data-state={r.state}>
									<th scope="row">
										<a class="hs-link" href={runPath(r.id)}>{r.id.slice(0, 8)}</a>
									</th>
									<td data-label="Stan">
										<span class="rn-state rn-state-{r.state}">{RUN_STATE_LABEL[r.state]}</span>
									</td>
									<td data-label="Utworzone">{formatDate(r.createdAt)}</td>
									<td data-label="Zakończone">{r.finishedAt ? formatDate(r.finishedAt) : '—'}</td>
									<td data-label="Plan"><a class="hs-link" href={planPath(r.planId)}>plan</a></td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
			{#if data.next}
				<div class="hs-more">
					{#if list.moreFailed}<p class="acc-notice err" role="alert">
							Nie udało się wczytać kolejnych uruchomień. Lista powyżej jest kompletna do tego
							miejsca.
						</p>{/if}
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
	</div>
{/if}
