<script lang="ts">
	// Batch results of one run over many hosts: counts per host state, a per-host status table with an "only failed" filter,
	// the retry of the hosts that did not succeed (read-only tasks; the server decides) and the sanitized export. Nothing here
	// decides anything: a refusal of the server is shown as it is.
	import { goto } from '$app/navigation';
	import ConfirmDialog from '../account/ConfirmDialog.svelte';
	import { exportPath, retryRun, type Run } from '../api/runs';
	import type { AuthStore } from '../auth/store.svelte';
	import { filterHosts, hostCounts, retryOffer, type HostFilter } from './batch';
	import { HOST_STATE_LABEL, reasonLabel, runFailureMessage } from './messages';
	import { runPath } from './model';

	let {
		auth,
		run,
		hostName,
		filter = $bindable('all')
	}: {
		auth: AuthStore;
		run: Run;
		hostName: (id: string) => string;
		filter: HostFilter;
	} = $props();

	const hosts = $derived(run.hostRuns ?? []);
	const counts = $derived(hostCounts(hosts));
	const shown = $derived(filterHosts(hosts, filter));
	const toRetry = $derived(retryOffer(run));
	let confirming = $state(false);
	let busy = $state(false);
	let problem = $state<string | null>(null);
	// One key per decision: a double click or a lost answer replays the same retry instead of starting another.
	let key = $state(`ui-retry-${crypto.randomUUID()}`);

	async function retry(): Promise<void> {
		if (busy) return;
		busy = true;
		problem = null;
		const res = await retryRun(auth, run.id, key);
		busy = false;
		if (res.ok) {
			confirming = false;
			await goto(runPath(res.data.id));
			return;
		}
		problem = runFailureMessage(res, 'run_retry');
		// A refusal is final for this decision; the next click is a new one.
		key = `ui-retry-${crypto.randomUUID()}`;
	}
</script>

<section class="hs-card" aria-labelledby="bs-h" data-testid="batch-summary">
	<h2 id="bs-h">Wyniki partii</h2>
	{#if hosts.length === 0}
		<p class="hs-none">To uruchomienie nie ma serwerów.</p>
	{:else}
		<ul class="rn-counts" aria-label="Serwery według stanu" data-testid="batch-counts">
			{#each counts as c (c.state)}
				<li data-state={c.state}>
					<span class="rn-state rn-state-{c.state}">{HOST_STATE_LABEL[c.state]}</span>
					<span data-testid="count-{c.state}">{c.count}</span>
				</li>
			{/each}
			<li><span>Razem</span> <span data-testid="count-total">{hosts.length}</span></li>
		</ul>

		<div class="acc-actions">
			<fieldset class="rn-filter">
				<legend class="acc-hint">Pokaż serwery</legend>
				<label class="acc-check">
					<input type="radio" name="bs-filter" value="all" bind:group={filter} />
					<span>wszystkie</span>
				</label>
				<label class="acc-check">
					<input type="radio" name="bs-filter" value="failed" bind:group={filter} />
					<span>tylko nieudane</span>
				</label>
			</fieldset>
		</div>

		<div class="hs-table-wrap">
			<table class="hs-table" data-testid="batch-table">
				<caption>Stan serwerów w tym uruchomieniu</caption>
				<thead>
					<tr>
						<th scope="col">Serwer</th>
						<th scope="col">Stan</th>
						<th scope="col">Przyczyna</th>
					</tr>
				</thead>
				<tbody>
					{#each shown as h (h.hostId)}
						<tr data-testid="batch-row" data-host-state={h.state}>
							<th scope="row">
								<a class="hs-link" href={`/servers/${encodeURIComponent(h.hostId)}`}>
									{hostName(h.hostId)}
								</a>
							</th>
							<td data-label="Stan">{HOST_STATE_LABEL[h.state]}</td>
							<td data-label="Przyczyna">
								{#if h.reason}{reasonLabel(h.reason)}{:else}<span class="hs-none">—</span>{/if}
							</td>
						</tr>
					{:else}
						<tr>
							<td colspan="3" data-testid="batch-empty">Żaden serwer nie ma tego stanu.</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>

		<div class="acc-actions">
			{#if toRetry > 0}
				<button
					type="button"
					class="acc-btn"
					data-testid="batch-retry"
					onclick={() => {
						problem = null;
						confirming = true;
					}}
				>
					Ponów nieudane ({toRetry})
				</button>
			{/if}
			<a class="acc-btn" href={exportPath(run.id, 'csv')} download data-testid="export-csv">
				Eksport CSV
			</a>
			<a class="acc-btn" href={exportPath(run.id, 'json')} download data-testid="export-json">
				Eksport JSON
			</a>
		</div>
		<p class="acc-hint">
			Eksport jest oczyszczany przez serwer: serwery z aliasami, bez identyfikatorów, tajnych
			wartości i adresów wewnętrznych; komórki CSV nie zaczynają się od znaków formuł.
		</p>
		{#if problem && !confirming}
			<p class="acc-notice err" role="alert" data-testid="batch-retry-error">{problem}</p>
		{/if}
	{/if}
</section>

{#if confirming}
	<ConfirmDialog
		title="Ponowić nieudane serwery?"
		message="Powstanie nowy plan i nowe uruchomienie z tą samą wersją zadania i tymi samymi wejściami, tylko dla {toRetry} serwerów, które nie zakończyły się powodzeniem. Serwery z wynikiem nie są uruchamiane ponownie. Ponowić można tylko zadania tylko do odczytu; serwer sprawdza uprawnienia ponownie."
		confirmLabel="Ponów"
		pending={busy}
		error={problem}
		onconfirm={retry}
		oncancel={() => (confirming = false)}
	/>
{/if}
