<script lang="ts">
	// The caller's own drafts (the server lists nobody else's, administrators included).
	import { onMount } from 'svelte';
	import { formatDate } from '../account/format';
	import { LOADING, reduceResource, type ResourceState } from '../api/resource';
	import { listDrafts, type DraftSummary } from '../api/tasks';
	import type { AuthStore } from '../auth/store.svelte';
	import { toCallResult } from '../hosts/adapt';
	import ResourceNotice from '../shell/ResourceNotice.svelte';

	let { auth }: { auth: AuthStore } = $props();

	let res = $state<ResourceState<DraftSummary[]>>(LOADING);
	let refreshing = $state(false);

	async function load(): Promise<void> {
		refreshing = true;
		try {
			const r = await listDrafts(auth);
			res = reduceResource(res, toCallResult(r), Date.now());
		} finally {
			refreshing = false;
		}
	}

	onMount(() => void load());
	const items = $derived(res.kind === 'ok' || res.kind === 'stale' ? res.data : null);
</script>

{#if items === null}
	<ResourceNotice state={res} what="szkiców" busy={refreshing} onretry={load} />
{:else if items.length === 0}
	<section class="hs-card" aria-labelledby="dl-empty-h" data-testid="drafts-empty">
		<h2 id="dl-empty-h">Brak szkiców</h2>
		<p class="acc-lead">
			Nie masz żadnych szkiców. Utwórz nowe zadanie albo skopiuj istniejące jako własne.
		</p>
	</section>
{:else}
	<p class="hs-count" role="status" data-testid="drafts-count">
		Szkice: {items.length} (limit 50). Widzisz tylko własne.
	</p>
	<div class="hs-table-wrap">
		<table class="hs-table" data-testid="drafts-table">
			<caption>Twoje szkice, od najnowszego</caption>
			<thead>
				<tr>
					<th scope="col">Nazwa</th>
					<th scope="col">Identyfikator</th>
					<th scope="col">Wersja</th>
					<th scope="col">Format</th>
					<th scope="col">Zmieniono</th>
				</tr>
			</thead>
			<tbody>
				{#each items as d (d.id)}
					<tr data-testid="draft-row" data-slug={d.slug}>
						<th scope="row">
							<a class="hs-link" href={`/tasks/drafts/${encodeURIComponent(d.id)}`}>{d.name}</a>
						</th>
						<td data-label="Identyfikator" class="ts-slug">{d.slug}</td>
						<td data-label="Wersja">{d.version}</td>
						<td data-label="Format">{d.format.toUpperCase()}</td>
						<td data-label="Zmieniono">{formatDate(d.updatedAt)}</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</div>
{/if}
