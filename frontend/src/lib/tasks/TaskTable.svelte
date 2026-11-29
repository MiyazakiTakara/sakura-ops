<script lang="ts">
	// The catalog as a real table; on narrow screens CSS stacks every row into a block (hosts.css),
	// so the same markup serves 360 px. There is no Run control: nothing here can be executed.
	import type { CatalogItem } from '../api/tasks';
	import AvailabilityBadge from './AvailabilityBadge.svelte';
	import RiskBadge from './RiskBadge.svelte';
	import { SOURCE_LABEL } from './model';

	let { items, caption }: { items: readonly CatalogItem[]; caption: string } = $props();
</script>

<div class="hs-table-wrap">
	<table class="hs-table" data-testid="tasks-table">
		<caption>{caption}</caption>
		<thead>
			<tr>
				<th scope="col">Nazwa</th>
				<th scope="col">Identyfikator</th>
				<th scope="col">Źródło</th>
				<th scope="col">Wersja</th>
				<th scope="col">Ryzyko</th>
				<th scope="col">Dostępność</th>
			</tr>
		</thead>
		<tbody>
			{#each items as t (t.slug)}
				<tr data-testid="task-row" data-slug={t.slug}>
					<th scope="row">
						<a class="hs-link" href={`/tasks/${encodeURIComponent(t.slug)}`}>{t.name}</a>
						{#if t.retired}<span class="hs-badge hs-state-retired">wycofane</span>{/if}
					</th>
					<td data-label="Identyfikator" class="ts-slug">{t.slug}</td>
					<td data-label="Źródło">{SOURCE_LABEL[t.source]}</td>
					<td data-label="Najnowsza wersja">{t.latestVersion}</td>
					<td data-label="Ryzyko"><RiskBadge risk={t.risk} /></td>
					<td data-label="Dostępność"><AvailabilityBadge availability={t.availability} /></td>
				</tr>
			{/each}
		</tbody>
	</table>
</div>
