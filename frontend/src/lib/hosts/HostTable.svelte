<script lang="ts">
	// The host list as a real table; on narrow screens CSS stacks every row into a block, so the
	// same markup serves 360 px. Groups are only those the server returned for this caller.
	import type { Host } from '../api/hosts';
	import EnvBadge from './EnvBadge.svelte';
	import { NO_GROUPS, NO_TAGS } from './model';
	import StateBadge from './StateBadge.svelte';

	let { hosts, caption }: { hosts: readonly Host[]; caption: string } = $props();
</script>

<div class="hs-table-wrap">
	<table class="hs-table" data-testid="hosts-table">
		<caption>{caption}</caption>
		<thead>
			<tr>
				<th scope="col">Alias</th>
				<th scope="col">Środowisko</th>
				<th scope="col">Stan</th>
				<th scope="col">Grupy</th>
				<th scope="col">Tagi</th>
			</tr>
		</thead>
		<tbody>
			{#each hosts as h (h.id)}
				<tr data-testid="host-row" data-alias={h.alias}>
					<th scope="row">
						<a class="hs-link" href={`/servers/${encodeURIComponent(h.id)}`}>{h.alias}</a>
					</th>
					<td data-label="Środowisko"><EnvBadge env={h.env} /></td>
					<td data-label="Stan"><StateBadge state={h.state} /></td>
					<td data-label="Grupy">
						{#if h.groups.length === 0}<span class="hs-none">{NO_GROUPS}</span>{:else}
							{h.groups.map((g) => g.name).join(', ')}
						{/if}
					</td>
					<td data-label="Tagi">
						{#if h.tags.length === 0}<span class="hs-none">{NO_TAGS}</span>{:else}
							<ul class="hs-chips" aria-label="Tagi serwera {h.alias}">
								{#each h.tags as t (t)}<li class="acc-badge">{t}</li>{/each}
							</ul>
						{/if}
					</td>
				</tr>
			{/each}
		</tbody>
	</table>
</div>
