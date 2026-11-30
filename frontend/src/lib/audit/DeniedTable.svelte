<script lang="ts">
	// Refused requests are counted, not listed: one row per user (or network), route, code and minute.
	import type { DeniedBucket } from '../api/audit';
	import { actionLabel, codeLabel, formatWhen } from './model';

	let { buckets, caption }: { buckets: readonly DeniedBucket[]; caption: string } = $props();
</script>

<div class="hs-table-wrap">
	<table class="hs-table au-table" data-testid="denied-table">
		<caption>{caption}</caption>
		<thead>
			<tr>
				<th scope="col">Okres</th>
				<th scope="col">Kto</th>
				<th scope="col">Co</th>
				<th scope="col">Powód</th>
				<th scope="col">Liczba</th>
			</tr>
		</thead>
		<tbody>
			{#each buckets as b (b.id)}
				<tr data-testid="denied-row" data-kind={b.kind}>
					<th scope="row">
						<time datetime={b.bucketStart}>{formatWhen(b.bucketStart)}</time>
						{#if b.kind === 'suppressed'}<span class="hs-none"> (cała godzina)</span>{/if}
					</th>
					<td data-label="Kto">
						{#if b.actor}{b.actor.username ?? b.actor.id}{:else}sieć {b.clientNet ||
								'nieznana'}{/if}
					</td>
					<td data-label="Co">
						{#if b.kind === 'suppressed'}
							<span class="hs-none">żądania ponad limit wierszy, zliczone razem</span>
						{:else}
							{actionLabel(b.action)}
							{#if b.routeKey}<span class="hs-none">
									({b.routeKey}{b.method ? `, ${b.method}` : ''})
								</span>{/if}
						{/if}
					</td>
					<td data-label="Powód">{codeLabel(b.code)}</td>
					<td data-label="Liczba"><strong>{b.count}</strong></td>
				</tr>
			{/each}
		</tbody>
	</table>
</div>
