<script lang="ts">
	// Audit events as a real table; narrow screens stack each row into a block (audit.css), so the
	// same markup serves 360 px. Only fields the server allow-listed are shown.
	import type { AuditEvent } from '../api/audit';
	import { actionLabel, codeLabel, detailLines, formatWhen, RESULT_LABEL } from './model';

	let { events, caption }: { events: readonly AuditEvent[]; caption: string } = $props();
</script>

<div class="hs-table-wrap">
	<table class="hs-table au-table" data-testid="audit-table">
		<caption>{caption}</caption>
		<thead>
			<tr>
				<th scope="col">Czas</th>
				<th scope="col">Zdarzenie</th>
				<th scope="col">Wynik</th>
				<th scope="col">Użytkownik</th>
				<th scope="col">Szczegóły</th>
			</tr>
		</thead>
		<tbody>
			{#each events as e (e.seq)}
				<tr data-testid="audit-row" data-action={e.action}>
					<th scope="row"><time datetime={e.occurredAt}>{formatWhen(e.occurredAt)}</time></th>
					<td data-label="Zdarzenie">{actionLabel(e.action)}</td>
					<td data-label="Wynik">
						<span class="hs-badge" class:au-fail={e.result === 'failure'}>
							{RESULT_LABEL[e.result]}
						</span>
						{#if e.code !== 'ok'}<span class="hs-none"> {codeLabel(e.code)}</span>{/if}
					</td>
					<td data-label="Użytkownik">
						{#if e.actor}{e.actor.username ?? e.actor.id}{:else}<span class="hs-none">
								brak
							</span>{/if}
						{#if e.target}<span class="hs-none"> → {e.target.username ?? e.target.id}</span>{/if}
					</td>
					<td data-label="Szczegóły">
						<ul class="au-details" aria-label="Szczegóły zdarzenia {e.seq}">
							{#each detailLines(e.details) as l (l)}<li>{l}</li>{/each}
							{#if e.clientNet}<li>sieć: {e.clientNet}</li>{/if}
							{#if e.requestId}<li>żądanie: {e.requestId}</li>{/if}
						</ul>
					</td>
				</tr>
			{/each}
		</tbody>
	</table>
</div>
