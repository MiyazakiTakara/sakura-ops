<script lang="ts">
	// "Historia" section of the host card: the latest audit events that name this host. Shown to a
	// global administrator only (the history names users); the server decides, a 403 is shown as such.
	import { onMount } from 'svelte';
	import { listAudit } from '../api/audit';
	import type { Requester } from '../api/client';
	import { dataOf } from '../api/resource';
	import ResourceNotice from '../shell/ResourceNotice.svelte';
	import AuditTable from './AuditTable.svelte';
	import './audit.css';
	import { PagedStore } from './pagedStore.svelte';

	let { auth, hostId }: { auth: Requester; hostId: string } = $props();

	const LATEST = 10;
	const store = new PagedStore(
		(cursor) => listAudit(auth, { hostId, limit: LATEST, cursor }),
		(e) => String(e.seq)
	);
	const data = $derived(dataOf(store.state));

	onMount(() => void store.reset((cursor) => listAudit(auth, { hostId, limit: LATEST, cursor })));
</script>

<section class="hs-card" aria-labelledby="hs-hist-h" data-testid="host-history">
	<h2 id="hs-hist-h">Historia</h2>
	{#if data === null}
		<ResourceNotice
			state={store.state}
			what="historii serwera"
			busy={store.refreshing}
			onretry={() => store.refresh()}
		/>
	{:else if data.items.length === 0}
		<p class="acc-lead" data-testid="host-history-empty">Brak zdarzeń audytu dla tego serwera.</p>
	{:else}
		<AuditTable events={data.items} caption="Ostatnie zdarzenia tego serwera" />
		<p>
			<a class="hs-link" href={`/admin/audit?host=${encodeURIComponent(hostId)}`}>
				Pełna historia tego serwera
			</a>
		</p>
	{/if}
</section>
