<script lang="ts">
	import { getContext, onDestroy, onMount } from 'svelte';
	import { dataOf } from '../../lib/api/resource';
	import { AUTH_KEY, type AuthStore } from '../../lib/auth/store.svelte';
	import AttentionPanel from '../../lib/dashboard/AttentionPanel.svelte';
	import { DashboardStore } from '../../lib/dashboard/store.svelte';
	import { HOST_STATES } from '../../lib/api/hosts';
	import { STATE_LABEL } from '../../lib/hosts/model';
	import StatusPanel from '../../lib/shell/StatusPanel.svelte';

	const auth = getContext<AuthStore>(AUTH_KEY);
	const store = new DashboardStore(auth, () => auth.hasGlobal('enrollment.manage'));
	const REFRESH_MS = 60_000;
	let timer: ReturnType<typeof setInterval> | undefined;

	const signedIn = $derived(auth.state === 'signed_in');
	const hosts = $derived(dataOf(store.hosts));
	const counts = $derived(
		hosts
			? HOST_STATES.filter((s) => s !== 'retired').map((s) => ({
					state: s,
					n: hosts.items.filter((h) => h.state === s).length
				}))
			: []
	);

	onMount(() => {
		if (signedIn) {
			void store.load();
			timer = setInterval(() => void store.load(), REFRESH_MS);
		}
	});
	onDestroy(() => clearInterval(timer));
</script>

<svelte:head>
	<title>Pulpit — SakuraOps</title>
</svelte:head>

<h1>Pulpit</h1>
<p class="lead">
	Wszystko poniżej pochodzi z odpowiedzi huba dla tego konta; źródło i czas odczytu są podane przy
	każdej sekcji.
</p>

{#if signedIn}
	<AttentionPanel {store} />

	{#if hosts && counts.length > 0}
		<section class="counts" aria-labelledby="cnt-h" data-testid="host-counts">
			<h2 id="cnt-h">Serwery według stanu</h2>
			<ul>
				{#each counts as c (c.state)}
					<li>
						<a href={`/servers?state=${c.state}`}>{STATE_LABEL[c.state]}: {c.n}</a>
					</li>
				{/each}
			</ul>
			{#if hosts.truncated}
				<p class="muted">Policzono tylko przeczytaną część listy; pełna lista jest w Serwerach.</p>
			{/if}
		</section>
	{/if}
{/if}

<StatusPanel />

<style>
	h1 {
		font-size: 1.375rem;
		margin: 0 0 var(--space-2);
	}
	.lead {
		color: var(--muted);
		max-width: 48rem;
		margin: 0 0 var(--space-4);
	}
	.counts {
		margin-top: var(--space-4);
		max-width: 48rem;
	}
	.counts h2 {
		font-size: 1.125rem;
		margin: 0 0 var(--space-2);
	}
	.counts ul {
		list-style: none;
		padding: 0;
		margin: 0;
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-3);
	}
	.counts a {
		display: inline-block;
		min-height: 24px;
	}
	.muted {
		color: var(--muted);
	}
</style>
