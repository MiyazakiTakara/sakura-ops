<script lang="ts">
	// One run. A segment that is not an identifier is not sent to the hub.
	import { page } from '$app/state';
	import { getContext } from 'svelte';
	import '../../../../lib/account/account.css';
	import { AUTH_KEY, type AuthStore } from '../../../../lib/auth/store.svelte';
	import '../../../../lib/hosts/hosts.css';
	import { UUID_RE } from '../../../../lib/runs/model';
	import RunDetail from '../../../../lib/runs/RunDetail.svelte';
	import '../../../../lib/runs/runs.css';
	import NotFoundView from '../../../../lib/shell/NotFoundView.svelte';

	const auth = getContext<AuthStore>(AUTH_KEY);
	const id = $derived(page.params.id ?? '');
</script>

{#if UUID_RE.test(id)}
	{#key id}
		<RunDetail {auth} {id} />
	{/key}
{:else}
	<NotFoundView />
{/if}
