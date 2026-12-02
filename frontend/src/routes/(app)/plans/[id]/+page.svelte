<script lang="ts">
	// One plan to review. A segment that is not an identifier is not sent to the hub.
	import { page } from '$app/state';
	import { getContext } from 'svelte';
	import '../../../../lib/account/account.css';
	import { AUTH_KEY, type AuthStore } from '../../../../lib/auth/store.svelte';
	import '../../../../lib/hosts/hosts.css';
	import PlanView from '../../../../lib/runs/PlanView.svelte';
	import { UUID_RE } from '../../../../lib/runs/model';
	import '../../../../lib/runs/runs.css';
	import NotFoundView from '../../../../lib/shell/NotFoundView.svelte';
	import '../../../../lib/tasks/tasks.css';

	const auth = getContext<AuthStore>(AUTH_KEY);
	const id = $derived(page.params.id ?? '');
</script>

{#if UUID_RE.test(id)}
	<PlanView {auth} {id} />
{:else}
	<NotFoundView />
{/if}
