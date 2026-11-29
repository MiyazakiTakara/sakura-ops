<script lang="ts">
	// Newest published version of a task. A segment that cannot be a slug (`web.css`,
	// `linux.facts.json`) is an identifier, not a task: the hub is not asked and the shell's
	// not-found page is shown.
	import { page } from '$app/state';
	import { getContext } from 'svelte';
	import '../../../../lib/account/account.css';
	import { AUTH_KEY, type AuthStore } from '../../../../lib/auth/store.svelte';
	import '../../../../lib/hosts/hosts.css';
	import NotFoundView from '../../../../lib/shell/NotFoundView.svelte';
	import { SLUG_RE } from '../../../../lib/tasks/model';
	import '../../../../lib/tasks/tasks.css';
	import TaskVersionView from '../../../../lib/tasks/TaskVersionView.svelte';

	const auth = getContext<AuthStore>(AUTH_KEY);
	const slug = $derived(page.params.slug ?? '');
</script>

{#if SLUG_RE.test(slug)}
	<TaskVersionView {auth} {slug} version={null} />
{:else}
	<NotFoundView />
{/if}
