<script lang="ts">
	// One published version of a task. A segment that is not a slug or not a version number is not
	// sent to the hub; the shell's not-found page is shown.
	import { page } from '$app/state';
	import { getContext } from 'svelte';
	import '../../../../../../lib/account/account.css';
	import { AUTH_KEY, type AuthStore } from '../../../../../../lib/auth/store.svelte';
	import '../../../../../../lib/hosts/hosts.css';
	import NotFoundView from '../../../../../../lib/shell/NotFoundView.svelte';
	import { parseVersion, SLUG_RE } from '../../../../../../lib/tasks/model';
	import '../../../../../../lib/tasks/tasks.css';
	import TaskVersionView from '../../../../../../lib/tasks/TaskVersionView.svelte';

	const auth = getContext<AuthStore>(AUTH_KEY);
	const slug = $derived(page.params.slug ?? '');
	const version = $derived(parseVersion(page.params.n));
</script>

{#if SLUG_RE.test(slug) && version !== null}
	<TaskVersionView {auth} {slug} {version} />
{:else}
	<NotFoundView />
{/if}
