<script lang="ts">
	import { page } from '$app/state';
	import { getContext } from 'svelte';
	import '../../../../../lib/account/account.css';
	import { AUTH_KEY, type AuthStore } from '../../../../../lib/auth/store.svelte';
	import '../../../../../lib/hosts/hosts.css';
	import DraftEditor from '../../../../../lib/tasks/DraftEditor.svelte';
	import '../../../../../lib/tasks/tasks.css';

	const auth = getContext<AuthStore>(AUTH_KEY);
</script>

<DraftEditor {auth} draftId={page.params.id ?? ''} />
