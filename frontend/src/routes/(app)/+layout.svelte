<script lang="ts">
	import AuthGate from '../../lib/auth/AuthGate.svelte';
	import Shell from '../../lib/shell/Shell.svelte';

	let { children } = $props();
</script>

<AuthGate>
	<Shell>{@render children()}</Shell>
</AuthGate>
