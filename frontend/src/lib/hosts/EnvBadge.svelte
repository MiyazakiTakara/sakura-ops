<script lang="ts">
	// Environment of a host. Text is always shown, colour only reinforces it. prod is distinct
	// (accent outline) but not alarming: it is a normal property, not an error.
	import type { HostEnv } from '../api/hosts';
	import { ENV_LABEL } from './model';
	let { env }: { env: HostEnv } = $props();
</script>

<span class="hs-badge" class:hs-env-prod={env === 'prod'} class:hs-env-lab={env === 'lab'}>
	{ENV_LABEL[env]}
</span>
