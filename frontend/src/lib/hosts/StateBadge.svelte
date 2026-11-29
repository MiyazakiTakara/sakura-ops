<script lang="ts">
	import type { HostState } from '../api/hosts';
	import { STATE_LABEL } from './model';
	let { state }: { state: HostState } = $props();
</script>

<span class="hs-badge hs-state-{state}">{STATE_LABEL[state]}</span>
