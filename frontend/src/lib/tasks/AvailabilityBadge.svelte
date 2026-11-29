<script lang="ts">
	// Whether the task can be run. Today nothing can: every builtin has no accepted adapter, and
	// the badge says so in words (dashed border, text), never by colour alone. There is no Run
	// control anywhere in the catalog.
	import type { Availability } from '../api/tasks';
	import { availabilityLabel, NOT_RUNNABLE_WHY } from './model';
	let { availability }: { availability: Availability } = $props();
</script>

<span
	class="hs-badge ts-avail"
	class:ts-avail-no={!availability.runnable}
	class:ts-avail-yes={availability.runnable}
	title={availability.runnable ? undefined : NOT_RUNNABLE_WHY}
	data-runnable={availability.runnable ? 'yes' : 'no'}
>
	{availabilityLabel(availability)}
</span>
