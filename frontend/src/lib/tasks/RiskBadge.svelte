<script lang="ts">
	// Risk class of a task. The class letter AND a Polish name are text, the explanation is visible
	// to screen readers and in the title; colour only reinforces (never the only signal).
	import type { TaskRisk } from '../api/tasks';
	import { RISK_EXPLAIN, RISK_LABEL } from './model';
	let { risk }: { risk: TaskRisk } = $props();
</script>

<span class="hs-badge ts-risk ts-risk-{risk}" title={RISK_EXPLAIN[risk]} data-risk={risk}>
	{RISK_LABEL[risk]}
	<span class="hs-sr">. {RISK_EXPLAIN[risk]}</span>
</span>
