<script lang="ts">
	// Validation issues of a task source. Each issue is a button: activating it (mouse, touch, Enter
	// or Space) moves the editor cursor to the reported line and column. Without a position (or
	// without an editor) it is a plain list entry. The text is Polish and mapped from the stable
	// code; the JSON pointer is shown as the technical location.
	import type { TaskIssue } from '../api/tasks';
	import { issueText, positionText, sortIssues } from './issues';

	let {
		issues,
		onjump
	}: { issues: readonly TaskIssue[]; onjump?: (line: number, column: number) => void } = $props();

	const sorted = $derived(sortIssues(issues));
</script>

<ol class="ts-issues" aria-label="Lista problemów" data-testid="issue-list">
	{#each sorted as i, n (n)}
		<li>
			{#if onjump && i.line !== undefined}
				{@const line = i.line}
				<button
					type="button"
					class="ts-issue"
					data-testid="issue"
					data-code={i.code}
					data-line={i.line}
					onclick={() => onjump(line, i.column ?? 1)}
				>
					<span class="ts-issue-pos">{positionText(i)}</span>
					{issueText(i.code)}
					<span class="ts-issue-meta">
						Kod: <code>{i.code}</code>{i.path ? ' · ścieżka ' : ''}<code>{i.path}</code>. Naciśnij,
						aby przejść do tego miejsca.
					</span>
				</button>
			{:else}
				<div class="ts-issue" data-testid="issue" data-code={i.code}>
					{#if positionText(i)}<span class="ts-issue-pos">{positionText(i)}</span>{/if}
					{issueText(i.code)}
					<span class="ts-issue-meta">
						Kod: <code>{i.code}</code>{i.path ? ' · ścieżka ' : ''}<code>{i.path}</code>
					</span>
				</div>
			{/if}
		</li>
	{/each}
</ol>
