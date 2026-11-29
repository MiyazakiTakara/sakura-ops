<script lang="ts">
	import { onMount } from 'svelte';
	import type { SkrHost } from '../../../lib/skr/context';
	import TerminalHost from '../../../lib/skr/TerminalHost.svelte';
	import YamlEditor from '../../../lib/skr/YamlEditor.svelte';

	// Fictional task, not a real or runnable definition.
	const sampleTask = `apiVersion: "sakuraops/v1"
kind: "Task"
metadata:
  id: "spike-example"
  version: 1
  name: "Fictional example task"
steps:
  - id: "ping"
    action: "agent.ping"
    version: 1
`;

	// This page has no sign-in gate: the terminal runs in the same mode as a hub without accounts.
	const host: SkrHost = {
		mode: 'dev',
		username: null,
		globalPermissions: [],
		fetch: (path, init) => fetch(path, init),
		navigate: async () => {},
		logout: async () => false
	};
	let terminal = $state<TerminalHost>();
	let closed = $state(false);

	onMount(() => void terminal?.openTerminal({ focus: false }));
</script>

<svelte:head>
	<title>Technical spike: terminal</title>
</svelte:head>

<main class="page">
	<h1>Technical spike — not a product feature</h1>
	<p class="note">
		Technical page: the same skr window as in the application, here without a sign-in gate (API
		commands say that login is needed), next to a standalone CodeMirror panel.
	</p>

	{#if closed}
		<button
			type="button"
			onclick={() => {
				closed = false;
				void terminal?.openTerminal();
			}}
		>
			Otwórz terminal ponownie
		</button>
	{/if}

	<h2>Editor (YAML, fictional task)</h2>
	<YamlEditor value={sampleTask} label="Spike task YAML editor" />
</main>

<TerminalHost bind:this={terminal} {host} onclosed={() => (closed = true)} />

<style>
	.page {
		padding: var(--space-5);
		max-width: 60rem;
	}
	h1 {
		font-size: 1.375rem;
		margin: 0 0 var(--space-3);
	}
	h2 {
		font-size: 1.0625rem;
		margin: var(--space-5) 0 var(--space-2);
	}
	.note {
		color: var(--muted);
	}
	button {
		font: inherit;
		color: var(--on-accent);
		background: var(--accent);
		border: 1px solid var(--accent);
		border-radius: var(--radius-control);
		padding: var(--space-2) var(--space-4);
		cursor: pointer;
	}
</style>
