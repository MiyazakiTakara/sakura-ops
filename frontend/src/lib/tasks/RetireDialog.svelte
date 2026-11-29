<script lang="ts">
	// Retiring a custom task is final: no new versions, every old version stays readable. The user
	// types the task id so a slip cannot do it, and the password is confirmed (reauth) by the shared
	// flow. The server decides (task.publish, builtin_immutable).
	import { tick } from 'svelte';
	import Dialog from '../account/Dialog.svelte';
	import type { Reauth } from '../account/reauth.svelte';
	import { retireTask, type Task } from '../api/tasks';
	import type { AuthStore } from '../auth/store.svelte';
	import ActionError from '../hosts/ActionError.svelte';
	import { taskFailureMessage } from './messages';

	let {
		auth,
		reauth,
		slug,
		onretired,
		oncancel
	}: {
		auth: AuthStore;
		reauth: Reauth;
		slug: string;
		onretired: (t: Task) => void;
		oncancel: () => void;
	} = $props();

	let typed = $state('');
	let pending = $state(false);
	let problem = $state<string | null>(null);
	let requestId = $state<string | null>(null);
	let alertEl = $state<HTMLElement>();
	const ok = $derived(typed.trim() === slug);

	async function submit(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		if (pending || !ok) return;
		problem = null;
		pending = true;
		try {
			const res = await reauth.run(() => retireTask(auth, slug));
			if (res.ok) {
				onretired(res.data);
				return;
			}
			if (res.status === 401 || res.code === 'cancelled') return;
			problem = taskFailureMessage(res, 'task_retire');
			requestId = res.requestId ?? null;
			await tick();
			alertEl?.focus();
		} finally {
			pending = false;
		}
	}
</script>

<Dialog title="Wycofaj zadanie" onclose={() => !pending && oncancel()}>
	<form class="acc-form" method="post" novalidate onsubmit={submit} aria-busy={pending}>
		{#if problem}<ActionError message={problem} {requestId} bind:el={alertEl} />{/if}
		<p class="acc-notice warn" data-testid="retire-task-warning">
			Wycofanie zadania <strong>{slug}</strong> jest nieodwracalne: nie będzie można opublikować jego
			nowej wersji, ale wszystkie dotychczasowe wersje pozostaną czytelne. Zadania wbudowane nie podlegają
			wycofaniu.
		</p>
		<label for="rt-typed">Wpisz identyfikator zadania, aby potwierdzić: {slug}</label>
		<input
			id="rt-typed"
			class="acc-input"
			type="text"
			autocomplete="off"
			autocapitalize="none"
			spellcheck="false"
			bind:value={typed}
		/>
		<div class="acc-actions">
			<button type="button" class="acc-btn" disabled={pending} onclick={oncancel}>Anuluj</button>
			<button type="submit" class="acc-btn acc-btn-danger" disabled={pending || !ok}>
				{pending ? 'Trwa…' : `Wycofaj zadanie ${slug}`}
			</button>
		</div>
	</form>
</Dialog>
