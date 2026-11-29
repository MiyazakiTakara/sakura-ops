<script lang="ts">
	// "Kopiuj jako własne": a draft of the caller under a new id (task.write). The reserved prefixes
	// are only a hint here; the server also knows every builtin id and answers authoritatively.
	import { goto } from '$app/navigation';
	import { tick } from 'svelte';
	import Dialog from '../account/Dialog.svelte';
	import { copyVersion, type TaskVersion } from '../api/tasks';
	import type { AuthStore } from '../auth/store.svelte';
	import ActionError from '../hosts/ActionError.svelte';
	import IssueList from './IssueList.svelte';
	import { taskFailureMessage } from './messages';
	import { checkSlug } from './model';
	import type { TaskIssue } from '../api/tasks';

	let { auth, version, oncancel }: { auth: AuthStore; version: TaskVersion; oncancel: () => void } =
		$props();

	let slug = $state('');
	let fieldError = $state<string | null>(null);
	let pending = $state(false);
	let problem = $state<string | null>(null);
	let requestId = $state<string | null>(null);
	let issues = $state<TaskIssue[]>([]);
	let slugEl = $state<HTMLInputElement>();
	let alertEl = $state<HTMLElement>();

	async function submit(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		if (pending) return;
		problem = null;
		issues = [];
		const c = checkSlug(slug);
		fieldError = c.ok ? null : c.message;
		if (!c.ok) {
			await tick();
			slugEl?.focus();
			return;
		}
		pending = true;
		try {
			const res = await copyVersion(auth, version.slug, version.definition.version, c.value);
			if (res.ok) {
				await goto(`/tasks/drafts/${encodeURIComponent(res.data.id)}?utworzono=1`);
				return;
			}
			if (res.status === 401) return;
			if (res.code === 'slug_reserved' || res.issues?.some((i) => i.code === 'reserved_slug')) {
				fieldError = taskFailureMessage({ ...res, code: 'slug_reserved' }, 'task_copy');
				await tick();
				slugEl?.focus();
				return;
			}
			problem = taskFailureMessage(res, 'task_copy');
			issues = res.issues ?? [];
			requestId = res.requestId ?? null;
			await tick();
			alertEl?.focus();
		} finally {
			pending = false;
		}
	}
</script>

<Dialog title="Kopiuj jako własne" onclose={() => !pending && oncancel()}>
	<form class="acc-form" method="post" novalidate onsubmit={submit} aria-busy={pending}>
		<p>
			Powstanie szkic zadania z kopią wersji {version.definition.version} zadania
			<strong>{version.definition.name}</strong>. Zmieni się tylko identyfikator; oryginał pozostaje
			niezmieniony, a zgody ani uprawnienia nie są dziedziczone. Szkic nie jest publikowany ani
			uruchamiany.
		</p>
		{#if problem}
			<ActionError message={problem} {requestId} bind:el={alertEl} />
			{#if issues.length > 0}<IssueList {issues} />{/if}
		{/if}
		<label for="cp-slug">Nowy identyfikator zadania</label>
		<input
			id="cp-slug"
			class="acc-input"
			type="text"
			maxlength="63"
			autocomplete="off"
			autocapitalize="none"
			spellcheck="false"
			aria-invalid={fieldError ? 'true' : undefined}
			aria-describedby="cp-slug-hint{fieldError ? ' cp-slug-err' : ''}"
			bind:value={slug}
			bind:this={slugEl}
		/>
		<p id="cp-slug-hint" class="acc-hint">
			Małe litery ASCII, cyfry, myślnik lub podkreślenie, zaczyna się od litery (do 63 znaków). Nie
			może zaczynać się od linux-, agent-, sakura- ani builtin-.
		</p>
		{#if fieldError}<p id="cp-slug-err" class="acc-field-error" role="alert">{fieldError}</p>{/if}
		<div class="acc-actions">
			<button type="button" class="acc-btn" disabled={pending} onclick={oncancel}>Anuluj</button>
			<button type="submit" class="acc-btn acc-btn-primary" disabled={pending}>
				{pending ? 'Tworzenie…' : 'Utwórz szkic'}
			</button>
		</div>
	</form>
</Dialog>
