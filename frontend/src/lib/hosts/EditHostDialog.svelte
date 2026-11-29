<script lang="ts">
	// Metadata edit: PATCH with the ETag read with the card (If-Match). A 412 never overwrites;
	// it offers a reload instead.
	import { tick, untrack } from 'svelte';
	import Dialog from '../account/Dialog.svelte';
	import { failureMessage } from '../account/messages';
	import type { Reauth } from '../account/reauth.svelte';
	import { patchHost, type Host } from '../api/hosts';
	import type { AuthStore } from '../auth/store.svelte';
	import ActionError from './ActionError.svelte';
	import { checkAlias, checkDescription, checkTags } from './model';

	let {
		auth,
		reauth,
		host,
		etag,
		onchanged,
		onconflict,
		oncancel
	}: {
		auth: AuthStore;
		reauth: Reauth;
		host: Host;
		etag: string;
		onchanged: (h: Host, etag: string | undefined) => void;
		onconflict: () => void;
		oncancel: () => void;
	} = $props();

	let alias = $state(untrack(() => host.alias));
	let description = $state(untrack(() => host.description));
	let tags = $state(untrack(() => host.tags.join(', ')));
	let errors = $state<{ alias?: string; description?: string; tags?: string; none?: string }>({});
	let pending = $state(false);
	let problem = $state<string | null>(null);
	let requestId = $state<string | null>(null);
	let conflict = $state(false);
	let aliasEl = $state<HTMLInputElement>();
	let descEl = $state<HTMLTextAreaElement>();
	let tagsEl = $state<HTMLInputElement>();
	let alertEl = $state<HTMLElement>();

	async function submit(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		if (pending) return;
		problem = null;
		conflict = false;
		const a = checkAlias(alias);
		const d = checkDescription(description);
		const t = checkTags(tags);
		errors = {
			...(a.ok ? {} : { alias: a.message }),
			...(d.ok ? {} : { description: d.message }),
			...(t.ok ? {} : { tags: t.message })
		};
		if (!a.ok || !d.ok || !t.ok) {
			await tick();
			(!a.ok ? aliasEl : !d.ok ? descEl : tagsEl)?.focus();
			return;
		}
		const patch: { alias?: string; description?: string; tags?: string[] } = {};
		if (a.value !== host.alias) patch.alias = a.value;
		if (d.value !== host.description) patch.description = d.value;
		if (t.value.join(',') !== [...host.tags].sort().join(',')) patch.tags = t.value;
		if (Object.keys(patch).length === 0) {
			errors = { none: 'Nie zmieniono żadnego pola.' };
			await tick();
			aliasEl?.focus();
			return;
		}
		pending = true;
		try {
			const res = await reauth.run(() => patchHost(auth, host.id, etag, patch));
			if (res.ok) {
				onchanged(res.data, res.etag);
				return;
			}
			if (res.status === 401 || res.code === 'cancelled') return;
			if (res.code === 'alias_taken') {
				errors = { alias: failureMessage(res, 'host_update') };
				await tick();
				aliasEl?.focus();
				return;
			}
			conflict = res.code === 'precondition_failed';
			problem = failureMessage(res, 'host_update');
			requestId = res.requestId ?? null;
			await tick();
			alertEl?.focus();
		} finally {
			pending = false;
		}
	}
</script>

<Dialog title="Edytuj dane serwera" onclose={() => !pending && oncancel()}>
	<form class="acc-form" method="post" novalidate onsubmit={submit} aria-busy={pending}>
		{#if problem}
			<ActionError
				message={problem}
				{requestId}
				{conflict}
				onrefresh={onconflict}
				bind:el={alertEl}
			/>
		{/if}
		{#if errors.none}<p class="acc-field-error" role="alert">{errors.none}</p>{/if}
		<label for="eh-alias">Alias</label>
		<input
			id="eh-alias"
			class="acc-input"
			type="text"
			maxlength="63"
			autocomplete="off"
			autocapitalize="none"
			spellcheck="false"
			aria-invalid={errors.alias ? 'true' : undefined}
			aria-describedby={errors.alias ? 'eh-alias-err' : undefined}
			bind:value={alias}
			bind:this={aliasEl}
		/>
		{#if errors.alias}<p id="eh-alias-err" class="acc-field-error">{errors.alias}</p>{/if}
		<label for="eh-desc">Opis</label>
		<textarea
			id="eh-desc"
			class="acc-input"
			rows="2"
			maxlength="500"
			aria-invalid={errors.description ? 'true' : undefined}
			aria-describedby={errors.description ? 'eh-desc-err' : undefined}
			bind:value={description}
			bind:this={descEl}></textarea>
		{#if errors.description}<p id="eh-desc-err" class="acc-field-error">
				{errors.description}
			</p>{/if}
		<label for="eh-tags">Tagi</label>
		<input
			id="eh-tags"
			class="acc-input"
			type="text"
			autocomplete="off"
			autocapitalize="none"
			spellcheck="false"
			aria-invalid={errors.tags ? 'true' : undefined}
			aria-describedby={errors.tags ? 'eh-tags-err' : undefined}
			bind:value={tags}
			bind:this={tagsEl}
		/>
		{#if errors.tags}<p id="eh-tags-err" class="acc-field-error">{errors.tags}</p>{/if}
		<p class="acc-hint">Zapis zastępuje cały zbiór tagów. Zmiana trafia do dziennika audytu.</p>
		<div class="acc-actions">
			<button type="button" class="acc-btn" disabled={pending} onclick={oncancel}>Anuluj</button>
			<button type="submit" class="acc-btn acc-btn-primary" disabled={pending}>
				{pending ? 'Zapisywanie…' : 'Zapisz zmiany'}
			</button>
		</div>
	</form>
</Dialog>
