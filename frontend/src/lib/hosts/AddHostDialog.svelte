<script lang="ts">
	import { tick } from 'svelte';
	import Dialog from '../account/Dialog.svelte';
	import { failureMessage } from '../account/messages';
	import type { Reauth } from '../account/reauth.svelte';
	import { createHost, type Host, type HostEnv } from '../api/hosts';
	import type { AuthStore } from '../auth/store.svelte';
	import ActionError from './ActionError.svelte';
	import { checkAlias, checkDescription, checkTags } from './model';

	let {
		auth,
		reauth,
		oncreated,
		oncancel
	}: {
		auth: AuthStore;
		reauth: Reauth;
		oncreated: (h: Host) => void;
		oncancel: () => void;
	} = $props();

	let alias = $state('');
	let description = $state('');
	let env = $state<HostEnv>('lab');
	let tags = $state('');
	let errors = $state<{ alias?: string; description?: string; tags?: string }>({});
	let pending = $state(false);
	let problem = $state<string | null>(null);
	let requestId = $state<string | null>(null);
	let aliasEl = $state<HTMLInputElement>();
	let descEl = $state<HTMLTextAreaElement>();
	let tagsEl = $state<HTMLInputElement>();
	let alertEl = $state<HTMLElement>();

	async function submit(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		if (pending) return;
		problem = null;
		requestId = null;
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
		pending = true;
		try {
			const res = await reauth.run(() =>
				createHost(auth, { alias: a.value, description: d.value, env, tags: t.value })
			);
			if (res.ok) {
				oncreated(res.data);
				return;
			}
			if (res.status === 401 || res.code === 'cancelled') return;
			if (res.code === 'alias_taken') {
				errors = { alias: failureMessage(res, 'host_create') };
				await tick();
				aliasEl?.focus();
				return;
			}
			problem = failureMessage(res, 'host_create');
			requestId = res.requestId ?? null;
			await tick();
			alertEl?.focus();
		} finally {
			pending = false;
		}
	}
</script>

<Dialog title="Dodaj serwer" onclose={() => !pending && oncancel()}>
	<form class="acc-form" method="post" novalidate onsubmit={submit} aria-busy={pending}>
		<p class="acc-hint">
			Serwer jest rejestrowany bez agenta i bez grup: do czasu rejestracji agenta ma stan „oczekuje
			na agenta”, a widzą go tylko konta z uprawnieniami globalnymi.
		</p>
		{#if problem}<ActionError message={problem} {requestId} bind:el={alertEl} />{/if}
		<label for="ah-alias">Alias</label>
		<input
			id="ah-alias"
			class="acc-input"
			type="text"
			maxlength="63"
			autocomplete="off"
			autocapitalize="none"
			spellcheck="false"
			aria-describedby="ah-alias-hint{errors.alias ? ' ah-alias-err' : ''}"
			aria-invalid={errors.alias ? 'true' : undefined}
			bind:value={alias}
			bind:this={aliasEl}
		/>
		<p id="ah-alias-hint" class="acc-hint">
			Litery ASCII, cyfry, kropka i myślnik; unikalny bez względu na wielkość liter, zajęty na
			stałe.
		</p>
		{#if errors.alias}<p id="ah-alias-err" class="acc-field-error">{errors.alias}</p>{/if}
		<label for="ah-desc">Opis (opcjonalnie)</label>
		<textarea
			id="ah-desc"
			class="acc-input"
			rows="2"
			maxlength="500"
			aria-invalid={errors.description ? 'true' : undefined}
			aria-describedby={errors.description ? 'ah-desc-err' : undefined}
			bind:value={description}
			bind:this={descEl}></textarea>
		{#if errors.description}<p id="ah-desc-err" class="acc-field-error">
				{errors.description}
			</p>{/if}
		<label for="ah-env">Środowisko</label>
		<select id="ah-env" class="acc-input" bind:value={env}>
			<option value="lab">lab</option>
			<option value="prod">prod</option>
		</select>
		<label for="ah-tags">Tagi (opcjonalnie)</label>
		<input
			id="ah-tags"
			class="acc-input"
			type="text"
			autocomplete="off"
			autocapitalize="none"
			spellcheck="false"
			aria-describedby="ah-tags-hint{errors.tags ? ' ah-tags-err' : ''}"
			aria-invalid={errors.tags ? 'true' : undefined}
			bind:value={tags}
			bind:this={tagsEl}
		/>
		<p id="ah-tags-hint" class="acc-hint">
			Oddzielone przecinkami lub spacjami; małe litery, cyfry, kropka, myślnik, podkreślenie.
		</p>
		{#if errors.tags}<p id="ah-tags-err" class="acc-field-error">{errors.tags}</p>{/if}
		<div class="acc-actions">
			<button type="button" class="acc-btn" disabled={pending} onclick={oncancel}>Anuluj</button>
			<button type="submit" class="acc-btn acc-btn-primary" disabled={pending}>
				{pending ? 'Dodawanie…' : 'Dodaj serwer'}
			</button>
		</div>
	</form>
</Dialog>
