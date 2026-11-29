<script lang="ts">
	import { tick } from 'svelte';
	import { createUser, type UserRow } from '../api/admin';
	import type { AuthStore } from '../auth/store.svelte';
	import Dialog from '../account/Dialog.svelte';
	import { failureMessage, fieldMessage } from '../account/messages';
	import type { Reauth } from '../account/reauth.svelte';
	import { validateNewUser, type NewUserErrors } from '../account/validation';

	let {
		auth,
		reauth,
		oncreated,
		oncancel
	}: {
		auth: AuthStore;
		reauth: Reauth;
		oncreated: (u: UserRow) => void;
		oncancel: () => void;
	} = $props();

	let username = $state('');
	let password = $state('');
	let mustChange = $state(true);
	let pending = $state(false);
	let errors = $state<NewUserErrors>({});
	let problem = $state<string | null>(null);
	let requestId = $state<string | null>(null);
	let userEl = $state<HTMLInputElement>();
	let passEl = $state<HTMLInputElement>();
	let alertEl = $state<HTMLElement>();

	const messages = $derived([errors.username, errors.password].filter((m): m is string => !!m));

	async function submit(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		if (pending) return;
		problem = null;
		requestId = null;
		errors = validateNewUser({ username, password });
		if (messages.length > 0) {
			await tick();
			if (errors.username) userEl?.focus();
			else passEl?.focus();
			return;
		}
		pending = true;
		try {
			const res = await reauth.run(() =>
				createUser(auth, { username, password, mustChangePassword: mustChange })
			);
			if (res.ok) {
				password = '';
				oncreated(res.data);
				return;
			}
			if (res.status === 401 || res.code === 'cancelled') return;
			password = '';
			if (res.code === 'username_taken') errors = { username: failureMessage(res, 'user_create') };
			else if (res.code === 'invalid_request' && res.fieldErrors[0]) {
				const fe = res.fieldErrors[0];
				const m = fieldMessage(fe.path, fe.code) ?? failureMessage(res, 'user_create');
				errors = fe.path === 'username' ? { username: m } : { password: m };
			} else {
				problem = failureMessage(res, 'user_create');
				requestId = res.requestId ?? null;
			}
			await tick();
			if (errors.username) userEl?.focus();
			else alertEl?.focus();
		} finally {
			pending = false;
		}
	}
</script>

<Dialog title="Nowy użytkownik" onclose={() => !pending && oncancel()}>
	<form class="acc-form" method="post" novalidate onsubmit={submit} aria-busy={pending}>
		{#if problem || messages.length > 0}
			<div class="acc-notice err" role="alert" tabindex="-1" bind:this={alertEl}>
				{#if problem}<p>{problem}</p>{/if}
				{#each messages as m (m)}<p>{m}</p>{/each}
				{#if requestId}<p class="acc-detail">Identyfikator żądania: {requestId}</p>{/if}
			</div>
		{/if}
		<label for="nu-name">Nazwa użytkownika</label>
		<input
			id="nu-name"
			class="acc-input"
			name="username"
			type="text"
			maxlength="64"
			autocomplete="off"
			autocapitalize="none"
			spellcheck="false"
			aria-invalid={errors.username ? 'true' : undefined}
			bind:value={username}
			bind:this={userEl}
		/>
		<label for="nu-pass">Hasło początkowe</label>
		<input
			id="nu-pass"
			class="acc-input"
			name="password"
			type="password"
			autocomplete="new-password"
			aria-describedby="nu-pass-hint"
			aria-invalid={errors.password ? 'true' : undefined}
			bind:value={password}
			bind:this={passEl}
		/>
		<p id="nu-pass-hint" class="acc-hint">
			Co najmniej 12 znaków. Przekaż je użytkownikowi bezpiecznym kanałem. Nowy użytkownik nie ma
			żadnej roli, dopóki jej nie nadasz.
		</p>
		<label class="acc-check">
			<input type="checkbox" bind:checked={mustChange} />
			<span>Wymagaj zmiany hasła przy pierwszym logowaniu</span>
		</label>
		<div class="acc-actions">
			<button type="button" class="acc-btn" disabled={pending} onclick={oncancel}>Anuluj</button>
			<button type="submit" class="acc-btn acc-btn-primary" disabled={pending}>
				{pending ? 'Tworzenie…' : 'Utwórz użytkownika'}
			</button>
		</div>
	</form>
</Dialog>
