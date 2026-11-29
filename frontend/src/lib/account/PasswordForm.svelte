<script lang="ts">
	// Own password change. The server verifies the current password (shared login throttle),
	// applies the policy, retires every other session and API token, and answers with a ROTATED
	// session: this view adopts its CSRF token, so the user stays signed in.
	import { tick } from 'svelte';
	import { changePassword } from '../api/account';
	import type { AuthStore } from '../auth/store.svelte';
	import { failureMessage, fieldMessage } from './messages';
	import { validatePasswordChange, type PasswordFormErrors } from './validation';

	let { auth, forced = false }: { auth: AuthStore; forced?: boolean } = $props();

	let current = $state('');
	let next = $state('');
	let confirm = $state('');
	let pending = $state(false);
	let errors = $state<PasswordFormErrors>({});
	let problem = $state<string | null>(null);
	let requestId = $state<string | null>(null);
	let done = $state(false);
	let currentEl: HTMLInputElement;
	let nextEl: HTMLInputElement;
	let confirmEl: HTMLInputElement;
	let summaryEl = $state<HTMLElement>();
	let doneEl = $state<HTMLElement>();

	const summary = $derived(
		[errors.current, errors.next, errors.confirm].filter((m): m is string => !!m)
	);

	async function focusFirstProblem(): Promise<void> {
		await tick();
		if (errors.current) currentEl.focus();
		else if (errors.next) nextEl.focus();
		else if (errors.confirm) confirmEl.focus();
		else summaryEl?.focus();
	}

	async function submit(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		if (pending) return;
		done = false;
		problem = null;
		requestId = null;
		errors = validatePasswordChange({ current, next, confirm }, auth.username ?? '');
		if (summary.length > 0) {
			await focusFirstProblem();
			return;
		}
		pending = true;
		try {
			const res = await changePassword(auth, current, next);
			if (res.ok) {
				auth.adoptSession(res.data); // the rotated session: new CSRF token, new cookie already set
				current = next = confirm = '';
				done = true;
				await tick();
				doneEl?.focus();
				return;
			}
			if (res.status === 401) return; // the store has moved to the login view
			current = '';
			if (res.code === 'invalid_credentials') {
				errors = { current: 'Obecne hasło jest nieprawidłowe.' };
			} else if (res.code === 'invalid_request' && res.fieldErrors[0]) {
				const fe = res.fieldErrors[0];
				const m = fieldMessage(fe.path, fe.code) ?? failureMessage(res, 'password');
				errors = fe.path === 'current_password' ? { current: m } : { next: m };
			} else {
				problem = failureMessage(res, 'password');
				requestId = res.requestId ?? null;
			}
			await focusFirstProblem();
		} finally {
			pending = false;
		}
	}
</script>

<form class="acc-form" method="post" novalidate onsubmit={submit} aria-busy={pending}>
	{#if forced}
		<p class="acc-notice warn" data-testid="must-change">
			Twoje hasło jest tymczasowe. Ustaw własne hasło, aby korzystać z pozostałych funkcji.
		</p>
	{/if}
	{#if done}
		<div
			class="acc-notice"
			role="status"
			tabindex="-1"
			bind:this={doneEl}
			data-testid="password-changed"
		>
			<p>Hasło zostało zmienione. Pozostajesz zalogowany(-a) w tej sesji.</p>
			<p class="acc-detail">Inne sesje i tokeny API tego konta zostały unieważnione.</p>
		</div>
	{/if}
	{#if summary.length > 0 || problem}
		<div
			class="acc-notice err"
			role="alert"
			tabindex="-1"
			bind:this={summaryEl}
			data-testid="password-error"
		>
			{#if problem}<p>{problem}</p>{/if}
			{#each summary as m (m)}<p>{m}</p>{/each}
			{#if requestId}<p class="acc-detail">Identyfikator żądania: {requestId}</p>{/if}
		</div>
	{/if}

	<label for="pw-current">Obecne hasło</label>
	<input
		id="pw-current"
		class="acc-input"
		name="current_password"
		type="password"
		autocomplete="current-password"
		aria-invalid={errors.current ? 'true' : undefined}
		bind:value={current}
		bind:this={currentEl}
	/>
	<label for="pw-new">Nowe hasło</label>
	<input
		id="pw-new"
		class="acc-input"
		name="new_password"
		type="password"
		autocomplete="new-password"
		aria-describedby="pw-new-hint"
		aria-invalid={errors.next ? 'true' : undefined}
		bind:value={next}
		bind:this={nextEl}
	/>
	<p id="pw-new-hint" class="acc-hint">
		Co najmniej 12 znaków, najwyżej 256 bajtów; różne od obecnego hasła i od nazwy użytkownika.
	</p>
	<label for="pw-confirm">Powtórz nowe hasło</label>
	<input
		id="pw-confirm"
		class="acc-input"
		name="confirm_password"
		type="password"
		autocomplete="new-password"
		aria-invalid={errors.confirm ? 'true' : undefined}
		bind:value={confirm}
		bind:this={confirmEl}
	/>
	<div class="acc-actions">
		<button type="submit" class="acc-btn acc-btn-primary" disabled={pending}>
			{pending ? 'Zmienianie…' : 'Zmień hasło'}
		</button>
	</div>
</form>
