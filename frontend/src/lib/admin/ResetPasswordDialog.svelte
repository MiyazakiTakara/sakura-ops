<script lang="ts">
	import { tick } from 'svelte';
	import { resetPassword, type UserRow } from '../api/admin';
	import type { AuthStore } from '../auth/store.svelte';
	import Dialog from '../account/Dialog.svelte';
	import { failureMessage, fieldMessage } from '../account/messages';
	import type { Reauth } from '../account/reauth.svelte';
	import { newPasswordProblem } from '../account/validation';

	let {
		auth,
		reauth,
		user,
		ondone,
		oncancel
	}: {
		auth: AuthStore;
		reauth: Reauth;
		user: UserRow;
		ondone: (u: UserRow) => void;
		oncancel: () => void;
	} = $props();

	let password = $state('');
	let mustChange = $state(true);
	let pending = $state(false);
	let problem = $state<string | null>(null);
	let requestId = $state<string | null>(null);
	let passEl = $state<HTMLInputElement>();
	let alertEl = $state<HTMLElement>();

	async function submit(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		if (pending) return;
		problem = newPasswordProblem(password, user.username);
		requestId = null;
		if (problem) {
			await tick();
			passEl?.focus();
			return;
		}
		pending = true;
		try {
			const res = await reauth.run(() =>
				resetPassword(auth, user.id, { newPassword: password, mustChangePassword: mustChange })
			);
			if (res.ok) {
				password = '';
				ondone(res.data);
				return;
			}
			if (res.status === 401 || res.code === 'cancelled') return;
			password = '';
			const fe = res.fieldErrors[0];
			problem =
				res.code === 'invalid_request' && fe
					? (fieldMessage(fe.path, fe.code) ?? failureMessage(res, 'user_reset'))
					: failureMessage(res, 'user_reset');
			requestId = res.requestId ?? null;
			await tick();
			alertEl?.focus();
		} finally {
			pending = false;
		}
	}
</script>

<Dialog title={`Reset hasła: ${user.username}`} onclose={() => !pending && oncancel()}>
	<form class="acc-form" method="post" novalidate onsubmit={submit} aria-busy={pending}>
		<p class="acc-lead">
			Ustawisz nowe hasło dla tego konta. Wszystkie jego sesje i tokeny API zostaną natychmiast
			unieważnione.
		</p>
		{#if problem}
			<div class="acc-notice err" role="alert" tabindex="-1" bind:this={alertEl}>
				<p>{problem}</p>
				{#if requestId}<p class="acc-detail">Identyfikator żądania: {requestId}</p>{/if}
			</div>
		{/if}
		<label for="rp-pass">Nowe hasło tymczasowe</label>
		<input
			id="rp-pass"
			class="acc-input"
			name="new_password"
			type="password"
			autocomplete="new-password"
			aria-describedby="rp-hint"
			aria-invalid={problem ? 'true' : undefined}
			bind:value={password}
			bind:this={passEl}
		/>
		<p id="rp-hint" class="acc-hint">
			Co najmniej 12 znaków. Przekaż je użytkownikowi bezpiecznym kanałem.
		</p>
		<label class="acc-check">
			<input type="checkbox" bind:checked={mustChange} />
			<span>Użytkownik musi ustawić własne hasło przy następnym logowaniu</span>
		</label>
		<div class="acc-actions">
			<button type="button" class="acc-btn" disabled={pending} onclick={oncancel}>Anuluj</button>
			<button type="submit" class="acc-btn acc-btn-danger" disabled={pending}>
				{pending ? 'Resetowanie…' : 'Zresetuj hasło'}
			</button>
		</div>
	</form>
</Dialog>
