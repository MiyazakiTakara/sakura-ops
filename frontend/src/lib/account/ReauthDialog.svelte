<script lang="ts">
	// Asks for the account password when the server requires a fresh confirmation (403
	// reauth_required). The password is held in this input and the request body only.
	import Dialog from './Dialog.svelte';
	import type { Reauth } from './reauth.svelte';

	let { reauth }: { reauth: Reauth } = $props();
	let password = $state('');
	let errorEl = $state<HTMLElement>();

	async function submit(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		const done = await reauth.submit(password);
		password = '';
		if (!done) {
			await Promise.resolve();
			errorEl?.focus();
		}
	}
</script>

{#if reauth.open}
	<Dialog title="Potwierdź hasło" onclose={() => reauth.cancel()}>
		<form class="acc-form" method="post" novalidate onsubmit={submit} aria-busy={reauth.pending}>
			<p class="acc-lead">
				Ta operacja wymaga potwierdzenia tożsamości. Podaj hasło swojego konta; potwierdzenie
				obowiązuje przez kilka minut.
			</p>
			{#if reauth.error}
				<p class="acc-notice err" role="alert" tabindex="-1" bind:this={errorEl}>
					{reauth.error}
				</p>
			{/if}
			<label for="reauth-password">Twoje hasło</label>
			<input
				id="reauth-password"
				class="acc-input"
				name="password"
				type="password"
				autocomplete="current-password"
				bind:value={password}
			/>
			<div class="acc-actions">
				<button type="button" class="acc-btn" onclick={() => reauth.cancel()}>Anuluj</button>
				<button type="submit" class="acc-btn acc-btn-primary" disabled={reauth.pending}>
					{reauth.pending ? 'Sprawdzanie…' : 'Potwierdź'}
				</button>
			</div>
		</form>
	</Dialog>
{/if}
