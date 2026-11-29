<script lang="ts">
	// Password confirmation required by the server for administrative changes (403 reauth_required).
	// A native modal <dialog>: focus is trapped, Escape cancels, focus returns to the opener. The
	// password lives only in this component's state, is cleared after every attempt and on close,
	// and is sent only in the JSON body of POST /api/v1/auth/reauth by the parent.
	import { tick } from 'svelte';

	let {
		open,
		pending,
		error,
		onconfirm,
		oncancel
	}: {
		open: boolean;
		pending: boolean;
		error: string | null;
		onconfirm: (password: string) => void;
		oncancel: () => void;
	} = $props();

	let dialog: HTMLDialogElement;
	let input: HTMLInputElement;
	let password = $state('');

	$effect(() => {
		if (open && !dialog.open) {
			password = '';
			dialog.showModal();
			input.focus();
		} else if (!open && dialog.open) {
			password = '';
			dialog.close();
		}
	});

	// After a failed attempt the field is cleared; the reason is announced and the field refocused.
	$effect(() => {
		if (error) {
			void tick().then(() => input?.focus());
		}
	});

	function submit(e: SubmitEvent): void {
		e.preventDefault();
		if (pending || password === '') return;
		const p = password;
		password = '';
		onconfirm(p);
	}

	function cancel(e: Event): void {
		e.preventDefault(); // the parent decides (and closes through `open`)
		if (!pending) oncancel();
	}
</script>

<dialog
	bind:this={dialog}
	aria-labelledby="reauth-title"
	aria-describedby="reauth-desc"
	oncancel={cancel}
	data-testid="reauth-dialog"
>
	<form method="dialog" onsubmit={submit} aria-busy={pending}>
		<h2 id="reauth-title">Potwierdź hasło</h2>
		<p id="reauth-desc">
			Zmiana ustawień instancji wymaga ponownego potwierdzenia hasła. Po potwierdzeniu zmiana
			zostanie zapisana automatycznie.
		</p>
		{#if error}
			<p class="error" role="alert" data-testid="reauth-error">{error}</p>
		{/if}
		<label for="reauth-password">Hasło</label>
		<input
			id="reauth-password"
			name="password"
			type="password"
			autocomplete="current-password"
			bind:this={input}
			bind:value={password}
			aria-describedby={error ? 'reauth-desc' : undefined}
			aria-invalid={error ? 'true' : undefined}
		/>
		<div class="actions">
			<button type="submit" class="primary" disabled={pending}>
				{pending ? 'Sprawdzanie…' : 'Potwierdź i zapisz'}
			</button>
			<button type="button" class="secondary" disabled={pending} onclick={oncancel}>Anuluj</button>
		</div>
	</form>
</dialog>

<style>
	dialog {
		width: min(26rem, calc(100vw - 2 * var(--space-4)));
		background: var(--elevated);
		color: var(--text);
		border: 1px solid var(--control-border);
		border-radius: var(--radius-panel);
		padding: var(--space-5);
	}
	dialog::backdrop {
		background: rgb(0 0 0 / 0.6);
	}
	h2 {
		margin: 0 0 var(--space-2);
		font-size: 1.125rem;
	}
	p {
		margin: 0 0 var(--space-3);
		color: var(--muted);
	}
	.error {
		color: var(--text);
		border-left: 3px solid var(--danger);
		padding: var(--space-2) var(--space-3);
		background: var(--bg);
		border-radius: var(--radius-control);
	}
	label {
		display: block;
		font-weight: 600;
		margin-bottom: var(--space-1);
	}
	input {
		width: 100%;
		min-height: 44px;
		padding: var(--space-2) var(--space-3);
		background: var(--bg);
		color: var(--text);
		border: 1px solid var(--control-border);
		border-radius: var(--radius-control);
		font: inherit;
	}
	.actions {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-3);
		margin-top: var(--space-4);
	}
	button {
		font: inherit;
		min-height: 44px;
		padding: var(--space-2) var(--space-4);
		border-radius: var(--radius-control);
		cursor: pointer;
	}
	.primary {
		background: var(--accent);
		color: var(--on-accent);
		border: 1px solid var(--accent);
		font-weight: 700;
	}
	.secondary {
		background: transparent;
		color: var(--text);
		border: 1px solid var(--control-border);
	}
	button:disabled {
		cursor: progress;
		opacity: 0.8;
	}
</style>
