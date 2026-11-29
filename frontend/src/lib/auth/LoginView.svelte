<script lang="ts">
	import { getContext, onMount, tick } from 'svelte';
	import { loginMessage, MSG_MISSING } from './messages';
	import { AUTH_KEY, type AuthStore } from './store.svelte';

	const auth = getContext<AuthStore>(AUTH_KEY);

	let username = $state('');
	let password = $state('');
	let pending = $state(false);
	let error = $state<string | null>(null);
	let requestId = $state<string | null>(null);
	let usernameEl: HTMLInputElement;
	let passwordEl: HTMLInputElement;
	let errorEl = $state<HTMLElement>();

	// Shown after a 401 elsewhere or after logout; the form itself is the same.
	const info = $derived(
		auth.signedOutReason === 'expired'
			? 'Sesja wygasła lub została zakończona. Zaloguj się ponownie.'
			: auth.signedOutReason === 'logout'
				? 'Wylogowano.'
				: null
	);

	onMount(() => usernameEl.focus());

	async function fail(message: string, id: string | null, focusField?: HTMLInputElement) {
		error = message;
		requestId = id;
		password = '';
		await tick();
		// Focus moves to the summary so a screen reader announces the reason; after a
		// missing-field error the field to fix is named in the summary and focused next.
		if (focusField) focusField.focus();
		else errorEl?.focus();
	}

	async function submit(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		if (pending) return;
		error = null;
		requestId = null;
		if (username === '' || password === '') {
			await fail(MSG_MISSING, null, username === '' ? usernameEl : passwordEl);
			return;
		}
		pending = true;
		try {
			const r = await auth.login(username, password);
			if (r === null || r.kind === 'ok') return; // success: this view is replaced by the shell
			await fail(loginMessage(r), r.requestId ?? null);
		} finally {
			pending = false;
		}
	}
</script>

<svelte:head>
	<title>Logowanie — SakuraOps</title>
</svelte:head>

<div class="wrap">
	<main id="main-content" class="panel">
		<p class="brand">SakuraOps</p>
		<h1>Logowanie</h1>
		{#if info && !error}
			<p class="info" role="status">{info}</p>
		{/if}
		{#if error}
			<div class="error" role="alert" tabindex="-1" bind:this={errorEl} data-testid="login-error">
				<p>{error}</p>
				{#if requestId}<p class="detail">Identyfikator żądania: {requestId}</p>{/if}
			</div>
		{/if}
		<form method="post" novalidate onsubmit={submit} aria-busy={pending}>
			<label for="login-username">Nazwa użytkownika</label>
			<input
				id="login-username"
				name="username"
				type="text"
				autocomplete="username"
				autocapitalize="none"
				autocorrect="off"
				spellcheck="false"
				maxlength="64"
				bind:value={username}
				bind:this={usernameEl}
			/>
			<label for="login-password">Hasło</label>
			<input
				id="login-password"
				name="password"
				type="password"
				autocomplete="current-password"
				bind:value={password}
				bind:this={passwordEl}
			/>
			<button type="submit" class="primary" disabled={pending}>
				{pending ? 'Logowanie…' : 'Zaloguj'}
			</button>
		</form>
	</main>
</div>

<style>
	.wrap {
		min-height: 100dvh;
		display: grid;
		place-items: start center;
		padding: var(--space-6) var(--space-4);
	}
	.panel {
		width: 100%;
		max-width: 24rem;
		background: var(--panel);
		border-radius: var(--radius-panel);
		padding: var(--space-5);
	}
	main:focus {
		outline: none;
	}
	.brand {
		margin: 0 0 var(--space-2);
		font-size: 1.25rem;
		font-weight: 700;
		color: var(--accent);
	}
	h1 {
		font-size: 1.375rem;
		margin: 0 0 var(--space-4);
	}
	form {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
	}
	label {
		font-weight: 600;
		margin-top: var(--space-2);
	}
	input {
		min-height: 44px;
		padding: var(--space-2) var(--space-3);
		background: var(--bg);
		color: var(--text);
		border: 1px solid var(--control-border);
		border-radius: var(--radius-control);
		font: inherit;
	}
	.primary {
		margin-top: var(--space-4);
		min-height: 44px;
		padding: var(--space-2) var(--space-4);
		background: var(--accent);
		color: var(--on-accent);
		border: 1px solid var(--accent);
		border-radius: var(--radius-control);
		font: inherit;
		font-weight: 700;
		cursor: pointer;
	}
	.primary:disabled {
		cursor: progress;
		opacity: 0.8;
	}
	.error,
	.info {
		margin: 0 0 var(--space-4);
		padding: var(--space-3);
		border-radius: var(--radius-control);
		background: var(--bg);
	}
	.error {
		border-left: 3px solid var(--danger);
	}
	.info {
		border-left: 3px solid var(--success);
	}
	.error p,
	.info {
		margin-block: 0;
	}
	.detail {
		margin-top: var(--space-2);
		color: var(--muted);
		font-size: 0.875rem;
	}
</style>
