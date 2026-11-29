<script lang="ts">
	// Decides what the user sees from the session state. The server is the authority; this only
	// avoids rendering a shell full of 401 errors. No state here is a security boundary.
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onMount, setContext, type Snippet } from 'svelte';
	import LoginView from './LoginView.svelte';
	import { AUTH_KEY, AuthStore } from './store.svelte';

	let { children }: { children: Snippet } = $props();

	const auth = new AuthStore();
	setContext(AUTH_KEY, auth);

	// A temporary password (set by an administrator) must be replaced first: the server refuses
	// everything else, so the only useful page is the account page.
	$effect(() => {
		if (auth.state === 'signed_in' && auth.mustChangePassword && page.url.pathname !== '/account') {
			void goto('/account', { replaceState: true });
		}
	});

	onMount(() => {
		const prev = document.documentElement.lang;
		document.documentElement.lang = 'pl';
		void auth.bootstrap();
		return () => {
			document.documentElement.lang = prev;
		};
	});
</script>

{#if auth.state === 'signed_in' || auth.state === 'auth_not_configured'}
	{@render children()}
{:else if auth.state === 'signed_out'}
	<LoginView />
{:else}
	<div class="wrap">
		<main id="main-content" class="panel">
			<p class="brand">SakuraOps</p>
			{#if auth.state === 'loading'}
				<h1 class="visually-hidden">Sprawdzanie sesji</h1>
				<p role="status" data-testid="session-loading">Sprawdzanie sesji…</p>
			{:else}
				<h1>Nie można sprawdzić sesji</h1>
				<div role="alert" data-testid="session-error">
					<p>
						Hub nie odpowiedział poprawnie albo uwierzytelnianie jest chwilowo niedostępne. Nie
						zakładamy, że jesteś zalogowany.
					</p>
					{#if auth.errorRequestId}
						<p class="detail">Identyfikator żądania: {auth.errorRequestId}</p>
					{/if}
				</div>
				<button type="button" class="primary" onclick={() => auth.bootstrap()}>
					Spróbuj ponownie
				</button>
			{/if}
		</main>
	</div>
{/if}

<style>
	.wrap {
		min-height: 100dvh;
		display: grid;
		place-items: start center;
		padding: var(--space-6) var(--space-4);
	}
	.panel {
		width: 100%;
		max-width: 28rem;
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
	.visually-hidden {
		position: absolute;
		width: 1px;
		height: 1px;
		overflow: hidden;
		clip-path: inset(50%);
		white-space: nowrap;
	}
	.detail {
		color: var(--muted);
		font-size: 0.875rem;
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
</style>
