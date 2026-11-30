<script lang="ts">
	import { afterNavigate, goto } from '$app/navigation';
	import { page } from '$app/state';
	import { getContext, onMount, setContext, tick } from 'svelte';
	import { AUTH_KEY, type AuthStore } from '../auth/store.svelte';
	import { MSG_NOT_CONFIGURED_BANNER } from '../auth/messages';
	import type { SkrHost } from '../skr/context';
	import TerminalHost from '../skr/TerminalHost.svelte';
	import { isActive, NAV_ITEMS } from './nav';
	import { STATUS_KEY, StatusStore } from './statusStore.svelte';

	let { children } = $props();

	const auth = getContext<AuthStore>(AUTH_KEY);
	// The detailed hub status needs a session, so it is asked for only while signed in.
	const status = new StatusStore(undefined, () =>
		auth.state === 'signed_in' ? (path, init) => auth.fetch(path, init) : null
	);
	setContext(STATUS_KEY, status);

	let menuOpen = $state(false);
	let menuButton: HTMLButtonElement;
	let terminalButton: HTMLButtonElement;
	let mainEl: HTMLElement;

	// The terminal lives in the layout, so routing never destroys its session (docs/09-terminal.md).
	let terminal = $state<TerminalHost>();
	// Getters keep the terminal in step with the session; the terminal never holds credentials.
	const skrHost: SkrHost = {
		get mode() {
			return auth.state === 'signed_in'
				? 'signed_in'
				: auth.state === 'auth_not_configured'
					? 'dev'
					: 'signed_out';
		},
		get username() {
			return auth.username;
		},
		get globalPermissions() {
			return auth.globalPermissions;
		},
		fetch: (path, init) => auth.fetch(path, init),
		navigate: async (path) => {
			// A navigation started by a skr command must not move focus to <main> (afterNavigate
			// below): the user is typing in skr, and keys typed right after `go` would be lost.
			skrNavigating = true;
			try {
				await goto(path);
				await terminal?.focusTerminal(); // SvelteKit itself may reset focus to the body
			} finally {
				skrNavigating = false;
			}
		},
		logout: () => auth.logout()
	};

	let skrNavigating = false;

	onMount(() => {
		const prev = document.documentElement.lang;
		document.documentElement.lang = 'pl';
		const stop = status.start();
		return () => {
			stop();
			document.documentElement.lang = prev;
		};
	});

	// After client-side navigation move focus to the content so keyboard and screen-reader users
	// start at the new page. Not on first load, where the browser's own behaviour is right.
	afterNavigate((nav) => {
		menuOpen = false;
		if (nav.type !== 'enter' && !skrNavigating) mainEl?.focus();
	});

	async function openTerminal(): Promise<void> {
		await terminal?.openTerminal();
	}

	async function logout(): Promise<void> {
		// On success the shell is replaced by the login view, which takes focus itself.
		await auth.logout();
	}

	function menuKey(e: KeyboardEvent): void {
		if (e.defaultPrevented) return; // Escape already handled (e.g. leaving the terminal)
		if (e.key === 'Escape' && menuOpen) {
			e.preventDefault();
			menuOpen = false;
			menuButton.focus();
		}
	}
</script>

<svelte:window onkeydown={menuKey} />

<a class="skip" href="#main-content">Przejdź do treści</a>

<div class="shell">
	<header class="topbar">
		<a class="brand" href="/">SakuraOps</a>
		{#if auth.state === 'signed_in'}
			<div class="account" role="group" aria-label="Konto">
				<span class="who" title={auth.username}>
					<span class="who-label">Zalogowano jako</span>
					<strong data-testid="account-username">{auth.username}</strong>
				</span>
				<a
					class="account-link"
					href="/account"
					aria-current={page.url.pathname === '/account' ? 'page' : undefined}
				>
					Konto
				</a>
				{#if auth.hasGlobal('rbac.manage')}
					<a
						class="account-link"
						href="/admin/users"
						aria-current={page.url.pathname === '/admin/users' ? 'page' : undefined}
					>
						Użytkownicy
					</a>
					<a
						class="account-link"
						href="/admin/audit"
						aria-current={page.url.pathname === '/admin/audit' ? 'page' : undefined}
					>
						Audyt
					</a>
				{/if}
				<button type="button" class="logout" disabled={auth.loggingOut} onclick={logout}>
					{auth.loggingOut ? 'Wylogowywanie…' : 'Wyloguj'}
				</button>
			</div>
		{/if}
		<button
			type="button"
			class="menu-button"
			aria-expanded={menuOpen}
			aria-controls="main-nav"
			bind:this={menuButton}
			onclick={() => (menuOpen = !menuOpen)}
		>
			Menu
		</button>
	</header>

	<nav id="main-nav" class="capsule" class:open={menuOpen} aria-label="Główna nawigacja">
		<ul>
			{#each NAV_ITEMS as item (item.href)}
				{@const active = isActive(item.href, page.url.pathname)}
				<li>
					<a href={item.href} aria-current={active ? 'page' : undefined} class:active>
						{item.label}
					</a>
				</li>
			{/each}
		</ul>
		<span class="sep" aria-hidden="true"></span>
		<button type="button" class="terminal-button" bind:this={terminalButton} onclick={openTerminal}>
			Terminal
		</button>
	</nav>

	<main id="main-content" tabindex="-1" bind:this={mainEl}>
		{#if auth.state === 'auth_not_configured'}
			<p class="dev-notice" data-testid="auth-not-configured">
				{MSG_NOT_CONFIGURED_BANNER}. Ten hub działa bez kont użytkowników, więc nie ma ustawień ani
				statusu usług wymagających logowania.
			</p>
		{/if}
		{#if auth.notice}
			<p class="problem" role="alert" data-testid="auth-notice">{auth.notice}</p>
		{/if}
		{@render children()}
	</main>
</div>

<TerminalHost bind:this={terminal} host={skrHost} onclosed={() => terminalButton?.focus()} />

<style>
	.skip {
		position: fixed;
		left: var(--space-2);
		top: var(--space-2);
		z-index: 100;
		padding: var(--space-2) var(--space-4);
		background: var(--accent);
		color: var(--on-accent);
		border-radius: var(--radius-control);
		transform: translateY(-200%);
	}
	.skip:focus {
		transform: none;
	}
	.shell {
		min-height: 100dvh;
		display: grid;
		grid-template-columns: max-content minmax(0, 1fr);
		grid-template-rows: auto 1fr;
		grid-template-areas:
			'top top'
			'nav main';
		gap: var(--space-4) var(--space-5);
		padding: 0 var(--space-5) var(--space-5);
	}
	.topbar {
		grid-area: top;
		display: flex;
		align-items: center;
		justify-content: space-between;
		flex-wrap: wrap;
		gap: 0 var(--space-3);
		min-height: 56px;
		border-bottom: 1px solid var(--line);
		margin: 0 calc(-1 * var(--space-5));
		padding: 0 var(--space-5);
	}
	.brand {
		font-size: 1.25rem;
		font-weight: 700;
		color: var(--accent);
		text-decoration: none;
		min-height: 44px;
		display: inline-flex;
		align-items: center;
	}
	.menu-button {
		display: none;
	}
	.account {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0 var(--space-3);
		min-width: 0;
		margin-left: auto;
	}
	.who {
		display: inline-flex;
		align-items: baseline;
		gap: var(--space-2);
		min-width: 0;
		color: var(--muted);
	}
	.who strong {
		color: var(--text);
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
		max-width: 16ch;
	}
	.account-link {
		min-height: 44px;
		display: inline-flex;
		align-items: center;
		padding: 0 var(--space-2);
		color: var(--text);
	}
	.account-link[aria-current='page'] {
		color: var(--accent);
		font-weight: 700;
	}
	.logout {
		min-height: 44px;
		padding: var(--space-2) var(--space-3);
		border-radius: var(--radius-control);
		background: transparent;
		color: var(--text);
		border: 1px solid var(--control-border);
		font: inherit;
		cursor: pointer;
	}
	.logout:hover:not(:disabled) {
		background: var(--panel);
	}
	.logout:disabled {
		cursor: progress;
		color: var(--muted);
	}
	.dev-notice,
	.problem {
		margin: 0 0 var(--space-4);
		padding: var(--space-3) var(--space-4);
		background: var(--panel);
		border-radius: var(--radius-panel);
		border-left: 3px solid var(--warning);
		max-width: 48rem;
	}
	.problem {
		border-left-color: var(--danger);
	}
	.capsule {
		grid-area: nav;
		align-self: start;
		position: sticky;
		top: var(--space-4);
		width: 180px;
		background: var(--elevated);
		border-radius: 14px;
		padding: var(--space-2);
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}
	ul {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}
	.capsule a,
	.terminal-button,
	.menu-button {
		display: flex;
		align-items: center;
		min-height: 44px;
		padding: var(--space-2) var(--space-3);
		border-radius: var(--radius-control);
		color: var(--text);
		text-decoration: none;
		font: inherit;
		cursor: pointer;
	}
	.capsule a:hover,
	.terminal-button:hover {
		background: var(--panel);
	}
	.capsule a.active {
		color: var(--accent);
		font-weight: 700;
		background: var(--panel);
		box-shadow: inset 3px 0 0 var(--accent);
	}
	.terminal-button,
	.menu-button {
		background: transparent;
		border: 1px solid var(--control-border);
	}
	.menu-button {
		display: none;
	}
	.sep {
		display: block;
		height: 1px;
		background: var(--line);
		margin: var(--space-1) 0;
	}
	main {
		grid-area: main;
		min-width: 0;
	}
	main:focus {
		outline: none;
	}

	/* Tablet: compact horizontal capsule with visible labels. */
	@media (max-width: 1199.98px) {
		.shell {
			grid-template-columns: minmax(0, 1fr);
			grid-template-areas:
				'top'
				'nav'
				'main';
			padding: 0 var(--space-4) var(--space-4);
		}
		.topbar {
			margin: 0 calc(-1 * var(--space-4));
			padding: 0 var(--space-4);
		}
		.capsule {
			position: static;
			width: fit-content;
			max-width: 100%;
			flex-direction: row;
			flex-wrap: wrap;
			align-items: center;
		}
		ul {
			flex-direction: row;
			flex-wrap: wrap;
		}
		.sep {
			width: 1px;
			height: 28px;
			margin: 0 var(--space-1);
		}
	}

	/* Phone: navigation behind a visible Menu button. */
	@media (max-width: 767.98px) {
		.who-label {
			display: none;
		}
		.who strong {
			max-width: 10ch;
		}
		.menu-button {
			display: flex;
		}
		.capsule {
			display: none;
			width: 100%;
			flex-direction: column;
			align-items: stretch;
		}
		.capsule.open {
			display: flex;
		}
		ul {
			flex-direction: column;
		}
		.sep {
			width: auto;
			height: 1px;
			margin: var(--space-1) 0;
		}
	}
</style>
