<script lang="ts">
	// Mounts the floating skr window. The window chrome is small and static; xterm.js (the pane)
	// is fetched only when the window is first opened, so the main route bundle stays free of it.
	// Open state, position and size are kept per user in localStorage (windowState.ts).
	import { onMount, tick } from 'svelte';
	import type TerminalPaneType from './TerminalPane.svelte';
	import type { SkrHost } from './context';
	import FloatingWindow from './FloatingWindow.svelte';
	import {
		clampState,
		loadWindowState,
		saveWindowState,
		type Geometry,
		type WindowState
	} from './windowState';

	interface Props {
		host: SkrHost;
		/** Called after the window was closed, so the opener can take focus back. */
		onclosed?: () => void;
	}
	let { host, onclosed }: Props = $props();

	let open = $state(false);
	let win = $state<FloatingWindow>();
	let pane = $state<TerminalPaneType>();
	let Pane = $state<typeof TerminalPaneType | null>(null);
	let loadFailed = $state(false);
	let geometry = $state<Partial<Geometry>>({});
	let last: Geometry | null = null;

	function defaults(): Partial<Geometry> {
		// Open at the right, and below the horizontal capsule on narrower screens, so the window
		// does not cover the navigation it was summoned from.
		return {
			x: Math.max(0, window.innerWidth - 640 - 32),
			y: window.innerWidth >= 1200 ? 96 : 200
		};
	}

	function persist(g: Geometry | null, isOpen: boolean): void {
		const base = g ?? last;
		if (!base) return;
		saveWindowState(host.username, { ...base, open: isOpen });
	}

	async function loadPane(): Promise<void> {
		if (Pane) return;
		loadFailed = false;
		try {
			Pane = (await import('./TerminalPane.svelte')).default;
		} catch {
			loadFailed = true; // chunk unreachable (offline, deploy in between): say so, allow retry
		}
	}

	function start(saved: WindowState | null): void {
		geometry = saved ? clampState(saved, window.innerWidth, window.innerHeight) : defaults();
		if (saved) last = { ...saved };
		open = true;
		void loadPane();
	}

	/** Opens the window (or reveals a minimized one) and focuses the terminal input. */
	export async function openTerminal(opts: { focus?: boolean } = {}): Promise<void> {
		if (!open) {
			start(loadWindowState(host.username));
			const g: Geometry =
				last ??
				({
					...defaults(),
					w: 640,
					h: 480,
					minimized: false,
					maximized: false
				} as Geometry);
			persist(g, true);
		} else {
			await win?.reveal();
		}
		await loadPane(); // the terminal chunk may still be on its way
		await tick();
		if (opts.focus !== false) pane?.focus();
	}

	/** Puts the keyboard focus back into the terminal (e.g. after a command navigated the page). */
	export async function focusTerminal(): Promise<void> {
		await tick();
		pane?.focus();
	}

	function close(): void {
		persist(null, false);
		open = false;
		onclosed?.();
	}

	function changed(g: Geometry): void {
		last = g;
		persist(g, true);
	}

	onMount(() => {
		// A window left open on the previous page load comes back, without taking focus.
		const saved = loadWindowState(host.username);
		if (saved?.open) start(saved);
	});
</script>

{#if open}
	<div class="terminal-host">
		<FloatingWindow
			bind:this={win}
			title="skr"
			initial={geometry}
			onchange={changed}
			onclose={close}
		>
			{#if Pane}
				<Pane bind:this={pane} {host} />
			{:else if loadFailed}
				<div class="note" role="alert">
					<p>Nie udało się wczytać terminala (brak połączenia z serwerem aplikacji).</p>
					<button type="button" onclick={loadPane}>Spróbuj ponownie</button>
				</div>
			{:else}
				<p class="note" role="status">Wczytywanie terminala…</p>
			{/if}
		</FloatingWindow>
	</div>
{/if}

<style>
	.note {
		margin: 0;
		padding: var(--space-3);
		color: var(--muted);
	}
	.note button {
		font: inherit;
		color: var(--text);
		background: var(--panel);
		border: 1px solid var(--control-border);
		border-radius: var(--radius-control);
		padding: var(--space-1) var(--space-3);
		cursor: pointer;
	}
</style>
