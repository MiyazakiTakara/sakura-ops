<script lang="ts">
	import { onMount, tick, type Snippet } from 'svelte';
	import { MIN_H, MIN_W, type Geometry } from './windowState';

	interface Props {
		title: string;
		onclose: () => void;
		children: Snippet;
		/** Initial geometry; the shell passes the persisted one or a default clear of the navigation. */
		initial?: Partial<Geometry>;
		/** Called after every completed move, resize, minimize or maximize (not on every pointer move). */
		onchange?: (g: Geometry) => void;
		/**
		 * Escape moves focus to the title bar (the skr tab). A tab that forwards Escape to a program
		 * (the later SSH tab, issue #35) sets this to false; Ctrl+] always leaves the terminal.
		 */
		escapeLeaves?: boolean;
	}

	let { title, onclose, children, initial = {}, onchange, escapeLeaves = true }: Props = $props();

	const STEP = 16;
	// DESIGN.md: below 768 px (phone, or a 200% zoom of a laptop) the terminal uses the whole
	// available area; moving and resizing are then neither possible nor needed.
	const COMPACT_QUERY = '(max-width: 767.98px)';

	// svelte-ignore state_referenced_locally
	let x = $state(initial.x ?? 32);
	// svelte-ignore state_referenced_locally
	let y = $state(initial.y ?? 96);
	// svelte-ignore state_referenced_locally
	let w = $state(initial.w ?? 640);
	// svelte-ignore state_referenced_locally
	let h = $state(initial.h ?? 480);
	// svelte-ignore state_referenced_locally
	let minimized = $state(initial.minimized ?? false);
	// svelte-ignore state_referenced_locally
	let maximized = $state(initial.maximized ?? false);
	let compact = $state(false);
	let root: HTMLElement;

	function emit(): void {
		onchange?.({ x, y, w, h, minimized, maximized });
	}

	function boxHeight(): number {
		return minimized && root ? root.offsetHeight : h;
	}

	// Keeps the whole window inside the viewport (docs/09-terminal.md).
	function clampPosition(): void {
		w = Math.min(w, window.innerWidth);
		h = Math.min(h, window.innerHeight);
		x = Math.max(0, Math.min(x, window.innerWidth - w));
		y = Math.max(0, Math.min(y, window.innerHeight - boxHeight()));
	}

	let titlebar: HTMLElement;

	// xterm consumes Tab for completion, so Tab cannot leave the terminal. Ctrl+] (the telnet/SSH
	// escape character) is the documented exit chord of every terminal tab; Escape does the same in
	// the skr tab only (escapeLeaves). Focus moves to the title bar, from where Tab and Shift+Tab
	// continue (WCAG 2.1.2). Neither closes or minimizes the window.
	function escapeKey(e: KeyboardEvent): void {
		const chord = e.ctrlKey && !e.altKey && !e.metaKey && e.key === ']';
		const exit = chord || (escapeLeaves && e.key === 'Escape');
		if (exit && e.target !== titlebar) {
			e.preventDefault();
			titlebar.focus();
		}
	}

	/** Brings a minimized window back and keeps it inside the viewport (called by the shell). */
	export async function reveal(): Promise<void> {
		if (minimized) await toggleMinimized();
	}

	async function toggleMinimized(): Promise<void> {
		minimized = !minimized;
		await tick();
		clampPosition();
		emit();
	}

	function toggleMaximized(): void {
		maximized = !maximized;
		if (!maximized) clampPosition();
		emit();
	}

	function setSize(nw: number, nh: number): void {
		w = Math.max(Math.min(MIN_W, window.innerWidth - x), Math.min(nw, window.innerWidth - x));
		h = Math.max(Math.min(MIN_H, window.innerHeight - y), Math.min(nh, window.innerHeight - y));
	}

	onMount(() => {
		const mq = window.matchMedia(COMPACT_QUERY);
		const sync = (): void => {
			compact = mq.matches;
		};
		sync();
		clampPosition();
		mq.addEventListener('change', sync);
		return () => mq.removeEventListener('change', sync);
	});

	let drag: { px: number; py: number; ox: number; oy: number } | null = null;

	function dragStart(e: PointerEvent): void {
		if (compact || maximized) return;
		if ((e.target as HTMLElement).closest('button')) return;
		drag = { px: e.clientX, py: e.clientY, ox: x, oy: y };
		(e.currentTarget as HTMLElement).setPointerCapture(e.pointerId);
	}
	function dragMove(e: PointerEvent): void {
		if (!drag) return;
		x = drag.ox + e.clientX - drag.px;
		y = drag.oy + e.clientY - drag.py;
		clampPosition();
	}
	function dragEnd(): void {
		if (drag) emit();
		drag = null;
	}

	let resize: { px: number; py: number; ow: number; oh: number } | null = null;

	function resizeStart(e: PointerEvent): void {
		if (compact) return;
		resize = { px: e.clientX, py: e.clientY, ow: w, oh: h };
		(e.currentTarget as HTMLElement).setPointerCapture(e.pointerId);
	}
	function resizeMove(e: PointerEvent): void {
		if (!resize) return;
		setSize(resize.ow + e.clientX - resize.px, resize.oh + e.clientY - resize.py);
	}
	function resizeEnd(): void {
		if (resize) emit();
		resize = null;
	}

	function arrowDelta(e: KeyboardEvent): [number, number] | null {
		switch (e.key) {
			case 'ArrowLeft':
				return [-STEP, 0];
			case 'ArrowRight':
				return [STEP, 0];
			case 'ArrowUp':
				return [0, -STEP];
			case 'ArrowDown':
				return [0, STEP];
			default:
				return null;
		}
	}

	function moveKey(e: KeyboardEvent): void {
		const d = arrowDelta(e);
		if (!d) return;
		e.preventDefault();
		if (compact || maximized) return;
		x += d[0];
		y += d[1];
		clampPosition();
		emit();
	}

	function resizeKey(e: KeyboardEvent): void {
		const d = arrowDelta(e);
		if (!d) return;
		e.preventDefault();
		setSize(w + d[0], h + d[1]);
		emit();
	}

	// Maximized and compact windows fill the viewport; the stored size stays for "restore".
	const full = $derived(compact || maximized);
</script>

<svelte:window onresize={clampPosition} />

<section
	class="window"
	class:minimized
	class:compact={full}
	bind:this={root}
	lang="pl"
	onkeydowncapture={escapeKey}
	style:left={full ? '0' : `${x}px`}
	style:top={full ? '0' : `${y}px`}
	style:width={full ? '100vw' : `${w}px`}
	style:height={minimized ? 'auto' : full ? '100dvh' : `${h}px`}
	aria-label={title}
>
	<div
		role="toolbar"
		bind:this={titlebar}
		class="titlebar"
		tabindex="0"
		aria-label="{title}: pasek tytułu okna. Strzałki przesuwają okno. Ctrl+] wraca tu z terminala."
		onpointerdown={dragStart}
		onpointermove={dragMove}
		onpointerup={dragEnd}
		onpointercancel={dragEnd}
		onkeydown={moveKey}
	>
		<h2>{title}</h2>
		<button type="button" onclick={toggleMinimized} aria-pressed={minimized}>
			{minimized ? 'Rozwiń' : 'Minimalizuj'}
		</button>
		{#if !compact}
			<button type="button" onclick={toggleMaximized} aria-pressed={maximized}>
				{maximized ? 'Przywróć rozmiar' : 'Maksymalizuj'}
			</button>
		{/if}
		<button type="button" onclick={onclose}>Zamknij</button>
	</div>
	<div class="body" hidden={minimized}>
		{@render children()}
	</div>
	{#if !minimized && !full}
		<div
			class="handle"
			role="slider"
			tabindex="0"
			aria-label="Zmień rozmiar okna. Strzałki zmieniają rozmiar."
			aria-orientation="horizontal"
			aria-valuemin={MIN_W}
			aria-valuenow={w}
			aria-valuetext="{w} na {h} pikseli"
			onpointerdown={resizeStart}
			onpointermove={resizeMove}
			onpointerup={resizeEnd}
			onpointercancel={resizeEnd}
			onkeydown={resizeKey}
		></div>
	{/if}
</section>

<style>
	.window {
		position: fixed;
		display: flex;
		flex-direction: column;
		background: var(--terminal);
		border: 1px solid var(--control-border);
		border-radius: var(--radius-panel);
		box-shadow: 0 8px 32px rgb(0 0 0 / 50%);
		overflow: hidden;
		max-width: 100vw;
	}
	.window.compact {
		border-radius: 0;
		border-width: 0;
	}
	.titlebar {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-2) var(--space-3);
		background: var(--elevated);
		cursor: grab;
		touch-action: none;
		user-select: none;
	}
	.titlebar h2 {
		flex: 1;
		margin: 0;
		font-size: 1rem;
		font-weight: 600;
	}
	button {
		font: inherit;
		color: var(--text);
		background: var(--panel);
		border: 1px solid var(--control-border);
		border-radius: var(--radius-control);
		padding: var(--space-1) var(--space-3);
		cursor: pointer;
	}
	.body {
		flex: 1;
		min-height: 0;
		display: flex;
	}
	.body[hidden] {
		display: none;
	}
	.handle {
		position: absolute;
		right: 0;
		bottom: 0;
		width: 20px;
		height: 20px;
		cursor: nwse-resize;
		touch-action: none;
		background: linear-gradient(135deg, transparent 50%, var(--control-border) 50%);
	}
	/* Touch: WCAG 2.5.8 and the 44 px touch target of DESIGN.md. The resize corner and the title
	   bar buttons are too small for a finger on a tablet; fine pointers keep the compact look. */
	@media (pointer: coarse) {
		button {
			min-height: 44px;
			min-width: 44px;
		}
		.handle {
			width: 44px;
			height: 44px;
		}
	}
</style>
