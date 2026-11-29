<script lang="ts">
	// A modal dialog on the native <dialog> element: showModal() makes the page behind inert, traps
	// Tab inside and sends Escape as a `cancel` event. The parent owns the state (it renders this
	// component only while the dialog is open) so Escape and buttons go through one close path.
	// Focus returns to the control that opened it, or to <main> when that control is gone.
	import { onMount, tick, type Snippet } from 'svelte';

	let {
		title,
		onclose,
		children,
		wide = false
	}: { title: string; onclose: () => void; children: Snippet; wide?: boolean } = $props();

	const titleId = `dlg-${Math.random().toString(36).slice(2, 10)}`;
	let el: HTMLDialogElement;

	onMount(() => {
		const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
		el.showModal();
		return () => {
			if (el.open) el.close();
			void tick().then(() => {
				if (opener && opener.isConnected) opener.focus();
				else document.getElementById('main-content')?.focus();
			});
		};
	});

	const FOCUSABLE =
		'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

	// showModal() keeps the page behind inert, but lets Tab leave to the browser's own controls.
	// Wrapping at both ends keeps keyboard focus inside the dialog until it is closed.
	function trap(e: KeyboardEvent): void {
		if (e.key !== 'Tab' || e.defaultPrevented) return;
		const items = [...el.querySelectorAll<HTMLElement>(FOCUSABLE)].filter(
			(n) => n.offsetParent !== null || n === document.activeElement
		);
		const first = items[0];
		const last = items[items.length - 1];
		if (!first || !last) {
			e.preventDefault();
			return;
		}
		const active = document.activeElement;
		if (e.shiftKey && (active === first || !el.contains(active))) {
			e.preventDefault();
			last.focus();
		} else if (!e.shiftKey && (active === last || !el.contains(active))) {
			e.preventDefault();
			first.focus();
		}
	}

	function cancel(e: Event): void {
		e.preventDefault(); // the parent decides; closing is its state change
		onclose();
	}
</script>

<dialog
	bind:this={el}
	class="acc-dialog"
	class:acc-wide={wide}
	aria-labelledby={titleId}
	oncancel={cancel}
	onkeydown={trap}
>
	<h2 id={titleId}>{title}</h2>
	{@render children()}
</dialog>
