<script lang="ts">
	// Environment change. It is a security property, so the dialog names the host and the effect;
	// prod to lab additionally needs an explicit acknowledgement. Needs If-Match and a fresh
	// password confirmation (handled by the reauth flow).
	import { tick } from 'svelte';
	import Dialog from '../account/Dialog.svelte';
	import { failureMessage } from '../account/messages';
	import type { Reauth } from '../account/reauth.svelte';
	import { setHostEnv, type Host, type HostEnv } from '../api/hosts';
	import type { AuthStore } from '../auth/store.svelte';
	import ActionError from './ActionError.svelte';

	let {
		auth,
		reauth,
		host,
		etag,
		onchanged,
		onconflict,
		oncancel
	}: {
		auth: AuthStore;
		reauth: Reauth;
		host: Host;
		etag: string;
		onchanged: (h: Host, etag: string | undefined) => void;
		onconflict: () => void;
		oncancel: () => void;
	} = $props();

	const target: HostEnv = $derived(host.env === 'prod' ? 'lab' : 'prod');
	let ack = $state(false);
	let pending = $state(false);
	let problem = $state<string | null>(null);
	let requestId = $state<string | null>(null);
	let conflict = $state(false);
	let alertEl = $state<HTMLElement>();
	const needsAck = $derived(host.env === 'prod');

	async function submit(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		if (pending || (needsAck && !ack)) return;
		problem = null;
		conflict = false;
		pending = true;
		try {
			const res = await reauth.run(() => setHostEnv(auth, host.id, etag, target));
			if (res.ok) {
				onchanged(res.data, res.etag);
				return;
			}
			if (res.status === 401 || res.code === 'cancelled') return;
			conflict = res.code === 'precondition_failed';
			problem = failureMessage(res, 'host_env');
			requestId = res.requestId ?? null;
			await tick();
			alertEl?.focus();
		} finally {
			pending = false;
		}
	}
</script>

<Dialog title="Zmień środowisko serwera" onclose={() => !pending && oncancel()}>
	<form class="acc-form" method="post" novalidate onsubmit={submit} aria-busy={pending}>
		{#if problem}
			<ActionError
				message={problem}
				{requestId}
				{conflict}
				onrefresh={onconflict}
				bind:el={alertEl}
			/>
		{/if}
		<p>
			Serwer <strong>{host.alias}</strong> ma środowisko <strong>{host.env}</strong>. Zostanie
			zmienione na <strong>{target}</strong>.
		</p>
		<p class="acc-hint">
			Środowisko jest własnością bezpieczeństwa serwera. Zmiana wymaga potwierdzenia hasłem, trafia
			do dziennika audytu i unieważnia plany oraz zgody powiązane z poprzednią rewizją polityki.
		</p>
		{#if needsAck}
			<p class="acc-notice warn" data-testid="env-downgrade-warning">
				Uwaga: zmiana z prod na lab zdejmuje oznaczenie produkcyjne i może poluzować zasady, które
				dotyczą tego serwera.
			</p>
			<label class="acc-check">
				<input type="checkbox" bind:checked={ack} />
				<span>Rozumiem i chcę oznaczyć serwer {host.alias} jako lab</span>
			</label>
		{/if}
		<div class="acc-actions">
			<button type="button" class="acc-btn" disabled={pending} onclick={oncancel}>Anuluj</button>
			<button
				type="submit"
				class="acc-btn acc-btn-primary"
				disabled={pending || (needsAck && !ack)}
			>
				{pending ? 'Zmiana…' : `Zmień środowisko na ${target}`}
			</button>
		</div>
	</form>
</Dialog>
