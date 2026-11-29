<script lang="ts">
	// Suspend, resume and retire. Suspend and retire need a reason from the closed vocabulary.
	// Retire is irreversible: the user types the alias, so a slip of the mouse cannot do it.
	import { tick } from 'svelte';
	import Dialog from '../account/Dialog.svelte';
	import { failureMessage } from '../account/messages';
	import type { Reauth } from '../account/reauth.svelte';
	import {
		HOST_REASONS,
		resumeHost,
		retireHost,
		suspendHost,
		type Host,
		type HostReason
	} from '../api/hosts';
	import type { AuthStore } from '../auth/store.svelte';
	import ActionError from './ActionError.svelte';
	import { REASON_LABEL } from './model';

	let {
		auth,
		reauth,
		host,
		mode,
		onchanged,
		oncancel
	}: {
		auth: AuthStore;
		reauth: Reauth;
		host: Host;
		mode: 'suspend' | 'resume' | 'retire';
		onchanged: (h: Host, etag: string | undefined, message: string) => void;
		oncancel: () => void;
	} = $props();

	let reason = $state<HostReason | ''>('');
	let typed = $state('');
	let pending = $state(false);
	let problem = $state<string | null>(null);
	let requestId = $state<string | null>(null);
	let reasonError = $state<string | null>(null);
	let alertEl = $state<HTMLElement>();
	let reasonEl = $state<HTMLSelectElement>();

	const TITLE = { suspend: 'Wstrzymaj serwer', resume: 'Wznów serwer', retire: 'Wycofaj serwer' };
	const DONE = {
		suspend: (a: string) => `Serwer ${a} został wstrzymany.`,
		resume: (a: string) => `Serwer ${a} został wznowiony.`,
		retire: (a: string) => `Serwer ${a} został wycofany. Tej zmiany nie można cofnąć.`
	};
	const typedOk = $derived(mode !== 'retire' || typed.trim() === host.alias);

	async function submit(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		if (pending) return;
		problem = null;
		reasonError = null;
		if (mode !== 'resume' && reason === '') {
			reasonError = 'Wybierz powód z listy.';
			await tick();
			reasonEl?.focus();
			return;
		}
		if (!typedOk) return;
		pending = true;
		try {
			const r = reason as HostReason;
			const res = await reauth.run(() =>
				mode === 'suspend'
					? suspendHost(auth, host.id, r)
					: mode === 'retire'
						? retireHost(auth, host.id, r)
						: resumeHost(auth, host.id)
			);
			if (res.ok) {
				onchanged(res.data, res.etag, DONE[mode](host.alias));
				return;
			}
			if (res.status === 401 || res.code === 'cancelled') return;
			problem = failureMessage(res, 'host_lifecycle');
			requestId = res.requestId ?? null;
			await tick();
			alertEl?.focus();
		} finally {
			pending = false;
		}
	}
</script>

<Dialog title={TITLE[mode]} onclose={() => !pending && oncancel()}>
	<form class="acc-form" method="post" novalidate onsubmit={submit} aria-busy={pending}>
		{#if problem}<ActionError message={problem} {requestId} bind:el={alertEl} />{/if}
		{#if mode === 'suspend'}
			<p>
				Serwer <strong>{host.alias}</strong> zostanie wstrzymany. Wznowienie przywraca stan sprzed wstrzymania.
				Zmiana unieważnia plany i zgody powiązane z poprzednią rewizją polityki.
			</p>
		{:else if mode === 'resume'}
			<p>
				Serwer <strong>{host.alias}</strong> wróci do stanu sprzed wstrzymania
				{host.stateReason ? `(powód wstrzymania: ${REASON_LABEL[host.stateReason]})` : ''}.
			</p>
		{:else}
			<p class="acc-notice warn" data-testid="retire-warning">
				Wycofanie serwera <strong>{host.alias}</strong> jest nieodwracalne: nie będzie można go wznowić,
				zmienić, przypisać do grupy ani zarejestrować ponownie, a alias pozostanie zajęty na stałe.
			</p>
		{/if}
		{#if mode !== 'resume'}
			<label for="lc-reason">Powód</label>
			<select
				id="lc-reason"
				class="acc-input"
				aria-invalid={reasonError ? 'true' : undefined}
				aria-describedby={reasonError ? 'lc-reason-err' : undefined}
				bind:value={reason}
				bind:this={reasonEl}
			>
				<option value="">Wybierz powód…</option>
				{#each HOST_REASONS as r (r)}
					<option value={r}>{REASON_LABEL[r]}</option>
				{/each}
			</select>
			{#if reasonError}<p id="lc-reason-err" class="acc-field-error">{reasonError}</p>{/if}
		{/if}
		{#if mode === 'retire'}
			<label for="lc-typed">Wpisz alias serwera, aby potwierdzić: {host.alias}</label>
			<input
				id="lc-typed"
				class="acc-input"
				type="text"
				autocomplete="off"
				autocapitalize="none"
				spellcheck="false"
				bind:value={typed}
			/>
		{/if}
		<div class="acc-actions">
			<button type="button" class="acc-btn" disabled={pending} onclick={oncancel}>Anuluj</button>
			<button
				type="submit"
				class="acc-btn {mode === 'retire' ? 'acc-btn-danger' : 'acc-btn-primary'}"
				disabled={pending || !typedOk}
			>
				{pending ? 'Trwa…' : mode === 'retire' ? `Wycofaj serwer ${host.alias}` : TITLE[mode]}
			</button>
		</div>
	</form>
</Dialog>
