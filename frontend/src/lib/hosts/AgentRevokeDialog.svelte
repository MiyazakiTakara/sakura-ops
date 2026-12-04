<script lang="ts">
	// De-enrol an agent (revoke its identity and every certificate) or revoke ONE certificate (and the renewals made from it). Both are
	// irreversible and both need a reason from the closed vocabulary and a fresh password confirmation, which the server enforces; this
	// dialog only asks. De-enrolling asks for the host alias, so a slip of the mouse cannot do it. Nothing is shown as done until the server
	// answered 200.
	import { tick } from 'svelte';
	import Dialog from '../account/Dialog.svelte';
	import { failureMessage } from '../account/messages';
	import type { Reauth } from '../account/reauth.svelte';
	import {
		AGENT_REVOKE_REASONS,
		revokeAgent,
		revokeAgentCertificate,
		type AgentRevokeReason
	} from '../api/agents';
	import type { AuthStore } from '../auth/store.svelte';
	import ActionError from './ActionError.svelte';

	let {
		auth,
		reauth,
		alias,
		agentId,
		serial,
		ondone,
		oncancel
	}: {
		auth: AuthStore;
		reauth: Reauth;
		alias: string;
		agentId: string;
		/** Set: revoke this certificate only. Absent: de-enrol the agent. */
		serial?: string;
		ondone: (message: string) => void;
		oncancel: () => void;
	} = $props();

	const REASON_LABEL: Record<AgentRevokeReason, string> = {
		key_compromise: 'Klucz agenta został ujawniony',
		host_compromise: 'Serwer został przejęty',
		decommissioned: 'Wycofanie z użytku',
		replaced: 'Zastąpiony nową instalacją',
		registered_in_error: 'Zarejestrowany omyłkowo',
		other: 'Inny powód'
	};

	let reason = $state<AgentRevokeReason | ''>('');
	let typed = $state('');
	let pending = $state(false);
	let problem = $state<string | null>(null);
	let requestId = $state<string | null>(null);
	let reasonError = $state<string | null>(null);
	let alertEl = $state<HTMLElement>();
	let reasonEl = $state<HTMLSelectElement>();

	const oneCert = $derived(serial !== undefined);
	const typedOk = $derived(oneCert || typed.trim() === alias);

	async function submit(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		if (pending) return;
		problem = null;
		reasonError = null;
		if (reason === '') {
			reasonError = 'Wybierz powód z listy.';
			await tick();
			reasonEl?.focus();
			return;
		}
		if (!typedOk) return;
		pending = true;
		try {
			const r = reason as AgentRevokeReason;
			const res = await reauth.run(() =>
				serial !== undefined
					? revokeAgentCertificate(auth, agentId, serial, r)
					: revokeAgent(auth, agentId, r)
			);
			if (res.ok) {
				ondone(
					oneCert
						? `Unieważniono certyfikaty tego klucza (${res.data.certificatesRevoked}), w tym ${serial}. Tożsamość agenta pozostaje aktywna.`
						: `Agent serwera ${alias} został wyrejestrowany: tożsamość i ${res.data.certificatesRevoked} certyfikatów unieważniono. Ponowna instalacja wymaga nowego zaproszenia i nowego klucza.`
				);
				return;
			}
			if (res.status === 401 || res.code === 'cancelled') return;
			problem = failureMessage(res, 'agent_revoke');
			requestId = res.requestId ?? null;
			await tick();
			alertEl?.focus();
		} finally {
			pending = false;
		}
	}
</script>

<Dialog
	title={oneCert ? 'Unieważnij certyfikat' : 'Wyrejestruj agenta'}
	onclose={() => !pending && oncancel()}
>
	<form class="acc-form" method="post" novalidate onsubmit={submit} aria-busy={pending}>
		{#if problem}<ActionError message={problem} {requestId} bind:el={alertEl} />{/if}
		{#if oneCert}
			<p class="acc-notice warn" data-testid="cert-revoke-warning">
				Unieważnienie obejmuje WSZYSTKIE certyfikaty tego klucza (ten <code>{serial}</code>, jego
				odnowienia i certyfikaty, z których powstał): odnowienie nie zmienia klucza, więc nie da się
				unieważnić jednego i zostawić drugiego. Otwarte połączenia z tymi certyfikatami zostaną
				zamknięte w ciągu kilku sekund. Tożsamość agenta pozostaje aktywna, ale agent bez ważnego
				certyfikatu nie połączy się, dopóki nie zostanie zarejestrowany ponownie. Przy ujawnionym
				kluczu wyrejestruj agenta.
			</p>
		{:else}
			<p class="acc-notice warn" data-testid="agent-revoke-warning">
				Wyrejestrowanie agenta serwera <strong>{alias}</strong> jest nieodwracalne: tożsamość i wszystkie
				jej certyfikaty zostaną unieważnione, połączenie zostanie zamknięte, a otwarte zaproszenie zamknięte.
				Serwer pozostaje na liście. Ponowna instalacja wymaga nowego zaproszenia i nowego klucza; stara
				tożsamość nie wraca. Plik agenta na serwerze nie jest usuwany stąd: usuń go lokalnie (najpierw
				wyrejestruj, potem odinstaluj).
			</p>
		{/if}
		<label for="ar-reason">Powód</label>
		<select
			id="ar-reason"
			class="acc-input"
			aria-invalid={reasonError ? 'true' : undefined}
			aria-describedby={reasonError ? 'ar-reason-err' : undefined}
			bind:value={reason}
			bind:this={reasonEl}
		>
			<option value="">Wybierz powód…</option>
			{#each AGENT_REVOKE_REASONS as r (r)}
				<option value={r}>{REASON_LABEL[r]}</option>
			{/each}
		</select>
		{#if reasonError}<p id="ar-reason-err" class="acc-field-error">{reasonError}</p>{/if}
		{#if !oneCert}
			<label for="ar-typed">Wpisz alias serwera, aby potwierdzić: {alias}</label>
			<input
				id="ar-typed"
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
			<button type="submit" class="acc-btn acc-btn-danger" disabled={pending || !typedOk}>
				{pending ? 'Trwa…' : oneCert ? 'Unieważnij certyfikat' : 'Wyrejestruj agenta'}
			</button>
		</div>
	</form>
</Dialog>
