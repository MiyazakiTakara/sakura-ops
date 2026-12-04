<script lang="ts">
	// The agent of a host as the hub knows it: the identity (active or the history of retired ones), its connection and its certificates,
	// with the two administrator actions (de-enrol the agent, revoke one certificate). Everything shown is read from the hub (GET /hosts/{id}/agent);
	// nothing is measured by the browser. The server decides who may see it and who may revoke: the buttons are a hint from the session's
	// permissions, a refusal (403, reauth, 409) is shown as the server's answer. A certificate is never shown as bytes, only its serial and dates.
	import { onMount } from 'svelte';
	import { formatDate } from '../account/format';
	import type { Reauth } from '../account/reauth.svelte';
	import {
		getHostAgent,
		type AgentCertificate,
		type AgentIdentity,
		type HostAgent
	} from '../api/agents';
	import { ResourceStore } from '../api/resourceStore.svelte';
	import type { AuthStore } from '../auth/store.svelte';
	import ResourceNotice from '../shell/ResourceNotice.svelte';
	import StaleBanner from '../shell/StaleBanner.svelte';
	import AgentRevokeDialog from './AgentRevokeDialog.svelte';
	import { toCallResult } from './adapt';

	let {
		auth,
		reauth,
		hostId,
		alias,
		canManage,
		hostState,
		onstatus
	}: {
		auth: AuthStore;
		reauth: Reauth;
		hostId: string;
		alias: string;
		canManage: boolean;
		/** The host's lifecycle state: the wizard link is offered only where the wizard can proceed. */
		hostState: string;
		/** A write succeeded: the page announces it. */
		onstatus: (message: string) => void;
	} = $props();

	// svelte-ignore state_referenced_locally
	const store = new ResourceStore<HostAgent>(async () =>
		toCallResult(await getHostAgent(auth, hostId))
	);
	const s = $derived(store.state);
	const data = $derived(s.kind === 'ok' || s.kind === 'stale' ? s.data : null);
	const active = $derived<AgentIdentity | null>(
		data?.identities.find((i) => i.state === 'active') ?? null
	);
	const history = $derived(data?.identities.filter((i) => i.state === 'revoked') ?? []);

	type Modal = null | { kind: 'agent' } | { kind: 'cert'; serial: string };
	let modal = $state<Modal>(null);

	onMount(() => void store.refresh());

	const CONNECTION: Record<string, string> = {
		online: 'połączony',
		offline: 'niepołączony',
		frozen: 'wstrzymany (podwójny strumień, wymaga przeglądu)'
	};

	function certState(c: AgentCertificate, now: number): string {
		if (c.revokedAt) return 'unieważniony';
		return Date.parse(c.notAfter) <= now ? 'wygasły' : 'ważny';
	}

	async function done(message: string): Promise<void> {
		modal = null;
		onstatus(message);
		await store.refresh();
	}
</script>

<section class="hs-card" aria-labelledby="ha-h" data-testid="host-agent">
	<div class="hs-head">
		<h2 id="ha-h">Agent</h2>
		{#if active}
			<span class="acc-badge" data-testid="agent-connection">
				{active.connection
					? (CONNECTION[active.connection.status] ?? active.connection.status)
					: 'jeszcze się nie połączył'}
			</span>
		{/if}
	</div>

	{#if s.kind === 'stale'}
		<StaleBanner at={s.at} busy={store.refreshing} onretry={() => store.refresh()} />
	{/if}

	{#if data === null}
		<ResourceNotice
			state={s}
			what="agenta serwera"
			busy={store.refreshing}
			onretry={() => store.refresh()}
		/>
	{:else if active === null}
		<p class="acc-lead">
			Agent: niezarejestrowany
			{#if history.length > 0}
				<span class="hs-none">Poprzednia tożsamość agenta została wyrejestrowana (poniżej).</span>
			{:else}
				<span class="hs-none">Ten serwer nie ma jeszcze zarejestrowanego agenta.</span>
			{/if}
			{#if canManage && (hostState === 'pending' || (hostState === 'active' && history.length > 0))}
				<a href="/servers/add?host={encodeURIComponent(hostId)}" data-testid="resume-wizard">
					{hostState === 'pending'
						? 'Kontynuuj dodawanie (kreator)'
						: 'Zarejestruj agenta ponownie (kreator)'}
				</a>
			{/if}
		</p>
	{:else}
		<dl class="hs-dl">
			<dt>Tożsamość</dt>
			<dd><code>{active.agentId}</code></dd>
			<dt>Utworzona</dt>
			<dd>{formatDate(active.createdAt)}</dd>
			{#if active.connection?.lastHeartbeatAt}
				<dt>Ostatni kontakt</dt>
				<dd>{formatDate(active.connection.lastHeartbeatAt)}</dd>
			{/if}
		</dl>
		<table class="hs-table" aria-label="Certyfikaty agenta">
			<thead>
				<tr>
					<th scope="col">Numer seryjny</th>
					<th scope="col">Ważny do</th>
					<th scope="col">Stan</th>
					{#if canManage}<th scope="col">Akcje</th>{/if}
				</tr>
			</thead>
			<tbody>
				{#each active.certificates as c (c.issuerKeyId + c.serial)}
					{@const st = certState(c, Date.now())}
					<tr data-testid="agent-cert" data-state={st}>
						<td><code>{c.serial}</code></td>
						<td>{formatDate(c.notAfter)}</td>
						<td>{st}{c.revokedReason ? ` (${c.revokedReason})` : ''}</td>
						{#if canManage}
							<td>
								{#if st === 'ważny'}
									<button
										type="button"
										class="acc-btn acc-btn-sm acc-btn-danger"
										onclick={() => (modal = { kind: 'cert', serial: c.serial })}
									>
										Unieważnij
									</button>
								{/if}
							</td>
						{/if}
					</tr>
				{/each}
			</tbody>
		</table>
		<p class="hs-none">
			Agent odnawia certyfikat sam, przez swoje istniejące połączenie, przed jego wygaśnięciem.
			Odnowienie ma ten sam klucz.
		</p>
		{#if canManage}
			<div class="acc-actions">
				<button
					type="button"
					class="acc-btn acc-btn-danger"
					onclick={() => (modal = { kind: 'agent' })}
				>
					Wyrejestruj agenta
				</button>
			</div>
		{/if}
	{/if}

	{#if history.length > 0}
		<h3>Wyrejestrowane tożsamości</h3>
		<ul aria-label="Wyrejestrowane tożsamości agenta">
			{#each history as i (i.agentId)}
				<li data-testid="agent-history">
					<code>{i.agentId}</code>: unieważniona {i.revokedAt ? formatDate(i.revokedAt) : ''}
					{i.revokedReason ? `(${i.revokedReason})` : ''}
				</li>
			{/each}
		</ul>
	{/if}

	{#if modal && active}
		<AgentRevokeDialog
			{auth}
			{reauth}
			{alias}
			agentId={active.agentId}
			serial={modal.kind === 'cert' ? modal.serial : undefined}
			ondone={done}
			oncancel={() => (modal = null)}
		/>
	{/if}
</section>
