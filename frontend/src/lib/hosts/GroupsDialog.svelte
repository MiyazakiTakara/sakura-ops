<script lang="ts">
	// Group membership of one host (rbac.manage, fresh password confirmation). Membership decides
	// who can see and act on the host, so each change is a separate explicit action and the list
	// shows what the server answered after it. Only groups the server returns are offered.
	import { onMount, tick, untrack } from 'svelte';
	import Dialog from '../account/Dialog.svelte';
	import { failureMessage } from '../account/messages';
	import type { Reauth } from '../account/reauth.svelte';
	import { listGroups, type Group } from '../api/admin';
	import { addHostToGroup, removeHostFromGroup, type Host } from '../api/hosts';
	import type { AuthStore } from '../auth/store.svelte';
	import ActionError from './ActionError.svelte';
	import { NO_GROUPS } from './model';

	let {
		auth,
		reauth,
		host,
		onchanged,
		onclose
	}: {
		auth: AuthStore;
		reauth: Reauth;
		host: Host;
		onchanged: (h: Host, etag: string | undefined) => void;
		onclose: () => void;
	} = $props();

	let current = $state<Host>(untrack(() => host));
	let groups = $state<Group[] | null>(null);
	let loadError = $state<string | null>(null);
	let choice = $state('');
	let pending = $state(false);
	let status = $state<string | null>(null);
	let problem = $state<string | null>(null);
	let requestId = $state<string | null>(null);
	let alertEl = $state<HTMLElement>();

	const candidates = $derived(
		(groups ?? []).filter((g) => !current.groups.some((m) => m.id === g.id))
	);

	onMount(async () => {
		const res = await listGroups(auth);
		if (res.ok) groups = res.data;
		else if (res.status !== 401) loadError = failureMessage(res, 'groups');
	});

	async function apply(what: 'add' | 'remove', groupId: string, name: string): Promise<void> {
		if (pending) return;
		pending = true;
		problem = null;
		status = null;
		try {
			const res = await reauth.run(() =>
				what === 'add'
					? addHostToGroup(auth, host.id, groupId)
					: removeHostFromGroup(auth, host.id, groupId)
			);
			if (res.ok) {
				current = res.data;
				choice = '';
				onchanged(res.data, res.etag);
				status =
					what === 'add'
						? `Dodano serwer ${host.alias} do grupy ${name}.`
						: `Usunięto serwer ${host.alias} z grupy ${name}.`;
				return;
			}
			if (res.status === 401 || res.code === 'cancelled') return;
			problem = failureMessage(res, 'host_group');
			requestId = res.requestId ?? null;
			await tick();
			alertEl?.focus();
		} finally {
			pending = false;
		}
	}
</script>

<Dialog title="Grupy serwera" onclose={() => !pending && onclose()} wide>
	<p class="acc-hint">
		Członkostwo w grupie decyduje, kto widzi serwer i może na nim działać. Każda zmiana wymaga
		potwierdzenia hasłem i trafia do dziennika audytu.
	</p>
	{#if status}<p class="acc-notice" role="status" data-testid="groups-status">{status}</p>{/if}
	{#if problem}<ActionError message={problem} {requestId} bind:el={alertEl} />{/if}
	<h3>Serwer {host.alias} należy do</h3>
	{#if current.groups.length === 0}
		<p class="hs-none">{NO_GROUPS}</p>
	{:else}
		<ul class="hs-group-list" aria-label="Grupy serwera">
			{#each current.groups as g (g.id)}
				<li>
					<span>{g.name}</span>
					<button
						type="button"
						class="acc-btn acc-btn-sm acc-btn-danger"
						disabled={pending}
						aria-label={`Usuń serwer ${host.alias} z grupy ${g.name}`}
						onclick={() => apply('remove', g.id, g.name)}
					>
						Usuń z grupy
					</button>
				</li>
			{/each}
		</ul>
	{/if}
	<h3>Dodaj do grupy</h3>
	{#if loadError}
		<p class="acc-field-error" role="alert">{loadError}</p>
	{:else if groups === null}
		<p role="status">Wczytywanie grup…</p>
	{:else if candidates.length === 0}
		<p class="hs-none">Brak innych grup do wyboru.</p>
	{:else}
		<form
			class="acc-form"
			method="post"
			onsubmit={(e) => {
				e.preventDefault();
				const g = candidates.find((c) => c.id === choice);
				if (g) void apply('add', g.id, g.name);
			}}
		>
			<label for="gd-group">Grupa</label>
			<select id="gd-group" class="acc-input" bind:value={choice}>
				<option value="">Wybierz grupę…</option>
				{#each candidates as g (g.id)}<option value={g.id}>{g.name}</option>{/each}
			</select>
			<div class="acc-actions">
				<button type="submit" class="acc-btn acc-btn-primary" disabled={pending || choice === ''}>
					{pending ? 'Trwa…' : 'Dodaj do grupy'}
				</button>
			</div>
		</form>
	{/if}
	<div class="acc-actions">
		<button type="button" class="acc-btn" disabled={pending} onclick={onclose}>Zamknij</button>
	</div>
</Dialog>

<style>
	h3 {
		font-size: 1rem;
		margin: var(--space-4) 0 var(--space-2);
	}
</style>
