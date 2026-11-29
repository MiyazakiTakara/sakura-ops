<script lang="ts">
	// Roles of one user: list, add (global or host group) and revoke. Not a modal, so the confirm
	// dialog is the only modal on screen at a time.
	import { onMount, tick } from 'svelte';
	import {
		grantRole,
		listGrants,
		revokeGrant,
		type Grant,
		type Group,
		type UserRow
	} from '../api/admin';
	import type { AuthStore } from '../auth/store.svelte';
	import ConfirmDialog from '../account/ConfirmDialog.svelte';
	import { failureMessage, roleLabel, ROLE_ORDER } from '../account/messages';
	import type { Reauth } from '../account/reauth.svelte';

	let {
		auth,
		reauth,
		user,
		groups,
		groupsError,
		onclose
	}: {
		auth: AuthStore;
		reauth: Reauth;
		user: UserRow;
		groups: Group[];
		groupsError: string | null;
		onclose: () => void;
	} = $props();

	type Load =
		| { kind: 'loading' }
		| { kind: 'ready'; items: Grant[] }
		| { kind: 'error'; message: string; requestId?: string };
	let load = $state<Load>({ kind: 'loading' });
	let headingEl = $state<HTMLElement>();
	let status = $state<string | null>(null);
	let problem = $state<string | null>(null);
	let problemEl = $state<HTMLElement>();
	let pending = $state(false);

	let role = $state<string>('viewer');
	let scope = $state<'global' | 'group'>('global');
	let groupId = $state('');
	let effect = $state<'allow' | 'deny'>('allow');

	let revoking = $state<Grant | null>(null);
	let revokePending = $state(false);
	let revokeError = $state<string | null>(null);

	const groupName = (id: string): string =>
		groups.find((g) => g.id === id)?.name ?? `grupa ${id.slice(0, 8)}…`;
	const scopeText = (g: Grant): string =>
		g.groupId === '' ? 'globalnie' : `grupa: ${groupName(g.groupId)}`;

	async function refresh(): Promise<void> {
		const res = await listGrants(auth, user.id);
		if (res.ok) load = { kind: 'ready', items: res.data };
		else if (res.status !== 401) {
			load = { kind: 'error', message: failureMessage(res, 'grants'), requestId: res.requestId };
		}
	}

	onMount(() => {
		void refresh();
		headingEl?.focus();
	});

	async function add(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		if (pending) return;
		problem = null;
		status = null;
		if (scope === 'group' && groupId === '') {
			problem = 'Wybierz grupę hostów.';
			await tick();
			problemEl?.focus();
			return;
		}
		pending = true;
		try {
			const res = await reauth.run(() =>
				grantRole(auth, user.id, { role, effect, groupId: scope === 'group' ? groupId : '' })
			);
			if (res.ok) {
				status = `Nadano rolę „${roleLabel(role)}” (${effect === 'deny' ? 'zakaz' : 'zezwolenie'}).`;
				await refresh();
				return;
			}
			if (res.status === 401 || res.code === 'cancelled') return;
			problem = failureMessage(res, 'grant_add');
			await tick();
			problemEl?.focus();
		} finally {
			pending = false;
		}
	}

	async function doRevoke(): Promise<void> {
		if (!revoking || revokePending) return;
		revokePending = true;
		revokeError = null;
		const target = revoking;
		const res = await reauth.run(() => revokeGrant(auth, user.id, target.id));
		revokePending = false;
		if (res.ok) {
			revoking = null;
			status = `Cofnięto rolę „${roleLabel(target.role)}”.`;
			await refresh();
		} else if (res.code === 'cancelled') {
			revokeError = null;
		} else if (res.status !== 401) {
			revokeError = failureMessage(res, 'grant_revoke');
		}
	}
</script>

<section class="acc-section" aria-labelledby="gr-h" data-testid="grants-panel">
	<h2 id="gr-h" tabindex="-1" bind:this={headingEl}>Role użytkownika {user.username}</h2>
	<p class="acc-lead">
		Zmiana roli unieważnia sesje i tokeny API tego użytkownika; zaloguje się ponownie.
	</p>
	{#if status}<p class="acc-notice" role="status">{status}</p>{/if}

	{#if load.kind === 'loading'}
		<p role="status">Wczytywanie ról…</p>
	{:else if load.kind === 'error'}
		<div class="acc-notice err" role="alert">
			<p>{load.message}</p>
			{#if load.requestId}<p class="acc-detail">Identyfikator żądania: {load.requestId}</p>{/if}
		</div>
		<div class="acc-actions">
			<button type="button" class="acc-btn" onclick={refresh}>Spróbuj ponownie</button>
		</div>
	{:else if load.items.length === 0}
		<p class="acc-lead" data-testid="grants-empty">Ten użytkownik nie ma żadnej roli.</p>
	{:else}
		<ul class="acc-list" aria-label={`Role użytkownika ${user.username}`}>
			{#each load.items as g (g.id)}
				<li class="acc-row" data-testid="grant-row">
					<div class="acc-row-main">
						<strong>{roleLabel(g.role)}</strong>
						{#if g.effect === 'deny'}<span class="acc-badge err">zakaz</span>{/if}
						<span class="acc-detail"> — {scopeText(g)}</span>
					</div>
					<button
						type="button"
						class="acc-btn acc-btn-danger acc-btn-sm"
						aria-label={`Cofnij rolę ${roleLabel(g.role)} (${scopeText(g)}) użytkownika ${user.username}`}
						onclick={() => {
							revokeError = null;
							revoking = g;
						}}
					>
						Cofnij
					</button>
				</li>
			{/each}
		</ul>
	{/if}

	<form class="acc-form gr-form" method="post" novalidate onsubmit={add} aria-busy={pending}>
		<h3 class="gr-sub">Nadaj rolę</h3>
		{#if problem}
			<p class="acc-notice err" role="alert" tabindex="-1" bind:this={problemEl}>{problem}</p>
		{/if}
		<label for="gr-role">Rola</label>
		<select id="gr-role" class="acc-input" bind:value={role}>
			{#each ROLE_ORDER as r (r)}
				<option value={r}>{roleLabel(r)}</option>
			{/each}
		</select>
		<label for="gr-scope">Zakres</label>
		<select id="gr-scope" class="acc-input" bind:value={scope}>
			<option value="global">Globalny</option>
			<option value="group" disabled={groups.length === 0}>Grupa hostów</option>
		</select>
		{#if scope === 'group'}
			<label for="gr-group">Grupa hostów</label>
			<select id="gr-group" class="acc-input" bind:value={groupId}>
				<option value="">— wybierz —</option>
				{#each groups as g (g.id)}
					<option value={g.id}>{g.name}</option>
				{/each}
			</select>
		{/if}
		{#if groupsError}<p class="acc-hint">{groupsError}</p>{:else if groups.length === 0}
			<p class="acc-hint">Brak grup hostów: dostępny jest tylko zakres globalny.</p>
		{/if}
		<label for="gr-effect">Skutek</label>
		<select id="gr-effect" class="acc-input" bind:value={effect}>
			<option value="allow">Zezwól</option>
			<option value="deny" disabled={role === 'admin'}>Zabroń (wygrywa z zezwoleniem)</option>
		</select>
		<div class="acc-actions">
			<button type="submit" class="acc-btn acc-btn-primary" disabled={pending}>
				{pending ? 'Zapisywanie…' : 'Nadaj rolę'}
			</button>
			<button type="button" class="acc-btn" onclick={onclose}>Zamknij panel</button>
		</div>
	</form>
</section>

{#if revoking}
	<ConfirmDialog
		title="Cofnąć rolę?"
		message={`Użytkownik ${user.username} straci rolę „${roleLabel(revoking.role)}” (${scopeText(revoking)}), a jego sesje i tokeny API zostaną unieważnione.`}
		confirmLabel="Cofnij rolę"
		pending={revokePending}
		error={revokeError}
		onconfirm={doRevoke}
		oncancel={() => (revoking = null)}
	/>
{/if}

<style>
	.gr-form {
		margin-top: var(--space-4);
	}
	.gr-sub {
		margin: 0;
		font-size: 1rem;
	}
</style>
