<script lang="ts">
	// User administration. The link to this page is shown only when the session reports rbac.manage
	// globally, but that is a hint: every call below is authorised by the server, and a user who
	// opens the URL without the permission gets the forbidden state from the server's 403.
	import { getContext, onMount, tick } from 'svelte';
	import '../../../../lib/account/account.css';
	import ConfirmDialog from '../../../../lib/account/ConfirmDialog.svelte';
	import { formatDate } from '../../../../lib/account/format';
	import { failureMessage } from '../../../../lib/account/messages';
	import ReauthDialog from '../../../../lib/account/ReauthDialog.svelte';
	import { Reauth } from '../../../../lib/account/reauth.svelte';
	import {
		listGroups,
		listUsers,
		setDisabled,
		unlockUser,
		type Group,
		type UserRow
	} from '../../../../lib/api/admin';
	import { AUTH_KEY, type AuthStore } from '../../../../lib/auth/store.svelte';
	import CreateUserDialog from '../../../../lib/admin/CreateUserDialog.svelte';
	import GrantsPanel from '../../../../lib/admin/GrantsPanel.svelte';
	import ResetPasswordDialog from '../../../../lib/admin/ResetPasswordDialog.svelte';
	import NotAvailable from '../../../../lib/shell/NotAvailable.svelte';

	const auth = getContext<AuthStore>(AUTH_KEY);
	const reauth = new Reauth(auth);

	type Load =
		| { kind: 'loading' }
		| { kind: 'ready'; items: UserRow[]; next?: string }
		| { kind: 'forbidden' }
		| { kind: 'error'; message: string; requestId?: string };
	let load = $state<Load>({ kind: 'loading' });
	// Cursors of the pages shown so far; the last one is the current page.
	let trail = $state<(string | undefined)[]>([undefined]);
	let status = $state<string | null>(null);
	let problem = $state<string | null>(null);
	let statusEl = $state<HTMLElement>();
	let problemEl = $state<HTMLElement>();
	let busyId = $state<string | null>(null);

	let groups = $state<Group[]>([]);
	let groupsError = $state<string | null>(null);

	let creating = $state(false);
	let resetting = $state<UserRow | null>(null);
	let granting = $state<UserRow | null>(null);
	let disabling = $state<UserRow | null>(null);
	let disablePending = $state(false);
	let disableError = $state<string | null>(null);

	const me = $derived(auth.username);

	async function fetchPage(): Promise<void> {
		const res = await listUsers(auth, trail[trail.length - 1]);
		if (res.ok) {
			load = { kind: 'ready', items: res.data.items, next: res.data.nextCursor };
		} else if (res.status === 403) {
			load = { kind: 'forbidden' };
		} else if (res.status !== 401) {
			load = { kind: 'error', message: failureMessage(res, 'users'), requestId: res.requestId };
		}
	}

	onMount(async () => {
		await fetchPage();
		if (load.kind === 'ready') {
			const g = await listGroups(auth);
			if (g.ok) groups = g.data;
			else if (g.status !== 401) groupsError = failureMessage(g, 'groups');
		}
	});

	async function say(message: string): Promise<void> {
		problem = null;
		status = message;
		await tick();
		statusEl?.focus();
	}

	async function warn(message: string): Promise<void> {
		status = null;
		problem = message;
		await tick();
		problemEl?.focus();
	}

	async function next(): Promise<void> {
		if (load.kind !== 'ready' || !load.next) return;
		trail = [...trail, load.next];
		load = { kind: 'loading' };
		await fetchPage();
	}

	async function previous(): Promise<void> {
		if (trail.length < 2) return;
		trail = trail.slice(0, -1);
		load = { kind: 'loading' };
		await fetchPage();
	}

	async function afterCreate(u: UserRow): Promise<void> {
		creating = false;
		trail = [undefined];
		await fetchPage();
		await say(
			`Utworzono użytkownika ${u.username}. Nie ma jeszcze żadnej roli${u.mustChangePassword ? '; przy pierwszym logowaniu musi zmienić hasło' : ''}.`
		);
	}

	async function afterReset(u: UserRow): Promise<void> {
		resetting = null;
		await fetchPage();
		await say(
			`Hasło użytkownika ${u.username} zostało zresetowane; jego sesje i tokeny API wygasły.${u.mustChangePassword ? ' Przy następnym logowaniu musi ustawić własne hasło.' : ''}`
		);
	}

	async function enable(u: UserRow): Promise<void> {
		busyId = u.id;
		const res = await reauth.run(() => setDisabled(auth, u.id, false));
		busyId = null;
		if (res.ok) {
			await fetchPage();
			await say(`Konto ${u.username} zostało włączone.`);
		} else if (res.status !== 401 && res.code !== 'cancelled') {
			await warn(failureMessage(res, 'user_update'));
		}
	}

	async function doDisable(): Promise<void> {
		if (!disabling || disablePending) return;
		const u = disabling;
		disablePending = true;
		disableError = null;
		const res = await reauth.run(() => setDisabled(auth, u.id, true));
		disablePending = false;
		if (res.ok) {
			disabling = null;
			await fetchPage();
			await say(`Konto ${u.username} zostało wyłączone, a jego sesje zakończone.`);
		} else if (res.code !== 'cancelled' && res.status !== 401) {
			disableError = failureMessage(res, 'user_update');
		}
	}

	async function unlock(u: UserRow): Promise<void> {
		busyId = u.id;
		const res = await reauth.run(() => unlockUser(auth, u.id));
		busyId = null;
		if (res.ok) await say(`Odblokowano logowanie użytkownika ${u.username}.`);
		else if (res.status !== 401 && res.code !== 'cancelled')
			await warn(failureMessage(res, 'unlock'));
	}
</script>

<svelte:head>
	<title>Użytkownicy — SakuraOps</title>
</svelte:head>

{#if auth.state !== 'signed_in'}
	<NotAvailable
		title="Użytkownicy"
		reason="Zarządzanie użytkownikami jest niedostępne, bo logowanie nie jest skonfigurowane na tym hubie."
	/>
{:else}
	<div class="acc-page">
		<h1>Użytkownicy</h1>

		{#if load.kind === 'forbidden'}
			<section class="acc-section" aria-labelledby="forb-h" data-testid="forbidden">
				<h2 id="forb-h">Brak dostępu</h2>
				<p class="acc-lead">
					Zarządzanie użytkownikami wymaga uprawnienia administratora. Twoje konto go nie ma.
				</p>
			</section>
		{:else}
			<p class="acc-lead">
				Konta lokalne, role i hasła. Każda zmiana wymaga potwierdzenia hasłem i trafia do dziennika
				audytu.
			</p>
			{#if status}
				<p
					class="acc-notice"
					role="status"
					tabindex="-1"
					bind:this={statusEl}
					data-testid="admin-status"
				>
					{status}
				</p>
			{/if}
			{#if problem}
				<p
					class="acc-notice err"
					role="alert"
					tabindex="-1"
					bind:this={problemEl}
					data-testid="admin-error"
				>
					{problem}
				</p>
			{/if}
			<div class="acc-actions">
				<button type="button" class="acc-btn acc-btn-primary" onclick={() => (creating = true)}>
					Dodaj użytkownika
				</button>
			</div>

			{#if load.kind === 'loading'}
				<p role="status">Wczytywanie użytkowników…</p>
			{:else if load.kind === 'error'}
				<div class="acc-notice err" role="alert">
					<p>{load.message}</p>
					{#if load.requestId}<p class="acc-detail">Identyfikator żądania: {load.requestId}</p>{/if}
				</div>
				<div class="acc-actions">
					<button type="button" class="acc-btn" onclick={fetchPage}>Spróbuj ponownie</button>
				</div>
			{:else if load.items.length === 0}
				<p class="acc-lead" data-testid="users-empty">Brak użytkowników.</p>
			{:else}
				<ul class="acc-list" aria-label="Użytkownicy" data-testid="users-list">
					{#each load.items as u (u.id)}
						{@const self = u.username === me}
						<li class="acc-row" data-testid="user-row" data-username={u.username}>
							<div class="acc-row-main">
								<strong>{u.username}</strong>
								{#if self}<span class="acc-badge">to Ty</span>{/if}
								{#if u.disabled}<span class="acc-badge err">wyłączony</span>{/if}
								{#if u.mustChangePassword}<span class="acc-badge warn">hasło tymczasowe</span>{/if}
								<dl class="acc-meta">
									<div>
										<dt>Utworzono:</dt>
										<dd>{formatDate(u.createdAt)}</dd>
									</div>
								</dl>
							</div>
							<div class="acc-actions row-actions">
								<button
									type="button"
									class="acc-btn acc-btn-sm"
									aria-label={`Role użytkownika ${u.username}`}
									onclick={() => (granting = u)}
								>
									Role
								</button>
								{#if self}
									<a class="acc-btn acc-btn-sm own" href="/account">Zmień swoje hasło</a>
								{:else}
									<button
										type="button"
										class="acc-btn acc-btn-sm"
										aria-label={`Reset hasła użytkownika ${u.username}`}
										onclick={() => (resetting = u)}
									>
										Reset hasła
									</button>
								{/if}
								<button
									type="button"
									class="acc-btn acc-btn-sm"
									disabled={busyId === u.id}
									aria-label={`Odblokuj logowanie użytkownika ${u.username}`}
									onclick={() => unlock(u)}
								>
									Odblokuj
								</button>
								{#if u.disabled}
									<button
										type="button"
										class="acc-btn acc-btn-sm"
										disabled={busyId === u.id}
										aria-label={`Włącz konto ${u.username}`}
										onclick={() => enable(u)}
									>
										Włącz
									</button>
								{:else}
									<button
										type="button"
										class="acc-btn acc-btn-sm acc-btn-danger"
										aria-label={`Wyłącz konto ${u.username}`}
										onclick={() => {
											disableError = null;
											disabling = u;
										}}
									>
										Wyłącz
									</button>
								{/if}
							</div>
						</li>
					{/each}
				</ul>
				<nav class="acc-actions" aria-label="Strony listy użytkowników">
					<button type="button" class="acc-btn" disabled={trail.length < 2} onclick={previous}>
						Poprzednia strona
					</button>
					<button type="button" class="acc-btn" disabled={!load.next} onclick={next}>
						Następna strona
					</button>
				</nav>
			{/if}

			{#if granting}
				{#key granting.id}
					<GrantsPanel
						{auth}
						{reauth}
						user={granting}
						{groups}
						{groupsError}
						onclose={() => (granting = null)}
					/>
				{/key}
			{/if}
		{/if}
	</div>

	{#if creating}
		<CreateUserDialog {auth} {reauth} oncreated={afterCreate} oncancel={() => (creating = false)} />
	{/if}
	{#if resetting}
		<ResetPasswordDialog
			{auth}
			{reauth}
			user={resetting}
			ondone={afterReset}
			oncancel={() => (resetting = null)}
		/>
	{/if}
	{#if disabling}
		<ConfirmDialog
			title="Wyłączyć konto?"
			message={`Konto ${disabling.username} zostanie wyłączone, a wszystkie jego sesje zakończone. Konto można włączyć ponownie. Ostatniego administratora nie da się wyłączyć.`}
			confirmLabel="Wyłącz konto"
			pending={disablePending}
			error={disableError}
			onconfirm={doDisable}
			oncancel={() => (disabling = null)}
		/>
	{/if}
	<ReauthDialog {reauth} />
{/if}

<style>
	.row-actions {
		margin-top: 0;
	}
	.own {
		display: inline-flex;
		align-items: center;
		text-decoration: none;
	}
</style>
