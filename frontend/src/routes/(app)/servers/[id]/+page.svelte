<script lang="ts">
	// Host card. A host the account may not read answers 404 exactly like a missing one, and the
	// page shows the same "not found" for both. Action buttons are shown from the session's
	// permissions as a hint only; the server authorises every write and a 403 is shown as such.
	import { page } from '$app/state';
	import { getContext, tick, untrack } from 'svelte';
	import '../../../../lib/account/account.css';
	import { formatDate } from '../../../../lib/account/format';
	import ReauthDialog from '../../../../lib/account/ReauthDialog.svelte';
	import { Reauth } from '../../../../lib/account/reauth.svelte';
	import { getHost, type Host } from '../../../../lib/api/hosts';
	import { LOADING, reduceResource, type ResourceState } from '../../../../lib/api/resource';
	import { AUTH_KEY, type AuthStore } from '../../../../lib/auth/store.svelte';
	import { toCallResult } from '../../../../lib/hosts/adapt';
	import HostHistory from '../../../../lib/audit/HostHistory.svelte';
	import AgentCard from '../../../../lib/hosts/AgentCard.svelte';
	import EditHostDialog from '../../../../lib/hosts/EditHostDialog.svelte';
	import EnvBadge from '../../../../lib/hosts/EnvBadge.svelte';
	import EnvDialog from '../../../../lib/hosts/EnvDialog.svelte';
	import HostFactsCard from '../../../../lib/hosts/HostFactsCard.svelte';
	import HostResourcesCard from '../../../../lib/hosts/HostResourcesCard.svelte';
	import HostStatusCard from '../../../../lib/hosts/HostStatusCard.svelte';
	import GroupsDialog from '../../../../lib/hosts/GroupsDialog.svelte';
	import '../../../../lib/hosts/hosts.css';
	import LifecycleDialog from '../../../../lib/hosts/LifecycleDialog.svelte';
	import {
		NO_DESCRIPTION,
		NO_GROUPS,
		NO_PROFILE,
		NO_TAGS,
		REASON_LABEL
	} from '../../../../lib/hosts/model';
	import StateBadge from '../../../../lib/hosts/StateBadge.svelte';
	import NotAvailable from '../../../../lib/shell/NotAvailable.svelte';
	import ResourceNotice from '../../../../lib/shell/ResourceNotice.svelte';
	import StaleBanner from '../../../../lib/shell/StaleBanner.svelte';

	interface Loaded {
		host: Host;
		etag: string;
	}

	const auth = getContext<AuthStore>(AUTH_KEY);
	const reauth = new Reauth(auth);

	const id = $derived(page.params.id ?? '');
	let view = $state<ResourceState<Loaded>>(LOADING);
	let refreshing = $state(false);
	let status = $state<string | null>(null);
	let statusEl = $state<HTMLElement>();
	let gen = 0;

	type Modal = null | 'edit' | 'env' | 'suspend' | 'resume' | 'retire' | 'groups';
	let modal = $state<Modal>(null);

	const loaded = $derived(view.kind === 'ok' || view.kind === 'stale' ? view.data : null);
	const stale = $derived(view.kind === 'stale' ? view : null);
	const canManage = $derived(auth.hasGlobal('enrollment.manage'));
	const canGroups = $derived(auth.hasGlobal('rbac.manage'));

	async function load(reset = false): Promise<void> {
		const mine = ++gen;
		if (reset) view = LOADING;
		refreshing = true;
		try {
			const res = await getHost(auth, id);
			if (mine !== gen) return;
			const etag = res.ok ? res.etag : undefined;
			// A body without a usable ETag cannot be written safely: treat it as no usable answer.
			view = reduceResource(
				view,
				toCallResult(
					res.ok && !etag
						? { ok: false, status: 0, code: 'bad_response', fieldErrors: [] }
						: res.ok
							? { ...res, data: { host: res.data, etag: etag as string } }
							: res
				),
				Date.now()
			);
		} finally {
			if (mine === gen) refreshing = false;
		}
	}

	$effect(() => {
		void id;
		if (auth.state !== 'signed_in') return;
		untrack(() => void load(true));
	});

	async function say(message: string): Promise<void> {
		status = message;
		await tick();
		statusEl?.focus();
	}

	/** A write succeeded and returned the host. Without an ETag header the card is re-read. */
	async function applied(h: Host, etag: string | undefined, message?: string): Promise<void> {
		if (etag) view = { kind: 'ok', data: { host: h, etag }, at: Date.now() };
		else await load();
		if (message) {
			modal = null;
			await say(message);
		}
	}

	async function conflictReload(): Promise<void> {
		modal = null;
		await load();
		await say('Dane serwera zostały odświeżone. Twoje zmiany nie zostały zapisane.');
	}

	const notFound = $derived(view.kind === 'refused' && view.status === 404);
</script>

<svelte:head>
	<title>{loaded ? `${loaded.host.alias} — Serwery` : 'Serwer'} — SakuraOps</title>
</svelte:head>

{#if auth.state !== 'signed_in'}
	<NotAvailable
		title="Serwer"
		reason="Rejestr serwerów wymaga logowania, a ten hub działa bez kont albo bez bazy danych."
	/>
{:else if notFound}
	<div class="hs-page">
		<h1>Nie znaleziono serwera</h1>
		<section class="hs-card" aria-labelledby="hs-nf-h" data-testid="host-not-found">
			<h2 id="hs-nf-h">404</h2>
			<p class="acc-lead">Taki serwer nie istnieje albo Twoje konto nie ma do niego dostępu.</p>
			<a class="acc-btn hs-back" href="/servers">Wróć do listy serwerów</a>
		</section>
	</div>
{:else}
	<div class="hs-page">
		<p><a class="hs-link" href="/servers">← Serwery</a></p>

		{#if view.kind === 'loading'}
			<h1>Serwer</h1>
			<ResourceNotice state={view} what="serwera" onretry={() => load()} />
		{:else if loaded === null}
			<h1>Serwer</h1>
			<ResourceNotice state={view} what="serwera" busy={refreshing} onretry={() => load()} />
		{:else}
			{@const h = loaded.host}
			<div class="hs-head">
				<h1>{h.alias}</h1>
				<div class="hs-chips">
					<EnvBadge env={h.env} />
					<StateBadge state={h.state} />
				</div>
			</div>

			{#if stale}
				<StaleBanner at={stale.at} busy={refreshing} onretry={() => load()} />
			{/if}
			{#if status}
				<p
					class="acc-notice"
					role="status"
					tabindex="-1"
					bind:this={statusEl}
					data-testid="host-status"
				>
					{status}
				</p>
			{/if}

			{#if h.state === 'retired'}
				<p class="acc-notice warn" data-testid="host-retired-note">
					Serwer jest wycofany. Nie można go już zmieniać, wznowić ani przypisać do grupy, a jego
					alias pozostaje zajęty.
				</p>
			{:else if canManage || canGroups}
				<div class="acc-actions" role="group" aria-label="Akcje serwera">
					{#if canManage}
						<button type="button" class="acc-btn" onclick={() => (modal = 'edit')}>
							Edytuj dane
						</button>
						<button type="button" class="acc-btn" onclick={() => (modal = 'env')}>
							Zmień środowisko
						</button>
						{#if h.state === 'suspended'}
							<button type="button" class="acc-btn" onclick={() => (modal = 'resume')}>
								Wznów
							</button>
						{:else}
							<button type="button" class="acc-btn" onclick={() => (modal = 'suspend')}>
								Wstrzymaj
							</button>
						{/if}
						<button type="button" class="acc-btn acc-btn-danger" onclick={() => (modal = 'retire')}>
							Wycofaj
						</button>
					{/if}
					{#if canGroups}
						<button type="button" class="acc-btn" onclick={() => (modal = 'groups')}>
							Zmień grupy
						</button>
					{/if}
				</div>
			{/if}

			<section class="hs-card" aria-labelledby="hs-sum-h">
				<h2 id="hs-sum-h">Podsumowanie</h2>
				<dl class="hs-dl">
					<dt>Alias</dt>
					<dd>{h.alias}</dd>
					<dt>Opis</dt>
					<dd>
						{#if h.description}{h.description}{:else}<span class="hs-none">
								{NO_DESCRIPTION}
							</span>{/if}
					</dd>
					<dt>Środowisko</dt>
					<dd><EnvBadge env={h.env} /></dd>
					<dt>Stan</dt>
					<dd>
						<StateBadge state={h.state} />
						{#if h.stateReason}<span class="hs-none">
								Powód: {REASON_LABEL[h.stateReason]}
							</span>{/if}
					</dd>
					<dt>Profil</dt>
					<dd data-testid="host-profile">
						{#if h.profile}
							<code>{h.profile.slug}@{h.profile.version}</code>
							{#if h.profile.retired}<span class="hs-none">Profil wycofany</span>{/if}
						{:else}<span class="hs-none">{NO_PROFILE}</span>{/if}
					</dd>
					<dt>Grupy</dt>
					<dd>
						{#if h.groups.length === 0}<span class="hs-none">{NO_GROUPS}</span>{:else}
							<ul class="hs-chips" aria-label="Grupy serwera">
								{#each h.groups as g (g.id)}<li class="acc-badge">{g.name}</li>{/each}
							</ul>
						{/if}
					</dd>
					<dt>Tagi</dt>
					<dd>
						{#if h.tags.length === 0}<span class="hs-none">{NO_TAGS}</span>{:else}
							<ul class="hs-chips" aria-label="Tagi serwera">
								{#each h.tags as t (t)}<li class="acc-badge">{t}</li>{/each}
							</ul>
						{/if}
					</dd>
					<dt>Dodano</dt>
					<dd>{formatDate(h.createdAt)}</dd>
					<dt>Ostatnia zmiana danych</dt>
					<dd>{formatDate(h.updatedAt)}</dd>
					{#if h.retiredAt}
						<dt>Wycofano</dt>
						<dd>{formatDate(h.retiredAt)}</dd>
					{/if}
				</dl>
			</section>

			{#key h.id}<AgentCard
					{auth}
					{reauth}
					hostId={h.id}
					hostState={h.state}
					alias={h.alias}
					canManage={canManage && h.state !== 'retired'}
					onstatus={(m) => void say(m)}
				/>{/key}

			{#key h.id}<HostFactsCard {auth} hostId={h.id} />{/key}

			{#key h.id}<HostResourcesCard {auth} hostId={h.id} profile={h.profile} />{/key}

			{#key h.id}<HostStatusCard {auth} hostId={h.id} profile={h.profile} />{/key}

			{#if canGroups}
				{#key h.id}<HostHistory {auth} hostId={h.id} />{/key}
			{/if}

			{#if modal === 'edit'}
				<EditHostDialog
					{auth}
					{reauth}
					host={h}
					etag={loaded.etag}
					onchanged={(nh, et) => applied(nh, et, `Zapisano zmiany serwera ${nh.alias}.`)}
					onconflict={conflictReload}
					oncancel={() => (modal = null)}
				/>
			{:else if modal === 'env'}
				<EnvDialog
					{auth}
					{reauth}
					host={h}
					etag={loaded.etag}
					onchanged={(nh, et) =>
						applied(nh, et, `Środowisko serwera ${nh.alias} zmieniono na ${nh.env}.`)}
					onconflict={conflictReload}
					oncancel={() => (modal = null)}
				/>
			{:else if modal === 'suspend' || modal === 'resume' || modal === 'retire'}
				<LifecycleDialog
					{auth}
					{reauth}
					host={h}
					mode={modal}
					onchanged={(nh, et, msg) => applied(nh, et, msg)}
					oncancel={() => (modal = null)}
				/>
			{:else if modal === 'groups'}
				<GroupsDialog
					{auth}
					{reauth}
					host={h}
					onchanged={(nh, et) => applied(nh, et)}
					onclose={() => (modal = null)}
				/>
			{/if}
		{/if}
	</div>
	<ReauthDialog {reauth} />
{/if}

<style>
	.hs-back {
		display: inline-flex;
		align-items: center;
		text-decoration: none;
	}
</style>
