<script lang="ts">
	// "Wymaga uwagi". Every line comes from a response of the hub for this account (see
	// attention.ts); every source has its own state. Links go to the page that owns the action, and
	// a link whose target needs a permission is hidden when the session says the account lacks it
	// (a hint only: the server decides and shows 403 there).
	import { getContext } from 'svelte';
	import '../account/account.css';
	import { dataOf, type ResourceState } from '../api/resource';
	import { AUTH_KEY, type AuthStore } from '../auth/store.svelte';
	import '../hosts/hosts.css';
	import ResourceNotice from '../shell/ResourceNotice.svelte';
	import StaleBanner from '../shell/StaleBanner.svelte';
	import type { Severity } from './attention';
	import RelTime from './RelTime.svelte';
	import type { DashboardStore } from './store.svelte';

	let { store }: { store: DashboardStore } = $props();
	const auth = getContext<AuthStore>(AUTH_KEY);

	const SEVERITY_LABEL: Record<Severity, string> = {
		critical: 'Pilne',
		warning: 'Uwaga',
		info: 'Informacja'
	};

	const hosts = $derived(dataOf(store.hosts));
	const agents = $derived(dataOf(store.agents));
	const stale = $derived(store.hosts.kind === 'stale' ? store.hosts : null);

	/** Sources other than the host list that are not fully usable, each said in words. */
	interface SourceNote {
		id: string;
		text: string;
		state?: ResourceState<unknown>;
		what?: string;
	}
	const notes = $derived.by<SourceNote[]>(() => {
		const out: SourceNote[] = [];
		const s = store.agents;
		if (hosts) {
			if (s.kind === 'ok' || s.kind === 'stale') {
				if (agents && agents.failed > 0)
					out.push({
						id: 'agents-failed',
						text: `Nie odczytano agenta dla ${agents.failed} aktywnych serwerów; ich połączenia i certyfikaty nie są tu sprawdzone.`
					});
				if (agents && agents.skipped > 0)
					out.push({
						id: 'agents-skipped',
						text: `Sprawdzono agentów tylko dla pierwszych ${Object.keys(agents.byHost).length + agents.failed} aktywnych serwerów; pozostałe ${agents.skipped} nie zostało sprawdzonych.`
					});
				if (s.kind === 'stale')
					out.push({
						id: 'agents-stale',
						text: 'Dane o agentach są nieaktualne (ostatni odczyt nie powiódł się).'
					});
			} else if (s.kind !== 'loading') {
				out.push({
					id: 'agents',
					text: 'Nie odczytano agentów: połączenia i certyfikaty nie są tu sprawdzone.',
					state: s,
					what: 'agentów'
				});
			}
			const rs = dataOf(store.resources);
			if (rs && rs.failed > 0)
				out.push({
					id: 'resources-failed',
					text: `Nie odczytano zasobów dla ${rs.failed} aktywnych serwerów; ich dyski nie są tu sprawdzone.`
				});
			if (hosts.truncated)
				out.push({
					id: 'truncated',
					text: 'Przeczytano tylko pierwsze serwery z listy; pozostałe nie są tu uwzględnione. Pełna lista: Serwery.'
				});
		}
		if (store.invites === null) {
			out.push({
				id: 'invites-hidden',
				text: 'Zaproszenia nie są sprawdzane: wymagają uprawnienia do dodawania serwerów.'
			});
		} else if (store.invites.kind === 'forbidden') {
			out.push({ id: 'invites', text: 'Serwer odmówił odczytu zaproszeń (brak uprawnienia).' });
		} else if (store.invites.kind === 'refused' || store.invites.kind === 'unreachable') {
			out.push({
				id: 'invites',
				text: 'Nie odczytano zaproszeń.',
				state: store.invites,
				what: 'zaproszeń'
			});
		} else if (store.invites.kind === 'stale') {
			out.push({ id: 'invites-stale', text: 'Dane o zaproszeniach są nieaktualne.' });
		}
		const r = store.runs;
		if (r.kind === 'forbidden')
			out.push({ id: 'runs', text: 'Serwer odmówił odczytu uruchomień (brak uprawnienia).' });
		else if (r.kind === 'refused' || r.kind === 'unreachable')
			out.push({ id: 'runs', text: 'Nie odczytano uruchomień.', state: r, what: 'uruchomień' });
		else if (r.kind === 'stale')
			out.push({ id: 'runs-stale', text: 'Dane o uruchomieniach są nieaktualne.' });
		return out;
	});

	const visible = $derived(store.items.filter((i) => !i.needs || auth.hasGlobal(i.needs)));
	const withoutLink = $derived(store.items.length - visible.length);
</script>

<section class="acc-section" aria-labelledby="att-h" data-testid="attention">
	<div class="hs-head">
		<h2 id="att-h">Wymaga uwagi</h2>
		<div class="acc-actions">
			<button
				type="button"
				class="acc-btn"
				disabled={store.refreshing}
				onclick={() => store.load()}
			>
				{store.refreshing ? 'Wczytywanie…' : 'Odśwież'}
			</button>
		</div>
	</div>

	{#if store.hosts.kind === 'loading' || store.hosts.kind === 'forbidden' || store.hosts.kind === 'refused' || store.hosts.kind === 'unreachable'}
		<ResourceNotice
			state={store.hosts}
			what="serwerów (źródło listy „Wymaga uwagi”)"
			busy={store.refreshing}
			onretry={() => store.load()}
		/>
	{:else if hosts}
		{#if stale}
			<StaleBanner at={stale.at} busy={store.refreshing} onretry={() => store.load()} />
		{/if}
		{#each notes as n (n.id)}
			<p class="acc-notice warn" data-testid="attention-note" data-source={n.id}>
				{n.text}
				{#if n.state && (n.state.kind === 'refused' || n.state.kind === 'unreachable')}
					<button type="button" class="acc-btn acc-btn-sm" onclick={() => store.load()}>
						Spróbuj ponownie
					</button>
				{/if}
			</p>
		{/each}

		{#if visible.length === 0}
			<p class="acc-lead" data-testid="attention-empty">
				{#if store.items.length === 0}
					Nic nie wymaga uwagi według odczytanych danych ({hosts.items.length}
					{hosts.items.length === 1 ? 'serwer' : 'serwerów'}). To nie jest dowód zdrowia serwerów,
					tylko brak pozycji wśród sprawdzonych źródeł (poniżej).
				{:else}
					{withoutLink}
					{withoutLink === 1 ? 'pozycja wymaga' : 'pozycji wymaga'} uprawnień, których to konto nie ma.
				{/if}
			</p>
		{:else}
			<ul class="att-list" aria-label="Pozycje wymagające uwagi" data-testid="attention-list">
				{#each visible as i (i.id)}
					<li class="att-item att-{i.severity}" data-testid="attention-item" data-reason={i.reason}>
						<div class="att-main">
							<span class="att-sev">{SEVERITY_LABEL[i.severity]}</span>
							<strong>{i.title}</strong>
							{#if i.hostAlias}<span class="att-host">{i.hostAlias}</span>{/if}
						</div>
						{#if i.detail}<p class="att-detail">{i.detail}</p>{/if}
						{#if i.at && i.atLabel}
							<p class="att-detail">{i.atLabel}: <RelTime iso={i.at} now={store.now} /></p>
						{/if}
						<a class="acc-btn acc-btn-sm" href={i.href}>{i.linkLabel}</a>
					</li>
				{/each}
			</ul>
		{/if}

		<details class="att-scope">
			<summary>Co jest sprawdzane</summary>
			<ul>
				<li>
					Serwery widoczne dla tego konta (bez wycofanych), połączenie i certyfikaty agentów
					aktywnych serwerów.
				</li>
				<li>
					Zaproszenia agentów{store.invites === null ? ' (pominięte: brak uprawnienia)' : ''}.
				</li>
				<li>Uruchomienia utworzone przez to konto w ostatnich 24 godzinach, zakończone błędem.</li>
				<li>
					Nie sprawdzane: zasoby i dysk (dane pojawią się po NEXT-030) oraz akcje zgłoszone przez
					agenta (lista serwerów ich nie zwraca; brak akcji widać przy uruchomieniu jako przyczynę
					odmowy).
				</li>
			</ul>
		</details>
	{/if}
</section>

<style>
	.att-list {
		list-style: none;
		margin: var(--space-3) 0 0;
		padding: 0;
		display: grid;
		gap: var(--space-3);
	}
	.att-item {
		background: var(--panel);
		border-radius: var(--radius-panel);
		border-left: 3px solid var(--muted);
		padding: var(--space-3) var(--space-4);
		display: grid;
		gap: var(--space-1);
		justify-items: start;
	}
	.att-critical {
		border-left-color: var(--danger);
	}
	.att-warning {
		border-left-color: var(--warning);
	}
	.att-main {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
		align-items: baseline;
	}
	.att-sev {
		color: var(--muted);
		font-size: 0.875rem;
	}
	.att-host {
		font-family: var(--font-mono);
		font-size: 0.875rem;
	}
	.att-detail {
		margin: 0;
		color: var(--muted);
	}
	.att-scope {
		margin-top: var(--space-3);
		color: var(--muted);
	}
	.att-scope summary {
		cursor: pointer;
		min-height: 24px;
	}
</style>
