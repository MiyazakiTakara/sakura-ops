<script lang="ts">
	// The detail screen of a task: header, the list of versions and one version read-only. Without a
	// `version` the newest published one is shown. A task the account may not read answers 404 like
	// a missing one and the page says the same for both. Action buttons are hints from the session's
	// permissions; the server authorises every write and a 403 is shown as such.
	import { page } from '$app/state';
	import { onMount, tick, untrack } from 'svelte';
	import { formatDate } from '../account/format';
	import ReauthDialog from '../account/ReauthDialog.svelte';
	import { Reauth } from '../account/reauth.svelte';
	import { getTask, getTaskVersion, type Task, type TaskVersion } from '../api/tasks';
	import { LOADING, reduceResource, type ResourceState } from '../api/resource';
	import type { AuthStore } from '../auth/store.svelte';
	import { toCallResult } from '../hosts/adapt';
	import NotAvailable from '../shell/NotAvailable.svelte';
	import ResourceNotice from '../shell/ResourceNotice.svelte';
	import StaleBanner from '../shell/StaleBanner.svelte';
	import CopyDialog from './CopyDialog.svelte';
	import DefinitionView from './DefinitionView.svelte';
	import PlanForm from '../runs/PlanForm.svelte';
	import { canPlanAnywhere } from '../runs/model';
	import { shortDigest, SOURCE_LABEL, versionPath } from './model';
	import RetireDialog from './RetireDialog.svelte';
	import AvailabilityBadge from './AvailabilityBadge.svelte';
	import RiskBadge from './RiskBadge.svelte';
	import type { ApiResult } from '../api/client';

	interface Loaded {
		task: Task;
		version: TaskVersion;
	}

	let { auth, slug, version }: { auth: AuthStore; slug: string; version: number | null } = $props();
	// svelte-ignore state_referenced_locally
	const reauth = new Reauth(auth);

	let view = $state<ResourceState<Loaded>>(LOADING);
	let refreshing = $state(false);
	let status = $state<string | null>(null);
	let statusEl = $state<HTMLElement>();
	let gen = 0;
	type Modal = null | 'copy' | 'retire';
	let modal = $state<Modal>(null);

	const loaded = $derived(view.kind === 'ok' || view.kind === 'stale' ? view.data : null);
	const stale = $derived(view.kind === 'stale' ? view : null);
	const canWrite = $derived(auth.hasGlobal('task.write'));
	const canPublish = $derived(auth.hasGlobal('task.publish'));
	const notFound = $derived(view.kind === 'refused' && view.status === 404);

	function fail<T>(r: Extract<ApiResult<T>, { ok: false }>): ApiResult<Loaded> {
		return r;
	}

	async function fetchBoth(): Promise<ApiResult<Loaded>> {
		const t = await getTask(auth, slug);
		if (!t.ok) return fail(t);
		const newest = t.data.versions.reduce<number | null>(
			(m, v) => (m === null || v.version > m ? v.version : m),
			null
		);
		const n = version ?? newest;
		if (n === null) return { ok: false, status: 0, code: 'bad_response', fieldErrors: [] };
		const v = await getTaskVersion(auth, slug, n);
		if (!v.ok) return fail(v);
		return { ok: true, status: 200, data: { task: t.data, version: v.data } };
	}

	async function load(reset = false): Promise<void> {
		const mine = ++gen;
		if (reset) view = LOADING;
		refreshing = true;
		try {
			const res = await fetchBoth();
			if (mine !== gen) return;
			view = reduceResource(view, toCallResult(res), Date.now());
		} finally {
			if (mine === gen) refreshing = false;
		}
	}

	$effect(() => {
		void slug;
		void version;
		if (auth.state !== 'signed_in') return;
		untrack(() => void load(true));
	});

	async function say(message: string): Promise<void> {
		status = message;
		await tick();
		statusEl?.focus();
	}

	async function retired(): Promise<void> {
		modal = null;
		await load();
		await say(
			`Zadanie ${slug} zostało wycofane. Nie przyjmuje nowych wersji; dotychczasowe pozostają czytelne.`
		);
	}

	onMount(() => {
		if (page.url.searchParams.get('opublikowano') === '1') {
			void say(`Opublikowano wersję zadania ${slug}. Ta wersja jest teraz niezmienna.`);
		}
	});
</script>

<svelte:head>
	<title>{loaded ? `${loaded.version.definition.name} — Zadania` : 'Zadanie'} — SakuraOps</title>
</svelte:head>

{#if auth.state !== 'signed_in'}
	<NotAvailable
		title="Zadanie"
		reason="Katalog zadań wymaga logowania, a ten hub działa bez kont albo bez bazy danych."
	/>
{:else if notFound}
	<div class="hs-page">
		<h1>Nie znaleziono zadania</h1>
		<section class="hs-card" aria-labelledby="ts-nf-h" data-testid="task-not-found">
			<h2 id="ts-nf-h">404</h2>
			<p class="acc-lead">
				Takie zadanie albo taka wersja nie istnieje, albo Twoje konto nie ma do niej dostępu.
			</p>
			<a class="acc-btn hs-back" href="/tasks">Wróć do katalogu zadań</a>
		</section>
	</div>
{:else}
	<div class="hs-page">
		<p><a class="hs-link" href="/tasks">← Zadania</a></p>

		{#if view.kind === 'loading'}
			<h1>Zadanie</h1>
			<ResourceNotice state={view} what="zadania" onretry={() => load()} />
		{:else if loaded === null}
			<h1>Zadanie</h1>
			<ResourceNotice state={view} what="zadania" busy={refreshing} onretry={() => load()} />
		{:else}
			{@const t = loaded.task}
			{@const v = loaded.version}
			{@const d = v.definition}
			<div class="hs-head">
				<h1>{d.name}</h1>
				<div class="hs-chips">
					<span class="hs-badge">{SOURCE_LABEL[t.source]}</span>
					<RiskBadge risk={d.risk} />
					{#if t.retired}<span class="hs-badge hs-state-retired" data-testid="task-retired">
							wycofane
						</span>{/if}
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
					data-testid="task-status"
				>
					{status}
				</p>
			{/if}

			<p class="acc-notice warn ts-banner" data-testid="detail-availability-banner">
				<AvailabilityBadge availability={d.availability} />
				{#if !d.availability.runnable}
					Tego zadania nie można uruchomić. Można je przeglądać, kopiować jako własne i na tej
					podstawie tworzyć szkice.
				{/if}
			</p>

			{#if t.source === 'builtin'}
				<p class="acc-notice" data-testid="builtin-note">
					To zadanie wbudowane. Jest niezmienne; aby je zmienić, skopiuj je jako własne.
				</p>
			{/if}
			{#if t.retired}
				<p class="acc-notice warn" data-testid="retired-note">
					Zadanie jest wycofane: nie przyjmuje nowych wersji, a dotychczasowe pozostają czytelne.
				</p>
			{/if}

			{#if canWrite || (canPublish && t.source === 'custom' && !t.retired)}
				<div class="acc-actions" role="group" aria-label="Akcje zadania">
					{#if canWrite}
						<button type="button" class="acc-btn" onclick={() => (modal = 'copy')}>
							Kopiuj jako własne
						</button>
					{/if}
					{#if canPublish && t.source === 'custom' && !t.retired}
						<button type="button" class="acc-btn acc-btn-danger" onclick={() => (modal = 'retire')}>
							Wycofaj
						</button>
					{/if}
				</div>
			{/if}

			<section class="hs-card" aria-labelledby="ts-versions-h">
				<h2 id="ts-versions-h">Wersje</h2>
				<ul class="ts-versions" aria-label="Opublikowane wersje, od najnowszej">
					{#each t.versions as ver (ver.version)}
						<li>
							<a
								href={versionPath(slug, ver.version)}
								aria-current={ver.version === d.version ? 'page' : undefined}
								data-testid="version-link"
								title={`${shortDigest(ver.digest)}, opublikowano ${formatDate(ver.publishedAt)}`}
							>
								Wersja {ver.version}
							</a>
						</li>
					{/each}
				</ul>
				<p class="acc-hint">
					Wyświetlana wersja {d.version}, opublikowana {formatDate(v.publishedAt)}. Opublikowana
					wersja jest niezmienna.
				</p>
			</section>

			{#if d.availability.runnable && !t.retired}
				{#if canPlanAnywhere(auth.permissions)}
					{#key `${slug}@${d.version}`}
						<PlanForm {auth} def={d} />
					{/key}
				{:else}
					<p class="acc-notice" data-testid="plan-no-permission">
						Planowanie wymaga uprawnienia run.plan, którego Twoje konto nie ma w żadnym zakresie.
					</p>
				{/if}
			{/if}

			<DefinitionView def={d} idPrefix="tv" />
		{/if}
	</div>

	{#if modal === 'copy' && loaded}
		<CopyDialog {auth} version={loaded.version} oncancel={() => (modal = null)} />
	{/if}
	{#if modal === 'retire'}
		<RetireDialog {auth} {reauth} {slug} onretired={retired} oncancel={() => (modal = null)} />
	{/if}
	<ReauthDialog {reauth} />
{/if}
