<script lang="ts">
	// Review of one plan: the frozen task version, inputs and targets, its digest and expiry, a live recheck
	// (GET /plans/{id}/check) and the explicit step "Uruchom". Creating a plan never ran anything; running is this button.
	import { goto } from '$app/navigation';
	import { onMount, tick, untrack } from 'svelte';
	import ConfirmDialog from '../account/ConfirmDialog.svelte';
	import { formatDate } from '../account/format';
	import type { ApiFailure, ApiResult } from '../api/client';
	import { cancelPlan, checkPlan, getPlan, type Plan, type PlanCheck } from '../api/plans';
	import { LOADING, reduceResource, type ResourceState } from '../api/resource';
	import { createRun } from '../api/runs';
	import type { AuthStore } from '../auth/store.svelte';
	import { toCallResult } from '../hosts/adapt';
	import NotAvailable from '../shell/NotAvailable.svelte';
	import ResourceNotice from '../shell/ResourceNotice.svelte';
	import StaleBanner from '../shell/StaleBanner.svelte';
	import { versionPath } from '../tasks/model';
	import { HostNames } from './names.svelte';
	import { PLAN_REASON_LABEL, reasonLabel, runFailureMessage } from './messages';
	import { PLAN_STATUS_LABEL, runPath, timeLeft } from './model';

	let { auth, id }: { auth: AuthStore; id: string } = $props();

	let view = $state<ResourceState<Plan>>(LOADING);
	let check = $state<PlanCheck | null>(null);
	let checkFailure = $state<string | null>(null);
	const hostNames = new HostNames();
	let busy = $state<null | 'run' | 'cancel' | 'check' | 'load'>(null);
	let confirming = $state(false);
	let problem = $state<string | null>(null);
	let staleReasons = $state<string[]>([]);
	let said = $state<string | null>(null);
	let now = $state(Date.now());
	let problemEl = $state<HTMLElement>();
	let gen = 0;

	const plan = $derived(view.kind === 'ok' || view.kind === 'stale' ? view.data : null);
	const stale = $derived(view.kind === 'stale' ? view : null);
	const ready = $derived(plan?.status === 'ready' && timeLeft(plan.expiresAt, now) !== null);
	const left = $derived(plan ? timeLeft(plan.expiresAt, now) : null);

	async function load(reset = false): Promise<void> {
		const mine = ++gen;
		if (reset) view = LOADING;
		busy = 'load';
		const res = await getPlan(auth, id);
		if (mine !== gen) return;
		view = reduceResource(view, toCallResult(res), Date.now());
		busy = null;
		if (res.ok) {
			void recheck();
			void hostNames.resolve(
				auth,
				res.data.targets.map((t) => t.hostId)
			);
		}
	}

	async function recheck(): Promise<void> {
		checkFailure = null;
		const res = await checkPlan(auth, id);
		if (res.ok) check = res.data;
		else {
			check = null;
			checkFailure = runFailureMessage(res as ApiFailure, 'plan_check');
		}
	}

	async function say(m: string): Promise<void> {
		said = null;
		await tick();
		said = m;
	}

	async function fail(
		f: ApiResult<unknown> & { ok: false },
		ctx: 'run_create' | 'plan_cancel'
	): Promise<void> {
		problem = runFailureMessage(f, ctx);
		await tick();
		problemEl?.focus();
	}

	async function start(): Promise<void> {
		if (busy || !plan) return;
		busy = 'run';
		problem = null;
		staleReasons = [];
		try {
			const res = await createRun(auth, plan.id);
			if (res.ok) {
				await goto(runPath(res.data.id));
				return;
			}
			if (res.code === 'plan_stale') await recheck();
			await fail(res, 'run_create');
		} finally {
			busy = null;
		}
	}

	async function cancel(): Promise<void> {
		if (busy || !plan) return;
		busy = 'cancel';
		problem = null;
		try {
			const res = await cancelPlan(auth, plan.id);
			confirming = false; // a refusal is shown on the page, where the focus goes
			if (res.ok) {
				view = { kind: 'ok', data: res.data, at: Date.now() };
				await recheck();
				await say('Plan został anulowany.');
				return;
			}
			await fail(res, 'plan_cancel');
		} finally {
			busy = null;
		}
	}

	$effect(() => {
		void id;
		if (auth.state !== 'signed_in') return;
		untrack(() => void load(true));
	});
	onMount(() => {
		const t = setInterval(() => (now = Date.now()), 1000);
		return () => clearInterval(t);
	});

	const show = (v: unknown): string => (typeof v === 'string' ? v : JSON.stringify(v));
</script>

<svelte:head><title>Plan — SakuraOps</title></svelte:head>

{#if auth.state !== 'signed_in'}
	<NotAvailable
		title="Plan"
		reason="Plany wymagają logowania, a ten hub działa bez kont albo bez bazy danych."
	/>
{:else}
	<div class="hs-page">
		<p><a class="hs-link" href="/tasks">← Zadania</a></p>
		{#if plan === null}
			<h1>Plan</h1>
			<ResourceNotice state={view} what="planu" busy={busy === 'load'} onretry={() => load()} />
		{:else}
			<div class="hs-head">
				<h1>Plan zadania {plan.task.id}, wersja {plan.task.version}</h1>
				<div class="hs-chips">
					<span class="hs-badge" data-testid="plan-status">{PLAN_STATUS_LABEL[plan.status]}</span>
					<span class="hs-badge">{plan.risk}</span>
				</div>
			</div>
			{#if stale}<StaleBanner at={stale.at} busy={busy === 'load'} onretry={() => load()} />{/if}
			<p class="acc-hint" role="status" aria-live="polite" data-testid="plan-said">{said ?? ''}</p>
			{#if problem}
				<p
					class="acc-notice err"
					role="alert"
					tabindex="-1"
					bind:this={problemEl}
					data-testid="plan-problem"
				>
					{problem}
				</p>
			{/if}

			<section class="hs-card" aria-labelledby="pv-h">
				<h2 id="pv-h">Zamrożony zamiar</h2>
				<dl class="hs-dl">
					<dt>Zadanie</dt>
					<dd>
						<a class="hs-link" href={versionPath(plan.task.id, plan.task.version)}>
							{plan.task.id}, wersja {plan.task.version}
						</a>
					</dd>
					<dt>Suma kontrolna planu</dt>
					<dd><code class="rn-code" data-testid="plan-digest">{plan.digest}</code></dd>
					<dt>Utworzony</dt>
					<dd>{formatDate(plan.createdAt)}</dd>
					<dt>Wygasa</dt>
					<dd data-testid="plan-expiry">
						{formatDate(plan.expiresAt)}{#if plan.status === 'ready'}{left
								? ` (zostało ${left})`
								: ' (wygasł)'}{/if}
					</dd>
				</dl>
				<h3>Wartości wejść</h3>
				{#if Object.keys(plan.inputs).length === 0}
					<p class="hs-none">Zadanie nie ma wejść.</p>
				{:else}
					<dl class="hs-dl" data-testid="plan-inputs">
						{#each Object.entries(plan.inputs) as [k, v] (k)}
							<dt><code>{k}</code></dt>
							<dd>{show(v)}</dd>
						{/each}
					</dl>
				{/if}
			</section>

			<div class="hs-table-wrap">
				<table class="hs-table" data-testid="plan-targets">
					<caption>Serwery zamrożone w planie ({plan.targets.length})</caption>
					<thead>
						<tr>
							<th scope="col">Serwer</th>
							<th scope="col">Środowisko</th>
							<th scope="col">Stan przy tworzeniu</th>
							<th scope="col">Teraz</th>
						</tr>
					</thead>
					<tbody>
						{#each plan.targets as t (t.hostId)}
							{@const c = check?.targets.find((x) => x.hostId === t.hostId)}
							<tr>
								<th scope="row">
									<a class="hs-link" href={`/servers/${encodeURIComponent(t.hostId)}`}>
										{hostNames.name(t.hostId)}
									</a>
								</th>
								<td data-label="Środowisko">{t.env}</td>
								<td data-label="Stan przy tworzeniu">{t.state}</td>
								<td data-label="Teraz">
									{#if !c}<span class="hs-none">sprawdzanie…</span>
									{:else if c.ok}zgodny z planem
									{:else}{c.reasons
											.map((r) => PLAN_REASON_LABEL[r] ?? reasonLabel(r))
											.join('; ')}{/if}
								</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>

			<section class="hs-card" aria-labelledby="pc-h">
				<h2 id="pc-h">Sprawdzenie planu</h2>
				{#if checkFailure}
					<p class="acc-notice err" role="alert">{checkFailure}</p>
				{:else if check === null}
					<p role="status">Sprawdzanie…</p>
				{:else if check.ok}
					<p data-testid="plan-check-ok">
						Plan przechodzi sprawdzenie ({formatDate(check.checkedAt)}). Nic jeszcze nie zostało
						uruchomione.
					</p>
				{:else}
					<div class="acc-notice warn" data-testid="plan-check-failed">
						<p>Plan nie przechodzi sprawdzenia i nie można go uruchomić:</p>
						<ul>
							{#each check.reasons as r (r)}<li>
									{check.blockedBy === 'simulator_disabled' && r === 'action_unavailable'
										? reasonLabel('simulator_disabled')
										: (PLAN_REASON_LABEL[r] ?? reasonLabel(r))}
								</li>{/each}
						</ul>
					</div>
				{/if}
				<div class="acc-actions">
					<button
						type="button"
						class="acc-btn"
						disabled={busy !== null}
						onclick={async () => {
							busy = 'check';
							await recheck();
							busy = null;
						}}
					>
						{busy === 'check' ? 'Sprawdzanie…' : 'Sprawdź ponownie'}
					</button>
				</div>
			</section>

			<div class="acc-actions" role="group" aria-label="Akcje planu">
				<button
					type="button"
					class="acc-btn acc-btn-primary"
					disabled={!ready || busy !== null || check?.ok === false}
					onclick={start}
					data-testid="plan-run"
				>
					{busy === 'run' ? 'Uruchamianie…' : 'Uruchom'}
				</button>
				{#if plan.status === 'ready'}
					<button
						type="button"
						class="acc-btn"
						disabled={busy !== null}
						onclick={() => (confirming = true)}
						data-testid="plan-cancel"
					>
						Anuluj plan
					</button>
				{/if}
			</div>
			<p class="acc-hint">
				„Uruchom” kolejkuje uruchomienie tego planu: plan można uruchomić tylko raz, a tylko jego
				autor, z uprawnieniem run.plan na każdym serwerze. Kolejka niczego jeszcze nie wykonuje;
				stan zobaczysz na stronie uruchomienia.
			</p>
		{/if}
	</div>
	{#if confirming && plan}
		<ConfirmDialog
			title="Anulować plan?"
			message={`Plan zadania ${plan.task.id}, wersja ${plan.task.version}, serwerów: ${plan.targets.length}, zostanie anulowany. Tego nie można cofnąć: aby wykonać zadanie, trzeba będzie utworzyć nowy plan. Nic nie zostało uruchomione.`}
			confirmLabel="Anuluj plan"
			pending={busy === 'cancel'}
			onconfirm={cancel}
			oncancel={() => (confirming = false)}
		/>
	{/if}
{/if}
