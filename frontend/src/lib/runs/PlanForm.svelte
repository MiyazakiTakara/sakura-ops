<script lang="ts">
	// "Zaplanuj": the inputs of one published task version, the target hosts and a time to live, then POST /plans. The
	// result is a plan to REVIEW; nothing runs here. Hosts the plan cannot target are listed with the reason, not hidden.
	import { goto } from '$app/navigation';
	import { onMount, tick } from 'svelte';
	import { listHosts, type Host } from '../api/hosts';
	import type { ApiFailure } from '../api/client';
	import { createPlan } from '../api/plans';
	import { LOADING, reduceResource, type ResourceState } from '../api/resource';
	import type { TaskDefinition } from '../api/tasks';
	import type { AuthStore } from '../auth/store.svelte';
	import { toCallResult } from '../hosts/adapt';
	import ResourceNotice from '../shell/ResourceNotice.svelte';
	import {
		buildForm,
		initialValues,
		toInputValues,
		validateForm,
		type FormValues
	} from '../tasks/form';
	import InputFields from './InputFields.svelte';
	import { runFailureMessage } from './messages';
	import { DEFAULT_TTL, hostChoices, planPath, TTL_OPTIONS } from './model';

	let { auth, def }: { auth: AuthStore; def: TaskDefinition } = $props();

	const fields = $derived(buildForm(def.inputs));
	// svelte-ignore state_referenced_locally
	let values = $state<FormValues>(initialValues(buildForm(def.inputs)));
	let hosts = $state<ResourceState<Host[]>>(LOADING);
	let chosen = $state<Record<string, boolean>>({});
	let ttl = $state(DEFAULT_TTL);
	let busy = $state(false);
	let failure = $state<string | null>(null);
	let serverErrors = $state<Record<string, string>>({});
	let submitted = $state(false);
	let hostError = $state<string | null>(null);
	let errorEl = $state<HTMLElement>();

	const choices = $derived(
		hosts.kind === 'ok' || hosts.kind === 'stale' ? hostChoices(hosts.data, def) : []
	);
	const count = $derived(Object.values(chosen).filter(Boolean).length);
	// Groups of the hosts that can be chosen: one click selects (or clears) all of the group's choosable hosts.
	const groups = $derived.by(() => {
		const m = new Map<string, { id: string; name: string; hosts: string[] }>();
		for (const c of choices) {
			if (c.disabled) continue;
			for (const g of c.host.groups) {
				const e = m.get(g.id) ?? { id: g.id, name: g.name, hosts: [] };
				e.hosts.push(c.host.id);
				m.set(g.id, e);
			}
		}
		return [...m.values()].sort((a, b) => a.name.localeCompare(b.name));
	});
	const groupFull = (hs: string[]): boolean => hs.every((id) => chosen[id] === true);
	function toggleGroup(hs: string[]): void {
		const on = !groupFull(hs);
		for (const id of hs) chosen[id] = on;
	}

	async function loadHosts(): Promise<void> {
		hosts = LOADING;
		const all: Host[] = [];
		let cursor: string | undefined;
		for (let page = 0; page < 5; page++) {
			const res = await listHosts(auth, {
				limit: 200,
				excludeRetired: true,
				...(cursor ? { cursor } : {})
			});
			if (!res.ok) {
				hosts = reduceResource(LOADING, toCallResult(res), Date.now());
				return;
			}
			all.push(...res.data.items);
			cursor = res.data.nextCursor;
			if (!cursor) break;
		}
		hosts = { kind: 'ok', data: all, at: Date.now() };
	}
	onMount(() => void loadHosts());

	async function fail(m: string): Promise<void> {
		failure = m;
		await tick();
		errorEl?.focus();
	}

	async function submit(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		if (busy) return;
		submitted = true;
		failure = null;
		serverErrors = {};
		hostError = null;
		const errs = validateForm(fields, values);
		if (count === 0) hostError = 'Wybierz co najmniej jeden serwer.';
		if (Object.keys(errs).length > 0 || count === 0) {
			await fail('Formularz zawiera błędy. Popraw zaznaczone pola; nic nie zostało utworzone.');
			return;
		}
		busy = true;
		try {
			const res = await createPlan(auth, {
				slug: def.id,
				version: def.version,
				hostIds: Object.keys(chosen).filter((id) => chosen[id]),
				inputs: toInputValues(fields, values),
				ttlSeconds: ttl
			});
			if (res.ok) {
				await goto(planPath(res.data.id));
				return;
			}
			serverErrors = issueErrors(res);
			await fail(withHost(runFailureMessage(res, 'plan_create'), res));
		} finally {
			busy = false;
		}
	}

	/** Names the host a refusal is about (from the loaded list; the id is never shown raw). */
	function withHost(msg: string, f: ApiFailure): string {
		if (!f.hostId || (hosts.kind !== 'ok' && hosts.kind !== 'stale')) return msg;
		const h = hosts.data.find((x) => x.id === f.hostId);
		return h ? `${msg} Serwer: ${h.alias}.` : msg;
	}

	function issueErrors(f: ApiFailure): Record<string, string> {
		const out: Record<string, string> = {};
		for (const i of f.issues ?? []) {
			const m = /^\/inputs\/(.+)$/.exec(i.path);
			if (m) out[m[1] as string] = 'Wartość nie pasuje do wejścia tego zadania.';
		}
		return out;
	}
</script>

<section class="hs-card" aria-labelledby="pf-h" data-testid="plan-form">
	<h2 id="pf-h">Zaplanuj</h2>
	<ol class="acc-hint rn-steps" aria-label="Kroki kreatora" data-testid="plan-steps">
		<li>Wersja zadania z katalogu (ta strona)</li>
		<li>Wejścia i serwery albo grupy</li>
		<li>Plan do przeglądu</li>
		<li>Uruchomienie i wyniki partii</li>
	</ol>
	<p class="acc-lead">
		Plan zamraża wersję zadania, wartości wejść i listę serwerów. Niczego nie uruchamia: po
		utworzeniu zobaczysz plan do przeglądu i dopiero tam możesz go uruchomić.
	</p>
	<form class="rn-form" onsubmit={submit} novalidate>
		{#if failure}
			<p
				class="acc-notice err"
				role="alert"
				tabindex="-1"
				bind:this={errorEl}
				data-testid="plan-error"
			>
				{failure}
			</p>
		{/if}

		<InputFields
			{fields}
			bind:values
			errors={serverErrors}
			touched={submitted ? Object.fromEntries(fields.map((f) => [f.name, true])) : {}}
			idPrefix="pf"
		/>

		<fieldset class="rn-hosts" aria-describedby="pf-hosts-hint" data-testid="plan-hosts">
			<legend>Serwery docelowe</legend>
			<p id="pf-hosts-hint" class="acc-hint">
				Widoczne są serwery, które możesz czytać. Planować można tylko na aktywnych; uprawnienie
				run.plan na każdym wybranym serwerze sprawdza serwer.
			</p>
			{#if hosts.kind === 'loading'}
				<p role="status">Wczytywanie serwerów…</p>
			{:else if hosts.kind !== 'ok' && hosts.kind !== 'stale'}
				<ResourceNotice state={hosts} what="listy serwerów" onretry={() => loadHosts()} />
			{:else if choices.length === 0}
				<p data-testid="plan-no-hosts">Brak serwerów, które możesz czytać.</p>
			{:else}
				{#if groups.length > 0}
					<div class="rn-groups" data-testid="plan-groups">
						<span class="acc-hint">Grupy:</span>
						{#each groups as g (g.id)}
							<button
								type="button"
								class="acc-btn"
								disabled={busy}
								aria-pressed={groupFull(g.hosts)}
								data-group={g.name}
								onclick={() => toggleGroup(g.hosts)}
							>
								{g.name} ({g.hosts.length})
							</button>
						{/each}
					</div>
				{/if}
				<ul>
					{#each choices as c (c.host.id)}
						{@const id = `pf-host-${c.host.id}`}
						<li class={c.disabled ? 'rn-host-off' : undefined}>
							<label class="acc-check" for={id}>
								<input
									{id}
									type="checkbox"
									data-host={c.host.alias}
									disabled={Boolean(c.disabled) || busy}
									aria-describedby={c.disabled ? `${id}-why` : undefined}
									checked={chosen[c.host.id] === true}
									onchange={(e) => (chosen[c.host.id] = e.currentTarget.checked)}
								/>
								<span>{c.host.alias} <span class="hs-badge">{c.host.env}</span></span>
							</label>
							{#if c.disabled}<p id="{id}-why" class="acc-hint">Niedostępny: {c.disabled}.</p>{/if}
						</li>
					{/each}
				</ul>
			{/if}
			{#if hostError}<p class="acc-field-error" role="alert">{hostError}</p>{/if}
			<p class="acc-hint" role="status">Wybrano: {count}</p>
		</fieldset>

		<div>
			<label for="pf-ttl">Czas ważności planu</label>
			<select id="pf-ttl" class="acc-input" bind:value={ttl} disabled={busy}>
				{#each TTL_OPTIONS as o (o.seconds)}<option value={o.seconds}>{o.label}</option>{/each}
			</select>
		</div>

		<div class="acc-actions">
			<button
				type="submit"
				class="acc-btn acc-btn-primary"
				disabled={busy}
				data-testid="plan-submit"
			>
				{busy ? 'Tworzenie planu…' : 'Utwórz plan'}
			</button>
		</div>
	</form>
</section>
