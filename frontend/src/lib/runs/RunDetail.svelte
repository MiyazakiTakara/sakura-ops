<script lang="ts">
	// One run, live: per host and per step the state, the reason in Polish, the command status and the times. The first
	// read is the API; the event stream moves it forward; a terminal state is confirmed by a fresh read. If the stream is
	// down the page says so and polls. A queued run says it is queued: nothing here pretends something executed.
	import { onMount } from 'svelte';
	import { formatDate } from '../account/format';
	import ConfirmDialog from '../account/ConfirmDialog.svelte';
	import { cancelRun, canRequestCancel, type Run } from '../api/runs';
	import type { AuthStore } from '../auth/store.svelte';
	import NotAvailable from '../shell/NotAvailable.svelte';
	import ResourceNotice from '../shell/ResourceNotice.svelte';
	import StaleBanner from '../shell/StaleBanner.svelte';
	import { LiveRun, type Link } from './live.svelte';
	import {
		COMMAND_STATUS_LABEL,
		HOST_STATE_LABEL,
		isTerminalRun,
		reasonLabel,
		RUN_STATE_HELP,
		RUN_STATE_LABEL,
		runFailureMessage,
		STEP_STATE_LABEL
	} from './messages';
	import { planPath } from './model';
	import { adapterText, observedText, outputRows, rejectedLabel } from './results';
	import { HostNames } from './names.svelte';
	import BatchSummary from './BatchSummary.svelte';
	import { filterHosts, type HostFilter } from './batch';

	let { auth, id }: { auth: AuthStore; id: string } = $props();

	const hostNames = new HostNames();
	// svelte-ignore state_referenced_locally
	const live = new LiveRun(auth, id, { hostName: hostNames.name });
	let cancelProblem = $state<string | null>(null);
	let cancelling = $state(false);
	let confirming = $state(false);
	let said = $state<string | null>(null);
	let hostFilter = $state<HostFilter>('all');

	const run = $derived(live.run);
	const stale = $derived(live.state.kind === 'stale' ? live.state : null);

	const LINK_TEXT: Record<Link, string> = {
		connecting: 'Łączenie z podglądem na żywo…',
		live: 'Na żywo: zmiany pojawiają się od razu.',
		reconnecting: 'Podgląd na żywo przerwany; ponawiam połączenie. Dane są odświeżane z API.',
		polling: 'Podgląd na żywo niedostępny; dane odświeżam co kilka sekund z API.',
		ended: 'Stan końcowy potwierdzony odczytem z API. Podgląd na żywo zakończony.',
		stopped: 'Podgląd na żywo zatrzymany.'
	};

	onMount(() => {
		live.start();
		return () => live.stop();
	});
	$effect(() => {
		const r = live.run;
		if (r?.hostRuns)
			void hostNames.resolve(
				auth,
				r.hostRuns.map((h) => h.hostId)
			);
	});

	async function cancel(): Promise<void> {
		if (cancelling) return;
		cancelling = true;
		cancelProblem = null;
		const res = await cancelRun(auth, id);
		cancelling = false;
		if (res.ok) {
			confirming = false;
			said =
				res.status === 202
					? 'Zażądano anulowania uruchomienia.'
					: 'Anulowanie było już zażądane albo uruchomienie jest zakończone.';
			await live.refresh();
		} else cancelProblem = runFailureMessage(res, 'run_cancel');
	}

	const when = (v: string | undefined): string => (v ? formatDate(v) : '—');
	function summary(r: Run): string {
		const hs = r.hostRuns ?? [];
		const done = hs.filter((h) => !['queued', 'running'].includes(h.state)).length;
		return `${done} z ${hs.length} serwerów zakończonych`;
	}
</script>

<svelte:head><title>Uruchomienie — SakuraOps</title></svelte:head>

{#if auth.state !== 'signed_in'}
	<NotAvailable
		title="Uruchomienie"
		reason="Uruchomienia wymagają logowania, a ten hub działa bez kont albo bez bazy danych."
	/>
{:else}
	<div class="hs-page">
		<p><a class="hs-link" href="/runs">← Uruchomienia</a></p>
		{#if run === null}
			<h1>Uruchomienie</h1>
			<ResourceNotice state={live.state} what="uruchomienia" onretry={() => live.refresh()} />
		{:else}
			<div class="hs-head">
				<h1>Uruchomienie</h1>
				<div class="hs-chips">
					<span class="rn-state rn-state-{run.state}" data-testid="run-state">
						{RUN_STATE_LABEL[run.state]}
					</span>
				</div>
			</div>
			{#if stale}<StaleBanner at={stale.at} onretry={() => live.refresh()} />{/if}

			<p class="rn-live" data-testid="run-link" data-link={live.link}>{LINK_TEXT[live.link]}</p>
			<p class="acc-hint" role="status" aria-live="polite" data-testid="run-said">
				{live.said ?? ''}
			</p>

			<section class="hs-card" aria-labelledby="rd-h">
				<h2 id="rd-h">Przebieg</h2>
				<p class="acc-lead" data-testid="run-help">{RUN_STATE_HELP[run.state]}</p>
				{#if run.state === 'queued'}
					<p class="acc-notice warn" data-testid="run-queued-note">
						Uruchomienie czeka w kolejce i nic jeszcze nie zostało wykonane. Jeśli to trwa, proces
						roboczy nie działa albo serwery są zajęte (jedno uruchomienie na serwer naraz).
					</p>
				{/if}
				<dl class="hs-dl">
					<dt>Identyfikator</dt>
					<dd><code class="rn-code">{run.id}</code></dd>
					<dt>Plan</dt>
					<dd><a class="hs-link" href={planPath(run.planId)}>zobacz plan</a></dd>
					<dt>Utworzone</dt>
					<dd>{when(run.createdAt)}</dd>
					<dt>Rozpoczęte</dt>
					<dd>{when(run.startedAt)}</dd>
					<dt>Zakończone</dt>
					<dd>{when(run.finishedAt)}</dd>
					<dt>Postęp</dt>
					<dd data-testid="run-progress">{summary(run)}</dd>
				</dl>
				<div class="acc-actions">
					<button type="button" class="acc-btn" onclick={() => live.refresh()}>Odśwież</button>
					{#if canRequestCancel(run)}
						<button
							type="button"
							class="acc-btn acc-btn-danger"
							disabled={cancelling}
							onclick={() => {
								cancelProblem = null;
								confirming = true;
							}}
							data-testid="run-cancel"
						>
							Anuluj uruchomienie
						</button>
					{/if}
				</div>
				{#if run.cancelRequestedAt && !isTerminalRun(run.state)}
					<p class="acc-notice warn" data-testid="run-cancel-requested">
						Zażądano anulowania ({when(run.cancelRequestedAt)}). To prośba, nie koniec: serwery w
						kolejce kończą od razu, a polecenia, które agent już ma, kończą się wynikiem zgłoszonym
						przez agenta (anulowanie albo zwykły wynik).
					</p>
				{/if}
				{#if said}<p class="acc-hint" role="status" data-testid="run-cancel-said">{said}</p>{/if}
				{#if cancelProblem && !confirming}<p
						class="acc-notice err"
						role="alert"
						data-testid="run-cancel-error"
					>
						{cancelProblem}
					</p>{/if}
			</section>

			<BatchSummary {auth} {run} hostName={hostNames.name} bind:filter={hostFilter} />

			{#each filterHosts(run.hostRuns ?? [], hostFilter) as h (h.hostId)}
				<section
					class="hs-card"
					aria-labelledby="rh-{h.hostId}"
					data-testid="run-host"
					data-host-state={h.state}
				>
					<div class="hs-head">
						<h2 id="rh-{h.hostId}">
							<a class="hs-link" href={`/servers/${encodeURIComponent(h.hostId)}`}>
								{hostNames.name(h.hostId)}
							</a>
						</h2>
						<span class="rn-state rn-state-{h.state}">{HOST_STATE_LABEL[h.state]}</span>
					</div>
					{#if h.reason}
						<p class="acc-notice warn" data-testid="host-reason">
							{reasonLabel(h.reason)} <span class="rn-code">({h.reason})</span>
						</p>
					{/if}
					<p class="acc-hint">
						Krok {Math.min(h.currentStep + 1, h.stepCount)} z {h.stepCount}. Start: {when(
							h.startedAt
						)}, koniec: {when(h.finishedAt)}.
					</p>
					<div class="hs-table-wrap">
						<table class="hs-table">
							<caption>Kroki serwera {hostNames.name(h.hostId)}</caption>
							<thead>
								<tr>
									<th scope="col">Krok</th>
									<th scope="col">Stan</th>
									<th scope="col">Polecenie</th>
									<th scope="col">Przyczyna</th>
								</tr>
							</thead>
							<tbody>
								{#each h.steps as s (s.index)}
									<tr data-testid="run-step" data-step-state={s.state}>
										<th scope="row">{s.index + 1}. <span class="rn-code">{s.stepId}</span></th>
										<td data-label="Stan">{STEP_STATE_LABEL[s.state]}</td>
										<td data-label="Polecenie">
											{#if s.command}
												{COMMAND_STATUS_LABEL[s.command.status]}
												{#if s.command.reason}<span class="acc-hint" data-testid="command-reason">
														{reasonLabel(s.command.reason)}
														<span class="rn-code">({s.command.reason})</span>
													</span>{:else}<span class="acc-hint">
														ważne do {formatDate(s.command.expiresAt)}
													</span>{/if}
											{:else}<span class="hs-none">jeszcze nie podpisane</span>{/if}
										</td>
										<td data-label="Przyczyna">
											{#if s.reason}{reasonLabel(s.reason)}{:else}<span class="hs-none">
													—
												</span>{/if}
										</td>
									</tr>
									{#if s.result}
										{@const res = s.result}
										<tr class="rn-result-row" data-testid="run-result">
											<td colspan="4">
												<h3 class="rn-result-h">
													Wynik kroku {s.index + 1}
													<span class="rn-code">{s.stepId}</span>
												</h3>
												{#if res.rejected}
													<p class="acc-notice err" data-testid="result-rejected">
														Hub nie uznał wyniku agenta: {rejectedLabel(res.rejected)}
														<span class="rn-code">({res.rejected})</span>. Wartości nie są
														pokazywane.
													</p>
												{:else}
													{@const rows = outputRows(res)}
													{#if res.outputs['status'] === 'partial'}
														<p class="acc-notice warn" data-testid="result-partial">
															Odczyt częściowy: brakujących wartości nie ma poniżej i żadna nie
															została zgadnięta.
														</p>
													{/if}
													{#if rows.length > 0}
														<dl class="hs-dl rn-outputs" data-testid="result-outputs">
															{#each rows as row (row.key)}
																<dt>{row.label}</dt>
																<dd data-output={row.key}>
																	{#if row.code}<code class="rn-code">
																			{row.value}
																		</code>{:else}{row.value}{/if}
																</dd>
															{/each}
														</dl>
													{:else}
														<p class="hs-none">Agent nie zgłosił żadnych wartości.</p>
													{/if}
												{/if}
												<p class="acc-hint" data-testid="result-meta">
													Wynik zapisany: {formatDate(res.receivedAt)}. Zegar agenta: {observedText(
														res
													)}.
													{#if adapterText(res)}Adapter: <code class="rn-code">
															{adapterText(res)}
														</code>.{/if}
													{#if res.offerToAckMs !== undefined}
														Pomiar huba: potwierdzenie przyjęcia polecenia po
														<span data-testid="result-ack-ms">{res.offerToAckMs} ms</span>
														(od zaproponowania do potwierdzenia przez agenta; to nie jest czas wykonania).
													{/if}
												</p>
											</td>
										</tr>
									{/if}
								{/each}
							</tbody>
						</table>
					</div>
				</section>
			{/each}
		{/if}
	</div>

	{#if confirming}
		<ConfirmDialog
			title="Anulować uruchomienie?"
			message="Anulowanie nie cofa tego, co już się wykonało. Serwery w kolejce zostaną anulowane od razu; polecenia, które agent już ma, kończą się wynikiem zgłoszonym przez agenta."
			confirmLabel="Anuluj uruchomienie"
			pending={cancelling}
			error={cancelProblem}
			onconfirm={cancel}
			oncancel={() => (confirming = false)}
		/>
	{/if}
{/if}
