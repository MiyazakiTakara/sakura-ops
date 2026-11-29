<script lang="ts">
	import { getContext } from 'svelte';
	import { explainReadiness, formatTime, type RowState } from './status';
	import { STATUS_KEY, type StatusStore } from './statusStore.svelte';

	import type { ServiceStatus } from '../api/settings';

	let { detailed = false }: { detailed?: boolean } = $props();
	const store = getContext<StatusStore>(STATUS_KEY);

	interface View {
		tone: 'neutral' | 'ok' | 'warn' | 'error';
		label: string;
		note?: string;
		/** Facts read from the response, one per line. */
		facts?: string[];
		next?: string;
		code?: string;
		requestId?: string;
	}

	function liveness(r: RowState<unknown>): View {
		switch (r.kind) {
			case 'loading':
				return { tone: 'neutral', label: 'Sprawdzanie…' };
			case 'ok':
				return { tone: 'ok', label: 'Działa', note: `Sprawdzono ${formatTime(r.at)}` };
			case 'stale':
				return {
					tone: 'warn',
					label: 'Nieaktualne',
					note: `Ostatni udany odczyt ${formatTime(r.at)}; nowe sprawdzenie nie powiodło się.`
				};
			case 'refused':
				return {
					tone: 'error',
					label: 'Błąd odpowiedzi',
					code: r.code,
					requestId: r.requestId,
					next: 'Wybierz Sprawdź teraz; jeśli błąd wraca, sprawdź logi huba.'
				};
			case 'unreachable':
				return {
					tone: 'error',
					label: 'Brak odpowiedzi',
					note: r.last
						? `Ostatni udany odczyt ${formatTime(r.last.at)} jest nieaktualny.`
						: 'Nie ma wcześniejszego udanego odczytu.',
					next: 'Sprawdź, czy hub działa i czy przeglądarka ma z nim połączenie.'
				};
		}
	}

	function readiness(r: RowState<{ schema_version: number }>): View {
		switch (r.kind) {
			case 'loading':
				return { tone: 'neutral', label: 'Sprawdzanie…' };
			case 'ok':
				return {
					tone: 'ok',
					label: 'Gotowy',
					note: `Wersja schematu bazy: ${r.data.schema_version}. Sprawdzono ${formatTime(r.at)}.`
				};
			case 'stale':
				return {
					tone: 'warn',
					label: 'Nieaktualne',
					note: `Ostatni udany odczyt ${formatTime(r.at)} (schemat ${r.data.schema_version}).`
				};
			case 'refused': {
				const e = explainReadiness(r.code);
				return {
					tone: 'error',
					label: 'Niegotowy',
					note: e.summary,
					next: e.next,
					code: r.code,
					requestId: r.requestId
				};
			}
			case 'unreachable':
				return {
					tone: 'error',
					label: 'Niedostępne',
					note: r.last
						? `Ostatni udany odczyt ${formatTime(r.last.at)} (schemat ${r.last.data.schema_version}) jest nieaktualny.`
						: 'Nie ma wcześniejszego udanego odczytu.',
					next: 'Sprawdź, czy hub działa, potem wybierz Sprawdź teraz.'
				};
		}
	}

	const DB_LABEL: Record<ServiceStatus['database']['status'], string> = {
		ready: 'gotowa',
		not_configured: 'nieskonfigurowana',
		unavailable: 'niedostępna',
		schema_outdated: 'schemat starszy, niż wymaga hub',
		schema_ahead: 'schemat nowszy, niż zna hub'
	};

	function facts(d: ServiceStatus): string[] {
		const build = d.hub.commit
			? `${d.hub.version} (${d.hub.commit}${d.hub.modified ? ', zmodyfikowane drzewo' : ''})`
			: d.hub.version;
		const schema =
			d.database.schema_version === undefined
				? ''
				: `, wersja schematu ${d.database.schema_version}`;
		return [
			`Wersja huba: ${build}`,
			`Baza danych: ${DB_LABEL[d.database.status]}${schema}`,
			`Logowanie lokalne: ${d.auth.configured ? 'skonfigurowane' : 'nieskonfigurowane'}`,
			`Czas serwera: ${formatTime(Date.parse(d.time))}`
		];
	}

	function hubView(r: RowState<ServiceStatus>): View {
		switch (r.kind) {
			case 'loading':
				return { tone: 'neutral', label: 'Sprawdzanie…' };
			case 'ok':
				return {
					tone: r.data.database.status === 'ready' ? 'ok' : 'warn',
					label: r.data.database.status === 'ready' ? 'Działa' : 'Działa, baza niegotowa',
					facts: facts(r.data),
					note: `Sprawdzono ${formatTime(r.at)}.`
				};
			case 'stale':
				return {
					tone: 'warn',
					label: 'Nieaktualne',
					facts: facts(r.data),
					note: `To ostatni udany odczyt (${formatTime(r.at)}); nie jest to stan bieżący.`
				};
			case 'refused':
				return {
					tone: 'error',
					label: 'Błąd odpowiedzi',
					code: r.code,
					requestId: r.requestId,
					next: 'Wybierz Sprawdź teraz; jeśli błąd wraca, sprawdź logi huba.'
				};
			case 'unreachable':
				return {
					tone: 'error',
					label: 'Brak odpowiedzi',
					facts: r.last ? facts(r.last.data) : undefined,
					note: r.last
						? `Powyżej ostatni udany odczyt (${formatTime(r.last.at)}): jest nieaktualny.`
						: 'Nie ma wcześniejszego udanego odczytu.',
					next: 'Sprawdź, czy hub działa i czy przeglądarka ma z nim połączenie.'
				};
		}
	}

	const rows = $derived([
		{ id: 'health', name: 'Proces huba', source: 'GET /healthz', view: liveness(store.health) },
		{ id: 'ready', name: 'Gotowość huba', source: 'GET /readyz', view: readiness(store.readiness) },
		...(store.hub
			? [
					{
						id: 'hub',
						name: 'Szczegóły huba',
						source: 'GET /api/v1/status',
						view: hubView(store.hub)
					}
				]
			: [])
	]);

	// Announce only the outcome, never whole logs (DESIGN.md). Polite, one short sentence.
	const announcement = $derived(rows.map((r) => `${r.name}: ${r.view.label}`).join('. '));
</script>

<section class="panel" aria-labelledby="status-heading">
	<div class="head">
		<h2 id="status-heading">Stan instancji</h2>
		<button type="button" class="primary" onclick={() => store.check()} disabled={store.checking}>
			{store.checking ? 'Sprawdzanie…' : 'Sprawdź teraz'}
		</button>
	</div>
	<p class="muted">
		Dane z endpointów <code>/healthz</code>, <code>/readyz</code>{#if store.hub}{' '}i
			<code>/api/v1/status</code>{/if}. Odświeżane co 30 s. Agenci, bramka SSH i harmonogramy
		jeszcze nie istnieją w tej wersji, więc nie są tu wymienione.
	</p>
	<ul class="rows">
		{#each rows as r (r.id)}
			<li class="row" data-testid="status-{r.id}">
				<div class="name">
					<span class="dot {r.view.tone}" aria-hidden="true"></span>
					<strong>{r.name}</strong>
					<span class="state {r.view.tone}">{r.view.label}</span>
				</div>
				{#if r.view.facts}
					<ul class="facts">
						{#each r.view.facts as f (f)}<li>{f}</li>{/each}
					</ul>
				{/if}
				{#if r.view.note}<p class="note">{r.view.note}</p>{/if}
				{#if r.view.next}<p class="note">Następny krok: {r.view.next}</p>{/if}
				{#if r.view.code || detailed}
					<details>
						<summary>Szczegóły techniczne</summary>
						<dl>
							<dt>Źródło</dt>
							<dd><code>{r.source}</code></dd>
							{#if r.view.code}
								<dt>Kod</dt>
								<dd><code>{r.view.code}</code></dd>
								<dt>Identyfikator żądania</dt>
								<dd><code>{r.view.requestId}</code></dd>
							{/if}
						</dl>
					</details>
				{/if}
			</li>
		{/each}
	</ul>
	<p class="visually-hidden" role="status">{announcement}</p>
</section>

<style>
	.panel {
		margin-top: var(--space-4);
		background: var(--panel);
		border-radius: var(--radius-panel);
		padding: var(--space-4);
		max-width: 48rem;
	}
	.head {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-3);
	}
	h2 {
		margin: 0;
		font-size: 1.125rem;
	}
	.muted,
	.note {
		color: var(--muted);
		margin: var(--space-2) 0 0;
	}
	.rows {
		list-style: none;
		padding: 0;
		margin: var(--space-4) 0 0;
		display: grid;
		gap: var(--space-3);
	}
	.row {
		border-top: 1px solid var(--line);
		padding-top: var(--space-3);
	}
	.name {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}
	.dot {
		width: 10px;
		height: 10px;
		border-radius: 50%;
		background: var(--muted);
	}
	.dot.ok {
		background: var(--success);
	}
	.dot.warn {
		background: var(--warning);
	}
	.dot.error {
		background: var(--danger);
	}
	.state.ok {
		color: var(--success);
	}
	.state.warn {
		color: var(--warning);
	}
	.state.error {
		color: var(--danger);
	}
	.facts {
		list-style: none;
		margin: var(--space-2) 0 0;
		padding: 0;
		display: grid;
		gap: var(--space-1);
	}
	details {
		margin-top: var(--space-2);
		color: var(--muted);
	}
	summary {
		cursor: pointer;
		min-height: 24px;
	}
	dl {
		display: grid;
		grid-template-columns: max-content 1fr;
		gap: var(--space-1) var(--space-3);
		margin: var(--space-2) 0 0;
	}
	dd {
		margin: 0;
		overflow-wrap: anywhere;
	}
	code {
		font-family: var(--font-mono);
		font-size: 0.875rem;
	}
	.primary {
		font: inherit;
		min-height: 44px;
		color: var(--on-accent);
		background: var(--accent);
		border: 1px solid var(--accent);
		border-radius: var(--radius-control);
		padding: var(--space-2) var(--space-4);
		cursor: pointer;
	}
	.primary:disabled {
		cursor: progress;
		opacity: 0.8;
	}
	.visually-hidden {
		position: absolute;
		width: 1px;
		height: 1px;
		overflow: hidden;
		clip-path: inset(50%);
		white-space: nowrap;
	}
</style>
