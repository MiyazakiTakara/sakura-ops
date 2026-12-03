<script lang="ts">
	// A task definition, read-only: summary, steps, inputs, the canonical JSON model and the form
	// preview. Used for a published version and for the preview of a draft that validates. The API
	// reports availability for the whole version (not per action), so that is what is shown.
	import type { InputValue, TaskDefinition } from '../api/tasks';
	import AvailabilityBadge from './AvailabilityBadge.svelte';
	import InputFormPreview from './InputFormPreview.svelte';
	import { notRunnableWhy, prettyDocument, RISK_EXPLAIN, stepLabel, whenSummary } from './model';
	import RiskBadge from './RiskBadge.svelte';

	let { def, idPrefix = 'dv' }: { def: TaskDefinition; idPrefix?: string } = $props();

	const json = $derived(prettyDocument(def.document));
	const show = (v: InputValue | undefined): string =>
		v === undefined ? '—' : Array.isArray(v) ? v.join(', ') || '(pusta lista)' : String(v);
</script>

<section class="hs-card" aria-labelledby="{idPrefix}-sum">
	<h2 id="{idPrefix}-sum">Podsumowanie</h2>
	<dl class="hs-dl">
		<dt>Nazwa</dt>
		<dd>{def.name}</dd>
		{#if def.description}
			<dt>Opis</dt>
			<dd>{def.description}</dd>
		{/if}
		<dt>Identyfikator</dt>
		<dd class="ts-slug">{def.id}</dd>
		<dt>Wersja</dt>
		<dd>{def.version}</dd>
		<dt>Ryzyko</dt>
		<dd>
			<RiskBadge risk={def.risk} />
			<span class="hs-none">{RISK_EXPLAIN[def.risk]}</span>
		</dd>
		<dt>Dostępność</dt>
		<dd data-testid="definition-availability">
			<AvailabilityBadge availability={def.availability} />
			{#if !def.availability.runnable}
				<span class="hs-none">{notRunnableWhy(def.availability)}</span>
			{/if}
		</dd>
		<dt>Wymagane możliwości agenta</dt>
		<dd>
			{#if def.capabilities.length === 0}<span class="hs-none">brak</span>{:else}
				<ul class="hs-chips" aria-label="Wymagane możliwości agenta">
					{#each def.capabilities as c (c)}<li class="acc-badge">{c}</li>{/each}
				</ul>
			{/if}
		</dd>
		<dt>Skrót (digest)</dt>
		<dd class="ts-digest" data-testid="definition-digest">{def.digest}</dd>
	</dl>
</section>

<section class="hs-card" aria-labelledby="{idPrefix}-steps">
	<h2 id="{idPrefix}-steps">Kroki</h2>
	<div class="hs-table-wrap ts-flush">
		<table class="hs-table" data-testid="steps-table">
			<caption>Kroki wykonywane po kolei, osobno dla każdego serwera</caption>
			<thead>
				<tr>
					<th scope="col">Krok</th>
					<th scope="col">Akcja@wersja</th>
					<th scope="col">Warunek</th>
				</tr>
			</thead>
			<tbody>
				{#each def.steps as s (s.id)}
					<tr data-testid="step-row">
						<th scope="row" class="ts-slug">{s.id}</th>
						<td data-label="Akcja" class="ts-slug">{stepLabel(s)}</td>
						<td data-label="Warunek">{whenSummary(def.document, s.id)}</td>
					</tr>
				{/each}
			</tbody>
		</table>
	</div>
</section>

<section class="hs-card" aria-labelledby="{idPrefix}-inputs">
	<h2 id="{idPrefix}-inputs">Wejścia</h2>
	{#if def.inputs.length === 0}
		<p class="acc-lead">To zadanie nie ma wejść.</p>
	{:else}
		<div class="hs-table-wrap ts-flush">
			<table class="hs-table" data-testid="inputs-table">
				<caption>Wejścia zadania</caption>
				<thead>
					<tr>
						<th scope="col">Nazwa</th>
						<th scope="col">Typ</th>
						<th scope="col">Etykieta</th>
						<th scope="col">Wymagane</th>
						<th scope="col">Domyślna</th>
						<th scope="col">Dozwolone</th>
					</tr>
				</thead>
				<tbody>
					{#each def.inputs as i (i.name)}
						<tr>
							<th scope="row" class="ts-slug">{i.name}</th>
							<td data-label="Typ">{i.type}</td>
							<td data-label="Etykieta">{i.label}</td>
							<td data-label="Wymagane">{i.required ? 'tak' : 'nie'}</td>
							<td data-label="Domyślna">{show(i.default)}</td>
							<td data-label="Dozwolone">{i.enum ? i.enum.join(', ') : '—'}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	{/if}
</section>

<InputFormPreview inputs={def.inputs} idPrefix="{idPrefix}-fp" />

<section class="hs-card" aria-labelledby="{idPrefix}-doc">
	<h2 id="{idPrefix}-doc">Definicja kanoniczna (JSON)</h2>
	<p class="acc-hint">
		To model, z którego liczony jest skrót. Pola bez wartości są uzupełnione, wartości domyślne nie
		są wstawiane.
	</p>
	<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
	<div class="ts-pre-wrap" role="region" aria-label="Definicja kanoniczna w JSON" tabindex="0">
		<pre data-testid="definition-json">{json}</pre>
	</div>
</section>
