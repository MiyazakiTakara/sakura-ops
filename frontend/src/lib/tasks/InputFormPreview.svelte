<script lang="ts">
	// A form generated from the inputs of a task version (string, integer, boolean, string_list,
	// enum as a select, default prefilled, required marked). PREVIEW ONLY: there is no submit
	// control, nothing is sent, bound, planned or stored. The checks are client-side type checks
	// for the preview; real binding happens when a plan is created (later gate) on the server.
	import type { TaskInput } from '../api/tasks';
	import { buildForm, checkField, initialValues, type FieldValue, type FormValues } from './form';

	let { inputs, idPrefix = 'fp' }: { inputs: readonly TaskInput[]; idPrefix?: string } = $props();

	const fields = $derived(buildForm(inputs));
	let values = $state<FormValues>({});
	let touched = $state<Record<string, boolean>>({});

	// A different definition (another version, another draft text) starts from its own defaults.
	$effect(() => {
		values = initialValues(fields);
		touched = {};
	});

	const error = (name: string, f: (typeof fields)[number]): string | null =>
		touched[name] ? checkField(f, values[name]) : null;

	function set(name: string, v: FieldValue): void {
		values[name] = v;
		touched[name] = true;
	}
</script>

<section class="hs-card ts-preview" aria-labelledby="{idPrefix}-h" data-testid="form-preview">
	<h2 id="{idPrefix}-h">Podgląd formularza</h2>
	<p class="acc-notice warn" data-testid="form-preview-note">
		Podgląd formularza — wartości z podglądu nie są wysyłane ani zapisywane. Plan utworzysz w sekcji
		„Zaplanuj”, o ile zadanie jest uruchamialne, a Twoje konto ma uprawnienie run.plan.
	</p>
	{#if fields.length === 0}
		<p class="acc-lead">To zadanie nie ma wejść, więc formularz jest pusty.</p>
	{:else}
		<div class="ts-form" role="group" aria-labelledby="{idPrefix}-h">
			{#each fields as f, n (f.name)}
				{@const id = `${idPrefix}-${n}`}
				{@const err = error(f.name, f)}
				{@const v = values[f.name] ?? f.initial}
				<div>
					{#if f.type === 'boolean' && !f.options}
						<label class="acc-check" for={id}>
							<input
								{id}
								type="checkbox"
								checked={v === true}
								onchange={(e) => set(f.name, e.currentTarget.checked)}
							/>
							<span>{f.label}</span>
						</label>
					{:else}
						<label for={id}>
							{f.label}
							{#if f.required}<span class="ts-req">(wymagane)</span>{:else}<span class="hs-none">
									(opcjonalne, jest wartość domyślna)
								</span>{/if}
						</label>
						{#if f.options}
							<select
								{id}
								class="acc-input"
								aria-required={f.required ? 'true' : undefined}
								aria-invalid={err ? 'true' : undefined}
								aria-describedby={err ? `${id}-err` : `${id}-hint`}
								value={String(v)}
								onchange={(e) => set(f.name, e.currentTarget.value)}
							>
								{#if f.required || v === ''}<option value="">Wybierz…</option>{/if}
								{#each f.options as o (o)}<option value={o}>{o}</option>{/each}
							</select>
						{:else if f.type === 'string_list'}
							<textarea
								{id}
								class="acc-input"
								rows="3"
								spellcheck="false"
								autocomplete="off"
								aria-required={f.required ? 'true' : undefined}
								aria-invalid={err ? 'true' : undefined}
								aria-describedby={err ? `${id}-err` : `${id}-hint`}
								value={String(v)}
								oninput={(e) => set(f.name, e.currentTarget.value)}></textarea>
						{:else}
							<input
								{id}
								class="acc-input"
								type="text"
								inputmode={f.type === 'integer' ? 'numeric' : undefined}
								spellcheck="false"
								autocomplete="off"
								autocapitalize="none"
								aria-required={f.required ? 'true' : undefined}
								aria-invalid={err ? 'true' : undefined}
								aria-describedby={err ? `${id}-err` : `${id}-hint`}
								value={String(v)}
								oninput={(e) => set(f.name, e.currentTarget.value)}
							/>
						{/if}
					{/if}
					<p id="{id}-hint" class="acc-hint">
						Typ: {f.type === 'string_list'
							? 'lista tekstów (jedna pozycja w wierszu)'
							: f.type === 'integer'
								? 'liczba całkowita'
								: f.type === 'boolean'
									? 'wartość logiczna'
									: 'tekst'}{f.options ? '; dozwolone tylko wartości z listy' : ''}. Nazwa wejścia:
						<code>{f.name}</code>.
					</p>
					{#if err}<p id="{id}-err" class="acc-field-error" role="alert">{err}</p>{/if}
				</div>
			{/each}
		</div>
	{/if}
</section>
