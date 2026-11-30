<script lang="ts">
	// The inputs of a task version as a real form (the 014c preview, now submitted by the plan screen). Values live in the
	// parent; every field is validated here only as a convenience, the server binds and validates again.
	import { checkField, type FieldValue, type FormField, type FormValues } from '../tasks/form';

	let {
		fields,
		values = $bindable(),
		errors = {},
		touched = {},
		idPrefix = 'pf'
	}: {
		fields: readonly FormField[];
		values: FormValues;
		/** Errors by input name from the server (422 invalid_inputs) or from a submit attempt. */
		errors?: Record<string, string>;
		touched?: Record<string, boolean>;
		idPrefix?: string;
	} = $props();

	let seen = $state<Record<string, boolean>>({});
	const error = (f: FormField): string | null =>
		errors[f.name] ?? (seen[f.name] || touched[f.name] ? checkField(f, values[f.name]) : null);

	function set(name: string, v: FieldValue): void {
		values[name] = v;
		seen[name] = true;
	}
</script>

{#if fields.length === 0}
	<p class="acc-lead" data-testid="plan-no-inputs">To zadanie nie ma wejść.</p>
{:else}
	{#each fields as f, n (f.name)}
		{@const id = `${idPrefix}-${n}`}
		{@const err = error(f)}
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
							(opcjonalne)
						</span>{/if}
				</label>
				{#if f.options}
					<select
						{id}
						class="acc-input"
						data-input={f.name}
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
						data-input={f.name}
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
						data-input={f.name}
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
							: 'tekst'}. Nazwa wejścia: <code>{f.name}</code>.
			</p>
			{#if err}<p id="{id}-err" class="acc-field-error" role="alert">{err}</p>{/if}
		</div>
	{/each}
{/if}
