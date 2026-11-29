<script lang="ts">
	// Filter bar of the catalog. The text search is debounced and checked against the server rule
	// (64 characters, no control characters) before it is sent; the selects apply at once.
	// Everything is reflected in the URL by the page.
	import { onDestroy, untrack } from 'svelte';
	import { TASK_RISKS, TASK_SOURCES } from '../api/tasks';
	import { followUrl, type FilterText } from '../hosts/model';
	import {
		anyFilter,
		checkQuery,
		NO_FILTERS,
		RISK_LABEL,
		SOURCE_LABEL,
		type TaskFilters
	} from './model';

	let { filters, onchange }: { filters: TaskFilters; onchange: (f: TaskFilters) => void } =
		$props();

	const DEBOUNCE_MS = 300;
	let q = $state(untrack(() => filters.q));
	let qError = $state<string | null>(null);
	let timer: ReturnType<typeof setTimeout> | undefined;

	// Typed since the last commit, and commits whose URL change has not arrived yet. The URL
	// answering our own commit must not wipe what was typed meanwhile (same rule as the host
	// filters: followUrl); a change from outside (back, reset) replaces the input.
	let dirty = false;
	let pending: FilterText[] = [];

	$effect(() => {
		const incoming = { q: filters.q, tag: '' };
		untrack(() => {
			const r = followUrl(incoming, { q, tag: '' }, { q: dirty, tag: false }, pending);
			q = r.text.q;
			dirty = r.dirty.q;
			pending = r.pending;
			if (pending.length === 0 && !dirty) qError = null;
		});
	});
	onDestroy(() => clearTimeout(timer));

	/** Every change goes through here so the URL change that answers it is recognised. */
	function emit(f: TaskFilters): void {
		pending = [...pending, { q: f.q, tag: '' }];
		if (q.trim().toLowerCase() === f.q) dirty = false;
		onchange(f);
	}

	function typed(): void {
		dirty = true;
		clearTimeout(timer);
		timer = setTimeout(commitText, DEBOUNCE_MS);
	}

	function commitText(): void {
		clearTimeout(timer);
		const c = checkQuery(q);
		qError = c.ok ? null : c.message;
		if (c.ok && c.value !== filters.q) emit({ ...filters, q: c.value });
	}

	/** The filters with any typed (and valid) text folded in, so a select never drops it. */
	function base(): TaskFilters {
		const c = checkQuery(q);
		return { ...filters, q: c.ok ? c.value : filters.q };
	}

	function setSelect<K extends 'source' | 'risk'>(key: K, value: string): void {
		clearTimeout(timer);
		emit({ ...base(), [key]: value } as TaskFilters);
	}
</script>

<form
	class="hs-filters"
	role="search"
	aria-label="Filtry katalogu zadań"
	onsubmit={(e) => {
		e.preventDefault();
		commitText();
	}}
>
	<div class="hs-field hs-field-wide">
		<label for="tf-q">Szukaj w identyfikatorze lub nazwie</label>
		<input
			id="tf-q"
			class="acc-input"
			type="search"
			autocomplete="off"
			autocapitalize="none"
			spellcheck="false"
			maxlength="64"
			aria-describedby={qError ? 'tf-q-err' : undefined}
			aria-invalid={qError ? 'true' : undefined}
			bind:value={q}
			oninput={typed}
		/>
		{#if qError}<p id="tf-q-err" class="acc-field-error">{qError}</p>{/if}
	</div>
	<div class="hs-field">
		<label for="tf-source">Źródło</label>
		<select
			id="tf-source"
			class="acc-input"
			value={filters.source}
			onchange={(e) => setSelect('source', e.currentTarget.value)}
		>
			<option value="">Wszystkie</option>
			{#each TASK_SOURCES as s (s)}<option value={s}>{SOURCE_LABEL[s]}</option>{/each}
		</select>
	</div>
	<div class="hs-field">
		<label for="tf-risk">Ryzyko</label>
		<select
			id="tf-risk"
			class="acc-input"
			value={filters.risk}
			onchange={(e) => setSelect('risk', e.currentTarget.value)}
		>
			<option value="">Wszystkie</option>
			{#each TASK_RISKS as r (r)}<option value={r}>{RISK_LABEL[r]}</option>{/each}
		</select>
	</div>
	<div class="hs-field">
		<label class="acc-check" for="tf-retired">
			<input
				id="tf-retired"
				type="checkbox"
				checked={filters.retired}
				onchange={(e) => emit({ ...base(), retired: e.currentTarget.checked })}
			/>
			<span>Pokaż wycofane</span>
		</label>
	</div>
	{#if anyFilter(filters)}
		<div class="hs-field">
			<button
				type="button"
				class="acc-btn"
				onclick={() => {
					clearTimeout(timer);
					q = '';
					dirty = false;
					qError = null;
					emit(NO_FILTERS);
				}}
			>
				Wyczyść filtry
			</button>
		</div>
	{/if}
</form>
