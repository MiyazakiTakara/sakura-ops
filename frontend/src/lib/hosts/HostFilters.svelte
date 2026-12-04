<script lang="ts">
	// Filter bar. The alias search is debounced and checked against the server charset before it is
	// sent; the other controls apply at once. Everything is reflected in the URL by the page.
	import { onDestroy, untrack } from 'svelte';
	import type { Group } from '../api/admin';
	import { HOST_ENVS, HOST_STATES } from '../api/hosts';
	import { HOST_REASONS_FOR_FILTER, REASON_LABEL } from '../dashboard/attention';
	import {
		anyFilter,
		checkAliasPrefix,
		ENV_LABEL,
		STATE_LABEL,
		followUrl,
		type FilterText,
		TAG_RE,
		type HostFilters
	} from './model';

	let {
		filters,
		groups,
		onchange
	}: {
		filters: HostFilters;
		groups: readonly Group[];
		onchange: (f: HostFilters) => void;
	} = $props();

	const DEBOUNCE_MS = 300;
	let q = $state(untrack(() => filters.q));
	let tag = $state(untrack(() => filters.tag));
	let qError = $state<string | null>(null);
	let tagError = $state<string | null>(null);
	let timer: ReturnType<typeof setTimeout> | undefined;

	// Fields typed into since the last commit, and commits whose URL change has not arrived yet.
	// The URL answering our own commit must not wipe what was typed meanwhile; a change from
	// outside (back, reset) replaces the inputs.
	let dirty = { q: false, tag: false };
	let pending: FilterText[] = [];

	$effect(() => {
		const incoming = { q: filters.q, tag: filters.tag };
		untrack(() => {
			const r = followUrl(incoming, { q, tag }, dirty, pending);
			q = r.text.q;
			tag = r.text.tag;
			dirty = r.dirty;
			pending = r.pending;
			if (pending.length === 0 && !dirty.q && !dirty.tag) {
				qError = null;
				tagError = null;
			}
		});
	});
	onDestroy(() => clearTimeout(timer));

	/** Every change goes through here so the URL change that answers it is recognised. */
	function emit(f: HostFilters): void {
		pending = [...pending, { q: f.q, tag: f.tag }];
		if (q.trim().toLowerCase() === f.q) dirty.q = false;
		if (tag.trim().toLowerCase() === f.tag) dirty.tag = false;
		onchange(f);
	}

	function typedQ(): void {
		dirty.q = true;
		typed();
	}

	function typedTag(): void {
		dirty.tag = true;
		typed();
	}

	function typed(): void {
		clearTimeout(timer);
		timer = setTimeout(commitText, DEBOUNCE_MS);
	}

	function clear(): void {
		clearTimeout(timer);
		q = '';
		tag = '';
		dirty = { q: false, tag: false };
		qError = null;
		tagError = null;
		emit({ state: '', env: '', group: '', tag: '', q: '', attention: '', retired: false });
	}

	function commitText(): void {
		clearTimeout(timer);
		const c = checkAliasPrefix(q);
		qError = c.ok ? null : c.message;
		const t = tag.trim().toLowerCase();
		tagError =
			t === '' || TAG_RE.test(t)
				? null
				: 'Tag: małe litery, cyfry, kropka, myślnik lub podkreślenie.';
		if (!c.ok || tagError) return;
		if (c.value !== filters.q || t !== filters.tag) emit({ ...filters, q: c.value, tag: t });
	}

	/** The filters with any typed (and valid) text folded in, so a select never drops it. */
	function base(): HostFilters {
		const c = checkAliasPrefix(q);
		const t = tag.trim().toLowerCase();
		return {
			...filters,
			q: c.ok ? c.value : filters.q,
			tag: t === '' || TAG_RE.test(t) ? t : filters.tag
		};
	}

	function setSelect<K extends 'state' | 'env' | 'group' | 'attention'>(
		key: K,
		value: string
	): void {
		clearTimeout(timer);
		emit({ ...base(), [key]: value } as HostFilters);
	}

	const known = $derived(groups.some((g) => g.id === filters.group));
</script>

<form
	class="hs-filters"
	role="search"
	aria-label="Filtry listy serwerów"
	onsubmit={(e) => {
		e.preventDefault();
		commitText();
	}}
>
	<div class="hs-field hs-field-wide">
		<label for="hf-q">Szukaj po początku aliasu</label>
		<input
			id="hf-q"
			class="acc-input"
			type="search"
			autocomplete="off"
			autocapitalize="none"
			spellcheck="false"
			maxlength="63"
			aria-describedby={qError ? 'hf-q-err' : undefined}
			aria-invalid={qError ? 'true' : undefined}
			bind:value={q}
			oninput={typedQ}
		/>
		{#if qError}<p id="hf-q-err" class="acc-field-error">{qError}</p>{/if}
	</div>
	<div class="hs-field">
		<label for="hf-state">Stan</label>
		<select
			id="hf-state"
			class="acc-input"
			value={filters.state}
			onchange={(e) => setSelect('state', e.currentTarget.value)}
		>
			<option value="">Wszystkie</option>
			{#each HOST_STATES as s (s)}<option value={s}>{STATE_LABEL[s]}</option>{/each}
		</select>
	</div>
	<div class="hs-field">
		<label for="hf-env">Środowisko</label>
		<select
			id="hf-env"
			class="acc-input"
			value={filters.env}
			onchange={(e) => setSelect('env', e.currentTarget.value)}
		>
			<option value="">Wszystkie</option>
			{#each HOST_ENVS as s (s)}<option value={s}>{ENV_LABEL[s]}</option>{/each}
		</select>
	</div>
	<div class="hs-field">
		<label for="hf-attention">Wymaga uwagi</label>
		<select
			id="hf-attention"
			class="acc-input"
			value={filters.attention}
			onchange={(e) => setSelect('attention', e.currentTarget.value)}
		>
			<option value="">Wszystkie</option>
			{#each HOST_REASONS_FOR_FILTER as r (r)}<option value={r}>{REASON_LABEL[r]}</option>{/each}
		</select>
	</div>
	{#if groups.length > 0 || filters.group}
		<div class="hs-field">
			<label for="hf-group">Grupa</label>
			<select
				id="hf-group"
				class="acc-input"
				value={filters.group}
				onchange={(e) => setSelect('group', e.currentTarget.value)}
			>
				<option value="">Wszystkie</option>
				{#if filters.group && !known}<option value={filters.group}>Wybrana grupa</option>{/if}
				{#each groups as g (g.id)}<option value={g.id}>{g.name}</option>{/each}
			</select>
		</div>
	{/if}
	<div class="hs-field">
		<label for="hf-tag">Tag</label>
		<input
			id="hf-tag"
			class="acc-input"
			type="text"
			autocomplete="off"
			autocapitalize="none"
			spellcheck="false"
			maxlength="32"
			aria-describedby={tagError ? 'hf-tag-err' : undefined}
			aria-invalid={tagError ? 'true' : undefined}
			bind:value={tag}
			oninput={typedTag}
		/>
		{#if tagError}<p id="hf-tag-err" class="acc-field-error">{tagError}</p>{/if}
	</div>
	<div class="hs-field">
		<label class="acc-check" for="hf-retired">
			<input
				id="hf-retired"
				type="checkbox"
				checked={filters.retired}
				disabled={filters.state === 'retired'}
				onchange={(e) => emit({ ...base(), retired: e.currentTarget.checked })}
			/>
			<span>Pokaż wycofane</span>
		</label>
	</div>
	{#if anyFilter(filters)}
		<div class="hs-field">
			<button type="button" class="acc-btn" onclick={clear}> Wyczyść filtry </button>
		</div>
	{/if}
</form>
