<script lang="ts">
	// Filter bar of the audit history. The two identifier fields are debounced and checked before they
	// are sent (a UUID); the selects and dates apply at once. Everything is reflected in the URL by the
	// page, and followUrl keeps what the operator typed from being overwritten by the URL answering
	// the previous commit (the same rule as the host list: q = host, tag = actor).
	import { onDestroy, untrack } from 'svelte';
	import { followUrl, type FilterText } from '../hosts/model';
	import {
		ACTION_LABEL,
		ACTION_PREFIX_LABEL,
		anyFilter,
		checkUuid,
		NO_FILTERS,
		rangeInverted,
		RESULT_LABEL,
		type AuditFilters
	} from './model';

	let { filters, onchange }: { filters: AuditFilters; onchange: (f: AuditFilters) => void } =
		$props();

	const DEBOUNCE_MS = 300;
	let host = $state(untrack(() => filters.host));
	let actor = $state(untrack(() => filters.actor));
	let hostError = $state<string | null>(null);
	let actorError = $state<string | null>(null);
	let timer: ReturnType<typeof setTimeout> | undefined;
	let dirty = { q: false, tag: false };
	let pending: FilterText[] = [];

	$effect(() => {
		const incoming = { q: filters.host, tag: filters.actor };
		untrack(() => {
			const r = followUrl(incoming, { q: host, tag: actor }, dirty, pending);
			host = r.text.q;
			actor = r.text.tag;
			dirty = r.dirty;
			pending = r.pending;
			if (pending.length === 0 && !dirty.q && !dirty.tag) {
				hostError = null;
				actorError = null;
			}
		});
	});
	onDestroy(() => clearTimeout(timer));

	function emit(f: AuditFilters): void {
		pending = [...pending, { q: f.host, tag: f.actor }];
		if (host.trim().toLowerCase() === f.host) dirty.q = false;
		if (actor.trim().toLowerCase() === f.actor) dirty.tag = false;
		onchange(f);
	}

	function typed(which: 'q' | 'tag'): void {
		dirty[which] = true;
		clearTimeout(timer);
		timer = setTimeout(commitText, DEBOUNCE_MS);
	}

	function commitText(): void {
		clearTimeout(timer);
		const h = checkUuid(host);
		const a = checkUuid(actor);
		hostError = h.ok ? null : h.message;
		actorError = a.ok ? null : a.message;
		if (!h.ok || !a.ok) return;
		if (h.value !== filters.host || a.value !== filters.actor) {
			emit({ ...filters, host: h.value, actor: a.value });
		}
	}

	function base(): AuditFilters {
		const h = checkUuid(host);
		const a = checkUuid(actor);
		return {
			...filters,
			host: h.ok ? h.value : filters.host,
			actor: a.ok ? a.value : filters.actor
		};
	}

	function set<K extends keyof AuditFilters>(key: K, value: AuditFilters[K]): void {
		clearTimeout(timer);
		emit({ ...base(), [key]: value });
	}

	function clear(): void {
		clearTimeout(timer);
		host = '';
		actor = '';
		dirty = { q: false, tag: false };
		hostError = null;
		actorError = null;
		emit({ ...NO_FILTERS });
	}

	const inverted = $derived(rangeInverted(filters));
</script>

<form
	class="au-filters"
	role="search"
	aria-label="Filtry historii audytu"
	onsubmit={(e) => {
		e.preventDefault();
		commitText();
	}}
>
	<div class="hs-field">
		<label for="af-action">Zdarzenie</label>
		<select
			id="af-action"
			class="acc-input"
			value={filters.action}
			onchange={(e) => set('action', e.currentTarget.value)}
		>
			<option value="">Wszystkie</option>
			<optgroup label="Rodzina zdarzeń">
				{#each Object.entries(ACTION_PREFIX_LABEL) as [p, l] (p)}
					<option value={p}>{l}</option>
				{/each}
			</optgroup>
			<optgroup label="Pojedyncze zdarzenie">
				{#each Object.entries(ACTION_LABEL) as [a, l] (a)}
					<option value={a}>{l}</option>
				{/each}
			</optgroup>
		</select>
	</div>
	<div class="hs-field">
		<label for="af-result">Wynik</label>
		<select
			id="af-result"
			class="acc-input"
			value={filters.result}
			onchange={(e) => set('result', e.currentTarget.value as AuditFilters['result'])}
		>
			<option value="">Wszystkie</option>
			<option value="success">{RESULT_LABEL.success}</option>
			<option value="failure">{RESULT_LABEL.failure}</option>
		</select>
	</div>
	<div class="hs-field">
		<label for="af-from">Od dnia (UTC)</label>
		<input
			id="af-from"
			class="acc-input"
			type="date"
			value={filters.from}
			onchange={(e) => set('from', e.currentTarget.value)}
		/>
	</div>
	<div class="hs-field">
		<label for="af-to">Do dnia (UTC)</label>
		<input
			id="af-to"
			class="acc-input"
			type="date"
			value={filters.to}
			aria-describedby={inverted ? 'af-range-err' : undefined}
			aria-invalid={inverted ? 'true' : undefined}
			onchange={(e) => set('to', e.currentTarget.value)}
		/>
	</div>
	<div class="hs-field au-wide">
		<label for="af-host">Identyfikator serwera</label>
		<input
			id="af-host"
			class="acc-input"
			type="text"
			autocomplete="off"
			spellcheck="false"
			maxlength="36"
			aria-describedby={hostError ? 'af-host-err' : undefined}
			aria-invalid={hostError ? 'true' : undefined}
			bind:value={host}
			oninput={() => typed('q')}
		/>
		{#if hostError}<p id="af-host-err" class="acc-field-error">{hostError}</p>{/if}
	</div>
	<div class="hs-field au-wide">
		<label for="af-actor">Identyfikator użytkownika (wykonawcy)</label>
		<input
			id="af-actor"
			class="acc-input"
			type="text"
			autocomplete="off"
			spellcheck="false"
			maxlength="36"
			aria-describedby={actorError ? 'af-actor-err' : undefined}
			aria-invalid={actorError ? 'true' : undefined}
			bind:value={actor}
			oninput={() => typed('tag')}
		/>
		{#if actorError}<p id="af-actor-err" class="acc-field-error">{actorError}</p>{/if}
	</div>
	{#if inverted}
		<p id="af-range-err" class="acc-field-error au-wide" role="alert">
			Data „Od” jest późniejsza niż „Do”. Zmień zakres, żeby zobaczyć wyniki.
		</p>
	{/if}
	{#if anyFilter(filters)}
		<div class="hs-field">
			<button type="button" class="acc-btn" onclick={clear}>Wyczyść filtry</button>
		</div>
	{/if}
</form>
