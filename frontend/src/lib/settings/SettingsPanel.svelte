<script lang="ts">
	// Instance settings: a read view for everyone the server lets read them and, for administrators
	// only, an edit form. What is shown is a hint: the server checks permission, revision and the
	// password confirmation on every write (docs/15-permissions.md), so a hidden or forged button
	// gains nothing. A write that needs a fresh password confirmation opens the dialog, confirms,
	// and repeats the same change once.
	import { getContext, onMount, tick } from 'svelte';
	import { dataOf } from '../api/resource';
	import { ResourceStore } from '../api/resourceStore.svelte';
	import {
		getSettings,
		patchSettings,
		postReauth,
		type InstanceSettings,
		type PatchSettingsRequest
	} from '../api/settings';
	import { AUTH_KEY, type AuthStore } from '../auth/store.svelte';
	import { formatWait } from '../auth/messages';
	import ResourceNotice from '../shell/ResourceNotice.svelte';
	import StaleBanner from '../shell/StaleBanner.svelte';
	import {
		buildPatch,
		checkDraft,
		draftFrom,
		FIELD_LABEL,
		fieldMessages,
		firstInvalid,
		formatStamp,
		MAX_NAME,
		MAX_URL,
		timezoneChoices,
		type Draft,
		type Field,
		type FieldMessages
	} from './form';
	import ReauthDialog from './ReauthDialog.svelte';

	const auth = getContext<AuthStore>(AUTH_KEY);
	const store = new ResourceStore<InstanceSettings>(() => getSettings((p, i) => auth.fetch(p, i)));

	// Offered as a convenience only: it mirrors the server rule (rbac.manage, global); the server decides.
	const canEdit = $derived(auth.globalPermissions.includes('rbac.manage'));
	const current = $derived(dataOf(store.state));
	const stale = $derived(store.state.kind === 'stale' ? store.state : null);

	let editing = $state(false);
	let draft = $state<Draft>({ instance_name: '', timezone: '', public_url: '' });
	let messages = $state<FieldMessages>({});
	let problem = $state<string | null>(null);
	let problemId = $state<string | null>(null);
	let conflict = $state(false);
	let saving = $state(false);
	let saved = $state<string | null>(null);

	let reauthOpen = $state(false);
	let reauthPending = $state(false);
	let reauthError = $state<string | null>(null);
	let pendingPatch: PatchSettingsRequest | null = null;

	let problemEl = $state<HTMLElement>();
	let editButton = $state<HTMLButtonElement>();
	let saveButton = $state<HTMLButtonElement>();
	const inputs: Partial<Record<Field, HTMLInputElement>> = {};
	const zones = timezoneChoices();

	onMount(() => void store.refresh());

	async function startEdit(): Promise<void> {
		if (!current) return;
		draft = draftFrom(current);
		messages = {};
		problem = null;
		conflict = false;
		saved = null;
		editing = true;
		await tick();
		inputs.instance_name?.focus();
	}

	async function stopEdit(): Promise<void> {
		editing = false;
		problem = null;
		conflict = false;
		messages = {};
		await tick();
		editButton?.focus();
	}

	async function show(problemText: string, id: string | null = null): Promise<void> {
		problem = problemText;
		problemId = id;
		await tick();
		problemEl?.focus();
	}

	async function submit(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		if (saving || !current) return;
		problem = null;
		conflict = false;
		const local = checkDraft(draft);
		messages = local;
		const bad = firstInvalid(local);
		if (bad) {
			await show('Popraw zaznaczone pola.');
			return;
		}
		const patch = buildPatch(current, draft);
		if (!patch) {
			await show('Nie wprowadzono żadnej zmiany.');
			return;
		}
		await attempt(patch, false);
	}

	async function attempt(patch: PatchSettingsRequest, afterReauth: boolean): Promise<void> {
		saving = true;
		try {
			const r = await patchSettings((p, i) => auth.fetch(p, i), patch);
			switch (r.kind) {
				case 'ok':
					store.set(r.settings);
					saved = `Zapisano. Wersja ustawień: ${r.settings.revision}.`;
					reauthOpen = false;
					await stopEdit();
					return;
				case 'reauth_required':
					if (afterReauth) {
						reauthOpen = false;
						await show(
							'Serwer nie uznał potwierdzenia hasła. Spróbuj ponownie; jeśli problem wraca, zaloguj się od nowa.'
						);
						return;
					}
					pendingPatch = patch;
					reauthError = null;
					reauthOpen = true;
					return;
				case 'conflict':
					reauthOpen = false;
					conflict = true;
					await show(
						'Ustawienia zmieniły się, odkąd je wczytano. Nic nie zostało zapisane. Wczytaj aktualne wartości i wprowadź zmianę ponownie.'
					);
					return;
				case 'invalid': {
					reauthOpen = false;
					const m = fieldMessages(r.fieldErrors);
					messages = m.fields;
					await show(
						m.rest[0] ?? 'Serwer odrzucił wprowadzone wartości. Popraw zaznaczone pola.',
						r.requestId ?? null
					);
					const f = firstInvalid(m.fields);
					if (f) inputs[f]?.focus();
					return;
				}
				case 'forbidden':
					reauthOpen = false;
					await show(
						r.code === 'forbidden'
							? 'Serwer odmówił zmiany: to konto nie ma uprawnienia do zmiany ustawień instancji.'
							: 'Serwer odrzucił żądanie (zabezpieczenie przed fałszowaniem żądań). Odśwież stronę i spróbuj ponownie.',
						r.requestId ?? null
					);
					return;
				case 'signed_out':
					reauthOpen = false;
					return; // the sign-in gate takes over
				case 'failed':
					reauthOpen = false;
					await show(
						'Nie udało się zapisać ustawień. Nic nie wskazuje, że zmiana została zapisana; wczytaj ustawienia ponownie i sprawdź.',
						r.requestId ?? null
					);
					return;
			}
		} finally {
			saving = false;
		}
	}

	async function confirm(password: string): Promise<void> {
		if (reauthPending || !pendingPatch) return;
		reauthPending = true;
		reauthError = null;
		try {
			const r = await postReauth((p, i) => auth.fetch(p, i), password);
			if (r.kind === 'ok') {
				const patch = pendingPatch;
				pendingPatch = null;
				await attempt(patch, true);
			} else if (r.kind === 'wrong_password') {
				reauthError = 'Nieprawidłowe hasło.';
			} else if (r.kind === 'throttled') {
				reauthError = `Zbyt wiele prób. Spróbuj ponownie za ${r.retryAfterSec === undefined ? 'chwilę' : formatWait(r.retryAfterSec)}.`;
			} else if (r.kind === 'signed_out') {
				reauthOpen = false;
			} else {
				reauthError = 'Nie udało się sprawdzić hasła. Spróbuj ponownie za chwilę.';
			}
		} finally {
			reauthPending = false;
		}
	}

	async function cancelReauth(): Promise<void> {
		reauthOpen = false;
		pendingPatch = null;
		reauthError = null;
		// The Save button was disabled while the request ran, so the browser has no earlier focus
		// to restore: put it back explicitly.
		await tick();
		saveButton?.focus();
	}

	async function reload(): Promise<void> {
		await store.refresh();
		if (current) draft = draftFrom(current);
		messages = {};
		problem = null;
		conflict = false;
	}
</script>

<section class="panel" aria-labelledby="settings-heading">
	<div class="head">
		<h2 id="settings-heading">Ustawienia instancji</h2>
		{#if current && !editing && !stale}
			<div class="actions">
				<button
					type="button"
					class="secondary"
					disabled={store.refreshing}
					onclick={() => store.refresh()}
				>
					{store.refreshing ? 'Wczytywanie…' : 'Odśwież'}
				</button>
				{#if canEdit}
					<button type="button" class="secondary" bind:this={editButton} onclick={startEdit}>
						Edytuj
					</button>
				{/if}
			</div>
		{/if}
	</div>

	{#if saved && !editing}
		<p class="ok" role="status" data-testid="settings-saved">{saved}</p>
	{/if}

	{#if stale}
		<StaleBanner at={stale.at} busy={store.refreshing} onretry={() => store.refresh()} />
	{/if}

	{#if !current}
		<ResourceNotice
			state={store.state}
			what="ustawień instancji"
			busy={store.refreshing}
			onretry={() => store.refresh()}
		/>
	{:else if !editing}
		<dl class="values" data-testid="settings-values">
			<dt>Nazwa instancji</dt>
			<dd data-testid="value-instance_name">{current.instance_name}</dd>
			<dt>Domyślna strefa czasowa</dt>
			<dd data-testid="value-timezone">{current.timezone}</dd>
			<dt>Adres publiczny</dt>
			<dd data-testid="value-public_url">
				{#if current.public_url}{current.public_url}{:else}<span class="muted">
						Nie ustawiono
					</span>{/if}
			</dd>
			<dt>Wersja ustawień</dt>
			<dd>{current.revision}</dd>
			<dt>Ostatnia zmiana</dt>
			<dd>{formatStamp(current.updated_at)}</dd>
		</dl>
		<p class="muted note">
			Adres publiczny jest wartością informacyjną. Nie zmienia adresu, któremu hub ufa przy
			sprawdzaniu pochodzenia żądań i w ciasteczkach sesji: ten adres ustawia administrator serwera
			flagą <code>-public-origin</code>.
		</p>
		{#if !canEdit}
			<p class="muted note" data-testid="settings-readonly">
				Tylko do odczytu. Zmiana ustawień wymaga roli administratora.
			</p>
		{/if}
	{:else}
		{#if problem}
			<div
				class="problem"
				role="alert"
				tabindex="-1"
				bind:this={problemEl}
				data-testid="settings-error"
			>
				<p>{problem}</p>
				{#if problemId}<p class="detail">Identyfikator żądania: <code>{problemId}</code></p>{/if}
				{#if conflict}
					<button type="button" class="secondary" onclick={reload}>
						Wczytaj aktualne wartości
					</button>
				{/if}
			</div>
		{/if}
		<form method="post" novalidate onsubmit={submit} aria-busy={saving} data-testid="settings-form">
			<div class="field">
				<label for="set-name">{FIELD_LABEL.instance_name}</label>
				<input
					id="set-name"
					name="instance_name"
					type="text"
					autocomplete="off"
					maxlength={MAX_NAME * 4}
					bind:value={draft.instance_name}
					bind:this={inputs.instance_name}
					aria-invalid={messages.instance_name ? 'true' : undefined}
					aria-describedby={messages.instance_name ? 'set-name-err' : undefined}
				/>
				{#if messages.instance_name}<p class="field-error" id="set-name-err">
						{messages.instance_name}
					</p>{/if}
			</div>
			<div class="field">
				<label for="set-tz">{FIELD_LABEL.timezone}</label>
				<input
					id="set-tz"
					name="timezone"
					type="text"
					list="set-tz-list"
					autocomplete="off"
					autocapitalize="none"
					spellcheck="false"
					bind:value={draft.timezone}
					bind:this={inputs.timezone}
					aria-invalid={messages.timezone ? 'true' : undefined}
					aria-describedby={messages.timezone ? 'set-tz-hint set-tz-err' : 'set-tz-hint'}
				/>
				<datalist id="set-tz-list">
					{#each zones as z (z)}<option value={z}></option>{/each}
				</datalist>
				<p class="hint" id="set-tz-hint">Nazwa IANA, na przykład Europe/Warsaw lub UTC.</p>
				{#if messages.timezone}<p class="field-error" id="set-tz-err">{messages.timezone}</p>{/if}
			</div>
			<div class="field">
				<label for="set-url">{FIELD_LABEL.public_url}</label>
				<input
					id="set-url"
					name="public_url"
					type="text"
					inputmode="url"
					autocomplete="off"
					autocapitalize="none"
					spellcheck="false"
					maxlength={MAX_URL}
					bind:value={draft.public_url}
					bind:this={inputs.public_url}
					aria-invalid={messages.public_url ? 'true' : undefined}
					aria-describedby={messages.public_url ? 'set-url-hint set-url-err' : 'set-url-hint'}
				/>
				<p class="hint" id="set-url-hint">
					Adres https:// bez danych logowania, zapytania i fragmentu. Puste pole usuwa adres. Tylko
					informacja: nie zmienia zabezpieczeń huba.
				</p>
				{#if messages.public_url}<p class="field-error" id="set-url-err">
						{messages.public_url}
					</p>{/if}
			</div>
			<div class="actions">
				<button type="submit" class="primary" disabled={saving} bind:this={saveButton}>
					{saving ? 'Zapisywanie…' : 'Zapisz'}
				</button>
				<button type="button" class="secondary" disabled={saving} onclick={stopEdit}>Anuluj</button>
			</div>
		</form>
	{/if}
</section>

<ReauthDialog
	open={reauthOpen}
	pending={reauthPending}
	error={reauthError}
	onconfirm={confirm}
	oncancel={cancelReauth}
/>

<style>
	.panel {
		background: var(--panel);
		border-radius: var(--radius-panel);
		padding: var(--space-4);
		max-width: 48rem;
		margin-top: var(--space-4);
	}
	.head {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-3);
		margin-bottom: var(--space-3);
	}
	h2 {
		margin: 0;
		font-size: 1.125rem;
	}
	.values {
		display: grid;
		grid-template-columns: max-content minmax(0, 1fr);
		gap: var(--space-2) var(--space-4);
		margin: 0;
	}
	dt {
		color: var(--muted);
	}
	dd {
		margin: 0;
		overflow-wrap: anywhere;
	}
	.muted {
		color: var(--muted);
	}
	.note {
		margin: var(--space-3) 0 0;
	}
	code {
		font-family: var(--font-mono);
		font-size: 0.875rem;
	}
	.ok {
		margin: 0 0 var(--space-3);
		padding: var(--space-2) var(--space-3);
		background: var(--bg);
		border-left: 3px solid var(--success);
		border-radius: var(--radius-control);
	}
	.problem {
		margin: 0 0 var(--space-3);
		padding: var(--space-3);
		background: var(--bg);
		border-left: 3px solid var(--danger);
		border-radius: var(--radius-control);
	}
	.problem p {
		margin: 0 0 var(--space-2);
	}
	.problem :global(button) {
		margin-top: var(--space-1);
	}
	.detail {
		color: var(--muted);
		font-size: 0.875rem;
	}
	form {
		display: grid;
		gap: var(--space-4);
	}
	.field {
		display: grid;
		gap: var(--space-1);
	}
	label {
		font-weight: 600;
	}
	input {
		min-height: 44px;
		padding: var(--space-2) var(--space-3);
		background: var(--bg);
		color: var(--text);
		border: 1px solid var(--control-border);
		border-radius: var(--radius-control);
		font: inherit;
		width: 100%;
	}
	input[aria-invalid='true'] {
		border-color: var(--danger);
	}
	.hint {
		margin: 0;
		color: var(--muted);
		font-size: 0.875rem;
	}
	.field-error {
		margin: 0;
		color: var(--danger);
	}
	.actions {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-3);
	}
	button {
		font: inherit;
		min-height: 44px;
		padding: var(--space-2) var(--space-4);
		border-radius: var(--radius-control);
		cursor: pointer;
	}
	.primary {
		background: var(--accent);
		color: var(--on-accent);
		border: 1px solid var(--accent);
		font-weight: 700;
	}
	.secondary {
		background: transparent;
		color: var(--text);
		border: 1px solid var(--control-border);
	}
	button:disabled {
		cursor: progress;
		opacity: 0.8;
	}
</style>
