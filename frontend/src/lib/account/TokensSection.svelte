<script lang="ts">
	// Own API tokens: list (metadata only), create (the value is shown exactly once) and revoke.
	// Creation needs a fresh password confirmation, handled by the shared Reauth flow.
	import { onMount, tick } from 'svelte';
	import {
		createToken,
		listTokens,
		revokeToken,
		type CreatedToken,
		type TokenMeta
	} from '../api/account';
	import type { ApiFailure } from '../api/client';
	import type { AuthStore } from '../auth/store.svelte';
	import ConfirmDialog from './ConfirmDialog.svelte';
	import Dialog from './Dialog.svelte';
	import { formatDate, tokenStatus, TOKEN_STATUS_LABEL } from './format';
	import { failureMessage, permissionLabel } from './messages';
	import type { Reauth } from './reauth.svelte';
	import {
		DEFAULT_TOKEN_DAYS,
		MAX_TOKEN_DAYS,
		MIN_TOKEN_DAYS,
		tokenChoices,
		validateToken,
		type TokenFormErrors
	} from './validation';

	let { auth, reauth }: { auth: AuthStore; reauth: Reauth } = $props();

	type Load =
		| { kind: 'loading' }
		| { kind: 'ready'; items: TokenMeta[] }
		| { kind: 'error'; message: string; requestId?: string };
	let load = $state<Load>({ kind: 'loading' });
	let status = $state<string | null>(null);
	let statusEl = $state<HTMLElement>();
	let now = $state(Date.now());

	const choices = $derived(tokenChoices(auth.permissions));

	// dialogs
	let creating = $state(false);
	let created = $state<CreatedToken | null>(null);
	let revoking = $state<TokenMeta | null>(null);
	let revokePending = $state(false);
	let revokeError = $state<string | null>(null);

	async function refresh(): Promise<void> {
		const res = await listTokens(auth);
		now = Date.now();
		if (res.ok) load = { kind: 'ready', items: res.data };
		else if (res.status !== 401) {
			load = {
				kind: 'error',
				message: failureMessage(res, 'token_list'),
				requestId: res.requestId
			};
		}
	}

	onMount(() => {
		void refresh();
	});

	async function say(message: string): Promise<void> {
		status = message;
		await tick();
		statusEl?.focus();
	}

	// ----- create
	let name = $state('');
	let days = $state(DEFAULT_TOKEN_DAYS);
	let picked = $state<string[]>([]);
	let formErrors = $state<TokenFormErrors>({});
	let createPending = $state(false);
	let createError = $state<string | null>(null);
	let createRequestId = $state<string | null>(null);
	let createErrorEl = $state<HTMLElement>();
	let nameEl = $state<HTMLInputElement>();
	let daysEl = $state<HTMLInputElement>();

	function openCreate(): void {
		name = '';
		days = DEFAULT_TOKEN_DAYS;
		picked = [];
		formErrors = {};
		createError = null;
		createRequestId = null;
		creating = true;
	}

	async function submitCreate(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		if (createPending) return;
		createError = null;
		createRequestId = null;
		formErrors = validateToken({ name, days: Number(days), permissions: picked });
		if (Object.keys(formErrors).length > 0) {
			await tick();
			if (formErrors.name) nameEl?.focus();
			else if (formErrors.days) daysEl?.focus();
			else createErrorEl?.focus();
			return;
		}
		createPending = true;
		try {
			const res = await reauth.run(() =>
				createToken(auth, { name, permissions: picked, expiresInDays: Number(days) })
			);
			if (res.ok) {
				creating = false;
				created = res.data; // shown once, dropped when the dialog closes
				await refresh();
				return;
			}
			if (res.status === 401 || res.code === 'cancelled') return;
			await fail(res);
		} finally {
			createPending = false;
		}
	}

	async function fail(res: ApiFailure): Promise<void> {
		createError = failureMessage(res, 'token_create');
		createRequestId = res.requestId ?? null;
		await tick();
		createErrorEl?.focus();
	}

	function toggle(p: string, on: boolean): void {
		picked = on ? [...picked.filter((x) => x !== p), p] : picked.filter((x) => x !== p);
	}

	// ----- show once
	let copied = $state(false);
	let tokenEl = $state<HTMLInputElement>();

	async function copy(): Promise<void> {
		if (!created) return;
		try {
			await navigator.clipboard.writeText(created.token);
			copied = true;
		} catch {
			tokenEl?.focus(); // clipboard not available: the value is selected for a manual copy
			tokenEl?.select();
			copied = false;
		}
	}

	async function closeCreated(): Promise<void> {
		const label = created?.metadata.name ?? '';
		created = null;
		copied = false;
		await say(`Token „${label}” został utworzony. Jego wartość nie będzie ponownie pokazana.`);
	}

	// ----- revoke
	async function doRevoke(): Promise<void> {
		if (!revoking || revokePending) return;
		revokePending = true;
		revokeError = null;
		const target = revoking;
		const res = await revokeToken(auth, target.id);
		revokePending = false;
		if (res.ok || res.code === 'not_found') {
			revoking = null;
			await refresh();
			await say(`Token „${target.name}” został unieważniony.`);
		} else if (res.status !== 401) {
			revokeError = failureMessage(res, 'token_revoke');
		}
	}
</script>

<section class="acc-section" aria-labelledby="tok-h" data-testid="tokens">
	<h2 id="tok-h">Tokeny API</h2>
	<p class="acc-lead">
		Tokeny służą do skryptów i CLI. Wartość tokenu jest pokazywana tylko raz, przy tworzeniu. Zmiana
		hasła, roli lub wyłączenie konta unieważnia wszystkie tokeny.
	</p>

	{#if status}
		<p
			class="acc-notice"
			role="status"
			tabindex="-1"
			bind:this={statusEl}
			data-testid="token-status"
		>
			{status}
		</p>
	{/if}

	<div class="acc-actions">
		<button type="button" class="acc-btn acc-btn-primary" onclick={openCreate}>Utwórz token</button>
	</div>

	{#if load.kind === 'loading'}
		<p role="status">Wczytywanie tokenów…</p>
	{:else if load.kind === 'error'}
		<div class="acc-notice err" role="alert">
			<p>{load.message}</p>
			{#if load.requestId}<p class="acc-detail">Identyfikator żądania: {load.requestId}</p>{/if}
		</div>
		<div class="acc-actions">
			<button type="button" class="acc-btn" onclick={refresh}>Spróbuj ponownie</button>
		</div>
	{:else if load.items.length === 0}
		<p class="acc-lead" data-testid="tokens-empty">Nie masz jeszcze żadnych tokenów.</p>
	{:else}
		<ul class="acc-list" aria-label="Twoje tokeny">
			{#each load.items as t (t.id)}
				{@const st = tokenStatus(t, now)}
				<li class="acc-row" data-testid="token-row">
					<div class="acc-row-main">
						<strong>{t.name}</strong>
						<span class="acc-badge" class:err={st === 'revoked'} class:warn={st === 'expired'}>
							{TOKEN_STATUS_LABEL[st]}
						</span>
						<dl class="acc-meta">
							<div>
								<dt>Uprawnienia:</dt>
								<dd>{t.permissions.join(', ') || '—'}</dd>
							</div>
							<div>
								<dt>Wygasa:</dt>
								<dd>{formatDate(t.expiresAt)}</dd>
							</div>
							<div>
								<dt>Ostatnio użyty:</dt>
								<dd>{t.lastUsedAt ? formatDate(t.lastUsedAt) : 'nigdy'}</dd>
							</div>
						</dl>
					</div>
					{#if st === 'active'}
						<button
							type="button"
							class="acc-btn acc-btn-danger acc-btn-sm"
							onclick={() => {
								revokeError = null;
								revoking = t;
							}}
							aria-label={`Unieważnij token ${t.name}`}
						>
							Unieważnij
						</button>
					{/if}
				</li>
			{/each}
		</ul>
	{/if}
</section>

{#if creating}
	<Dialog title="Nowy token API" onclose={() => !createPending && (creating = false)}>
		<form
			class="acc-form"
			method="post"
			novalidate
			onsubmit={submitCreate}
			aria-busy={createPending}
		>
			{#if createError || Object.keys(formErrors).length > 0}
				<div class="acc-notice err" role="alert" tabindex="-1" bind:this={createErrorEl}>
					{#if createError}<p>{createError}</p>{/if}
					{#each Object.values(formErrors) as m (m)}<p>{m}</p>{/each}
					{#if createRequestId}<p class="acc-detail">
							Identyfikator żądania: {createRequestId}
						</p>{/if}
				</div>
			{/if}
			<label for="tok-name">Nazwa</label>
			<input
				id="tok-name"
				class="acc-input"
				name="name"
				type="text"
				maxlength="64"
				autocomplete="off"
				aria-invalid={formErrors.name ? 'true' : undefined}
				bind:value={name}
				bind:this={nameEl}
			/>
			<label for="tok-days">Ważność (dni, {MIN_TOKEN_DAYS}–{MAX_TOKEN_DAYS})</label>
			<input
				id="tok-days"
				class="acc-input"
				name="expires_in_days"
				type="number"
				min={MIN_TOKEN_DAYS}
				max={MAX_TOKEN_DAYS}
				step="1"
				inputmode="numeric"
				aria-invalid={formErrors.days ? 'true' : undefined}
				bind:value={days}
				bind:this={daysEl}
			/>
			<fieldset class="acc-fieldset">
				<legend>Uprawnienia tokenu</legend>
				{#if choices.length === 0}
					<p class="acc-hint">Twoje konto nie ma uprawnień, które można przypisać do tokenu.</p>
				{:else}
					<p class="acc-hint">
						Tylko uprawnienia, które masz teraz. Token nigdy nie przekroczy Twoich uprawnień.
					</p>
					{#each choices as p (p)}
						<label class="acc-check">
							<input
								type="checkbox"
								name="permissions"
								value={p}
								checked={picked.includes(p)}
								onchange={(e) => toggle(p, e.currentTarget.checked)}
							/>
							<span>{permissionLabel(p)} <span class="acc-detail">({p})</span></span>
						</label>
					{/each}
				{/if}
			</fieldset>
			<div class="acc-actions">
				<button
					type="button"
					class="acc-btn"
					disabled={createPending}
					onclick={() => (creating = false)}
				>
					Anuluj
				</button>
				<button type="submit" class="acc-btn acc-btn-primary" disabled={createPending}>
					{createPending ? 'Tworzenie…' : 'Utwórz token'}
				</button>
			</div>
		</form>
	</Dialog>
{/if}

{#if created}
	<Dialog title="Token został utworzony" onclose={closeCreated}>
		<div class="acc-form">
			<p class="acc-notice warn" data-testid="token-warning">
				Skopiuj token teraz. Nie zostanie pokazany ponownie; jeśli go zgubisz, utwórz nowy.
			</p>
			<label for="tok-value">Wartość tokenu</label>
			<input
				id="tok-value"
				class="acc-input"
				type="text"
				readonly
				value={created.token}
				autocomplete="off"
				spellcheck="false"
				onfocus={(e) => e.currentTarget.select()}
				bind:this={tokenEl}
				data-testid="token-value"
			/>
			<div class="acc-actions">
				<button type="button" class="acc-btn" onclick={copy}>Kopiuj</button>
				<button type="button" class="acc-btn acc-btn-primary" onclick={closeCreated}>
					Zamknij
				</button>
			</div>
			<p class="acc-detail" role="status">{copied ? 'Skopiowano do schowka.' : ''}</p>
		</div>
	</Dialog>
{/if}

{#if revoking}
	<ConfirmDialog
		title="Unieważnić token?"
		message={`Token „${revoking.name}” przestanie działać natychmiast. Tej operacji nie można cofnąć.`}
		confirmLabel="Unieważnij token"
		pending={revokePending}
		error={revokeError}
		onconfirm={doRevoke}
		oncancel={() => (revoking = null)}
	/>
{/if}

<style>
	.acc-fieldset {
		border: 1px solid var(--line);
		border-radius: var(--radius-control);
		margin: var(--space-2) 0 0;
		padding: var(--space-2) var(--space-3);
		min-width: 0;
	}
</style>
