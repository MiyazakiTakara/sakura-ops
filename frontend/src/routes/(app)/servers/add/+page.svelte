<script lang="ts">
	// "Dodaj serwer": the wizard (NEXT-026). The host being enrolled is named by ?host=<id>, so a reload (or a link) resumes the wizard at
	// the stage the hub reports; nothing is kept in local or session storage. Authorisation is the hub's: the page only declines to
	// draw the forms for an account whose session does not carry enrollment.manage, and shows the hub's 403 when it still happens.
	import { goto, replaceState } from '$app/navigation';
	import { page } from '$app/state';
	import { getContext, onDestroy, onMount, untrack } from 'svelte';
	import '../../../../lib/account/account.css';
	import ReauthDialog from '../../../../lib/account/ReauthDialog.svelte';
	import { Reauth } from '../../../../lib/account/reauth.svelte';
	import type { Host } from '../../../../lib/api/hosts';
	import { AUTH_KEY, type AuthStore } from '../../../../lib/auth/store.svelte';
	import '../../../../lib/enroll/enroll.css';
	import ReleaseGuide from '../../../../lib/enroll/ReleaseGuide.svelte';
	import Wizard from '../../../../lib/enroll/Wizard.svelte';
	import { WizardStore } from '../../../../lib/enroll/wizardStore.svelte';
	import '../../../../lib/hosts/hosts.css';
	import NotAvailable from '../../../../lib/shell/NotAvailable.svelte';

	const auth = getContext<AuthStore>(AUTH_KEY);
	const reauth = new Reauth(auth);
	const store = new WizardStore(auth, reauth);

	const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
	const param = $derived(page.url.searchParams.get('host'));
	const badParam = $derived(param !== null && !UUID.test(param));
	const canManage = $derived(auth.hasGlobal('enrollment.manage'));

	// Follow the address: a different ?host= (back/forward, a pasted link) restarts the wizard from the hub's state for that host.
	let started = false;
	$effect(() => {
		const p = param;
		if (auth.state !== 'signed_in' || !canManage || badParam) return;
		untrack(() => {
			if (started && (p ?? null) === (store.host?.id ?? null)) return;
			started = true;
			void store.init(p);
		});
	});

	onMount(() => {
		if (auth.state === 'signed_in' && canManage) void store.loadConfig();
		const onVisible = (): void => store.wake();
		document.addEventListener('visibilitychange', onVisible);
		return () => document.removeEventListener('visibilitychange', onVisible);
	});
	onDestroy(() => store.stop());

	// The address names the host from now on (a reload resumes). It is a shallow history update, not a navigation: a navigation would make
	// the shell move focus to <main>, away from the step the operator is working in.
	function created(h: Host): void {
		store.adopt(h);
		replaceState(`/servers/add?host=${encodeURIComponent(h.id)}`, {});
	}

	async function restart(): Promise<void> {
		await goto('/servers/add', { reset: false });
		await store.init(null);
		store.requestFocus();
	}
</script>

<svelte:head>
	<title>Dodaj serwer — SakuraOps</title>
</svelte:head>

{#if auth.state !== 'signed_in'}
	<NotAvailable
		title="Dodaj serwer"
		reason="Kreator wymaga logowania, a ten hub działa bez kont albo bez bazy danych. Nic nie zostało dodane."
	/>
{:else}
	<div class="ew-page">
		<h1>Dodaj serwer</h1>
		<p class="acc-lead"><a href="/servers">Wróć do listy serwerów</a></p>

		{#if !canManage}
			<section class="ew-card" aria-labelledby="ew-forbidden-h" data-testid="wizard-forbidden">
				<h2 id="ew-forbidden-h">Brak uprawnień</h2>
				<p>
					To konto nie ma uprawnienia enrollment.manage, więc nie może dodawać serwerów. To decyzja
					serwera, a nie błąd połączenia. Poproś administratora o odpowiednią rolę.
				</p>
			</section>
		{:else if badParam}
			<section class="ew-card" aria-labelledby="ew-bad-h" data-testid="wizard-bad-param">
				<h2 id="ew-bad-h">Nieprawidłowy adres</h2>
				<p>Parametr <code>host</code> nie jest identyfikatorem serwera.</p>
				<div class="acc-actions">
					<a class="acc-btn" href="/servers/add">Zacznij od początku</a>
				</div>
			</section>
		{:else if store.load === 'loading' || store.load === 'idle'}
			<p role="status" data-testid="wizard-loading">Wczytywanie stanu rejestracji…</p>
		{:else if store.load === 'notfound' || store.load === 'forbidden' || store.load === 'error'}
			<section class="ew-card" aria-labelledby="ew-err-h" data-testid="wizard-load-error">
				<h2 id="ew-err-h">
					{store.load === 'forbidden' ? 'Brak uprawnień' : 'Nie udało się wczytać serwera'}
				</h2>
				<p role="alert">{store.loadProblem?.message}</p>
				{#if store.loadProblem?.code}<p class="acc-detail">
						Kod: {store.loadProblem.code}{#if store.loadProblem.requestId}, identyfikator żądania:
							{store.loadProblem.requestId}{/if}
					</p>{/if}
				<div class="acc-actions">
					{#if store.load === 'error'}
						<button
							type="button"
							class="acc-btn"
							disabled={store.busy === 'refresh'}
							onclick={() => store.manualRefresh()}
						>
							Spróbuj ponownie
						</button>
					{/if}
					<a class="acc-btn" href="/servers/add">Zacznij od początku</a>
				</div>
			</section>
		{:else}
			<Wizard {auth} {store} {reauth} oncreated={created} onrestart={restart} />
		{/if}

		{#if canManage}
			<ReleaseGuide config={store.config} onretry={() => store.loadConfig()} />
		{/if}
	</div>
	<ReauthDialog {reauth} />
{/if}
