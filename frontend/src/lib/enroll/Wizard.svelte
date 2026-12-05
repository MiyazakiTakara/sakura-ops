<script lang="ts">
	// The "Dodaj serwer" wizard (NEXT-026). The stage shown is derived from what the hub says (model.ts); this component holds only the
	// text being typed. Keyboard focus moves to the heading of the new stage when the operator's own action changes it, and a polite live
	// region announces the changes the hub (or the host) makes without the operator doing anything. Nothing here authorises: the hub
	// refuses every call the account may not make, and its refusal is shown as such.
	import { tick } from 'svelte';
	import { formatDate } from '../account/format';
	import type { Reauth } from '../account/reauth.svelte';
	import type { Host } from '../api/hosts';
	import type { AuthStore } from '../auth/store.svelte';
	import AddHostForm from '../hosts/AddHostForm.svelte';
	import HostFactsCard from '../hosts/HostFactsCard.svelte';
	import StateBadge from '../hosts/StateBadge.svelte';
	import CommandBlock from './CommandBlock.svelte';
	import { BLOCKED, endedMessage, WAITING_CLAIM, WAITING_ONLINE } from './messages';
	import {
		buildCommands,
		checkFingerprint,
		HOST_PATHS,
		MISSING_LABEL,
		STAGES,
		stageIndex
	} from './model';
	import type { WizardStore } from './wizardStore.svelte';

	let {
		auth,
		store,
		reauth,
		oncreated,
		onrestart
	}: {
		auth: AuthStore;
		store: WizardStore;
		reauth: Reauth;
		oncreated: (h: Host) => void;
		onrestart: () => void;
	} = $props();

	const view = $derived(store.view);
	const current = $derived(stageIndex(view));
	const showToken = $derived(store.showingToken && store.issued !== null);

	let ttl = $state('900');
	let fingerprint = $state('');
	let fpError = $state<string | null>(null);
	let headingEl = $state<HTMLElement>();
	let fpEl = $state<HTMLInputElement>();
	let problemEl = $state<HTMLElement>();
	let confirmingRevoke = $state(false);

	// Focus follows the operator's own step, never the hub's (a poll must not steal the caret from a field being typed in).
	let seenTick = 0;
	$effect(() => {
		const t = store.focusTick;
		if (t === seenTick) return;
		seenTick = t;
		void tick().then(() => headingEl?.focus());
	});

	const heading = $derived.by(() => {
		if (view.stage === 'host') return '1. Dodaj serwer do rejestru';
		if (view.stage === 'blocked') return '2. Zaproszenie niemożliwe';
		if (view.stage === 'invite') return showToken ? '2. Zaproszenie wystawione' : '2. Zaproszenie';
		if (view.stage === 'command') return '3. Polecenie do uruchomienia na serwerze';
		if (view.stage === 'approve') return '4. Zatwierdź klucz serwera';
		return view.active ? '5. Serwer jest aktywny' : '5. Czekam na połączenie agenta';
	});

	const config = $derived(store.config.kind === 'ok' ? store.config.config : null);
	const commands = $derived(
		view.stage === 'command' && config && store.host
			? buildCommands(config, store.host.id, view.invite.id)
			: null
	);

	function minutesLeft(iso: string): string {
		const ms = Date.parse(iso) - store.now; // store.now is reactive: the text follows time
		if (!Number.isFinite(ms)) return '';
		if (ms <= 0) return 'termin minął, sprawdzam stan';
		const m = Math.ceil(ms / 60000);
		return `zostało około ${m} min`;
	}

	async function submitApprove(e: SubmitEvent): Promise<void> {
		e.preventDefault();
		if (store.busy) return;
		const c = checkFingerprint(fingerprint);
		if (!c.ok) {
			fpError = c.message;
			await tick();
			fpEl?.focus();
			return;
		}
		fpError = null;
		const ok = await store.approve(c.value);
		fingerprint = '';
		if (!ok) {
			await tick();
			(store.actionProblem ? problemEl : fpEl)?.focus();
		}
	}

	async function revokeOpen(): Promise<void> {
		confirmingRevoke = false;
		const ok = await store.revoke();
		if (!ok) {
			await tick();
			problemEl?.focus();
		}
	}
</script>

<div class="ew-page" data-testid="wizard" data-stage={view.stage}>
	<ol class="ew-steps" aria-label="Etapy dodawania serwera" data-testid="wizard-steps">
		{#each STAGES as s, i (s.id)}
			<li
				aria-current={i === current ? 'step' : undefined}
				data-done={i < current}
				data-testid="step-{s.id}"
			>
				<span class="ew-n">{i + 1}.</span>
				{s.label}{#if i < current}<span class="ew-sr"> (zakończony)</span>{/if}
			</li>
		{/each}
	</ol>

	<p class="ew-sr" role="status" aria-atomic="true" data-testid="wizard-live">
		{store.announcement}
	</p>

	{#if store.stale && store.loadProblem}
		<p class="acc-notice warn" role="status" data-testid="wizard-stale">
			{store.loadProblem.message}
			{#if store.loadProblem.code}<span class="acc-detail">
					Kod: {store.loadProblem.code}.
				</span>{/if}
		</p>
	{/if}

	<section class="ew-card" aria-labelledby="ew-h" data-testid="wizard-stage">
		<h2 id="ew-h" tabindex="-1" bind:this={headingEl}>{heading}</h2>

		{#if store.host && view.stage !== 'host'}
			<p data-testid="wizard-host">
				Serwer: <strong>{store.host.alias}</strong>, środowisko {store.host.env}, stan
				<StateBadge state={store.host.state} />, profil
				{#if store.host.profile}<code>
						{store.host.profile.slug}@{store.host.profile.version}
					</code>{:else}<span class="hs-none">brak</span>{/if}.
			</p>
		{/if}

		{#if store.actionProblem}
			<div
				class="acc-notice err"
				role="alert"
				tabindex="-1"
				bind:this={problemEl}
				data-testid="wizard-problem"
			>
				<p>{store.actionProblem.message}</p>
				{#if store.actionProblem.code}<p class="acc-detail">
						Kod: {store.actionProblem.code}{#if store.actionProblem.requestId}, identyfikator
							żądania:
							{store.actionProblem.requestId}{/if}
					</p>{/if}
			</div>
		{/if}

		<!-- 1. host -->
		{#if view.stage === 'host'}
			<p class="acc-lead">
				Krok 1 z 5. Serwer trafia do rejestru bez agenta i bez grup, ze stanem „oczekuje na agenta”.
				Nic nie jest instalowane ani uruchamiane na serwerze.
			</p>
			<AddHostForm {auth} {reauth} {oncreated} />

			<!-- blocked -->
		{:else if view.stage === 'blocked'}
			<p class="acc-notice err" data-testid="wizard-blocked">{BLOCKED[view.why]}</p>
			<div class="acc-actions">
				<button type="button" class="acc-btn" onclick={() => store.manualRefresh()}>
					Odśwież stan
				</button>
				<button type="button" class="acc-btn" onclick={onrestart}>Dodaj inny serwer</button>
			</div>

			<!-- 2. invite -->
		{:else if view.stage === 'invite' && showToken && store.issued}
			<p class="acc-notice warn" data-testid="token-warning">
				Ten token jest pokazany <strong>tylko teraz</strong>. Hub przechowuje wyłącznie jego skrót i
				nie pokaże go ponownie, także po odświeżeniu strony. Token znika z ekranu, gdy zaproszenie
				wygaśnie, zostanie użyte albo unieważnione. Nie wklejaj go do adresu URL, wiadomości ani
				historii powłoki. Skopiowany token zostaje w schowku systemu (a często w historii menedżera
				schowka): po wklejeniu na serwerze wyczyść schowek.
			</p>
			<CommandBlock
				label="Token zaproszenia"
				text={store.issued.token}
				testid="invite-token"
				large
			/>
			<p data-testid="invite-expiry">
				Zaproszenie ważne do <strong>{formatDate(store.issued.expiresAt)}</strong>
				({minutesLeft(store.issued.expiresAt)}). Jedno zaproszenie obsługuje jeden serwer i jedno
				użycie.
			</p>
			<div class="acc-actions">
				<button
					type="button"
					class="acc-btn acc-btn-primary"
					onclick={() => store.dismissToken()}
					data-testid="token-done"
				>
					Mam token, pokaż polecenie
				</button>
			</div>
		{:else if view.stage === 'invite'}
			{#if view.ended}
				<p class="acc-notice warn" data-testid="wizard-ended" data-ended={view.ended.kind}>
					{endedMessage(view.ended)}
				</p>
			{/if}
			<p class="acc-lead">
				Zaproszenie to jednorazowy token, który wpiszesz na serwerze. Skrót tokenu trafia do bazy,
				sam token zobaczysz tylko raz.
			</p>
			<form
				class="acc-form"
				onsubmit={(e) => {
					e.preventDefault();
					void store.issueInvite(Number(ttl));
				}}
				aria-busy={store.busy === 'invite'}
			>
				<label for="ew-ttl">Ważność zaproszenia</label>
				<select id="ew-ttl" class="acc-input" bind:value={ttl} aria-describedby="ew-ttl-h">
					<option value="300">5 minut</option>
					<option value="900">15 minut (domyślnie)</option>
					<option value="1800">30 minut</option>
					<option value="3600">1 godzina (maksimum)</option>
				</select>
				<p id="ew-ttl-h" class="acc-hint">
					Po tym czasie serwer nie zgłosi się już tym zaproszeniem. Po zgłoszeniu masz kolejne 30
					minut na zatwierdzenie.
				</p>
				<div class="acc-actions">
					<button
						type="submit"
						class="acc-btn acc-btn-primary"
						disabled={store.busy === 'invite'}
						data-testid="issue-invite"
					>
						{store.busy === 'invite' ? 'Wystawianie…' : 'Wystaw zaproszenie'}
					</button>
				</div>
			</form>

			<!-- 3. command -->
		{:else if view.stage === 'command'}
			<div class="ew-status" role="status" data-testid="wizard-waiting" data-tone="warn">
				<strong>Czekam na zgłoszenie serwera.</strong>
				<span>
					Zaproszenie ważne do {formatDate(view.invite.expiresAt)} ({minutesLeft(
						view.invite.expiresAt
					)}).
				</span>
			</div>
			<p>{WAITING_CLAIM}</p>
			<p class="acc-notice" data-testid="token-lost">
				Token tego zaproszenia był pokazany tylko raz. Jeśli go nie masz (np. odświeżyłeś stronę),
				nie da się go odzyskać: unieważnij zaproszenie i wystaw nowe.
			</p>

			{#if store.config.kind === 'loading'}
				<p role="status">Wczytywanie danych polecenia…</p>
			{:else if store.config.kind === 'forbidden'}
				<p class="acc-notice err" role="alert" data-testid="command-forbidden">
					Brak uprawnień do odczytu konfiguracji rejestracji (wymaga enrollment.manage). To decyzja
					serwera; polecenia nie da się zbudować.
				</p>
			{:else if store.config.kind === 'error'}
				<div class="acc-notice err" role="alert" data-testid="command-error">
					<p>
						Nie udało się wczytać konfiguracji rejestracji (kod: <code>{store.config.code}</code>).
						Nie pokazuję polecenia.
					</p>
					<div class="acc-actions">
						<button
							type="button"
							class="acc-btn acc-btn-sm"
							onclick={() => void store.loadConfig()}
						>
							Spróbuj ponownie
						</button>
					</div>
				</div>
			{:else if commands}
				<h3>Na serwerze, jako administrator</h3>
				<p class="acc-lead">
					Pliki wydania, klucz publiczny, weryfikator i certyfikaty CA połóż w <code>
						/root/sakuraops
					</code> kanałem niezależnym od panelu (patrz „Weryfikacja wydania” niżej). Najpierw uruchom
					sprawdzenie: niczego nie zmienia.
				</p>
				{#if commands.check}
					<CommandBlock label="1. Sprawdzenie (--check)" text={commands.check} testid="cmd-check" />
				{:else}
					<p class="acc-notice err" data-testid="cmd-check-missing">
						Polecenie sprawdzenia jest niepełne: hub nie ma skonfigurowanych wartości ({commands.missingForCheck
							.map((m) => MISSING_LABEL[m] ?? m)
							.join(', ')}). Nie pokazuję polecenia z lukami.
					</p>
				{/if}
				{#if commands.install}
					<CommandBlock
						label="2. Instalacja i rejestracja"
						text={commands.install}
						testid="cmd-install"
					/>
					<p>
						Token nie jest częścią polecenia. Instalator poprosi o niego na terminalu (bez echa):
						wklej go tam. Do automatyzacji dodaj <code>
							--yes --token-file {HOST_PATHS.tokenFile}
						</code> (zwykły plik root, tryb 0600, jedna linia). Na końcu instalator wypisze na konsoli
						odcisk klucza hosta: przepisz go w następnym kroku.
					</p>
				{:else}
					<p class="acc-notice err" data-testid="cmd-install-missing">
						Polecenie instalacji jest niepełne: hub nie ma skonfigurowanych wartości ({commands.missing
							.map((m) => MISSING_LABEL[m] ?? m)
							.join(', ')}). Uzupełnij plik informacji o rejestracji huba (<code>
							-enrollment-info-file
						</code>); nie pokazuję polecenia z lukami.
					</p>
					<p data-testid="cmd-ids">
						Do polecenia złożonego ręcznie według instrukcji: <code>
							--host-id {store.host?.id}
						</code>
						i <code>--invite-id {view.invite?.id}</code>.
					</p>
				{/if}
				{#each commands.notes as n (n)}
					<p class="acc-notice warn" data-testid="cmd-note">{n}</p>
				{/each}
			{/if}

			<div class="acc-actions">
				{#if confirmingRevoke}
					<button
						type="button"
						class="acc-btn acc-btn-danger"
						onclick={revokeOpen}
						disabled={store.busy === 'revoke'}
						data-testid="revoke-confirm"
					>
						Tak, unieważnij zaproszenie
					</button>
					<button type="button" class="acc-btn" onclick={() => (confirmingRevoke = false)}>
						Nie, zostaw
					</button>
				{:else}
					<button
						type="button"
						class="acc-btn"
						onclick={() => (confirmingRevoke = true)}
						data-testid="revoke-open"
					>
						Unieważnij zaproszenie i wystaw nowe
					</button>
				{/if}
			</div>

			<!-- 4. approve -->
		{:else if view.stage === 'approve'}
			<div class="ew-status" role="status" data-testid="wizard-claimed" data-tone="ok">
				<strong>Serwer zgłosił się z kluczem.</strong>
				<span>Czeka na Twoje porównanie odcisku.</span>
			</div>
			<dl class="hs-dl">
				<dt>Zgłoszenie z adresu</dt>
				<dd data-testid="claim-source">
					{#if view.invite.attempt?.sourceAddr}<code>
							{view.invite.attempt.sourceAddr}
						</code>{:else}<span class="hs-none">hub nie zapisał adresu</span>{/if}
					<span class="hs-none">Informacja, nie dowód tożsamości serwera.</span>
				</dd>
				<dt>Zgłoszone</dt>
				<dd>{view.invite.claimedAt ? formatDate(view.invite.claimedAt) : 'brak czasu'}</dd>
				<dt>Zgłoszenie ważne do</dt>
				<dd data-testid="claim-expiry">
					{view.invite.attempt ? formatDate(view.invite.attempt.expiresAt) : 'brak'}
					{#if view.invite.attempt}({minutesLeft(view.invite.attempt.expiresAt)}){/if}
				</dd>
				<dt>Błędne odciski</dt>
				<dd data-testid="mismatch-count">{view.invite.mismatches} z 3</dd>
			</dl>
			{#if view.invite.mismatches > 0}
				<p class="acc-notice warn" data-testid="mismatch-note">
					Wpisano już {view.invite.mismatches} błędny odcisk. Trzeci błędny odrzuci zgłoszenie i trzeba
					będzie wystawić nowe zaproszenie.
				</p>
			{/if}
			<p>
				Na konsoli serwera instalator wypisał odcisk klucza (<code>SHA256:</code> i 16 grup po
				cztery znaki). <strong>Przepisz go stamtąd.</strong> Panel celowo go nie pokazuje: porównanie
				ma być z kanałem, którego kontroler nie kontroluje, a nie kopią z tego ekranu.
			</p>
			<form
				class="acc-form"
				onsubmit={submitApprove}
				novalidate
				aria-busy={store.busy === 'approve'}
			>
				<label for="ew-fp">Odcisk klucza z konsoli serwera</label>
				<input
					id="ew-fp"
					class="acc-input ew-fp"
					type="text"
					autocomplete="off"
					autocapitalize="none"
					spellcheck="false"
					aria-describedby="ew-fp-h{fpError ? ' ew-fp-err' : ''}"
					aria-invalid={fpError ? 'true' : undefined}
					bind:value={fingerprint}
					bind:this={fpEl}
					data-testid="fingerprint-input"
				/>
				<p id="ew-fp-h" class="acc-hint">
					Wielkość liter, spacje, dwukropki i przedrostek SHA256: są obojętne.
				</p>
				{#if fpError}<p id="ew-fp-err" class="acc-field-error" data-testid="fingerprint-error">
						{fpError}
					</p>{/if}
				<div class="acc-actions">
					<button
						type="submit"
						class="acc-btn acc-btn-primary"
						disabled={store.busy === 'approve'}
						data-testid="approve"
					>
						{store.busy === 'approve' ? 'Zatwierdzanie…' : 'Zatwierdź klucz'}
					</button>
					{#if confirmingRevoke}
						<button
							type="button"
							class="acc-btn acc-btn-danger"
							onclick={revokeOpen}
							disabled={store.busy === 'revoke'}
							data-testid="revoke-confirm"
						>
							Tak, odrzuć zgłoszenie
						</button>
						<button type="button" class="acc-btn" onclick={() => (confirmingRevoke = false)}>
							Nie, zostaw
						</button>
					{:else}
						<button
							type="button"
							class="acc-btn"
							onclick={() => (confirmingRevoke = true)}
							data-testid="revoke-open"
						>
							Odrzuć zgłoszenie
						</button>
					{/if}
				</div>
			</form>

			<!-- 5. activate -->
		{:else if view.stage === 'activate'}
			{#if !view.active}
				<div class="ew-status" role="status" data-testid="wizard-waiting" data-tone="warn">
					<strong>Klucz zatwierdzony.</strong>
					<span>{WAITING_ONLINE}</span>
				</div>
				{#if view.invite?.attempt?.keyFingerprint}
					<p data-testid="approved-fingerprint">
						Zatwierdzony odcisk (zapis w rejestrze): <code>
							{view.invite.attempt.keyFingerprint}
						</code>
					</p>
				{/if}
			{:else}
				<div
					class="ew-status"
					role="status"
					data-testid="wizard-active"
					data-tone={view.online ? 'ok' : 'warn'}
				>
					<strong>Serwer jest aktywny.</strong>
					<span data-testid="agent-status">
						{#if view.online}Agent jest teraz połączony z bramą{#if store.agent?.agentVersion}
								(wersja {store.agent
									.agentVersion}){/if}.{:else if store.agent?.status === 'frozen'}Agent jest
							zamrożony po wykryciu drugiego strumienia tego samego certyfikatu; wymaga decyzji
							operatora na karcie serwera.{:else}Agent jest teraz rozłączony; to nie dowodzi, że
							serwer jest wyłączony.{/if}
					</span>
				</div>
			{/if}
			{#if store.host && view.active}
				{#key store.host.id}<HostFactsCard {auth} hostId={store.host.id} />{/key}
				<p class="acc-detail">
					Pierwsze informacje o systemie pojawią się po uruchomieniu zadania „Informacje o systemie”
					(linux-facts). Kreator niczego nie uruchamia sam.
				</p>
			{/if}
			<div class="acc-actions">
				{#if store.host}<a class="acc-btn acc-btn-primary" href="/servers/{store.host.id}">
						Otwórz kartę serwera
					</a>{/if}
				<button type="button" class="acc-btn" onclick={onrestart}>Dodaj kolejny serwer</button>
			</div>
		{/if}
	</section>
</div>
