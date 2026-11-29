<script lang="ts">
	import { getContext } from 'svelte';
	import '../../../lib/account/account.css';
	import PasswordForm from '../../../lib/account/PasswordForm.svelte';
	import ReauthDialog from '../../../lib/account/ReauthDialog.svelte';
	import { Reauth } from '../../../lib/account/reauth.svelte';
	import TokensSection from '../../../lib/account/TokensSection.svelte';
	import NotAvailable from '../../../lib/shell/NotAvailable.svelte';
	import { AUTH_KEY, type AuthStore } from '../../../lib/auth/store.svelte';

	const auth = getContext<AuthStore>(AUTH_KEY);
	const reauth = new Reauth(auth);
</script>

<svelte:head>
	<title>Konto — SakuraOps</title>
</svelte:head>

{#if auth.state === 'signed_in'}
	<div class="acc-page">
		<h1>Konto</h1>
		<p class="acc-lead">
			Zalogowano jako <strong data-testid="account-page-user">{auth.username}</strong>.
		</p>

		<section class="acc-section" aria-labelledby="pw-h">
			<h2 id="pw-h">Zmiana hasła</h2>
			<PasswordForm {auth} forced={auth.mustChangePassword} />
		</section>

		{#if !auth.mustChangePassword}
			<TokensSection {auth} {reauth} />
		{/if}
	</div>
	<ReauthDialog {reauth} />
{:else}
	<NotAvailable
		title="Konto"
		reason="Konta użytkowników są niedostępne, bo logowanie nie jest skonfigurowane na tym hubie."
	/>
{/if}
