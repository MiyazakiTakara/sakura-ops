// "Dodaj serwer" wizard (NEXT-026) against the REAL hub with a real PostgreSQL (e2e/support/auth-server.mjs). The host side is simulated by the owner
// of the throwaway database (enroll-support.ts): no agent, enrollment listener or gateway runs here. Everything else (the invite, its token, the
// approval with its mismatch counting, the activation by the database trigger, the derived expiry) is the hub's own. Hosts, users and
// fingerprints are fictional and random per test. The name matches AUTH_SPECS, so it runs on every -auth project (no trace, no video).
import { expect, test, type Page, type PlaywrightWorkerArgs } from '@playwright/test';
import { randomBytes } from 'node:crypto';
import {
	ageUnclaimedInvite,
	consoleFormat,
	fictionalFingerprint,
	simulateClaim,
	simulateConnection
} from './enroll-support';
import { adminApi, authCreds, axeScan, openShellTerminal, outputText, run } from './helpers';

type Playwright = PlaywrightWorkerArgs['playwright'];
type Admin = Awaited<ReturnType<typeof adminApi>>;
const rnd = () => randomBytes(4).toString('hex');

/**
 * axe on the current stage. Firefox 159 crashes its content process now and then under axe (see FIREFOX_AXE_CRASH_RULES in helpers.ts); this
 * spec scans several stages in one test, which makes a crash near-certain there. No single rule crashes it on this page (all of them were run
 * alone, twice each), so it is the number of scans per page that does, and Firefox therefore runs the flow without axe here while Chromium
 * and WebKit scan every stage. docs/dev/e2e.md has the follow-up (retry on a newer Playwright/Firefox pair).
 */
async function noViolations(page: Page): Promise<void> {
	if (page.context().browser()?.browserType().name() === 'firefox') return;
	const r = await axeScan(page).analyze();
	expect(
		r.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(', ')}`)
	).toEqual([]);
}

async function signIn(
	page: Page,
	c: { username: string; password: string },
	path: string
): Promise<void> {
	await page.goto(path);
	await page.getByLabel('Nazwa użytkownika', { exact: true }).fill(c.username);
	await page.getByLabel('Hasło', { exact: true }).fill(c.password);
	await page.getByLabel('Hasło', { exact: true }).press('Enter');
	await expect(page.getByTestId('account-username')).toHaveText(c.username);
}

async function confirmWithPassword(page: Page): Promise<void> {
	const dlg = page.getByRole('dialog', { name: 'Potwierdź hasło' });
	await expect(dlg).toBeVisible();
	await dlg.getByLabel('Twoje hasło').fill(authCreds().password);
	await dlg.getByRole('button', { name: 'Potwierdź' }).click();
	await expect(dlg).toHaveCount(0);
}

/** Looks at the hub at once (what the page does when it returns to the foreground) instead of waiting out the backoff. */
async function nudge(page: Page): Promise<void> {
	await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
}

async function withApi<T>(
	playwright: Playwright,
	baseURL: string | undefined,
	fn: (api: Admin) => Promise<T>
): Promise<T> {
	const api = await adminApi(playwright, baseURL!);
	try {
		return await fn(api);
	} finally {
		await api.dispose();
	}
}

async function makeHost(api: Admin): Promise<{ id: string; alias: string }> {
	const alias = `wz-${rnd()}`;
	const r = await api.send('POST', '/api/v1/hosts', {
		alias,
		description: 'Fictional wizard host',
		env: 'lab',
		tags: []
	});
	if (r.status() !== 201) throw new Error(`create host failed: ${r.status()}`);
	return { id: ((await r.json()) as { id: string }).id, alias };
}

async function makeInvite(api: Admin, hostId: string): Promise<{ id: string; token: string }> {
	await api.reauth();
	const r = await api.send('POST', '/api/v1/enrollments', { host_id: hostId, ttl_seconds: 900 });
	if (r.status() !== 201) throw new Error(`create invite failed: ${r.status()}`);
	const b = (await r.json()) as { enrollment: { id: string }; token: string };
	return { id: b.enrollment.id, token: b.token };
}

const stage = (p: Page) => p.getByTestId('wizard');
const heading = (p: Page, name: string | RegExp) =>
	p.getByRole('heading', { level: 2, name }).first();

/** Opens the wizard for a host created through the API, as the signed-in administrator. */
async function openFor(page: Page, hostId: string): Promise<void> {
	await signIn(page, authCreds(), `/servers/add?host=${hostId}`);
	await expect(stage(page)).toBeVisible();
}

test.describe('the whole flow', () => {
	test('host, invite, command, claim, wrong then right fingerprint, activation', async ({
		browser,
		playwright,
		baseURL
	}) => {
		void playwright;
		const ctx = await browser.newContext({ baseURL });
		const page = await ctx.newPage();
		// Only Chromium lets a test grant the clipboard; the other families check the copy button's honest answer instead.
		const canClipboard = browser.browserType().name() === 'chromium';
		if (canClipboard) {
			await ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: baseURL });
		}
		const alias = `wz-${rnd()}`;
		try {
			// --- 1. host ---------------------------------------------------------------------------------------------------------
			await signIn(page, authCreds(), '/servers');
			await page.getByRole('link', { name: 'Dodaj serwer' }).click();
			await expect(heading(page, /1\. Dodaj serwer do rejestru/)).toBeVisible();
			await expect(page.getByTestId('step-host')).toHaveAttribute('aria-current', 'step');
			await noViolations(page);
			await page.getByLabel('Alias', { exact: true }).fill(alias);
			await page.getByRole('button', { name: 'Zapisz serwer i dalej' }).click();
			await expect(page).toHaveURL(/\/servers\/add\?host=[0-9a-f-]{36}$/);
			const hostId = /host=([0-9a-f-]{36})/.exec(page.url())![1]!;
			await expect(page.getByTestId('wizard-host')).toContainText('linux-basic');

			// --- 2. invite: the token is shown once --------------------------------------------------------------------------------
			await expect(heading(page, '2. Zaproszenie')).toBeFocused();
			await expect(page.getByTestId('step-invite')).toHaveAttribute('aria-current', 'step');
			await expect(page.getByTestId('step-host')).toContainText('zakończony');
			await page.getByLabel('Ważność zaproszenia').selectOption('1800');
			await page.getByTestId('issue-invite').click();
			await confirmWithPassword(page);
			await expect(heading(page, '2. Zaproszenie wystawione')).toBeFocused();
			const token = await page.getByTestId('invite-token').inputValue();
			expect(token).toMatch(/^enr_[A-Za-z0-9_-]{43}$/);
			await expect(page.getByTestId('token-warning')).toContainText('tylko teraz');
			await expect(page.getByTestId('invite-expiry')).toContainText('Zaproszenie ważne do');
			await expect(page.getByTestId('wizard-live')).toContainText(
				'Token jest pokazany tylko teraz'
			);
			await page.getByTestId('invite-token-copy').click();
			const copied = page.getByTestId('invite-token-copy-result');
			if (canClipboard) {
				await expect(copied).toHaveText('Skopiowano do schowka.');
				expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(token);
			} else {
				// Firefox and WebKit refuse the clipboard in automation: the answer must be one of the two honest ones.
				await expect(copied).toHaveText(/Skopiowano do schowka\.|Schowek jest niedostępny/);
			}
			await noViolations(page);

			// --- 3. command: --check first, no token in it, nothing invented ------------------------------------------------------
			await page.getByTestId('token-done').click();
			await expect(heading(page, /3\. Polecenie do uruchomienia/)).toBeFocused();
			await expect(page.getByTestId('wizard-waiting')).toContainText(
				'Czekam na zgłoszenie serwera'
			);
			const check = await page.getByTestId('cmd-check').inputValue();
			const install = await page.getByTestId('cmd-install').inputValue();
			expect(check).toContain('sudo sh /root/sakuraops/sakuraops-enroll.sh --check');
			expect(check).not.toContain('--host-id');
			expect(install).toContain(`--host-id ${hostId}`);
			expect(install).toContain('--controller https://enroll.example.test:9444');
			expect(install).toContain('--gateway-address gw.example.test:8443');
			expect(install).toMatch(/--trust-key ed25519:[0-9a-f]{32}=07{1}[0-9a-f]{62}/);
			expect(install).toMatch(/--invite-id [0-9a-f-]{36}/);
			// No release key and no verifier pin are configured on this hub: the command has neither, and says so.
			expect(install).not.toContain('--release-key-id');
			expect(install).not.toContain('--verifier-sha256');
			await expect(page.getByTestId('cmd-note').first()).toBeVisible();
			await expect(page.getByTestId('cmd-ids')).toHaveCount(0); // the ids for a hand-made command appear only when the hub cannot build it
			expect(check + install).not.toContain(token);
			await expect(page.getByText(token)).toHaveCount(0);
			expect(await page.content()).not.toContain(token);
			await noViolations(page);

			// A reload resumes from the server: same stage, and the token is gone for good.
			await page.reload();
			await expect(stage(page)).toHaveAttribute('data-stage', 'command');
			await expect(page.getByTestId('token-lost')).toBeVisible();
			expect(await page.content()).not.toContain(token);

			// --- 4. the host claims; the panel notices and does NOT show the fingerprint ------------------------------------------
			const enrollmentId = /--invite-id ([0-9a-f-]{36})/.exec(install)![1]!;
			const fp = fictionalFingerprint();
			simulateClaim(enrollmentId, fp, '192.0.2.44');
			await nudge(page);
			await expect(heading(page, '4. Zatwierdź klucz serwera')).toBeVisible();
			await expect(page.getByTestId('claim-source')).toContainText('192.0.2.44');
			await expect(page.getByTestId('mismatch-count')).toHaveText('0 z 3');
			await expect(page.getByTestId('wizard-live')).toContainText('192.0.2.44');
			const body = (await page.content()).toLowerCase();
			expect(body).not.toContain(fp);
			await expect(page.getByTestId('fingerprint-input')).toBeEmpty();
			await noViolations(page);

			// A reload in the middle keeps the stage.
			await page.reload();
			await expect(stage(page)).toHaveAttribute('data-stage', 'approve');
			await expect(page.getByTestId('claim-source')).toContainText('192.0.2.44');

			// --- 5. approval: a shape error is local, a wrong value is counted by the hub, the right one passes -------------------
			await page.getByTestId('fingerprint-input').fill('not a fingerprint');
			await page.getByTestId('approve').click();
			await expect(page.getByTestId('fingerprint-error')).toContainText('Nic nie wysłano');
			await expect(page.getByTestId('mismatch-count')).toHaveText('0 z 3');
			await expect(page.getByTestId('fingerprint-input')).toBeFocused();

			await page.getByTestId('fingerprint-input').fill(consoleFormat(fictionalFingerprint()));
			await page.getByTestId('approve').click();
			await expect(page.getByTestId('wizard-problem')).toContainText('Błędne próby: 1 z 3');
			await expect(page.getByTestId('wizard-problem')).toContainText('fingerprint_mismatch');
			await expect(page.getByTestId('mismatch-count')).toHaveText('1 z 3');
			await expect(page.getByTestId('fingerprint-input')).toBeEmpty();

			await page.getByTestId('fingerprint-input').fill(consoleFormat(fp));
			await page.getByTestId('approve').click();
			await expect(heading(page, '5. Czekam na połączenie agenta')).toBeFocused();
			await expect(page.getByTestId('wizard-waiting')).toContainText('Klucz zatwierdzony');
			await expect(page.getByTestId('approved-fingerprint')).toContainText(`sha256:${fp}`);
			await expect(page.getByTestId('wizard-live')).toContainText('Odcisk zgodny');
			await noViolations(page);

			// --- 6. the first connection: the database trigger makes it active; the panel notices on its own -----------------------
			simulateConnection(hostId, true);
			await expect(heading(page, '5. Serwer jest aktywny')).toBeVisible({ timeout: 30_000 });
			await expect(page.getByTestId('agent-status')).toContainText('połączony');
			await expect(page.getByTestId('wizard-live')).toContainText('Agent jest połączony');
			// Facts: none yet, said as such (the wizard runs nothing by itself).
			await expect(page.getByTestId('facts-none')).toBeVisible();
			await expect(page.getByRole('link', { name: 'Otwórz kartę serwera' })).toHaveAttribute(
				'href',
				`/servers/${hostId}`
			);
			await noViolations(page);
			// Active and online: nothing moves any more, the page stops asking.
			let asked = 0;
			page.on('request', (r) => {
				if (r.url().includes('/api/v1/enrollments?host_id=')) asked++;
			});
			await page.waitForTimeout(4000);
			expect(asked).toBe(0);
		} finally {
			await ctx.close();
		}
	});
});

test.describe('negative cases', () => {
	test('three wrong fingerprints reject the enrollment; a new invite starts over', async ({
		page,
		playwright,
		baseURL
	}) => {
		const { host, invite } = await withApi(playwright, baseURL, async (api) => {
			const host = await makeHost(api);
			return { host, invite: await makeInvite(api, host.id) };
		});
		simulateClaim(invite.id, fictionalFingerprint());
		await openFor(page, host.id);
		await expect(stage(page)).toHaveAttribute('data-stage', 'approve');
		for (let n = 1; n <= 2; n++) {
			await page.getByTestId('fingerprint-input').fill(fictionalFingerprint());
			await page.getByTestId('approve').click();
			if (n === 1) await confirmWithPassword(page);
			await expect(page.getByTestId('mismatch-count')).toHaveText(`${n} z 3`);
		}
		await expect(page.getByTestId('mismatch-note')).toContainText('Trzeci błędny odrzuci');
		await page.getByTestId('fingerprint-input').fill(fictionalFingerprint());
		await page.getByTestId('approve').click();
		await expect(stage(page)).toHaveAttribute('data-stage', 'invite');
		await expect(page.getByTestId('wizard-ended')).toHaveAttribute('data-ended', 'rejected');
		await expect(page.getByTestId('wizard-ended')).toContainText('trzech błędnych odciskach');
		await expect(page.getByTestId('wizard-problem')).toContainText('enrollment_rejected');
		await noViolations(page);
		// Reload: the rejection is the hub's record, not a screen state.
		await page.reload();
		await expect(page.getByTestId('wizard-ended')).toHaveAttribute('data-ended', 'rejected');
		// A new invite works (the rejected one no longer counts as open).
		await page.getByTestId('issue-invite').click();
		await expect(page.getByTestId('invite-token')).toBeVisible();
	});

	test('an expired invite is reported as expired, with what to do', async ({
		page,
		playwright,
		baseURL
	}) => {
		const { host, invite } = await withApi(playwright, baseURL, async (api) => {
			const host = await makeHost(api);
			return { host, invite: await makeInvite(api, host.id) };
		});
		await openFor(page, host.id);
		await expect(stage(page)).toHaveAttribute('data-stage', 'command');
		ageUnclaimedInvite(invite.id);
		await nudge(page);
		await expect(stage(page)).toHaveAttribute('data-stage', 'invite');
		await expect(page.getByTestId('wizard-ended')).toHaveAttribute('data-ended', 'expired');
		await expect(page.getByTestId('wizard-ended')).toContainText('wygasło, zanim serwer go użył');
		await expect(page.getByTestId('wizard-live')).toContainText('wygasło');
		await noViolations(page);
	});

	test('a lost token: the open invite cannot be shown again and is revoked to start over', async ({
		page,
		playwright,
		baseURL
	}) => {
		const { host, invite } = await withApi(playwright, baseURL, async (api) => {
			const host = await makeHost(api);
			return { host, invite: await makeInvite(api, host.id) };
		});
		await openFor(page, host.id);
		await expect(page.getByTestId('token-lost')).toBeVisible();
		expect(await page.content()).not.toContain(invite.token);
		await page.getByTestId('revoke-open').click();
		await page.getByTestId('revoke-confirm').click();
		await confirmWithPassword(page);
		await expect(page.getByTestId('wizard-ended')).toHaveAttribute('data-ended', 'revoked');
		await expect(page.getByTestId('wizard-ended')).toContainText('omyłkowo');
		await page.getByTestId('issue-invite').click();
		await expect(page.getByTestId('invite-token')).toBeVisible();
	});

	test('an account without enrollment.manage gets the forbidden state and no forms', async ({
		browser,
		playwright,
		baseURL
	}) => {
		const user = await withApi(playwright, baseURL, (api) => api.makeUser('viewer'));
		const ctx = await browser.newContext({ baseURL });
		const page = await ctx.newPage();
		let enrollmentCalls = 0;
		page.on('request', (r) => {
			if (/\/api\/v1\/(enrollments|enrollment-config)/.test(r.url())) enrollmentCalls++;
		});
		try {
			await signIn(page, user, '/servers/add');
			await expect(page.getByTestId('wizard-forbidden')).toBeVisible();
			await expect(page.getByRole('button', { name: 'Zapisz serwer i dalej' })).toHaveCount(0);
			await expect(page.getByTestId('release-guide')).toHaveCount(0);
			await noViolations(page);
			expect(enrollmentCalls).toBe(0);
			// The hub refuses the same calls on its own, whatever the page does.
			const cfg = await page.request.get('/api/v1/enrollment-config');
			expect(cfg.status()).toBe(403);
			const list = await page.request.get('/api/v1/enrollments');
			expect(list.status()).toBe(403);
		} finally {
			await ctx.close();
		}
	});

	test('a de-enrolled host (agent identity revoked) is offered a new invite, not shown as active', async ({
		page,
		playwright,
		baseURL
	}) => {
		const host = await withApi(playwright, baseURL, async (api) => {
			const host = await makeHost(api);
			const invite = await makeInvite(api, host.id);
			const fp = fictionalFingerprint();
			simulateClaim(invite.id, fp);
			await api.reauth();
			const ap = await api.send('POST', `/api/v1/enrollments/${invite.id}/approve`, {
				fingerprint: consoleFormat(fp)
			});
			if (ap.status() !== 200) throw new Error(`approve failed: ${ap.status()}`);
			simulateConnection(host.id, true);
			const ag = (await (await api.send('GET', `/api/v1/hosts/${host.id}/agent`)).json()) as {
				identities: { identity: { agent_id: string } }[];
			};
			await api.reauth();
			const rv = await api.send(
				'POST',
				`/api/v1/agents/${ag.identities[0]!.identity.agent_id}/revoke`,
				{ reason: 'decommissioned' }
			);
			if (rv.status() !== 200) throw new Error(`revoke failed: ${rv.status()}`);
			return host;
		});
		// The host card offers the way back to the wizard for an active host that has only revoked identities.
		await signIn(page, authCreds(), `/servers/${host.id}`);
		const reregister = page.getByTestId('resume-wizard');
		await expect(reregister).toBeVisible();
		await expect(reregister).toHaveAttribute('href', `/servers/add?host=${host.id}`);
		await expect(reregister).toContainText('Zarejestruj agenta ponownie');
		await reregister.click();
		await expect(stage(page)).toBeVisible();
		await expect(stage(page)).toHaveAttribute('data-stage', 'invite');
		await expect(page.getByTestId('wizard-ended')).toHaveAttribute('data-ended', 'deenrolled');
		await expect(heading(page, '5. Serwer jest aktywny')).toHaveCount(0);
		await page.getByTestId('issue-invite').click();
		await confirmWithPassword(page);
		await expect(page.getByTestId('invite-token')).toBeVisible();
	});

	test('a suspended host that was de-enrolled gets no wizard link and the wizard says it is suspended', async ({
		page,
		playwright,
		baseURL
	}) => {
		const host = await withApi(playwright, baseURL, async (api) => {
			const host = await makeHost(api);
			const invite = await makeInvite(api, host.id);
			const fp = fictionalFingerprint();
			simulateClaim(invite.id, fp);
			await api.reauth();
			const ap = await api.send('POST', `/api/v1/enrollments/${invite.id}/approve`, {
				fingerprint: consoleFormat(fp)
			});
			if (ap.status() !== 200) throw new Error(`approve failed: ${ap.status()}`);
			simulateConnection(host.id, true);
			const ag = (await (await api.send('GET', `/api/v1/hosts/${host.id}/agent`)).json()) as {
				identities: { identity: { agent_id: string } }[];
			};
			await api.reauth();
			const rv = await api.send(
				'POST',
				`/api/v1/agents/${ag.identities[0]!.identity.agent_id}/revoke`,
				{ reason: 'decommissioned' }
			);
			if (rv.status() !== 200) throw new Error(`revoke failed: ${rv.status()}`);
			await api.reauth();
			const sp = await api.send('POST', `/api/v1/hosts/${host.id}/suspend`, { reason: 'other' });
			if (sp.status() !== 200) throw new Error(`suspend failed: ${sp.status()}`);
			return host;
		});
		await signIn(page, authCreds(), `/servers/${host.id}`);
		await expect(page.getByTestId('host-agent')).toBeVisible();
		await expect(page.getByTestId('resume-wizard')).toHaveCount(0);
		await page.goto(`/servers/add?host=${host.id}`);
		await expect(stage(page)).toHaveAttribute('data-stage', 'blocked');
		await expect(heading(page, '5. Serwer jest aktywny')).toHaveCount(0);
	});

	test('the host card links a pending host back to the wizard, but not an active host with an active agent', async ({
		page,
		playwright,
		baseURL
	}) => {
		const { host, active } = await withApi(playwright, baseURL, async (api) => {
			const host = await makeHost(api);
			const active = await makeHost(api);
			const invite = await makeInvite(api, active.id);
			const fp = fictionalFingerprint();
			simulateClaim(invite.id, fp);
			await api.reauth();
			const ap = await api.send('POST', `/api/v1/enrollments/${invite.id}/approve`, {
				fingerprint: consoleFormat(fp)
			});
			if (ap.status() !== 200) throw new Error(`approve failed: ${ap.status()}`);
			simulateConnection(active.id, true);
			return { host, active };
		});
		await signIn(page, authCreds(), `/servers/${active.id}`);
		await expect(page.getByTestId('host-agent')).toBeVisible();
		await expect(page.getByTestId('resume-wizard')).toHaveCount(0);
		await page.goto(`/servers/${host.id}`);
		const link = page.getByTestId('resume-wizard');
		await expect(link).toBeVisible();
		await expect(link).toHaveAttribute('href', `/servers/add?host=${host.id}`);
		await link.click();
		await expect(page).toHaveURL(new RegExp(`/servers/add\\?host=${host.id}$`));
		await expect(stage(page)).toBeVisible();
	});

	test('a host that does not exist is not found, and a malformed address is refused', async ({
		page
	}) => {
		await signIn(page, authCreds(), '/servers/add?host=00000000-0000-4000-8000-000000000000');
		await expect(page.getByTestId('wizard-load-error')).toContainText(
			'Nie znaleziono tego serwera'
		);
		await page.goto('/servers/add?host=not-an-id');
		await expect(page.getByTestId('wizard-bad-param')).toBeVisible();
	});
});

test.describe('release instructions and layout', () => {
	test('says explicitly that no release key is configured, and shows the CA fingerprints', async ({
		page
	}) => {
		await signIn(page, authCreds(), '/servers/add');
		const g = page.getByTestId('release-guide');
		await expect(g).toBeVisible();
		await expect(page.getByTestId('release-key')).toHaveAttribute('data-configured', 'false');
		await expect(page.getByTestId('release-key')).toContainText(
			'Nie skonfigurowano klucza wydania'
		);
		await expect(g).not.toContainText('rel-ed25519');
		await expect(page.getByTestId('release-verifier')).toHaveAttribute('data-configured', 'false');
		const cmds = await page.getByTestId('release-commands').inputValue();
		expect(cmds).toContain('sha256sum /root/sakuraops/sakuraops-release');
		// No verifier pin in this configuration: the verifier is not offered to be run as root; the note points to --check.
		expect(cmds).not.toContain(' verify ');
		await expect(page.getByTestId('release-note').first()).toContainText('nobody');
		await expect(page.getByTestId('release-ca')).toContainText('a'.repeat(64));
		await noViolations(page);
	});

	test('reflows at 200% and 400% zoom equivalents without horizontal scrolling, with the command visible', async ({
		page,
		playwright,
		baseURL
	}) => {
		const { host } = await withApi(playwright, baseURL, async (api) => {
			const host = await makeHost(api);
			return { host, invite: await makeInvite(api, host.id) };
		});
		await signIn(page, authCreds(), '/');
		for (const width of [640, 320]) {
			await page.setViewportSize({ width, height: 700 });
			await page.goto(`/servers/add?host=${host.id}`);
			await expect(stage(page)).toBeVisible();
			await expect(page.getByTestId('cmd-install')).toBeVisible();
			const overflow = await page.evaluate(
				() => document.documentElement.scrollWidth - document.documentElement.clientWidth
			);
			expect(overflow, `horizontal overflow at ${width}px`).toBeLessThanOrEqual(0);
			await noViolations(page);
		}
	});

	test('the approved stage (a 64-digit fingerprint on screen) does not overflow at 320 px (NEXT-029)', async ({
		page,
		playwright,
		baseURL
	}) => {
		const { host, invite } = await withApi(playwright, baseURL, async (api) => {
			const host = await makeHost(api);
			return { host, invite: await makeInvite(api, host.id) };
		});
		const fp = fictionalFingerprint();
		simulateClaim(invite.id, fp);
		await signIn(page, authCreds(), '/');
		await page.setViewportSize({ width: 320, height: 700 });
		await page.goto(`/servers/add?host=${host.id}`);
		await page.getByTestId('fingerprint-input').fill(consoleFormat(fp));
		await page.getByTestId('approve').click();
		await confirmWithPassword(page);
		await expect(page.getByTestId('approved-fingerprint')).toContainText(`sha256:${fp}`);
		const overflow = await page.evaluate(
			() => document.documentElement.scrollWidth - document.documentElement.clientWidth
		);
		expect(overflow, 'horizontal overflow at 320px').toBeLessThanOrEqual(0);
		await noViolations(page);
	});

	test('keyboard only: the host form, the invite and the approval need no pointer', async ({
		page,
		playwright,
		baseURL
	}) => {
		const { host, invite } = await withApi(playwright, baseURL, async (api) => {
			const host = await makeHost(api);
			return { host, invite: await makeInvite(api, host.id) };
		});
		simulateClaim(invite.id, fictionalFingerprint());
		await openFor(page, host.id);
		await expect(stage(page)).toHaveAttribute('data-stage', 'approve');
		const input = page.getByTestId('fingerprint-input');
		await input.focus();
		await page.keyboard.type('zz');
		await page.keyboard.press('Enter'); // submits the form: a shape error, answered locally
		await expect(page.getByTestId('fingerprint-error')).toBeVisible();
		await expect(input).toBeFocused();
		// Tab order inside the stage reaches the approve button and the reject button.
		await page.keyboard.press('Tab');
		await expect(page.getByTestId('approve')).toBeFocused();
		await page.keyboard.press('Tab');
		await expect(page.getByTestId('revoke-open')).toBeFocused();
	});
});

test.describe('skr parity', () => {
	test('enrollment release and command in the terminal match the wizard', async ({
		page,
		playwright,
		baseURL
	}) => {
		const { host, invite } = await withApi(playwright, baseURL, async (api) => {
			const host = await makeHost(api);
			return { host, invite: await makeInvite(api, host.id) };
		});
		void host;
		await signIn(page, authCreds(), '/');
		await openShellTerminal(page, '/');
		await run(page, 'enrollment release');
		await expect.poll(() => outputText(page)).toContain('Nie skonfigurowano klucza wydania');
		await run(page, `enrollment command ${invite.id}`);
		await expect.poll(() => outputText(page)).toContain('--invite-id');
		const out = await outputText(page);
		expect(out).toContain('--host-id');
		expect(out).not.toContain(invite.token);
	});
});
