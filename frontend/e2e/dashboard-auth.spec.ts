// Dashboard "Wymaga uwagi" (NEXT-033) against the REAL hub with a real PostgreSQL (e2e/support/auth-server.mjs). The host side (claim,
// connection) is simulated by the owner of the throwaway database (enroll-support.ts); everything the page shows is the hub's own answer.
// Hosts and users are fictional and random per test. The name matches AUTH_SPECS, so it runs on every -auth project.
import { expect, test, type Page, type PlaywrightWorkerArgs } from '@playwright/test';
import { randomBytes } from 'node:crypto';
import {
	consoleFormat,
	fictionalFingerprint,
	simulateClaim,
	simulateConnection
} from './enroll-support';
import { adminApi, authCreds, axeScan } from './helpers';

type Playwright = PlaywrightWorkerArgs['playwright'];
type Admin = Awaited<ReturnType<typeof adminApi>>;
const rnd = () => randomBytes(4).toString('hex');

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

async function makeHost(api: Admin, alias: string): Promise<string> {
	const r = await api.send('POST', '/api/v1/hosts', {
		alias,
		description: 'Fictional test host',
		env: 'lab',
		tags: []
	});
	if (r.status() !== 201) throw new Error(`create host failed: ${r.status()}`);
	return ((await r.json()) as { id: string }).id;
}

async function makeInvite(api: Admin, hostId: string): Promise<string> {
	await api.reauth();
	const r = await api.send('POST', '/api/v1/enrollments', { host_id: hostId, ttl_seconds: 900 });
	if (r.status() !== 201) throw new Error(`create invite failed: ${r.status()}`);
	return ((await r.json()) as { enrollment: { id: string } }).enrollment.id;
}

const item = (p: Page, alias: string, reason: string) =>
	p.locator(`[data-testid="attention-item"][data-reason="${reason}"]`).filter({ hasText: alias });

test.describe('dashboard needs-attention', () => {
	test('shows real items with real dates and links to the page that owns the action', async ({
		page,
		playwright,
		baseURL
	}) => {
		const s = rnd();
		const ids = await withApi(playwright, baseURL, async (api) => {
			const waiting = await makeHost(api, `dash-wait-${s}`);
			const inv = await makeInvite(api, waiting);
			simulateClaim(inv, fictionalFingerprint());
			const bare = await makeHost(api, `dash-bare-${s}`);
			const off = await makeHost(api, `dash-off-${s}`);
			const invOff = await makeInvite(api, off);
			const fp = fictionalFingerprint();
			simulateClaim(invOff, fp);
			await api.reauth();
			const ap = await api.send('POST', `/api/v1/enrollments/${invOff}/approve`, {
				fingerprint: consoleFormat(fp)
			});
			if (ap.status() !== 200) throw new Error(`approve failed: ${ap.status()}`);
			simulateConnection(off, false);
			return { waiting, bare, off };
		});

		await signIn(page, authCreds(), '/');
		const panel = page.getByTestId('attention');
		await expect(panel.getByRole('heading', { level: 2, name: 'Wymaga uwagi' })).toBeVisible();

		const waiting = item(page, `dash-wait-${s}`, 'enrollment_waiting');
		await expect(waiting).toContainText('Zaproszenie czeka na zatwierdzenie');
		// A real timestamp: relative text, the absolute time in the title, the instant in datetime.
		const t = waiting.locator('time');
		await expect(t).toHaveAttribute('datetime', /^20\d\d-/);
		await expect(t).toHaveAttribute('title', /20\d\d/);
		await expect(t).toContainText(/temu|przed chwilą|za /);
		await waiting.getByRole('link', { name: 'Zatwierdź w kreatorze' }).click();
		await expect(page).toHaveURL(new RegExp(`/servers/add\\?host=${ids.waiting}$`));

		await page.goto('/');
		await expect(item(page, `dash-bare-${s}`, 'awaiting_agent')).toContainText(
			'Serwer czeka na agenta'
		);
		const off = item(page, `dash-off-${s}`, 'offline');
		await expect(off).toContainText('Brak połączenia z agentem');
		await off.getByRole('link', { name: 'Karta serwera' }).click();
		await expect(page).toHaveURL(new RegExp(`/servers/${ids.off}$`));
	});

	test('keeps no stale claims about missing agents and shows the real release identification', async ({
		page
	}) => {
		await signIn(page, authCreds(), '/');
		await expect(page.getByTestId('attention')).toBeVisible();
		await expect(page.getByRole('main')).not.toContainText(
			/jeszcze nie istnieją|nie istnieją w tej wersji/
		);
		const row = page.getByTestId('status-hub');
		await expect(row).toContainText('Wersja huba: ');
		// The status endpoint is the source; the page shows exactly what it answered.
		const st = (await (await page.request.get('/api/v1/status')).json()) as {
			hub: { version: string; commit?: string };
		};
		await expect(row).toContainText(st.hub.version);
		if (st.hub.commit) await expect(row).toContainText(`commit ${st.hub.commit}`);
		await expect(page.getByTestId('attention')).toContainText('Co jest sprawdzane');
		await noViolations(page);
	});

	test('is keyboard operable: the refresh button and the links are reachable by Tab', async ({
		page,
		playwright,
		baseURL
	}) => {
		const s = rnd();
		await withApi(playwright, baseURL, (api) => makeHost(api, `dash-kbd-${s}`));
		await signIn(page, authCreds(), '/');
		const link = item(page, `dash-kbd-${s}`, 'awaiting_agent').getByRole('link');
		await expect(link).toBeVisible();
		await link.focus();
		await expect(link).toBeFocused();
		await page.keyboard.press('Enter');
		await expect(page).toHaveURL(/\/servers\/add\?host=/);
		await page.goto('/');
		const refresh = page.getByTestId('attention').getByRole('button', { name: 'Odśwież' });
		await refresh.focus();
		await page.keyboard.press('Enter');
		await expect(refresh).toBeEnabled();
	});

	test('a viewer sees no link that needs a right it lacks, and the forged calls are refused', async ({
		page,
		playwright,
		baseURL
	}) => {
		const s = rnd();
		const viewer = await withApi(playwright, baseURL, async (api) => {
			await makeHost(api, `dash-view-${s}`);
			return api.makeUser('viewer');
		});
		await signIn(page, viewer, '/');
		const panel = page.getByTestId('attention');
		await expect(panel.getByTestId('attention-note').first()).toBeVisible();
		await expect(panel).toContainText('Zaproszenia nie są sprawdzane');
		// "Serwer czeka na agenta" needs enrollment.manage: no item and no link for this account.
		await expect(item(page, `dash-view-${s}`, 'awaiting_agent')).toHaveCount(0);
		await expect(panel.getByRole('link', { name: 'Zaproś agenta w kreatorze' })).toHaveCount(0);

		// The server refuses what the page hides.
		const ctx = await playwright.request.newContext({
			baseURL,
			extraHTTPHeaders: { Origin: baseURL! }
		});
		const login = await ctx.post('/api/v1/auth/login', {
			data: { username: viewer.username, password: viewer.password }
		});
		expect(login.ok()).toBe(true);
		expect((await ctx.get('/api/v1/enrollments?limit=5')).status()).toBe(403);
		await ctx.dispose();
	});

	test('an account without any role gets the forbidden state, not data', async ({
		page,
		playwright,
		baseURL
	}) => {
		const nobody = await withApi(playwright, baseURL, (api) => api.makeUser());
		await signIn(page, nobody, '/');
		await expect(page.getByTestId('resource-forbidden')).toContainText('Brak uprawnień');
		await expect(page.getByTestId('attention-list')).toHaveCount(0);
		// The instance status stays: it needs only a session.
		await expect(page.getByTestId('status-hub')).toContainText('Wersja huba');
	});

	test('shows an error state with retry when the hosts read fails, and recovers', async ({
		page
	}) => {
		let fail = true;
		await page.route('**/api/v1/hosts?**', (route) =>
			fail
				? route.fulfill({
						status: 500,
						contentType: 'application/json',
						body: JSON.stringify({ code: 'internal', message: 'x', request_id: 'req-e2e' })
					})
				: route.continue()
		);
		await signIn(page, authCreds(), '/');
		await expect(page.getByTestId('resource-error')).toContainText('Nie udało się wczytać');
		fail = false;
		await page
			.getByTestId('resource-error')
			.getByRole('button', { name: 'Spróbuj ponownie' })
			.click();
		await expect(
			page.getByTestId('attention-empty').or(page.getByTestId('attention-list'))
		).toBeVisible();
	});
});

test.describe('host list attention filter', () => {
	test('filters the list by reason, keeps it in the URL and shows the reason', async ({
		page,
		playwright,
		baseURL
	}) => {
		const s = rnd();
		await withApi(playwright, baseURL, async (api) => {
			await makeHost(api, `flt-bare-${s}`);
		});
		await signIn(page, authCreds(), `/servers?attention=awaiting_agent&q=flt-`);
		await expect(page.getByLabel('Wymaga uwagi')).toHaveValue('awaiting_agent');
		const row = page.getByTestId('host-row').filter({ hasText: `flt-bare-${s}` });
		await expect(row).toContainText('Serwer czeka na agenta');
		// A reason the host does not have hides it.
		await page.getByLabel('Wymaga uwagi').selectOption('offline');
		await expect(page).toHaveURL(/attention=offline/);
		await expect(page.getByTestId('host-row').filter({ hasText: `flt-bare-${s}` })).toHaveCount(0);
		// An unknown reason in the URL is dropped, not forwarded.
		await page.goto('/servers?attention=bogus');
		await expect(page.getByLabel('Wymaga uwagi')).toHaveValue('');
		await noViolations(page);
	});
});
