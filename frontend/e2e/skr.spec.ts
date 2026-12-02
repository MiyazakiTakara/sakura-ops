// The skr terminal against the REAL hub with a real PostgreSQL (project chromium-auth): real
// commands backed by real APIs, permissions decided by the server, logout through the terminal.
// Users are fictional and created through the real API; passwords carry the e2e marker.
import { expect, test, type Browser, type Page } from '@playwright/test';
import { mkdirSync } from 'node:fs';
import { adminApi, authCreds, axeScan, outputText, run, termInput, termText } from './helpers';

async function shot(page: Page, name: string): Promise<void> {
	const dir = process.env.SAKURAOPS_E2E_SHOTS_DIR;
	if (!dir) return;
	mkdirSync(dir, { recursive: true });
	await page.screenshot({ path: `${dir}/${name}.png` });
}

async function signInAndOpen(page: Page, u: { username: string; password: string }): Promise<void> {
	await page.goto('/');
	await page.getByLabel('Nazwa użytkownika', { exact: true }).fill(u.username);
	await page.getByLabel('Hasło', { exact: true }).fill(u.password);
	await page.getByLabel('Hasło', { exact: true }).press('Enter');
	await expect(page.getByTestId('account-username')).toHaveText(u.username);
	await page.getByRole('button', { name: 'Terminal' }).click();
	await page.locator('.xterm-rows').getByText('skr >').first().waitFor();
	await termInput(page).focus();
}

async function userPage(browser: Browser, baseURL: string | undefined) {
	const ctx = await browser.newContext({ baseURL });
	return { ctx, page: await ctx.newPage() };
}

test.describe('skr with a session', () => {
	test('whoami, status, settings show, groups list/show, tokens list: real data', async ({
		browser,
		playwright,
		baseURL
	}) => {
		const api = await adminApi(playwright, baseURL!);
		const viewer = await api.makeUser('viewer');
		await api.reauth();
		const g = await api.send('POST', '/api/v1/groups', { name: 'skr-e2e-grupa' });
		expect(g.status()).toBe(201);
		const gid = ((await g.json()) as { id: string }).id;
		const { ctx, page } = await userPage(browser, baseURL);
		try {
			await signInAndOpen(page, viewer);
			await expect.poll(() => termText(page)).toContain(`Zalogowano jako ${viewer.username}`);

			await run(page, 'whoami');
			await expect
				.poll(() => outputText(page))
				.toMatch(new RegExp(`Użytkownik:\\s+${viewer.username}`));
			expect(await outputText(page)).toContain('host.read');
			expect(await outputText(page)).toContain('viewer (zezwala, globalnie)');

			await run(page, 'status');
			await expect.poll(() => outputText(page)).toContain('Wersja huba:');
			const t = await outputText(page);
			expect(t).toMatch(/Gotowość:\s+gotowy, schemat bazy \d+/);
			expect(t).toMatch(/Logowanie lokalne:\s+skonfigurowane/);

			await run(page, 'settings show');
			await expect.poll(() => outputText(page)).toContain('Nazwa instancji:');
			expect(await outputText(page)).toContain('Rewizja:');

			await run(page, 'groups list');
			await expect.poll(() => outputText(page)).toContain('skr-e2e-grupa');
			await run(page, `groups show ${gid}`);
			await expect.poll(() => outputText(page)).toMatch(new RegExp(`ID:\\s+${gid}`));

			await run(page, 'tokens list');
			await expect.poll(() => outputText(page)).toContain('Nie masz tokenów.');
			await shot(page, 'skr-session');
		} finally {
			await ctx.close();
			await api.dispose();
		}
	});

	test('Tab completes a group id read from the API', async ({ browser, playwright, baseURL }) => {
		const api = await adminApi(playwright, baseURL!);
		const viewer = await api.makeUser('viewer');
		await api.reauth();
		const g = await api.send('POST', '/api/v1/groups', { name: 'skr-e2e-tab' });
		const gid = ((await g.json()) as { id: string }).id;
		const { ctx, page } = await userPage(browser, baseURL);
		try {
			await signInAndOpen(page, viewer);
			await page.keyboard.type(`groups show ${gid.slice(0, 8)}`);
			await page.keyboard.press('Tab');
			await expect
				.poll(async () => (await termText(page)).includes(`groups show ${gid}`))
				.toBe(true);
		} finally {
			await ctx.close();
			await api.dispose();
		}
	});

	test('users list: a viewer gets the server 403 honestly, hidden from Tab; admin sees users', async ({
		browser,
		playwright,
		baseURL
	}) => {
		const api = await adminApi(playwright, baseURL!);
		const viewer = await api.makeUser('viewer');
		const v = await userPage(browser, baseURL);
		const a = await userPage(browser, baseURL);
		try {
			await signInAndOpen(v.page, viewer);
			await run(v.page, 'users list');
			await expect.poll(() => outputText(v.page)).toContain('odmowa dostępu (403)');
			const out = await outputText(v.page);
			expect(out).toContain('To decyzja serwera');
			expect(out).toContain('identyfikator');
			// The hint hides the command from completion for this account; help still lists it.
			await v.page.keyboard.type('us');
			await v.page.keyboard.press('Tab');
			await expect.poll(() => v.page.locator('.xterm-rows').innerText()).toContain('skr > us');
			await v.page.keyboard.press('Control+U');
			await v.page.keyboard.press('Control+L');
			await run(v.page, 'help');
			await expect.poll(() => outputText(v.page)).toContain('zwykle wymaga: rbac.manage');

			await signInAndOpen(a.page, authCreds());
			await run(a.page, 'users list');
			// The list is one page (200 users). The throwaway database of the whole e2e run holds more users than that, so the viewer made
			// above is on the page or the command says honestly that the list was cut; it never silently drops users.
			await expect.poll(() => outputText(a.page)).toContain('aktywny');
			const listed = await outputText(a.page);
			expect(
				listed.includes(viewer.username) || listed.includes('Lista skrócona do 200 pozycji')
			).toBe(true);
			await shot(a.page, 'skr-admin-users');
		} finally {
			await v.ctx.close();
			await a.ctx.close();
			await api.dispose();
		}
	});

	test('a user who must change the password sees the honest 403', async ({
		browser,
		playwright,
		baseURL
	}) => {
		const api = await adminApi(playwright, baseURL!);
		const u = await api.makeUser('viewer', true);
		const { ctx, page } = await userPage(browser, baseURL);
		try {
			await signInAndOpen(page, u);
			await page.getByRole('button', { name: 'Terminal' }).click();
			await termInput(page).focus();
			await run(page, 'tokens list');
			await expect.poll(() => outputText(page)).toMatch(/zmiany hasła|wymaga zalogowania/);
		} finally {
			await ctx.close();
			await api.dispose();
		}
	});

	test('logout from skr asks first; "nie" keeps the session, "tak" ends it', async ({
		browser,
		playwright,
		baseURL
	}) => {
		const api = await adminApi(playwright, baseURL!);
		const u = await api.makeUser('viewer');
		const { ctx, page } = await userPage(browser, baseURL);
		try {
			await signInAndOpen(page, u);
			await run(page, 'logout');
			await expect.poll(() => outputText(page)).toContain('Wylogować i zakończyć sesję? (tak/nie)');
			await run(page, 'nie');
			await expect.poll(() => outputText(page)).toContain('Anulowano. Sesja trwa.');
			await expect(page.getByTestId('account-username')).toHaveText(u.username);
			expect((await page.request.get('/api/v1/auth/session')).status()).toBe(200);

			await run(page, 'logout');
			await run(page, 'tak');
			await expect(page.getByRole('heading', { level: 1, name: 'Logowanie' })).toBeVisible();
			expect((await page.request.get('/api/v1/auth/session')).status()).toBe(401);
		} finally {
			await ctx.close();
			await api.dispose();
		}
	});

	test('type-ahead typed before a logout prompt never answers it', async ({
		browser,
		playwright,
		baseURL
	}) => {
		const api = await adminApi(playwright, baseURL!);
		const u = await api.makeUser('viewer');
		const { ctx, page } = await userPage(browser, baseURL);
		try {
			await signInAndOpen(page, u);
			await page.route('**/_app/immutable/**', async (route) => {
				await new Promise((r) => setTimeout(r, 1000));
				await route.continue();
			});
			// While `go` is held, queue the logout command and its confirmation.
			await page.keyboard.type('go zadania');
			await page.keyboard.press('Enter');
			await page.keyboard.type('logout');
			await page.keyboard.press('Enter');
			await page.keyboard.type('tak');
			await page.keyboard.press('Enter');
			await expect
				.poll(() => outputText(page), { timeout: 15_000 })
				.toContain('Wylogować i zakończyć sesję? (tak/nie)');
			expect(await outputText(page)).toContain('Pominięto znaki wpisane podczas wykonywania');
			await page.waitForTimeout(500);
			expect((await page.request.get('/api/v1/auth/session')).status()).toBe(200);
			expect(await outputText(page)).not.toContain('Anulowano');
			await run(page, 'nie'); // the prompt is still waiting for a real answer
			await expect.poll(() => outputText(page)).toContain('Anulowano. Sesja trwa.');
			expect((await page.request.get('/api/v1/auth/session')).status()).toBe(200);
		} finally {
			await ctx.close();
			await api.dispose();
		}
	});

	test('history is per user and never carries mistyped secrets; logout clears it', async ({
		browser,
		playwright,
		baseURL
	}) => {
		const api = await adminApi(playwright, baseURL!);
		const u = await api.makeUser('viewer');
		const { ctx, page } = await userPage(browser, baseURL);
		try {
			await signInAndOpen(page, u);
			await run(page, 'whoami');
			await expect.poll(() => outputText(page)).toContain('Użytkownik:');
			await run(page, u.password); // a password typed at the prompt by mistake
			await expect.poll(() => outputText(page)).toContain('Nieznane polecenie.');
			await run(page, 'logout');
			await expect.poll(() => outputText(page)).toContain('(tak/nie)');
			const stored = await page.evaluate(() => JSON.stringify(Object.entries(sessionStorage)));
			expect(stored).toContain('whoami');
			expect(stored).not.toContain('sakuraops-e2e-secret-');
			expect(await outputText(page)).not.toContain('sakuraops-e2e-secret-');
			await run(page, 'tak');
			await expect(page.getByRole('heading', { level: 1, name: 'Logowanie' })).toBeVisible();
			const after = await page.evaluate(() => JSON.stringify(Object.entries(sessionStorage)));
			expect(after).not.toContain('whoami');
		} finally {
			await ctx.close();
			await api.dispose();
		}
	});

	test('server text with control sequences never reaches the terminal as control', async ({
		browser,
		playwright,
		baseURL
	}) => {
		const api = await adminApi(playwright, baseURL!);
		const viewer = await api.makeUser('viewer');
		await api.reauth();
		// The API may reject control characters; either way the screen must stay intact.
		await api.send('POST', '/api/v1/groups', { name: 'evil\x1b[2J\x1b]0;pwned\x07name' });
		const { ctx, page } = await userPage(browser, baseURL);
		try {
			await signInAndOpen(page, viewer);
			await run(page, 'groups list');
			await expect.poll(() => outputText(page)).toContain('NAZWA');
			expect(await termText(page)).toContain('Zalogowano jako');
			await expect(page.locator('.xterm-rows .xterm-fg-1')).toHaveCount(0);
		} finally {
			await ctx.close();
			await api.dispose();
		}
	});

	test('axe on the terminal with real output', async ({ browser, playwright, baseURL }) => {
		const api = await adminApi(playwright, baseURL!);
		const u = await api.makeUser('viewer');
		const { ctx, page } = await userPage(browser, baseURL);
		try {
			await signInAndOpen(page, u);
			await run(page, 'whoami');
			await expect.poll(() => outputText(page)).toContain('Użytkownik:');
			const r = await axeScan(page).analyze();
			expect(r.violations).toEqual([]);
		} finally {
			await ctx.close();
			await api.dispose();
		}
	});
});
