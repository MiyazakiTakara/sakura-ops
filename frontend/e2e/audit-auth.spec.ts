// Audit history UI (NEXT-019) against the REAL hub with a real PostgreSQL (e2e/support/auth-server.mjs).
// Events come from real API calls of the shared administrator (hosts are fictional and random per test).
// The name matches AUTH_SPECS, so every browser family runs it on its -auth project (no trace, no video).
import { expect, test, type Page, type PlaywrightWorkerArgs } from '@playwright/test';
import { randomBytes } from 'node:crypto';
import { adminApi, authCreds, axeScan } from './helpers';

type Playwright = PlaywrightWorkerArgs['playwright'];
const rnd = () => randomBytes(4).toString('hex');

async function signIn(page: Page, c: { username: string; password: string }, path: string) {
	await page.goto(path);
	await page.getByLabel('Nazwa użytkownika', { exact: true }).fill(c.username);
	await page.getByLabel('Hasło', { exact: true }).fill(c.password);
	await page.getByLabel('Hasło', { exact: true }).press('Enter');
	await expect(page.getByTestId('account-username')).toHaveText(c.username);
}

async function noViolations(page: Page): Promise<void> {
	const r = await axeScan(page).analyze();
	expect(
		r.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(', ')}`)
	).toEqual([]);
}

async function makeHost(
	playwright: Playwright,
	baseURL: string | undefined,
	updates: number
): Promise<string> {
	const api = await adminApi(playwright, baseURL!);
	try {
		const r = await api.send('POST', '/api/v1/hosts', {
			alias: `lab-${rnd()}`,
			description: 'Fictional audit host',
			env: 'lab',
			tags: []
		});
		if (r.status() !== 201) throw new Error(`create host failed: ${r.status()}`);
		const id = ((await r.json()) as { id: string }).id;
		let etag = r.headers()['etag'] as string;
		for (let i = 0; i < updates; i++) {
			const u = await api.send(
				'PATCH',
				`/api/v1/hosts/${id}`,
				{ description: `Fictional change ${i}` },
				{ 'If-Match': etag }
			);
			if (!u.ok()) throw new Error(`patch failed: ${u.status()}`);
			etag = u.headers()['etag'] as string;
		}
		return id;
	} finally {
		await api.dispose();
	}
}

test.describe('administrator', () => {
	test('opens the history from the header, filters by host and result, URL keeps the filters', async ({
		page,
		playwright,
		baseURL
	}) => {
		const hostId = await makeHost(playwright, baseURL, 2);
		await signIn(page, authCreds(), '/');
		await page.getByRole('link', { name: 'Audyt' }).click();
		await expect(page).toHaveURL(/\/admin\/audit$/);
		await expect(page.getByRole('heading', { level: 1, name: 'Historia audytu' })).toBeVisible();
		await expect(page.getByTestId('audit-row').first()).toBeVisible();
		await expect(page.getByTestId('audit-table')).toBeVisible();

		await page.getByLabel('Identyfikator serwera').fill(hostId);
		await expect(page).toHaveURL(new RegExp(`host=${hostId}`));
		await expect(page.getByTestId('audit-row')).toHaveCount(3); // 1 create + 2 updates
		await expect(page.getByTestId('audit-row').first()).toContainText('Zmiana danych serwera');
		await expect(page.getByTestId('audit-row').last()).toContainText('Rejestracja serwera');
		// Only typed fields: the host id, never a description.
		await expect(page.getByTestId('audit-table')).toContainText(`host_id: ${hostId}`);
		await expect(page.getByTestId('audit-table')).not.toContainText('Fictional change');

		await page.getByLabel('Wynik').selectOption('failure');
		await expect(page).toHaveURL(/result=failure/);
		await expect(page.getByTestId('audit-empty')).toBeVisible();
		await expect(page.getByTestId('audit-empty')).toContainText('Brak wyników');
		await page.getByRole('button', { name: 'Wyczyść filtry' }).first().click();
		await expect(page).toHaveURL(/\/admin\/audit$/);
		await expect(page.getByTestId('audit-row').first()).toBeVisible();
	});

	test('a malformed identifier is refused before any request', async ({ page }) => {
		await signIn(page, authCreds(), '/admin/audit');
		await page.getByLabel('Identyfikator serwera').fill('nie-uuid');
		await expect(page.getByText('Identyfikator UUID')).toBeVisible();
		await expect(page).toHaveURL(/\/admin\/audit$/);
	});

	test('pages with "Pokaż więcej" and does not repeat rows', async ({
		page,
		playwright,
		baseURL
	}) => {
		const api = await adminApi(playwright, baseURL!);
		const prefix = `pg-${rnd()}`;
		for (let i = 0; i < 52; i++) {
			const r = await api.send('POST', '/api/v1/hosts', {
				alias: `${prefix}-${i}`,
				description: 'x',
				env: 'lab',
				tags: []
			});
			expect(r.status()).toBe(201);
		}
		await api.dispose();
		await signIn(page, authCreds(), '/admin/audit?action=host.create');
		await expect(page.getByTestId('audit-row')).toHaveCount(50);
		const more = page.getByRole('button', { name: 'Pokaż więcej' });
		await more.focus();
		await page.keyboard.press('Enter'); // keyboard only
		await expect.poll(async () => page.getByTestId('audit-row').count()).toBeGreaterThanOrEqual(52);
		const seqs = await page
			.getByTestId('audit-row')
			.evaluateAll((els) => els.map((e) => e.querySelector('ul')?.getAttribute('aria-label')));
		expect(new Set(seqs).size).toBe(seqs.length);
	});

	test('counted refusals appear in their own section', async ({
		page,
		browser,
		playwright,
		baseURL
	}) => {
		const api = await adminApi(playwright, baseURL!);
		const viewer = await api.makeUser('viewer');
		await api.dispose();
		const ctx = await browser.newContext({ baseURL });
		const vp = await ctx.newPage();
		try {
			await signIn(vp, viewer, '/');
			const codes = await vp.evaluate(async () => {
				const s = (await (await fetch('/api/v1/auth/session')).json()) as { csrf_token: string };
				const out: number[] = [];
				for (let i = 0; i < 5; i++) {
					const r = await fetch('/api/v1/hosts', {
						method: 'POST',
						headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': s.csrf_token },
						body: JSON.stringify({ alias: 'nope', env: 'lab' })
					});
					out.push(r.status);
				}
				return out;
			});
			expect(codes).toEqual([403, 403, 403, 403, 403]);
		} finally {
			await ctx.close();
		}
		await signIn(page, authCreds(), '/admin/audit');
		const row = page.getByTestId('denied-row').filter({ hasText: viewer.username });
		await expect(row).toHaveCount(1);
		await expect(row).toContainText('brak uprawnienia');
		await expect(row.locator('td').last()).toHaveText('5');
		// Counted, not listed: no individual authz.denied row for the viewer.
		await page.getByLabel('Identyfikator użytkownika (wykonawcy)').fill(viewer.id);
		await expect(page).toHaveURL(new RegExp(`actor=${viewer.id}`));
		await expect(page.getByTestId('audit-table').getByText('Odmowa uprawnienia')).toHaveCount(0);
	});

	test('axe on the list, the filtered list and the empty state', async ({
		page,
		playwright,
		baseURL
	}) => {
		const hostId = await makeHost(playwright, baseURL, 0);
		await signIn(page, authCreds(), '/admin/audit');
		await expect(page.getByTestId('audit-row').first()).toBeVisible();
		await expect(page.locator('caption').first()).toContainText('Zdarzenia audytu');
		await noViolations(page);
		await page.goto(`/admin/audit?host=${hostId}`);
		await expect(page.getByTestId('audit-row')).toHaveCount(1);
		await noViolations(page);
		await page.goto('/admin/audit?from=2001-01-01&to=2001-01-02');
		await expect(page.getByTestId('audit-empty')).toBeVisible();
		await noViolations(page);
	});

	test('the host card shows its latest history', async ({ page, playwright, baseURL }) => {
		const hostId = await makeHost(playwright, baseURL, 1);
		await signIn(page, authCreds(), `/servers/${hostId}`);
		const section = page.getByTestId('host-history');
		await expect(section.getByRole('heading', { name: 'Historia' })).toBeVisible();
		await expect(section.getByTestId('audit-row')).toHaveCount(2);
		await expect(
			section.getByRole('link', { name: 'Pełna historia tego serwera' })
		).toHaveAttribute('href', `/admin/audit?host=${hostId}`);
		await noViolations(page);
	});
});

test.describe('not an administrator', () => {
	test('the link is absent and the page shows the server decision', async ({
		browser,
		playwright,
		baseURL
	}) => {
		const api = await adminApi(playwright, baseURL!);
		const user = await api.makeUser('viewer');
		await api.dispose();
		const ctx = await browser.newContext({ baseURL });
		const page = await ctx.newPage();
		try {
			await signIn(page, user, '/');
			await expect(page.getByRole('link', { name: 'Audyt' })).toHaveCount(0);
			await page.goto('/admin/audit');
			await expect(page.getByTestId('resource-forbidden')).toBeVisible();
			await expect(page.getByTestId('audit-table')).toHaveCount(0);
			await expect(page.getByTestId('denied-table')).toHaveCount(0);
			await noViolations(page);
		} finally {
			await ctx.close();
		}
	});
});
