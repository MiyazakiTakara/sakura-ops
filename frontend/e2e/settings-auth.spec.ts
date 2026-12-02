// Instance settings, status and the signed-in routes against the REAL hub with a real PostgreSQL
// (e2e/support/auth-server.mjs): administrator edit with password re-confirmation, viewer and
// role-less users, conflicts, validation, accessibility and keyboard flows. Users are created
// through the administration API in each test (fictional names, random passwords that carry the
// marker checked by e2e/support/check-no-secrets.mjs). The file name contains "auth.spec.ts", so
// only the chromium-auth project runs it.
import { expect, test, type Page, type PlaywrightWorkerArgs } from '@playwright/test';
import { randomBytes } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { authCreds, axeScan } from './helpers';

const ORIGIN = `http://127.0.0.1:${process.env.SAKURAOPS_E2E_AUTH_PORT ?? '18182'}`;
const nav = (p: Page) => p.getByRole('navigation', { name: 'Główna nawigacja' });

type Playwright = PlaywrightWorkerArgs['playwright'];

interface Creds {
	username: string;
	password: string;
}

async function shot(page: Page, name: string): Promise<void> {
	const dir = process.env.SAKURAOPS_E2E_SHOTS_DIR;
	if (!dir) return;
	mkdirSync(dir, { recursive: true });
	await page.screenshot({ path: `${dir}/${name}.png`, fullPage: true });
}

async function noViolations(page: Page): Promise<void> {
	const r = await axeScan(page).analyze();
	expect(
		r.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(', ')}`)
	).toEqual([]);
}

async function signIn(page: Page, c: Creds, path = '/'): Promise<void> {
	await page.goto(path);
	await page.getByLabel('Nazwa użytkownika').fill(c.username);
	await page.getByLabel('Hasło').fill(c.password);
	await page.getByLabel('Hasło').press('Enter');
	await expect(page.getByTestId('account-username')).toHaveText(c.username);
}

/** A same-origin API client with its own cookie jar and CSRF token (for set-up and checks). */
async function apiAs(playwright: Playwright, c: Creds) {
	const ctx = await playwright.request.newContext({
		baseURL: ORIGIN,
		extraHTTPHeaders: { Origin: ORIGIN }
	});
	const login = await ctx.post('/api/v1/auth/login', {
		data: { username: c.username, password: c.password }
	});
	expect(login.status()).toBe(200);
	const csrf = ((await login.json()) as { csrf_token: string }).csrf_token;
	return {
		call: (method: string, path: string, data?: unknown) =>
			ctx.fetch(path, { method, data, headers: { 'X-CSRF-Token': csrf } }),
		reauth: async () =>
			expect(
				(
					await ctx.fetch('/api/v1/auth/reauth', {
						method: 'POST',
						data: { password: c.password },
						headers: { 'X-CSRF-Token': csrf }
					})
				).status()
			).toBe(200),
		dispose: () => ctx.dispose()
	};
}

/** Creates a fictional user (optionally with a global role) through the administration API. */
async function createUser(playwright: Playwright, role: string | null): Promise<Creds> {
	const admin = await apiAs(playwright, authCreds());
	try {
		await admin.reauth();
		const creds = {
			username: `e2e-${role ?? 'norole'}-${randomBytes(4).toString('hex')}`,
			password: `sakuraops-e2e-secret-${randomBytes(18).toString('base64url')}`
		};
		const made = await admin.call('POST', '/api/v1/users', creds);
		expect(made.status()).toBe(201);
		if (role) {
			const id = ((await made.json()) as { id: string }).id;
			const g = await admin.call('POST', `/api/v1/users/${id}/grants`, {
				role,
				scope: { type: 'global' }
			});
			expect(g.status()).toBe(201);
		}
		return creds;
	} finally {
		await admin.dispose();
	}
}

/** The settings as the server has them now (read as the administrator). */
async function serverSettings(playwright: Playwright) {
	const admin = await apiAs(playwright, authCreds());
	try {
		const r = await admin.call('GET', '/api/v1/settings');
		expect(r.status()).toBe(200);
		return (await r.json()) as {
			instance_name: string;
			timezone: string;
			public_url: string;
			revision: number;
		};
	} finally {
		await admin.dispose();
	}
}

const field = (p: Page, label: string) => p.getByLabel(label, { exact: true });

// The settings are one shared row, so the tests of this file run one after another: a revision or a
// value read by one test is not moved by another one in between.
test.describe.configure({ mode: 'serial' });

test.describe('administrator edits the settings', () => {
	const stamp = randomBytes(3).toString('hex');

	test('edit, password confirmation (wrong, then right), saved, visible after reload', async ({
		page,
		playwright
	}) => {
		await signIn(page, authCreds(), '/settings');
		await expect(page.getByTestId('value-instance_name')).toBeVisible();
		await shot(page, 'settings-admin-read');
		await page.getByRole('button', { name: 'Edytuj' }).click();
		await expect(field(page, 'Nazwa instancji')).toBeFocused();
		await field(page, 'Nazwa instancji').fill(`Lab Sakura ${stamp}`);
		await field(page, 'Domyślna strefa czasowa').fill('Europe/Warsaw');
		await field(page, 'Adres publiczny').fill('https://Hub.Example.test/');
		await shot(page, 'settings-admin-edit');
		await page.getByRole('button', { name: 'Zapisz' }).click();

		// The server wants a fresh password confirmation: the dialog asks, nothing is saved yet.
		const dialog = page.getByRole('dialog', { name: 'Potwierdź hasło' });
		await expect(dialog).toBeVisible();
		await expect(dialog.getByLabel('Hasło')).toBeFocused();
		await shot(page, 'settings-reauth-dialog');
		await noViolations(page);
		expect((await serverSettings(playwright)).instance_name).not.toBe(`Lab Sakura ${stamp}`);

		await dialog.getByLabel('Hasło').fill('definitely-not-the-password');
		await dialog.getByRole('button', { name: 'Potwierdź i zapisz' }).click();
		await expect(dialog.getByRole('alert')).toContainText('Nieprawidłowe hasło');
		await expect(dialog.getByLabel('Hasło')).toHaveValue('');
		await expect(dialog.getByLabel('Hasło')).toBeFocused();
		expect((await serverSettings(playwright)).instance_name).not.toBe(`Lab Sakura ${stamp}`);

		await dialog.getByLabel('Hasło').fill(authCreds().password);
		await dialog.getByLabel('Hasło').press('Enter');
		await expect(dialog).toBeHidden();
		await expect(page.getByTestId('settings-saved')).toContainText('Zapisano');
		await expect(page.getByTestId('value-instance_name')).toHaveText(`Lab Sakura ${stamp}`);
		await expect(page.getByTestId('value-timezone')).toHaveText('Europe/Warsaw');
		await expect(page.getByTestId('value-public_url')).toHaveText('https://hub.example.test');
		await expect(page.getByRole('button', { name: 'Edytuj' })).toBeFocused();

		await page.reload();
		await expect(page.getByTestId('value-instance_name')).toHaveText(`Lab Sakura ${stamp}`);
		const s = await serverSettings(playwright);
		expect(s).toMatchObject({
			instance_name: `Lab Sakura ${stamp}`,
			timezone: 'Europe/Warsaw',
			public_url: 'https://hub.example.test'
		});
		// The password never appeared in the page, the URL or the storage.
		expect(page.url()).not.toContain(authCreds().password);
		expect(await page.evaluate(() => JSON.stringify([localStorage, sessionStorage]))).not.toContain(
			authCreds().password
		);
	});

	test('a second change within the confirmation window needs no new password', async ({ page }) => {
		await signIn(page, authCreds(), '/settings');
		await page.getByRole('button', { name: 'Edytuj' }).click();
		await field(page, 'Adres publiczny').fill('');
		await page.getByRole('button', { name: 'Zapisz' }).click();
		const dialog = page.getByRole('dialog', { name: 'Potwierdź hasło' });
		await dialog.getByLabel('Hasło').fill(authCreds().password);
		await dialog.getByRole('button', { name: 'Potwierdź i zapisz' }).click();
		await expect(page.getByTestId('value-public_url')).toHaveText('Nie ustawiono');

		await page.getByRole('button', { name: 'Edytuj' }).click();
		await field(page, 'Adres publiczny').fill('https://hub.example.test');
		await page.getByRole('button', { name: 'Zapisz' }).click();
		await expect(page.getByTestId('value-public_url')).toHaveText('https://hub.example.test');
		await expect(dialog).toBeHidden();
	});

	test('cancelling the confirmation, by button or Escape, saves nothing and returns focus', async ({
		page,
		playwright
	}) => {
		await signIn(page, authCreds(), '/settings');
		const before = await serverSettings(playwright);
		await page.getByRole('button', { name: 'Edytuj' }).click();
		await field(page, 'Nazwa instancji').fill(`Never saved ${stamp}`);
		const save = page.getByRole('button', { name: 'Zapisz' });
		await save.click();
		const dialog = page.getByRole('dialog', { name: 'Potwierdź hasło' });
		await expect(dialog).toBeVisible();
		await page.keyboard.press('Escape');
		await expect(dialog).toBeHidden();
		await expect(save).toBeFocused();
		await save.click();
		await dialog.getByRole('button', { name: 'Anuluj' }).click();
		await expect(dialog).toBeHidden();
		expect(await serverSettings(playwright)).toEqual(before);
	});

	test('input the server rejects is explained per field and nothing is saved', async ({
		page,
		playwright
	}) => {
		await signIn(page, authCreds(), '/settings');
		const before = await serverSettings(playwright);
		await page.getByRole('button', { name: 'Edytuj' }).click();

		// Caught in the browser first: no request leaves.
		const writes: string[] = [];
		page.on('request', (r) => {
			if (r.method() === 'PATCH') writes.push(r.url());
		});
		await field(page, 'Adres publiczny').fill('http://hub.example.test');
		await page.getByRole('button', { name: 'Zapisz' }).click();
		await expect(page.getByRole('alert').first()).toContainText('Popraw zaznaczone pola');
		await expect(page.getByText('Adres musi zaczynać się od https://.')).toBeVisible();
		await expect(field(page, 'Adres publiczny')).toHaveAttribute('aria-invalid', 'true');
		expect(writes).toEqual([]);

		// Only the server knows the zone database: it answers 422 and the field is explained.
		await field(page, 'Adres publiczny').fill(before.public_url);
		await field(page, 'Domyślna strefa czasowa').fill('Mars/Olympus');
		await page.getByRole('button', { name: 'Zapisz' }).click();
		const dialog = page.getByRole('dialog', { name: 'Potwierdź hasło' });
		await expect(dialog).toBeVisible();
		await dialog.getByLabel('Hasło').fill(authCreds().password);
		await dialog.getByRole('button', { name: 'Potwierdź i zapisz' }).click();
		await expect(page.getByText('Nieznana strefa czasowa')).toBeVisible();
		await expect(field(page, 'Domyślna strefa czasowa')).toBeFocused();
		await expect(field(page, 'Domyślna strefa czasowa')).toHaveAttribute('aria-invalid', 'true');
		await expect(page.getByRole('dialog')).toHaveCount(0);
		await noViolations(page);
		expect(await serverSettings(playwright)).toEqual(before);
	});

	test('a change made elsewhere is a conflict: nothing is overwritten, reload offers current values', async ({
		page,
		playwright
	}) => {
		await signIn(page, authCreds(), '/settings');
		await page.getByRole('button', { name: 'Edytuj' }).click();
		await field(page, 'Nazwa instancji').fill(`Mine ${stamp}`);

		const other = await apiAs(playwright, authCreds());
		await other.reauth();
		const rev = (await serverSettings(playwright)).revision;
		const r = await other.call('PATCH', '/api/v1/settings', {
			revision: rev,
			instance_name: `Theirs ${stamp}`
		});
		expect(r.status()).toBe(200);
		await other.dispose();

		await page.getByRole('button', { name: 'Zapisz' }).click();
		const dialog = page.getByRole('dialog', { name: 'Potwierdź hasło' });
		await expect(dialog).toBeVisible();
		await dialog.getByLabel('Hasło').fill(authCreds().password);
		await dialog.getByRole('button', { name: 'Potwierdź i zapisz' }).click();
		const problem = page.getByTestId('settings-error');
		await expect(problem).toContainText('Ustawienia zmieniły się');
		await expect(problem).toBeFocused();
		expect((await serverSettings(playwright)).instance_name).toBe(`Theirs ${stamp}`);
		await problem.getByRole('button', { name: 'Wczytaj aktualne wartości' }).click();
		await expect(field(page, 'Nazwa instancji')).toHaveValue(`Theirs ${stamp}`);
	});

	test('the edit form and the settings page have no accessibility violations', async ({ page }) => {
		await signIn(page, authCreds(), '/settings');
		await expect(page.getByTestId('value-instance_name')).toBeVisible();
		await noViolations(page);
		await page.getByRole('button', { name: 'Edytuj' }).click();
		await noViolations(page);
		await page.setViewportSize({ width: 360, height: 800 });
		const overflow = await page.evaluate(
			() => document.documentElement.scrollWidth - document.documentElement.clientWidth
		);
		expect(overflow).toBeLessThanOrEqual(0);
	});
});

test.describe('other users', () => {
	test('a viewer reads the settings but cannot change them, and the server says so', async ({
		page,
		playwright
	}) => {
		const viewer = await createUser(playwright, 'viewer');
		await signIn(page, viewer, '/settings');
		const s = await serverSettings(playwright);
		await expect(page.getByTestId('value-instance_name')).toHaveText(s.instance_name);
		await expect(page.getByTestId('value-timezone')).toHaveText(s.timezone);
		await expect(page.getByTestId('settings-readonly')).toContainText('Tylko do odczytu');
		await expect(page.getByRole('button', { name: 'Edytuj' })).toHaveCount(0);
		await shot(page, 'settings-viewer');
		await noViolations(page);

		// A forged request gains nothing: the server refuses, with or without a confirmation.
		const api = await apiAs(playwright, viewer);
		await api.reauth();
		const r = await api.call('PATCH', '/api/v1/settings', {
			revision: s.revision,
			instance_name: 'Forged'
		});
		expect(r.status()).toBe(403);
		expect(((await r.json()) as { code: string }).code).toBe('forbidden');
		await api.dispose();
		expect(await serverSettings(playwright)).toEqual(s);
	});

	test('a user without a role gets the forbidden state, not data, and still sees the service status', async ({
		page,
		playwright
	}) => {
		const nobody = await createUser(playwright, null);
		await signIn(page, nobody, '/settings');
		const box = page.getByTestId('resource-forbidden');
		await expect(box).toContainText('Brak uprawnień');
		await expect(box).toContainText('Identyfikator żądania');
		await expect(page.getByTestId('settings-values')).toHaveCount(0);
		await expect(page.getByRole('button', { name: 'Edytuj' })).toHaveCount(0);
		await expect(page.getByTestId('status-hub')).toContainText('Wersja huba');
		await shot(page, 'settings-forbidden');
		await noViolations(page);
	});
});

test.describe('signed-in routes and status', () => {
	test('Pulpit shows the real hub status: version, database, login, time; nothing invented', async ({
		page
	}) => {
		await signIn(page, authCreds(), '/');
		const row = page.getByTestId('status-hub');
		await expect(row).toContainText('Działa');
		await expect(row).toContainText('Wersja huba: ');
		await expect(row).toContainText('Baza danych: gotowa, wersja schematu');
		await expect(row).toContainText('Logowanie lokalne: skonfigurowane');
		await expect(row).toContainText('Czas serwera: ');
		// The same schema version as the readiness endpoint reports.
		const ready = (await (await page.request.get('/readyz')).json()) as { schema_version: number };
		await expect(row).toContainText(`wersja schematu ${ready.schema_version}`);
		await expect(page.getByTestId('status-ready')).toContainText('Gotowy');
		await expect(page.getByRole('main')).not.toContainText(/agent(ów|i)?: \d/i);
		await shot(page, 'pulpit-signed-in');
	});

	test('the status endpoint needs a session and returns exactly the documented keys', async ({
		page,
		request
	}) => {
		expect((await request.get('/api/v1/status')).status()).toBe(401);
		await signIn(page, authCreds());
		const body = await page.evaluate(async () => (await fetch('/api/v1/status')).json());
		expect(Object.keys(body).sort()).toEqual(['auth', 'database', 'hub', 'time']);
	});

	test('keyboard only: log in, move through the navigation, open Ustawienia and an edit form', async ({
		page
	}) => {
		await signIn(page, authCreds());
		await nav(page).getByRole('link', { name: 'Pulpit' }).focus();
		for (const name of ['Serwery', 'Zadania', 'Uruchomienia', 'Ustawienia']) {
			await page.keyboard.press('Tab');
			await expect(nav(page).getByRole('link', { name })).toBeFocused();
		}
		await page.keyboard.press('Enter');
		await expect(page).toHaveURL('/settings');
		await expect(page.getByRole('main')).toBeFocused();
		await page.getByRole('button', { name: 'Edytuj' }).focus();
		await page.keyboard.press('Enter');
		await expect(field(page, 'Nazwa instancji')).toBeFocused();
		await page.keyboard.press('Tab');
		await expect(field(page, 'Domyślna strefa czasowa')).toBeFocused();
		await page.keyboard.press('Tab');
		await expect(field(page, 'Adres publiczny')).toBeFocused();
		await page.keyboard.press('Tab');
		await expect(page.getByRole('button', { name: 'Zapisz' })).toBeFocused();
		await page.keyboard.press('Tab');
		await expect(page.getByRole('button', { name: 'Anuluj' })).toBeFocused();
		await page.keyboard.press('Enter');
		await expect(page.getByRole('button', { name: 'Edytuj' })).toBeFocused();
	});

	for (const path of ['/', '/servers', '/tasks', '/settings', '/nope']) {
		test(`${path} signed in: axe finds no violations and nothing scrolls sideways at 360 px`, async ({
			page
		}) => {
			await signIn(page, authCreds(), path);
			await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
			// Every page has a section; the host list's first section is its filter form.
			await expect(page.getByRole('main').locator('h2, [role="search"]').first()).toBeVisible();
			await noViolations(page);
			await page.setViewportSize({ width: 360, height: 800 });
			const overflow = await page.evaluate(
				() => document.documentElement.scrollWidth - document.documentElement.clientWidth
			);
			expect(overflow).toBeLessThanOrEqual(0);
		});
	}

	test('Serwery is the host registry and Zadania is the task catalog when signed in', async ({
		page
	}) => {
		await signIn(page, authCreds(), '/servers');
		await expect(page.getByRole('heading', { level: 1, name: 'Serwery' })).toBeVisible();
		await expect(page.getByRole('heading', { level: 2, name: 'Niedostępne' })).toHaveCount(0);
		await expect(page.getByRole('search', { name: 'Filtry listy serwerów' })).toBeVisible();
		await shot(page, 'servers');
		await nav(page).getByRole('link', { name: 'Zadania' }).click();
		await expect(page.getByRole('heading', { level: 1, name: 'Zadania' })).toBeVisible();
		// Since NEXT-014c: a real catalog, and it says in words that nothing can be run yet.
		await expect(page.getByRole('heading', { level: 2, name: 'Niedostępne' })).toHaveCount(0);
		await expect(page.getByRole('search', { name: 'Filtry katalogu zadań' })).toBeVisible();
		await expect(page.getByTestId('not-runnable-banner')).toBeVisible();
		await expect(page.getByRole('button', { name: /uruchom|run/i })).toHaveCount(0);
	});
});
