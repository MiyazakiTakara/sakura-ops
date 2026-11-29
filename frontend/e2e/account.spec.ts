// Password change/reset, own API tokens and user administration against the REAL hub with a real
// PostgreSQL (e2e/support/auth-server.mjs). Setup goes through the real API as the shared
// administrator; every behaviour under test is driven through the browser UI. Users are fictional,
// random per test and carry marked passwords (helpers.freshPassword), so tests run in parallel and
// the check-no-secrets guard covers every artifact. The auth project records no traces or video.
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Browser, type Page } from '@playwright/test';
import { mkdirSync } from 'node:fs';
import { adminApi, authCreds, freshPassword } from './helpers';

const TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'];

async function shot(page: Page, name: string): Promise<void> {
	const dir = process.env.SAKURAOPS_E2E_SHOTS_DIR;
	if (!dir) return;
	mkdirSync(dir, { recursive: true });
	await page.screenshot({ path: `${dir}/${name}.png`, fullPage: true });
}

async function login(page: Page, name: string, pw: string): Promise<void> {
	await page.getByLabel('Nazwa użytkownika', { exact: true }).fill(name);
	await page.getByLabel('Hasło', { exact: true }).fill(pw);
	await page.getByLabel('Hasło', { exact: true }).press('Enter');
}

async function signIn(page: Page, u: { username: string; password: string }, path = '/') {
	await page.goto(path);
	await login(page, u.username, u.password);
	await expect(page.getByTestId('account-username')).toHaveText(u.username);
}

async function newUserPage(browser: Browser, baseURL: string | undefined) {
	const ctx = await browser.newContext({ baseURL });
	return { ctx, page: await ctx.newPage() };
}

/** Answers the password confirmation dialog, which every administrative action may raise. */
async function confirmWithPassword(page: Page, pw: string): Promise<void> {
	const dlg = page.getByRole('dialog', { name: 'Potwierdź hasło' });
	await expect(dlg).toBeVisible();
	await dlg.getByLabel('Twoje hasło').fill(pw);
	await dlg.getByRole('button', { name: 'Potwierdź' }).click();
	await expect(dlg).toHaveCount(0);
}

async function changePasswordViaUi(page: Page, current: string, next: string, confirm = next) {
	await page.getByLabel('Obecne hasło', { exact: true }).fill(current);
	await page.getByLabel('Nowe hasło', { exact: true }).fill(next);
	await page.getByLabel('Powtórz nowe hasło', { exact: true }).fill(confirm);
	await page.getByRole('button', { name: 'Zmień hasło' }).click();
}

const adminCreds = () => authCreds();

test.describe('password change', () => {
	test('form, wrong current password, success keeps the session, old password stops working', async ({
		page,
		playwright,
		baseURL
	}) => {
		const api = await adminApi(playwright, baseURL!);
		const u = await api.makeUser();
		await api.dispose();
		await signIn(page, u);
		const before = (await page.context().cookies()).find(
			(c) => c.name === 'sakuraops_session'
		)!.value;

		await page.getByRole('link', { name: 'Konto' }).click();
		await expect(page.getByRole('heading', { level: 1, name: 'Konto' })).toBeVisible();
		await expect(page.getByLabel('Obecne hasło', { exact: true })).toHaveAttribute(
			'autocomplete',
			'current-password'
		);
		await expect(page.getByLabel('Nowe hasło', { exact: true })).toHaveAttribute(
			'autocomplete',
			'new-password'
		);
		await expect(page.getByLabel('Powtórz nowe hasło', { exact: true })).toHaveAttribute(
			'autocomplete',
			'new-password'
		);
		await shot(page, 'account');

		// Client-side checks answer without a request.
		let posted = 0;
		page.on('request', (r) => {
			if (r.method() === 'POST' && r.url().endsWith('/api/v1/auth/password')) posted++;
		});
		const next = freshPassword();
		await changePasswordViaUi(page, u.password, next, 'inne-hasło-do-powtórzenia');
		await expect(page.getByTestId('password-error')).toContainText(
			'Powtórzone hasło nie jest takie samo'
		);
		await expect(page.getByLabel('Powtórz nowe hasło', { exact: true })).toBeFocused();
		await changePasswordViaUi(page, u.password, 'krótkie', 'krótkie');
		await expect(page.getByTestId('password-error')).toContainText('co najmniej 12 znaków');
		expect(posted).toBe(0);

		// A wrong current password: a generic message, the session stays.
		await changePasswordViaUi(page, 'definitely-not-the-password', next);
		await expect(page.getByTestId('password-error')).toContainText(
			'Obecne hasło jest nieprawidłowe'
		);
		await expect(page.getByLabel('Obecne hasło', { exact: true })).toBeFocused();
		await expect(page.getByTestId('account-username')).toHaveText(u.username);

		// Success: still signed in, with a rotated cookie.
		await changePasswordViaUi(page, u.password, next);
		await expect(page.getByTestId('password-changed')).toContainText('Hasło zostało zmienione');
		await expect(page.getByTestId('password-changed')).toBeFocused();
		await expect(page.getByLabel('Obecne hasło', { exact: true })).toHaveValue('');
		const after = (await page.context().cookies()).find(
			(c) => c.name === 'sakuraops_session'
		)!.value;
		expect(after).not.toBe(before);
		// The app keeps working with the new CSRF token: an unsafe call succeeds.
		await page.reload();
		await expect(page.getByTestId('account-username')).toHaveText(u.username);
		await changePasswordViaUi(page, next, next);
		await expect(page.getByTestId('password-error')).toContainText('różnić');
		await page.getByRole('button', { name: 'Wyloguj' }).click();
		await expect(page.getByRole('heading', { level: 1, name: 'Logowanie' })).toBeVisible();

		// Old password fails, new one signs in.
		await login(page, u.username, u.password);
		await expect(page.getByRole('alert')).toContainText(
			'Nieprawidłowa nazwa użytkownika lub hasło'
		);
		await login(page, u.username, next);
		await expect(page.getByTestId('account-username')).toHaveText(u.username);
	});

	test('another session and an API token of the same user stop working', async ({
		browser,
		baseURL,
		playwright
	}) => {
		const api = await adminApi(playwright, baseURL!);
		const u = await api.makeUser('viewer');
		await api.dispose();
		const a = await newUserPage(browser, baseURL);
		const b = await newUserPage(browser, baseURL);
		await signIn(a.page, u, '/account');
		await signIn(b.page, u, '/');
		expect((await b.page.request.get('/api/v1/auth/session')).status()).toBe(200);

		const next = freshPassword();
		await expect(a.page.getByRole('heading', { level: 1, name: 'Konto' })).toBeVisible();
		await changePasswordViaUi(a.page, u.password, next);
		await expect(a.page.getByTestId('password-changed')).toBeVisible();

		expect((await b.page.request.get('/api/v1/auth/session')).status()).toBe(401);
		await b.page.reload();
		await expect(b.page.getByRole('heading', { level: 1, name: 'Logowanie' })).toBeVisible();
		expect((await a.page.request.get('/api/v1/auth/session')).status()).toBe(200);
		await a.ctx.close();
		await b.ctx.close();
	});

	test('axe and phone width on the account page', async ({ page, playwright, baseURL }) => {
		const api = await adminApi(playwright, baseURL!);
		const u = await api.makeUser('viewer');
		await api.dispose();
		await signIn(page, u, '/account');
		await expect(page.getByRole('heading', { name: 'Tokeny API' })).toBeVisible();
		await expect(page.getByTestId('tokens-empty')).toBeVisible();
		let r = await new AxeBuilder({ page }).withTags(TAGS).analyze();
		expect(r.violations).toEqual([]);
		await changePasswordViaUi(page, 'definitely-not-the-password', freshPassword());
		await expect(page.getByTestId('password-error')).toBeVisible();
		r = await new AxeBuilder({ page }).withTags(TAGS).analyze();
		expect(r.violations).toEqual([]);

		await page.setViewportSize({ width: 360, height: 740 });
		await expect(page.getByLabel('Obecne hasło', { exact: true })).toBeVisible();
		const overflow = await page.evaluate(
			() => document.documentElement.scrollWidth > document.documentElement.clientWidth
		);
		expect(overflow).toBe(false);
		await shot(page, 'account-360');
	});
});

test.describe('own API tokens', () => {
	test('create shows the token once, the list never does, revoke ends it', async ({
		page,
		playwright,
		baseURL
	}) => {
		const api = await adminApi(playwright, baseURL!);
		const u = await api.makeUser('viewer');
		await api.dispose();
		await signIn(page, u, '/account');

		await page.getByRole('button', { name: 'Utwórz token' }).first().click();
		const dlg = page.getByRole('dialog', { name: 'Nowy token API' });
		await expect(dlg).toBeVisible();
		// Empty submit: validation, no request.
		await dlg.getByRole('button', { name: 'Utwórz token' }).click();
		await expect(dlg.getByRole('alert')).toContainText('Podaj nazwę tokenu');
		await expect(dlg.getByLabel('Nazwa', { exact: true })).toBeFocused();
		// A viewer may offer host.read and nothing administrative.
		await expect(dlg.getByRole('checkbox')).toHaveCount(1);
		await expect(dlg.getByRole('checkbox', { name: /host\.read/ })).toBeVisible();
		await dlg.getByLabel('Nazwa', { exact: true }).fill('ci runner');
		await dlg.getByLabel(/Ważność/).fill('7');
		await dlg.getByRole('checkbox', { name: /host\.read/ }).check();
		await dlg.getByRole('button', { name: 'Utwórz token' }).click();

		await confirmWithPassword(page, u.password); // creating a token needs a fresh confirmation

		const shown = page.getByRole('dialog', { name: 'Token został utworzony' });
		await expect(shown).toBeVisible();
		await expect(shown.getByTestId('token-warning')).toContainText(
			'Nie zostanie pokazany ponownie'
		);
		const value = await shown.getByTestId('token-value').inputValue();
		expect(value).toMatch(/^sot_[A-Za-z0-9_-]{43}$/);
		await expect(shown.getByTestId('token-value')).toHaveAttribute('readonly', '');
		await shot(page, 'token-once');
		const r = await new AxeBuilder({ page }).withTags(TAGS).analyze();
		expect(r.violations).toEqual([]);
		// It works for the CLI right now.
		const cli = await playwright.request.newContext({ baseURL });
		expect(
			(await cli.get('/api/v1/groups', { headers: { Authorization: `Bearer ${value}` } })).status()
		).toBe(200);

		await shown.getByRole('button', { name: 'Zamknij' }).click();
		await expect(shown).toHaveCount(0);
		await expect(page.getByTestId('token-status')).toContainText('nie będzie ponownie pokazana');
		const row = page.getByTestId('token-row');
		await expect(row).toHaveCount(1);
		await expect(row).toContainText('ci runner');
		await expect(row).toContainText('host.read');
		await expect(row).toContainText('nigdy');
		// The value is nowhere on the page, in the DOM or after a reload.
		expect(await page.content()).not.toContain(value);
		await page.reload();
		await expect(page.getByTestId('token-row')).toHaveCount(1);
		expect(await page.content()).not.toContain(value);

		// Revoke with confirmation; Cancel first leaves it active.
		const revoke = page.getByRole('button', { name: 'Unieważnij token ci runner' });
		await revoke.click();
		const confirm = page.getByRole('dialog', { name: 'Unieważnić token?' });
		await expect(confirm).toBeVisible();
		await expect(confirm.getByRole('button', { name: 'Anuluj' })).toBeFocused();
		await page.keyboard.press('Escape');
		await expect(confirm).toHaveCount(0);
		await expect(revoke).toBeFocused();
		expect(
			(await cli.get('/api/v1/groups', { headers: { Authorization: `Bearer ${value}` } })).status()
		).toBe(200);
		await revoke.click();
		await page
			.getByRole('dialog', { name: 'Unieważnić token?' })
			.getByRole('button', { name: 'Unieważnij token' })
			.click();
		await expect(page.getByTestId('token-status')).toContainText('został unieważniony');
		await expect(page.getByTestId('token-row')).toContainText('unieważniony');
		await expect(page.getByRole('button', { name: 'Unieważnij token ci runner' })).toHaveCount(0);
		expect(
			(await cli.get('/api/v1/groups', { headers: { Authorization: `Bearer ${value}` } })).status()
		).toBe(401);
		await cli.dispose();
	});

	test('a user without any token-eligible permission is told so', async ({
		page,
		playwright,
		baseURL
	}) => {
		const api = await adminApi(playwright, baseURL!);
		const u = await api.makeUser(); // no role
		await api.dispose();
		await signIn(page, u, '/account');
		await page.getByRole('button', { name: 'Utwórz token' }).first().click();
		const dlg = page.getByRole('dialog', { name: 'Nowy token API' });
		await expect(dlg).toContainText('nie ma uprawnień, które można przypisać do tokenu');
		await expect(dlg.getByRole('checkbox')).toHaveCount(0);
	});
});

test.describe('user administration', () => {
	test('admin creates a user, grants viewer, the user signs in; reset kills the session', async ({
		page,
		browser,
		baseURL
	}) => {
		const admin = adminCreds();
		const name = `e2e-${Math.random().toString(16).slice(2, 10)}`;
		const temp = freshPassword();
		await signIn(page, admin, '/');
		await expect(page.getByRole('link', { name: 'Użytkownicy' })).toBeVisible();
		await page.getByRole('link', { name: 'Użytkownicy' }).click();
		await expect(page.getByRole('heading', { level: 1, name: 'Użytkownicy' })).toBeVisible();
		await expect(page.getByTestId('users-list')).toBeVisible();
		await shot(page, 'admin-users');

		// Create (with a temporary password); the confirmation dialog appears.
		await page.getByRole('button', { name: 'Dodaj użytkownika' }).click();
		const create = page.getByRole('dialog', { name: 'Nowy użytkownik' });
		await create.getByLabel('Nazwa użytkownika').fill(name);
		await create.getByLabel('Hasło początkowe').fill('krotkie');
		await create.getByRole('button', { name: 'Utwórz użytkownika' }).click();
		await expect(create.getByRole('alert')).toContainText('co najmniej 12 znaków');
		await create.getByLabel('Hasło początkowe').fill(temp);
		await create.getByRole('button', { name: 'Utwórz użytkownika' }).click();
		await confirmWithPassword(page, admin.password);
		await expect(page.getByTestId('admin-status')).toContainText(`Utworzono użytkownika ${name}`);
		const row = page.locator(`[data-testid="user-row"][data-username="${name}"]`);
		await expect(row).toContainText('hasło tymczasowe');

		// Grant viewer, globally.
		await row.getByRole('button', { name: `Role użytkownika ${name}` }).click();
		const panel = page.getByTestId('grants-panel');
		await expect(panel.getByTestId('grants-empty')).toBeVisible();
		await panel.getByLabel('Rola', { exact: true }).selectOption('viewer');
		await panel.getByRole('button', { name: 'Nadaj rolę' }).click();
		await expect(panel.getByTestId('grant-row')).toContainText('Podgląd');
		await expect(panel.getByTestId('grant-row')).toContainText('globalnie');

		// The new user signs in and is sent to the account page to replace the temporary password.
		const u = await newUserPage(browser, baseURL);
		await u.page.goto('/servers');
		await login(u.page, name, temp);
		await expect(u.page).toHaveURL(/\/account$/);
		await expect(u.page.getByTestId('must-change')).toBeVisible();
		await expect(u.page.getByRole('heading', { name: 'Tokeny API' })).toHaveCount(0);
		await expect(u.page.getByRole('link', { name: 'Użytkownicy' })).toHaveCount(0);
		const mine = freshPassword();
		await changePasswordViaUi(u.page, temp, mine);
		await expect(u.page.getByTestId('password-changed')).toBeVisible();
		await expect(u.page.getByRole('heading', { name: 'Tokeny API' })).toBeVisible();
		await u.page.getByRole('link', { name: 'Serwery' }).click();
		await expect(u.page.getByRole('heading', { level: 1, name: 'Serwery' })).toBeVisible();

		// The administrator resets the password: the user's live session dies (401), the old password
		// is dead, the new temporary one forces another change.
		const temp2 = freshPassword();
		await row.getByRole('button', { name: `Reset hasła użytkownika ${name}` }).click();
		const reset = page.getByRole('dialog', { name: `Reset hasła: ${name}` });
		await expect(reset.getByLabel('Użytkownik musi ustawić', { exact: false })).toBeChecked();
		await reset.getByLabel('Nowe hasło tymczasowe').fill(temp2);
		await reset.getByRole('button', { name: 'Zresetuj hasło' }).click();
		await expect(page.getByTestId('admin-status')).toContainText('zostało zresetowane');
		expect((await u.page.request.get('/api/v1/auth/session')).status()).toBe(401);
		await u.page.reload();
		await expect(u.page.getByRole('heading', { level: 1, name: 'Logowanie' })).toBeVisible();
		await login(u.page, name, mine);
		await expect(u.page.getByRole('alert')).toContainText(
			'Nieprawidłowa nazwa użytkownika lub hasło'
		);
		await login(u.page, name, temp2);
		await expect(u.page).toHaveURL(/\/account$/);
		await expect(u.page.getByTestId('must-change')).toBeVisible();

		// Disable (confirm) ends sessions and blocks login; enable restores it.
		await row.getByRole('button', { name: `Wyłącz konto ${name}` }).click();
		const dis = page.getByRole('dialog', { name: 'Wyłączyć konto?' });
		await dis.getByRole('button', { name: 'Wyłącz konto' }).click();
		await expect(page.getByTestId('admin-status')).toContainText('zostało wyłączone');
		await expect(row).toContainText('wyłączony');
		expect((await u.page.request.get('/api/v1/auth/session')).status()).toBe(401);
		await row.getByRole('button', { name: `Włącz konto ${name}` }).click();
		await expect(page.getByTestId('admin-status')).toContainText('zostało włączone');
		await row.getByRole('button', { name: `Odblokuj logowanie użytkownika ${name}` }).click();
		await expect(page.getByTestId('admin-status')).toContainText('Odblokowano logowanie');
		await u.ctx.close();
	});

	test('the last administrator cannot be disabled; the error is explained', async ({ page }) => {
		const admin = adminCreds();
		await signIn(page, admin, '/admin/users');
		const me = page.locator(`[data-testid="user-row"][data-username="${admin.username}"]`);
		await expect(me).toContainText('to Ty');
		await expect(me.getByRole('button', { name: /Zresetuj hasło/ })).toHaveCount(0);
		await expect(me.getByRole('link', { name: 'Zmień swoje hasło' })).toBeVisible();
		await me.getByRole('button', { name: `Wyłącz konto ${admin.username}` }).click();
		const dis = page.getByRole('dialog', { name: 'Wyłączyć konto?' });
		await dis.getByRole('button', { name: 'Wyłącz konto' }).click();
		await confirmWithPassword(page, admin.password);
		await expect(dis.getByRole('alert')).toContainText(
			'musi pozostać co najmniej jeden aktywny administrator'
		);
		await dis.getByRole('button', { name: 'Anuluj' }).click();
		await expect(me).not.toContainText('wyłączony');
		await expect(page.getByTestId('account-username')).toHaveText(admin.username);
	});

	test('a user without rbac.manage sees no admin link and gets the forbidden state', async ({
		page,
		playwright,
		baseURL
	}) => {
		const api = await adminApi(playwright, baseURL!);
		const u = await api.makeUser('operator');
		await api.dispose();
		await signIn(page, u, '/');
		await expect(page.getByRole('link', { name: 'Konto' })).toBeVisible();
		await expect(page.getByRole('link', { name: 'Użytkownicy' })).toHaveCount(0);
		await page.goto('/admin/users');
		await expect(page.getByTestId('account-username')).toHaveText(u.username);
		await expect(page.getByTestId('forbidden')).toContainText('Brak dostępu');
		await expect(page.getByRole('button', { name: 'Dodaj użytkownika' })).toHaveCount(0);
		const r = await new AxeBuilder({ page }).withTags(TAGS).analyze();
		expect(r.violations).toEqual([]);
		// The server, not the page, refuses.
		expect((await page.request.get('/api/v1/users')).status()).toBe(403);
	});

	test('axe with dialogs, keyboard-only dialog flows and phone width', async ({ page }) => {
		const admin = adminCreds();
		await signIn(page, admin, '/admin/users');
		await expect(page.getByTestId('users-list')).toBeVisible();
		let r = await new AxeBuilder({ page }).withTags(TAGS).analyze();
		expect(r.violations).toEqual([]);

		// Keyboard only: open the create dialog with Enter, focus lands inside, Tab stays inside,
		// Escape closes it and returns focus to the button that opened it.
		const add = page.getByRole('button', { name: 'Dodaj użytkownika' });
		await add.focus();
		await page.keyboard.press('Enter');
		const dlg = page.getByRole('dialog', { name: 'Nowy użytkownik' });
		await expect(dlg).toBeVisible();
		await expect(dlg.getByLabel('Nazwa użytkownika')).toBeFocused();
		r = await new AxeBuilder({ page }).withTags(TAGS).analyze();
		expect(r.violations).toEqual([]);
		await dlg.getByLabel('Nazwa użytkownika').focus(); // the axe run may have moved page focus
		for (let i = 0; i < 12; i++) {
			await page.keyboard.press('Tab');
			expect(await page.evaluate(() => !!document.activeElement?.closest('dialog'))).toBe(true);
		}
		for (let i = 0; i < 12; i++) {
			await page.keyboard.press('Shift+Tab');
			expect(await page.evaluate(() => !!document.activeElement?.closest('dialog'))).toBe(true);
		}
		await page.keyboard.press('Escape');
		await expect(dlg).toHaveCount(0);
		await expect(add).toBeFocused();

		// The destructive confirm: focus on the safe choice, Escape cancels, focus returns.
		const disable = page.getByRole('button', { name: `Wyłącz konto ${admin.username}` });
		await disable.focus();
		await page.keyboard.press('Enter');
		const confirm = page.getByRole('dialog', { name: 'Wyłączyć konto?' });
		await expect(confirm.getByRole('button', { name: 'Anuluj' })).toBeFocused();
		r = await new AxeBuilder({ page }).withTags(TAGS).analyze();
		expect(r.violations).toEqual([]);
		await page.keyboard.press('Escape');
		await expect(confirm).toHaveCount(0);
		await expect(disable).toBeFocused();

		await page.setViewportSize({ width: 360, height: 740 });
		await expect(page.getByTestId('users-list')).toBeVisible();
		const overflow = await page.evaluate(
			() => document.documentElement.scrollWidth > document.documentElement.clientWidth
		);
		expect(overflow).toBe(false);
		await shot(page, 'admin-users-360');
		await add.click();
		const wide = await page.evaluate(() => {
			const d = document.querySelector('dialog');
			return d ? d.getBoundingClientRect().right <= window.innerWidth : false;
		});
		expect(wide).toBe(true);
	});
});

test.describe('misc', () => {
	test('a signed-out visitor sees the login view on both new pages', async ({ page }) => {
		for (const p of ['/account', '/admin/users']) {
			await page.goto(p);
			await expect(page.getByRole('heading', { level: 1, name: 'Logowanie' })).toBeVisible();
		}
	});
});
