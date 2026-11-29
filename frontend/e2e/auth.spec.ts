// Browser login, logout and session handling against the REAL hub with a real PostgreSQL
// (e2e/support/auth-server.mjs). The only mocks are route interceptions for failure modes that
// cannot be provoked safely (503, 429 with a chosen Retry-After); production code has no hooks.
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { mkdirSync } from 'node:fs';
import { authCreds } from './helpers';

const TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'];
const SESSION_COOKIE = 'sakuraops_session'; // -insecure-dev-cookies name
const apiError = (code: string) => ({ code, message: 'fictional', request_id: 'req-e2e-1' });

const user = (p: Page) => p.getByLabel('Nazwa użytkownika');
const pass = (p: Page) => p.getByLabel('Hasło');
const submit = (p: Page) => p.getByRole('button', { name: 'Zaloguj' });
const username = (p: Page) => p.getByTestId('account-username');

async function shot(page: Page, name: string): Promise<void> {
	const dir = process.env.SAKURAOPS_E2E_SHOTS_DIR;
	if (!dir) return;
	mkdirSync(dir, { recursive: true });
	await page.screenshot({ path: `${dir}/${name}.png`, fullPage: true });
}

async function login(page: Page, name = authCreds().username, pw = authCreds().password) {
	await user(page).fill(name);
	await pass(page).fill(pw);
	await pass(page).press('Enter');
}

/** CSP violations and uncaught errors. Browser "Failed to load resource" lines for the expected
 * 401/429 answers are not app problems and are excluded. */
async function watch(page: Page): Promise<string[]> {
	const problems: string[] = [];
	await page.exposeFunction('__cspReport', (m: string) => problems.push(`csp: ${m}`));
	await page.addInitScript(() => {
		document.addEventListener('securitypolicyviolation', (e) => {
			(window as unknown as { __cspReport: (m: string) => void }).__cspReport(
				`${e.violatedDirective} ${e.blockedURI}`
			);
		});
	});
	page.on('console', (m) => {
		if (m.type() === 'error' && !m.text().startsWith('Failed to load resource')) {
			problems.push(`${m.type()}: ${m.text()}`);
		}
	});
	page.on('pageerror', (e) => problems.push(`pageerror: ${e.message}`));
	return problems;
}

test.describe('signed out', () => {
	test('shows the login view, not the shell, and focuses the first field', async ({ page }) => {
		const problems = await watch(page);
		await page.goto('/');
		await expect(page.getByRole('heading', { level: 1, name: 'Logowanie' })).toBeVisible();
		await expect(user(page)).toBeFocused();
		await expect(user(page)).toHaveAttribute('autocomplete', 'username');
		await expect(pass(page)).toHaveAttribute('autocomplete', 'current-password');
		await expect(pass(page)).toHaveAttribute('type', 'password');
		await expect(page.getByRole('navigation')).toHaveCount(0);
		await expect(page.getByRole('button', { name: 'Terminal' })).toHaveCount(0);
		await expect(page.getByRole('button', { name: 'Wyloguj' })).toHaveCount(0);
		await expect(page).toHaveTitle('Logowanie — SakuraOps');
		await shot(page, 'login');
		expect(problems).toEqual([]);
	});

	test('wrong password: generic error, focus on the summary, nothing leaks into the URL', async ({
		page
	}) => {
		const creds = authCreds();
		await page.goto('/');
		await login(page, creds.username, 'definitely-not-the-password');
		const alert = page.getByRole('alert');
		await expect(alert).toContainText('Nieprawidłowa nazwa użytkownika lub hasło');
		await expect(alert).toBeFocused();
		await expect(pass(page)).toHaveValue('');
		await expect(user(page)).toHaveValue(creds.username);
		await expect(submit(page)).toBeEnabled();
		expect(page.url()).not.toContain('definitely');
		expect(page.url()).not.toContain('password');
		expect(new URL(page.url()).search).toBe('');
		// The same text for an unknown user: no account enumeration through the UI.
		await login(page, 'nobody-here', 'definitely-not-the-password');
		await expect(page.getByRole('alert')).toContainText(
			'Nieprawidłowa nazwa użytkownika lub hasło'
		);
	});

	test('empty fields are reported without a request', async ({ page }) => {
		let posted = 0;
		page.on('request', (r) => {
			if (r.method() === 'POST') posted++;
		});
		await page.goto('/');
		await submit(page).click();
		await expect(page.getByRole('alert')).toContainText('Podaj nazwę użytkownika i hasło');
		await expect(user(page)).toBeFocused();
		expect(posted).toBe(0);
	});

	test('the submit button is disabled while the request is pending', async ({ page }) => {
		await page.goto('/');
		let release: () => void = () => {};
		const gate = new Promise<void>((r) => (release = r));
		await page.route('**/api/v1/auth/login', async (route) => {
			await gate;
			await route.fulfill({
				status: 401,
				contentType: 'application/json',
				body: JSON.stringify(apiError('invalid_credentials'))
			});
		});
		await user(page).fill('alice');
		await pass(page).fill('whatever-pass-1');
		await submit(page).click();
		await expect(page.getByRole('button', { name: 'Logowanie…' })).toBeDisabled();
		release();
		await expect(page.getByRole('alert')).toContainText('Nieprawidłowa');
		await expect(submit(page)).toBeEnabled();
	});

	test('429 shows the wait time from Retry-After', async ({ page }) => {
		await page.goto('/');
		await page.route('**/api/v1/auth/login', (route) =>
			route.fulfill({
				status: 429,
				headers: { 'Retry-After': '42' },
				contentType: 'application/json',
				body: JSON.stringify(apiError('login_throttled'))
			})
		);
		await login(page, 'alice', 'whatever-pass-1');
		await expect(page.getByRole('alert')).toContainText('Spróbuj ponownie za 42 s');
		await expect(page.getByRole('alert')).toBeFocused();
	});

	test('real server throttle: repeated failures for one unknown name end in a wait message', async ({
		page
	}) => {
		await page.goto('/');
		let text = '';
		for (let i = 0; i < 8 && !text.includes('Zbyt wiele'); i++) {
			await login(page, 'throttle-probe', 'definitely-not-the-password');
			await expect(page.getByRole('alert')).toBeVisible();
			await expect(submit(page)).toBeEnabled();
			text = (await page.getByRole('alert').textContent()) ?? '';
		}
		expect(text).toMatch(
			/Zbyt wiele nieudanych prób logowania\. Spróbuj ponownie za \d+ (s|min)\./
		);
	});

	test('503 busy and unavailable have their own messages with the request id', async ({ page }) => {
		await page.goto('/');
		let code = 'busy';
		await page.route('**/api/v1/auth/login', (route) =>
			route.fulfill({
				status: 503,
				headers: { 'Retry-After': '2' },
				contentType: 'application/json',
				body: JSON.stringify(apiError(code))
			})
		);
		await login(page, 'alice', 'whatever-pass-1');
		await expect(page.getByRole('alert')).toContainText('Serwer jest zajęty');
		code = 'auth_unavailable';
		await login(page, 'alice', 'whatever-pass-1');
		await expect(page.getByRole('alert')).toContainText('chwilowo niedostępne');
		await expect(page.getByRole('alert')).toContainText('req-e2e-1');
	});

	test('session check failure shows an error with retry, never a signed-in shell', async ({
		page
	}) => {
		let fail = true;
		await page.route('**/api/v1/auth/session', (route) =>
			fail
				? route.fulfill({
						status: 503,
						contentType: 'application/json',
						body: JSON.stringify(apiError('auth_unavailable'))
					})
				: route.continue()
		);
		await page.goto('/');
		await expect(page.getByRole('heading', { name: 'Nie można sprawdzić sesji' })).toBeVisible();
		await expect(page.getByRole('alert')).toContainText('req-e2e-1');
		await expect(page.getByRole('navigation')).toHaveCount(0);
		fail = false;
		await page.getByRole('button', { name: 'Spróbuj ponownie' }).click();
		await expect(page.getByRole('heading', { level: 1, name: 'Logowanie' })).toBeVisible();
	});

	test('axe: no violations on the login view', async ({ page }) => {
		await page.goto('/');
		await expect(user(page)).toBeVisible();
		const r = await new AxeBuilder({ page }).withTags(TAGS).analyze();
		expect(r.violations).toEqual([]);
		await login(page, 'alice', 'definitely-not-the-password');
		await expect(page.getByRole('alert')).toBeVisible();
		const r2 = await new AxeBuilder({ page }).withTags(TAGS).analyze();
		expect(r2.violations).toEqual([]);
	});
});

test.describe('signed in', () => {
	test('login shows the shell with the username; the route the user wanted is kept', async ({
		page
	}) => {
		const problems = await watch(page);
		await page.goto('/servers');
		await expect(user(page)).toBeFocused();
		await login(page);
		await expect(username(page)).toHaveText('alice');
		await expect(page).toHaveURL(/\/servers$/);
		await expect(page.getByRole('heading', { level: 1, name: 'Serwery' })).toBeVisible();
		await expect(page.getByRole('navigation', { name: 'Główna nawigacja' })).toBeVisible();
		await expect(page.getByTestId('auth-not-configured')).toHaveCount(0);
		await page.getByRole('link', { name: 'Pulpit' }).click();
		await expect(page.getByRole('heading', { level: 1, name: 'Pulpit' })).toBeVisible();
		await shot(page, 'shell-signed-in');
		expect(problems).toEqual([]);
	});

	test('the session cookie is HttpOnly and invisible to scripts; nothing is stored', async ({
		page,
		context
	}) => {
		await page.goto('/');
		await login(page);
		await expect(username(page)).toBeVisible();
		const cookies = await context.cookies();
		const c = cookies.find((x) => x.name === SESSION_COOKIE);
		expect(c).toBeDefined();
		expect(c?.httpOnly).toBe(true);
		expect(c?.sameSite).toBe('Strict');
		expect(c?.path).toBe('/');
		expect(await page.evaluate(() => document.cookie)).not.toContain(SESSION_COOKIE);
		const stored = await page.evaluate(() => ({
			local: localStorage.length,
			session: sessionStorage.length,
			html: document.documentElement.outerHTML
		}));
		expect(stored.local).toBe(0);
		expect(stored.session).toBe(0);
		expect(stored.html).not.toContain(c!.value);
		expect(page.url()).not.toContain(authCreds().password);
	});

	test('reload keeps the session', async ({ page }) => {
		await page.goto('/');
		await login(page);
		await expect(username(page)).toHaveText('alice');
		await page.reload();
		await expect(username(page)).toHaveText('alice');
		await expect(page.getByRole('heading', { level: 1, name: 'Pulpit' })).toBeVisible();
	});

	test('keyboard only: type, Tab, type, Enter; then reach Wyloguj with Tab and use Enter', async ({
		page
	}) => {
		const creds = authCreds();
		await page.goto('/');
		await expect(user(page)).toBeFocused();
		await page.keyboard.type(creds.username);
		await page.keyboard.press('Tab');
		await expect(pass(page)).toBeFocused();
		await page.keyboard.type(creds.password);
		await page.keyboard.press('Enter');
		await expect(username(page)).toHaveText('alice');
		const logout = page.getByRole('button', { name: 'Wyloguj' });
		for (let i = 0; i < 12 && !(await logout.evaluate((e) => e === document.activeElement)); i++) {
			await page.keyboard.press('Tab');
		}
		await expect(logout).toBeFocused();
		await page.keyboard.press('Enter');
		await expect(page.getByRole('heading', { level: 1, name: 'Logowanie' })).toBeVisible();
		await expect(user(page)).toBeFocused();
	});

	test('logout returns to login; the old cookie and later API calls are 401', async ({
		page,
		context,
		playwright,
		baseURL
	}) => {
		await page.goto('/');
		await login(page);
		await expect(username(page)).toBeVisible();
		const old = (await context.cookies()).find((x) => x.name === SESSION_COOKIE)!;
		expect((await page.request.get('/api/v1/auth/session')).status()).toBe(200);

		await page.getByRole('button', { name: 'Wyloguj' }).click();
		await expect(page.getByRole('heading', { level: 1, name: 'Logowanie' })).toBeVisible();
		await expect(page.getByRole('status')).toContainText('Wylogowano');
		await expect(user(page)).toBeFocused();
		await expect(page.getByRole('button', { name: 'Wyloguj' })).toHaveCount(0);

		expect((await page.request.get('/api/v1/auth/session')).status()).toBe(401);
		// A copy of the old cookie is useless: the session is revoked on the server.
		const thief = await playwright.request.newContext({
			baseURL,
			extraHTTPHeaders: { Cookie: `${old.name}=${old.value}` }
		});
		expect((await thief.get('/api/v1/auth/session')).status()).toBe(401);
		await thief.dispose();
		// And reloading stays signed out.
		await page.reload();
		await expect(page.getByRole('heading', { level: 1, name: 'Logowanie' })).toBeVisible();
	});

	test('failed logout is shown and the session stays', async ({ page }) => {
		await page.goto('/');
		await login(page);
		await expect(username(page)).toBeVisible();
		await page.route('**/api/v1/auth/logout', (route) =>
			route.fulfill({
				status: 503,
				contentType: 'application/json',
				body: JSON.stringify(apiError('auth_unavailable'))
			})
		);
		await page.getByRole('button', { name: 'Wyloguj' }).click();
		await expect(page.getByTestId('auth-notice')).toContainText('Nie udało się wylogować');
		await expect(username(page)).toHaveText('alice');
		await expect(page.getByRole('button', { name: 'Wyloguj' })).toBeEnabled();
		await page.unroute('**/api/v1/auth/logout');
		await page.getByRole('button', { name: 'Wyloguj' }).click();
		await expect(page.getByRole('heading', { level: 1, name: 'Logowanie' })).toBeVisible();
	});

	test('a session that ended elsewhere sends the user back to login', async ({ page, context }) => {
		await page.goto('/tasks');
		await login(page);
		await expect(username(page)).toBeVisible();
		await context.clearCookies(); // as if the server had expired the session
		await page.getByRole('button', { name: 'Wyloguj' }).click(); // any API call gets a 401
		await expect(page.getByRole('heading', { level: 1, name: 'Logowanie' })).toBeVisible();
		await expect(page).toHaveURL(/\/tasks$/);
		await login(page);
		await expect(page.getByRole('heading', { level: 1, name: 'Zadania' })).toBeVisible();
	});

	test('the floating terminal still works after login and is gone after logout', async ({
		page
	}) => {
		await page.goto('/');
		await login(page);
		await page.getByRole('button', { name: 'Terminal' }).click();
		await expect(page.locator('.xterm-rows').getByText('skr >').first()).toBeVisible();
		await page.getByRole('button', { name: 'Wyloguj' }).click();
		await expect(page.getByRole('heading', { level: 1, name: 'Logowanie' })).toBeVisible();
		await expect(page.locator('.xterm-rows')).toHaveCount(0);
	});

	test('phone width: the account area fits without horizontal scroll', async ({ page }) => {
		await page.setViewportSize({ width: 360, height: 700 });
		await page.goto('/');
		await login(page);
		await expect(username(page)).toBeVisible();
		await expect(page.getByRole('button', { name: 'Wyloguj' })).toBeVisible();
		const overflow = await page.evaluate(
			() => document.documentElement.scrollWidth > document.documentElement.clientWidth
		);
		expect(overflow).toBe(false);
	});

	test('axe: no violations on the signed-in shell', async ({ page }) => {
		await page.goto('/');
		await login(page);
		await expect(username(page)).toBeVisible();
		const r = await new AxeBuilder({ page }).withTags(TAGS).analyze();
		expect(r.violations).toEqual([]);
	});
});
