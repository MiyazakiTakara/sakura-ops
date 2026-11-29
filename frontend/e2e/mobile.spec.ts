// Phone journeys by touch against the REAL hub with login and PostgreSQL (project phone-chromium:
// Pixel 7 emulation at 360 px; phone-webkit: iPhone SE emulation, WebKit). Emulation, not a
// physical device: real touch keyboards, OS zoom and browser chrome are manual QA (docs/dev/e2e.md).
// Every interaction is a tap (`locator.tap()` dispatches touch events), never a mouse click.
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { authCreds, outputText, run, termInput, watchPage, win } from './helpers';

const TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'];
const menu = (p: Page) => p.getByRole('button', { name: 'Menu' });
const nav = (p: Page) => p.getByRole('navigation', { name: 'Główna nawigacja' });

async function noOverflow(page: Page): Promise<void> {
	const over = await page.evaluate(
		() => document.documentElement.scrollWidth - document.documentElement.clientWidth
	);
	expect(over).toBeLessThanOrEqual(0);
}

async function tapLogin(page: Page): Promise<void> {
	const c = authCreds();
	await page.goto('/');
	await page.getByLabel('Nazwa użytkownika').tap();
	await page.keyboard.type(c.username);
	await page.getByLabel('Hasło').tap();
	await page.keyboard.type(c.password);
	await page.getByRole('button', { name: 'Zaloguj' }).tap();
	await expect(page.getByTestId('account-username')).toHaveText(c.username);
}

test.describe('phone, touch only', () => {
	test('the device is really a touch phone and the login view fits', async ({ page }) => {
		await page.goto('/');
		expect(await page.evaluate(() => navigator.maxTouchPoints)).toBeGreaterThan(0);
		expect(await page.evaluate(() => matchMedia('(pointer: coarse)').matches)).toBe(true);
		await expect(page.getByRole('heading', { level: 1, name: 'Logowanie' })).toBeVisible();
		await noOverflow(page);
		for (const l of [
			page.getByLabel('Nazwa użytkownika'),
			page.getByLabel('Hasło'),
			page.getByRole('button', { name: 'Zaloguj' })
		]) {
			expect((await l.boundingBox())?.height).toBeGreaterThanOrEqual(44);
		}
		const r = await new AxeBuilder({ page }).withTags(TAGS).analyze();
		expect(r.violations.map((v) => v.id)).toEqual([]);
	});

	test('tap login, the menu opens and closes, every route is reachable by tap', async ({
		page
	}) => {
		const problems = await watchPage(page);
		await tapLogin(page);
		await expect(nav(page)).toBeHidden(); // the capsule sits behind Menu on a phone
		await expect(menu(page)).toHaveAttribute('aria-expanded', 'false');
		for (const [name, path] of [
			['Serwery', '/servers'],
			['Zadania', '/tasks'],
			['Ustawienia', '/settings'],
			['Pulpit', '/']
		] as const) {
			await menu(page).tap();
			await expect(menu(page)).toHaveAttribute('aria-expanded', 'true');
			await expect(nav(page)).toBeVisible();
			const link = nav(page).getByRole('link', { name });
			expect((await link.boundingBox())?.height).toBeGreaterThanOrEqual(44);
			await link.tap();
			await expect(page).toHaveURL(path);
			await expect(page.getByRole('heading', { level: 1, name })).toBeVisible();
			await expect(nav(page)).toBeHidden(); // navigating closes the menu
			await noOverflow(page);
		}
		// Menu toggles shut by a second tap too.
		await menu(page).tap();
		await menu(page).tap();
		await expect(nav(page)).toBeHidden();
		expect(problems.filter((p) => !p.includes('Failed to load resource'))).toEqual([]);
	});

	test('Ustawienia by tap: the edit form opens, fits 360 px and is cancelled', async ({ page }) => {
		await tapLogin(page);
		await menu(page).tap();
		await nav(page).getByRole('link', { name: 'Ustawienia' }).tap();
		await expect(page.getByRole('heading', { level: 1, name: 'Ustawienia' })).toBeVisible();
		await page.getByRole('button', { name: 'Edytuj' }).tap();
		await expect(page.getByLabel('Nazwa instancji')).toBeVisible();
		await noOverflow(page);
		for (const n of ['Zapisz', 'Anuluj']) {
			const b = page.getByRole('button', { name: n });
			await b.scrollIntoViewIfNeeded();
			expect((await b.boundingBox())?.height).toBeGreaterThanOrEqual(44);
		}
		const r = await new AxeBuilder({ page }).withTags(TAGS).analyze();
		expect(r.violations.map((v) => v.id)).toEqual([]);
		await page.getByRole('button', { name: 'Anuluj' }).tap();
		await expect(page.getByRole('button', { name: 'Edytuj' })).toBeVisible();
	});

	test('Konto by tap: the password form fits and shows client validation without a request', async ({
		page
	}) => {
		await tapLogin(page);
		await page.getByRole('link', { name: 'Konto' }).tap();
		await expect(page.getByRole('heading', { level: 1, name: 'Konto' })).toBeVisible();
		await expect(page.getByRole('heading', { level: 2, name: 'Zmiana hasła' })).toBeVisible();
		await noOverflow(page);
		const posts: string[] = [];
		page.on('request', (rq) => {
			if (rq.method() === 'POST') posts.push(rq.url());
		});
		await page.getByRole('button', { name: /Zmień hasło/ }).tap();
		await expect(page.getByRole('alert').first()).toBeVisible();
		expect(posts).toEqual([]);
		const r = await new AxeBuilder({ page }).withTags(TAGS).analyze();
		expect(r.violations.map((v) => v.id)).toEqual([]);
	});

	test('terminal by tap: opens full screen, runs help, closes, then logout by tap', async ({
		page
	}) => {
		const problems = await watchPage(page);
		await tapLogin(page);
		await menu(page).tap();
		await page.getByRole('button', { name: 'Terminal' }).tap();
		await expect(win(page)).toBeVisible();
		const vp = page.viewportSize()!;
		const b = (await win(page).boundingBox())!;
		expect(Math.round(b.x)).toBe(0);
		expect(Math.round(b.y)).toBe(0);
		expect(Math.round(b.width)).toBe(vp.width);
		// A phone window is full screen, so there is nothing to drag or resize: no resize handle.
		await expect(page.getByRole('slider', { name: /Zmień rozmiar/ })).toHaveCount(0);
		await noOverflow(page);
		await page.locator('.xterm-rows').getByText('skr >').first().waitFor();
		// Tapping the terminal focuses the xterm input (what raises a touch keyboard).
		await page.locator('.xterm-screen').tap();
		await expect(termInput(page)).toBeFocused();
		await run(page, 'help');
		await expect.poll(() => outputText(page)).toContain('whoami');
		await run(page, 'whoami');
		await expect.poll(() => outputText(page)).toContain(authCreds().username);
		const r = await new AxeBuilder({ page }).withTags(TAGS).analyze();
		expect(r.violations.map((v) => v.id)).toEqual([]);
		await page.getByRole('button', { name: 'Zamknij' }).tap();
		await expect(win(page)).toBeHidden();
		await expect(menu(page)).toBeVisible();
		await page.getByRole('button', { name: 'Wyloguj' }).tap();
		await expect(page.getByRole('heading', { level: 1, name: 'Logowanie' })).toBeVisible();
		expect(problems.filter((p) => !p.includes('Failed to load resource'))).toEqual([]);
	});
});
