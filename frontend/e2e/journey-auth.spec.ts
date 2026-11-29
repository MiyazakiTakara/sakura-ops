// One complete keyboard-only journey against the REAL hub with login and PostgreSQL: sign in,
// reach every route and the account pages through the tab order, open the terminal, run help,
// leave with Ctrl+], close it and sign out. No mouse event is used after page.goto; every control
// is reached by Tab/Shift+Tab and activated by Enter or Space, and every stop is checked for a
// visible focus indicator (WCAG 2.4.7, 2.4.11). File name ends in "auth.spec.ts": auth project.
import { expect, test, type Locator, type Page } from '@playwright/test';
import { authCreds, outputText, termInput, win } from './helpers';

/** Press `key` until `target` has focus (at most `max` times): proves it is in the tab order. */
async function tabTo(
	page: Page,
	target: Locator,
	key: 'Tab' | 'Shift+Tab' = 'Tab',
	max = 25
): Promise<void> {
	for (let i = 0; i < max; i++) {
		if (await target.evaluate((el) => el === document.activeElement).catch(() => false)) return;
		await page.keyboard.press(key);
	}
	await expect(target).toBeFocused();
}

/** The focused element draws a visible indicator: an outline of real width, or a box shadow. */
async function expectFocusRing(page: Page, what: string): Promise<void> {
	const ring = await page.evaluate(() => {
		const el = document.activeElement as HTMLElement;
		const cs = getComputedStyle(el);
		const outline = cs.outlineStyle !== 'none' && parseFloat(cs.outlineWidth) >= 2;
		return { outline, shadow: cs.boxShadow !== 'none', tag: el.tagName };
	});
	expect(ring.outline || ring.shadow, `${what}: visible focus indicator`).toBe(true);
}

test('keyboard only: sign in, every route, terminal help, Ctrl+] and sign out', async ({
	page
}) => {
	const c = authCreds();
	await page.goto('/');
	// Login: the username field already has focus; Tab reaches password and the submit button.
	await expect(page.getByLabel('Nazwa użytkownika')).toBeFocused();
	await expectFocusRing(page, 'username');
	await page.keyboard.type(c.username);
	await page.keyboard.press('Tab');
	await expect(page.getByLabel('Hasło')).toBeFocused();
	await page.keyboard.type(c.password);
	await page.keyboard.press('Tab');
	const submit = page.getByRole('button', { name: 'Zaloguj' });
	await expect(submit).toBeFocused();
	await expectFocusRing(page, 'Zaloguj');
	await page.keyboard.press('Enter');
	await expect(page.getByTestId('account-username')).toHaveText(c.username);

	// First stop in the shell is the skip link; it jumps to the content.
	await page.keyboard.press('Tab');
	const skip = page.getByRole('link', { name: 'Przejdź do treści' });
	await expect(skip).toBeFocused();
	await expectFocusRing(page, 'skip link');
	await page.keyboard.press('Enter');
	await expect(page.getByRole('main')).toBeFocused();

	// Every route of the main navigation, then the account pages in the top bar.
	const nav = page.getByRole('navigation', { name: 'Główna nawigacja' });
	for (const [name, path] of [
		['Serwery', '/servers'],
		['Zadania', '/tasks'],
		['Ustawienia', '/settings'],
		['Pulpit', '/']
	] as const) {
		await tabTo(page, nav.getByRole('link', { name }), 'Shift+Tab');
		await expectFocusRing(page, name);
		await page.keyboard.press('Enter');
		await expect(page).toHaveURL(path);
		await expect(page.getByRole('heading', { level: 1, name })).toBeVisible();
		await expect(page.getByRole('main')).toBeFocused(); // focus follows the navigation
	}
	for (const [name, path, h1] of [
		['Konto', '/account', 'Konto'],
		['Użytkownicy', '/admin/users', 'Użytkownicy']
	] as const) {
		const link = page.getByRole('group', { name: 'Konto' }).getByRole('link', { name });
		// After a navigation focus is on the content; Shift+Tab walks back to the top bar.
		await tabTo(page, link, 'Shift+Tab');
		await expectFocusRing(page, name);
		await page.keyboard.press('Enter');
		await expect(page).toHaveURL(path);
		await expect(page.getByRole('heading', { level: 1, name: h1 })).toBeVisible();
	}

	// Terminal: open from the capsule by keyboard, run help, leave with Ctrl+].
	const terminalButton = page.getByRole('button', { name: 'Terminal' });
	await tabTo(page, terminalButton, 'Shift+Tab'); // the capsule precedes the content
	await expectFocusRing(page, 'Terminal button');
	await page.keyboard.press('Enter');
	await expect(win(page)).toBeVisible();
	await expect(termInput(page)).toBeFocused();
	await page.keyboard.type('help');
	await page.keyboard.press('Enter');
	await expect.poll(() => outputText(page)).toContain('Wylogowuje');
	await page.keyboard.press('Control+]');
	await expect(page.getByRole('toolbar', { name: /pasek tytułu/ })).toBeFocused();
	await expectFocusRing(page, 'title bar');
	// The controls of the window, in order, then back into the terminal.
	for (const name of ['Minimalizuj', 'Maksymalizuj', 'Zamknij']) {
		await page.keyboard.press('Tab');
		await expect(page.getByRole('button', { name })).toBeFocused();
		await expectFocusRing(page, name);
	}
	await page.keyboard.press('Enter'); // Zamknij
	await expect(win(page)).toBeHidden();
	await expect(terminalButton).toBeFocused(); // focus returns to the opener

	// Sign out with the keyboard.
	const logout = page.getByRole('button', { name: 'Wyloguj' });
	await tabTo(page, logout, 'Shift+Tab');
	await expectFocusRing(page, 'Wyloguj');
	await page.keyboard.press('Space');
	await expect(page.getByRole('heading', { level: 1, name: 'Logowanie' })).toBeVisible();
	await expect(page.getByLabel('Nazwa użytkownika')).toBeFocused();
});
