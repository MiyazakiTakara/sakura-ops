// The server of the default project runs WITHOUT a database, so login is not configured
// (503 auth_not_configured). The UI must keep the pre-auth prototype usable and say why.
import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('no login configured: the shell opens with a calm notice and no account controls', async ({
	page
}) => {
	await page.goto('/');
	await expect(page.getByRole('heading', { level: 1, name: 'Pulpit' })).toBeVisible();
	await expect(page.getByTestId('auth-not-configured')).toContainText(
		'Logowanie nie jest skonfigurowane (tryb deweloperski)'
	);
	await expect(page.getByRole('button', { name: 'Wyloguj' })).toHaveCount(0);
	await expect(page.getByTestId('account-username')).toHaveCount(0);
	await expect(page.getByRole('alert')).toHaveCount(0); // informational, not an error
	const r = await new AxeBuilder({ page })
		.withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'])
		.analyze();
	expect(r.violations).toEqual([]);
});

test('no login configured: the session probe is a GET and no login request is made', async ({
	page
}) => {
	const seen: string[] = [];
	page.on('request', (r) => {
		if (r.url().includes('/api/')) seen.push(`${r.method()} ${new URL(r.url()).pathname}`);
	});
	await page.goto('/');
	await expect(page.getByTestId('auth-not-configured')).toBeVisible();
	expect(seen).toEqual(['GET /api/v1/auth/session']);
});
