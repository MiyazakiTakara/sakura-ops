// Routing, page states and the SPA fallback (NEXT-009) against the real hub WITHOUT a database
// (the default project): login is not configured, so what the pages must do in that mode is
// asserted here. Failure modes that cannot be provoked safely (a 403, a failing refresh) use
// route interception of a fictional signed-in session; production code has no test hooks.
// Signed-in behaviour against a real database is in settings-auth.spec.ts.
import { expect, test, type Page } from '@playwright/test';
import { axeScan, watchPage, win } from './helpers';

const ROUTES: ReadonlyArray<readonly [string, string]> = [
	['/', 'Pulpit'],
	['/servers', 'Serwery'],
	['/tasks', 'Zadania'],
	['/runs', 'Uruchomienia'],
	['/settings', 'Ustawienia']
];
const apiError = (code: string) => ({ code, message: 'fictional', request_id: 'req-route-1' });
const nav = (page: Page) => page.getByRole('navigation', { name: 'Główna nawigacja' });

async function noViolations(page: Page): Promise<void> {
	const r = await axeScan(page).analyze();
	expect(
		r.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(', ')}`)
	).toEqual([]);
}

async function fakeSession(page: Page, permissions: string[]): Promise<void> {
	await page.route('**/api/v1/auth/session', (route) =>
		route.fulfill({
			status: 200,
			contentType: 'application/json',
			body: JSON.stringify({
				user: {
					id: 'u-1',
					username: 'fictional-user',
					is_admin: false,
					permissions: { global: permissions, groups: [] }
				},
				csrf_token: 'fictional-csrf',
				idle_expires_at: '2030-01-01T00:00:00Z',
				absolute_expires_at: '2030-01-01T12:00:00Z'
			})
		})
	);
}

const STATUS = {
	time: '2026-01-02T03:04:05Z',
	hub: { version: 'dev', commit: '0123456789ab', modified: false },
	database: { status: 'ready', schema_version: 5 },
	auth: { configured: true }
};
const SETTINGS = {
	instance_name: 'Lab Sakura',
	timezone: 'Europe/Warsaw',
	public_url: '',
	revision: 2,
	updated_at: '2026-01-02T03:04:05Z'
};

function json(body: unknown, status = 200) {
	return { status, contentType: 'application/json', body: JSON.stringify(body) };
}

test.describe('SPA fallback: route identifiers may end in a static extension (#26)', () => {
	for (const ext of ['css', 'js', 'json', 'png', 'svg', 'html', 'map', 'woff2', 'txt']) {
		test(`/servers/web.${ext} is an application route, not an asset 404`, async ({ request }) => {
			const res = await request.get(`/servers/web.${ext}`);
			expect(res.status()).toBe(200);
			expect(res.headers()['content-type']).toContain('text/html');
			expect(await res.text()).toContain('<div');
		});
	}

	test('the shell renders the not-found page for such an identifier', async ({ page }) => {
		// /servers/<id> and /tasks/<slug> are real routes (NEXT-013b, NEXT-014c); a segment that cannot be
		// an id or a slug (a dot) is an identifier, not a page, so it gets the shell's not-found page.
		await page.goto('/tasks/web.css');
		await expect(
			page.getByRole('heading', { level: 1, name: 'Nie znaleziono strony' })
		).toBeVisible();
		await expect(nav(page)).toBeVisible();
	});

	test('only /_app/ and the listed root files are assets: a missing one is a JSON 404', async ({
		request
	}) => {
		for (const path of [
			'/_app/missing.js',
			'/_app/immutable/missing.css',
			'/favicon.ico',
			'/robots.txt'
		]) {
			const res = await request.get(path);
			expect(res.status(), path).toBe(404);
			expect(res.headers()['content-type'], path).toContain('application/json');
			expect(Object.keys(await res.json()).sort()).toEqual(['code', 'message', 'request_id']);
		}
	});

	test('a real build asset is served with its type and the immutable cache header', async ({
		page,
		request
	}) => {
		await page.goto('/');
		const src = await page.locator('link[rel=modulepreload]').first().getAttribute('href');
		expect(src).toMatch(/^\/_app\/immutable\//);
		const res = await request.get(src!);
		expect(res.status()).toBe(200);
		expect(res.headers()['content-type']).toContain('javascript');
		expect(res.headers()['cache-control']).toContain('immutable');
	});
});

test.describe('routes and navigation', () => {
	test('every route has a title, one h1 and a current marker; nothing is a dead link', async ({
		page
	}) => {
		for (const [path, name] of ROUTES) {
			await page.goto(path);
			await expect(page.getByRole('heading', { level: 1 })).toHaveText(name);
			await expect(page).toHaveTitle(`${name} — SakuraOps`);
			await expect(nav(page).locator('[aria-current="page"]')).toHaveText(name);
		}
		// Every in-app link on every route resolves to a page that is not the not-found page.
		const hrefs = new Set<string>();
		for (const [path] of ROUTES) {
			await page.goto(path);
			await expect(page.getByRole('heading', { level: 1 })).toBeVisible(); // hydrated
			for (const h of await page
				.locator('a[href^="/"]')
				.evaluateAll((as) => as.map((a) => a.getAttribute('href') ?? ''))) {
				hrefs.add(h);
			}
		}
		expect([...hrefs].sort()).toEqual(['/', '/runs', '/servers', '/settings', '/tasks']);
	});

	test('keyboard only: Tab to a nav link and Enter navigate; the content gets focus', async ({
		page
	}) => {
		await page.goto('/');
		await page.getByRole('heading', { level: 1 }).waitFor();
		await nav(page).getByRole('link', { name: 'Pulpit' }).focus();
		await page.keyboard.press('Tab');
		await expect(nav(page).getByRole('link', { name: 'Serwery' })).toBeFocused();
		await page.keyboard.press('Enter');
		await expect(page).toHaveURL('/servers');
		await expect(page.getByRole('main')).toBeFocused();
		await page.keyboard.press('Shift+Tab');
		// Back to the nav, then two links on to Ustawienia (Zadania, Uruchomienia, Ustawienia).
		await nav(page).getByRole('link', { name: 'Zadania' }).focus();
		await page.keyboard.press('Tab');
		await expect(nav(page).getByRole('link', { name: 'Uruchomienia' })).toBeFocused();
		await page.keyboard.press('Tab');
		await expect(nav(page).getByRole('link', { name: 'Ustawienia' })).toBeFocused();
		await page.keyboard.press('Enter');
		await expect(page).toHaveURL('/settings');
		await expect(page.getByRole('heading', { level: 1, name: 'Ustawienia' })).toBeVisible();
	});

	test('browser back and forward keep the page and the current marker in step', async ({
		page
	}) => {
		await page.goto('/');
		await page.getByRole('heading', { level: 1, name: 'Pulpit' }).waitFor();
		await nav(page).getByRole('link', { name: 'Serwery' }).click();
		await expect(page).toHaveURL('/servers');
		await nav(page).getByRole('link', { name: 'Zadania' }).click();
		await expect(page).toHaveURL('/tasks');
		await page.goBack();
		await expect(page.getByRole('heading', { level: 1, name: 'Serwery' })).toBeVisible();
		await expect(nav(page).locator('[aria-current="page"]')).toHaveText('Serwery');
		await page.goForward();
		await expect(page.getByRole('heading', { level: 1, name: 'Zadania' })).toBeVisible();
	});
});

test.describe('page states without a database', () => {
	for (const [path, what] of [
		['/servers', 'Rejestr serwerów'],
		['/tasks', 'Katalog zadań']
	] as const) {
		test(`${path}: honest empty state, says what is missing, no controls, no data`, async ({
			page
		}) => {
			await page.goto(path);
			const main = page.getByRole('main');
			await expect(main.getByRole('heading', { level: 2, name: 'Niedostępne' })).toBeVisible();
			await expect(main).toContainText(what);
			await expect(main.getByRole('button')).toHaveCount(0);
			await expect(main.getByRole('link')).toHaveCount(0);
			await expect(main.getByRole('table')).toHaveCount(0);
			await expect(main.getByRole('list')).toHaveCount(0);
		});
	}

	test('/settings: unavailable in development mode, with a reason and no request for settings', async ({
		page
	}) => {
		const calls: string[] = [];
		page.on('request', (r) => {
			const p = new URL(r.url()).pathname;
			if (p.startsWith('/api/')) calls.push(p);
		});
		await page.goto('/settings');
		await expect(page.getByTestId('settings-unavailable')).toContainText('wymagają zalogowanego');
		await expect(page.getByRole('main').getByRole('button', { name: 'Edytuj' })).toHaveCount(0);
		await page.waitForLoadState('networkidle');
		expect(calls).toEqual(['/api/v1/auth/session']);
	});

	test('Pulpit has no invented figures: no counters, no tables, no charts', async ({ page }) => {
		await page.goto('/');
		const main = page.getByRole('main');
		await expect(main.getByRole('table')).toHaveCount(0);
		await expect(main.getByRole('img')).toHaveCount(0);
		await expect(main.locator('canvas, svg')).toHaveCount(0);
		await expect(main).not.toContainText(/\b\d+\s*(serwer|zadań|agent)/i);
	});

	test('404: heading, the path, a working link back, current marker absent', async ({ page }) => {
		await page.goto('/no/such/page');
		await expect(page.getByTestId('not-found')).toContainText('/no/such/page');
		await expect(nav(page).locator('[aria-current="page"]')).toHaveCount(0);
		await page.getByRole('main').getByRole('link', { name: 'Pulpitu' }).click();
		await expect(page).toHaveURL('/');
		await expect(page.getByRole('heading', { level: 1, name: 'Pulpit' })).toBeVisible();
	});
});

test.describe('page states with a signed-in session (fictional, intercepted)', () => {
	test('forbidden: a 403 on settings says so, shows no data and offers no retry loop', async ({
		page
	}) => {
		await fakeSession(page, []);
		await page.route('**/api/v1/status', (r) => r.fulfill(json(STATUS)));
		await page.route('**/api/v1/settings', (r) => r.fulfill(json(apiError('forbidden'), 403)));
		await page.goto('/settings');
		const box = page.getByTestId('resource-forbidden');
		await expect(box).toContainText('Brak uprawnień');
		await expect(box).toContainText('req-route-1');
		await expect(page.getByTestId('settings-values')).toHaveCount(0);
		await expect(page.getByRole('button', { name: 'Edytuj' })).toHaveCount(0);
		await noViolations(page);
	});

	test('loading, then the read view; no edit control without the administration permission', async ({
		page
	}) => {
		await fakeSession(page, ['host.read']);
		await page.route('**/api/v1/status', (r) => r.fulfill(json(STATUS)));
		let release: () => void = () => {};
		const gate = new Promise<void>((r) => (release = r));
		await page.route('**/api/v1/settings', async (r) => {
			await gate;
			await r.fulfill(json(SETTINGS));
		});
		await page.goto('/settings');
		await expect(page.getByTestId('resource-loading')).toBeVisible();
		release();
		await expect(page.getByTestId('value-instance_name')).toHaveText('Lab Sakura');
		await expect(page.getByTestId('value-timezone')).toHaveText('Europe/Warsaw');
		await expect(page.getByTestId('value-public_url')).toHaveText('Nie ustawiono');
		await expect(page.getByTestId('settings-readonly')).toBeVisible();
		await expect(page.getByRole('button', { name: 'Edytuj' })).toHaveCount(0);
		await noViolations(page);
	});

	test('error with a next step and a retry that recovers', async ({ page }) => {
		await fakeSession(page, ['host.read']);
		await page.route('**/api/v1/status', (r) => r.fulfill(json(STATUS)));
		let fail = true;
		await page.route('**/api/v1/settings', (r) =>
			fail ? r.fulfill(json(apiError('settings_unavailable'), 503)) : r.fulfill(json(SETTINGS))
		);
		await page.goto('/settings');
		const err = page.getByTestId('resource-error');
		await expect(err).toContainText('Nie udało się wczytać ustawień instancji');
		await expect(err).toContainText('Następny krok');
		await expect(err).toContainText('settings_unavailable');
		await noViolations(page);
		fail = false;
		await err.getByRole('button', { name: 'Spróbuj ponownie' }).click();
		await expect(page.getByTestId('value-instance_name')).toHaveText('Lab Sakura');
		await expect(err).toHaveCount(0);
	});

	test('stale: a failed refresh keeps the old values, labelled as not current, and hides editing', async ({
		page
	}) => {
		await fakeSession(page, ['host.read', 'rbac.manage']);
		await page.route('**/api/v1/status', (r) => r.fulfill(json(STATUS)));
		let fail = false;
		await page.route('**/api/v1/settings', (r) => (fail ? r.abort() : r.fulfill(json(SETTINGS))));
		await page.goto('/settings');
		await expect(page.getByRole('button', { name: 'Edytuj' })).toBeVisible();
		fail = true;
		await page.getByRole('button', { name: 'Odśwież' }).click();
		const stale = page.getByTestId('resource-stale');
		await expect(stale).toContainText('Dane nieaktualne');
		await expect(stale).toContainText('Ostatni udany odczyt');
		await expect(page.getByTestId('value-instance_name')).toHaveText('Lab Sakura');
		await expect(page.getByRole('button', { name: 'Edytuj' })).toHaveCount(0);
		await noViolations(page);
		fail = false;
		await stale.getByRole('button', { name: 'Odśwież' }).click();
		await expect(stale).toHaveCount(0);
		await expect(page.getByRole('button', { name: 'Edytuj' })).toBeVisible();
	});

	test('hub status row: facts from /api/v1/status, then stale and unreachable when it stops answering', async ({
		page
	}) => {
		await fakeSession(page, ['host.read']);
		let fail = false;
		await page.route('**/api/v1/status', (r) => (fail ? r.abort() : r.fulfill(json(STATUS))));
		await page.goto('/');
		const row = page.getByTestId('status-hub');
		await expect(row).toContainText('Działa');
		await expect(row).toContainText('Wersja huba: dev (commit 0123456789ab)');
		await expect(row).toContainText('Baza danych: gotowa, wersja schematu 5');
		await expect(row).toContainText('Logowanie lokalne: skonfigurowane');
		// No invented components.
		await expect(page.getByRole('main')).not.toContainText(/agent(ów|i)?: \d/i);
		fail = true;
		await page.getByRole('button', { name: 'Sprawdź teraz' }).click();
		await expect(row).toContainText('Brak odpowiedzi');
		await expect(row).toContainText('jest nieaktualny');
		await expect(row).toContainText('Wersja huba: dev');
		await noViolations(page);
	});

	test('a database that is not ready is reported by the status row, not hidden', async ({
		page
	}) => {
		await fakeSession(page, []);
		await page.route('**/api/v1/status', (r) =>
			r.fulfill(json({ ...STATUS, database: { status: 'schema_outdated', schema_version: 3 } }))
		);
		await page.goto('/');
		const row = page.getByTestId('status-hub');
		await expect(row).toContainText('Działa, baza niegotowa');
		await expect(row).toContainText('schemat starszy, niż wymaga hub, wersja schematu 3');
	});
});

test.describe('accessibility and layout of every route', () => {
	for (const [path, name] of [...ROUTES, ['/does-not-exist', 'Nie znaleziono strony']] as const) {
		test(`${path}: axe finds no violations`, async ({ page }) => {
			await page.goto(path);
			await expect(page.getByRole('heading', { level: 1, name })).toBeVisible();
			await expect(page.getByRole('main').getByRole('heading', { level: 2 }).first()).toBeVisible();
			await noViolations(page);
		});

		test(`${path}: no horizontal scroll at 360 px`, async ({ page }) => {
			await page.setViewportSize({ width: 360, height: 800 });
			await page.goto(path);
			await expect(page.getByRole('heading', { level: 1, name })).toBeVisible();
			const overflow = await page.evaluate(
				() => document.documentElement.scrollWidth - document.documentElement.clientWidth
			);
			expect(overflow).toBeLessThanOrEqual(0);
		});
	}

	test('the terminal is Polish: accessible name, description, language, no English banner', async ({
		page
	}) => {
		await page.goto('/');
		await page.getByRole('button', { name: 'Terminal' }).click();
		const group = page.getByRole('group', { name: 'Terminal skr' });
		await expect(group).toBeVisible();
		await expect(group).toHaveAccessibleDescription(/Ctrl\+\]/);
		await expect(page.locator('.terminal-host [lang="en"]')).toHaveCount(0);
		await expect(win(page)).toHaveAttribute('lang', 'pl');
		await expect(page.locator('.xterm-rows')).not.toContainText(/spike/i);
		await expect(page.locator('.xterm-helper-textarea')).toHaveAttribute(
			'aria-label',
			'Wiersz poleceń skr'
		);
	});

	test('no console errors or CSP violations on the routes in development mode', async ({
		page
	}) => {
		const problems = await watchPage(page);
		for (const [path] of [...ROUTES, ['/nope', '']]) {
			await page.goto(path!);
			await page.getByRole('heading', { level: 1 }).waitFor();
		}
		await page.waitForLoadState('networkidle');
		// /readyz really answers 503 here; the browser logs that load failure itself.
		expect(problems.filter((p) => !/503|Failed to load resource/.test(p))).toEqual([]);
	});
});
