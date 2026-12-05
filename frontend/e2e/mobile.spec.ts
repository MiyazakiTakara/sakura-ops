// Phone journeys by touch against the REAL hub with login and PostgreSQL (project phone-chromium:
// Pixel 7 emulation at 360 px; phone-webkit: iPhone SE emulation, WebKit). Emulation, not a
// physical device: real touch keyboards, OS zoom and browser chrome are manual QA (docs/dev/e2e.md).
// Every interaction is a tap (`locator.tap()` dispatches touch events), never a mouse click.
import { expect, test, type Page } from '@playwright/test';
import {
	adminApi,
	authCreds,
	axeScan,
	outputText,
	run,
	termInput,
	watchPage,
	win
} from './helpers';
import {
	activeHost,
	agentIdentity,
	driveResult,
	driveSigning,
	idFrom,
	publish,
	reportCapabilities
} from './runs-support';

const menu = (p: Page) => p.getByRole('button', { name: 'Menu' });
const nav = (p: Page) => p.getByRole('navigation', { name: 'Główna nawigacja' });

async function noOverflow(page: Page): Promise<void> {
	const over = await page.evaluate(
		() => document.documentElement.scrollWidth - document.documentElement.clientWidth
	);
	expect(over).toBeLessThanOrEqual(0);
}

async function tapLogin(
	page: Page,
	c: { username: string; password: string } = authCreds()
): Promise<void> {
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
		// WebKit reports maxTouchPoints 0 even with touch enabled, so accept touch events too.
		expect(
			await page.evaluate(() => navigator.maxTouchPoints > 0 || 'ontouchstart' in window)
		).toBe(true);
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
		const r = await axeScan(page).analyze();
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
		const r = await axeScan(page).analyze();
		expect(r.violations.map((v) => v.id)).toEqual([]);
		await page.getByRole('button', { name: 'Anuluj' }).tap();
		await expect(page.getByRole('button', { name: 'Edytuj' })).toBeVisible();
	});

	test('Audyt by tap: the history table reflows to stacked rows at 360 px', async ({
		page,
		playwright,
		baseURL
	}) => {
		const api = await adminApi(playwright, baseURL!);
		const created = await api.send('POST', '/api/v1/hosts', {
			alias: `lab-a${Math.random().toString(16).slice(2, 8)}`,
			description: 'Fictional phone audit host',
			env: 'lab',
			tags: []
		});
		expect(created.status()).toBe(201);
		const hostId = ((await created.json()) as { id: string }).id;
		await api.dispose();
		await tapLogin(page);
		await page.goto(`/admin/audit?host=${hostId}`);
		await expect(page.getByRole('heading', { level: 1, name: 'Historia audytu' })).toBeVisible();
		const row = page.getByTestId('audit-row');
		await expect(row).toHaveCount(1);
		await noOverflow(page);
		const head = await page.locator('thead').first().boundingBox();
		expect(head === null || head.height <= 1).toBe(true);
		const cells = await row
			.locator('td')
			.evaluateAll((els) => els.map((e) => Math.round(e.getBoundingClientRect().top)));
		expect(new Set(cells).size).toBe(cells.length);
		for (const l of [page.getByLabel('Zdarzenie'), page.getByLabel('Wynik')]) {
			expect((await l.boundingBox())?.height).toBeGreaterThanOrEqual(44);
		}
		const r = await axeScan(page).analyze();
		expect(r.violations.map((v) => v.id)).toEqual([]);
	});

	test('Serwery by tap: the host table reflows to stacked rows at 360 px, targets are 44 px', async ({
		page,
		playwright,
		baseURL
	}) => {
		const api = await adminApi(playwright, baseURL!);
		const alias = `lab-m${Math.random().toString(16).slice(2, 8)}`;
		const created = await api.send('POST', '/api/v1/hosts', {
			alias,
			description: 'Fictional phone test host',
			env: 'prod',
			tags: ['edge']
		});
		expect(created.status()).toBe(201);
		await api.dispose();
		await tapLogin(page);
		await page.goto(`/servers?q=${alias}`);
		await expect(page.getByRole('heading', { level: 1, name: 'Serwery' })).toBeVisible();
		const row = page.getByTestId('host-row');
		await expect(row).toHaveCount(1);
		await noOverflow(page);
		// Stacked: the column header row is not shown and the cells sit one under another.
		const head = await page.locator('thead').boundingBox();
		expect(head === null || head.height <= 1).toBe(true);
		const cells = await row
			.locator('td')
			.evaluateAll((els) => els.map((e) => Math.round(e.getBoundingClientRect().top)));
		expect(new Set(cells).size).toBe(cells.length);
		for (const l of [
			page.getByLabel('Szukaj po początku aliasu'),
			page.getByLabel('Stan', { exact: true }),
			row.getByRole('link', { name: alias })
		]) {
			expect((await l.boundingBox())?.height).toBeGreaterThanOrEqual(44);
		}
		const r = await axeScan(page).analyze();
		expect(r.violations.map((v) => v.id)).toEqual([]);
		await row.getByRole('link', { name: alias }).tap();
		await expect(page.getByRole('heading', { level: 1, name: alias })).toBeVisible();
		await noOverflow(page);
	});

	test('Zadania by tap: catalog, detail and editor fit 360 px, targets are 44 px, no way to run', async ({
		page
	}) => {
		await tapLogin(page);
		await page.goto('/tasks?source=builtin');
		await expect(page.getByRole('heading', { level: 1, name: 'Zadania' })).toBeVisible();
		const rows = page.getByTestId('task-row');
		await expect(rows).toHaveCount(20);
		await noOverflow(page);
		const head = await page.locator('thead').boundingBox();
		expect(head === null || head.height <= 1).toBe(true); // stacked rows, no header row
		const cells = await rows
			.first()
			.locator('td')
			.evaluateAll((els) => els.map((e) => Math.round(e.getBoundingClientRect().top)));
		expect(new Set(cells).size).toBe(cells.length);
		for (const l of [
			page.getByLabel('Szukaj w identyfikatorze lub nazwie'),
			page.getByLabel('Ryzyko', { exact: true }),
			page.locator('label[for="tf-retired"]'),
			page.getByRole('link', { name: 'Nowe zadanie' }),
			rows.first().getByRole('link')
		]) {
			expect((await l.boundingBox())?.height).toBeGreaterThanOrEqual(44);
		}
		await expect(page.getByRole('button', { name: /uruchom|run/i })).toHaveCount(0);
		const r = await axeScan(page).analyze();
		expect(r.violations.map((v) => v.id)).toEqual([]);

		await page.goto('/tasks/linux-updates-audit');
		await expect(page.getByTestId('form-preview')).toBeVisible();
		await expect(page.getByTestId('definition-json')).toBeVisible();
		await noOverflow(page);
		const copy = page.getByRole('button', { name: 'Kopiuj jako własne' });
		expect((await copy.boundingBox())?.height).toBeGreaterThanOrEqual(44);
		await copy.tap();
		const dlg = page.getByRole('dialog', { name: 'Kopiuj jako własne' });
		await expect(dlg).toBeVisible();
		await noOverflow(page);
		for (const n of ['Anuluj', 'Utwórz szkic']) {
			expect(
				(await dlg.getByRole('button', { name: n }).boundingBox())?.height
			).toBeGreaterThanOrEqual(44);
		}
		await dlg.getByRole('button', { name: 'Anuluj' }).tap();

		await page.goto('/tasks/drafts/new');
		await expect(page.locator('.cm-content')).toBeVisible();
		await expect(page.getByTestId('validation-ok')).toBeVisible();
		await noOverflow(page);
		for (const n of ['Zapisz szkic', 'Sprawdź teraz']) {
			expect(
				(await page.getByRole('button', { name: n }).boundingBox())?.height
			).toBeGreaterThanOrEqual(44);
		}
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
		const r = await axeScan(page).analyze();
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
		// The help list is longer than a phone screen, so its end is what stays visible.
		await expect.poll(() => outputText(page)).toContain('Skróty:');
		await run(page, 'whoami');
		await expect.poll(() => outputText(page)).toContain(authCreds().username);
		const r = await axeScan(page).analyze();
		expect(r.violations.map((v) => v.id)).toEqual([]);
		await page.getByRole('button', { name: 'Zamknij' }).tap();
		await expect(win(page)).toBeHidden();
		await expect(menu(page)).toBeVisible();
		await page.getByRole('button', { name: 'Wyloguj' }).tap();
		await expect(page.getByRole('heading', { level: 1, name: 'Logowanie' })).toBeVisible();
		expect(problems.filter((p) => !p.includes('Failed to load resource'))).toEqual([]);
	});

	test('Plan and run by tap: the form, the review and the live run reflow at 360 px', async ({
		page,
		playwright,
		baseURL
	}) => {
		const slug = `echo-${Math.random().toString(16).slice(2, 8)}`;
		const api = await adminApi(playwright, baseURL!);
		await publish(api, slug);
		const host = await activeHost(api);
		const operator = await api.makeUser('operator');
		await api.dispose();
		await tapLogin(page, operator);
		await page.goto(`/tasks/${slug}/versions/1`);
		const form = page.getByTestId('plan-form');
		await expect(form).toBeVisible();
		await noOverflow(page);
		await form.getByLabel('Wiadomość').tap();
		await page.keyboard.type('telefon');
		const box = form.getByLabel(host.alias);
		await box.scrollIntoViewIfNeeded();
		await box.check();
		for (const b of [form.getByTestId('plan-submit'), form.getByLabel('Wiadomość')]) {
			await b.scrollIntoViewIfNeeded();
			expect((await b.boundingBox())?.height).toBeGreaterThanOrEqual(44);
		}
		await form.getByTestId('plan-submit').tap();
		await expect(page).toHaveURL(/\/plans\//);
		await expect(page.getByTestId('plan-check-ok')).toBeVisible();
		await noOverflow(page);
		const planAxe = await axeScan(page).analyze();
		expect(planAxe.violations.map((v) => v.id)).toEqual([]);
		const run = page.getByTestId('plan-run');
		await run.scrollIntoViewIfNeeded();
		expect((await run.boundingBox())?.height).toBeGreaterThanOrEqual(44);
		await run.tap();
		await expect(page).toHaveURL(/\/runs\//);
		await expect(page.getByTestId('run-state')).toHaveText('w kolejce');
		await expect(page.getByTestId('run-link')).toHaveAttribute('data-link', 'live');
		driveSigning(idFrom(page.url()));
		await expect(page.getByTestId('run-state')).toHaveText('trwa');
		await noOverflow(page);
		const head = await page.locator('thead').first().boundingBox();
		expect(head === null || head.height <= 1).toBe(true); // stacked rows, as the other tables
		const runAxe = await axeScan(page).analyze();
		expect(runAxe.violations.map((v) => v.id)).toEqual([]);
	});

	test('MVP smoke by tap (NEXT-036): dashboard, servers and the result of a run fit 360 px', async ({
		page,
		playwright,
		baseURL
	}) => {
		const api = await adminApi(playwright, baseURL!);
		const host = await activeHost(api);
		await agentIdentity(api, host.id);
		reportCapabilities(host.id, ['agent.ping@1', 'agent.version@1', 'linux.facts@1']);
		const operator = await api.makeUser('operator');
		await api.dispose();
		await tapLogin(page, operator);
		await expect(page.getByRole('heading', { level: 1, name: 'Pulpit' })).toBeVisible();
		await expect(page.getByRole('heading', { level: 2, name: 'Wymaga uwagi' })).toBeVisible();
		await noOverflow(page);

		await menu(page).tap();
		await nav(page).getByRole('link', { name: 'Serwery' }).tap();
		await expect(page).toHaveURL('/servers');
		await expect(page.getByRole('link', { name: host.alias }).first()).toBeVisible();
		await noOverflow(page);

		await page.goto('/tasks/linux-facts/versions/1');
		const form = page.getByTestId('plan-form');
		const box = form.getByLabel(host.alias);
		await box.scrollIntoViewIfNeeded();
		await box.check();
		await form.getByTestId('plan-submit').tap();
		await expect(page).toHaveURL(/\/plans\//);
		await page.getByTestId('plan-run').tap();
		await expect(page).toHaveURL(/\/runs\//);
		const runId = idFrom(page.url());
		driveSigning(runId);
		driveResult(runId, {
			action: 'linux.facts',
			outputs: {
				os_id: 'ol',
				os_version: '8.10',
				kernel: '5.15.0-300.el8uek.x86_64',
				arch: 'amd64',
				uptime_seconds: 3600,
				boot_id: '0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d',
				status: 'ok',
				error_code: '',
				changed: false,
				adapter_id: 'linux-common',
				adapter_version: '1'
			}
		});
		await expect(page.getByTestId('run-state')).toHaveText('zakończone powodzeniem');
		await expect(page.getByTestId('result-outputs').locator('[data-output="os_id"]')).toHaveText(
			'ol'
		);
		await noOverflow(page);
		const res = await axeScan(page).analyze();
		expect(res.violations.map((v) => v.id)).toEqual([]);
	});
});
