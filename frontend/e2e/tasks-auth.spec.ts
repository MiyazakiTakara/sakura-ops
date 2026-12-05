// Task catalog, editor, drafts and publishing UI (NEXT-014c) against the REAL hub with a real
// PostgreSQL (e2e/support/auth-server.mjs). Setup goes through the real API as the shared
// administrator; the behaviour under test is driven through the browser. Tasks and users are
// fictional and random per test, so tests run in parallel on one database. The name matches
// AUTH_SPECS, so every browser family runs it on its -auth project (no trace, no video).
import { expect, test, type Page, type PlaywrightWorkerArgs } from '@playwright/test';
import { randomBytes } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import {
	adminApi,
	authCreds,
	axeScan,
	lastLine,
	openShellTerminal,
	outputText,
	run
} from './helpers';

type Admin = Awaited<ReturnType<typeof adminApi>>;
type Playwright = PlaywrightWorkerArgs['playwright'];

const rnd = () => randomBytes(4).toString('hex');
const nav = (p: Page) => p.getByRole('navigation', { name: 'Główna nawigacja' });
const dialog = (p: Page, name: string) => p.getByRole('dialog', { name });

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

async function signIn(
	page: Page,
	c: { username: string; password: string },
	path: string
): Promise<void> {
	await page.goto(path);
	await page.getByLabel('Nazwa użytkownika', { exact: true }).fill(c.username);
	await page.getByLabel('Hasło', { exact: true }).fill(c.password);
	await page.getByLabel('Hasło', { exact: true }).press('Enter');
	await expect(page.getByTestId('account-username')).toHaveText(c.username);
}

/** The first write that needs a fresh password confirmation raises this dialog on a new session. */
async function confirmWithPassword(page: Page): Promise<void> {
	const dlg = dialog(page, 'Potwierdź hasło');
	await expect(dlg).toBeVisible();
	await dlg.getByLabel('Twoje hasło').fill(authCreds().password);
	await dlg.getByRole('button', { name: 'Potwierdź' }).click();
	await expect(dlg).toHaveCount(0);
}

async function withApi<T>(
	playwright: Playwright,
	baseURL: string | undefined,
	fn: (api: Admin) => Promise<T>
): Promise<T> {
	const api = await adminApi(playwright, baseURL!);
	try {
		return await fn(api);
	} finally {
		await api.dispose();
	}
}

interface DocOptions {
	version?: number;
	name?: string;
	step?: Record<string, unknown>;
	inputs?: Record<string, unknown>;
}

/** A valid Sakura Task v1 as pretty JSON (one read-only step), with optional extras. */
function taskDoc(id: string, o: DocOptions = {}): string {
	return (
		JSON.stringify(
			{
				apiVersion: 'sakuraops/v1',
				kind: 'Task',
				metadata: { id, version: o.version ?? 1, name: o.name ?? 'E2E task' },
				...(o.inputs ? { inputs: o.inputs } : {}),
				// linux.reboot.status has no adapter yet (NEXT-022 and NEXT-030 gave one to linux.facts and linux.resources), so these custom tasks stay "unavailable".
				steps: [{ id: 'main', action: 'linux.reboot.status', version: 1, ...(o.step ?? {}) }]
			},
			null,
			2
		) + '\n'
	);
}

/** Creates, publishes and removes the draft of a custom task through the API. */
async function publishViaApi(api: Admin, id: string, o: DocOptions = {}): Promise<void> {
	await api.reauth();
	const d = await api.send('POST', '/api/v1/task-drafts', {
		format: 'json',
		source: taskDoc(id, o)
	});
	if (d.status() !== 201) throw new Error(`create draft failed: ${d.status()}`);
	const draftId = ((await d.json()) as { id: string }).id;
	const p = await api.send('POST', `/api/v1/task-drafts/${draftId}/publish`, undefined, {
		'If-Match': d.headers()['etag']!
	});
	if (p.status() !== 201) throw new Error(`publish failed: ${p.status()}`);
	await api.send('DELETE', `/api/v1/task-drafts/${draftId}`);
}

async function createDraftViaApi(api: Admin, id: string, o: DocOptions = {}): Promise<string> {
	const d = await api.send('POST', '/api/v1/task-drafts', {
		format: 'json',
		source: taskDoc(id, o)
	});
	if (d.status() !== 201) throw new Error(`create draft failed: ${d.status()}`);
	return ((await d.json()) as { id: string }).id;
}

const cm = (p: Page) => p.locator('.cm-content');

async function waitForEditor(page: Page): Promise<void> {
	await expect(cm(page)).toBeVisible();
}

/** Replaces the whole editor text, the way a paste does (CodeMirror reads the DOM change). */
async function setEditor(page: Page, text: string): Promise<void> {
	await cm(page).click();
	await page.keyboard.press('ControlOrMeta+a');
	await page.keyboard.insertText(text);
	await expect
		.poll(async () =>
			(await page.locator('.cm-line').allInnerTexts()).join('\n').replace(/\n+$/, '')
		)
		.toBe(text.replace(/\n+$/, ''));
}

const valid = (page: Page) => page.getByTestId('validation-ok');
const invalid = (page: Page) => page.getByTestId('validation-bad');

// ---------------------------------------------------------------------------------------------

test.describe('catalog', () => {
	test('20 builtins: the 6 with an adapter are available, the other 14 say they are not, filters in the URL', async ({
		page
	}) => {
		await signIn(page, authCreds(), '/tasks');
		await expect(page.getByRole('heading', { level: 1, name: 'Zadania' })).toBeVisible();
		await expect(page.getByTestId('not-runnable-banner')).toContainText(
			'Uruchamianie jest ograniczone'
		);

		await page.getByLabel('Źródło', { exact: true }).selectOption('builtin');
		await expect(page).toHaveURL(/source=builtin/);
		const rows = page.getByTestId('task-row');
		await expect(rows).toHaveCount(20);
		await expect(page.getByTestId('tasks-count')).toContainText('Wyświetlono: 20');
		// NEXT-022 and NEXT-030: exactly agent-ping, agent-version, linux-facts and linux-resources have an adapter; every other row says it is unavailable in words.
		await expect(page.locator('[data-runnable="no"]')).toHaveCount(14);
		await expect(page.locator('[data-runnable="yes"]')).toHaveCount(6);
		for (const name of [
			'Sprawdź połączenie',
			'Sprawdź wersję agenta',
			'Informacje o systemie',
			'Sprawdź zasoby',
			'Sprawdź usługi, pakiety i restart',
			'Sprawdź aktualizacje z pamięci podręcznej'
		]) {
			await expect(rows.filter({ hasText: name }).locator('[data-runnable]')).toHaveAttribute(
				'data-runnable',
				'yes'
			);
			await expect(rows.filter({ hasText: name })).toContainText('dostępne do uruchomienia');
		}
		const reboot = rows.filter({ hasText: 'linux-reboot-status' });
		await expect(reboot.locator('[data-runnable]')).toHaveAttribute('data-runnable', 'no');
		await expect(reboot).toContainText('niedostępne: adapter nieodebrany');
		await expect(rows.first()).toContainText('wbudowane');
		await expect(page.getByRole('button', { name: /uruchom|run|start/i })).toHaveCount(0);
		// Risk is text with an explanation, not colour only.
		await expect(page.locator('[data-risk="D0"]').first()).toContainText('D0 – diagnostyka');
		await expect(page.locator('[data-risk="Z2"]').first()).toContainText('możliwy przestój');
		await shot(page, 'tasks-catalog');

		await page.getByLabel('Ryzyko', { exact: true }).selectOption('Z2');
		await expect(page).toHaveURL(/risk=Z2/);
		await expect(rows.first()).toBeVisible();
		await expect(rows).toHaveCount(await page.locator('[data-risk="Z2"]').count()); // every row is Z2
		await page.reload();
		await expect(page.getByLabel('Ryzyko', { exact: true })).toHaveValue('Z2');
		await expect(rows.first()).toBeVisible();
		await expect(rows).toHaveCount(await page.locator('[data-risk="Z2"]').count());
		expect(await rows.count()).toBeGreaterThan(0);

		await page.getByRole('button', { name: 'Wyczyść filtry' }).click();
		await page.getByLabel('Szukaj w identyfikatorze lub nazwie').fill('linux-facts');
		await expect(rows).toHaveCount(1);
		await expect(page).toHaveURL(/q=linux-facts/);
		await page.getByLabel('Szukaj w identyfikatorze lub nazwie').fill('zzz-nothing');
		await expect(page.getByTestId('tasks-empty')).toContainText('Brak wyników');

		await noViolations(page);
	});

	test('a custom task shows up as "własne", retired ones only with the toggle', async ({
		page,
		playwright,
		baseURL
	}) => {
		const slug = `e2e-${rnd()}`;
		await withApi(playwright, baseURL, async (api) => {
			await publishViaApi(api, slug);
			await api.reauth();
			const r = await api.send('POST', `/api/v1/tasks/${slug}/retire`);
			expect(r.status()).toBe(200);
		});
		await signIn(page, authCreds(), `/tasks?q=${slug}`);
		await expect(page.getByTestId('tasks-empty')).toContainText('Brak wyników');
		await page.getByLabel('Pokaż wycofane').check();
		await expect(page).toHaveURL(/retired=1/);
		const row = page.getByTestId('task-row');
		await expect(row).toHaveCount(1);
		await expect(row).toContainText('własne');
		await expect(row).toContainText('wycofane');
	});

	test('52 custom tasks are paged with the cursor ("Pokaż więcej")', async ({
		page,
		playwright,
		baseURL
	}) => {
		test.setTimeout(180_000);
		const p = `pg-${rnd()}`;
		await withApi(playwright, baseURL, async (api) => {
			for (let i = 0; i < 52; i++) await publishViaApi(api, `${p}-${String(i).padStart(2, '0')}`);
		});
		await signIn(page, authCreds(), `/tasks?q=${p}`);
		await expect(page.getByTestId('task-row')).toHaveCount(50);
		await expect(page.getByTestId('tasks-count')).toContainText('Są kolejne strony');
		await page.getByRole('button', { name: 'Pokaż więcej' }).click();
		await expect(page.getByTestId('task-row')).toHaveCount(52);
		await expect(page.getByRole('button', { name: 'Pokaż więcej' })).toHaveCount(0);
	});

	test('loading, error with retry and forbidden are real states', async ({ page }) => {
		await signIn(page, authCreds(), '/');
		// Loading: the answer is held back.
		let release: () => void = () => {};
		const held = new Promise<void>((r) => (release = r));
		await page.route('**/api/v1/tasks?*', async (route) => {
			await held;
			await route.continue();
		});
		await nav(page).getByRole('link', { name: 'Zadania' }).click();
		await expect(page.getByTestId('resource-loading')).toBeVisible();
		release();
		await expect(page.getByTestId('task-row').first()).toBeVisible();
		await page.unroute('**/api/v1/tasks?*');

		// Error: 500 shows the failure and a retry that works.
		let fail = true;
		await page.route('**/api/v1/tasks?*', (route) =>
			fail
				? route.fulfill({
						status: 500,
						contentType: 'application/json',
						body: JSON.stringify({ code: 'internal_error', message: 'm', request_id: 'req-x' })
					})
				: route.continue()
		);
		await page.reload();
		await expect(page.getByTestId('resource-error')).toContainText(
			'Nie udało się wczytać katalogu'
		);
		fail = false;
		await page.getByRole('button', { name: 'Spróbuj ponownie' }).click();
		await expect(page.getByTestId('task-row').first()).toBeVisible();
		await page.unroute('**/api/v1/tasks?*');

		// Forbidden: said as the server's decision, no data.
		await page.route('**/api/v1/tasks?*', (route) =>
			route.fulfill({
				status: 403,
				contentType: 'application/json',
				body: JSON.stringify({ code: 'forbidden', message: 'm', request_id: 'req-y' })
			})
		);
		await page.reload();
		await expect(page.getByTestId('resource-forbidden')).toContainText('Brak uprawnień');
		await expect(page.getByTestId('task-row')).toHaveCount(0);
		await noViolations(page);
	});
});

test.describe('task detail', () => {
	test('linux-facts: canonical definition, digest, steps and availability (runnable since NEXT-022)', async ({
		page
	}) => {
		await signIn(page, authCreds(), '/tasks');
		await page.getByRole('link', { name: 'Informacje o systemie' }).click();
		await expect(page).toHaveURL(/\/tasks\/linux-facts$/);
		await expect(
			page.getByRole('heading', { level: 1, name: 'Informacje o systemie' })
		).toBeVisible();
		await expect(page.getByTestId('detail-availability-banner')).toContainText(
			'dostępne do uruchomienia'
		);
		await expect(page.getByTestId('builtin-note')).toContainText('niezmienne');
		await expect(page.getByTestId('definition-digest')).toContainText(/^sha256:[0-9a-f]{64}$/);
		await expect(page.getByTestId('definition-json')).toContainText('"id": "linux-facts"');
		const step = page.getByTestId('step-row');
		await expect(step).toHaveCount(1);
		await expect(step).toContainText('main');
		await expect(step).toContainText('linux.facts@1');
		await expect(step).toContainText('zawsze');
		await expect(page.getByRole('link', { name: 'Wersja 1' })).toHaveAttribute(
			'aria-current',
			'page'
		);
		await expect(page.getByRole('button', { name: /uruchom|run/i })).toHaveCount(0);
		// A builtin has no "Wycofaj": the server refuses it as well.
		await expect(page.getByRole('button', { name: 'Wycofaj' })).toHaveCount(0);
		await shot(page, 'task-detail');
		await noViolations(page);

		await page.getByRole('link', { name: 'Wersja 1' }).click();
		await expect(page).toHaveURL(/\/tasks\/linux-facts\/versions\/1$/);
		await page.goto('/tasks/linux-facts/versions/99');
		await expect(page.getByTestId('task-not-found')).toBeVisible();
		await page.goto('/tasks/no-such-task-x');
		await expect(page.getByTestId('task-not-found')).toBeVisible();
		// Not a slug: no request to the hub, the shell's own not-found page.
		await page.goto('/tasks/linux.facts.json');
		await expect(
			page.getByRole('heading', { level: 1, name: 'Nie znaleziono strony' })
		).toBeVisible();
	});

	test('the generated form preview: types, enum, default, required, client-side checks, no submit', async ({
		page,
		playwright,
		baseURL
	}) => {
		const slug = `e2e-${rnd()}`;
		await withApi(playwright, baseURL, (api) =>
			publishViaApi(api, slug, {
				inputs: {
					note: { type: 'string', label: 'Notatka' },
					count: { type: 'integer', label: 'Liczba', default: 3 },
					verbose: { type: 'boolean', label: 'Szczegóły', default: true },
					names: { type: 'string_list', label: 'Nazwy' },
					scope: {
						type: 'string',
						label: 'Zakres',
						default: 'all',
						enum: ['all', 'security']
					}
				}
			})
		);
		await signIn(page, authCreds(), `/tasks/${slug}`);
		const prev = page.getByTestId('form-preview');
		await expect(prev).toBeVisible();
		await expect(page.getByTestId('form-preview-note')).toContainText(
			'Podgląd formularza — wartości z podglądu nie są wysyłane'
		);
		// Nothing to submit: no button and no submit control inside the preview.
		await expect(prev.getByRole('button')).toHaveCount(0);
		await expect(prev.locator('[type="submit"], form')).toHaveCount(0);

		await expect(prev.getByLabel('Notatka')).toBeVisible();
		await expect(prev.getByText('(wymagane)').first()).toBeVisible();
		await expect(prev.getByLabel('Liczba')).toHaveValue('3');
		await expect(prev.getByLabel('Szczegóły')).toBeChecked();
		await expect(prev.getByLabel('Zakres')).toHaveValue('all');
		await expect(prev.getByLabel('Zakres').locator('option')).toHaveText(['all', 'security']);
		await expect(prev.getByLabel('Nazwy')).toHaveValue('');

		// Client-side checks: required, integer, list.
		await prev.getByLabel('Notatka').fill('x');
		await prev.getByLabel('Notatka').fill('');
		await expect(prev).toContainText('To pole jest wymagane.');
		await prev.getByLabel('Liczba').fill('abc');
		await expect(prev).toContainText('Podaj liczbę całkowitą.');
		await prev.getByLabel('Liczba').fill('7');
		await expect(prev).not.toContainText('Podaj liczbę całkowitą.');
		await prev.getByLabel('Nazwy').fill('a\nb');
		await prev.getByLabel('Nazwy').fill('  \n');
		await expect(prev).toContainText('Podaj co najmniej jedną pozycję');
		// Required is marked in words as well.
		await expect(prev.getByLabel('Notatka')).toHaveAttribute('aria-required', 'true');
		await expect(page.getByRole('table', { name: 'Wejścia zadania' })).toContainText('string_list');
		await shot(page, 'form-preview');
		await noViolations(page);
	});
});

test.describe('copy, edit, publish, version, retire', () => {
	test('the whole authoring journey of an administrator', async ({ page }) => {
		test.setTimeout(150_000);
		const slug = `e2e-${rnd()}`;
		await signIn(page, authCreds(), '/tasks/linux-facts');
		await expect(
			page.getByRole('heading', { level: 1, name: 'Informacje o systemie' })
		).toBeVisible();

		// --- copy as custom: reserved prefix is refused, a valid id creates a draft
		const requests: string[] = [];
		page.on('request', (r) => {
			if (r.method() !== 'GET') requests.push(`${r.method()} ${new URL(r.url()).pathname}`);
		});
		const opener = page.getByRole('button', { name: 'Kopiuj jako własne' });
		await opener.click();
		const copy = dialog(page, 'Kopiuj jako własne');
		await expect(copy).toBeVisible();
		await noViolations(page);
		await copy.getByLabel('Nowy identyfikator zadania').fill('linux-moje');
		await copy.getByRole('button', { name: 'Utwórz szkic' }).click();
		await expect(copy).toContainText('zarezerwowany dla zadań wbudowanych');
		await copy.getByLabel('Nowy identyfikator zadania').fill('Zły Slug');
		await copy.getByRole('button', { name: 'Utwórz szkic' }).click();
		await expect(copy).toContainText('małe litery ASCII');
		expect(requests).toEqual([]); // client-side hints sent nothing
		// Escape closes and focus returns to the opener.
		await page.keyboard.press('Escape');
		await expect(copy).toHaveCount(0);
		await expect(opener).toBeFocused();

		await opener.click();
		await copy.getByLabel('Nowy identyfikator zadania').fill(slug);
		await copy.getByRole('button', { name: 'Utwórz szkic' }).click();
		await expect(page).toHaveURL(/\/tasks\/drafts\/[0-9a-f-]{36}/);
		await expect(page.getByTestId('editor-notice')).toContainText('Szkic został utworzony');
		await waitForEditor(page);
		await expect(cm(page)).toContainText(slug);
		await expect(valid(page)).toBeVisible();
		await expect(valid(page)).toContainText(slug);
		const draftUrl = page.url().split('?')[0]!;
		await shot(page, 'editor');

		// --- an error: the server's issue is shown with its line, clicking moves the cursor
		const broken = taskDoc(slug, { step: { bogus: 1 } });
		await setEditor(page, broken);
		await expect(page.getByTestId('editor-dirty')).toContainText('Niezapisane zmiany');
		await expect(invalid(page)).toBeVisible();
		const issue = page.getByTestId('issue').first();
		await expect(issue).toHaveAttribute('data-code', 'unknown_field');
		const line = broken.split('\n').findIndex((l) => l.includes('"bogus"')) + 1;
		await expect(issue).toContainText(`wiersz ${line}`);
		await expect(issue).toContainText('Pole nie należy do schematu zadania');
		await shot(page, 'editor-issue');
		await noViolations(page);
		// The save is refused by the server (a draft only stores a document that compiles).
		await page.getByRole('button', { name: 'Zapisz szkic' }).click();
		await expect(page.getByTestId('host-error')).toContainText('nic nie zostało zapisane');
		await issue.click();
		await expect(page.locator('.cm-activeLine')).toContainText('"bogus"');
		// Publishing is not offered for a document with problems.
		await expect(page.getByRole('button', { name: 'Opublikuj…' })).toBeDisabled();

		// --- fix, save
		await setEditor(page, taskDoc(slug));
		await expect(valid(page)).toBeVisible();
		await expect(page.getByTestId('issue')).toHaveCount(0);
		await page.getByRole('button', { name: 'Zapisz szkic' }).click();
		await expect(page.getByTestId('editor-notice')).toContainText('Szkic zapisany');
		await expect(page.getByTestId('editor-dirty')).toHaveText('Zapisano');
		// the definition preview and the form preview are there, with the unavailable status
		await expect(page.getByTestId('definition-availability')).toContainText(
			'niedostępne: adapter nieodebrany'
		);
		await expect(page.getByTestId('form-preview-note')).toBeVisible();

		// --- drafts list
		await page.goto('/tasks?widok=szkice');
		await expect(page.getByTestId('draft-row').filter({ hasText: slug })).toHaveCount(1);
		await noViolations(page);
		await page.getByTestId('draft-row').filter({ hasText: slug }).getByRole('link').click();
		await waitForEditor(page);

		// --- publish: confirmation dialog, then the password dialog, then version 1
		await page.getByRole('button', { name: 'Opublikuj…' }).click();
		const pub = dialog(page, 'Opublikuj wersję');
		await expect(pub).toContainText(`Opublikowanie utworzy niezmienną wersję 1 zadania ${slug}`);
		await noViolations(page);
		await pub.getByRole('button', { name: 'Opublikuj wersję 1' }).click();
		await confirmWithPassword(page);
		await expect(page).toHaveURL(new RegExp(`/tasks/${slug}/versions/1`));
		await expect(page.getByTestId('task-status')).toContainText('Opublikowano wersję');
		await expect(page.getByRole('heading', { level: 1, name: 'E2E task' })).toBeVisible();
		const digest1 = await page.getByTestId('definition-digest').innerText();
		await shot(page, 'version-1');

		// --- the same content again: "already published", nothing new
		await page.goto(draftUrl);
		await waitForEditor(page);
		await expect(page.getByTestId('already-published-note')).toBeVisible();
		await page.getByRole('button', { name: 'Opublikuj…' }).click();
		await dialog(page, 'Opublikuj wersję')
			.getByRole('button', { name: 'Opublikuj wersję 1' })
			.click();
		await expect(page.getByTestId('editor-notice')).toContainText(
			'Ta wersja jest już opublikowana'
		);
		await expect(page.getByRole('link', { name: 'Otwórz wersję 1' })).toBeVisible();
		await expect(page).toHaveURL(draftUrl);

		// --- a higher version: a new immutable version, the old one stays
		await setEditor(page, taskDoc(slug, { version: 2, name: 'E2E task v2' }));
		await expect(valid(page)).toBeVisible();
		await page.getByRole('button', { name: 'Zapisz szkic' }).click();
		await expect(page.getByTestId('editor-notice')).toContainText('Szkic zapisany');
		await page.getByRole('button', { name: 'Opublikuj…' }).click();
		await dialog(page, 'Opublikuj wersję')
			.getByRole('button', { name: 'Opublikuj wersję 2' })
			.click();
		await expect(page).toHaveURL(new RegExp(`/tasks/${slug}/versions/2`));
		await expect(page.getByRole('heading', { level: 1, name: 'E2E task v2' })).toBeVisible();
		await expect(page.getByTestId('version-link')).toHaveCount(2);
		const digest2 = await page.getByTestId('definition-digest').innerText();
		expect(digest2).not.toBe(digest1);
		await page.getByRole('link', { name: 'Wersja 1' }).click();
		await expect(page.getByRole('heading', { level: 1, name: 'E2E task' })).toBeVisible();
		await expect(page.getByTestId('definition-digest')).toHaveText(digest1); // immutable

		// --- version 2 again with another content: the server's draft check says so, publish is off
		await page.goto(draftUrl);
		await waitForEditor(page);
		await setEditor(page, taskDoc(slug, { version: 2, name: 'Other' }));
		await expect(valid(page)).toBeVisible();
		await page.getByRole('button', { name: 'Zapisz szkic' }).click();
		await expect(page.getByTestId('editor-notice')).toContainText('Szkic zapisany');
		await expect(page.getByTestId('issue').first()).toHaveAttribute(
			'data-code',
			'version_conflict'
		);
		await expect(page.getByTestId('issue').first()).toContainText('Użyj wyższego numeru wersji');
		await expect(page.getByTestId('validation-bad')).toBeVisible();
		await expect(page.getByRole('button', { name: 'Opublikuj…' })).toBeDisabled();
		// A draft with a free version number, so the retired state is the only problem left.
		await setEditor(page, taskDoc(slug, { version: 3, name: 'E2E task v3' }));
		await expect(valid(page)).toBeVisible();
		await page.getByRole('button', { name: 'Zapisz szkic' }).click();
		await expect(page.getByTestId('editor-notice')).toContainText('Szkic zapisany');
		await expect(page.getByTestId('issue')).toHaveCount(0);

		// --- retire: typed confirmation, final
		await page.goto(`/tasks/${slug}`);
		await page.getByRole('button', { name: 'Wycofaj' }).click();
		const ret = dialog(page, 'Wycofaj zadanie');
		await expect(ret.getByTestId('retire-task-warning')).toContainText('nieodwracalne');
		const confirm = ret.getByRole('button', { name: `Wycofaj zadanie ${slug}` });
		await expect(confirm).toBeDisabled();
		await noViolations(page);
		await ret.getByLabel(/Wpisz identyfikator zadania/).fill(slug);
		await expect(confirm).toBeEnabled();
		await confirm.click();
		await expect(page.getByTestId('task-status')).toContainText('zostało wycofane');
		await expect(page.getByTestId('task-retired')).toBeVisible();
		await expect(page.getByRole('button', { name: 'Wycofaj' })).toHaveCount(0);
		await expect(page.getByTestId('retired-note')).toBeVisible();

		// A retired task takes no new version: the draft says so.
		await page.goto(draftUrl);
		await waitForEditor(page);
		const retiredIssue = page.locator('[data-testid="issue"][data-code="task_retired"]');
		await expect(retiredIssue).toContainText('wycofane i nie przyjmuje');

		// --- delete the draft (confirmation), it leaves the list
		await page.getByRole('button', { name: 'Usuń szkic' }).click();
		await dialog(page, 'Usuń szkic').getByRole('button', { name: 'Usuń szkic' }).click();
		await expect(page).toHaveURL(/widok=szkice/);
		await expect(page.getByTestId('draft-row').filter({ hasText: slug })).toHaveCount(0);
		// The retired task is hidden from the catalog by default.
		await page.goto(`/tasks?q=${slug}`);
		await expect(page.getByTestId('tasks-empty')).toBeVisible();
	});

	test('"Nowe zadanie": starts from a valid template, saves, and a format switch converts', async ({
		page
	}) => {
		const slug = `e2e-${rnd()}`;
		await signIn(page, authCreds(), '/tasks');
		await page.getByRole('link', { name: 'Nowe zadanie' }).click();
		await expect(page).toHaveURL(/\/tasks\/drafts\/new$/);
		await waitForEditor(page);
		await expect(page.getByTestId('editor-dirty')).toHaveText('Nowy, niezapisany');
		await expect(valid(page)).toBeVisible(); // the template compiles
		await expect(page.getByTestId('editor-size')).toContainText('KiB z 64 KiB');

		const yaml = `apiVersion: "sakuraops/v1"
kind: "Task"
metadata:
  id: "${slug}"
  version: 1
  name: "Nowe E2E"
steps:
  - id: "main"
    action: "linux.reboot.status"
    version: 1
`;
		await setEditor(page, yaml);
		await expect(valid(page)).toContainText(slug);
		// YAML to JSON: the validated document is rewritten as JSON.
		await page.getByLabel('JSON', { exact: true }).check();
		await expect(page.getByTestId('editor-notice')).toContainText('Zmieniono format na JSON');
		await expect(cm(page)).toContainText('"apiVersion": "sakuraops/v1"');
		await expect(valid(page)).toBeVisible();
		await page.getByLabel('YAML', { exact: true }).check();
		await expect(cm(page)).toContainText('"kind": "Task"');
		await expect(valid(page)).toBeVisible();

		await page.getByRole('button', { name: 'Zapisz szkic' }).click();
		await expect(page).toHaveURL(/\/tasks\/drafts\/[0-9a-f-]{36}\?utworzono=1/);
		await expect(page.getByTestId('editor-notice')).toContainText('Szkic został utworzony');
		await waitForEditor(page);
		await expect(page.getByTestId('editor-dirty')).toHaveText('Zapisano');
		await expect(cm(page)).toContainText(slug);

		// Invalid text is not valid in the other format, and the page says so instead of converting.
		await setEditor(page, '{ "oops": ');
		await expect(invalid(page)).toBeVisible();
		await page.getByLabel('JSON', { exact: true }).check();
		await expect(page.getByTestId('editor-notice')).toContainText('nie został przekonwertowany');
	});

	test('leaving with unsaved changes asks first', async ({ page, playwright, baseURL }) => {
		const slug = `e2e-${rnd()}`;
		const id = await withApi(playwright, baseURL, (api) => createDraftViaApi(api, slug));
		await signIn(page, authCreds(), `/tasks/drafts/${id}`);
		await waitForEditor(page);
		await setEditor(page, taskDoc(slug, { name: 'Changed' }));
		await expect(page.getByTestId('editor-dirty')).toContainText('Niezapisane zmiany');
		await nav(page).getByRole('link', { name: 'Serwery' }).click();
		const dlg = dialog(page, 'Niezapisane zmiany');
		await expect(dlg).toBeVisible();
		await dlg.getByRole('button', { name: 'Zostań w edytorze' }).click();
		await expect(page).toHaveURL(new RegExp(`/tasks/drafts/${id}`));
		await nav(page).getByRole('link', { name: 'Serwery' }).click();
		await dialog(page, 'Niezapisane zmiany')
			.getByRole('button', { name: 'Odrzuć zmiany i wyjdź' })
			.click();
		await expect(page).toHaveURL(/\/servers$/);
	});

	test('a second writer is never overwritten: 412 offers a reload', async ({
		page,
		context,
		playwright,
		baseURL
	}) => {
		const slug = `e2e-${rnd()}`;
		const id = await withApi(playwright, baseURL, (api) => createDraftViaApi(api, slug));
		await signIn(page, authCreds(), `/tasks/drafts/${id}`);
		await waitForEditor(page);
		const other = await context.newPage();
		await other.goto(`/tasks/drafts/${id}`);
		await waitForEditor(other);
		await setEditor(other, taskDoc(slug, { name: 'From tab B' }));
		await other.getByRole('button', { name: 'Zapisz szkic' }).click();
		await expect(other.getByTestId('editor-notice')).toContainText('Szkic zapisany');

		await setEditor(page, taskDoc(slug, { name: 'From tab A' }));
		await expect(valid(page)).toBeVisible();
		await page.getByRole('button', { name: 'Zapisz szkic' }).click();
		const dlg = dialog(page, 'Szkic zmieniony gdzie indziej');
		await expect(dlg.getByTestId('draft-conflict')).toContainText('nie zostały zapisane');
		await noViolations(page);
		await dlg.getByRole('button', { name: 'Wczytaj aktualną wersję' }).click();
		await expect(dlg).toHaveCount(0);
		await expect(cm(page)).toContainText('From tab B');
		await expect(page.getByTestId('editor-notice')).toContainText('Wczytano aktualną wersję');
		await expect(page.getByTestId('editor-dirty')).toHaveText('Zapisano');
		await other.close();
	});
});

test.describe('server answers are shown, not assumed', () => {
	test('a reserved id the client did not catch is refused by the server and shown in the dialog', async ({
		page
	}) => {
		await signIn(page, authCreds(), '/tasks/linux-facts');
		await page.route('**/versions/1/copy', (route) =>
			route.fulfill({
				status: 409,
				contentType: 'application/json',
				body: JSON.stringify({ code: 'slug_reserved', message: 'm', request_id: 'req-z' })
			})
		);
		await page.getByRole('button', { name: 'Kopiuj jako własne' }).click();
		const dlg = dialog(page, 'Kopiuj jako własne');
		await dlg.getByLabel('Nowy identyfikator zadania').fill(`ok-${rnd()}`);
		await dlg.getByRole('button', { name: 'Utwórz szkic' }).click();
		await expect(dlg.getByRole('alert')).toContainText('zarezerwowany dla zadań wbudowanych');
		await expect(page).toHaveURL(/\/tasks\/linux-facts$/);
	});

	test('publish without task.publish: the server answers 403 and the dialog says so', async ({
		page,
		playwright,
		baseURL
	}) => {
		const slug = `e2e-${rnd()}`;
		const id = await withApi(playwright, baseURL, (api) => createDraftViaApi(api, slug));
		await signIn(page, authCreds(), `/tasks/drafts/${id}`);
		await waitForEditor(page);
		await expect(valid(page)).toBeVisible();
		await page.route('**/publish', (route) =>
			route.fulfill({
				status: 403,
				contentType: 'application/json',
				body: JSON.stringify({ code: 'forbidden', message: 'm', request_id: 'req-p' })
			})
		);
		await page.getByRole('button', { name: 'Opublikuj…' }).click();
		const dlg = dialog(page, 'Opublikuj wersję');
		await dlg.getByRole('button', { name: 'Opublikuj wersję 1' }).click();
		await expect(dlg.getByRole('alert')).toContainText('task.publish');
		await expect(dlg.getByRole('alert')).toContainText('To decyzja serwera');
		await expect(page).toHaveURL(new RegExp(`/tasks/drafts/${id}`));
	});

	test('a validation call that fails is not shown as a valid document', async ({
		page,
		playwright,
		baseURL
	}) => {
		const slug = `e2e-${rnd()}`;
		const id = await withApi(playwright, baseURL, (api) => createDraftViaApi(api, slug));
		await signIn(page, authCreds(), `/tasks/drafts/${id}`);
		await waitForEditor(page);
		await page.route('**/api/v1/tasks/validate', (route) =>
			route.fulfill({
				status: 503,
				contentType: 'application/json',
				body: JSON.stringify({ code: 'unavailable', message: 'm', request_id: 'req-v' })
			})
		);
		await setEditor(page, taskDoc(slug, { name: 'Changed' }));
		await expect(page.getByTestId('validation-status')).toContainText(
			'Nie udało się sprawdzić dokumentu'
		);
		await expect(valid(page)).toHaveCount(0);
		await expect(page.getByRole('button', { name: 'Opublikuj…' })).toBeDisabled();
	});

	test('validation: a slow answer for old text is cancelled and never shown', async ({
		page,
		playwright,
		baseURL
	}) => {
		const slug = `e2e-${rnd()}`;
		const id = await withApi(playwright, baseURL, (api) => createDraftViaApi(api, slug));
		await signIn(page, authCreds(), `/tasks/drafts/${id}`);
		await waitForEditor(page);
		let calls = 0;
		let cancelled = 0;
		page.on('requestfailed', (r) => {
			if (r.url().endsWith('/api/v1/tasks/validate')) cancelled++;
		});
		await page.route('**/api/v1/tasks/validate', async (route) => {
			const mine = ++calls;
			if (mine === 1) await new Promise((r) => setTimeout(r, 2500)); // slow for the old text
			try {
				await route.continue();
			} catch {
				/* the browser cancelled this request: expected for the stale one */
			}
		});
		// Old text (invalid) is sent after the debounce and is slow; the new text (valid) replaces it.
		await setEditor(page, taskDoc(slug, { step: { bogus: 1 } }));
		await expect.poll(() => calls).toBe(1);
		await setEditor(page, taskDoc(slug, { name: 'New text' }));
		await expect(valid(page)).toBeVisible();
		await page.waitForTimeout(3000); // the slow answer for the old text would have landed by now
		await expect(valid(page)).toBeVisible();
		await expect(invalid(page)).toHaveCount(0);
		expect(calls).toBe(2);
		expect(cancelled).toBeGreaterThanOrEqual(1);
	});
});

test.describe('who can do what', () => {
	for (const role of ['viewer', 'operator'] as const) {
		test(`${role}: sees the catalog and the detail, has no write action, no editor`, async ({
			page,
			playwright,
			baseURL
		}) => {
			const slug = `e2e-${rnd()}`;
			const u = await withApi(playwright, baseURL, async (api) => {
				await publishViaApi(api, slug);
				return api.makeUser(role);
			});
			await signIn(page, u, '/tasks');
			await page.getByLabel('Źródło', { exact: true }).selectOption('builtin');
			await expect(page.getByTestId('task-row')).toHaveCount(20);
			await expect(page.getByRole('link', { name: 'Nowe zadanie' })).toHaveCount(0);
			await expect(page.getByRole('link', { name: 'Moje szkice' })).toHaveCount(0);

			await page.goto(`/tasks/${slug}`);
			await expect(page.getByRole('heading', { level: 1, name: 'E2E task' })).toBeVisible();
			await expect(page.getByTestId('definition-json')).toBeVisible();
			await expect(page.getByRole('group', { name: 'Akcje zadania' })).toHaveCount(0);
			await expect(page.getByRole('button', { name: 'Kopiuj jako własne' })).toHaveCount(0);
			await expect(page.getByRole('button', { name: 'Wycofaj' })).toHaveCount(0);

			// The editor is not offered, and the drafts of another user are "not found"/forbidden.
			await page.goto('/tasks/drafts/new');
			await expect(page.getByTestId('editor-forbidden')).toContainText('task.write');
			await expect(page.locator('.cm-content')).toHaveCount(0);
			await page.goto('/tasks/drafts/3f2b6c1e-8a4d-4c5e-9b7a-1d2e3f4a5b6c');
			await expect(page.getByTestId('resource-forbidden')).toBeVisible();
			await noViolations(page);
		});
	}

	test('a draft is private: another user, administrators included, gets "not found"', async ({
		page,
		playwright,
		baseURL
	}) => {
		const slug = `e2e-${rnd()}`;
		const { id, admin2 } = await withApi(playwright, baseURL, async (api) => {
			const id = await createDraftViaApi(api, slug);
			return { id, admin2: await api.makeUser('admin') };
		});
		await signIn(page, admin2, `/tasks/drafts/${id}`);
		await expect(page.getByTestId('draft-not-found')).toBeVisible();
		await page.goto('/tasks?widok=szkice');
		await expect(page.getByTestId('draft-row').filter({ hasText: slug })).toHaveCount(0);
	});
});

test.describe('keyboard', () => {
	test('editor: Tab leaves the editor, issues are buttons, dialogs trap and return focus', async ({
		page,
		playwright,
		baseURL
	}) => {
		const slug = `e2e-${rnd()}`;
		const id = await withApi(playwright, baseURL, (api) => createDraftViaApi(api, slug));
		await signIn(page, authCreds(), `/tasks/drafts/${id}`);
		await waitForEditor(page);

		// Tab inside the editor does not insert a tab and does not trap focus: it moves on.
		await cm(page).click();
		const before = await page.locator('.cm-line').allInnerTexts();
		await page.keyboard.press('Tab');
		expect(await page.locator('.cm-line').allInnerTexts()).toEqual(before);
		const inside = await page.evaluate(() => !!document.activeElement?.closest('.cm-editor'));
		expect(inside).toBe(false);
		await page.keyboard.press('Shift+Tab');
		expect(await page.evaluate(() => !!document.activeElement?.closest('.cm-editor'))).toBe(true);

		// An issue is reachable and activated by keyboard; it moves the cursor into the editor.
		const broken = taskDoc(slug, { step: { bogus: 1 } });
		await setEditor(page, broken);
		await expect(invalid(page)).toBeVisible();
		const issue = page.getByTestId('issue').first();
		await issue.focus();
		await page.keyboard.press('Enter');
		await expect(page.locator('.cm-activeLine')).toContainText('"bogus"');
		expect(await page.evaluate(() => !!document.activeElement?.closest('.cm-editor'))).toBe(true);

		// Ctrl+Enter validates now, Ctrl+S saves (a valid document).
		await setEditor(page, taskDoc(slug, { name: 'Keys' }));
		await page.keyboard.press('ControlOrMeta+Enter');
		await expect(valid(page)).toBeVisible();
		await page.keyboard.press('ControlOrMeta+s');
		await expect(page.getByTestId('editor-notice')).toContainText('Szkic zapisany');

		// Dialog: Tab stays inside, Escape returns focus to the button that opened it.
		const del = page.getByRole('button', { name: 'Usuń szkic' });
		await del.focus();
		await page.keyboard.press('Enter');
		const dlg = dialog(page, 'Usuń szkic');
		await expect(dlg).toBeVisible();
		for (let i = 0; i < 4; i++) {
			await page.keyboard.press('Tab');
			expect(await page.evaluate(() => !!document.activeElement?.closest('dialog'))).toBe(true);
		}
		await page.keyboard.press('Escape');
		await expect(dlg).toHaveCount(0);
		await expect(del).toBeFocused();
	});

	test('catalog: filters, rows and actions are reachable by keyboard alone', async ({ page }) => {
		await signIn(page, authCreds(), '/tasks');
		const q = page.getByLabel('Szukaj w identyfikatorze lub nazwie');
		await q.focus();
		await page.keyboard.type('linux-facts');
		await expect(page.getByTestId('task-row')).toHaveCount(1);
		const link = page.getByTestId('task-row').getByRole('link');
		await link.focus();
		await page.keyboard.press('Enter');
		await expect(page).toHaveURL(/\/tasks\/linux-facts$/);
		const copy = page.getByRole('button', { name: 'Kopiuj jako własne' });
		// Reached by Tab from the back link: a visible focus ring (script focus is not keyboard focus
		// in every browser, so the ring is asserted on real Tab navigation).
		// The back link renders at once, the action buttons only after the task has loaded (and the session's
		// permissions are known). Tabbing before that lands on whatever exists at that moment, so wait for the button.
		await expect(copy).toBeVisible();
		await expect(copy).toBeEnabled();
		await page.getByRole('link', { name: '← Zadania' }).focus();
		await page.keyboard.press('Tab');
		await expect(copy).toBeFocused();
		const ring = await copy.evaluate((el) => {
			const cs = getComputedStyle(el);
			return cs.outlineStyle !== 'none' && parseFloat(cs.outlineWidth) >= 2;
		});
		expect(ring).toBe(true);
		await page.keyboard.press('Space');
		await expect(dialog(page, 'Kopiuj jako własne')).toBeVisible();
		await page.keyboard.press('Escape');
		await expect(copy).toBeFocused();
	});
});

test.describe('skr', () => {
	test('tasks and task read the catalog, name the unavailability and send nothing else', async ({
		page
	}) => {
		await signIn(page, authCreds(), '/');
		const writes: string[] = [];
		page.on('request', (r) => {
			if (r.method() !== 'GET' && new URL(r.url()).pathname.startsWith('/api/v1/task')) {
				writes.push(r.url());
			}
		});
		await openShellTerminal(page, '/');
		await run(page, 'tasks linux-f');
		await expect.poll(() => outputText(page)).toContain('linux-facts');
		expect(await outputText(page)).toContain('dostępne do uruchomienia');
		await run(page, 'tasks linux-reboot');
		await expect.poll(() => outputText(page)).toContain('linux-reboot-status');
		expect(await outputText(page)).toContain('niedostępne');
		await run(page, 'task linux-updates-audit');
		await expect.poll(() => outputText(page)).toContain('Kroki:');
		const out = await outputText(page);
		expect(out).toContain('Ryzyko:');
		expect(out).toContain('linux.updates.audit@1');
		expect(out).toContain('Nic nie zostało uruchomione');
		await run(page, 'task Bad.Slug');
		await expect.poll(() => outputText(page)).toContain('Identyfikator zadania');
		// Tab completes the command names.
		await page.keyboard.type('tas');
		await page.keyboard.press('Tab');
		await expect.poll(() => lastLine(page)).toContain('skr > task');
		expect(writes).toEqual([]);
	});
});
