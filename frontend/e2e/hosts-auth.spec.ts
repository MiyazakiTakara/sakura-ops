// Host registry UI (NEXT-013b) against the REAL hub with a real PostgreSQL
// (e2e/support/auth-server.mjs). Setup goes through the real API as the shared administrator; the
// behaviour under test is driven through the browser. Hosts, groups and users are fictional and
// random per test, so tests run in parallel. The name matches AUTH_SPECS, so every browser family
// runs it on its -auth project (no trace, no video).
import { expect, test, type Browser, type Page, type PlaywrightWorkerArgs } from '@playwright/test';
import { randomBytes } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { adminApi, authCreds, axeScan, openShellTerminal, outputText, run } from './helpers';

type Admin = Awaited<ReturnType<typeof adminApi>>;
type Playwright = PlaywrightWorkerArgs['playwright'];

const rnd = () => randomBytes(4).toString('hex');
const nav = (p: Page) => p.getByRole('navigation', { name: 'Główna nawigacja' });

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
	const dlg = page.getByRole('dialog', { name: 'Potwierdź hasło' });
	await expect(dlg).toBeVisible();
	await dlg.getByLabel('Twoje hasło').fill(authCreds().password);
	await dlg.getByRole('button', { name: 'Potwierdź' }).click();
	await expect(dlg).toHaveCount(0);
}

interface ApiHost {
	id: string;
	alias: string;
}

async function makeHost(
	api: Admin,
	over: { alias?: string; env?: string; tags?: string[]; description?: string } = {}
): Promise<ApiHost> {
	const alias = over.alias ?? `lab-${rnd()}`;
	const r = await api.send('POST', '/api/v1/hosts', {
		alias,
		description: over.description ?? 'Fictional test host',
		env: over.env ?? 'lab',
		tags: over.tags ?? []
	});
	if (r.status() !== 201) throw new Error(`create host failed: ${r.status()}`);
	return { id: ((await r.json()) as { id: string }).id, alias };
}

async function makeGroup(api: Admin, name: string): Promise<string> {
	await api.reauth();
	const r = await api.send('POST', '/api/v1/groups', { name });
	if (r.status() !== 201) throw new Error(`create group failed: ${r.status()}`);
	return ((await r.json()) as { id: string }).id;
}

async function addToGroup(api: Admin, host: string, group: string): Promise<void> {
	await api.reauth();
	const r = await api.send('PUT', `/api/v1/hosts/${host}/groups/${group}`);
	if (!r.ok()) throw new Error(`add to group failed: ${r.status()}`);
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

const dialog = (p: Page, name: string) => p.getByRole('dialog', { name });

test.describe('admin: add, edit, conflict', () => {
	test('adds a host from the list, then edits it on the card', async ({ page }) => {
		await signIn(page, authCreds(), '/servers');
		await expect(page.getByRole('heading', { level: 1, name: 'Serwery' })).toBeVisible();
		const alias = `Lab-${rnd()}`;

		// "Dodaj serwer" is a link to the wizard (NEXT-026): the host is created in its first step and the address then names it.
		await page.getByRole('link', { name: 'Dodaj serwer' }).click();
		await expect(page).toHaveURL(/\/servers\/add$/);
		const form = page.getByTestId('wizard-stage');
		// Client-side checks answer without a request.
		await form.getByLabel('Alias', { exact: true }).fill('zły alias!');
		await form.getByRole('button', { name: 'Zapisz serwer i dalej' }).click();
		await expect(form).toContainText('Alias: 1–63 znaków');
		await form.getByLabel('Alias', { exact: true }).fill(alias);
		await expect(form.getByLabel('Środowisko')).toHaveValue('lab');
		await form.getByLabel('Opis (opcjonalnie)').fill('Fictional web host');
		await form.getByLabel('Tagi (opcjonalnie)').fill('Web, edge');
		await form.getByRole('button', { name: 'Zapisz serwer i dalej' }).click();
		await expect(page).toHaveURL(/\/servers\/add\?host=[0-9a-f-]{36}$/);
		await expect(page.getByTestId('wizard-host')).toContainText(alias);
		const hostId = /host=([0-9a-f-]{36})/.exec(page.url())![1]!;

		// The same alias in another case is taken for good.
		await page.goto('/servers/add');
		await form.getByLabel('Alias', { exact: true }).fill(alias.toUpperCase());
		await form.getByRole('button', { name: 'Zapisz serwer i dalej' }).click();
		await expect(form).toContainText('Ten alias jest już zajęty');

		await page.goto(`/servers/${hostId}`);
		await expect(page.getByRole('heading', { level: 1, name: alias })).toBeVisible();
		await expect(page.getByTestId('host-agent')).toContainText('Agent: niezarejestrowany');
		await expect(page.getByText('oczekuje na agenta').first()).toBeVisible();
		await expect(page.getByRole('list', { name: 'Tagi serwera' })).toContainText('edge');
		await shot(page, 'host-card');

		await page.getByRole('button', { name: 'Edytuj dane' }).click();
		const edit = dialog(page, 'Edytuj dane serwera');
		await edit.getByRole('button', { name: 'Zapisz zmiany' }).click();
		await expect(edit).toContainText('Nie zmieniono żadnego pola');
		await edit.getByLabel('Opis').fill('Fictional web host, edited');
		await edit.getByLabel('Tagi').fill('web');
		await edit.getByRole('button', { name: 'Zapisz zmiany' }).click();
		await expect(edit).toHaveCount(0);
		await expect(page.getByTestId('host-status')).toContainText(`Zapisano zmiany serwera ${alias}`);
		await expect(page.getByText('Fictional web host, edited')).toBeVisible();
		await expect(page.getByRole('list', { name: 'Tagi serwera' })).not.toContainText('edge');
	});

	test('412: a change made by someone else is never overwritten, the card is reloaded', async ({
		page,
		playwright,
		baseURL
	}) => {
		const host = await withApi(playwright, baseURL, (api) => makeHost(api));
		await signIn(page, authCreds(), `/servers/${host.id}`);
		await page.getByRole('button', { name: 'Edytuj dane' }).click();
		const edit = dialog(page, 'Edytuj dane serwera');
		await edit.getByLabel('Opis').fill('mine, written on a stale card');

		// Someone else changes the host through the API while the dialog is open.
		await withApi(playwright, baseURL, async (api) => {
			const cur = await api.send('GET', `/api/v1/hosts/${host.id}`);
			const etag = cur.headers()['etag']!;
			const r = await api.send(
				'PATCH',
				`/api/v1/hosts/${host.id}`,
				{
					description: 'theirs, written first'
				},
				{ 'If-Match': etag }
			);
			expect(r.status()).toBe(200);
		});

		await edit.getByRole('button', { name: 'Zapisz zmiany' }).click();
		await expect(edit.getByTestId('host-error')).toContainText('Ktoś zmienił ten serwer');
		await shot(page, 'host-conflict');
		await noViolations(page);
		await edit.getByRole('button', { name: 'Odśwież dane serwera' }).click();
		await expect(edit).toHaveCount(0);
		await expect(page.getByTestId('host-status')).toContainText(
			'Twoje zmiany nie zostały zapisane'
		);
		await expect(page.getByText('theirs, written first')).toBeVisible();
		await expect(page.getByText('mine, written on a stale card')).toHaveCount(0);
	});
});

test.describe('admin: environment, lifecycle, groups', () => {
	test('env change asks for confirmation; prod to lab needs an explicit acknowledgement', async ({
		page,
		playwright,
		baseURL
	}) => {
		const host = await withApi(playwright, baseURL, (api) => makeHost(api));
		await signIn(page, authCreds(), `/servers/${host.id}`);
		await page.getByRole('button', { name: 'Zmień środowisko' }).click();
		const dlg = dialog(page, 'Zmień środowisko serwera');
		await expect(dlg).toContainText(`${host.alias}`);
		await expect(dlg.getByTestId('env-downgrade-warning')).toHaveCount(0);
		await dlg.getByRole('button', { name: 'Zmień środowisko na prod' }).click();
		await confirmWithPassword(page); // the first fresh-confirmation write of this session
		await expect(dlg).toHaveCount(0);
		await expect(page.getByTestId('host-status')).toContainText('zmieniono na prod');
		await expect(page.getByRole('main').getByText('prod', { exact: true }).first()).toBeVisible();

		await page.getByRole('button', { name: 'Zmień środowisko' }).click();
		await expect(dlg.getByTestId('env-downgrade-warning')).toBeVisible();
		const go = dlg.getByRole('button', { name: 'Zmień środowisko na lab' });
		await expect(go).toBeDisabled();
		await noViolations(page);
		await dlg.getByLabel(/Rozumiem i chcę oznaczyć serwer/).check();
		await go.click();
		await expect(dlg).toHaveCount(0);
		await expect(page.getByTestId('host-status')).toContainText('zmieniono na lab');
	});

	test('suspend with a reason, then resume', async ({ page, playwright, baseURL }) => {
		const host = await withApi(playwright, baseURL, (api) => makeHost(api));
		await signIn(page, authCreds(), `/servers/${host.id}`);
		await page.getByRole('button', { name: 'Wstrzymaj' }).click();
		const dlg = dialog(page, 'Wstrzymaj serwer');
		await dlg.getByRole('button', { name: 'Wstrzymaj serwer' }).click();
		await expect(dlg).toContainText('Wybierz powód z listy');
		await dlg.getByLabel('Powód').selectOption('maintenance');
		await dlg.getByRole('button', { name: 'Wstrzymaj serwer' }).click();
		await confirmWithPassword(page);
		await expect(dlg).toHaveCount(0);
		await expect(page.getByTestId('host-status')).toContainText('został wstrzymany');
		await expect(page.getByText('wstrzymany', { exact: true }).first()).toBeVisible();
		await expect(page.getByText('Powód: Prace serwisowe')).toBeVisible();
		await expect(page.getByRole('button', { name: 'Wstrzymaj' })).toHaveCount(0);

		await page.getByRole('button', { name: 'Wznów' }).click();
		await dialog(page, 'Wznów serwer').getByRole('button', { name: 'Wznów serwer' }).click();
		await expect(page.getByTestId('host-status')).toContainText('został wznowiony');
		await expect(page.getByText('oczekuje na agenta').first()).toBeVisible();
	});

	test('de-enrol: the agent card needs a reason and the typed alias, then shows the history (NEXT-027)', async ({
		page,
		playwright,
		baseURL
	}) => {
		const host = await withApi(playwright, baseURL, async (api) => {
			const h = await makeHost(api);
			await api.reauth();
			const r = await api.send('POST', `/api/v1/hosts/${h.id}/agent-identity`);
			if (r.status() !== 201) throw new Error(`create identity failed: ${r.status()}`);
			return h;
		});
		await signIn(page, authCreds(), `/servers/${host.id}`);
		const card = page.getByTestId('host-agent');
		await expect(card).toContainText('jeszcze się nie połączył');
		await card.getByRole('button', { name: 'Wyrejestruj agenta' }).click();
		const dlg = dialog(page, 'Wyrejestruj agenta');
		const go = dlg.getByRole('button', { name: 'Wyrejestruj agenta' });
		// Both the reason and the alias are required; nothing is sent before.
		await expect(go).toBeDisabled();
		await dlg.getByLabel(/Wpisz alias serwera/).fill(host.alias);
		await go.click();
		await expect(dlg).toContainText('Wybierz powód z listy');
		await dlg.getByLabel('Powód').selectOption('decommissioned');
		await go.click();
		await confirmWithPassword(page);
		await expect(dlg).toHaveCount(0);
		await expect(page.getByTestId('host-status')).toContainText('został wyrejestrowany');
		await expect(card).toContainText('Agent: niezarejestrowany');
		await expect(page.getByTestId('agent-history')).toHaveCount(1);
		// The host stays on the list of servers and can get a new invite (reinstall): its state is unchanged.
		await expect(page.getByText('oczekuje na agenta').first()).toBeVisible();
	});

	test('a new host shows its default profile on the card', async ({
		page,
		playwright,
		baseURL
	}) => {
		const host = await withApi(playwright, baseURL, (api) => makeHost(api));
		await signIn(page, authCreds(), `/servers/${host.id}`);
		await expect(page.getByTestId('host-profile')).toContainText('linux-basic@3');
	});

	test('retire needs the typed alias; afterwards nothing can change and the list hides it', async ({
		page,
		playwright,
		baseURL
	}) => {
		const host = await withApi(playwright, baseURL, (api) => makeHost(api));
		await signIn(page, authCreds(), `/servers/${host.id}`);
		await page.getByRole('button', { name: 'Wycofaj' }).click();
		const dlg = dialog(page, 'Wycofaj serwer');
		await expect(dlg.getByTestId('retire-warning')).toContainText('nieodwracalne');
		const go = dlg.getByRole('button', { name: `Wycofaj serwer ${host.alias}` });
		await dlg.getByLabel('Powód').selectOption('decommissioned');
		await expect(go).toBeDisabled();
		await dlg.getByLabel(/Wpisz alias serwera/).fill(host.alias.slice(0, -1));
		await expect(go).toBeDisabled();
		await noViolations(page);
		await dlg.getByLabel(/Wpisz alias serwera/).fill(host.alias);
		await expect(go).toBeEnabled();
		await go.click();
		await confirmWithPassword(page);
		await expect(dlg).toHaveCount(0);
		await expect(page.getByTestId('host-retired-note')).toBeVisible();
		await expect(page.getByTestId('host-status')).toContainText('Tej zmiany nie można cofnąć');
		await expect(page.getByRole('group', { name: 'Akcje serwera' })).toHaveCount(0);

		await nav(page).getByRole('link', { name: 'Serwery' }).click();
		await page.getByLabel('Szukaj po początku aliasu').fill(host.alias);
		await expect(page).toHaveURL(new RegExp(`q=${host.alias}`));
		await expect(page.getByTestId('hosts-empty')).toContainText('Wycofane serwery są ukryte');
		await page.getByLabel('Pokaż wycofane').check();
		await expect(page.getByTestId('host-row')).toHaveCount(1);
		await expect(page.getByTestId('host-row')).toContainText('wycofany');
	});

	test('groups: add and remove with the password confirmation; a filter by group follows', async ({
		page,
		playwright,
		baseURL
	}) => {
		const group = `grp-${rnd()}`;
		const host = await withApi(playwright, baseURL, async (api) => {
			const h = await makeHost(api);
			await makeGroup(api, group);
			return h;
		});
		await signIn(page, authCreds(), `/servers/${host.id}`);
		await page.getByRole('button', { name: 'Zmień grupy' }).click();
		const dlg = dialog(page, 'Grupy serwera');
		await expect(dlg).toContainText('Brak grup');
		await dlg.getByLabel('Grupa', { exact: true }).selectOption({ label: group });
		await dlg.getByRole('button', { name: 'Dodaj do grupy' }).click();
		await confirmWithPassword(page);
		await expect(dlg.getByTestId('groups-status')).toContainText(`do grupy ${group}`);
		await expect(dlg.getByRole('list', { name: 'Grupy serwera' })).toContainText(group);
		await noViolations(page);
		await dlg.getByRole('button', { name: 'Zamknij' }).click();
		await expect(page.getByRole('list', { name: 'Grupy serwera' })).toContainText(group);

		await page.goto(`/servers?q=${host.alias}`);
		await expect(page.getByTestId('host-row')).toContainText(group);
		await page.getByLabel('Grupa', { exact: true }).selectOption({ label: group });
		await expect(page).toHaveURL(/group=/);
		await expect(page.getByTestId('host-row')).toHaveCount(1);

		await page.getByRole('link', { name: host.alias }).click();
		await page.getByRole('button', { name: 'Zmień grupy' }).click();
		await dlg.getByRole('button', { name: `Usuń serwer ${host.alias} z grupy ${group}` }).click();
		await expect(dlg.getByTestId('groups-status')).toContainText(`z grupy ${group}`);
		await expect(dlg).toContainText('Brak grup');
	});
});

test.describe('list: filters, URL state, pagination', () => {
	test('filters live in the URL and survive reload and back; the list pages with "Pokaż więcej"', async ({
		page,
		playwright,
		baseURL
	}) => {
		const p = `pg${rnd()}`;
		await withApi(playwright, baseURL, async (api) => {
			await Promise.all(
				Array.from({ length: 52 }, (_, i) =>
					makeHost(api, {
						alias: `${p}-${String(i).padStart(2, '0')}`,
						env: i === 0 ? 'prod' : 'lab',
						tags: i === 1 ? ['edge-case'] : []
					})
				)
			);
		});
		await signIn(page, authCreds(), `/servers?q=${p}`);
		await expect(page.getByLabel('Szukaj po początku aliasu')).toHaveValue(p);
		await expect(page.getByTestId('host-row')).toHaveCount(50);
		await expect(page.getByTestId('hosts-count')).toContainText('Są kolejne strony');
		await page.getByRole('button', { name: 'Pokaż więcej' }).click();
		await expect(page.getByTestId('host-row')).toHaveCount(52);
		await expect(page.getByRole('button', { name: 'Pokaż więcej' })).toHaveCount(0);
		await shot(page, 'hosts-list');

		await page.getByLabel('Środowisko', { exact: true }).selectOption('prod');
		await expect(page).toHaveURL(/env=prod/);
		await expect(page.getByTestId('host-row')).toHaveCount(1);
		await expect(page.getByTestId('host-row')).toContainText(`${p}-00`);
		await page.reload();
		await expect(page.getByLabel('Środowisko', { exact: true })).toHaveValue('prod');
		await expect(page.getByTestId('host-row')).toHaveCount(1);

		await page.getByRole('button', { name: 'Wyczyść filtry' }).click();
		await page.getByLabel('Szukaj po początku aliasu').fill(p);
		await page.getByLabel('Tag', { exact: true }).fill('Edge-Case');
		await expect(page).toHaveURL(/tag=edge-case/);
		await expect(page.getByTestId('host-row')).toHaveCount(1);

		// Not valid for the server: no request is made, the message says why.
		await page.getByLabel('Szukaj po początku aliasu').fill('zły filtr!');
		await expect(page.getByText('Szukany początek aliasu')).toBeVisible();

		await page.getByLabel('Szukaj po początku aliasu').fill(`${p}-0`);
		await page.getByLabel('Tag', { exact: true }).fill('');
		await expect(page.getByTestId('host-row')).toHaveCount(10);
		await page.getByTestId('host-row').first().getByRole('link').click();
		await expect(page.getByRole('heading', { level: 1, name: `${p}-00` })).toBeVisible();
		await page.goBack();
		await expect(page.getByLabel('Szukaj po początku aliasu')).toHaveValue(`${p}-0`);
		await expect(page.getByTestId('host-row')).toHaveCount(10);

		await page.getByLabel('Szukaj po początku aliasu').fill(`${p}-zzz`);
		await expect(page.getByTestId('hosts-empty')).toContainText('Brak wyników');
	});
});

test.describe('group-scoped viewer', () => {
	async function viewerFor(
		api: Admin,
		browser: Browser,
		baseURL: string | undefined,
		group: string
	) {
		const user = await api.makeUser();
		await api.reauth();
		const g = await api.send('POST', `/api/v1/users/${user.id}/grants`, {
			role: 'viewer',
			scope: { type: 'group', group_id: group }
		});
		if (g.status() !== 201) throw new Error(`grant failed: ${g.status()}`);
		const ctx = await browser.newContext({ baseURL });
		return { user, ctx, page: await ctx.newPage() };
	}

	test('sees only its group, has no action buttons, and a hidden host is "not found"', async ({
		browser,
		playwright,
		baseURL
	}) => {
		const suffix = rnd();
		const { visible, hidden, v } = await withApi(playwright, baseURL, async (api) => {
			const group = await makeGroup(api, `vw-${suffix}`);
			const visible = await makeHost(api, { alias: `vis-${suffix}` });
			const hidden = await makeHost(api, { alias: `hid-${suffix}` });
			await addToGroup(api, visible.id, group);
			return { visible, hidden, v: await viewerFor(api, browser, baseURL, group) };
		});
		try {
			await signIn(v.page, v.user, '/servers');
			await expect(v.page.getByTestId('host-row')).toHaveCount(1);
			await expect(v.page.getByTestId('host-row')).toContainText(visible.alias);
			await expect(v.page.getByTestId('host-row')).toContainText(`vw-${suffix}`);
			await expect(v.page.getByText(hidden.alias)).toHaveCount(0);
			await expect(v.page.getByRole('link', { name: 'Dodaj serwer' })).toHaveCount(0);
			await expect(v.page.getByRole('main').getByRole('button')).toHaveCount(0);

			await v.page.getByRole('link', { name: visible.alias }).click();
			await expect(v.page.getByRole('heading', { level: 1, name: visible.alias })).toBeVisible();
			await expect(v.page.getByRole('group', { name: 'Akcje serwera' })).toHaveCount(0);
			// No action buttons. The only buttons are the read-only "Odśwież" of the facts card (NEXT-022) and of the resources card (NEXT-030) and of the status card (NEXT-031), which write nothing.
			await expect(v.page.getByRole('main').getByRole('button')).toHaveCount(3);
			await expect(
				v.page.getByTestId('host-facts').getByRole('button', { name: 'Odśwież' })
			).toBeVisible();

			// Hidden is indistinguishable from missing.
			await v.page.goto(`/servers/${hidden.id}`);
			await expect(v.page.getByTestId('host-not-found')).toBeVisible();
			const missing = '00000000-0000-4000-8000-000000000000';
			await v.page.goto(`/servers/${missing}`);
			await expect(v.page.getByTestId('host-not-found')).toBeVisible();
			await expect(v.page.getByTestId('host-not-found')).not.toContainText(hidden.alias);
		} finally {
			await v.ctx.close();
		}
	});

	test('a signed-in account without host.read gets the forbidden state', async ({
		browser,
		playwright,
		baseURL
	}) => {
		const user = await withApi(playwright, baseURL, (api) => api.makeUser('remote_access'));
		const ctx = await browser.newContext({ baseURL });
		const page = await ctx.newPage();
		try {
			await signIn(page, user, '/servers');
			await expect(page.getByTestId('resource-forbidden')).toBeVisible();
			await expect(page.getByRole('link', { name: 'Dodaj serwer' })).toHaveCount(0);
		} finally {
			await ctx.close();
		}
	});
});

test.describe('accessibility and keyboard', () => {
	test('axe: list, card and the add wizard', async ({ page, playwright, baseURL }) => {
		const host = await withApi(playwright, baseURL, (api) =>
			makeHost(api, { env: 'prod', tags: ['web'] })
		);
		await signIn(page, authCreds(), `/servers?q=${host.alias}`);
		await expect(page.getByTestId('host-row')).toHaveCount(1);
		await expect(page.getByRole('table')).toBeVisible();
		await expect(page.locator('caption')).toContainText('Serwery widoczne');
		await noViolations(page);
		await page.getByRole('link', { name: 'Dodaj serwer' }).click();
		await expect(
			page.getByRole('heading', { level: 2, name: /Dodaj serwer do rejestru/ })
		).toBeVisible();
		await noViolations(page);
		await page.goto(`/servers/${host.id}`);
		await expect(page.getByRole('heading', { level: 1, name: host.alias })).toBeVisible();
		await noViolations(page);
		await page.getByRole('button', { name: 'Zmień środowisko' }).click();
		await expect(dialog(page, 'Zmień środowisko serwera')).toBeVisible();
		await noViolations(page);
	});

	test('keyboard only: list to card to dialog, Escape returns focus, focus stays in the dialog', async ({
		page,
		playwright,
		baseURL
	}) => {
		const host = await withApi(playwright, baseURL, (api) => makeHost(api));
		await signIn(page, authCreds(), `/servers?q=${host.alias}`);
		const link = page.getByRole('link', { name: host.alias });
		await link.focus();
		await expect(link).toBeFocused();
		await page.keyboard.press('Enter');
		await expect(page.getByRole('heading', { level: 1, name: host.alias })).toBeVisible();

		const edit = page.getByRole('button', { name: 'Edytuj dane' });
		await edit.focus();
		await page.keyboard.press('Enter');
		const dlg = dialog(page, 'Edytuj dane serwera');
		await expect(dlg).toBeVisible();
		await expect(dlg.getByLabel('Alias')).toBeFocused();
		for (let i = 0; i < 10; i++) {
			await page.keyboard.press('Tab');
			expect(await dlg.evaluate((d) => d.contains(document.activeElement))).toBe(true);
		}
		await page.keyboard.press('Escape');
		await expect(dlg).toHaveCount(0);
		await expect(edit).toBeFocused();
	});
});

test.describe('skr: hosts and host (read only)', () => {
	test('lists and shows hosts, completes the names, offers no mutation', async ({
		page,
		playwright,
		baseURL
	}) => {
		const alias = `lab-${rnd()}`;
		await withApi(playwright, baseURL, async (api) => {
			await makeHost(api, {
				alias,
				env: 'prod',
				tags: ['edge'],
				description: 'Fictional skr host'
			});
		});
		await signIn(page, authCreds(), '/');
		await openShellTerminal(page, '/');
		await run(page, `hosts ${alias.toUpperCase()}`);
		await expect.poll(() => outputText(page)).toContain('ALIAS');
		await expect.poll(() => outputText(page)).toContain(alias);
		expect(await outputText(page)).toContain('oczekuje na agenta');
		await run(page, `host ${alias}`);
		await expect.poll(() => outputText(page)).toContain('niezarejestrowany');
		expect(await outputText(page)).toContain('Fictional skr host');
		await run(page, 'host nie-ma-takiego-hosta');
		await expect.poll(() => outputText(page)).toContain('nie znaleziono serwera');
		await run(page, 'host retire x');
		await expect.poll(() => outputText(page)).toContain('Za dużo argumentów');
		await run(page, 'help host');
		await expect.poll(() => outputText(page)).toContain('Użycie: host <alias>');
	});
});
