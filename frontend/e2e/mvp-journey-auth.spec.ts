// NEXT-036: the MVP acceptance journey (docs/11-mvp.md) against the REAL hub with login and PostgreSQL, driven by the KEYBOARD only (every
// control is focused and activated with Enter/Space, text is typed; no pointer click after page.goto):
// sign in -> dashboard -> servers -> "Dodaj serwer" up to the invite -> catalog -> plan a D0 task on an existing host -> run -> result ->
// the same plan and result through skr. Plus the "no unauthorized changes" regression of the UI/API side.
// As in the other auth specs no worker, signer, gateway or agent runs here: the owner of the throwaway database stores what they would
// (runs-support.ts); real agents on real processes are `make lab-test`, real VMs are manual QA (docs/dev/manual-qa.md). Names are fictional.
import { expect, test, type Locator, type Page } from '@playwright/test';
import { randomBytes } from 'node:crypto';
import {
	adminApi,
	axeScan,
	openShellTerminal,
	outputText,
	ownerSql,
	run as termRun
} from './helpers';
import {
	activeHost,
	agentIdentity,
	driveResult,
	driveSigning,
	idFrom,
	reportCapabilities
} from './runs-support';

const rnd = () => randomBytes(4).toString('hex');
const nav = (p: Page) => p.getByRole('navigation', { name: 'Główna nawigacja' });

/** Keyboard activation: the control takes focus (as Tab would give it) and Enter presses it. */
async function enter(page: Page, target: Locator): Promise<void> {
	await target.focus();
	await expect(target).toBeFocused();
	await page.keyboard.press('Enter');
}

/** Types into a field the keyboard way: focus, then keystrokes. */
async function typeInto(page: Page, field: Locator, text: string): Promise<void> {
	await field.focus();
	await page.keyboard.type(text);
}

/** A user who may both administer (add servers) and plan: the operator and admin roles, global. Admin alone has no run.plan. */
async function planner(
	playwright: Parameters<typeof adminApi>[0],
	baseURL: string | undefined,
	roles: string[]
): Promise<{ username: string; password: string; id: string }> {
	const api = await adminApi(playwright, baseURL!);
	try {
		const u = await api.makeUser(roles[0]);
		for (const role of roles.slice(1)) {
			await api.reauth();
			const g = await api.send('POST', `/api/v1/users/${u.id}/grants`, {
				role,
				scope: { type: 'global' }
			});
			if (g.status() !== 201) throw new Error(`grant ${role} failed: ${g.status()}`);
		}
		return u;
	} finally {
		await api.dispose();
	}
}

async function noViolations(page: Page): Promise<void> {
	const r = await axeScan(page).analyze();
	expect(
		r.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(', ')}`)
	).toEqual([]);
}

test('MVP journey by keyboard: login, dashboard, servers, add server to the invite, catalog, plan, run, result, skr', async ({
	page,
	playwright,
	baseURL
}) => {
	const c = await planner(playwright, baseURL, ['operator', 'admin']);
	// A host that is already enrolled (the real enrollment is manual QA): active, with an agent identity that reported the D0 set.
	const api = await adminApi(playwright, baseURL!);
	let seeded: { id: string; alias: string };
	try {
		seeded = await activeHost(api);
		await agentIdentity(api, seeded.id);
		reportCapabilities(seeded.id, ['agent.ping@1', 'agent.version@1', 'linux.facts@1']);
	} finally {
		await api.dispose();
	}

	// --- login -------------------------------------------------------------------------------------------------------------------
	await page.goto('/');
	await expect(page.getByLabel('Nazwa użytkownika')).toBeFocused();
	await page.keyboard.type(c.username);
	await page.keyboard.press('Tab');
	await page.keyboard.type(c.password);
	await page.keyboard.press('Enter');
	await expect(page.getByTestId('account-username')).toHaveText(c.username);

	// --- dashboard ---------------------------------------------------------------------------------------------------------------
	await expect(page.getByRole('heading', { level: 1, name: 'Pulpit' })).toBeVisible();
	await expect(page.getByRole('heading', { level: 2, name: 'Wymaga uwagi' })).toBeVisible();
	await noViolations(page);

	// --- servers: the seeded host is listed -------------------------------------------------------------------------------------
	await enter(page, nav(page).getByRole('link', { name: 'Serwery' }));
	await expect(page).toHaveURL('/servers');
	await expect(page.getByRole('link', { name: seeded.alias }).first()).toBeVisible();

	// --- add server: up to the invite (the host side is a lab/manual step) --------------------------------------------------------
	const alias = `mvp-${rnd()}`;
	await enter(page, page.getByRole('link', { name: 'Dodaj serwer' }));
	await expect(
		page.getByRole('heading', { level: 2, name: /1\. Dodaj serwer do rejestru/ })
	).toBeVisible();
	await typeInto(page, page.getByLabel('Alias', { exact: true }), alias);
	await enter(page, page.getByRole('button', { name: 'Zapisz serwer i dalej' }));
	await expect(page).toHaveURL(/\/servers\/add\?host=[0-9a-f-]{36}$/);
	await expect(page.getByRole('heading', { level: 2, name: '2. Zaproszenie' })).toBeFocused();
	await enter(page, page.getByTestId('issue-invite'));
	const dlg = page.getByRole('dialog', { name: 'Potwierdź hasło' });
	await expect(dlg).toBeVisible();
	await typeInto(page, dlg.getByLabel('Twoje hasło'), c.password);
	await page.keyboard.press('Enter');
	await expect(dlg).toHaveCount(0);
	await expect(page.getByTestId('invite-token')).toHaveValue(/^enr_[A-Za-z0-9_-]{43}$/);
	await expect(page.getByTestId('token-warning')).toContainText('tylko teraz');
	await enter(page, page.getByTestId('token-done'));
	await expect(page.getByTestId('wizard-waiting')).toContainText('Czekam na zgłoszenie serwera');
	// The new host stays pending: nothing in this flow activates it (enrollment needs the host's own agent).
	expect(ownerSql(`SELECT state FROM sakuraops.hosts WHERE alias='${alias}'`)).not.toBe('active');

	// --- catalog -> plan -> run ------------------------------------------------------------------------------------------------
	await enter(page, nav(page).getByRole('link', { name: 'Zadania' }));
	await expect(page).toHaveURL('/tasks');
	await enter(page, page.getByRole('link', { name: 'Informacje o systemie' }));
	await expect(page).toHaveURL(/\/tasks\/linux-facts$/);
	await enter(page, page.getByRole('link', { name: 'Wersja 1' }));
	await expect(page).toHaveURL(/\/tasks\/linux-facts\/versions\/1$/);
	const form = page.getByTestId('plan-form');
	await expect(form).toBeVisible();
	const box = form.getByLabel(seeded.alias, { exact: false });
	await box.focus();
	await page.keyboard.press('Space');
	await expect(box).toBeChecked();
	await enter(page, form.getByTestId('plan-submit'));
	await expect(page).toHaveURL(/\/plans\/[0-9a-f-]{36}$/);
	await expect(page.getByTestId('plan-check-ok')).toBeVisible();
	await noViolations(page);
	await enter(page, page.getByTestId('plan-run'));
	await expect(page).toHaveURL(/\/runs\/[0-9a-f-]{36}$/);
	const runId = idFrom(page.url());
	await expect(page.getByTestId('run-state')).toHaveText('w kolejce');

	// --- results (the worker, gateway and agent are simulated by the database owner) ----------------------------------------------
	driveSigning(runId);
	await expect(page.getByTestId('run-state')).toHaveText('trwa');
	driveResult(runId, {
		action: 'linux.facts',
		outputs: {
			os_id: 'ubuntu',
			os_version: '24.04',
			kernel: '6.8.0-45-generic',
			arch: 'amd64',
			uptime_seconds: 93784,
			boot_id: '0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d',
			status: 'ok',
			error_code: '',
			changed: false,
			adapter_id: 'linux-common',
			adapter_version: '1'
		},
		fact: {
			osId: 'ubuntu',
			osVersion: '24.04',
			kernel: '6.8.0-45-generic',
			arch: 'amd64',
			uptime: 93784,
			bootId: '0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d'
		}
	});
	await expect(page.getByTestId('run-state')).toHaveText('zakończone powodzeniem');
	const out = page.getByTestId('result-outputs');
	await expect(out.locator('[data-output="os_id"]')).toHaveText('ubuntu');
	await expect(out.locator('[data-output="kernel"]')).toHaveText('6.8.0-45-generic');
	await noViolations(page);

	// --- skr: the same read, planned and shown through the terminal ------------------------------------------------------------
	await openShellTerminal(page, '/');
	await termRun(page, `plan linux-facts --host ${seeded.alias}`);
	await expect.poll(() => outputText(page)).toContain('Suma kontrolna');
	expect(await outputText(page)).toContain('nic nie zostało uruchomione');
	await termRun(page, `run-status ${runId}`);
	await expect.poll(() => outputText(page)).toContain('Wynik kroku 1. main');
	const text = await outputText(page);
	expect(text).toMatch(/System:\s+ubuntu/);
	expect(text).toMatch(/Jądro:\s+6\.8\.0-45-generic/);
	// Reading changed nothing on the registry side: still one run for the seeded host, and the added host never became active.
	expect(ownerSql(`SELECT count(*) FROM sakuraops.host_runs WHERE host_id='${seeded.id}'`)).toBe(
		'1'
	);
});

test.describe('no unauthorized changes: the MVP plans read-only D0 actions only', () => {
	/** A published custom task whose single step is a D1 builtin (reboot check: needs the privileged helper that the MVP does not have). */
	async function publishD1(
		playwright: Parameters<typeof adminApi>[0],
		baseURL: string | undefined
	): Promise<{ slug: string; host: { id: string; alias: string } }> {
		const api = await adminApi(playwright, baseURL!);
		try {
			const slug = `d1-${rnd()}`;
			await api.reauth();
			const d = await api.send('POST', '/api/v1/task-drafts', {
				format: 'json',
				source: JSON.stringify({
					apiVersion: 'sakuraops/v1',
					kind: 'Task',
					metadata: { id: slug, version: 1, name: 'D1 attempt' },
					steps: [{ id: 'one', action: 'linux.reboot.status', version: 1 }]
				})
			});
			if (d.status() !== 201) throw new Error(`draft: ${d.status()}`);
			const draft = (await d.json()) as { id: string };
			const p = await api.send('POST', `/api/v1/task-drafts/${draft.id}/publish`, undefined, {
				'If-Match': d.headers()['etag']!
			});
			if (p.status() !== 201) throw new Error(`publish: ${p.status()}`);
			const host = await activeHost(api);
			await agentIdentity(api, host.id);
			// Even an agent that (wrongly) claimed the action cannot make it plannable: the hub's gates come first.
			reportCapabilities(host.id, ['agent.ping@1', 'linux.reboot.status@1']);
			return { slug, host };
		} finally {
			await api.dispose();
		}
	}

	test('a non-D0 task cannot be planned: API, UI and skr refuse and nothing is created', async ({
		page,
		playwright,
		baseURL
	}) => {
		const { slug, host } = await publishD1(playwright, baseURL);
		// Scoped to this test's own task and host: other specs plan in parallel on the same database.
		const plansOf = () =>
			ownerSql(
				`SELECT count(*) FROM sakuraops.plans p JOIN sakuraops.task_versions v ON v.id = p.task_version_id JOIN sakuraops.tasks t ON t.id = v.task_id WHERE t.slug = '${slug}'`
			);
		const runsOf = () =>
			ownerSql(`SELECT count(*) FROM sakuraops.host_runs WHERE host_id = '${host.id}'`);
		expect([plansOf(), runsOf()]).toEqual(['0', '0']);

		const c = await planner(playwright, baseURL, ['operator']);
		// The API as this operator (CSRF token from the login), the way a script or a forged page would call it.
		const ctx = await playwright.request.newContext({
			baseURL,
			extraHTTPHeaders: { Origin: baseURL! }
		});
		try {
			const login = await ctx.post('/api/v1/auth/login', {
				data: { username: c.username, password: c.password }
			});
			expect(login.ok()).toBe(true);
			const csrf = ((await login.json()) as { csrf_token: string }).csrf_token;
			const post = (data: unknown) =>
				ctx.post('/api/v1/plans', { data, headers: { 'X-CSRF-Token': csrf } });
			const r = await post({ task_slug: slug, task_version: 1, targets: { host_ids: [host.id] } });
			expect(r.status()).toBe(422);
			expect((await r.json()).code).toMatch(/risk_not_allowed|action_unavailable/);
			// A client cannot raise the allowed risk either.
			const forced = await post({
				task_slug: slug,
				task_version: 1,
				targets: { host_ids: [host.id] },
				risk: 'D1'
			});
			expect(forced.status()).toBe(400);
		} finally {
			await ctx.dispose();
		}

		await page.goto(`/tasks/${slug}/versions/1`);
		await page.getByLabel('Nazwa użytkownika', { exact: true }).fill(c.username);
		await page.getByLabel('Hasło', { exact: true }).fill(c.password);
		await page.getByLabel('Hasło', { exact: true }).press('Enter');
		await expect(page.getByTestId('account-username')).toHaveText(c.username);
		// Whatever the page shows, it offers no way to submit a plan for this task.
		await expect(page.getByTestId('plan-submit')).toHaveCount(0);

		await openShellTerminal(page, '/');
		await termRun(page, `plan ${slug} --host ${host.alias}`);
		await expect.poll(() => outputText(page)).toContain('Nic nie zostało utworzone');

		expect([plansOf(), runsOf()]).toEqual(['0', '0']);
	});
});
