// Plans, runs and live events (NEXT-018b2) against the REAL hub with a real PostgreSQL
// (e2e/support/auth-server.mjs). No worker or agent runs here, so a run honestly stays "w kolejce" until the
// test, as the database owner (ownerSql, a test seam of the throwaway database), moves its state the way the
// worker would. Users, hosts and tasks are fictional and random per test. The name matches AUTH_SPECS.
import { expect, test, type Page, type PlaywrightWorkerArgs } from '@playwright/test';
import { randomBytes } from 'node:crypto';
import {
	adminApi,
	axeScan,
	lastLine,
	openShellTerminal,
	outputText,
	ownerSql,
	run as termRun,
	type TestUser
} from './helpers';
import {
	activeHost,
	agentIdentity,
	driveCancelled,
	driveFailed,
	driveSigning,
	group,
	idFrom,
	publish,
	reportCapabilities
} from './runs-support';

type Admin = Awaited<ReturnType<typeof adminApi>>;
type Playwright = PlaywrightWorkerArgs['playwright'];
const rnd = () => randomBytes(4).toString('hex');

async function signIn(page: Page, c: { username: string; password: string }, path: string) {
	await page.goto(path);
	await page.getByLabel('Nazwa użytkownika', { exact: true }).fill(c.username);
	await page.getByLabel('Hasło', { exact: true }).fill(c.password);
	await page.getByLabel('Hasło', { exact: true }).press('Enter');
	await expect(page.getByTestId('account-username')).toHaveText(c.username);
}

async function withApi<T>(
	pw: Playwright,
	baseURL: string | undefined,
	fn: (a: Admin) => Promise<T>
) {
	const api = await adminApi(pw, baseURL!);
	try {
		return await fn(api);
	} finally {
		await api.dispose();
	}
}

/**
 * Waits until the terminal is waiting for an answer: its prompt turns into "?". Text typed before the question exists is
 * dropped on purpose (it must never answer it), so the answer is typed only after the question is on screen. (Counting
 * questions would not work: older output scrolls out of the viewport.)
 */
async function questionAsked(page: Page): Promise<void> {
	await expect.poll(() => lastLine(page)).toMatch(/^\?/);
}

/** Fills the plan form of the task and creates the plan; returns the plan page URL. */
async function planOn(
	page: Page,
	slug: string,
	aliases: string[],
	message = 'hello'
): Promise<void> {
	await page.goto(`/tasks/${slug}/versions/1`);
	const form = page.getByTestId('plan-form');
	await expect(form).toBeVisible();
	await form.getByLabel('Wiadomość').fill(message);
	for (const a of aliases) await form.getByLabel(a, { exact: false }).check();
	await form.getByTestId('plan-submit').click();
	await expect(page).toHaveURL(/\/plans\/[0-9a-f-]{36}$/);
}

async function noViolations(page: Page): Promise<void> {
	const r = await axeScan(page).analyze();
	expect(
		r.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(', ')}`)
	).toEqual([]);
}

interface World {
	slug: string;
	op: TestUser;
	host: { id: string; alias: string };
}

async function world(
	pw: Playwright,
	baseURL: string | undefined,
	role = 'operator'
): Promise<World> {
	return withApi(pw, baseURL, async (api) => {
		const slug = `echo-${rnd()}`;
		await publish(api, slug);
		const host = await activeHost(api);
		const op = await api.makeUser(role);
		return { slug, op, host };
	});
}

test.describe('plan, review, run, live', () => {
	test('operator: form -> plan review -> queued run (honest), then live updates until the final state', async ({
		page,
		playwright,
		baseURL
	}) => {
		const w = await world(playwright, baseURL);
		await signIn(page, w.op, `/tasks/${w.slug}/versions/1`);
		// Client-side checks answer without a request.
		const form = page.getByTestId('plan-form');
		await form.getByTestId('plan-submit').click();
		await expect(form.getByTestId('plan-error')).toContainText('Formularz zawiera błędy');
		await expect(form).toContainText('To pole jest wymagane');
		await expect(form).toContainText('Wybierz co najmniej jeden serwer');

		await planOn(page, w.slug, [w.host.alias], 'hello world');
		// Review: frozen intent, digest, expiry, targets, a successful recheck. Nothing ran.
		await expect(page.getByRole('heading', { level: 1 })).toContainText(w.slug);
		await expect(page.getByTestId('plan-digest')).toHaveText(/^sha256:[0-9a-f]{64}$/);
		await expect(page.getByTestId('plan-expiry')).toContainText('zostało');
		await expect(page.getByTestId('plan-inputs')).toContainText('hello world');
		await expect(page.getByTestId('plan-targets')).toContainText(w.host.alias);
		await expect(page.getByTestId('plan-check-ok')).toContainText(
			'Nic jeszcze nie zostało uruchomione'
		);
		await noViolations(page);

		await page.getByTestId('plan-run').click();
		await expect(page).toHaveURL(/\/runs\/[0-9a-f-]{36}$/);
		const runId = idFrom(page.url());
		// No worker: the run says it is queued and that nothing executed.
		await expect(page.getByTestId('run-state')).toHaveText('w kolejce');
		await expect(page.getByTestId('run-queued-note')).toContainText(
			'nic jeszcze nie zostało wykonane'
		);
		await expect(page.getByTestId('run-link')).toHaveAttribute('data-link', 'live');
		await expect(page.getByTestId('run-step').first()).toContainText('oczekuje');
		await noViolations(page);

		// The worker's work arrives live, without a reload.
		driveSigning(runId);
		await expect(page.getByTestId('run-state')).toHaveText('trwa');
		await expect(page.getByTestId('run-step').first()).toContainText('podpisywanie');
		await expect(page.getByTestId('run-host')).toHaveAttribute('data-host-state', 'running');

		driveFailed(runId);
		await expect(page.getByTestId('run-state')).toHaveText('nie powiodło się');
		await expect(page.getByTestId('host-reason')).toContainText(
			'usługa podpisująca jest niedostępna'
		);
		await expect(page.getByTestId('run-said')).toContainText('Uruchomienie: nie powiodło się');
		// The final state is confirmed by the API and the live link ends on its own.
		await expect(page.getByTestId('run-link')).toHaveAttribute('data-link', 'ended');
		await noViolations(page);

		// A reload shows the same thing: the stream never showed anything the API disagrees with.
		await page.reload();
		await expect(page.getByTestId('run-state')).toHaveText('nie powiodło się');
		await expect(page.getByTestId('run-link')).toHaveAttribute('data-link', 'ended');

		// Runs list: the run is there and the state filter lives in the URL.
		await page.goto('/runs?stan=failed');
		await expect(page.getByTestId('run-row')).toHaveCount(1);
		await expect(page.getByTestId('run-row')).toHaveAttribute('data-state', 'failed');
		await page.getByLabel('Stan uruchomienia').selectOption('running');
		await expect(page).toHaveURL(/stan=running/);
		await expect(page.getByTestId('runs-empty')).toContainText('Brak wyników');
		await page.getByRole('button', { name: 'Wyczyść filtr' }).click();
		await expect(page).not.toHaveURL(/stan=/);
		await expect(page.getByTestId('run-row')).toHaveCount(1);
		await noViolations(page);
		await page.getByTestId('run-row').getByRole('link').first().click();
		await expect(page.getByTestId('run-state')).toHaveText('nie powiodło się');
	});

	test('running the same plan again replays the same run and never starts a second one', async ({
		page,
		playwright,
		baseURL
	}) => {
		const w = await world(playwright, baseURL);
		await signIn(page, w.op, '/');
		await planOn(page, w.slug, [w.host.alias]);
		const planUrl = page.url();
		await page.getByTestId('plan-run').click();
		await expect(page).toHaveURL(/\/runs\//);
		// The key is derived from the plan, so running it again replays the same run (200), never a second one.
		await page.goto(planUrl);
		await page.getByTestId('plan-run').click();
		await expect(page).toHaveURL(/\/runs\//);
		await expect(page.getByTestId('run-state')).toHaveText('w kolejce');
	});

	test('a stale plan cannot be run: the recheck says why and nothing is queued', async ({
		page,
		playwright,
		baseURL
	}) => {
		const w = await world(playwright, baseURL);
		await signIn(page, w.op, '/');
		await planOn(page, w.slug, [w.host.alias]);
		await withApi(playwright, baseURL, async (api) => {
			await api.reauth();
			const r = await api.send('POST', `/api/v1/hosts/${w.host.id}/suspend`, { reason: 'other' });
			expect(r.status()).toBe(200);
		});
		await page.getByRole('button', { name: 'Sprawdź ponownie' }).click();
		await expect(page.getByTestId('plan-check-failed')).toContainText('stan serwera zmienił się');
		await expect(page.getByTestId('plan-run')).toBeDisabled();
		await page.getByTestId('plan-cancel').click();
		// A destructive click asks first: the dialog names the task, the version and the number of servers.
		const dialog = page.getByRole('dialog');
		await expect(dialog).toContainText(`Plan zadania ${w.slug}, wersja 1, serwerów: 1`);
		await expect(dialog).toContainText('Tego nie można cofnąć');
		await dialog.getByRole('button', { name: 'Anuluj', exact: true }).click();
		await expect(dialog).toHaveCount(0);
		await expect(page.getByTestId('plan-status')).not.toHaveText('anulowany');
		await page.getByTestId('plan-cancel').click();
		await page.getByRole('dialog').getByRole('button', { name: 'Anuluj plan' }).click();
		await expect(page.getByTestId('plan-status')).toHaveText('anulowany');
		await expect(page.getByTestId('plan-said')).toContainText('anulowany');
	});

	test('a capability dropped after planning refuses the run start (424): the page says so and nothing is queued', async ({
		page,
		playwright,
		baseURL
	}) => {
		const w = await world(playwright, baseURL);
		await withApi(playwright, baseURL, async (api) => {
			await agentIdentity(api, w.host.id);
		});
		reportCapabilities(w.host.id, ['sakura.simulator.echo@1']);
		await signIn(page, w.op, '/');
		await planOn(page, w.slug, [w.host.alias]);
		reportCapabilities(w.host.id, ['agent.ping@1']); // a later Hello: the simulator action is gone
		await page.getByTestId('plan-run').click();
		await expect(page.getByTestId('plan-problem')).toContainText(
			'nie obsługuje akcji sakura.simulator.echo@1'
		);
		await expect(page.getByTestId('plan-problem')).toContainText(
			'Uruchomienie nie zostało utworzone'
		);
		await expect(page).toHaveURL(/\/plans\/[0-9a-f-]{36}$/);
		await noViolations(page);
	});

	test('keyboard only: create the plan and run it without a pointer', async ({
		page,
		playwright,
		baseURL
	}) => {
		const w = await world(playwright, baseURL);
		await signIn(page, w.op, `/tasks/${w.slug}/versions/1`);
		const form = page.getByTestId('plan-form');
		await form.getByLabel('Wiadomość').focus();
		await page.keyboard.type('klawiatura');
		await form.getByLabel(w.host.alias).focus();
		await page.keyboard.press('Space');
		await expect(form.getByLabel(w.host.alias)).toBeChecked();
		await form.getByTestId('plan-submit').focus();
		await page.keyboard.press('Enter');
		await expect(page).toHaveURL(/\/plans\//);
		await page.getByTestId('plan-run').focus();
		await page.keyboard.press('Enter');
		await expect(page).toHaveURL(/\/runs\//);
		await expect(page.getByTestId('run-state')).toHaveText('w kolejce');
	});
});

test.describe('cancel', () => {
	test('the creator requests the cancel after a confirmation: a request, not the end, then the worker settles it', async ({
		page,
		playwright,
		baseURL
	}) => {
		const w = await world(playwright, baseURL);
		await signIn(page, w.op, '/');
		await planOn(page, w.slug, [w.host.alias]);
		await page.getByTestId('plan-run').click();
		await expect(page).toHaveURL(/\/runs\//);
		const runId = idFrom(page.url());
		await expect(page.getByTestId('run-link')).toHaveAttribute('data-link', 'live');
		await page.getByTestId('run-cancel').click();
		const dlg = page.getByRole('dialog', { name: 'Anulować uruchomienie?' });
		await expect(dlg).toContainText('nie cofa tego, co już się wykonało');
		await expect(dlg.getByRole('button', { name: 'Anuluj', exact: true })).toBeFocused();
		await dlg.getByRole('button', { name: 'Anuluj', exact: true }).click();
		await expect(dlg).toHaveCount(0);
		expect(ownerSql(`SELECT count(*) FROM sakuraops.run_cancels WHERE run_id='${runId}'`)).toBe(
			'0'
		);

		await page.getByTestId('run-cancel').click();
		await page.getByRole('dialog').getByRole('button', { name: 'Anuluj uruchomienie' }).click();
		// Recorded now: the page says it is a request and the button is gone. The run itself is still queued.
		await expect(page.getByTestId('run-cancel-requested')).toContainText('To prośba, nie koniec');
		await expect(page.getByTestId('run-cancel')).toHaveCount(0);
		await expect(page.getByTestId('run-state')).toHaveText('w kolejce');
		expect(ownerSql(`SELECT count(*) FROM sakuraops.run_cancels WHERE run_id='${runId}'`)).toBe(
			'1'
		);
		await noViolations(page);

		// The worker settles it; the page follows live and words the reason of the unstarted step.
		driveCancelled(runId);
		await expect(page.getByTestId('run-state')).toHaveText('anulowane');
		await expect(page.getByTestId('run-step').first()).toContainText('serwer został anulowany');
		await expect(page.getByTestId('run-link')).toHaveAttribute('data-link', 'ended');
		await expect(page.getByTestId('run-cancel-requested')).toHaveCount(0);
		await noViolations(page);
	});

	test('skr: run-cancel asks first and a finished run has nothing to cancel', async ({
		page,
		playwright,
		baseURL
	}) => {
		const w = await world(playwright, baseURL);
		await signIn(page, w.op, '/');
		await planOn(page, w.slug, [w.host.alias]);
		await page.getByTestId('plan-run').click();
		await expect(page).toHaveURL(/\/runs\//);
		const runId = idFrom(page.url());
		await openShellTerminal(page, '/');
		await termRun(page, `run-cancel ${runId}`);
		await questionAsked(page);
		await termRun(page, 'nie');
		await expect.poll(() => outputText(page)).toContain('Uruchomienie trwa dalej');
		expect(ownerSql(`SELECT count(*) FROM sakuraops.run_cancels WHERE run_id='${runId}'`)).toBe(
			'0'
		);
		await termRun(page, `run-cancel ${runId}`);
		await questionAsked(page);
		await termRun(page, 'tak');
		await expect.poll(() => outputText(page)).toContain('Anulowanie zlecone');
		driveCancelled(runId);
		await termRun(page, `run-cancel ${runId}`);
		await expect
			.poll(async () => (await outputText(page)).replace(/\s+/g, ''))
			.toContain('niemaczegoanulować'); // the terminal wraps long lines
	});
});

test.describe('who can plan and what is offered', () => {
	test('a viewer sees no form, and the hub refuses the call as well', async ({
		page,
		playwright,
		baseURL
	}) => {
		const w = await world(playwright, baseURL, 'viewer');
		await signIn(page, w.op, `/tasks/${w.slug}/versions/1`);
		await expect(page.getByTestId('plan-no-permission')).toContainText('run.plan');
		await expect(page.getByTestId('plan-form')).toHaveCount(0);
		// The GUI does not authorise: the same request made directly is a 403 from the server.
		const status = await page.evaluate(
			async ({ host, slug }) => {
				const s = await (await fetch('/api/v1/auth/session')).json();
				const r = await fetch('/api/v1/plans', {
					method: 'POST',
					headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': s.csrf_token },
					body: JSON.stringify({
						task_slug: slug,
						task_version: 1,
						inputs: { message: 'x' },
						targets: { host_ids: [host] }
					})
				});
				return r.status;
			},
			{ host: w.host.id, slug: w.slug }
		);
		expect(status).toBe(403);
	});

	test('only readable, active hosts are offered; the others say why', async ({
		page,
		playwright,
		baseURL
	}) => {
		const slug = `echo-${rnd()}`;
		const names = await withApi(playwright, baseURL, async (api) => {
			await publish(api, slug);
			const g = await group(api, `g-${rnd()}`);
			const visible = await activeHost(api, g);
			const hiddenFromOperator = await activeHost(api); // not in the operator's group
			const suspended = await activeHost(api, g);
			const prod = await activeHost(api, g, 'prod');
			await api.reauth();
			expect(
				(
					await api.send('POST', `/api/v1/hosts/${suspended.id}/suspend`, { reason: 'other' })
				).status()
			).toBe(200);
			const op = await api.makeUser(); // no global role: only the group-scoped grants below
			const add = await api.send('POST', `/api/v1/users/${op.id}/grants`, {
				role: 'operator',
				scope: { type: 'group', group_id: g }
			});
			expect(add.status()).toBe(201);
			expect(
				(
					await api.send('POST', `/api/v1/users/${op.id}/grants`, {
						role: 'viewer',
						scope: { type: 'group', group_id: g }
					})
				).status()
			).toBe(201);
			return { op, visible, hiddenFromOperator, suspended, prod };
		});
		await signIn(page, names.op, `/tasks/${slug}/versions/1`);
		const hosts = page.getByTestId('plan-hosts');
		await expect(hosts.getByLabel(names.visible.alias)).toBeEnabled();
		await expect(hosts.getByLabel(names.hiddenFromOperator.alias)).toHaveCount(0);
		await expect(hosts.getByLabel(names.suspended.alias)).toBeDisabled();
		await expect(hosts).toContainText('wstrzymany');
		await expect(hosts.getByLabel(names.prod.alias)).toBeDisabled();
		await expect(hosts).toContainText('tylko na serwerach w środowisku lab');
		await noViolations(page);
	});

	test('another user cannot open the run or the plan', async ({
		page,
		browser,
		playwright,
		baseURL
	}) => {
		const w = await world(playwright, baseURL);
		const other = await withApi(playwright, baseURL, (api) => api.makeUser('operator'));
		await signIn(page, w.op, '/');
		await planOn(page, w.slug, [w.host.alias]);
		const planUrl = page.url();
		await page.getByTestId('plan-run').click();
		await expect(page).toHaveURL(/\/runs\//);
		const runUrl = page.url();
		const ctx = await browser.newContext({ baseURL });
		const p2 = await ctx.newPage();
		await signIn(p2, other, runUrl);
		await expect(p2.getByTestId('resource-error')).toBeVisible();
		await p2.goto(planUrl);
		await expect(p2.getByTestId('resource-error')).toBeVisible();
		await ctx.close();
	});
});

test.describe('live link honesty', () => {
	test('when the stream is unavailable the page says so and keeps itself fresh by polling the API', async ({
		page,
		playwright,
		baseURL
	}) => {
		const w = await world(playwright, baseURL);
		await signIn(page, w.op, '/');
		await planOn(page, w.slug, [w.host.alias]);
		await page.getByTestId('plan-run').click();
		await expect(page).toHaveURL(/\/runs\//);
		const runId = idFrom(page.url());
		await expect(page.getByTestId('run-link')).toHaveAttribute('data-link', 'live');
		// Cut the stream for every new connection, then reload: only the API read remains.
		await page.route('**/events', (r) => r.abort());
		await page.reload();
		await expect(page.getByTestId('run-state')).toHaveText('w kolejce');
		await expect(page.getByTestId('run-link')).not.toHaveAttribute('data-link', 'live');
		await expect(page.getByTestId('run-link')).toContainText(/ponawiam|odświeżam/);
		// The run moves on and the page follows through the polling fallback.
		driveSigning(runId);
		await expect(page.getByTestId('run-state')).toHaveText('trwa', { timeout: 30_000 });
	});
});

test.describe('skr', () => {
	test('plan, plans, run, runs and run-status through the terminal', async ({
		page,
		playwright,
		baseURL
	}) => {
		const w = await world(playwright, baseURL);
		await signIn(page, w.op, '/');
		await openShellTerminal(page, '/');
		await termRun(page, `plan ${w.slug} --host ${w.host.alias} --input message=z-terminala`);
		await expect.poll(() => outputText(page)).toContain('Suma kontrolna');
		const out = await outputText(page);
		const planId = /Plan:\s+([0-9a-f-]{36})/.exec(out)![1]!;
		expect(out.replace(/\s+/g, '')).toMatch(/sha256:[0-9a-f]{64}/); // the terminal wraps long lines
		expect(out).toContain('nic nie zostało uruchomione');

		await termRun(page, 'plans');
		await expect.poll(() => outputText(page)).toContain(`${w.slug}@1`);

		await termRun(page, `run ${planId}`);
		await questionAsked(page);
		await termRun(page, 'tak');
		await expect.poll(() => outputText(page)).toContain('Uruchomienie jest w kolejce');
		const runId = /Uruchomienie:\s+([0-9a-f-]{36})/.exec(await outputText(page))![1]!;

		await termRun(page, 'runs queued');
		await expect.poll(() => outputText(page)).toContain(runId);
		await termRun(page, `run-status ${runId}`);
		await expect.poll(() => outputText(page)).toContain('Serwer ' + w.host.alias);

		// Watching shows live changes; Ctrl+C stops watching and never cancels.
		await termRun(page, `run-watch ${runId}`);
		await expect.poll(() => outputText(page)).toContain('Śledzę zmiany');
		driveSigning(runId);
		await expect.poll(() => outputText(page)).toContain('uruchomienie: trwa');
		await page.keyboard.press('Control+c');
		await expect.poll(() => outputText(page)).toContain('to nie jest anulowanie');
		expect(ownerSql(`SELECT state FROM sakuraops.runs WHERE id='${runId}'`)).toBe('running');

		// The same plan cannot be run twice.
		await termRun(page, `run ${planId}`);
		await questionAsked(page);
		await termRun(page, 'tak');
		await expect.poll(() => outputText(page)).toMatch(/Uruchomienie:\s+[0-9a-f-]{36}/);
		expect(ownerSql(`SELECT count(*) FROM sakuraops.runs WHERE plan_id='${planId}'`)).toBe('1');

		// Tab completes the new command names.
		await termRun(page, 'run-w');
		await page.keyboard.press('Tab');
		await expect
			.poll(async () => (await page.locator('.xterm-rows').innerText()).includes('run-watch'))
			.toBe(true);
	});

	test('skr refuses before any request: no --host, unknown option, not a UUID', async ({
		page,
		playwright,
		baseURL
	}) => {
		const w = await world(playwright, baseURL);
		await signIn(page, w.op, '/');
		await openShellTerminal(page, '/');
		await termRun(page, `plan ${w.slug}`);
		await expect.poll(() => outputText(page)).toContain('Brak opcji --host');
		await termRun(page, `plan ${w.slug} --host x --evil 1`);
		await expect.poll(() => outputText(page)).toContain('Nieznana opcja');
		await termRun(page, 'run nie-uuid');
		await expect.poll(() => outputText(page)).toContain('UUID');
		expect(ownerSql(`SELECT count(*) FROM sakuraops.plans WHERE created_by='${w.op.id}'`)).toBe(
			'0'
		);
	});
});
