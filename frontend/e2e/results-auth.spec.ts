// Typed results and host facts (NEXT-022) against the REAL hub with a real PostgreSQL (e2e/support/auth-server.mjs). No worker, signer,
// gateway or agent runs here: the test, as the owner of the throwaway database (ownerSql, see runs-support.ts driveResult), stores
// what they would store, with every trigger and constraint of the schema enabled. The hub's own code reads it back through the real
// API and the UI shows it. Real agents producing the same data are covered by `make lab-test`. Users, hosts and values are fictional.
import { expect, test, type Page, type PlaywrightWorkerArgs } from '@playwright/test';
import { adminApi, axeScan, openShellTerminal, outputText, run as termRun } from './helpers';
import {
	activeHost,
	agentIdentity,
	driveResult,
	driveSigning,
	idFrom,
	reportCapabilities
} from './runs-support';

type Playwright = PlaywrightWorkerArgs['playwright'];

const FACTS = {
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
	adapter_version: '1',
	observed_at: '2026-03-04T05:06:07Z'
};
const FACT_ROW = {
	osId: 'ubuntu',
	osVersion: '24.04',
	kernel: '6.8.0-45-generic',
	arch: 'amd64',
	uptime: 93784,
	bootId: '0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d'
};

async function signIn(page: Page, c: { username: string; password: string }, path: string) {
	await page.goto(path);
	await page.getByLabel('Nazwa użytkownika', { exact: true }).fill(c.username);
	await page.getByLabel('Hasło', { exact: true }).fill(c.password);
	await page.getByLabel('Hasło', { exact: true }).press('Enter');
	await expect(page.getByTestId('account-username')).toHaveText(c.username);
}

async function world(pw: Playwright, baseURL: string | undefined) {
	const api = await adminApi(pw, baseURL!);
	try {
		const host = await activeHost(api);
		await agentIdentity(api, host.id);
		// What the agent of this host said in its Hello: the three real D0 actions (the planner refuses anything it did not say).
		reportCapabilities(host.id, ['agent.ping@1', 'agent.version@1', 'linux.facts@1']);
		const op = await api.makeUser('operator');
		return { host, op };
	} finally {
		await api.dispose();
	}
}

/** Plans and runs a builtin task without inputs on the host through the UI; returns the run id. */
async function runBuiltin(page: Page, slug: string, alias: string): Promise<string> {
	await page.goto(`/tasks/${slug}/versions/1`);
	const form = page.getByTestId('plan-form');
	await expect(form).toBeVisible();
	await form.getByLabel(alias, { exact: false }).check();
	await form.getByTestId('plan-submit').click();
	await expect(page).toHaveURL(/\/plans\/[0-9a-f-]{36}$/);
	await page.getByTestId('plan-run').click();
	await expect(page).toHaveURL(/\/runs\/[0-9a-f-]{36}$/);
	return idFrom(page.url());
}

async function noViolations(page: Page): Promise<void> {
	const r = await axeScan(page).analyze();
	expect(
		r.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(', ')}`)
	).toEqual([]);
}

test.describe("a plan the host's agent cannot run (issue #97)", () => {
	async function refusedFor(
		page: Page,
		playwright: Playwright,
		baseURL: string | undefined,
		caps: string[] | null
	) {
		const api = await adminApi(playwright, baseURL!);
		let host: { id: string; alias: string };
		let op: { username: string; password: string };
		try {
			host = await activeHost(api);
			await agentIdentity(api, host.id);
			if (caps) reportCapabilities(host.id, caps);
			op = await api.makeUser('operator');
		} finally {
			await api.dispose();
		}
		await signIn(page, op, '/');
		await page.goto('/tasks/linux-facts/versions/1');
		const form = page.getByTestId('plan-form');
		await expect(form).toBeVisible();
		await form.getByLabel(host.alias, { exact: false }).check();
		await form.getByTestId('plan-submit').click();
		return { form, host };
	}

	test('the agent reported a set without the action: the form says so and nothing is created', async ({
		page,
		playwright,
		baseURL
	}) => {
		const { form, host } = await refusedFor(page, playwright, baseURL, ['agent.ping@1']);
		const err = form.getByTestId('plan-error');
		await expect(err).toContainText('nie obsługuje akcji linux.facts@1');
		await expect(err).toContainText(host.alias);
		await expect(err).toContainText('Nic nie zostało utworzone');
		await expect(page).toHaveURL(/\/tasks\/linux-facts\/versions\/1$/);
	});

	test('the agent never reported: the form says support is unknown (fail closed)', async ({
		page,
		playwright,
		baseURL
	}) => {
		const { form } = await refusedFor(page, playwright, baseURL, null);
		const err = form.getByTestId('plan-error');
		await expect(err).toContainText('nie zgłosił jeszcze obsługiwanych akcji');
		await expect(err).toContainText('linux.facts@1');
		await expect(page).toHaveURL(/\/tasks\/linux-facts\/versions\/1$/);
	});
});

test.describe('typed results of a run', () => {
	test('linux-facts: the outputs appear live under the step, with the hub measurement labelled as such', async ({
		page,
		playwright,
		baseURL
	}) => {
		const w = await world(playwright, baseURL);
		await signIn(page, w.op, '/');
		const runId = await runBuiltin(page, 'linux-facts', w.host.alias);
		await expect(page.getByTestId('run-state')).toHaveText('w kolejce');
		// A queued run has no result and the page does not pretend it has.
		await expect(page.getByTestId('run-result')).toHaveCount(0);
		driveSigning(runId);
		await expect(page.getByTestId('run-state')).toHaveText('trwa');
		await expect(page.getByTestId('run-result')).toHaveCount(0);

		driveResult(runId, {
			action: 'linux.facts',
			outputs: FACTS,
			ackMs: 42,
			fact: { ...FACT_ROW }
		});
		await expect(page.getByTestId('run-state')).toHaveText('zakończone powodzeniem');
		const res = page.getByTestId('run-result');
		await expect(res).toHaveCount(1);
		const out = res.getByTestId('result-outputs');
		await expect(out.locator('[data-output="os_id"]')).toHaveText('ubuntu');
		await expect(out.locator('[data-output="os_version"]')).toHaveText('24.04');
		await expect(out.locator('[data-output="kernel"]')).toHaveText('6.8.0-45-generic');
		await expect(out.locator('[data-output="arch"]')).toHaveText('amd64');
		await expect(out.locator('[data-output="uptime_seconds"]')).toHaveText('1 d 2 h 3 min');
		await expect(out.locator('[data-output="boot_id"]')).toHaveText(FACTS.boot_id);
		await expect(out.locator('[data-output="status"]')).toHaveText('pełny');
		await expect(res.getByTestId('result-partial')).toHaveCount(0);
		const meta = res.getByTestId('result-meta');
		await expect(meta).toContainText('Adapter: linux-common 1');
		await expect(res.getByTestId('result-ack-ms')).toHaveText('42 ms');
		await expect(meta).toContainText('to nie jest czas wykonania');
		await noViolations(page);

		// The same after a reload (the API read, not the stream).
		await page.reload();
		await expect(page.getByTestId('result-outputs').locator('[data-output="os_id"]')).toHaveText(
			'ubuntu'
		);
	});

	test('a partial reading says so and shows nothing that was not reported', async ({
		page,
		playwright,
		baseURL
	}) => {
		const w = await world(playwright, baseURL);
		await signIn(page, w.op, '/');
		const runId = await runBuiltin(page, 'linux-facts', w.host.alias);
		driveSigning(runId);
		driveResult(runId, {
			action: 'linux.facts',
			outputs: {
				os_id: 'ol',
				os_version: '8.10',
				status: 'partial',
				error_code: 'uptime_unavailable',
				changed: false,
				adapter_id: 'linux-common',
				adapter_version: '1'
			}
		});
		await expect(page.getByTestId('run-state')).toHaveText('zakończone powodzeniem');
		await expect(page.getByTestId('result-partial')).toContainText('Odczyt częściowy');
		const out = page.getByTestId('result-outputs');
		await expect(out.locator('[data-output="os_id"]')).toHaveText('ol');
		await expect(out.locator('[data-output="error_code"]')).toContainText(
			'brak czasu działania (/proc/uptime)'
		);
		await expect(out.locator('[data-output="boot_id"]')).toHaveCount(0);
		await expect(out.locator('[data-output="uptime_seconds"]')).toHaveCount(0);
		await noViolations(page);
	});

	test('a result the gateway refused shows its reason and none of its values', async ({
		page,
		playwright,
		baseURL
	}) => {
		const w = await world(playwright, baseURL);
		await signIn(page, w.op, '/');
		const runId = await runBuiltin(page, 'agent-version', w.host.alias);
		driveSigning(runId);
		driveResult(runId, {
			action: 'agent.version',
			outputs: {},
			status: 'failed',
			reason: 'result_invalid',
			payload: { rejected: 'output_type_mismatch' }
		});
		await expect(page.getByTestId('run-state')).toHaveText('nie powiodło się');
		await expect(page.getByTestId('result-rejected')).toContainText('Hub nie uznał wyniku agenta');
		await expect(page.getByTestId('result-rejected')).toContainText('wartość wyniku ma zły typ');
		await expect(page.getByTestId('result-outputs')).toHaveCount(0);
		await noViolations(page);
	});

	test('skr run-status prints the same outputs', async ({ page, playwright, baseURL }) => {
		const w = await world(playwright, baseURL);
		await signIn(page, w.op, '/');
		const runId = await runBuiltin(page, 'linux-facts', w.host.alias);
		driveSigning(runId);
		driveResult(runId, { action: 'linux.facts', outputs: FACTS, fact: { ...FACT_ROW } });
		await expect(page.getByTestId('run-state')).toHaveText('zakończone powodzeniem');
		await openShellTerminal(page);
		await termRun(page, `run-status ${runId}`);
		await expect.poll(() => outputText(page)).toContain('Wynik kroku 1. main');
		const text = await outputText(page);
		expect(text).toMatch(/System:\s+ubuntu/);
		expect(text).toMatch(/Jądro:\s+6\.8\.0-45-generic/);
		expect(text).toMatch(/Czas działania:\s+1 d 2 h 3 min/);
		expect(text).toContain('potwierdzenie przyjęcia po');
	});
});

test.describe('facts on the host card', () => {
	test('none yet, then fresh from the run, then stale; no facts are invented in between', async ({
		page,
		playwright,
		baseURL
	}) => {
		const w = await world(playwright, baseURL);
		await signIn(page, w.op, `/servers/${w.host.id}`);
		const card = page.getByTestId('host-facts');
		await expect(card.getByTestId('facts-none')).toContainText('Nie zebrano jeszcze informacji');
		await expect(card.getByTestId('facts-freshness')).toHaveCount(0);
		await noViolations(page);

		const runId = await runBuiltin(page, 'linux-facts', w.host.alias);
		driveSigning(runId);
		driveResult(runId, { action: 'linux.facts', outputs: FACTS, fact: { ...FACT_ROW } });
		await page.goto(`/servers/${w.host.id}`);
		await expect(card.locator('[data-fact="os_id"]')).toContainText('ubuntu');
		await expect(card.locator('[data-fact="os_id"]')).toContainText('24.04');
		await expect(card.locator('[data-fact="kernel"]')).toHaveText('6.8.0-45-generic');
		await expect(card.locator('[data-fact="arch"]')).toHaveText('amd64');
		await expect(card.locator('[data-fact="uptime"]')).toContainText('1 d 2 h 3 min');
		await expect(card.locator('[data-fact="uptime"]')).toContainText('z chwili odczytu');
		await expect(card.locator('[data-fact="boot_id"]')).toHaveText(FACTS.boot_id);
		await expect(card.getByTestId('facts-freshness')).toHaveText('aktualne');
		await expect(card.getByTestId('facts-stale-note')).toHaveCount(0);
		await noViolations(page);
	});

	test('facts older than a day are labelled stale and the card says how to refresh them', async ({
		page,
		playwright,
		baseURL
	}) => {
		const w = await world(playwright, baseURL);
		await signIn(page, w.op, '/');
		const runId = await runBuiltin(page, 'linux-facts', w.host.alias);
		driveSigning(runId);
		driveResult(runId, {
			action: 'linux.facts',
			outputs: FACTS,
			fact: { ...FACT_ROW, receivedAgo: '25 hours' }
		});
		await page.goto(`/servers/${w.host.id}`);
		const card = page.getByTestId('host-facts');
		await expect(card.getByTestId('facts-freshness')).toHaveText('nieaktualne');
		await expect(card.getByTestId('facts-stale-note')).toContainText('starszy niż 24 h');
		// The old values are still shown (labelled), never silently dropped or refreshed by the browser.
		await expect(card.locator('[data-fact="kernel"]')).toHaveText('6.8.0-45-generic');
		await noViolations(page);
	});

	test('a user who may not read the host learns nothing: the card is the same "not found" as for a missing host', async ({
		page,
		playwright,
		baseURL
	}) => {
		const w = await world(playwright, baseURL);
		const api = await adminApi(playwright, baseURL!);
		let outsider;
		try {
			outsider = await api.makeUser(); // no role: no host.read anywhere
		} finally {
			await api.dispose();
		}
		await signIn(page, outsider, `/servers/${w.host.id}`);
		await expect(page.getByTestId('host-not-found')).toBeVisible();
		await expect(page.getByTestId('host-facts')).toHaveCount(0);
	});
});
