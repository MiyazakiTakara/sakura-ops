// Resource observations of a host (NEXT-030) against the REAL hub with a real PostgreSQL (e2e/support/auth-server.mjs). As in
// results-auth.spec.ts no worker, signer, gateway or agent runs: the test, as the owner of the throwaway database (ownerSql, see
// runs-support.ts driveResult), stores what they would store, every trigger and constraint of the schema enabled. The hub's own code
// reads it back through the real API (with the host's effective observation_ttl_minutes) and the UI and skr show it. Real agents
// producing the same data are covered by the integration and lab tests. Users, hosts and values are fictional.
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

const OUTPUTS = {
	mem_total_bytes: 8589934592,
	mem_available_bytes: 4294967296,
	swap_total_bytes: 0,
	swap_used_bytes: 0,
	load1_milli: 520,
	load5_milli: 1500,
	load15_milli: 59,
	cpu_count: 4,
	cpu_model: 'Fictional CPU 3.0GHz',
	uptime_seconds: 93784,
	disk_max_used_percent: 95,
	disk_max_used_mount: '/data',
	disk_mounts_count: 3,
	inode_max_used_percent: 40,
	status: 'ok',
	error_code: '',
	changed: false,
	adapter_id: 'linux-procfs',
	adapter_version: '1',
	observed_at: '2026-03-04T05:06:07Z'
};
const COLUMNS = {
	mem_total_bytes: 8589934592,
	mem_available_bytes: 4294967296,
	swap_total_bytes: 0,
	swap_used_bytes: 0,
	load1_milli: 520,
	load5_milli: 1500,
	load15_milli: 59,
	cpu_count: 4,
	cpu_model: 'Fictional CPU 3.0GHz',
	uptime_seconds: 93784,
	disk_max_used_percent: 95,
	disk_max_used_mount: '/data',
	disk_mounts_count: 3,
	inode_max_used_percent: 40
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
		reportCapabilities(host.id, ['linux.resources@2']);
		const op = await api.makeUser('operator');
		return { host, op };
	} finally {
		await api.dispose();
	}
}

async function runResources(page: Page, alias: string): Promise<string> {
	await page.goto('/tasks/linux-resources/versions/2');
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

test.describe('resources on the dashboard (NEXT-036)', () => {
	test('a nearly full disk of a fresh reading is listed under "Wymaga uwagi" with the card as the link', async ({
		page,
		playwright,
		baseURL
	}) => {
		const w = await world(playwright, baseURL);
		await signIn(page, w.op, '/');
		const runId = await runResources(page, w.host.alias);
		driveSigning(runId);
		driveResult(runId, {
			action: 'linux.resources',
			actionVersion: 2,
			outputs: OUTPUTS,
			resources: { status: 'ok', values: COLUMNS }
		});
		await page.goto('/');
		const item = page
			.locator('[data-testid="attention-item"][data-reason="disk_low"]')
			.filter({ hasText: w.host.alias });
		await expect(item).toContainText('Dysk prawie pełny');
		await expect(item).toContainText('95%');
		await expect(item).toContainText('/data');
		await item.getByRole('link', { name: 'Karta serwera' }).click();
		await expect(page).toHaveURL(new RegExp(`/servers/${w.host.id}$`));
	});
});

test.describe('resources on the host card', () => {
	test('none yet, then fresh from the run (values, both times, no invented numbers), and skr prints the same', async ({
		page,
		playwright,
		baseURL
	}) => {
		const w = await world(playwright, baseURL);
		await signIn(page, w.op, `/servers/${w.host.id}`);
		const card = page.getByTestId('host-resources');
		await expect(card.getByTestId('resources-none')).toContainText('Nie zebrano jeszcze zasobów');
		await expect(card.getByTestId('resources-freshness')).toHaveCount(0);
		await expect(card.locator('dl')).toHaveCount(0);
		await noViolations(page);

		const runId = await runResources(page, w.host.alias);
		driveSigning(runId);
		driveResult(runId, {
			action: 'linux.resources',
			actionVersion: 2,
			outputs: OUTPUTS,
			resources: { status: 'ok', values: COLUMNS }
		});
		await page.goto(`/runs/${runId}`);
		await expect(page.getByTestId('run-state')).toHaveText('zakończone powodzeniem');
		const out = page.getByTestId('run-result').getByTestId('result-outputs');
		await expect(out.locator('[data-output="mem_total_bytes"]')).toHaveText('8,0 GiB');
		await expect(out.locator('[data-output="load1_milli"]')).toHaveText('0,52');
		await expect(out.locator('[data-output="disk_max_used_percent"]')).toHaveText('95%');

		await page.goto(`/servers/${w.host.id}`);
		await expect(card.getByTestId('resources-freshness')).toHaveText('aktualne');
		await expect(card.getByTestId('resources-partial')).toHaveCount(0);
		await expect(card.getByTestId('resources-stale-note')).toHaveCount(0);
		await expect(card.locator('[data-res="memory"]')).toHaveText('4,0 GiB z 8,0 GiB');
		await expect(card.locator('[data-res="swap"]')).toHaveText('brak swapu');
		await expect(card.locator('[data-res="load"]')).toHaveText('0,52 / 1,50 / 0,06');
		await expect(card.locator('[data-res="cpu"]')).toContainText('4');
		await expect(card.locator('[data-res="cpu"]')).toContainText('Fictional CPU 3.0GHz');
		await expect(card.locator('[data-res="uptime"]')).toContainText('1 d 2 h 3 min');
		await expect(card.locator('[data-res="disk"]')).toContainText('95% (/data)');
		await expect(card.locator('[data-res="inodes"]')).toHaveText('40%');
		await expect(card.locator('[data-res="observed_at"]')).not.toHaveText('');
		await expect(card.locator('[data-res="received_at"]')).not.toHaveText('');
		await noViolations(page);

		// skr: the same reading, read only.
		await openShellTerminal(page);
		await termRun(page, `host-resources ${w.host.alias}`);
		await expect.poll(() => outputText(page)).toContain('Pamięć RAM (użyta)');
		const text = await outputText(page);
		expect(text).toMatch(/Stan danych:\s+aktualne/);
		expect(text).toMatch(/Pamięć RAM \(użyta\):\s+4,0 GiB z 8,0 GiB/);
		expect(text).toMatch(/Najbardziej zapełniony dysk:\s+95% \(\/data\)/);
	});

	test('a reading older than the profile TTL is labelled stale and says how to refresh it', async ({
		page,
		playwright,
		baseURL
	}) => {
		const w = await world(playwright, baseURL);
		await signIn(page, w.op, '/');
		const runId = await runResources(page, w.host.alias);
		driveSigning(runId);
		driveResult(runId, {
			action: 'linux.resources',
			actionVersion: 2,
			outputs: OUTPUTS,
			// The default profile (linux-basic) keeps observations for 60 minutes.
			resources: { status: 'ok', values: COLUMNS, receivedAgo: '2 hours' }
		});
		await page.goto(`/servers/${w.host.id}`);
		const card = page.getByTestId('host-resources');
		await expect(card.getByTestId('resources-freshness')).toHaveText('nieaktualne');
		await expect(card.getByTestId('resources-stale-note')).toContainText('starszy niż 1 h');
		// The old values stay visible, labelled; the browser never refreshes or drops them silently.
		await expect(card.locator('[data-res="memory"]')).toHaveText('4,0 GiB z 8,0 GiB');
		await noViolations(page);
	});

	test('a partial reading says what is missing and shows no number for it', async ({
		page,
		playwright,
		baseURL
	}) => {
		const w = await world(playwright, baseURL);
		await signIn(page, w.op, '/');
		const runId = await runResources(page, w.host.alias);
		driveSigning(runId);
		const { load1_milli, load5_milli, load15_milli, inode_max_used_percent, ...partial } = COLUMNS;
		void [load1_milli, load5_milli, load15_milli, inode_max_used_percent];
		driveResult(runId, {
			action: 'linux.resources',
			actionVersion: 2,
			outputs: { status: 'partial', error_code: 'loadavg_malformed', mem_total_bytes: 8589934592 },
			resources: { status: 'partial', errorCode: 'loadavg_malformed', values: partial }
		});
		await page.goto(`/servers/${w.host.id}`);
		const card = page.getByTestId('host-resources');
		await expect(card.getByTestId('resources-partial')).toHaveText('odczyt częściowy');
		await expect(card.getByTestId('resources-partial-note')).toContainText('loadavg_malformed');
		await expect(card.locator('[data-res="load"]')).toHaveText('brak odczytu');
		await expect(card.locator('[data-res="inodes"]')).toHaveText('brak odczytu');
		await expect(card.locator('[data-res="memory"]')).toContainText('GiB');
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
		await expect(page.getByTestId('host-resources')).toHaveCount(0);
	});
});
