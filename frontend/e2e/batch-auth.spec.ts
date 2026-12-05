// Catalog -> wizard (hosts by group) -> plan -> run -> batch results -> read retry -> sanitized export (NEXT-034), against the REAL hub
// with a real PostgreSQL (e2e/support/auth-server.mjs). No worker runs, so the test moves the run to its final state the way the worker
// would (ownerSql). Users, hosts and tasks are fictional. The name matches AUTH_SPECS.
import { expect, test, type Page, type PlaywrightWorkerArgs } from '@playwright/test';
import { randomBytes } from 'node:crypto';
import { adminApi, axeScan, type TestUser } from './helpers';
import { activeHost, driveFailed, driveSigning, group, idFrom, publish } from './runs-support';

type Playwright = PlaywrightWorkerArgs['playwright'];
const rnd = () => randomBytes(4).toString('hex');

async function signIn(page: Page, c: { username: string; password: string }, path: string) {
	await page.goto(path);
	await page.getByLabel('Nazwa użytkownika', { exact: true }).fill(c.username);
	await page.getByLabel('Hasło', { exact: true }).fill(c.password);
	await page.getByLabel('Hasło', { exact: true }).press('Enter');
	await expect(page.getByTestId('account-username')).toHaveText(c.username);
}

test.describe('batch results', () => {
	test('group pick -> plan -> run -> failed hosts -> filter, export, retry', async ({
		page,
		playwright,
		baseURL
	}: {
		page: Page;
		playwright: Playwright;
		baseURL: string | undefined;
	}) => {
		const api = await adminApi(playwright, baseURL!);
		const slug = `echo-${rnd()}`;
		const gname = `batch-${rnd()}`;
		let op: TestUser;
		try {
			await publish(api, slug);
			const gid = await group(api, gname);
			await activeHost(api, gid);
			await activeHost(api, gid);
			op = await api.makeUser('operator');
		} finally {
			await api.dispose();
		}

		await signIn(page, op, `/tasks/${slug}/versions/1`);
		const form = page.getByTestId('plan-form');
		await expect(form.getByTestId('plan-steps')).toBeVisible();
		await form.getByLabel('Wiadomość').fill('batch');
		await form.getByRole('button', { name: new RegExp(`${gname} \\(2\\)`) }).click();
		await expect(form).toContainText('Wybrano: 2');
		await form.getByTestId('plan-submit').click();
		await expect(page).toHaveURL(/\/plans\/[0-9a-f-]{36}$/);
		await page.getByTestId('plan-run').click();
		await expect(page).toHaveURL(/\/runs\/[0-9a-f-]{36}$/);
		const runId = idFrom(page.url());

		// Queued: the summary is there, nothing can be retried or is claimed to have succeeded.
		await expect(page.getByTestId('count-total')).toHaveText('2');
		await expect(page.getByTestId('batch-retry')).toHaveCount(0);

		driveSigning(runId);
		driveFailed(runId);
		await expect(page.getByTestId('run-state')).toHaveText('nie powiodło się');
		await expect(page.getByTestId('count-failed')).toHaveText('2');
		await expect(page.getByTestId('batch-row')).toHaveCount(2);
		await page.getByLabel('tylko nieudane').check();
		await expect(page.getByTestId('batch-row')).toHaveCount(2);
		await expect(page.getByTestId('run-host')).toHaveCount(2);
		const r = await axeScan(page).analyze();
		expect(r.violations.map((v) => v.id)).toEqual([]);

		// The export is built by the server: an attachment, a CSV that names hosts by alias.
		const csv = page.getByTestId('export-csv');
		await expect(csv).toHaveAttribute('href', `/api/v1/runs/${runId}/export?format=csv`);
		const res = await page.request.get(`/api/v1/runs/${runId}/export?format=csv`);
		expect(res.status()).toBe(200);
		expect(res.headers()['content-disposition']).toContain('attachment');
		const body = await res.text();
		expect(body.split('\n')[0]).toContain('run_id,task,run_state,host');
		expect(body).toContain('lab-');
		expect((await page.request.get(`/api/v1/runs/${runId}/export?format=xlsx`)).status()).toBe(400);

		// Retry: a new run of the two failed hosts; the original stays failed.
		await page.getByTestId('batch-retry').click();
		await expect(page.getByRole('dialog')).toContainText('tylko dla 2 serwerów');
		await page.getByRole('dialog').getByRole('button', { name: 'Ponów', exact: true }).click();
		await expect(page).not.toHaveURL(new RegExp(`${runId}$`));
		await expect(page).toHaveURL(/\/runs\/[0-9a-f-]{36}$/);
		await expect(page.getByTestId('run-state')).toHaveText('w kolejce');
		await expect(page.getByTestId('count-total')).toHaveText('2');
		await expect(page.getByTestId('batch-retry')).toHaveCount(0);
		await page.goto(`/runs/${runId}`);
		await expect(page.getByTestId('run-state')).toHaveText('nie powiodło się');
	});
});
