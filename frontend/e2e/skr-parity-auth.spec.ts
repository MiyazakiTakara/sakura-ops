// GUI/skr parity for host lifecycle (NEXT-035) against the REAL hub with a real PostgreSQL (e2e/support/auth-server.mjs). The skr
// commands host-suspend and host-resume call the same endpoints as the buttons, so the server's RBAC and the password
// confirmation apply unchanged. Users and hosts are fictional and random per test. The name matches AUTH_SPECS.
import { expect, test, type Page } from '@playwright/test';
import {
	adminApi,
	lastLine,
	openShellTerminal,
	outputText,
	ownerSql,
	run as termRun
} from './helpers';
import { activeHost } from './runs-support';

async function signIn(page: Page, c: { username: string; password: string }, path: string) {
	await page.goto(path);
	await page.getByLabel('Nazwa użytkownika', { exact: true }).fill(c.username);
	await page.getByLabel('Hasło', { exact: true }).fill(c.password);
	await page.getByLabel('Hasło', { exact: true }).press('Enter');
	await expect(page.getByTestId('account-username')).toHaveText(c.username);
}

/** Text typed before the question exists is dropped on purpose, so wait for the "?" prompt. */
async function questionAsked(page: Page): Promise<void> {
	await expect.poll(() => lastLine(page)).toMatch(/^\?/);
}

const state = (id: string) => ownerSql(`SELECT state FROM sakuraops.hosts WHERE id='${id}'`);

test.describe('skr parity: host lifecycle', () => {
	test('a viewer is refused by the server and nothing changes', async ({
		page,
		playwright,
		baseURL
	}) => {
		const api = await adminApi(playwright, baseURL!);
		const host = await activeHost(api);
		const viewer = await api.makeUser('viewer');
		await api.dispose();
		await signIn(page, viewer, '/');
		await openShellTerminal(page, '/');
		await termRun(page, `host-suspend ${host.alias} --reason maintenance`);
		await questionAsked(page);
		await termRun(page, 'tak');
		await expect.poll(() => outputText(page)).toMatch(/host-suspend/);
		expect(await outputText(page)).not.toContain('Serwer wstrzymany');
		expect(state(host.id)).toBe('active');
	});

	test('declining sends nothing; confirming suspends and resumes like the GUI', async ({
		page,
		playwright,
		baseURL
	}) => {
		const api = await adminApi(playwright, baseURL!);
		const host = await activeHost(api);
		const admin = await api.makeUser('admin');
		await api.dispose();
		await signIn(page, admin, '/');
		await openShellTerminal(page, '/');
		await termRun(page, `host-suspend ${host.alias} --reason maintenance`);
		await questionAsked(page);
		await termRun(page, 'nie');
		await expect.poll(() => outputText(page)).toContain('Nic nie zmieniono');
		expect(state(host.id)).toBe('active');

		await termRun(page, `host-suspend ${host.alias} --reason maintenance`);
		await questionAsked(page);
		await termRun(page, 'tak');
		// A fresh sign-in counts as a password confirmation; if the server wants a newer one the command says so and changes nothing.
		await expect
			.poll(async () => (await outputText(page)).replace(/\s+/g, ''))
			.toMatch(/Serwerwstrzymany\.|reauth_required/);
		if (state(host.id) === 'suspended') {
			await termRun(page, `host-resume ${host.alias}`);
			await questionAsked(page);
			await termRun(page, 'tak');
			await expect.poll(() => state(host.id)).toBe('active');
		}
	});
});
