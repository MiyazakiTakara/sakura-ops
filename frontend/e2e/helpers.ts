import { randomBytes } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import type { Locator, Page, PlaywrightWorkerArgs } from '@playwright/test';

/** Rendered terminal rows as text (xterm DOM renderer), trailing blanks trimmed. */
export async function termRows(page: Page): Promise<string[]> {
	const rows = await page.locator('.xterm-rows > div').allInnerTexts();
	return rows.map((r) => r.replace(/ /g, ' ').trimEnd());
}

export async function termText(page: Page): Promise<string> {
	return (await termRows(page)).join('\n');
}

/** The line the cursor is on: the last non-empty row (the terminal has many blank rows). */
export async function lastLine(page: Page): Promise<string> {
	const rows = (await termRows(page)).filter((r) => r !== '');
	return rows.at(-1) ?? '';
}

export function termInput(page: Page): Locator {
	return page.locator('.xterm-helper-textarea');
}

/** Opens the spike page and waits until the terminal shows the first prompt. */
export async function openSpike(page: Page): Promise<void> {
	await page.goto('/spike/terminal');
	await win(page).waitFor();
	await page.locator('.xterm-rows').getByText('skr >').first().waitFor();
}

/** Opens the shell at `path`, then the floating terminal from the capsule, and waits for the prompt. */
export async function openShellTerminal(page: Page, path = '/'): Promise<void> {
	await page.goto(path);
	await page.getByRole('heading', { level: 1 }).waitFor();
	const menu = page.getByRole('button', { name: 'Menu' });
	if (await menu.isVisible()) await menu.click(); // phone width: the capsule sits behind Menu
	await page.getByRole('button', { name: 'Terminal' }).click();
	await win(page).waitFor();
	await page.locator('.xterm-rows').getByText('skr >').first().waitFor();
	await termInput(page).focus();
}

/** Rows that are not the prompt line, as text: what the commands printed. */
export async function outputText(page: Page): Promise<string> {
	return (await termRows(page)).filter((r) => !r.startsWith('skr >')).join('\n');
}

/**
 * The character under the xterm cursor, read from the rendered row (the DOM renderer wraps the
 * cursor cell in its own element). A space means the cursor is after the last character. This
 * checks where the terminal really put the cursor, in terminal cells, not where we think it is.
 * Needs `reducedMotion: 'reduce'` (no blinking) so the element is always rendered.
 */
export async function cursorChar(page: Page): Promise<string> {
	const t = await page.locator('.xterm-rows .xterm-cursor').first().textContent();
	return (t ?? '').replace(/\u00a0/g, ' ');
}

/**
 * The floating window. Located by its label attribute, not by `getByRole('region', { name })`:
 * in Playwright 1.65 with Firefox 159, computing that accessible name and then running axe-core
 * on the same document crashes the content process (SIGSEGV; reproduced with axe alone on a
 * page with a labelled section). The landmark role and name are asserted in shell.spec.ts
 * ("terminal opens from the nav by keyboard", getByRole region), which runs no axe.
 */
export function win(page: Page): Locator {
	return page.locator('section[aria-label="skr"]');
}

export function titlebar(page: Page): Locator {
	return page.getByRole('toolbar', { name: /pasek tytułu/ });
}

export function handle(page: Page): Locator {
	return page.getByRole('slider', { name: /Zmień rozmiar/ });
}

export async function box(
	l: Locator
): Promise<{ x: number; y: number; width: number; height: number }> {
	const b = await l.boundingBox();
	if (!b) throw new Error('element has no bounding box');
	return b;
}

/** Focuses the terminal and types a line, then presses Enter. */
export async function run(page: Page, line: string): Promise<void> {
	await termInput(page).focus();
	await page.keyboard.type(line);
	await page.keyboard.press('Enter');
}

/** Records CSP violations and console problems from before any page script runs. */
export async function watchPage(page: Page): Promise<string[]> {
	const problems: string[] = [];
	await page.exposeFunction('__cspReport', (m: string) => problems.push(`csp: ${m}`));
	await page.addInitScript(() => {
		document.addEventListener('securitypolicyviolation', (e) => {
			(window as unknown as { __cspReport: (m: string) => void }).__cspReport(
				`${e.violatedDirective} ${e.blockedURI}`
			);
		});
	});
	page.on('console', (m) => {
		if (m.type() === 'error' || m.type() === 'warning') problems.push(`${m.type()}: ${m.text()}`);
	});
	page.on('pageerror', (e) => problems.push(`pageerror: ${e.message}`));
	return problems;
}

/**
 * Credentials of the throwaway administrator that e2e/support/auth-server.mjs created for this
 * run (fictional user, random password, 0600 files below bin/, removed when the server stops).
 */
export function authCreds(): { username: string; password: string } {
	const port = process.env.SAKURAOPS_E2E_AUTH_PORT ?? '18182';
	const dir = new URL(`../../bin/e2e-auth-${port}/`, import.meta.url);
	return {
		username: readFileSync(new URL('admin-username', dir), 'utf8').trim(),
		password: readFileSync(new URL('admin-password', dir), 'utf8')
	};
}

/** A fictional password that carries the marker, so e2e/support/check-no-secrets.mjs catches it in any artifact. */
export function freshPassword(): string {
	return `sakuraops-e2e-secret-${randomBytes(12).toString('base64url')}`;
}

export interface TestUser {
	id: string;
	username: string;
	password: string;
}

/**
 * The shared administrator `alice` talking to the real API (no browser): the setup path of the
 * account tests, which then drive the UI as the users it creates. Every call is a normal
 * same-origin request with the session cookie and the CSRF token.
 */
export async function adminApi(playwright: PlaywrightWorkerArgs['playwright'], baseURL: string) {
	const creds = authCreds();
	const ctx = await playwright.request.newContext({
		baseURL,
		extraHTTPHeaders: { Origin: baseURL }
	});
	const login = await ctx.post('/api/v1/auth/login', {
		data: { username: creds.username, password: creds.password }
	});
	if (!login.ok()) throw new Error(`admin login failed: ${login.status()}`);
	const csrf = ((await login.json()) as { csrf_token: string }).csrf_token;
	const send = async (
		method: string,
		path: string,
		data?: unknown,
		headers: Record<string, string> = {}
	) => {
		const r = await ctx.fetch(path, {
			method,
			data,
			headers: { 'X-CSRF-Token': csrf, ...headers }
		});
		return r;
	};
	const reauth = async () => {
		const r = await send('POST', '/api/v1/auth/reauth', { password: creds.password });
		if (!r.ok()) throw new Error(`admin reauth failed: ${r.status()}`);
	};
	return {
		send,
		reauth,
		/** A user with a random fictional name and a marked password; optionally one global role. */
		async makeUser(role?: string, mustChange = false): Promise<TestUser> {
			await reauth();
			const username = `e2e-${randomBytes(4).toString('hex')}`;
			const password = freshPassword();
			const r = await send('POST', '/api/v1/users', {
				username,
				password,
				must_change_password: mustChange
			});
			if (r.status() !== 201) throw new Error(`create user failed: ${r.status()}`);
			const id = ((await r.json()) as { id: string }).id;
			if (role) {
				const g = await send('POST', `/api/v1/users/${id}/grants`, {
					role,
					scope: { type: 'global' }
				});
				if (g.status() !== 201) throw new Error(`grant failed: ${g.status()}`);
			}
			return { id, username, password };
		},
		async dispose() {
			await send('POST', '/api/v1/auth/logout');
			await ctx.dispose();
		}
	};
}

/** WCAG 2.0/2.1/2.2 A and AA plus best-practice rules: what every accessibility test checks. */
export const AXE_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'];

/**
 * Rules that crash the Firefox 159 content process (SIGSEGV, "Page crashed") now and then when
 * axe-core runs them against this app under Playwright 1.65, locally and on GitHub's runners. Found
 * by running every axe rule alone, four times each, against the dashboard (390 runs): 10 crashed,
 * all in rules of this list; every other rule never did. A full-tag run crashed in roughly a third
 * of the pages. The page itself is fine: Chromium and WebKit run the same rules with no crash.
 * Firefox therefore runs every axe rule except these; Chromium and WebKit run all of them, so
 * nothing is left unchecked overall. docs/dev/e2e.md has the follow-up (report upstream, retry on
 * a newer Playwright/Firefox pair and delete this list).
 */
export const FIREFOX_AXE_CRASH_RULES = [
	'aria-allowed-attr',
	'aria-conditional-attr',
	'aria-prohibited-attr',
	'hidden-content',
	'label-content-name-mismatch',
	'landmark-unique',
	'nested-interactive',
	'target-size'
];

/** An axe-core analysis of the whole page with the project's tag set (see above for Firefox). */
export function axeScan(page: Page): AxeBuilder {
	const b = new AxeBuilder({ page }).withTags(AXE_TAGS);
	if (page.context().browser()?.browserType().name() === 'firefox') {
		b.disableRules(FIREFOX_AXE_CRASH_RULES);
	}
	return b;
}

/**
 * Runs SQL as the OWNER of the throwaway e2e database (test seam of e2e/support/auth-server.mjs): simulates enrollment
 * and drives run states while no worker or agent runs. Returns the unaligned rows as text. Never used against a real hub.
 */
export function ownerSql(query: string): string {
	const port = process.env.SAKURAOPS_E2E_AUTH_PORT ?? '18182';
	const file = new URL(`../../bin/e2e-auth-${port}/sql-command.json`, import.meta.url);
	const c = JSON.parse(readFileSync(file, 'utf8')) as {
		cmd: string;
		args: string[];
		env: Record<string, string>;
	};
	const r = spawnSync(c.cmd, c.args, {
		input: query,
		encoding: 'utf8',
		env: { ...process.env, ...c.env }
	});
	if (r.status !== 0) throw new Error(`ownerSql failed: ${(r.stderr || '').trim().slice(-300)}`);
	return r.stdout.trim();
}
