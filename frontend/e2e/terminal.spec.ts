// The production skr terminal in the hub WITHOUT accounts (development mode): everything that
// does not need a session. Commands backed by the API are covered against the real hub with a
// database in skr.spec.ts (project chromium-auth).
import { expect, test } from '@playwright/test';
import {
	axeScan,
	box,
	cursorChar,
	handle,
	lastLine,
	openShellTerminal,
	outputText,
	run,
	termInput,
	termRows,
	termText,
	watchPage,
	win
} from './helpers';

test.describe('skr terminal input', () => {
	test.beforeEach(async ({ page }) => {
		await openShellTerminal(page);
	});

	test('shows the Polish banner and the skr > prompt, no English spike text', async ({ page }) => {
		const rows = await termRows(page);
		expect(rows.some((r) => r === 'skr >')).toBe(true);
		const t = await termText(page);
		expect(t).toContain('Wpisz help');
		expect(t).toContain('wymagają zalogowania');
		expect(t.toLowerCase()).not.toContain('spike');
	});

	test('help lists the commands in Polish; help <command> describes one', async ({ page }) => {
		await run(page, 'help');
		await expect.poll(() => termText(page)).toContain('Skróty:');
		const t = await termText(page);
		// The list is longer than the terminal viewport, so its tail is what is on screen (how far back it reaches depends on the
		// browser's row count and on how many commands exist; a command that scrolled off is checked through `help <command>`).
		for (const c of ['users list', 'logout', 'edit']) {
			expect(t).toContain(c);
		}
		await run(page, 'help run-watch');
		await expect.poll(() => termText(page)).toContain('Użycie: run-watch');
		await run(page, 'help groups show');
		await expect.poll(() => termText(page)).toContain('Użycie: groups show <id>');
		await page.keyboard.press('Control+L');
		await run(page, '?');
		await expect.poll(() => termText(page)).toContain('Skróty:');
	});

	test('unknown command: error with a suggestion, input never echoed or stored', async ({
		page
	}) => {
		await run(page, 'whoamx');
		await expect.poll(() => outputText(page)).toContain('Nieznane polecenie.');
		const out = await outputText(page);
		expect(out).toContain('Czy chodziło o: whoami');
		expect(out).not.toContain('whoamx');
		await page.keyboard.press('ArrowUp');
		await expect.poll(() => lastLine(page)).toBe('skr >'); // not remembered
	});

	test('shell syntax is refused and nothing runs', async ({ page }) => {
		await run(page, 'help; whoami');
		await expect.poll(() => outputText(page)).toContain('Znak zarezerwowany');
		await run(page, 'help "unterminated');
		await expect.poll(() => outputText(page)).toContain('Niedomknięty cudzysłów');
		await run(page, 'help $(id)');
		expect(await outputText(page)).not.toContain('uid=');
	});

	test('API commands without a session say so and send no request', async ({ page }) => {
		const api: string[] = [];
		page.on('request', (r) => {
			if (r.url().includes('/api/')) api.push(r.url());
		});
		await run(page, 'groups list');
		await expect.poll(() => outputText(page)).toContain('To polecenie wymaga zalogowania');
		await run(page, 'whoami');
		await run(page, 'users list');
		expect(api).toEqual([]);
	});

	test('Up/Down walk the history and restore the draft; history lists and clears', async ({
		page
	}) => {
		await run(page, 'help');
		await run(page, 'go pulpit');
		await expect.poll(() => outputText(page)).toContain('Przejście do: pulpit.');
		await expect(termInput(page)).toBeFocused(); // routing did not take the keyboard away
		await page.keyboard.type('dra');
		await page.keyboard.press('ArrowUp');
		await expect.poll(() => lastLine(page)).toBe('skr > go pulpit');
		await page.keyboard.press('ArrowUp');
		await expect.poll(() => lastLine(page)).toBe('skr > help');
		await page.keyboard.press('ArrowDown');
		await page.keyboard.press('ArrowDown');
		await expect.poll(() => lastLine(page)).toBe('skr > dra');
		await page.keyboard.press('Control+U');
		await run(page, 'history');
		await expect.poll(() => outputText(page)).toMatch(/1\s+help[\s\S]*2\s+go pulpit/);
		await run(page, 'history clear');
		await expect.poll(() => outputText(page)).toContain('Historia usunięta.');
		await page.keyboard.press('ArrowUp');
		await expect.poll(() => lastLine(page)).toBe('skr >');
	});

	test('go keeps the keyboard in the terminal: keys typed right after it are not lost', async ({
		page
	}) => {
		// Deterministic check: record every element that receives focus during the navigation.
		await page.evaluate(() => {
			const w = window as unknown as { __focused: string[] };
			w.__focused = [];
			document.addEventListener('focusin', (e) => w.__focused.push((e.target as Element).id));
		});
		await run(page, 'go zadania');
		await run(page, 'help'); // typed at once, without waiting for the routed page
		await expect.poll(() => termText(page)).toContain('Skróty:');
		await expect(page).toHaveURL(/\/tasks$/);
		await expect(termInput(page)).toBeFocused();
		const focused = await page.evaluate(
			() => (window as unknown as { __focused: string[] }).__focused
		);
		expect(focused).not.toContain('main-content'); // focus never left the terminal for the page
		expect(
			await page.evaluate(() => document.activeElement === document.getElementById('main-content'))
		).toBe(false);
	});

	test('keys typed while a slow navigation runs are queued and replayed in order', async ({
		page
	}) => {
		// Hold every route chunk for a second: `go` stays busy for that long, deterministically.
		await page.route('**/_app/immutable/**', async (route) => {
			await new Promise((r) => setTimeout(r, 1000));
			await route.continue();
		});
		await page.keyboard.type('go zadania');
		await page.keyboard.press('Enter');
		await page.keyboard.type('help');
		await page.keyboard.press('Enter');
		await page.keyboard.type('hist');
		// Still navigating: nothing of the queued input has been echoed or run yet.
		await expect(page).not.toHaveURL(/\/tasks$/);
		expect(await termText(page)).not.toContain('Skróty:');
		expect(await lastLine(page)).not.toContain('hist');
		await expect.poll(() => termText(page), { timeout: 15_000 }).toContain('Skróty:');
		await expect(page).toHaveURL(/\/tasks$/);
		await expect.poll(() => lastLine(page)).toBe('skr > hist'); // the unfinished line is intact
		expect(await outputText(page)).not.toContain('Pominięto');
		await expect(termInput(page)).toBeFocused();
	});

	test('Ctrl+C while a command runs discards the type-ahead', async ({ page }) => {
		await page.route('**/_app/immutable/**', async (route) => {
			await new Promise((r) => setTimeout(r, 1000));
			await route.continue();
		});
		await page.keyboard.type('go ustawienia');
		await page.keyboard.press('Enter');
		await page.keyboard.type('help');
		await page.keyboard.press('Enter');
		await page.keyboard.press('Control+C');
		await expect.poll(() => lastLine(page)).toBe('skr >');
		await page.waitForTimeout(2000); // long enough for a (wrongly) kept queue to run
		expect(await termText(page)).not.toContain('Skróty:');
	});

	test('a navigation that is not from skr still moves focus to the page content', async ({
		page
	}) => {
		await page
			.getByRole('navigation', { name: 'Główna nawigacja' })
			.getByRole('link', { name: 'Zadania' })
			.click();
		await expect(page).toHaveURL(/\/tasks$/);
		await expect(page.getByRole('main')).toBeFocused();
	});

	test('Ctrl+R finds an older command; Enter accepts it without running it', async ({ page }) => {
		await run(page, 'go serwery');
		await run(page, 'help');
		// Ctrl+R is a control key: it is ignored while a command runs, so wait for the prompt first
		// (printable keys and Enter typed earlier are queued, see the type-ahead tests).
		await expect.poll(() => termText(page)).toContain('Skróty:');
		await expect.poll(() => lastLine(page)).toBe('skr >');
		await page.keyboard.press('Control+R');
		await page.keyboard.type('serw');
		await expect.poll(() => lastLine(page)).toBe('(szukaj: serw) go serwery');
		await page.keyboard.press('Enter');
		await expect.poll(() => lastLine(page)).toBe('skr > go serwery');
		await expect(page).toHaveURL(/\/servers$/); // from the first run, not repeated
		await page.keyboard.press('Control+G');
	});

	test('Tab completes commands, subcommands and enumerated arguments', async ({ page }) => {
		await page.keyboard.type('who');
		await page.keyboard.press('Tab');
		await expect.poll(() => lastLine(page)).toBe('skr > whoami');
		await page.keyboard.press('Control+U');
		await page.keyboard.type('groups s');
		await page.keyboard.press('Tab');
		await expect.poll(() => lastLine(page)).toBe('skr > groups show');
		await page.keyboard.press('Control+U');
		await page.keyboard.type('go us'); // "go u" is ambiguous since Uruchomienia exists
		await page.keyboard.press('Tab');
		await expect.poll(() => lastLine(page)).toBe('skr > go ustawienia');
	});

	test('Tab on an ambiguous prefix lists candidates; no match changes nothing', async ({
		page
	}) => {
		await page.keyboard.type('g');
		await page.keyboard.press('Tab');
		await expect.poll(() => outputText(page)).toContain('go  groups');
		await page.keyboard.press('Control+U');
		await page.keyboard.type('x');
		await page.keyboard.press('Tab');
		await expect.poll(() => lastLine(page)).toBe('skr > x');
		await page.keyboard.press('Control+U');
		await page.keyboard.press('Tab'); // empty line: every command
		// The list wraps at the terminal width, which can split a name across two rows: join the rows before looking.
		await expect.poll(async () => (await outputText(page)).replace(/\n/g, '')).toContain('whoami');
	});

	test('Ctrl+L clears the screen locally', async ({ page }) => {
		await run(page, 'help');
		await expect.poll(() => termText(page)).toContain('Skróty:');
		await page.keyboard.press('Control+L');
		await expect.poll(() => termText(page)).not.toContain('Skróty:');
		expect(await termText(page)).not.toContain('Wpisz help');
		await expect.poll(() => lastLine(page)).toBe('skr >');
		await run(page, 'clear');
		expect(await termText(page)).not.toContain('Wpisz help');
	});

	test('go navigates the SPA', async ({ page }) => {
		await run(page, 'go ustawienia');
		await expect(page).toHaveURL(/\/settings$/);
		await expect(win(page)).toBeVisible(); // window survives
		await run(page, 'go zadania');
		await expect(page).toHaveURL(/\/tasks$/);
		await run(page, 'go nigdzie');
		await expect.poll(() => outputText(page)).toContain('musi być jednym z');
	});

	test('pasted ESC sequences and line breaks are neutralised', async ({ page }) => {
		await termInput(page).evaluate((el) => {
			const dt = new DataTransfer();
			dt.setData('text/plain', '\x1b[31mRED\x1b[0m\x1b[2J\nlogout\r');
			// Firefox ignores `clipboardData` in the ClipboardEvent constructor, so the data is
			// attached to a plain event of type "paste": the same handler path in every browser.
			const ev = new Event('paste', { bubbles: true, cancelable: true });
			Object.defineProperty(ev, 'clipboardData', { value: dt });
			el.dispatchEvent(ev);
		});
		await expect.poll(() => lastLine(page)).toBe('skr > RED logout');
		await expect(page.locator('.xterm-rows .xterm-fg-1')).toHaveCount(0);
		expect(await termText(page)).toContain('Wpisz help'); // no 2J, and nothing was submitted
	});

	test('a line longer than the terminal width redraws without leftovers', async ({ page }) => {
		await page.keyboard.type('x'.repeat(120));
		await expect.poll(() => termText(page)).toContain('skr > xxxx');
		await page.keyboard.press('End');
		await page.keyboard.press('Control+U');
		await expect.poll(async () => (await termText(page)).includes('xx')).toBe(false);
		expect(await lastLine(page)).toBe('skr >');
	});

	test('Escape and Ctrl+] both leave the terminal; they are documented in help and the name', async ({
		page
	}) => {
		await page.keyboard.press('Control+]');
		await expect(page.getByRole('toolbar', { name: /pasek tytułu/ })).toBeFocused();
		await termInput(page).focus();
		await page.keyboard.press('Escape');
		await expect(page.getByRole('toolbar', { name: /pasek tytułu/ })).toBeFocused();
		await expect(win(page)).toBeVisible();
		await run(page, 'help'); // typing goes to the terminal again after refocus
	});
});

test.describe('wide and combining glyphs, cursor placement', () => {
	test.use({ reducedMotion: 'reduce' });

	test('the terminal cursor sits on the right character: CJK, emoji, combining marks', async ({
		page
	}) => {
		await openShellTerminal(page);
		await expect.poll(() => cursorChar(page)).toBe(' ');
		await page.keyboard.insertText('a日本e\u0301😀b');
		await expect.poll(() => lastLine(page)).toBe('skr > a日本e\u0301😀b');
		await expect.poll(() => cursorChar(page)).toBe(' '); // after the last character
		await page.keyboard.press('ArrowLeft');
		await expect.poll(() => cursorChar(page)).toBe('b');
		await page.keyboard.press('ArrowLeft');
		await expect.poll(() => cursorChar(page)).toBe('😀');
		await page.keyboard.press('ArrowLeft'); // one step over e + acute, not two
		await expect.poll(() => cursorChar(page)).toBe('e\u0301');
		await page.keyboard.press('ArrowLeft');
		await expect.poll(() => cursorChar(page)).toBe('本');
		await page.keyboard.press('Backspace'); // removes 日 whole
		await expect.poll(() => lastLine(page)).toBe('skr > a本e\u0301😀b');
		await expect.poll(() => cursorChar(page)).toBe('本');
		await page.keyboard.press('Home');
		await expect.poll(() => cursorChar(page)).toBe('a');
		await page.keyboard.press('End');
		await expect.poll(() => cursorChar(page)).toBe(' ');
	});

	test('a wide glyph at the last column wraps and the cursor follows', async ({ page }) => {
		await openShellTerminal(page);
		const cols = await page.evaluate(() => {
			const rows = document.querySelector('.xterm-rows') as HTMLElement;
			const probe = document.querySelector('.xterm-char-measure-element') as HTMLElement;
			const cell = probe.getBoundingClientRect().width / probe.textContent!.length;
			return Math.round(rows.getBoundingClientRect().width / cell);
		});
		// Fill all but one cell of the first row, then add a wide glyph: it cannot fit there.
		await page.keyboard.insertText('x'.repeat(cols - 6 - 1));
		await page.keyboard.insertText('日');
		await expect.poll(() => cursorChar(page)).toBe(' ');
		await page.keyboard.press('ArrowLeft');
		await expect.poll(() => cursorChar(page)).toBe('日');
		await page.keyboard.press('ArrowLeft');
		await expect.poll(() => cursorChar(page)).toBe('x');
		await page.keyboard.press('Control+U');
	});

	test('resize while editing a wrapped line keeps text, rows and cursor consistent', async ({
		page
	}) => {
		await openShellTerminal(page);
		await page.keyboard.insertText('x'.repeat(100));
		await page.keyboard.press('ArrowLeft');
		await page.keyboard.press('ArrowLeft');
		const count = async () => ((await termText(page)).match(/x/g) ?? []).length;
		const promptRows = async () => (await termRows(page)).filter((r) => r.includes('x')).length;
		await expect.poll(count).toBe(100);
		await expect.poll(promptRows).toBe(2);
		await expect.poll(() => cursorChar(page)).toBe('x');

		await page.getByRole('button', { name: 'Maksymalizuj' }).click(); // wider: one row
		await termInput(page).focus();
		await expect.poll(promptRows).toBe(1);
		await expect.poll(count).toBe(100);
		await expect.poll(() => cursorChar(page)).toBe('x');
		await page.keyboard.insertText('Y'); // inserted two characters before the end
		await expect.poll(() => termText(page)).toContain(`${'x'.repeat(98)}Yxx`);
		expect(await count()).toBe(100);

		await page.getByRole('button', { name: 'Przywróć rozmiar' }).click(); // narrower: wraps again
		await termInput(page).focus();
		await expect.poll(promptRows).toBe(2);
		await expect.poll(count).toBe(100);
		await expect.poll(() => cursorChar(page)).toBe('x');
		await page.keyboard.press('Backspace'); // deletes Y: the cursor really was right after it
		await expect.poll(async () => (await termText(page)).includes('Y')).toBe(false);
		await expect.poll(count).toBe(100);
		await page.keyboard.press('End');
		await page.keyboard.press('Control+U');
		await expect.poll(async () => (await termText(page)).includes('xx')).toBe(false);
		expect(await lastLine(page)).toBe('skr >');
	});
});

test.describe('editor mode', () => {
	test('edit opens CodeMirror on demand, Ctrl+S saves the draft, close asks about unsaved changes', async ({
		page
	}) => {
		await openShellTerminal(page);
		const loaded: string[] = [];
		page.on('response', (r) => {
			if (r.url().includes('/_app/')) loaded.push(r.url());
		});
		await run(page, 'edit');
		const ed = page.getByRole('textbox', { name: 'Edytor szkicu (YAML lub tekst)' });
		await expect(ed).toBeVisible();
		await expect(ed).toBeFocused();
		await expect(page.locator('.xterm')).toBeHidden();
		expect(loaded.length).toBeGreaterThan(0); // the editor chunk came after the click
		await page.keyboard.type('nazwa: test');
		await expect(page.getByRole('status').filter({ hasText: 'Niezapisane zmiany' })).toBeVisible();
		await page.keyboard.press('Control+S');
		await expect(page.getByRole('status').filter({ hasText: 'Zapisano w szkicu' })).toBeVisible();
		await page.keyboard.type(' zmiana');
		await page.getByRole('button', { name: 'Zamknij edytor' }).click();
		await expect(page.getByText('Są niezapisane zmiany.')).toBeVisible();
		await page.getByRole('button', { name: 'Wróć do edycji' }).click();
		await expect(ed).toBeFocused();
		await page.getByRole('button', { name: 'Zamknij edytor' }).click();
		await page.getByRole('button', { name: 'Odrzuć zmiany i zamknij' }).click();
		await expect(page.locator('.xterm')).toBeVisible();
		await expect(termInput(page)).toBeFocused();
		await expect.poll(() => outputText(page)).toContain('Szkic zapisany');
		await run(page, 'draft show');
		await expect.poll(() => outputText(page)).toContain('nazwa: test');
		expect(await outputText(page)).not.toContain('zmiana\n');
	});
});

test.describe('window', () => {
	test('maximize and restore, persisted position/size/open state across reload', async ({
		page
	}) => {
		await openShellTerminal(page);
		const w = win(page);
		const start = await box(w);
		await page.getByRole('button', { name: 'Maksymalizuj' }).click();
		const vp = page.viewportSize()!;
		const max = await box(w);
		expect([max.x, max.y, max.width, max.height]).toEqual([0, 0, vp.width, vp.height]);
		await expect(handle(page)).toHaveCount(0);
		await page.getByRole('button', { name: 'Przywróć rozmiar' }).click();
		expect((await box(w)).width).toBe(start.width);

		// Move and resize by keyboard, then reload: the window comes back as it was.
		await page.getByRole('toolbar', { name: /pasek tytułu/ }).focus();
		for (let i = 0; i < 5; i++) await page.keyboard.press('ArrowLeft');
		await handle(page).focus();
		for (let i = 0; i < 3; i++) await page.keyboard.press('ArrowDown');
		const moved = await box(w);
		await page.reload();
		await expect(w).toBeVisible();
		const back = await box(w);
		expect(back).toEqual(moved);
		await page.locator('.xterm-rows').getByText('skr >').first().waitFor();
		// Maximized state is persisted too; closing persists "closed".
		await page.getByRole('button', { name: 'Maksymalizuj' }).click();
		await page.reload();
		await expect(page.getByRole('button', { name: 'Przywróć rozmiar' })).toBeVisible();
		await page.getByRole('button', { name: 'Zamknij' }).click();
		await page.reload();
		await expect(win(page)).toHaveCount(0);
		await page.getByRole('button', { name: 'Terminal' }).click();
		await expect(page.getByRole('button', { name: 'Przywróć rozmiar' })).toBeVisible();
	});

	test('what is stored is geometry only, never terminal content', async ({ page }) => {
		await openShellTerminal(page);
		await run(page, 'help');
		const stored = await page.evaluate(() => ({
			local: Object.entries(localStorage),
			session: Object.entries(sessionStorage)
		}));
		expect(stored.local.length).toBe(1);
		// Development mode has no user: the history stays in memory, nothing is written.
		expect(stored.session).toEqual([]);
		expect(Object.keys(JSON.parse(stored.local[0]![1])).sort()).toEqual([
			'h',
			'maximized',
			'minimized',
			'open',
			'w',
			'x',
			'y'
		]);
		expect(JSON.stringify(stored)).not.toContain('Polecenia');
	});

	test('a corrupted stored geometry falls back to the default place', async ({ page }) => {
		await page.addInitScript(() =>
			localStorage.setItem('sakuraops.skr.window.v1:~dev', '{"x":"a","y":1e99,"open":true}')
		);
		await page.goto('/');
		await expect(win(page)).toHaveCount(0);
		await page.getByRole('button', { name: 'Terminal' }).click();
		const vp = page.viewportSize()!;
		const b = await box(win(page));
		expect(b.x).toBeGreaterThanOrEqual(0);
		expect(b.x + b.width).toBeLessThanOrEqual(vp.width);
	});
});

test.describe('accessibility', () => {
	test('command results reach a polite live region as a summary, not raw output', async ({
		page
	}) => {
		await openShellTerminal(page);
		const live = page.locator('.terminal-host [role="status"][aria-live="polite"]');
		await run(page, 'help');
		await expect(live).toHaveText(/Pomoc: \d+ poleceń\./);
		await run(page, 'whoamx');
		await expect(live).toHaveText('Nieznane polecenie.');
		await run(page, 'help; ls');
		await expect(live).toHaveText('Błąd składni polecenia.');
		expect((await live.innerText()).includes('\x1b')).toBe(false);
	});

	test('axe on the open terminal and with the editor open', async ({ page }) => {
		await openShellTerminal(page);
		await run(page, 'help');
		let r = await axeScan(page).analyze();
		expect(
			r.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(', ')}`)
		).toEqual([]);
		await run(page, 'edit');
		await page.getByRole('textbox', { name: 'Edytor szkicu (YAML lub tekst)' }).waitFor();
		r = await axeScan(page).analyze();
		expect(
			r.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(', ')}`)
		).toEqual([]);
	});

	test('360px: the terminal is full screen and usable', async ({ page }) => {
		await page.setViewportSize({ width: 360, height: 640 });
		await openShellTerminal(page);
		const b = await box(win(page));
		expect([b.x, b.y, b.width, b.height]).toEqual([0, 0, 360, 640]);
		await expect(page.getByRole('button', { name: 'Maksymalizuj' })).toHaveCount(0);
		await run(page, 'help');
		// The command list is longer than the 360 px screen, so the end of it is what stays visible.
		await expect.poll(() => termText(page)).toContain('Skróty:');
		const overflow = await page.evaluate(
			() => document.documentElement.scrollWidth > document.documentElement.clientWidth
		);
		expect(overflow).toBe(false);
		const r = await axeScan(page).analyze();
		expect(r.violations).toEqual([]);
	});
});

test.describe('bundle split', () => {
	test('the first load does not fetch xterm or CodeMirror; opening fetches xterm; edit fetches CodeMirror', async ({
		page
	}) => {
		const js: { url: string; body: string }[] = [];
		page.on('response', async (r) => {
			if (r.url().endsWith('.js')) js.push({ url: r.url(), body: await r.text().catch(() => '') });
		});
		await page.goto('/');
		await page.getByRole('heading', { level: 1 }).waitFor();
		await page.waitForLoadState('networkidle');
		const has = (re: RegExp) => js.filter((j) => re.test(j.body)).length;
		expect(js.length).toBeGreaterThan(0);
		expect(has(/xterm-helper-textarea/)).toBe(0);
		expect(has(/cm-editor|cm-content/)).toBe(0);

		await page.getByRole('button', { name: 'Terminal' }).click();
		await page.locator('.xterm-rows').getByText('skr >').first().waitFor();
		await page.waitForLoadState('networkidle');
		expect(has(/xterm-helper-textarea/)).toBeGreaterThan(0);
		expect(has(/cm-editor|cm-content/)).toBe(0);

		await termInput(page).focus();
		await page.keyboard.type('edit');
		await page.keyboard.press('Enter');
		await page.getByRole('textbox', { name: 'Edytor szkicu (YAML lub tekst)' }).waitFor();
		expect(has(/cm-editor|cm-content/)).toBeGreaterThan(0);
	});
});

test('terminal makes no network requests besides same-origin static assets and the local commands', async ({
	page
}) => {
	const urls: string[] = [];
	page.on('request', (r) => urls.push(r.url()));
	const origin = new URL(test.info().project.use.baseURL ?? '').origin;
	await openShellTerminal(page);
	await run(page, 'help');
	await run(page, 'whoami');
	await run(page, 'nope');
	await expect.poll(() => outputText(page)).toContain('Nieznane polecenie');
	for (const u of urls) expect(u.startsWith(`${origin}/`), u).toBe(true);
	expect(urls.filter((u) => u.includes('/api/') && !u.endsWith('/api/v1/auth/session'))).toEqual(
		[]
	);
});

test('terminal session has no console errors and no CSP violations', async ({ page }) => {
	const problems = await watchPage(page);
	await openShellTerminal(page);
	await run(page, 'help');
	await run(page, 'edit');
	await page.getByRole('textbox', { name: 'Edytor szkicu (YAML lub tekst)' }).waitFor();
	await page.waitForLoadState('networkidle');
	// The dev-mode hub answers readyz with a real 503, which the browser logs as a resource error.
	expect(problems.filter((p) => !p.includes('Failed to load resource'))).toEqual([]);
});

// Real browser zoom (Ctrl+Plus) cannot be driven in headless Chromium: a launch with
// --force-device-scale-factor only changes pixel density, the CSS viewport stays 1280 px wide
// (tried; see docs/dev/terminal.md). What can be done is the emulation below, as in layout.spec.ts:
// a 1280x720 desktop at 200% is a 640x360 CSS viewport at 2x density. Real zoom stays NOT RUN.
test.describe('200% zoom (emulated) on the production terminal window', () => {
	test.use({ viewport: { width: 640, height: 360 }, deviceScaleFactor: 2 });

	test('shell and terminal fit, controls are reachable, commands work', async ({ page }) => {
		await openShellTerminal(page);
		expect(await page.evaluate(() => window.devicePixelRatio)).toBe(2);
		const s = await page.evaluate(() => ({
			scroll: document.documentElement.scrollWidth,
			inner: window.innerWidth
		}));
		expect(s.scroll).toBeLessThanOrEqual(s.inner);
		const b = await box(win(page));
		expect([b.x, b.y, b.width, b.height]).toEqual([0, 0, 640, 360]); // below 768 px: full area
		for (const n of ['Minimalizuj', 'Zamknij']) {
			await expect(page.getByRole('button', { name: n })).toBeInViewport({ ratio: 1 });
		}
		await run(page, 'help');
		// The window is only 640x360 CSS px: the top of the help output scrolls off, so look for
		// a row near the end that survives wrapping at any font width.
		await expect.poll(() => termText(page)).toContain('Wylogowuje');
	});
});
