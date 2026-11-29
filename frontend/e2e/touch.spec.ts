// Touch on a tablet-sized screen (project tablet-chromium: Galaxy Tab S4 emulation, 1138x712,
// hasTouch, coarse pointer) against the hub without a database. The window is not full screen
// here, so drag and resize by finger are real features. Gestures are sent through the DevTools
// protocol (`Input.dispatchTouchEvent`), so the page receives real touch pointer events; this is
// Chromium only because WebKit and Firefox expose no such API to automation. Phones (full-screen
// window, nothing to drag) are covered by mobile.spec.ts. This is emulation, not a physical
// device: real touch keyboards and OS gestures are manual QA (docs/dev/e2e.md).
import { expect, test, type CDPSession, type Page } from '@playwright/test';
import { box, handle, openShellTerminal, run, termText, titlebar, win } from './helpers';

async function touchDrag(
	page: Page,
	from: { x: number; y: number },
	to: { x: number; y: number }
): Promise<void> {
	const cdp: CDPSession = await page.context().newCDPSession(page);
	const send = (type: 'touchStart' | 'touchMove' | 'touchEnd', pts: { x: number; y: number }[]) =>
		cdp.send('Input.dispatchTouchEvent', {
			type,
			touchPoints: pts.map((p, id) => ({ x: p.x, y: p.y, id }))
		});
	await send('touchStart', [from]);
	const steps = 8;
	for (let i = 1; i <= steps; i++) {
		await send('touchMove', [
			{ x: from.x + ((to.x - from.x) * i) / steps, y: from.y + ((to.y - from.y) * i) / steps }
		]);
	}
	await send('touchEnd', []);
	await cdp.detach();
}

test.describe('tablet, touch only', () => {
	test.beforeEach(async ({ page }) => {
		await page.goto('/');
		await page.getByRole('heading', { level: 1, name: 'Pulpit' }).waitFor();
	});

	test('the device is a touch device with a coarse pointer and a wide layout', async ({ page }) => {
		expect(await page.evaluate(() => matchMedia('(pointer: coarse)').matches)).toBe(true);
		expect(await page.evaluate(() => navigator.maxTouchPoints)).toBeGreaterThan(0);
		await expect(page.getByRole('button', { name: 'Menu' })).toBeHidden(); // capsule is visible
	});

	test('tap opens the terminal as a floating window with 44 px controls', async ({ page }) => {
		await page.getByRole('button', { name: 'Terminal' }).tap();
		await expect(win(page)).toBeVisible();
		const b = await box(win(page));
		expect(b.width).toBeLessThan(page.viewportSize()!.width); // floating, not full screen
		for (const name of ['Minimalizuj', 'Maksymalizuj', 'Zamknij']) {
			const t = await box(page.getByRole('button', { name }));
			expect(t.height, name).toBeGreaterThanOrEqual(44);
			expect(t.width, name).toBeGreaterThanOrEqual(44);
		}
		const h = await box(handle(page));
		expect(h.width).toBeGreaterThanOrEqual(44);
		expect(h.height).toBeGreaterThanOrEqual(44);
	});

	test('dragging the title bar by finger moves the window and keeps it on screen', async ({
		page
	}) => {
		await openShellTerminal(page);
		const before = await box(win(page));
		const t = await box(titlebar(page));
		const from = { x: t.x + 30, y: t.y + t.height / 2 };
		await touchDrag(page, from, { x: from.x - 150, y: from.y - 70 });
		const after = await box(win(page));
		expect(after.x - before.x).toBeCloseTo(-150, 0);
		expect(after.y - before.y).toBeCloseTo(-70, 0);

		// Far past the edge: clamped inside the viewport.
		const t2 = await box(titlebar(page));
		const from2 = { x: t2.x + 30, y: t2.y + t2.height / 2 };
		await touchDrag(page, from2, { x: from2.x + 4000, y: from2.y + 4000 });
		const vp = page.viewportSize()!;
		const edge = await box(win(page));
		expect(edge.x + edge.width).toBeLessThanOrEqual(vp.width);
		expect(edge.y + edge.height).toBeLessThanOrEqual(vp.height);
	});

	test('dragging the resize corner by finger resizes within bounds', async ({ page }) => {
		await openShellTerminal(page);
		const before = await box(win(page));
		const h = await box(handle(page));
		const from = { x: h.x + h.width / 2, y: h.y + h.height / 2 };
		await touchDrag(page, from, { x: from.x - 80, y: from.y - 60 });
		const smaller = await box(win(page));
		expect(smaller.width).toBeLessThan(before.width);
		expect(smaller.height).toBeLessThan(before.height);
		const h2 = await box(handle(page));
		const from2 = { x: h2.x + h2.width / 2, y: h2.y + h2.height / 2 };
		await touchDrag(page, from2, { x: from2.x + 6000, y: from2.y + 6000 });
		const vp = page.viewportSize()!;
		const big = await box(win(page));
		expect(big.x + big.width).toBeLessThanOrEqual(vp.width);
		expect(big.y + big.height).toBeLessThanOrEqual(vp.height);
		await run(page, 'help'); // still works after the gesture
		await expect.poll(() => termText(page)).toContain('Wylogowuje');
	});

	test('tap minimize, restore, maximize, restore size and close', async ({ page }) => {
		await page.getByRole('button', { name: 'Terminal' }).tap();
		await page.getByRole('button', { name: 'Minimalizuj' }).tap();
		await expect(page.getByRole('button', { name: 'Rozwiń' })).toBeVisible();
		await page.getByRole('button', { name: 'Rozwiń' }).tap();
		await page.getByRole('button', { name: 'Maksymalizuj' }).tap();
		const vp = page.viewportSize()!;
		const max = await box(win(page));
		expect([max.x, max.y, max.width, max.height]).toEqual([0, 0, vp.width, vp.height]);
		await page.getByRole('button', { name: 'Przywróć rozmiar' }).tap();
		expect((await box(win(page))).width).toBeLessThan(vp.width);
		await page.getByRole('button', { name: 'Zamknij' }).tap();
		await expect(win(page)).toBeHidden();
	});

	test('a tap on the terminal focuses its input (what raises the on-screen keyboard)', async ({
		page
	}) => {
		await page.getByRole('button', { name: 'Terminal' }).tap();
		await page.locator('.xterm-rows').getByText('skr >').first().waitFor();
		await page.locator('.xterm-screen').tap();
		await expect(page.locator('.xterm-helper-textarea')).toBeFocused();
	});
});
