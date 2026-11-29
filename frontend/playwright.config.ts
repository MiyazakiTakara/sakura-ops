import { defineConfig, devices } from '@playwright/test';

// Port 18181 by default so the suite never collides with Docker Compose on 8080.
// SAKURAOPS_E2E_PORT overrides it (e.g. to run two checkouts side by side).
const PORT = Number(process.env.SAKURAOPS_E2E_PORT ?? '18181');
if (!Number.isInteger(PORT) || PORT < 1024 || PORT > 65535) {
	throw new Error(
		`SAKURAOPS_E2E_PORT must be an integer in 1024-65535, got "${process.env.SAKURAOPS_E2E_PORT}"`
	);
}
const BASE = `http://127.0.0.1:${PORT}`;
const CI = !!process.env.CI;

// A second REAL hub with login enabled, backed by a throwaway PostgreSQL (docker, or a local
// cluster via SAKURAOPS_E2E_PG_BIN), for e2e/auth.spec.ts. See docs/dev/e2e.md. The first
// server (no database) keeps covering the pre-auth prototype mode. SAKURAOPS_E2E_AUTH=0 is a
// local convenience for machines with neither docker nor PostgreSQL; CI always runs both.
const AUTH_PORT = Number(process.env.SAKURAOPS_E2E_AUTH_PORT ?? String(PORT + 1));
if (!Number.isInteger(AUTH_PORT) || AUTH_PORT < 1024 || AUTH_PORT > 65535 || AUTH_PORT === PORT) {
	throw new Error(`SAKURAOPS_E2E_AUTH_PORT must be a free port in 1024-65535, got ${AUTH_PORT}`);
}
process.env.SAKURAOPS_E2E_AUTH_PORT = String(AUTH_PORT); // the script and helpers read it too
const AUTH_BASE = `http://127.0.0.1:${AUTH_PORT}`;
const WITH_AUTH = process.env.SAKURAOPS_E2E_AUTH !== '0';
if (CI && !WITH_AUTH) throw new Error('SAKURAOPS_E2E_AUTH=0 is not allowed in CI');

// Which browser family to run: chromium, firefox, webkit, or all (default). CI runs one job per
// family (`Playwright (Chromium)` stays the required check) so the jobs run in parallel; locally
// `all` needs every browser installed (`make e2e-install`).
const BROWSER = process.env.SAKURAOPS_E2E_BROWSER ?? 'all';
if (!['all', 'chromium', 'firefox', 'webkit'].includes(BROWSER)) {
	throw new Error(
		`SAKURAOPS_E2E_BROWSER must be all, chromium, firefox or webkit, got "${BROWSER}"`
	);
}

// Specs that need the hub with login and PostgreSQL. Everything else runs against the hub without
// a database. mobile.spec.ts is the touch/phone journey on the auth hub.
const AUTH_SPECS = /(auth|account|skr)\.spec\.ts/;
const MOBILE_SPEC = /mobile\.spec\.ts/;
const TOUCH_SPEC = /touch\.spec\.ts/;
// What Firefox and WebKit run: the product UI (shell, routes, terminal, keyboard, axe, CSP). The
// pixel-exact window and layout specs, the spike editor and the one-off 200%-zoom emulation stay
// Chromium-only because they test the spike page or Chromium emulation, not browser behaviour.
const CROSS_NODB = /(shell|routes|devmode|a11y|server|keyboard|terminal)\.spec\.ts/;

// Auth projects upload artifacts from a public repository: record nothing that could hold the
// typed password, in any browser. Screenshots are fine (the input is masked).
const AUTH_USE = {
	baseURL: AUTH_BASE,
	trace: 'off' as const,
	video: 'off' as const,
	screenshot: 'only-on-failure' as const
};

type Project = NonNullable<ReturnType<typeof defineConfig>['projects']>[number];

function family(
	name: 'chromium' | 'firefox' | 'webkit',
	device: string,
	opts: { subset: boolean }
): Project[] {
	const list: Project[] = [
		{
			name,
			testMatch: opts.subset ? CROSS_NODB : /.*\.spec\.ts/,
			testIgnore: [AUTH_SPECS, MOBILE_SPEC, TOUCH_SPEC],
			use: { ...devices[device] }
		}
	];
	if (WITH_AUTH) {
		list.push({
			name: `${name}-auth`,
			testMatch: AUTH_SPECS,
			use: { ...devices[device], ...AUTH_USE }
		});
	}
	return list;
}

const projects: Project[] = [
	...family('chromium', 'Desktop Chrome', { subset: false }),
	...family('firefox', 'Desktop Firefox', { subset: true }),
	...family('webkit', 'Desktop Safari', { subset: true }),
	// Touch: a tablet-sized Chromium (window drag/resize by touch, no auth needed) and phones on
	// the auth hub (login, menu, settings, account, terminal by tap). Firefox has no mobile mode.
	{
		name: 'tablet-chromium',
		testMatch: TOUCH_SPEC,
		use: { ...devices['Galaxy Tab S4 landscape'] }
	},
	...(WITH_AUTH
		? [
				{
					name: 'phone-chromium',
					testMatch: MOBILE_SPEC,
					// 360 px wide is the narrowest supported layout (WCAG 1.4.10 reflow).
					use: { ...devices['Pixel 7'], viewport: { width: 360, height: 740 }, ...AUTH_USE }
				},
				{
					name: 'phone-webkit',
					testMatch: MOBILE_SPEC,
					use: { ...devices['iPhone SE'], ...AUTH_USE }
				}
			]
		: [])
].filter((p) => {
	const n = p.name ?? '';
	return BROWSER === 'all' || n.includes(BROWSER);
});

export default defineConfig({
	testDir: './e2e',
	outputDir: './test-results',
	fullyParallel: true,
	// Few workers: each test drives a real browser; many at once causes timing flakiness.
	workers: 2,
	forbidOnly: CI,
	// Generous expect timeout: the real server and Chromium share a laptop with other work.
	expect: { timeout: 10_000 },
	timeout: 60_000, // real browser on shared CI runners and loaded laptops
	retries: 0, // a retry would hide flakiness
	reporter: CI ? [['list'], ['html', { open: 'never' }]] : [['list']],
	use: {
		baseURL: BASE,
		trace: 'retain-on-failure',
		screenshot: 'only-on-failure'
	},
	projects,
	webServer: [
		{
			// The REAL Go server with the embedded production build, not the Vite dev server.
			command: `make -C .. build && ../bin/sakuraops-server -listen 127.0.0.1:${PORT}`,
			url: `${BASE}/healthz`,
			timeout: 300_000,
			reuseExistingServer: !CI,
			stdout: 'ignore',
			stderr: 'pipe'
		},
		...(WITH_AUTH
			? [
					{
						// Starts after the first one (which builds the binary). Never reused: it
						// creates fresh credentials, so a stale server could not be logged into.
						command: 'node e2e/support/auth-server.mjs',
						url: `${AUTH_BASE}/readyz`,
						timeout: 300_000,
						reuseExistingServer: false,
						gracefulShutdown: { signal: 'SIGTERM' as const, timeout: 20_000 },
						stdout: 'ignore' as const,
						stderr: 'pipe' as const
					}
				]
			: [])
	]
});
