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
	// Chromium only for now; Firefox and WebKit are a later task (docs/dev/e2e.md).
	projects: [
		{
			name: 'chromium',
			testIgnore: /(auth|account|skr)\.spec\.ts/,
			use: { ...devices['Desktop Chrome'] }
		},
		...(WITH_AUTH
			? [
					{
						name: 'chromium-auth',
						testMatch: /(auth|account|skr)\.spec\.ts/,
						use: {
							...devices['Desktop Chrome'],
							baseURL: AUTH_BASE,
							// CI uploads these artifacts from a public repo: record nothing that could
							// hold the typed password. Screenshots are fine (the input is masked).
							trace: 'off' as const,
							video: 'off' as const,
							screenshot: 'only-on-failure' as const
						}
					}
				]
			: [])
	],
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
