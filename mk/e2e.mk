# Browser tests (Playwright: Chromium, Firefox, WebKit). Included by the root Makefile.
.PHONY: e2e-install e2e

E2E_BROWSERS ?= chromium firefox webkit

## e2e-install: download the browsers (default: all three) and their system libraries (uses apt, needs sudo). E2E_BROWSERS=firefox installs one.
e2e-install:
	cd frontend && npx playwright install --with-deps $(E2E_BROWSERS)

## e2e: run the browser tests against the real embedded server (builds it first), then check that no report holds the test password. SAKURAOPS_E2E_BROWSER=chromium|firefox|webkit runs one family (default: all).
e2e:
	cd frontend && { npm run e2e; s=$$?; node e2e/support/check-no-secrets.mjs || s=1; exit $$s; }
