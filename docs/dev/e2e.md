# Browser tests (Playwright)

Status: NEXT-005/006 spike tests, extended in NEXT-012 with Firefox, WebKit, touch/phone and a keyboard-only journey.

## Run

```
make web-install        # once: npm ci
make e2e-install        # once: Chromium, Firefox, WebKit + system libraries (npx playwright install --with-deps, uses apt/sudo)
make e2e-install E2E_BROWSERS=firefox   # only one family
make e2e                # runs every project (needs all three browsers)
SAKURAOPS_E2E_BROWSER=chromium make e2e   # one family: chromium | firefox | webkit
cd frontend && npx playwright test e2e/window.spec.ts   # one file
```

`frontend/playwright.config.ts` starts the REAL server: `make build` (SPA embedded into the Go
binary) and then `bin/sakuraops-server -listen 127.0.0.1:18181`. Port 18181 keeps it away from
Docker Compose on 8080. There is no Vite dev server and no mocked backend in these tests. Locally an
already running server on 18181 is reused (start it yourself after `make build` to skip the build);
when `CI` is set the config refuses to reuse one. The binary must be built from the code under test.

## Browser matrix (projects)

`SAKURAOPS_E2E_BROWSER` (`chromium`, `firefox`, `webkit`, default `all`) selects a family; CI runs
one job per family in parallel (`.github/workflows/e2e.yml`, matrix; the check names are
`Playwright (Chromium)`, `Playwright (Firefox)`, `Playwright (WebKit)`).

| Project                       | Browser / device                                          | Server             | Specs                                                                                                    |
| ----------------------------- | --------------------------------------------------------- | ------------------ | -------------------------------------------------------------------------------------------------------- |
| `chromium`                    | Desktop Chrome                                            | no database        | every spec except the auth ones below, `mobile` and `touch`                                              |
| `chromium-auth`               | Desktop Chrome                                            | login + PostgreSQL | `auth`, `account`, `settings-auth`, `skr`, `journey-auth`, `hosts-auth`, `enroll-wizard-auth`, `tasks-auth`                    |
| `firefox`, `webkit`           | Desktop Firefox, Desktop Safari (WebKit)                  | no database        | the product UI: `shell`, `routes`, `devmode`, `a11y`, `server` (CSP, `/healthz`), `keyboard`, `terminal` |
| `firefox-auth`, `webkit-auth` | same                                                      | login + PostgreSQL | the same auth specs as `chromium-auth`                                                                   |
| `tablet-chromium`             | Galaxy Tab S4 landscape (1138x712, touch, coarse pointer) | no database        | `touch`: tap, window drag and resize by finger, 44 px controls                                           |
| `phone-chromium`              | Pixel 7 emulation at 360x740                              | login + PostgreSQL | `mobile`: login, Menu, every route, Ustawienia, Konto, terminal by tap, logout                           |
| `phone-webkit`                | iPhone SE emulation (WebKit)                              | login + PostgreSQL | `mobile`                                                                                                 |

Chromium-only on purpose: `window`, `layout`, `editor` (they test the spike page and pixel-exact
window geometry, including their emulated 200% zoom case; the terminal's own zoom case runs everywhere); the window drag and resize by finger in
`touch.spec.ts`, because it sends touch events through the DevTools protocol (Firefox and WebKit
offer no equivalent to automation; tap, focus and layout on phones run in WebKit too). Firefox has
no mobile emulation. No browser-specific `skip` or `fixme` exists in the suite.

All auth projects (every browser, phones included) keep `trace: 'off'` and `video: 'off'`; the
single `check-no-secrets.mjs` pass covers `test-results/` and `playwright-report/` for all of them.

Test helpers that exist because of browser behaviour (not hacks to pass):

- **axe-core in Firefox.** `axeScan(page)` in `e2e/helpers.ts` runs the project's tag set (WCAG 2.0/2.1/2.2
  A and AA plus best-practice). In Firefox it disables eight rules (`FIREFOX_AXE_CRASH_RULES`:
  `aria-allowed-attr`, `aria-conditional-attr`, `aria-prohibited-attr`, `hidden-content`,
  `label-content-name-mismatch`, `landmark-unique`, `nested-interactive`, `target-size`). With Playwright
  1.65 and Firefox 159 those rules crash the content process (signal 11, "Page crashed") now and then,
  locally and on GitHub runners; running each axe rule alone four times against the dashboard (390
  runs) crashed 10 times, only in rules of that list, and a full-tag run crashed in about a third of
  the pages. A static copy of the page without its scripts never crashed, so it is the combination
  of the live page and those rules in this Firefox build, not an accessibility defect: Chromium and
  WebKit run the very same rules without a crash, so every rule is still checked in at least two
  browsers. This is the only Firefox-specific reduction and it is not a `skip`. Follow-up for the
  owner/coordinator: file an issue (and an upstream report), retry when Playwright or Firefox is
  bumped, then delete the list.
- `win(page)` locates the floating window by `section[aria-label="skr"]`, not by
  `getByRole('region', { name: 'skr' })` (the accessible-name lookup before axe made the same
  Firefox crash deterministic). The role and name are still asserted in `shell.spec.ts`.
- The paste test attaches `clipboardData` to a plain `paste` event, because Firefox ignores the
  `clipboardData` option of the `ClipboardEvent` constructor. The handler under test is the same.
- Focus-ring checks reach the control by keyboard (Shift+Tab, Tab): Firefox applies
  `:focus-visible` to script focus only after keyboard use, exactly like a real user's Tab.
- WebKit reports `navigator.maxTouchPoints` 0 on the iPhone emulation; the phone test also accepts
  `ontouchstart`.

Local note: WebKit needs system libraries (`make e2e-install` with `--with-deps`, uses apt/sudo).
Where they are missing the WebKit projects cannot launch; that is "not run", never a pass.

## Two servers: without and with login

The default project (`chromium`) runs against the hub WITHOUT a database, where login is not
configured (`auth_not_configured`): this covers the prototype mode and its notice
(`devmode.spec.ts`). The auth projects (`auth.spec.ts`, `account.spec.ts`, `skr.spec.ts`, `settings-auth.spec.ts`, `journey-auth.spec.ts`) runs against a second REAL hub
on port 18182 (`SAKURAOPS_E2E_AUTH_PORT`) that has login and a real PostgreSQL.
`frontend/e2e/support/auth-server.mjs` starts it as a Playwright webServer, after the first
server has built the binary:

1. PostgreSQL: a throwaway container from the digest pinned in `deployment/docker/postgres.Dockerfile`
   (random passwords through a 0600 env file, loopback port, tmpfs data; CI uses this), or, when
   `SAKURAOPS_E2E_PG_BIN` names a PostgreSQL 18 `bin` directory, a private socket-only cluster in a
   `mktemp` directory (no docker needed).
2. `db/bootstrap/roles.sql`, `sakuraops-migrate up`, then the fictional administrator `alice` with
   a random password through `sakuraops-server admin bootstrap -password-file` (0600 file).
3. The hub with `-database-url-file`, `-public-origin http://127.0.0.1:18182` and
   `-insecure-dev-cookies` (allowed only on loopback) and `-simulator lab`: the explicit opt-in (the hub default is off, issue #105,
   docs/dev/simulator.md), because the run specs publish and plan a simulator task.

Credentials live in `bin/e2e-auth-<port>/` (0700, git-ignored) and everything, including the
container or cluster, is removed when the run ends. CI uploads reports from a public repository, so
artifacts must never hold a password, even a throwaway one:

- Every auth project (all browsers, phones) sets `trace: 'off'` and `video: 'off'` (traces record typed values);
  only failure screenshots remain, and password inputs render masked. `auth-server.mjs` never prints
  credentials, and tests keep the password out of titles and messages.
- The generated password starts with the fixed marker `sakuraops-e2e-secret-`.
  `e2e/support/check-no-secrets.mjs` runs after every `make e2e` (also when tests fail), scans every
  file in `frontend/test-results/` and `frontend/playwright-report/` for the marker, and on a hit
  deletes that directory (so the upload step cannot publish it) and fails the run. It prints file
  names only. Verified with a deliberately failing auth test that its report and error context were
  clean, and with a planted marker that the guard detects and deletes.

```
# local, no docker (needs Go on PATH):
SAKURAOPS_E2E_PG_BIN=/path/to/postgresql/18/bin make e2e
# local or CI with docker:
make e2e
# machine with neither docker nor PostgreSQL: skip only the auth project (never allowed in CI)
SAKURAOPS_E2E_AUTH=0 make e2e
# screenshots of the login view and the signed-in shell (fictional data):
SAKURAOPS_E2E_SHOTS_DIR=$PWD/bin/shots make e2e
```

The auth tests use route interception only for failures that cannot be provoked safely (503, a
429 with a chosen `Retry-After`, a failing logout). Throttling is also exercised for real, with
an unknown username, so the administrator is never locked out.

Two workers, no retries: a retry would hide flakiness. Traces and screenshots are kept only for
failed tests (`frontend/test-results/`, HTML report in `frontend/playwright-report/` in CI). The
workflow `.github/workflows/e2e.yml` (pull_request only, `contents: read`) uploads them only on
failure with 7 days retention. They show the fictional spike page only.

## What is covered

| File                    | Covered                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `server.spec.ts`        | root heading, no console errors, no CSP violations (`securitypolicyviolation` listener installed before page scripts), `/api/x` is 404 JSON never HTML, `/healthz`, CSP header has no `unsafe-inline`/`unsafe-eval` for scripts                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `window.spec.ts`        | floating skr window: title, drag, stays fully inside the viewport, resize within bounds, keyboard move (title bar arrows) and resize (resize handle arrows), minimize/restore keeps content, close and reopen, visible focus ring                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `terminal.spec.ts`      | production skr terminal in the shell, hub without accounts: Polish banner and prompt, `help`, unknown command (suggestion, no echo, not stored), shell syntax refused, API commands send nothing without a session, Up/Down and `history`, Ctrl+R, Tab (commands, subcommands, enums, listing), Ctrl+L and `clear`, `go` keeps focus, paste neutralised, long line redraw, Escape and Ctrl+] exits; wide/combining glyph cursor cell (read from the real xterm cursor element), wide glyph at the last column, resize while editing a wrapped line; `edit` (lazy CodeMirror, Ctrl+S, discard confirmation, `draft show`); maximize/restore and persisted geometry across reload, corrupt storage fallback, storage holds geometry only; live region summaries; axe with the terminal and the editor open; 360 px; emulated 200% zoom; bundle split (first load has no xterm/CodeMirror); no foreign network requests; no console or CSP problems                                                                                            |
| `skr.spec.ts`           | (project `chromium-auth`) real commands against the real hub and PostgreSQL: `whoami`, `status`, `settings show`, `groups list/show`, `tokens list`; Tab completes a group id from the API; `users list` is the server 403 for a viewer (and hidden from Tab) and works for the administrator; forced password change renders the honest 403; `logout` with confirmation (`nie` keeps, `tak` ends the session); history per user, no mistyped secret stored, cleared on logout; server text with control sequences cannot break the screen; axe                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `editor.spec.ts`        | CodeMirror shows the YAML, is editable, keyboard typing and undo                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `layout.spec.ts`        | 360/768/1280/1920 px: no global horizontal scroll, window fits, phone (< 768 px) uses the full area; viewport shrink pulls the window back; 200% zoom                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `keyboard.spec.ts`      | Tab order (editor, title bar, Minimize, Close, terminal), Escape leaves the terminal and never closes the window, Enter/Space on controls                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `shell.spec.ts`         | UX shell (docs/dev/ux-shell.md): landmarks, nav and `aria-current`, placeholders, skip link, keyboard-only terminal open/exit/close and focus restore, session survives routing, real and mocked `/readyz` states (ready, schema_ahead/outdated, db_unavailable, loading, stale after failure, off-contract body), GET only, 360/768/1280/1920 px, Menu button, touch targets, reduced motion, no console/CSP problems, axe on all shell routes                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `auth.spec.ts`          | login view (focus, labels, autocomplete), wrong password generic error and focus on the alert, empty fields, pending state, 429 wait time (mocked and real throttle), 503 busy/unavailable, session-check failure with retry, successful login shows the username and keeps the wanted route, `HttpOnly` cookie not visible to `document.cookie` and no storage writes, reload keeps the session, keyboard-only login and logout, logout then 401 for the page and for a copy of the old cookie, failed logout shown, session ended elsewhere, terminal after login, 360 px, axe on login and signed-in shell                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `account.spec.ts`       | (project `chromium-auth`, real hub and PostgreSQL; users are created through the real API as the shared administrator, behaviour is driven through the UI, passwords are fictional and carry the marker) password change (client validation without a request, wrong current password generic, success keeps the session with a rotated cookie, old password fails, new one works), another session and a token of the user stop working, own tokens (create with reauth dialog, shown once and not in the list or DOM after, works for the CLI, revoke with confirm, ends it), user without eligible permissions, admin creates user, grants viewer, temporary password forces `/account`, administrator reset kills the user's session (401) and forces another change, disable/enable/unlock, last-administrator error, non-admin has no link and gets the forbidden state (server 403), axe with dialogs open, keyboard-only dialog flows (focus in, Tab stays inside, Escape, focus returns), 360 px, signed-out visitor on both pages |
| `routes.spec.ts`        | NEXT-009 without a database: SPA fallback for route ids ending in every static extension (`/servers/web.css` is the shell, `/_app/missing.js` and missing root files are JSON 404, a real asset keeps its type and immutable cache header), nav links, titles and `aria-current`, no dead links, keyboard navigation and focus, history, honest empty states of Serwery/Zadania, Ustawienia unavailable in development mode (no settings request), 404 page, forbidden, loading, error with retry, stale after a failed refresh and hub status row (intercepted fictional session), Polish terminal name, axe and 360 px on every route including the 404                                                                                                                                                                                                                                                                                                                                                                                   |
| `settings-auth.spec.ts` | NEXT-010 against the real hub and PostgreSQL (project `chromium-auth`): administrator edit with the password dialog (wrong then right password, saved, persisted after reload, password not in page/URL/storage), second change inside the window without a new prompt, cancel by button and Escape, client-side and server-side validation per field, conflict from a second writer, viewer read-only and a forged PATCH refused (403), role-less user sees the forbidden state, real status row (same schema version as `/readyz`), status contract keys, keyboard flow through nav and edit form, axe and 360 px on every signed-in route                                                                                                                                                                                                                                                                                                                                                                                                |
| `journey-auth.spec.ts`  | one keyboard-only journey on the real hub: login by Tab/Enter, skip link, every nav route and the account pages through the tab order (focus follows navigation), terminal open by Enter, `help`, Ctrl+] to the title bar, window controls by Tab, close returns focus to the opener, logout by Space; a visible focus ring (outline >= 2 px or shadow) is asserted at every stop                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `touch.spec.ts`         | (project `tablet-chromium`) coarse pointer, tap opens the floating window, 44 px controls and resize corner, drag the title bar by finger and clamp at the edge, resize by finger within bounds, tap minimize/maximize/restore/close, tap focuses the terminal input                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `mvp-journey-auth.spec.ts` | NEXT-036: the MVP journey on the real hub, driven by the keyboard (focus + Enter/Space, typed text): login, dashboard, servers, "Dodaj serwer" up to the invite (token shown once), catalog, plan of `linux-facts` on a seeded active host, run, typed result (state driven by the database owner, no worker/agent), the same plan and `run-status` through skr; plus the no-unauthorized-changes regression: a published D1 task cannot be planned (API 422, a forced `risk` is 400, no plan form, skr refuses, no plan or run row is created) |
| `mobile.spec.ts`        | (projects `phone-chromium`, `phone-webkit`; real hub with login) taps only (NEXT-036 adds a smoke of Pulpit, Serwery and the result of a run at 360 px): login view and 44 px targets, Menu opens/closes, every route by tap, Serwery table reflows to stacked rows at 360 px, Ustawienia edit form and cancel, Konto form validation without a request, terminal full screen by tap (no resize handle), `help`, `whoami`, close and logout by tap; axe and no horizontal scroll at each step                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `hosts-auth.spec.ts`    | NEXT-013b, real hub and PostgreSQL (all `-auth` projects): administrator adds a host (client validation, case-insensitive alias taken), edits it, a 412 from a second writer is never overwritten and the card reloads, environment change with prod-to-lab acknowledgement, suspend with reason and resume, retire with typed alias (card read-only afterwards, list hides it, toggle shows it), group add/remove with the password dialog and the group filter, filters in the URL surviving reload and Back, 52 hosts paged with "Pokaż więcej", group-scoped viewer sees only its host with no action buttons and a hidden host is "not found" like a missing one, account without `host.read` gets forbidden, axe on list, card and dialogs, keyboard-only list to card to dialog with focus return, skr `hosts`/`host`                                                                                                                                                                                                                |
| `enroll-wizard-auth.spec.ts` | NEXT-026, real hub and PostgreSQL (all `-auth` projects): the whole wizard (host, invite with the token shown once and copied, `--check` first and the install command built from the hub's configuration with no token and no invented release key, claim noticed by polling and announced, a shape error answered locally, a wrong fingerprint counted by the hub, the right one approved, activation by the database trigger with the agent online and the page then idle), reload at the command and approval stages (the token is gone, the stage is the hub's), three wrong fingerprints reject and a new invite starts over, an expired invite, a lost token revoked, a forbidden account (no forms, no calls, the hub's 403), a missing host, the verify-release section saying that no release key is configured, reflow at 640 and 320 px (also the approved stage with its 64-digit fingerprint, NEXT-029: `code` elements wrap), keyboard-only approval, axe on each stage, skr `enrollment release` and `enrollment command`. Fixtures: `enroll-support.ts` (the host side is simulated by the database owner: claim, first connection, ageing). The hub is started with `-enrollment-info-file` (fictional public values, no release key, no verifier pin). Firefox runs this spec **without axe** (several scans per test make the known Firefox 159 content-process crash near-certain; every rule alone was run twice on the command stage with no crash, so it is the scan count; Chromium and WebKit scan every stage; same follow-up as FIREFOX_AXE_CRASH_RULES) |
| `tasks-auth.spec.ts`    | NEXT-014c, real hub and PostgreSQL (all `-auth` projects): 18 builtins all marked unavailable and no Run control, filters in the URL, retired toggle, 52 tasks paged, loading/error/forbidden states, detail of a builtin (digest, steps), generated form preview (types, enum, default, required, no submit), the administrator journey (copy with reserved and valid slug, editor issue with its line and a click to the cursor, fix, save, drafts list, publish with the password dialog, same content again, higher version, version conflict, retire with typed id, delete draft), new task and format switch, leave-with-changes dialog, 412 from a second tab, stubbed 409/403/503 answers, stale validation cancelled, viewer and operator without write actions, private drafts, keyboard (Tab leaves the editor, issue by Enter, dialogs), skr `tasks`/`task`, axe on catalog, detail, editor and dialogs                                                                                                                         |
| `devmode.spec.ts`       | no login configured: shell with the notice, no account controls, only a GET to the session endpoint, axe                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `a11y.spec.ts`          | axe-core (WCAG 2.0/2.1/2.2 A and AA plus best-practice rules) on `/` and `/spike/terminal`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |

Terminal output is read from the rendered DOM rows. No test hooks exist in production code.

## Findings fixed while writing the suite

The first runs failed against the spike UI and led to fixes in `FloatingWindow.svelte`,
`TerminalPane.svelte` and `YamlEditor.svelte`: the window could extend past the viewport edge
(clamp kept only 80 px visible), had a fixed 640 px width on a 360 px phone (global horizontal
overflow), Tab could not leave the terminal (keyboard trap; Escape now moves focus to the window
title bar), the YAML editor token colours failed WCAG AA contrast on the dark background,
`<header role="toolbar">` is not an allowed role, and long prompt lines left wrapped fragments
after editing. axe now reports no violations on `/` and `/spike/terminal` with no exclusions.

## 200% zoom method

Browsers expose no page-zoom API to automation. At 200% zoom a 1280x720 viewport lays out as a
640x360 CSS-pixel viewport at 2x pixel density, and that is what the zoom test uses:
`viewport: 640x360` plus `deviceScaleFactor: 2` (asserted via `devicePixelRatio`). This reproduces
what WCAG 1.4.4/1.4.10 cares about (reflow and reachability). It does not reproduce browser UI
(zoom indicator, scaled scrollbars) or text-only zoom. Note that 640 px is below the 768 px phone
breakpoint, so the window is full-screen and has no resize handle in this test, as DESIGN.md intends.

## Not covered

- RBAC, other real APIs and SSE: none exist yet; authentication is covered by `auth.spec.ts`. Tests must move to seeded fictional data
  against the real API when it does (docs/17-testing.md).
- Physical touch devices and on-screen keyboards, screen readers, high-contrast mode, real browser page zoom (not drivable in headless Chromium; `--force-device-scale-factor` did not change the CSS viewport, see `terminal.md`). The terminal tests use the spike page for the technical window tests (`window.spec.ts`, `keyboard.spec.ts`, `layout.spec.ts`, `editor.spec.ts`) and the shell for the production behaviour.
- Visual regression screenshots; there are no baselines.

## Manual QA that automation does not replace (owner)

These stay open on issue #26 until someone does them and records the result. The full owner checklist with access instructions is in [manual-qa.md](manual-qa.md):

- Screen reader pass: NVDA (Windows), Orca (Linux) and VoiceOver (macOS/iOS): accessible names, the
  terminal live region (summaries, not the full log), dialogs, the forced password change.
- Real browser zoom at 200% (and 400% reflow) on shell routes and the terminal; the suite only
  emulates it with a 640x360 viewport at 2x density.
- A physical touch device: on-screen keyboard raising and the `100dvh` window with it open, OS
  gestures, long-press and selection in the terminal, drag and resize on a real tablet.
- Safari on macOS and iOS (the suite runs Playwright WebKit, not Safari), high-contrast and
  forced-colors modes.

## Licences

`@playwright/test` is Apache-2.0. `@axe-core/playwright` is MPL-2.0 (and axe-core, which it pulls in,
too); both are development dependencies only and are not shipped in the server binary or the
SPA bundle. Versions are pinned exactly in `frontend/package.json`.

## Run specs and the owner SQL seam (NEXT-018b2)

`e2e/results-auth.spec.ts` (NEXT-022) covers typed step results and host facts: no worker, signer, gateway or agent runs, so `driveResult` (runs-support.ts) stores, as the owner of the throwaway database, what they would store (the signed command with a valid envelope, offer, ack, start, the result event, the finish, optionally the host fact) with every trigger and constraint enabled; the hub's own code reads it back and the UI shows it (outputs, partial and refused results, the hub measurement, skr `run-status`, the host card fresh, stale and absent, a user who may not read the host). Real agents producing the same data: `make lab-test`.

`e2e/runs-auth.spec.ts` (and the phone test in `mobile.spec.ts`) cover plans, runs and live events on the real hub. The hub
runs without a worker or an agent, so a run honestly stays queued; the specs move its state the way the worker would with
`ownerSql()` (`e2e/helpers.ts`), which runs SQL as the owner of the **throwaway** database through
`bin/e2e-auth-<port>/sql-command.json` (written by `auth-server.mjs` next to the admin password: mode 0600 in the 0700
git-ignored directory, deleted on exit). The same seam simulates enrollment (the claim, the first accepted connection and the passing of time: `e2e/enroll-support.ts`; the wizard itself drives the invite and the approval through the real API). Never point it at anything else. Shared setup: `e2e/runs-support.ts`.
