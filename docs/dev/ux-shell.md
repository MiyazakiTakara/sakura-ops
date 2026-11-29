# UX shell (NEXT-006 prototype, NEXT-009 routes and states, NEXT-010 settings)

Status: the application shell described in `DESIGN.md`. It is not a finished UI and must not be called
one. Every value it shows comes from an endpoint that exists: `/healthz`, `/readyz`, `GET /api/v1/status`
and `GET/PATCH /api/v1/settings` (see "Routes and states" below).

## What is in the prototype

- Layout (`frontend/src/lib/shell/Shell.svelte`, rendered inside the sign-in gate `frontend/src/lib/auth/AuthGate.svelte`, see `docs/dev/auth.md`): skip link, `banner` (product name), a floating
  navigation capsule (`nav`, labelled "Główna nawigacja") and `main`. The capsule is about 180 px wide and
  sticky at 1200 px and above, a horizontal capsule with visible labels at 768-1199 px, and sits behind a
  visible Menu button (`aria-expanded`, `aria-controls`, Escape closes and restores focus) below 768 px.
  Touch targets in the navigation are at least 44 px high.
- Routes: Pulpit `/`, Serwery `/servers`, Zadania `/tasks`, Ustawienia `/settings`, and a not-found page
  for any other path. The route group `(app)` carries the shell; the technical spike
  `/spike/terminal` stays outside it with its own window, so its tests are unchanged.
- Real data: `GET /healthz` and `GET /readyz` through `frontend/src/lib/api/system.ts`, typed from the
  generated `schema.d.ts` and narrowed at runtime with the guards in `errors.ts`. The status panel
  (Pulpit and Ustawienia) is checked on load, every 30 s, when the tab becomes visible again and on
  "Sprawdź teraz" (GET only, so retry never repeats a mutation).
- Floating skr terminal: opened from the "Terminal" capsule action, hosted in the layout so routing
  never destroys the session. Open, close, minimize/restore, drag, resize and keyboard move/resize are the
  existing `FloatingWindow.svelte` and `TerminalPane.svelte` behaviour. It is still the local-echo spike
  interpreter (`help`, `clear`, `show version`): no backend, no command execution path. The shell
  does not add one.

## Routes and states (NEXT-009)

| Route | Content | Data source | States implemented |
| --- | --- | --- | --- |
| `/` Pulpit | status panel only | `/healthz`, `/readyz`, `GET /api/v1/status` (signed in) | loading, ok, refused, unreachable, stale (see below) |
| `/servers` Serwery | empty state: no server API, no agents; says what will appear and that nothing was checked | none | honest empty ("Niedostępne"), no controls, no table |
| `/tasks` Zadania | the same for the task catalogue and runs | none | honest empty |
| `/settings` Ustawienia | read view and (administrators) edit form of the instance settings, then the status panel | `GET/PATCH /api/v1/settings`, status endpoints | loading, ok, stale, forbidden, refused, unreachable, saving, field errors, conflict, re-confirmation dialog; unavailable in development mode (no login, no database) |
| any other path | 404 page inside the shell with a link to Pulpit, no current item in the navigation | none | not found |

There are no dead links: the test walks every route and asserts that every in-app link is one of the four
routes. Servers and tasks do not fetch anything, so they have no loading or error state to fake; they say
that the API does not exist yet. The hub answers every non-asset, non-API path with the application shell
(HTTP 200), so the 404 page is rendered by the client router.

Generic page-load rules (`frontend/src/lib/api/resource.ts`, `resourceStore.svelte.ts`, tested in
`resource.test.ts`), used by every page that reads one resource:

| State | Rule |
| --- | --- |
| loading | no result yet |
| ok | a 2xx whose body matches the contract |
| forbidden | any 403 on a read. Data read earlier is dropped, not kept as stale: the caller may no longer be allowed to see it. The page says it is a server decision and shows the request id |
| refused | the server answered with an error envelope (not 403): cause, next step, code, request id and a retry button |
| unreachable | network error, timeout or a body that does not match the contract (the body is never shown) |
| stale | a refresh failed after an earlier success: the old values stay, under a banner "Dane nieaktualne" with the time of the last good read; editing is hidden until a refresh succeeds |

The forbidden state of #54 is therefore now applicable (it needs the session of #25). The settings page
shows it for a signed-in user without any role (real, in `settings-auth.spec.ts`).

### SPA fallback and the asset namespace (#44, #26)

`internal/httpserver/path.go`: static assets exist only under `/_app/` and at an explicit list of root
files (`favicon.ico`, `favicon.svg`, `favicon.png`, `robots.txt`, `manifest.webmanifest`). A missing file
in that namespace is a JSON 404, so a failed script or stylesheet request never gets HTML. Every other
path is an application route and receives `index.html`, whatever its last segment looks like:
`/servers/web.css`, `/tasks/linux.facts.json` and `/hosts/a.map` are identifiers, not files. The check
uses the path only, never the extension list. The Go unit tests cover every former static extension
(case-insensitive) and the e2e test `routes.spec.ts` asserts it against the real binary. A file that
happens to be in the embedded directory outside that namespace is not served by name.

### Settings page (NEXT-010)

Read view for every user the server lets read (`host.read` anywhere): name, time zone, public address
("Nie ustawiono" when empty), settings revision, time of the last change, and a note that the public
address is informational and does not change the origin the hub trusts (`-public-origin`). "Edytuj" appears
only when the session lists `rbac.manage` among the global permissions; that is a presentation hint, the
server decides (a forged PATCH by a viewer is 403, tested). The form has labelled fields, hints and errors
linked with `aria-describedby`, `aria-invalid`, an error summary that takes focus, early Polish checks for
what is plainly wrong (empty name, non-https address) and the server's 422 `field_errors` mapped to Polish
text for the rest (the server's English message is never displayed). A `reauth_required` answer opens a
native modal `<dialog>` (focus trapped, Escape cancels, focus returns to the Save button): the password goes
only into the JSON body of `POST /api/v1/auth/reauth`, the field is cleared after every attempt, and after
success the same change is repeated once. A second `reauth_required` after a successful confirmation is
reported, not looped. A 409 `settings_conflict` keeps the user's text on screen, says nothing was saved and
offers "Wczytaj aktualne wartości". In development mode (no database, no login) the page says that settings
need a signed-in user and sends no request for them.

### Status panel

Rows: process (`/healthz`), readiness (`/readyz`) and, while signed in, "Szczegóły huba" from
`GET /api/v1/status`: version and build, database state with schema version, local login configured, server
time. The row follows the same ok, stale (older than 60 s or a failed refresh), refused and unreachable rules
as the others; after a failed refresh the last facts are listed under "jest nieaktualny". Components that do
not exist (agents, SSH gateway, scheduler) are not listed, and the panel says so.

## States shown

| State | Where it comes from |
| --- | --- |
| Loading ("Sprawdzanie…") | first check not finished |
| OK ("Działa" / "Gotowy", with schema version and check time) | 200 and a body matching the contract |
| Refused ("Niegotowy") | `/readyz` 503 envelope: `db_not_configured`, `db_unavailable`, `schema_outdated`, `schema_ahead`, unknown code; shows cause, next step, code and request id |
| Unavailable ("Brak odpowiedzi" / "Niedostępne") | network error, timeout (5 s), or a 200/5xx body that does not match the contract (the body is never displayed) |
| Stale ("Nieaktualne") | a success older than 60 s with no newer check; after a failed refresh the last success is mentioned only as outdated, never shown as current |
| Empty / not available | Serwery, Zadania and the not-yet-implemented parts of Ustawienia say "Niedostępne" and why; there are no buttons |
| Forbidden | rendered for a 403 on a read (settings); see "Routes and states" |

Against the e2e server (no database) `/readyz` really answers 503 `db_not_configured`, so that is what
the prototype shows there.

## Accessibility

Landmarks, skip link ("Przejdź do treści", moves focus to `main`), focus moved to `main` after client-side
navigation, `aria-current="page"` plus bold accent text and a bar (not colour alone), 2 px accent focus
ring, one polite `role="status"` sentence for the check outcome (not logs), `prefers-reduced-motion`
(global rule in `app.css`; the shell has no transitions anyway). Layouts are tested at 360, 768, 1280 and
1920 px; the existing 200% zoom test stays on the spike page. axe-core (WCAG 2.x A/AA and best-practice)
runs on all shell routes, on the error state with the terminal open, and at 360 px with the menu open.

Contrast of the DESIGN.md tokens (computed WCAG ratios): text on bg/panel/elevated 15.7/12.7/10.7;
muted 9.7/7.8/6.6; accent on bg/panel/elevated 8.1/6.6/5.5; on-accent on accent 8.1; success, warning,
danger on panel 8.0/8.1/7.0; control-border on bg/panel/elevated 4.7/3.8/3.2 (3:1 needed for controls);
line is decorative only (2.0 on bg).

### Terminal keyboard exit and focus

xterm consumes Tab, so Tab cannot leave the terminal (WCAG 2.1.2). Two exits move focus to the window
title bar: **Escape** (existing behaviour, kept and tested) and **Ctrl+]**, the telnet/SSH escape
character. When a PTY-backed SSH tab arrives (issue #26) Escape must be forwarded to the remote program;
Ctrl+] is then the only exit and the Escape path is to be removed in that change. Opening the terminal from
the capsule focuses its input; Close returns focus to the "Terminal" action; the action restores a
minimized window. The window opens at the right (and below the capsule on narrower screens) so it does
not cover the navigation. Below 768 px it uses the whole area.

## Deviations from DESIGN.md

- Nav labels and shell text are Polish as in DESIGN.md; `document.documentElement.lang` is set to `pl`
  while the shell is mounted and the terminal host is `lang="en"` because the window chrome and skr output
  are English (the window labels are asserted by existing tests). Localisation is not done.
- Topbar has only the product name: "stan instancji w ustawieniach" is honoured (details live in Ustawienia,
  the same panel is on Pulpit as the only real content); notifications and account do not exist yet and are
  absent, not faked. Harmonogramy is absent until it exists.
- The capsule is sticky at 1200 px and above (floating, not full height). Colour tokens are the DESIGN.md
  proposals, unchanged.
- The e2e `server.spec.ts` root test mocks `/readyz` as ready, because a real 503 is logged by the browser
  as a console error.

## Known limitations (to track in #26)

1. The terminal is still the spike: local echo only, no modes, parser, Tab for real commands or API. The
   in-terminal banner is English inside the `lang="en"` terminal host; the accessible name of the terminal
   group is Polish and carried by a hidden `lang="pl"` element (NEXT-009), so the mixed language is scoped.
2. No maximize/restore, and window position and size are not persisted across a page reload.
3. Escape/Ctrl+] decision for the SSH PTY (above) must be finalised with the SSH gateway.
4. No component tests: Vitest runs in the `node` environment and covers state logic only (`status.ts`,
   `nav.ts`, `system.ts`, `errors.ts`). Component behaviour is covered by Playwright. A DOM environment
   would need a new dev dependency (jsdom or happy-dom) and was not justified.
5. A real 503 from `/readyz` shows up as a browser console error (resource load), so "no console errors"
   cannot hold while the hub is genuinely not ready. Tests mock a ready hub for that assertion.
6. Status polling stops while the tab is hidden and resumes on visibility; a hidden tab can therefore
   show a stale row until it is focused again.
7. The shell does not yet link or reach the technical spike or the YAML editor; the CodeMirror editor
   has no home in the shell until Task v1 work (NEXT-014).
8. Contrast was computed for tokens and checked by axe on rendered pages; manual review in a real
   browser at 200% zoom for the shell routes, a screen reader pass and Firefox/WebKit are not done.
9. Bundle size was not split or measured (issue #26, gate for NEXT-011); the xterm/CodeMirror chunks are
   still loaded with the shell layout.
