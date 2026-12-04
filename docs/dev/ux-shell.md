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
- Floating skr terminal: opened from the "Terminal" capsule action, hosted in the layout
  (`TerminalHost.svelte`) so routing never destroys the session. It is the production terminal of NEXT-011
  (interpreter, real read-only commands, history, completion, editor, maximize, persisted geometry); see
  `docs/dev/terminal.md`. xterm.js and CodeMirror are loaded when the window or the editor opens, not with
  the shell.

## Routes and states (NEXT-009)

| Route                                         | Content                                                                                                                             | Data source                                             | States implemented                                                                                                                                                   |
| --------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/` Pulpit                                    | needs-attention panel + status                                                                                                                  | `/healthz`, `/readyz`, `GET /api/v1/status`, hosts, agents, enrollments, runs (docs/dev/dashboard.md) | loading, ok, refused, unreachable, stale (see below)                                                                                                                 |
| `/servers` Serwery                            | host registry list (NEXT-013b, see "Host registry screens" below); without login or database: honest "Niedostępne" with no controls | `GET /api/v1/hosts`, `GET /api/v1/groups`               | loading, ok, stale, forbidden, refused, unreachable, empty (no hosts / no match), "Pokaż więcej" error                                                               |
| `/servers/[id]` Karta serwera                 | all fields, admin actions in dialogs; hidden host = missing host                                                                    | `GET /api/v1/hosts/{id}` and the write endpoints        | loading, ok, stale, forbidden, refused, unreachable, not found (404)                                                                                                 |
| `/tasks` Zadania                              | task catalogue (NEXT-014c, see "Task screens" below); without login or database: honest "Niedostępne" with no controls              | `GET /api/v1/tasks`, `GET /api/v1/task-drafts`          | loading, ok, stale, forbidden, refused, unreachable, empty (no tasks / no match), "Pokaż więcej" error                                                               |
| `/tasks/[slug]`, `/tasks/[slug]/versions/[n]` | one published version, read only                                                                                                    | `GET /api/v1/tasks/{slug}`, `.../versions/{n}`          | loading, ok, stale, forbidden, refused, unreachable, not found (404)                                                                                                 |
| `/tasks/drafts/new`, `/tasks/drafts/[id]`     | the editor                                                                                                                          | `/api/v1/task-drafts*`, `POST /api/v1/tasks/validate`   | loading, ok, forbidden, not found, checking, valid, issues, conflict (412), saving, publishing                                                                       |
| `/settings` Ustawienia                        | read view and (administrators) edit form of the instance settings, then the status panel                                            | `GET/PATCH /api/v1/settings`, status endpoints          | loading, ok, stale, forbidden, refused, unreachable, saving, field errors, conflict, re-confirmation dialog; unavailable in development mode (no login, no database) |
| any other path                                | 404 page inside the shell with a link to Pulpit, no current item in the navigation                                                  | none                                                    | not found                                                                                                                                                            |

There are no dead links: the test walks every route and asserts that every in-app link is one of the four
routes. Without a database neither Serwery nor Zadania fetches anything; they say so. The hub answers every non-asset, non-API path with the application shell
(HTTP 200), so the 404 page is rendered by the client router.

Generic page-load rules (`frontend/src/lib/api/resource.ts`, `resourceStore.svelte.ts`, tested in
`resource.test.ts`), used by every page that reads one resource:

| State       | Rule                                                                                                                                                                              |
| ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| loading     | no result yet                                                                                                                                                                     |
| ok          | a 2xx whose body matches the contract                                                                                                                                             |
| forbidden   | any 403 on a read. Data read earlier is dropped, not kept as stale: the caller may no longer be allowed to see it. The page says it is a server decision and shows the request id |
| refused     | the server answered with an error envelope (not 403): cause, next step, code, request id and a retry button                                                                       |
| unreachable | network error, timeout or a body that does not match the contract (the body is never shown)                                                                                       |
| stale       | a refresh failed after an earlier success: the old values stay, under a banner "Dane nieaktualne" with the time of the last good read; editing is hidden until a refresh succeeds |

The forbidden state of #54 is therefore now applicable (it needs the session of #25). The settings page
shows it for a signed-in user without any role (real, in `settings-auth.spec.ts`).

### SPA fallback and the asset namespace (#44, #26)

`internal/httpserver/path.go`: static assets exist only under `/_app/` and at an explicit list of root
files (`favicon.ico`, `favicon.svg`, `favicon.png`, `robots.txt`, `manifest.webmanifest`). A missing file
in that namespace is a JSON 404, so a failed script or stylesheet request never gets HTML. Every other
path is an application route and receives `index.html`, whatever its last segment looks like:
`/servers/web.css`, `/tasks/linux.facts.json` and `/hosts/a.map` are identifiers, not files (since NEXT-013b the first one is the host-card route with the id `web.css`, so `routes.spec.ts` uses `/tasks/web.css` for the not-found page). The check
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

| State                                                        | Where it comes from                                                                                                                                         |
| ------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Loading ("Sprawdzanie…")                                     | first check not finished                                                                                                                                    |
| OK ("Działa" / "Gotowy", with schema version and check time) | 200 and a body matching the contract                                                                                                                        |
| Refused ("Niegotowy")                                        | `/readyz` 503 envelope: `db_not_configured`, `db_unavailable`, `schema_outdated`, `schema_ahead`, unknown code; shows cause, next step, code and request id |
| Unavailable ("Brak odpowiedzi" / "Niedostępne")              | network error, timeout (5 s), or a 200/5xx body that does not match the contract (the body is never displayed)                                              |
| Stale ("Nieaktualne")                                        | a success older than 60 s with no newer check; after a failed refresh the last success is mentioned only as outdated, never shown as current                |
| Empty / not available                                        | Zadania, Serwery without login/database and the not-yet-implemented parts of Ustawienia say "Niedostępne" and why; there are no buttons                     |
| Forbidden                                                    | rendered for a 403 on a read (settings); see "Routes and states"                                                                                            |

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

xterm consumes Tab, so Tab cannot leave the terminal (WCAG 2.1.2). **Ctrl+]** (the telnet/SSH escape
character) moves focus to the window title bar in every terminal tab and is never forwarded; **Escape**
does the same in the skr tab only and will be handed to the PTY in the SSH tab (#35, `escapeLeaves`).
Neither closes or minimizes the window. Opening the terminal from the capsule focuses its input; Close
returns focus to the "Terminal" action; the action restores a minimized window. The window opens at the
right (and below the capsule on narrower screens) unless a stored position exists. Below 768 px it uses
the whole area. Command results are announced in a polite live region as one summary sentence.

## Deviations from DESIGN.md

- Nav labels and shell text are Polish as in DESIGN.md; `document.documentElement.lang` is set to `pl`
  while the shell is mounted; the terminal window and its output are Polish too (`lang="pl"`, no English
  banner). Further localisation is not done.
- Topbar has only the product name: "stan instancji w ustawieniach" is honoured (details live in Ustawienia,
  the same panel is on Pulpit as the only real content); notifications and account do not exist yet and are
  absent, not faked. Harmonogramy is absent until it exists.
- The capsule is sticky at 1200 px and above (floating, not full height). Colour tokens are the DESIGN.md
  proposals, unchanged.
- The e2e `server.spec.ts` root test mocks `/readyz` as ready, because a real 503 is logged by the browser
  as a console error.

## Known limitations (to track in #26)

1. Terminal limits and what is not done (real browser zoom, screen reader, touch, Firefox/WebKit):
   `docs/dev/terminal.md`, "Not done / limits".
2. No component tests: Vitest runs in the `node` environment and covers state logic only. Component
   behaviour is covered by Playwright. A DOM environment would need a new dev dependency.
3. A real 503 from `/readyz` shows up as a browser console error (resource load), so "no console errors"
   cannot hold while the hub is genuinely not ready. Tests mock a ready hub for that assertion.
4. Status polling stops while the tab is hidden and resumes on visibility; a hidden tab can therefore
   show a stale row until it is focused again.
5. The CodeMirror editor has a home in the terminal (`edit`, scratch buffer) but no workspace API; Task v1
   editing arrives with NEXT-014.
6. Contrast was computed for tokens and checked by axe on rendered pages; a screen reader pass and
   Firefox/WebKit are not done.

## Host registry screens (NEXT-013b)

UI for the NEXT-013a API (docs/dev/auth.md, "Host registry"). The server scopes and authorises
everything; the GUI only renders what it returns and hides controls the session says are unavailable.

- **List `/servers`.** A semantic table (caption, column headers, alias as row header and link) of
  alias, environment (`lab`, `prod`; prod has an accent outline, not an alarm colour), state
  (`oczekuje na agenta`, `aktywny`, `wstrzymany`, `wycofany`), groups (only those the API returns) and
  tags. Below 40 rem the same markup is stacked into one block per host (360 px reflow), the header
  row stays for screen readers. Filters: alias prefix (debounced 300 ms, lower-cased, checked against
  `^[a-z0-9][a-z0-9.-]{0,62}$` before any request, the server stays the authority), state, environment,
  group (options from `GET /groups`), tag. Everything is in the URL query (`q`, `state`, `env`, `group`,
  `tag`, `retired=1`), so reload and Back keep it. Pages of 50 with a cursor ("Pokaż więcej"). The API
  has no "not retired" filter, so retired hosts are hidden client-side by default ("Pokaż wycofane"
  or the state filter `wycofany` shows them); when that hides a whole page and more pages exist, the
  next pages are fetched (at most 5) so an empty list is never shown while visible hosts exist. The
  count line says how many retired hosts were hidden on the loaded pages.
- **Card `/servers/[id]`.** Alias, description, environment, state with reason, groups, tags,
  dates. Revisions are not shown. The agent row is the honest placeholder "Agent: niezarejestrowany" with a hint that no agent is enrolled yet: there is
  no agent status to show. 404 (hidden or missing or malformed id) renders one
  not-found section that says nothing about which.
- **Actions** (buttons appear from the session permissions: `enrollment.manage` for add, edit, environment,
  suspend/resume/retire; `rbac.manage` for groups; a hint only, a 403 is shown as such). Every write
  goes through the shared reauth flow (a `reauth_required` answer opens the password dialog and the same
  call is repeated once). Edit sends `PATCH` with the `ETag` read with the card as `If-Match`; on 412
  the dialog says someone changed the host and offers "Odśwież dane serwera", which reloads the card
  and drops the edit, never overwriting. Environment change names the host and effect, prod to lab needs
  an acknowledgement checkbox. Suspend and retire take a reason from the closed vocabulary (Polish
  labels); retire is irreversible and needs the alias typed. Group dialog adds/removes membership one
  action at a time and shows the server's answer after each.
- **skr.** `hosts [filtr]` (alias prefix, first 50 non-retired rows, says when the list was cut or
  retired hosts were hidden) and `host <alias|UUID>` (card; an alias is resolved through the list
  endpoint, where an exact alias sorts first). Read only; sanitised output; Tab completes the names.
  `host-resources <alias|UUID>` (NEXT-030, docs/dev/resources.md) prints the last resource observation of the
  host with its freshness and both times; it only reads and starts no task.
- **Tests.** Vitest: `api/hosts.test.ts`, `hosts/model.test.ts`, `hosts/listStore.test.ts`,
  `skr/hosts.test.ts`. Playwright: `hosts-auth.spec.ts` (every browser's `-auth` project) and a 360 px
  check in `mobile.spec.ts`.
- **Not yet.** Agent status and last contact, group and profile management, host history, bulk
  selection and sorting (the API orders by lower-cased alias), host creation wizard with an invitation
  (enrollment).

## Task screens (NEXT-014c)

Frontend only, against the NEXT-014b API (docs/dev/tasks.md). Nothing here runs a task: there is no Run
control anywhere, a banner says so, and every row and the detail page show `niedostępne: adapter
nieodebrany` in words (dashed badge, not colour alone) while `availability.runnable` is false.

- **Catalog (`/tasks`).** Table of the latest published version: name, id, source (wbudowane/własne),
  version, risk (class letter + Polish name + explanation in a title and for screen readers; a legend
  explains D0/D1/Z1/Z2) and availability. Filters (text, source, risk, "Pokaż wycofane") live in the URL
  and are applied by the server; the text field follows the URL with the same `followUrl` rule as the host
  filters. Cursor paging ("Pokaż więcej") with an error that keeps the loaded part. With `task.write`
  (a hint only) a second view `?widok=szkice` lists the caller's own drafts and "Nowe zadanie" appears. The
  drafts list is a view of `/tasks`, not `/tasks/drafts`, because `drafts` is a valid task slug.
- **Detail.** Versions list, summary, steps table (id, `action@version`, `when` summary read from the
  canonical model), inputs, capabilities, the canonical JSON model with its digest, and the form preview.
  Availability is the API's per-version fact; the API does not report it per step. A path segment that is
  not a slug or version number is the shell's not-found page and sends no request. "Kopiuj jako własne"
  (dialog: new slug; the reserved prefixes `linux-`, `agent-`, `sakura-`, `builtin-` and `validate` are a
  client hint, the server answers authoritatively) creates a draft and opens the editor. "Wycofaj" (custom,
  `task.publish`) asks for the typed id and the password (shared reauth flow); it is final.
- **Editor.** CodeMirror 6, lazy (YAML or JSON, `@codemirror/lang-json` added, MIT; one chunk,
  not in the first load). The text is validated by the server after 600 ms of silence: at most one request in
  flight, a newer text aborts the running one and a late answer is dropped. Issues are mapped from the stable
  code to Polish (every code of docs/dev/tasks.md; an unknown code is shown as the code) and each is a
  button that moves the cursor to line and column; issue lines are also marked in the editor. Size shown
  against 64 KiB (an oversized text is not sent). Save = POST (new) / PUT with `If-Match` (existing); a draft only
  stores text that compiles, so an invalid save is a 422 with the issue list and writes nothing. A 412 opens a
  conflict dialog that offers reloading the server's version, never overwriting. Leaving with unsaved changes
  asks first. Format switch converts only a document the server just accepted (re-written from the canonical
  model: comments and key order are lost, said in the notice); otherwise the text is left alone and the page says so.
  Publish needs `task.publish` (hint), a saved and valid draft, a confirmation dialog and the password
  dialog; 201 opens the new version, 200 says "Ta wersja jest już opublikowana". Because the server recomputes the draft's
  validation (`version_conflict`, `version_not_greater`, `task_retired`), publish is off while those issues show.
- **Keyboard in the editor.** Tab is not bound to indentation, so it always leaves the editor (no
  trap); indent with Ctrl+] / Ctrl+[. Ctrl+S saves, Ctrl+Enter validates now. Issues are buttons, so
  Tab/Enter reaches the same cursor jump without a mouse.
- **Form preview.** Generated from the version's inputs: string, integer (digits, safe range), boolean
  (checkbox), string_list (one per line), enum as a select, defaults prefilled, required marked in words.
  Labelled "Podgląd formularza — uruchamianie zadań będzie dostępne po wdrożeniu planów"; there is no submit
  and no button in it. Binding real values is a later gate (plan), and a blocky visual builder is post-MVP.
- **skr.** `tasks [filtr]` and `task <id> [wersja]`, read only, sanitised, bounded to 50 rows.
- **Tests.** Vitest: `api/tasks.test.ts`, `tasks/{issues,form,model,validator,convert,listStore,messages}.test.ts`
  (the issue mapping is checked against the codes of docs/dev/tasks.md and of the Go sources),
  `skr/tasks.test.ts`. Playwright: `tasks-auth.spec.ts` (every browser's `-auth` project) and a 360 px
  check in `mobile.spec.ts`.
- **Not yet.** Plans, running, history, per-step availability, import from a file, diff between versions,
  the blocky builder. An operator who holds `task.write` without `task.publish` cannot be created yet (the
  roles do not allow it); the 403 on publish is covered with a stubbed answer.

## Plan and run screens (NEXT-018b2)

Frontend against the NEXT-015a/018a APIs and the event stream of docs/dev/runs.md. Code: `frontend/src/lib/runs`,
routes `/plans/[id]`, `/runs`, `/runs/[id]`, the "Zaplanuj" section of `/tasks/[slug]/versions/[n]`, nav entry
"Uruchomienia".

- **Plan form (task version page).** Shown only when the version is runnable and not retired. With `run.plan` in
  some scope (a hint from the session) the section "Zaplanuj" has the inputs of the version as a real form (the
  014c field rules, `toInputValues` types them; an empty optional field is left out so the server applies the
  default once), a host picker and a time to live (5 min to 24 h, default 15 min). Without `run.plan` the page says
  so (`plan-no-permission`) and offers nothing; the server refuses the call anyway (tested). The picker lists the
  hosts the caller can read (the API filters before paging); hosts that cannot be planned against stay in the list
  **disabled with the reason** (not `active`; simulator tasks only on `lab`), a host the caller cannot read is absent.
  `run.plan` per host is not known to the GUI: the server's 403 is worded (`plan_create`). A 422 `invalid_inputs`
  marks the fields named by the issue paths.
- **Plan review (`/plans/[id]`).** Frozen task version, bound inputs, digest, expiry with a ticking "zostało",
  targets (alias, environment, state at freezing, state now from `GET /plans/{id}/check`), the recheck panel with
  Polish reasons and "Sprawdź ponownie". "Uruchom" is disabled for a plan that is not `ready`, expired, or failing its
  recheck; it posts with `Idempotency-Key: ui-<plan id>` (a plan starts at most one run, so a retry replays the same
  run) and opens the run. "Anuluj plan" cancels the plan (not a run).
- **Runs (`/runs`).** The caller's runs, newest first; the state filter is `?stan=` and a server filter (`GET
  /runs?state=`), so a page is never empty while more exist; cursor "Pokaż więcej"; loading, empty (with and without a
  filter), error, forbidden and stale states as the other lists.
- **Run (`/runs/[id]`).** Per host a section with its state and reason, per step a table row (state, command status,
  reason). A queued run says it is queued and that nothing executed. Data path: GET, then the event stream with
  snapshot resync, reconnect with back-off (1 s doubling to 30 s, jitter) and, while the stream is down, polling of
  the API; the page says which of "na żywo", "ponawiam", "odświeżam z API", "stan końcowy potwierdzony" it is in
  (`data-link`). A terminal state is always confirmed by a fresh GET before the link is declared ended. The polite live
  region says only changes of the run state and finished hosts (changes that arrive together are said together), never
  every tick. Reasons come from `lib/runs/messages.ts`; a drift test reads the OpenAPI enums, the signer wire codes and the
  worker's reason strings and fails when one has no Polish wording. Cancel: "Anuluj uruchomienie" (a run that is queued or
  running and has no request yet) opens a confirmation whose safe choice is focused first and says that cancelling does not
  undo what already ran; it calls `POST /runs/{id}/cancel` (202 recorded, 200 nothing to record). A recorded request is
  shown as a request ("To prośba, nie koniec"), the run keeps its state until the worker and the agents settle it, and the
  button is gone. Reasons of delivery, results, timeouts and cancel (`result_timeout`, `command_expired_undelivered`,
  `host_run_<state>`, the agent's rejection codes ...) are worded from `lib/runs/messages.ts`; the drift test reads the
  constants of `internal/worker/decide.go`, `internal/gateway/server/resultcheck.go`, `internal/agent/core/types.go`,
  `internal/signing/errors.go` and `internal/signerwire/wire.go`.
- **Accessibility.** Real tables with captions and `scope`, labelled fieldsets, 44 px targets, reflow to stacked rows at
  360 px (tested on the phone project), focus moves to errors, axe in e2e.
