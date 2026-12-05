# skr terminal (NEXT-011)

Status: the production floating terminal. Everything it shows comes from an existing API or is local
(help, clear, history, go, edit). It is a controlled interpreter, never Bash and never a controller
shell: there is no process, file, `eval`, pipe or network access besides the shared same-origin API
client (`AuthStore.fetch`: cookie, CSRF on unsafe methods, 401 handling). The contract is
`docs/09-terminal.md`; this page describes what the code does.

## Code map (`frontend/src/lib/skr/`)

| File | Role |
| --- | --- |
| `lex.ts` | Tokenizer. Strict grammar, limits, no expansion (see "Grammar"). |
| `registry.ts` | Typed command registry: name path, argument schema (`word`, `id` = UUID, enum), Polish help, completion source, permission hint, `needsSession`, `sensitive`. Parsing, argument validation, "did you mean" suggestions. |
| `commands.ts` | The command definitions (below). |
| `api.ts` | Typed read calls, runtime narrowing of every response, honest failure rendering (403, 401, 404, `password_change_required`, unreachable, aborted), table output. |
| `session.ts` | `SkrSession`: line to result (lex, parse, run), history policy, completion. DOM-free, unit tested. |
| `complete.ts` | Tab completion: command words, enum arguments, group ids read from the API. |
| `history.ts` | Per-user history, memory plus `sessionStorage`. |
| `lineEditor.ts`, `redraw.ts`, `text.ts` | Line editing over graphemes, repaint of a wrapped line by terminal cell, cell widths, control-sequence stripping. |
| `TerminalPane.svelte` | xterm.js binding, prompt, output, live region, resize handling, editor mode. |
| `ScratchEditor.svelte`, `YamlEditor.svelte` | CodeMirror editor, loaded on demand. |
| `FloatingWindow.svelte`, `TerminalHost.svelte`, `windowState.ts` | Window chrome, lazy mount, persisted geometry. |

## Grammar

```
line   = *SP [ word *( 1*SP word ) ] *SP          SP = space or tab; max 512 characters, 32 words, 256 per word
word   = 1*( bare / 'single' / "double" / escape )   segments concatenate: a"b c"d is the word "ab cd"
single = '...'     literal, no escapes
double = "..."     only \\ and \" are escapes
escape = \ followed by space, tab, ' " or \            outside quotes only
```

Rejected with a Polish error that never repeats the input: unterminated quote, any other backslash
sequence, an unquoted shell metacharacter (`; & | < > $ ` ( ) { } [ ] * ! # ~ ^`), any control, format
(bidi, zero width), surrogate or unassigned character anywhere, and the three limits. Options: only
`--help`, `-h` and `?` (help for the command); every other word starting with `-` is an error. There
are no variables, globbing, redirection, pipes, comments or sub-commands in quotes. Unknown command:
"Nieznane polecenie." plus up to three suggestions; the typed text is not echoed (a password typed by
mistake is not repeated on screen, in the live region or in history).

## Commands

| Command | Backed by | Notes |
| --- | --- | --- |
| `help [command [sub]]`, `? [command]`, `<command> --help` | registry | Permission hint shown as "zwykle wymaga: ...". |
| `clear`, Ctrl+L | local | No request. |
| `history`, `history clear` | local | Numbered list; `clear` empties memory and `sessionStorage`. |
| `whoami` | `GET /api/v1/auth/session` | User, global and group permissions, role grants, pending password change. The CSRF token is never printed. |
| `status` (alias `show status`) | `GET /readyz`, `GET /api/v1/status` | Readiness always; hub details only with a session. |
| `settings show` (`show settings`) | `GET /api/v1/settings` | Read only; editing stays in the GUI (needs re-authentication). |
| `groups list` (`show groups`), `groups show <id>` | `GET /api/v1/groups`, `/groups/{id}` | First 200; says so when there is a next page. Tab completes ids. |
| `users list` | `GET /api/v1/users` | The server answers 403 for non-administrators; shown as "odmowa dostępu (403) ... decyzja serwera". |
| `tokens list` (`show tokens`) | `GET /api/v1/tokens` | Own tokens: name, state, expiry, last use, permissions. Token values are not in the API list. |
| `go pulpit|serwery|zadania|ustawienia` | SPA navigation | Keyboard focus returns to the terminal afterwards. |
| `logout` | `POST /api/v1/auth/logout` | In-terminal confirmation (`tak`/`nie`), then the session ends and history is cleared. |
| `edit`, `draft show` | local | CodeMirror editor on a scratch buffer of this tab (memory only). |

Mutations from skr beyond `logout` are listed in [`skr-parity.md`](skr-parity.md) (enrolment, host suspend/resume/retire, plan and run cancel, run start), each confirmed and each decided by the server. Creating users, groups or tokens, changing settings,
passwords and grants need a fresh password confirmation (re-authentication) and secrets; they are not
offered in the terminal until a terminal-safe secret prompt exists (a command line is never a place for
a password). `403 password_change_required` is rendered as "change the password first" with a pointer
to Konto. Without a session (hub in development mode, or signed out) API commands print "wymaga
zalogowania" and send nothing; `help`, `clear`, `history`, `go`, `edit` still work.

## Output safety

Every line that reaches xterm goes through `sanitizeLine` (one place: `emit` in `TerminalPane.svelte`):
OSC, DCS/SOS/PM/APC, CSI, other ESC sequences and C1 sequences are removed whole, then any remaining
control, format, line/paragraph separator, surrogate, private-use or unassigned code point; tabs become
a space; length is capped. Colours are added afterwards from constants (DESIGN.md tokens). Responses
that do not match the OpenAPI contract are "unreachable" and never printed. Pasted text bypasses the
key path: control sequences are stripped and line breaks become spaces, so a paste can neither submit
nor complete. A chunk of several characters from xterm (IME) cannot submit or complete either.
Unit tests: `text.test.ts`, `lineEditor.test.ts`, `session.test.ts`; e2e: `terminal.spec.ts`,
`skr.spec.ts` (server text with ESC sequences, paste).

## Type-ahead while a command runs

A command stays "busy" until its result arrives (for `go`, until the SvelteKit route has loaded).
Keys typed in that time are not dropped: `typeahead.ts` keeps them in a bounded buffer and
`TerminalPane.svelte` replays them in order when the prompt returns, as if typed then (echo only at
replay, never over running output). An Enter starts the next command and pauses the replay until it
finishes.

- Queued: printable text (also IME chunks), pasted text (control sequences stripped, line breaks become
  spaces) and Enter. Limits: 1024 characters, 8 Enter presses. The excess is dropped and one muted line
  says so: "Pominięto znaki wpisane podczas wykonywania polecenia."
- Ctrl+C interrupts the command and discards the queue (no notice: the user asked for it).
- Ignored, never queued: Tab, Ctrl+L, Ctrl+R, Backspace, arrows and every other control key or escape
  sequence. Ctrl+R and history navigation therefore need the prompt first.
- Confirmation prompts: when one opens (`logout`), the queue is discarded and the same notice is
  printed before the question. Text typed before a question existed can never answer it; the answer
  has to be typed after the prompt is visible.
- Unit tests: `typeahead.test.ts`; e2e: `terminal.spec.ts` (slow `go` with a held route chunk, Ctrl+C),
  `skr.spec.ts` (queued `tak` does not confirm `logout`).

## History

In memory per user; mirrored to `sessionStorage` (cleared when the tab closes, never `localStorage`)
under a key containing the user name. Only lines that resolved to a known command are recorded:
unknown commands and syntax errors are not, so a mistyped secret never reaches Up/Down, Ctrl+R or the
storage. Commands marked `sensitive` in the registry are never recorded (none exist yet). In
development mode (no user) history is memory only. Logout clears it. Max 100 lines of 512 characters.
Ctrl+R: incremental reverse search (`(szukaj: q)`), Ctrl+R again for older, Enter accepts the line
without running it, Ctrl+G or Ctrl+C cancels.

## Completion

Tab completes command words, subcommands, enumerated arguments and group ids (read from the API, cached
30 s, only when a group id is being completed). Commands whose permission hint the signed-in user lacks
(`users list` for a viewer) are not offered, `help` still lists them with the hint. The hint is
presentation only: the server decides every request.

## Window

- Minimize/restore ("Minimalizuj"/"Rozwiń"), maximize/restore ("Maksymalizuj"/"Przywróć rozmiar", not
  offered below 768 px where the window is already full screen), close, drag by the title bar and
  resize by the corner handle, both also with arrow keys.
- State kept per user in `localStorage` key `sakuraops.skr.window.v1:<user>`: x, y, width, height,
  open, minimized, maximized (nothing else; terminal content is never stored). Read back values are
  validated and clamped to the viewport; corrupt values fall back to the default place. A window left
  open comes back after a reload without taking focus. Terminal content does not survive a reload.
- Exit chord (decision for #26): **Ctrl+]** leaves the terminal for every terminal tab and is never
  forwarded. **Escape** also leaves it in the skr tab only (`escapeLeaves`); the later SSH tab (#35)
  sets it to false so Escape reaches the PTY, and Ctrl+] stays. Neither closes the window.
- Accessibility: window `lang="pl"`, Polish names for every control, the terminal group has an
  accessible description with the keys, the input textarea is named "Wiersz poleceń skr". Command
  results are announced through a polite `role="status"` region as one short summary sentence (never
  raw output or escape codes). xterm's own screen-reader mode is off on purpose (it would announce
  every keystroke).

## Editor mode

`edit` loads CodeMirror (once) and replaces the terminal view by an editor on a scratch buffer with
"Zapisz (Ctrl+S)", "Zamknij edytor" and a discard confirmation when there are unsaved changes. The
buffer lives in memory of this tab only, is not sent to the server and is not stored: there is no
workspace API yet (docs/09-terminal.md describes files and Git for later). `draft show` prints it.

## Wide and combining characters

Editing works on grapheme clusters (Backspace, Delete and the arrows move over a base letter with its
marks or an emoji sequence as one unit). Widths follow the Unicode 11 table the terminal uses
(`@xterm/addon-unicode11` is loaded and activated; MIT, new dependency `0.9.0`). `layoutLine` reproduces
the terminal's auto-wrap, including a double-width character that does not fit in the last column and
moves to the next row. After a width change xterm reflows the wrapped input line itself; the pane
rebuilds its redraw state from the real buffer (`reflowedState`) and repaints. e2e checks the cell the
real xterm cursor is on (CJK, emoji, combining mark, wrap at the edge) and a resize while editing.
Known limit: the width table is a copy of the Unicode 11 rules, not a call into xterm; a glyph outside
it would shift the cursor by a cell until the next redraw.

## Bundle

`node frontend/scripts/bundle-report.mjs` after `npm run build` (reads the Vite manifest, gzip level 9).

| | Before (base `e39c29b`) | After |
| --- | --- | --- |
| Application routes, first load (all route nodes together, spike page excluded) | 571 161 B raw / 172 102 B gzip, **contains xterm.js** | 233 121 B raw / 88 800 B gzip, no xterm, no CodeMirror |
| Heaviest single route node (Pulpit/Settings graph) | 480 984 B raw / 138 010 B gzip (node 2, with xterm) | 142 909 B raw / 54 703 B gzip (node 2) |
| Terminal pane (xterm.js, addons, line editor, commands), loaded when the window opens | 0 (was in the first load) | 397 120 B raw / 104 193 B gzip |
| Editor (CodeMirror 6 with basicSetup), loaded by `edit` | 0 | 429 271 B raw / 138 153 B gzip |
| `/spike/terminal` route node | 836 927 B raw / 248 770 B gzip | 499 516 B raw / 165 809 B gzip (CodeMirror static, terminal lazy) |

The spike-era figure in `spike-results.md` (767 KB raw / 222 KB gzip) was a different build. e2e
(`terminal.spec.ts`, "bundle split") asserts on the real hub that the first load fetches no script
containing xterm or CodeMirror, opening the window fetches xterm only, and `edit` fetches CodeMirror.
If the chunk cannot be loaded the window shows an error with a retry button.

## Not done / limits

- Real browser zoom: **NOT RUN**. Ctrl+Plus cannot be driven in headless Chromium, and launching it with
  `--force-device-scale-factor=2` only raised `devicePixelRatio` while `innerWidth` stayed 1280 (tried).
  The viewport/density emulation (640x360 CSS px at 2x) is kept for the production window in
  `terminal.spec.ts` and for the spike in `layout.spec.ts`; it is not WCAG conformance.
- Screen reader pass (NVDA/Orca/VoiceOver), touch input and on-screen keyboard, Firefox and WebKit
  (NEXT-012). Only the live-region content and accessible names are asserted.
- No `config` modes, no `show jobs/tasks/servers`, no task commands: the APIs do not exist.
- The terminal session (output, in-progress line) is not kept across reloads; closing the window ends
  the session (history is kept in `sessionStorage`).
