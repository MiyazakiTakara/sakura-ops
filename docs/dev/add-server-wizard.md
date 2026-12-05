# The "Dodaj serwer" wizard (NEXT-026)

Code: `frontend/src/lib/enroll/` (`model.ts` the stages and the command builder, `messages.ts` the texts, `wizardStore.svelte.ts` the state and polling,
`Wizard.svelte`, `ReleaseGuide.svelte`, `CommandBlock.svelte`), `frontend/src/lib/api/enrollments.ts`, the route `frontend/src/routes/(app)/servers/add/`,
the host form `frontend/src/lib/hosts/AddHostForm.svelte` (it replaces the old dialog), `frontend/src/lib/skr/enrollCommands.ts`,
`internal/enrollinfo` and `GET /api/v1/enrollment-config`. Tests: `model.test.ts`, `messages.test.ts`, `wizardStore.test.ts`, `enrollments.test.ts`,
`enrollCommands.test.ts` (Vitest), `e2e/enroll-wizard-auth.spec.ts` (Playwright, all `-auth` projects), `internal/enrollinfo` and
`test/integration/enroll_config_test.go` (Go). Contract: docs/05-enrollment.md, [enrollment.md](enrollment.md), [enroll-script.md](enroll-script.md).

## What it is

A guided path from "no server" to "active server with an online agent", built only on the enrollment API that already existed (NEXT-023) plus one
read-only endpoint. It adds no authority: the hub authorises every call, the wizard only shows the result. It installs nothing, runs nothing on a host
and starts no task; the operator runs the installer on the host (docs/dev/enroll-script.md).

| Stage | The hub says | What the operator does |
| --- | --- | --- |
| 1 Serwer | there is no `?host=` in the address | alias, description, environment (lab or prod), tags: `POST /api/v1/hosts` |
| 2 Zaproszenie | the host is `pending`, no open invite (or the last one ended: expired, rejected, revoked) | picks 5 min to 1 h, `POST /api/v1/enrollments` (password confirmation). The token is on screen **once**, with Copy and the expiry. |
| 3 Polecenie | newest invite `issued` | runs `--check`, then the install command on the host. The page waits for the claim. |
| 4 Zatwierdzenie | newest invite `claimed` or `pending_verification` | reads the key fingerprint from the **host console** and types it; `POST .../approve`. Source address, claim time, attempt deadline and the mismatch counter (`n z 3`) are shown. |
| 5 Aktywacja | `approved` (waiting for the agent), then the host `active` | nothing; the page shows `online`, `offline` or `frozen` from the gateway's own record and the facts card |

### Resumable from server state

The address is `/servers/add?host=<id>` once the host exists (`replaceState`, not a navigation, so focus stays in the step). A reload, a pasted link or the
"Kontynuuj dodawanie (kreator)" link on the card of a `pending` host starts from `GET /hosts/{id}`, `GET /enrollments?host_id=` (newest first) and, from
`approved` on, `GET /hosts/{id}/agent`; `deriveView` in `model.ts` is a pure function of those three answers. **Nothing is read from local or session
storage.** The one thing the hub cannot give back is the invite token (it stores a hash), so after a reload an open invite resumes at stage 3 with an explicit
"the token was shown only once" note and a button that revokes it so a new one can be issued. The token is held only in the wizard store, until the operator
presses "Mam token, pokaż polecenie", and is never written to the address, storage or the page after that (the e2e test greps the page HTML). It is also dropped when the invite is claimed, expired or revoked, and at its `expires_at` (see Accessibility, polling). The warning next to it
says that the copied token stays in the system clipboard and asks the operator to clear it after pasting; the page cannot read or reliably overwrite the clipboard.

### Concrete states

Waiting (invite or claim, with the deadline), expired before a claim (`Zaproszenie wygasło, zanim serwer go użył`), expired after a claim (30 minutes to
approve), rejected after three mismatches, revoked (with the reason), retired and suspended hosts (the invite is not possible, and why), a mismatch with the
counter read back from the hub (not counted in the browser), hub refusals (403 forbidden, 409 `invite_exists`, `identity_exists`, `invalid_state`, 422
`fingerprint_mismatch`, 409 `enrollment_rejected` / `enrollment_expired`) each with a sentence and the code next to it, a failed poll (the last data stays,
labelled stale, polling continues), a failing first read (error, not an empty wizard), a missing or hidden host (one wording for both), a missing
configuration (the command is **not shown**, with the list of what the hub lacks), and a forbidden account (no forms, no calls).

### The fingerprint

The hub never returns the claimed key's fingerprint before approval (docs/dev/enrollment.md, "The fingerprint and the independent channel"), so there is
nothing in the panel to copy. The field is empty, `autocomplete=off`, accepts what the agent prints (`SHA256:` and sixteen groups of four), and a value that
is not 64 hex digits is refused locally and **does not count as a mismatch**. After approval the hub returns the recorded fingerprint and stage 5 shows it as a
record. Deviation from the task text, on purpose: it asked to "show the fingerprint" at the claim stage; the contract and the threat model forbid that.

## The host command (generated from server data)

`GET /api/v1/enrollment-config` (needs `enrollment.manage` globally, session only, `Cache-Control: no-store`) returns public values from the file named by the
hub flag `-enrollment-info-file`: `controller_url`, `controller_ca_sha256`, `gateway_address`, `gateway_server_name`, `gateway_ca_sha256`, `trust_keys`
(`key_id` + `public_key`), `release_key_id`, `verifier_sha256`, `min_version`, plus `command_ready` and `missing`. **No secret belongs in the file** (no token,
key, password or private path); `internal/enrollinfo` parses it strictly (unknown member, trailing data, a regular file only, 16 KiB), applies the installer's own
pattern to every value, recomputes each trust key id from its public key, and never echoes a value in an error. A missing file is not an error: every value is
absent and the wizard says so. The hub refuses to start with a bad file.

```json
{
  "controller_url": "https://enroll.example.test:9444",
  "controller_ca_sha256": "<64 hex>",
  "gateway_address": "gw.example.test:8443",
  "gateway_server_name": "gw.example.test",
  "gateway_ca_sha256": "<64 hex>",
  "trust_keys": [{ "key_id": "ed25519:<32 hex>", "public_key": "<64 hex>" }],
  "release_key_id": "rel-ed25519:<32 hex>",
  "verifier_sha256": "<64 hex>",
  "min_version": "0.2.0"
}
```

`buildCommands` (`model.ts`) makes two lines. Both start `sudo sh /root/sakuraops/sakuraops-enroll.sh` (an absolute, root-owned path: the script runs as root, so it sits in the same root-owned directory as the other inputs and the operator places it there by the independent channel); the first has `--check` and the release inputs; the second the install:
`--host-id`, one `--trust-key ID=HEX` per key, `--invite-id` (the enrollment id), the gateway options, the controller options. The token is **never** part of it
(the installer asks on the terminal; `--yes --token-file` is described next to the command for automation). Files on the host have fixed conventional paths under
`/root/sakuraops/` (release directory, `release.pub`, the verifier, the two CA files); the operator places them by a channel independent of the panel.
A value that is missing or fails its pattern makes that command **absent** (not half-filled), and the notes say what is missing. `--release-key-id` and
`--verifier-sha256` are included only when configured; otherwise a note says the installer will only print what it found. Values with shell meaning (IPv6
brackets) are single-quoted; a value with a quote never reaches a line.

## De-enrolled hosts

`GET /hosts/{id}/agent` lists identities with their `state` (`active` or `revoked`). The wizard uses the active identity (not simply the first one) and, when a host is `active`
but has no active identity (its agent was revoked), it goes back to stage 2 with a note, so the operator can issue a new invite instead of seeing a fictional "active".
A newer invite that is in flight is shown at its own stage.

## Verify-release instructions

A section of the page (always visible to an account that can manage enrollment): the release key id and the verifier SHA-256 from the same file, or an explicit
"Nie skonfigurowano klucza wydania" (the lab before the key ceremony) with no invented id; the read-only commands (`sha256sum` of the verifier and, only when a verifier pin is configured and `min_version` is present,
`sakuraops-release verify -dir ... -public-key ... -min-version ... -arch amd64`, as in docs/dev/release.md). Every value is checked against the installer's patterns before it is
shown or put in a command; a missing `min_version` leaves out the verify line (an instruction is shown outside the block, never a placeholder), and without a pin the page does
not tell the operator to run the unpinned verifier as root but to use the installer's `--check` (it runs the verifier as `nobody`) and to ask for the pin; what to compare with what; and the CA file
fingerprints. It says plainly that the panel's value is the hub's configuration, **not** the independent channel: compare it with the release owner's copy.

## skr parity

`enrollment add-host <alias> [--env lab|prod]` (stage 1), `enrollment create <host>` (2), `enrollment command <id>` (3: the same two lines, from the same code),
`enrollment show <id>` / `list` (waiting and state), `enrollment approve <id> <fingerprint>` (4), `enrollment release` (the verify-release section), `enrollment revoke <id>`.
The terminal cannot confirm a password; on `reauth_required` it says so and changes nothing (as before).

## Accessibility

One `h2` per stage, moved to by the operator's own steps (not by polls: a poll must not take the caret out of a field being typed in). A polite live region announces what the
hub moves without the operator (claim received with the source address, mismatch count, approval, expiry, agent connected). The stepper is an ordered list with
`aria-current="step"`. Commands and the token are read-only text fields (focusable, selectable, never interpreted as HTML; the `noRawHtml` guard is unchanged). The copy
button reports success or an honest failure. Reflow at 320 and 640 px is tested for horizontal overflow; axe runs on every stage on Chromium (and on every `-auth`
project). Polling: 2 s, 3, 5, 8, 13, then 15 s, back to 2 s after a change, paused while the tab is hidden. When nothing moves on its own (active and online, or an ended invite) the timer keeps ticking every 15 s but sends no request. While the invite token is on screen the invite IS polled and the clock that drives the countdown moves on every tick: a claim, expiry or revocation drops the token from memory and the screen at once, and a tick at or after the token's `expires_at` drops it even when the hub is unreachable. Every operator action (issue, approve, revoke) invalidates a poll that was already in flight, so a stale answer cannot overwrite what the action recorded. The timer is cleared when the page is left.
There is no SSE endpoint for enrollments; polling is what exists.

## Not done here

* No profile choice in stage 1: the hub pins the default profile (`linux-basic`) when the host is created and the wizard shows what it pinned (`profil linux-basic@1`). Only the builtin profile exists (docs/21-profiles.md), so there is nothing to choose; changing it later is `PUT /hosts/{id}/profile` (`policy.manage`, `If-Match`) and the panel has no profile client yet.
* No group selection (a separate `rbac.manage` action on the host card).
* No "first facts" without a `linux.facts` run: the card says there are none and the wizard starts no task.
* The lab Compose stack passes `-enrollment-info-file` since NEXT-029b: `scripts/lab-install.sh` writes `secrets/public/enrollment-info.json` and the hub mounts it read-only (docs/dev/lab-deploy.md "Enrollment information for the wizard"). When the hub has no usable values (no file, or a value that could not be derived) the command stage shows what is missing together with the host and invite ids (`--host-id`, `--invite-id`) for a command put together by hand.
* A real host through the wizard, a screen reader and a physical device are **NOT RUN** (docs/dev/manual-qa.md rows 11 and 12).
