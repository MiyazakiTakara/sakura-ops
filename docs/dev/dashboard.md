# Pulpit: "Wymaga uwagi" (NEXT-033)

What the dashboard shows and where every line comes from. Nothing is decorative: an item exists only when a response of the hub for the signed-in
account says so, and a source that could not be read is reported as such instead of being treated as "all well".

## Sources (existing, server-authorised endpoints; no new API)

| Source | Endpoint | Needs | Items |
|---|---|---|---|
| Hosts | `GET /api/v1/hosts` (up to 200, retired excluded) | `host.read` | `suspended`, `awaiting_agent` (pending host without an open invite) |
| Agents | `GET /api/v1/hosts/{id}/agent` for active hosts (first 60, 5 at a time) | `host.read` on the host | `frozen`, `offline` (last heartbeat or "never connected"), `cert_expired`, `cert_expiring`, `no_certificate`, `no_identity`, `agent_rejected` |
| Invites | `GET /api/v1/enrollments` | `enrollment.manage` (global) | `enrollment_waiting` (fingerprint to approve), `enrollment_approved` (waiting for the first connection) |
| Runs | `GET /api/v1/runs` (the caller's own) | `host.read` | `run_failed` (failed or partial in the last 24 h) |

The server filters every answer by the caller's scopes; the page only hides a link whose target needs a permission the session says is missing
(`needs`), and a 403 from the server is shown as forbidden, never as stale data. The invites are not requested at all without the permission hint.

Certificates: validity is 7 days and renewal opens at half of it (docs/dev/cert-lifecycle.md). `cert_expiring` therefore means "less than 25 % of the
certificate's own life is left", i.e. the renewal plainly did not happen; below 10 % the item is critical.

## States

Every source has its own state (loading, ok, stale, forbidden, refused, unreachable). The host list decides the panel: without it the panel shows
loading, forbidden or an error with a retry. Other sources degrade into a visible note ("Nie odczytano agentów...", "Zaproszenia nie są sprawdzane...").
A failed refresh keeps the last good data as **stale** with a banner. When more hosts exist than were read, or agents were left unread, the panel
says so. An empty panel states that it is not proof of health and lists what was checked ("Co jest sprawdzane").

## Dates

Each timestamp is a `<time>`: relative text ("5 min temu", "za 3 dni"), the absolute local time in `title` and the instant in `datetime`.

## Host list

`/servers?attention=<reason>` filters the list by a reason from the same reads (client side; the reasons come from the agent/invite sources above,
so the filter inherits their bounds and shows its own error state when they fail). State, environment, group, tag and alias filters are the
server's. Quick actions are links to the page that owns the action (card, wizard); no write is made from the dashboard.

## Not covered (stated in the UI)

- Resources (NEXT-036): the last stored observation of each active host (`GET /hosts/{id}/resources`, one read per host like the agents) gives two reasons: `disk_low` (fullest mount at 90% or more, urgent from 95%) and `resources_stale` (the hub says the reading is older than the host's TTL; its values are then not judged). A host with no observation, or whose read failed, produces no item (the panel counts the failed reads).
- Polling: the dashboard reloads every 60 s only while the tab is visible; returning to the tab reloads at once when the last load is older than that.
- Agent-reported action lists: the host list does not return them. A missing action shows up as the refusal reason of a run.
- An aggregate endpoint (one request, server-side scoping) would replace the per-host agent reads; not part of this change.

## Release identification

`GET /api/v1/status` (`hub.version`, `hub.commit`) is shown under "Stan instancji". Lab images carry `lab-<sha12>` and the full commit injected at
build time (docs/dev/lab-deploy.md, "Release identification in the binaries"); other builds report `dev`, with the VCS commit when the toolchain has one.
