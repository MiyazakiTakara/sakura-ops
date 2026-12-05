# GUI / skr parity (NEXT-035)

Status: MVP. skr is a controlled interpreter, not a shell: every command below is a compiled-in definition that maps to one
existing REST call, so the server applies the same RBAC, reauth, audit and idempotency as for the GUI button. No command adds a
privilege. Sensitive commands ask for a typed confirmation; a server `reauth_required` is explained and nothing is changed (the
terminal never takes a password). No command prints a token other than the one-time enrolment token that `enrollment create` shows
once, by design (NEXT-023).

Code: `frontend/src/lib/skr/` (`commands.ts`, `runCommands.ts`, `enrollCommands.ts`, `resourceCommands.ts`,
`lifecycleCommands.ts`). Tests: the `*.test.ts` next to them and `frontend/e2e/skr-parity-auth.spec.ts`.

## Servers

| GUI action                          | skr                                  | Status                             |
| ----------------------------------- | ------------------------------------ | ---------------------------------- |
| List / filter                       | `hosts [filtr]`                      | done (NEXT-010)                    |
| Show card                           | `host <alias\|uuid>`                 | done                               |
| Resources card                      | `host-resources <alias\|uuid>`       | done (NEXT-030)                    |
| Add server (wizard)                 | `enrollment add-host <alias>`        | done (NEXT-029)                    |
| Invite / one-time command           | `enrollment create`, `... command`   | done (NEXT-023)                    |
| Approve key (fingerprint)           | `enrollment approve <id> <odcisk>`   | done                               |
| Revoke invite / release host        | `enrollment revoke`, `... release`   | done                               |
| De-enrol agent                      | `agent revoke <agent>`               | done                               |
| Certificate revoke                  | `agent cert-revoke <agent> <serial>` | done                               |
| Suspend                             | `host-suspend <alias> --reason`      | NEW (NEXT-035)                     |
| Resume                              | `host-resume <alias>`                | NEW (NEXT-035)                     |
| Retire (terminal)                   | `host-retire <alias> --reason`       | NEW (NEXT-035)                     |
| Edit description/tags, env, groups  | -                                    | backlog (GUI only; needs ETag)     |
| Profile assign                      | -                                    | no GUI yet either; backlog         |
| Clear agent freeze                  | -                                    | backlog                            |

## Tasks and catalog

| GUI action                    | skr                          | Status                      |
| ----------------------------- | ---------------------------- | --------------------------- |
| Catalog list / filter         | `tasks [filtr]`              | done                        |
| Task, version details         | `task <id> [wersja]`         | done                        |
| Draft view / editor           | `edit`, `draft show`         | done (local editor buffer)  |
| Copy version, retire task     | -                            | backlog                     |
| Batch catalog / wizard        | -                            | after #034                  |

## Plans and runs

| GUI action                    | skr                                   | Status                      |
| ----------------------------- | ------------------------------------- | --------------------------- |
| Create plan                   | `plan <zadanie> --host ... --input`   | done                        |
| List / show plans             | `plans`                               | done (show: GUI plan page)  |
| Cancel plan                   | `plan-cancel <plan>`                  | NEW (NEXT-035)              |
| Start run                     | `run <plan>` (confirm, idempotent)    | done                        |
| List runs                     | `runs [stan]`                         | done                        |
| Show run and results          | `run-status <id>`                     | done                        |
| Live events                   | `run-watch <id>`                      | done                        |
| Cancel run                    | `run-cancel <id>`                     | done                        |
| Plan check (dry run)          | -                                     | backlog                     |
| Retry reads, sanitized export | -                                     | after #034 (not duplicated) |

## Text CLI

There is no Go CLI skeleton in `cmd/` (the binaries are server, worker, agent, enroll, gateway, signer, issuer, migrate and
release tooling). Following the issue, the optional Linux CLI (`--json`, help, scoped read-only token for servers, tasks and runs)
is NOT built here. Backlog: a thin `sakuraops` client over the existing bearer-token API (the list and show reads of hosts, tasks and runs accept
a bearer token, to be verified per operation), with `--json` and a read-only scope, as a separate NEXT item; it must never exceed what the token's scope allows.

## Other backlog (polish)

- Typed completion of host aliases for the new commands (today: command and option names).
- `host-group add|remove`, `host-env`, `host-edit` once a concurrency-safe ETag flow exists in skr.
- Consistent Polish/English naming of the older commands.
