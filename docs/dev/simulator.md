# The simulator switch (issue #105)

Owner decision of 2026-12-02 (issue #105, comments of #30): **no simulator in a deployed homelab.** Until this change the only things between an
operator and a simulator run on a deployed hub were the host environment (`lab`) and the host state (`active`); an administrator could create a
`lab` host, activate it, and run `sakura.simulator.echo`. This is a hard switch, **off by default**, that no host setting can override.

Code: `internal/task/availability.go` (`SimulatorMode`, `AvailabilityFor`), `internal/plans/plans.go` (`CheckTarget`, `CheckCapabilities`,
`Evaluate`), `internal/store/{plans,runs}.go`, `internal/worker/sqlstore`, `internal/gateway/sqlstore/commands.go`, `internal/signer`,
`internal/agent/{config,action}`, migration `00026_simulator_disabled_reject.sql`.

## The switch

| Component | Setting | Default |
|---|---|---|
| hub `sakuraops-server` | `-simulator off\|lab` | **off** |
| `sakuraops-worker run` | `-simulator off\|lab` | **off** |
| `sakuraops-signer serve` | `-simulator off\|lab` | **off** |
| `sakuraops-gateway serve` | `-simulator off\|lab` | **off** |
| `sakuraops-agent` | `agent.json` `"simulator": true` | **false** |

Any other value of a flag stops the process at start (`-simulator on`, `-simulator ""`, `-simulator LAB`): there is no silent default. In code the
zero value of every setting is OFF (`task.SimulatorMode("")`, `plans.HostFacts.Simulator == false`, `NewPlan.Simulator`, `NewRun.Simulator`), so a
caller that forgets it fails closed. `task.Availability` (the function with no mode) is the OFF rule.

### Why a flag on each process (and not a decision stored on the plan or the run)

The worker, the signer and the gateway are separate processes with their own database roles. Two designs were possible:

1. **A decision persisted on the plan or the run** (the hub says "this run may use the simulator"). Rejected: it changes the plan document (its digest
   and canonical bytes are a signed contract), it needs a new column and a grant for three roles, and, decisively, a persisted "yes" outlives the
   operator's decision: switching the hub off would not stop a run that was created earlier.
2. **A flag on each process, default off** (chosen). Each stage decides from its own configuration, at the moment it acts. Turning the simulator off
   on a process takes effect for every plan and run, whenever they were created. The cost is that the five settings must agree; a disagreement
   always fails closed (the process that has it off refuses, with `simulator_disabled`, and the refusal is visible in the run), never open. A worker
   or gateway whose flag is missing is OFF, so a forgotten flag cannot enable anything.

The dev, CI, e2e and lab environments opt in explicitly (below); the systemd examples and the lab Compose (#112, a follow-up) say `off` explicitly.

## What OFF does, stage by stage

The stable code is `simulator_disabled` everywhere. It is checked **before** the host rules (environment, state, profile) and **before** the
capability rule, and it ignores what the agent reported. With the switch off, the capability exemption of #102/#110 (a simulator action on a `lab`
host is excused from `capability_unknown`) does not exist.

| Stage | Refusal |
|---|---|
| plan creation (`POST /plans`) | **423** `simulator_disabled` (own body `SimulatorDisabledError`, `action`), nothing stored, audited `plan.create` failure |
| run start (`POST /plans/{id}/runs`) | **423** `simulator_disabled`, also for a plan made while the switch was on (the plan is rechecked); nothing created, audited `run.create` failure with the code |
| plan check (`GET /plans/{id}/check`) | `ok: false`, `reasons` has `action_unavailable` and `blocked_by: simulator_disabled` |
| worker, before each command is signed | host run and step `blocked` with reason `simulator_disabled`; the signer is not called; later steps `cancelled` |
| signer | refuses: the plan recheck inside the signer reports `simulator_disabled` (`plan_stale`); a direct request for a simulator step is refused the same way |
| gateway, before a command is offered | a `ready` command ends `rejected` with reason `simulator_disabled` (never sent; migration 00026 allows exactly this transition reason); an already `offered` command is left alone and not offered again; the step fails with the reason |
| agent | the adapter is not registered (below) |
| catalog, host effective config | the task is listed `runnable: false`, `reason: adapter_not_accepted`, `blocked_by: simulator_disabled` |

The worker has two independent refusals (the plan recheck with its availability rule, and the capability rule of the store), so each is tested alone.

## Contract (additive only)

* `TaskAvailability.blocked_by`, `EffectiveTask.blocked_by` and `PlanCheck.blocked_by`: new optional property, enum `[simulator_disabled]`.
  The existing enums (`reason`, `PlanReason`) are **not** widened: `oasdiff` flags an enum value added to a response (it fails `make openapi-breaking`
  on warnings). The `reason` of a simulator-off task is still `adapter_not_accepted`; the plan check still says `action_unavailable`.
* New response **423** on `createPlan` and `createRun` with a new schema `SimulatorDisabledError` (`code`, `message`, `request_id`, optional
  `host_id`, `action`), the typed form #102 used for 424 so the 422 vocabulary stays as it was.
* Generated code (`make contracts`) and the drift check are updated.

## UI

Where a user would otherwise see a simulator task (catalog list and version, definition view, the `skr` task commands, the host's effective tasks)
the task is shown as **"niedostępne: symulator wyłączony na serwerze"** with an explanation, in words and never by colour alone, and there is no run
control (the existing `runnable: false` rule). The plan and run forms show a real message for 423 `simulator_disabled`; a blocked run shows the
reason. The server enforces everything; the UI only explains.

## Agent

* `agent.json` `simulator` (bool, **default false**). When false the adapter `sakura.simulator.echo@1` is **not registered**
  (`action.DefaultWith(Options{Simulator: false})`, also `action.Default()`): a correctly signed simulator command is rejected `action_unsupported`,
  and the Hello does not report it (`Capabilities()` is the allow-list intersected with the registry).
* An `allow` entry that names `sakura.simulator.*` while `simulator` is not true **stops the start** with a configuration error (it would otherwise be
  a silent no-op); `check` and `run` both refuse.
* **The default allow-list is now empty.** Absent `allow` used to mean "only `sakura.simulator.echo@1`". It now means **nothing is allowed**, the D0
  actions included: real adapters stay opt-in through the local `allow` list. The installer's skeleton (`deployment/package/agent/agent.json`) and
  the lab agent configs list their actions explicitly. `check` prints `simulator: true|false`.

## Opting in (dev, CI, e2e, lab)

| Environment | Opt-in |
|---|---|
| `deployment/compose/compose.dev.yaml` hub | `-simulator lab` (development only) |
| `scripts/lab.sh` (signer, gateway, worker, hub) | `-simulator lab`; the lab agents get `"simulator": true` in `agent.json` (`labkit.WriteAgentConfig`) |
| `test/lab/labkit` simulated agents | `action.DefaultWith(Options{Simulator: true})` |
| `test/integration` | the harness builds services with `Simulator: lab` and starts processes with `-simulator lab` (`simulator_helpers_test.go`); `authOpts.simOff` and a bare `NewCommands`/`wsql.New` test the default |
| Playwright (`frontend/e2e/support/auth-server.mjs`) | the test hub is started with `-simulator lab` |
| systemd examples (worker, gateway) | `-simulator off`, written out |

The lab Compose of #112 (central LAB deployment) states `-simulator off` explicitly on the hub, worker, signer and gateway (done in this change). The
`internal/labdeploy` policy test requires exactly that pair once per service (not `lab`, not the `=` form), `scripts/lab-compose-check.sh` asserts it on
the running containers, and the CI probe requires 423 `simulator_disabled`.

## Upgrade

Migration `00026` replaces `commands_guard` with the 00025 text plus one reason (`simulator_disabled`) in the `ready -> rejected` transition. Forward
only; recovery is restore from backup (docs/dev/database.md). A deployment that relied on the simulator (a lab) must add the flags above before
upgrading, or its simulator tasks stop at the first stage that has the default.

## Tests

Positive and negative, each with the real default: `internal/task/simulator_test.go`, `internal/plans/simulator_off_test.go`,
`internal/agent/{config,core,action}`, `cmd/sakuraops-agent/simulator_test.go`, `test/integration/simulator_off_test.go` (hub plan, run start of a plan
made while on, plan check, catalog, D0 untouched; worker in both layers; gateway; signer), frontend `model`, `tasks`, `messages`, `refusal` tests.
