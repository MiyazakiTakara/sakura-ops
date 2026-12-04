# CI (NEXT-005)

Every workflow in `.github/workflows/` runs on `pull_request` targeting
`v2/native-agent-blueprint` only: no push, schedule, manual trigger or `pull_request_target`, no
secrets, no deployment, top-level `permissions: contents: read`, every action pinned to a 40-hex
commit SHA, `persist-credentials: false` on every checkout. `make workflow-policy`
(`internal/workflowpolicy`, with negative tests) enforces the trigger type (`pull_request` only),
read-only permissions, SHA pins and `persist-credentials: false`; it does not check the target
branch filter or the absence of `secrets.*` references, which remain review items.
`make workflow-lint` runs it together with actionlint, so a violating workflow fails the
`Workflow lint and policy` job.

## Workflows and jobs

| Workflow | Job name (check name) | Covers | Run locally |
| --- | --- | --- | --- |
| CI (`ci.yml`) | `Go` | tool versions, gofmt, vet, staticcheck, `go test -race`, protobuf drift, govulncheck | `make tools fmt-check vet staticcheck test proto-check vuln` |
| CI | `Web and embedded build` | svelte-check, prettier, Vitest, SPA build embedded in the server, smoke test of the binary | `make web-install web-check build` |
| CI | `Secret scan` | pinned gitleaks over the full history, redacted | `make secrets` |
| CI | `Fuzz (short)` | every `Fuzz*` target under `cmd/` and `internal/`, 10 s each; uploads `testdata/fuzz` crashers as artifact `fuzz-crashers` on failure | `make fuzz-short` |
| CI | `Workflow lint and policy` | actionlint plus the workflow policy test | `make workflow-lint` |
| Contracts (`contracts.yml`) | `Generated contracts, lint, breaking, contract tests` | OpenAPI/proto generation drift, buf lint, `proto-breaking`, `openapi-breaking`, Go and Vitest contract tests, the OpenAPI document validation, breaking-script tests | `make contracts-check contracts-test proto-breaking-test openapi-breaking-test` |
| E2E (`e2e.yml`) | `Playwright (Chromium)` | Chromium projects, tablet and phone touch emulation against the embedded server (no database and with login + PostgreSQL) | `SAKURAOPS_E2E_BROWSER=chromium make e2e-install e2e` |
| E2E | `Playwright (Firefox)` | Firefox subset: shell, routes, terminal, keyboard, axe, CSP and the auth specs (not yet a required check) | `SAKURAOPS_E2E_BROWSER=firefox make e2e-install e2e` |
| E2E | `Playwright (WebKit)` | WebKit subset as Firefox, plus the iPhone SE phone project (not yet a required check) | `SAKURAOPS_E2E_BROWSER=webkit make e2e-install e2e` |
| Supply chain (`supply-chain.yml`) | `SBOM, licence policy, vulnerability audit` | CycloneDX SBOMs, licence policy, govulncheck, npm audit | `make supply-chain` |
| Supply chain | `Container image vulnerability scan` | builds every image of `compose.dev.yaml` (hub, migrator, derived postgres; plus any pinned external) and scans each one twice, directly and from its syft SBOM, with grype after validating every report and the SBOM identity; fails on fixable HIGH/CRITICAL of the union; uploads `image-scan-reports` (direct and SBOM-mode grype JSON, syft JSON, CycloneDX) | `make image-scan` |
| Compose (`compose.yml`) | `Compose clean start` | clean start of the development stack (bootstrap, migrator, hub) and the smoke test: hardening, secret isolation, DB permissions (docker) | `make dev-up dev-smoke dev-down` |
| Compose | `Compose DB scenarios` | restart on an existing volume, database down, schema behind, migration failure (docker) | `make dev-scenarios` |
| Lab Upgrade Drill (`lab-upgrade.yml`) | `Lab Upgrade Drill` | #105, LAB ONLY: installs the release the owner installed (`deployment/compose/upgrade-baseline.txt`) with its own scripts, seeds state and a real enrolled agent, runs the documented update to the commit under test, checks that no data, identity or secret changed and no new secret is needed, then the documented rollback (docker). Required since 2026-12-04 (#105); docs/dev/lab-deploy.md | `make lab-deploy-test` (docker-free part) |
| Lab Compose (`lab-compose.yml`) | `Lab Compose` | #105 parts A and B, LAB ONLY: static policy of the lab compose file and Dockerfile, ShellCheck, builds the lab images, generates fresh lab secrets and keys, starts the lab stack and checks health, loopback-only ports, hardening, per-service secrets, network isolation, the gateway certificate, the simulator being off, restart without data loss and the negative cases (docker). Required since 2026-12-03 (#105); docs/dev/lab-deploy.md | `make lab-deploy-test` (docker-free part) |
| Package (`package.yml`) | `Agent package` | NEXT-024: ShellCheck and stub tests of the package scripts, release tests (reproducible build, manifest, signature, unit against the real binary), `govulncheck` of the release tool, contents check of the deb and rpm against the expected manifest, then build with an EPHEMERAL key, verify with the Go verifier and openssl, inspect, and install in disposable `ubuntu:24.04` and `oraclelinux:8` containers (digest-pinned, no network). Since NEXT-025 it also runs ShellCheck and the stub tests of the installer script and, in the same two containers, the real `sakuraops-enroll.sh` (docs/dev/enroll-script.md). Publishes and uploads nothing. Required since #100 merged (#30); docs/dev/release.md | `make package-shellcheck package-scripts-test release-test release-vuln package-ci` |
| Database (`db.yml`) | `Migrations and store` | sqlc drift, unit tests, integration tests against a throwaway PostgreSQL (docker) | `make sqlc-check test-integration` |
| Database | `Lab end-to-end` | NEXT-020: the whole stack as separate non-root processes on loopback with PostgreSQL from the runner's own binaries (no docker): real and simulated agents, revocation, kill -9, gateway down, replay/tamper, network boundary and no-root checks, `shellcheck` of `scripts/lab.sh`. Not in the required list (owner decision pending) | `make lab-lint lab-test` |

`make check` bundles the Go, web, secret and workflow checks (needs network for `vuln`); the other
jobs are run with the targets above.

## Required checks for branch protection

These exact job names are required on `v2/native-agent-blueprint` (state of 2026-12-04, read
from the branch protection API; strict up-to-date on, force-push and deletion off, all contexts from
GitHub Actions, app id 15368). The repository does not change settings; the coordinator records each
change with evidence on the issue that decided it:

1. `Go`
2. `Web and embedded build`
3. `Secret scan`
4. `Fuzz (short)`
5. `Workflow lint and policy`
6. `Generated contracts, lint, breaking, contract tests`
7. `Playwright (Chromium)`
8. `SBOM, licence policy, vulnerability audit`
9. `Compose clean start`
10. `Migrations and store`
11. `Container image vulnerability scan`
12. `Compose DB scenarios`
13. `Dependency review` (restored in #84)
14. `Agent package` (owner decision on #30, added after #100 merged)
15. `Lab Compose` (owner decision on #105, added 2026-12-03)
16. `Lab Upgrade Drill` (owner decision on #105, added 2026-12-04)

`Playwright (Firefox)` and `Playwright (WebKit)` run on every pull request but are not in this list yet; the owner decides when to require them (see `docs/dev/e2e.md`).

## Notes

- Fuzzing is bounded (10 s per target) and discovered automatically by `scripts/fuzz-short.sh`, so
  a new `func FuzzXxx(f *testing.F)` under `cmd/` or `internal/` is picked up without editing a list.
  This is a smoke level, not a replacement for longer fuzz campaigns.
- actionlint is pinned in its own module, `tools/actionlint/go.mod`, because it needs
  `go.yaml.in/yaml/v4` rc.3 while oasdiff, kin-openapi and oapi-codegen (in `tools/go.mod`) need the
  final v4.0.0 whose API differs. Merging them into one module does not build. It runs without
  shellcheck locally; GitHub runners ship shellcheck, so `run:` scripts are linted there.
- `openapi-breaking` and `proto-breaking` fail closed (`CONTRACT_BASE_REQUIRED=1`, default): an
  unresolvable base or a base without the contract is an error, there is no bootstrap skip in CI. The
  contracts workflow checks out with `fetch-depth: 0`, verifies `origin/v2/native-agent-blueprint`
  resolves, logs the base SHA, and both comparisons log `... against <ref> (<sha>)` when they run.
  `make contracts-real-history-test` proves it on a local clone at the real base commit.

## Not covered yet

- Image scanning covers the images listed in `compose.dev.yaml` only; see docs/dev/supply-chain.md.
- Release signing and provenance: #30 and #36. There is no release workflow.
