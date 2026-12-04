# Lab QA for host onboarding: traceability matrix (NEXT-028, issue #31)

Purpose: for every onboarding scenario of the P09 acceptance list, name the exact test that proves it, the CI job that runs it and an honest status. A scenario with no
real run says **NOT RUN**; a container is not a VM and a stub is not a package manager, and the table says which one it is.

Status vocabulary:

* **CI** - runs in a pull-request CI job on every HEAD (job named in the last column).
* **CI, container** - runs in CI inside a disposable container on the runner (shares the runner's kernel; no systemd, no SELinux enforcement of the container's own policy).
* **CI, stubbed** - the real script under test against stub package managers, `systemctl` and agent in a private root (`scripts/enroll-script_test.sh`).
* **CI (#121)** - the certificate-lifecycle PR (#121, NEXT-027) is merged; its tests run in CI and are cited by name, not duplicated here.
* **NOT RUN** - no automated or manual run exists. Never read it as passed.

CI jobs: `Go` (ci.yml: unit tests, race), `Migrations and store` (db.yml: `make test-integration`, which runs `./test/integration/...` against a PostgreSQL container),
`Lab end-to-end` (db.yml: `make lab-test`), `Lab Compose` (lab-compose.yml: docker, the deployment-shaped stack), `Agent package` (package.yml: ShellCheck, `make package-scripts-test`,
`make release-test`, `make package-ci` with Ubuntu 24.04 and Oracle Linux 8 containers).

## Matrix

| # | Scenario | Test(s) | Status | CI job |
| --- | --- | --- | --- | --- |
| 1 | Two different distributions: install the signed agent package | `scripts/package-ci.sh` installs the `.deb` in `ubuntu:24.04` and the `.rpm` in `oraclelinux:8` (digest-pinned, `--network none`): files, account, unit, modes, verification (`scripts/package-container-check.sh`) | CI, container | Agent package |
| 1 | ... the installer/enroll script on both families | `scripts/enroll-script_test.sh`, section "the full path on Ubuntu (deb, SELinux absent) and Oracle Linux 8 (rpm, Enforcing)"; `scripts/enroll-script-container-check.sh` runs the real verifier and package managers in both containers | CI, stubbed + CI, container | Agent package |
| 1 | ... on a real Ubuntu and Oracle Linux VM with systemd | none | **NOT RUN** | - |
| 1 | ... with SELinux **enforcing** on a real Oracle Linux host (policy, `restorecon`, unit confinement) | the script's fail-closed handling is exercised against a `getenforce` stub (F7); no real enforcing host | **NOT RUN** (real host) | - |
| 1 | The unit is accepted by systemd and hardened | `internal/release/unit_runtime_test.go` (`TestUnitIsAcceptedBySystemd`, `TestAgentRunsWithMemoryDenyWriteExecuteAndNoNewPrivileges`, `TestUnitSyscallFilterCoversTheAgent`); needs `SAKURAOPS_REQUIRE_UNIT_CHECKS=1` on the runner | CI | Agent package |
| 1 | The same agent through the whole enrollment on one OS (the runner's) | `test/lab` `TestLabEnrollment/full_path_real_agent`: real agent, real hub/enroll/issuer/gateway, host `active` | CI | Lab end-to-end |
| 2 | Unreachable host / controller | `TestLabQAEnrollRefusesAWrongControllerCAAndAnUnreachableController` (closed port: exit 4, invite stays `issued`, no attempt, no certificate); `TestLabQAUnreachableGatewayIsRetriedWithoutListening` (agent alive, retries, no socket, connects when the gateway appears); lab `gateway_down_runs_wait_then_complete`; `internal/agent/transport` `TestReconnectsAfterGatewayRestart` | CI | Migrations and store, Lab end-to-end, Go |
| 2 | Host down mid-run (offline host, kill -9) | `TestLab/kill9_*`, `TestGatewayHalfOpenOldStreamIsTakenOverAfterTheAgentRestarts` | CI | Lab end-to-end, Migrations and store |
| 3 | Wrong CA, agent side (the agent refuses a gateway from another CA) | `TestLabQAAgentRefusesAGatewayFromADifferentCA` (real gateway and agent; no accepted stream; control with the pinned certificate connects); unit `TestServerIdentityIsVerified` (wrong name, unpinned CA) | CI | Migrations and store, Go |
| 3 | Wrong CA, enrollment (the agent refuses an enrollment listener from another CA) | `TestLabQAEnrollRefusesAWrongControllerCAAndAnUnreachableController` (exit 4, token not consumed); `internal/agent/enroll` `TestClientPinsTheCAAndHasNoInsecureMode`; control `TestLabQAEnrollWithThePinnedCAClaimsAndStopsWhenRevoked` | CI | Migrations and store, Go |
| 3 | Wrong CA, gateway side (the gateway refuses an agent certificate from a foreign CA) | `TestLabQAGatewayRefusesAnAgentCertificateFromAForeignCA` (real processes; the agent logs the gateway closing the handshake (TLS 1.3 race: the alert `unknown certificate authority`, or broken pipe, or reset; exactly these are accepted, the gateway log does not name the reason); no accepted stream; the control with the issuer certificate for the same identity connects, which isolates the CA; the issuer's certificate for the same identity connects; the agent itself also refuses, exit 3, a certificate that does not chain to its pinned CA); unit `TestForgedAgentCertificatesNeverGetAStream`, `server_test.go` foreign-CA case; the gateway refuses to start with an agent CA that is junk or the server CA (`TestGatewayServeRefusals`) | CI | Migrations and store, Go |
| 3 | Wrong server name, expired and not-yet-valid client certificate, another agent's certificate | `internal/agent/transport` `TestServerIdentityIsVerified`, `TestRefusesToConnectWithAnInvalidCertificate` | CI | Go |
| 4 | Fingerprint mismatch | `TestEnrollmentFingerprintMismatchBlocksAndIsAudited` (422 `fingerprint_mismatch`, counted, audited without the typed value, third one rejects); `TestLabEnrollment/wrong_fingerprint_blocks` (real agent exits 6, no identity, no certificate) | CI | Migrations and store, Lab end-to-end |
| 4 | Release-signature / package verification mismatch in the installer | `scripts/enroll-script_test.sh` (refusals before any change; verifier treated as code, F3); `make release-test` (manifest, signature, anti-downgrade) | CI, stubbed | Agent package |
| 5 | Expired token | `TestEnrollmentExpiredInviteCannotBeClaimedAndAFreshOneCan` (410 `invite_expired`, state `expired`, `enrollment.expire` audited, a new invite works); `TestLabQAExpiredAndReplayedTokensAgainstTheRealListener` (the REAL listener process, over TLS); `TestEnrollmentDeadlinesAreTheDatabasesClockNotTheCallers`; `TestLabEnrollment/expired_invite_is_refused` (real 62 s wait, exit 6) | CI | Migrations and store, Lab end-to-end |
| 6 | Replayed token | `TestEnrollmentTokenReplayAndConcurrentClaims` (10 concurrent claims: exactly one wins; replay 409 `invite_consumed`; wrong, unknown and malformed token are indistinguishable); `TestLabQAExpiredAndReplayedTokensAgainstTheRealListener` (real listener: replays and a wrong token create no attempt, identity or audit row, and no secret reaches the log); `TestLabEnrollment/full_path_real_agent` (a second `enroll` with the consumed token is refused) | CI | Migrations and store, Lab end-to-end |
| 6 | Audit of the refusals | A refusal of an **unauthenticated** caller (wrong, expired or replayed token) is **not audited, by design** (docs/dev/enrollment.md "Audit": an anonymous caller must not grow the table; refusals are counted by the rate limiter). `TestLabQAExpiredAndReplayedTokensAgainstTheRealListener` asserts that refused claims add no `enrollment.*` audit row, that exactly one `enrollment.claim` and one `enrollment.expire` exist, and that no token is in the audit trail or the log. Audited elsewhere: approve failures, every certificate delivery (`first`/`repeat`). Rate limiting: `TestEnrollmentRateLimits` | CI | Migrations and store |
| 7 | Clone: the same identity from two instances | gateway: `TestGatewayDuplicateStreamFreezeAndOperatorClear` (real gateway and two agents with one key and certificate: second stream refused `AlreadyExists`, agent frozen `duplicate_stream`, first stream undisturbed, clear refused while a stream is live and audited, clone freezes it again); `TestGatewayFreezeRecoveryByRevocation`; `TestCloneAfterClearFreezesAgain` and related unit tests (`internal/gateway/server`); enrollment: a repeated certificate delivery is audited as `repeat` (`TestEnrollmentEveryCertificateDeliveryIsAudited`) | CI | Migrations and store, Go |
| 8 | No sudo required (agent is non-root) | `cmd/sakuraops-agent` `TestRootIsRefusedForEveryCommand`, `internal/agent/config` `TestRefuseRoot` (the agent refuses uid/euid 0, no override); `TestLabQAAgentIsNonRootAndOpensNoListeningSocket` (the real agent's real and effective uid are the test user's, not 0); lab `network_boundary_and_no_root_real_processes` (every lab process, simulated and real agents); the unit runs as `User=sakuraops-agent` with `NoNewPrivileges=true`, empty `CapabilityBoundingSet` and `AmbientCapabilities` (`internal/release` unit tests, `make package-ci`) | CI | Migrations and store, Lab end-to-end, Agent package |
| 8 | Scope of "no sudo" | The **installer** needs root by design (it installs a package, creates the account, writes `/etc/sakuraops`): it runs once, as the operator's `sudo`, and is not the agent. After that, nothing in the running agent calls `sudo`, `su` or a setuid helper (D0 has no helper); the unit forbids gaining privileges (`NoNewPrivileges=true`) | CI, stubbed (script) | Agent package |
| 9 | No new listening socket by the agent | `TestLabQAAgentIsNonRootAndOpensNoListeningSocket` (REAL agent online: from `/proc/<pid>/fd` and `/proc/net/*`, no LISTEN, no UDP, no Unix socket, exactly the established connection to the gateway); `TestLabQAUnreachableGatewayIsRetriedWithoutListening` (also while the gateway is down); lab `network_boundary_and_no_root_real_processes` (real agents and the simulated fleet's process: no listening TCP/UDP, connections only to the gateway); `lab-compose-check.sh ports` for the Compose stack | CI | Migrations and store, Lab end-to-end, Lab Compose |
| 9 | ... on a real VM (`ss -ltnup` on a host after install, firewall untouched by the package) | none | **NOT RUN** | - |
| 10 | Revoke of an identity closes the stream, new runs blocked | lab `revoke_identity_mid_lab`; `TestGatewayRealProcessesConnectHeartbeatAndRevoke`; `TestEnrollmentRevokeAfterApprovalRevokesTheIdentityAndStopsTheCertificate`; revoke of an unclaimed or claimed invite ends the waiting agent (`TestLabQAEnrollWithThePinnedCAClaimsAndStopsWhenRevoked`) | CI | Migrations and store, Lab end-to-end |
| 10 | Certificate renewal | `test/integration/cert_lifecycle_test.go` `TestRenewalOnTheRealDatabase`, `TestRenewalDatabaseGuards`; `test/integration/cert_lifecycle_lab_test.go` `TestLabAgentRenewsItsCertificateOverTheGatewayAndRevocationDisconnects`, `TestLabRevokingARenewalClosesTheStreamPresentingTheOriginalCertificate`; upgrade `cert_upgrade_test.go` `TestMigration00029Upgrade`; units `internal/issuer/renew_test.go`, `internal/gateway/server/renew_test.go`, `internal/agent/transport/renew_test.go` (`TestRenewOnceOverTheRealSession`), `internal/agent/config/renew_test.go`; `scripts/lab-compose-check.sh` issuer-renew-op checks | CI | Migrations and store, Go, Lab Compose |
| 10 | Revoke one certificate and its renewals | `TestRevokeOneCertificateRevokesItsRenewalsAndAudits` | CI | Migrations and store |
| 10 | Suspend / resume | `test/integration/cert_lifecycle_lab_test.go` `TestLabSuspendedHostGetsNoDeliveryAndResumeWorks`, `TestLabReadyCommandIsNotOfferedToAHostSuspendedBeforeTheRecheck`; unit `internal/gateway/server/suspend_test.go` `TestSuspendedHostGetsNoCommandAndResumeDelivers` | CI | Migrations and store, Go |
| 10 | De-enroll and reinstall | `TestDeEnrolThenReinstallGetsANewIdentityAndKeepsTheOldCertificatesRefused` | CI | Migrations and store |
| 10 | Local uninstall / purge | #121 adds docs only (docs/dev/cert-lifecycle.md "Local uninstall"), no test. The installer script's uninstall/purge/rollback: `scripts/enroll-script_test.sh` ("uninstall and purge", F6) against stubs. On a real VM | script CI, stubbed; VM **NOT RUN** | Agent package |
| 11 | Real homelab hosts, a physical machine, a real network with a firewall or proxy in between | none (the proxy topologies are simulated: `internal/agent/transport` `TestGate3i*`) | **NOT RUN** | - |
| 11 | End-to-end wizard with a human (NEXT-026, NEXT-029) | not part of this gate | **NOT RUN** | - |

## What the added tests do and do not prove

All new tests are in `test/integration/lab_qa_onboarding_test.go` (build tag `integration`), use real `sakuraops-gateway`, `sakuraops-agent` and `sakuraops-enroll`
processes (empty environment), the real issuer and the local PostgreSQL harness, ephemeral keys and fictional names (`lab-qa-*`, `gateway.lab.test`). Each negative has a
positive control on the same setup, so a refusal is attributable to the check under test.

* They prove the **negative outcome observable at the product boundary**: no accepted stream (`agent_connections.epoch`), no attempt, no identity, no certificate, a typed exit code
  or error, and the invite untouched when the handshake fails.
* They do not prove it on another distribution, kernel, systemd or SELinux policy: that is the NOT RUN rows. `/proc` is the runner's.
* The listener check covers the agent process itself while online and while the gateway is down; it is a point-in-time check, not a monitor. A child the agent never starts cannot be
  seen, and the agent starts none in D0.
* The "unreachable" cases use a port that was free a moment earlier (`freePort`, as the other harness tests do); another process binding it in that window could make them flaky in theory.
* Time-based cases (expired invite) age stored rows or wait for real time; the database clock is not moved (docs/dev/enrollment.md "Which clock").

## Running

```
# the scenarios added by NEXT-028 (local PostgreSQL binaries, no docker)
SAKURAOPS_IT_LOCAL_PG_BIN=/usr/lib/postgresql/18/bin go test -tags integration ./test/integration/ -run 'TestLabQA' -count=1 -v
# the same file as CI runs it
make test-integration            # needs docker
make lab-test                    # the full-lab scenarios (see lab.md)
make package-scripts-test        # the installer script against stubs
make package-ci                  # containers, needs docker, openssl 3 and dpkg-deb
```

## Manual QA that remains (owner, lab VMs)

Per distribution (Ubuntu 24.04 and Oracle Linux 8.10, one disposable VM each): the installer in `--check` mode then a full run; `systemctl status`, `ss -ltnup` (the agent must show
only an outbound connection to the gateway), `ps -o user,uid -C sakuraops-agent`, a wrong controller CA and a wrong fingerprint on the VM, a stopped network, reboot; on Oracle Linux
with SELinux Enforcing: `ausearch -m avc -ts recent` after install and run must be empty; then uninstall/purge. Record the result per VM with the date and the commit; until then
the rows above stay **NOT RUN**.
