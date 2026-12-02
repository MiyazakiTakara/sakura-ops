# Security review of P03-P07 (NEXT-021)

Scope: everything built so far on the path **browser -> hub -> worker -> signer -> gateway -> agent**, plus the issuer and the database roles:
local authentication and RBAC (P03-P05), hosts, profiles, tasks, plans (P06), signed commands, the signer and issuer, the gateway, the agent,
runs, the worker, delivery and results, audit, the lab (P07). Method: a STRIDE-style checklist where every row names the control, the test that
proves it, and a verdict; every gap found became an executable negative test, and a failing one became a fix or an issue. Lab, loopback and
fictional data only; no attack on anything but processes started by the tests.

**NEXT-021b (#92), added after PR #88 was merged:** SSE, the runs UI and the `skr` run commands. The route-table matrices cover the
SSE route `GET /api/v1/runs/{run_id}/events` automatically, because it is registered through the same route table: authentication,
the token refusal, headers, the existence oracle and hostile input. Rows F5, F12 and I9 cover the rest. PR #88 had its own independent
review, with two medium findings fixed before the merge: a transient recheck failure ended a stream as `not_visible`, and shutdown
cancelled in-flight requests.
Supply chain: docs/dev/supply-chain.md. Dependencies, SBOM and licences are reviewed there.

Verdicts: **covered** (control and test existed before this review), **closed** (a gap that this review closed with a new test, and a fix where
the test failed), **accepted** (residual risk with the reason and where the decision is written), **follow-up** (open, with an issue).

## Findings

| # | Severity | Finding | Status |
| --- | --- | --- | --- |
| F1 | Low-Medium | The `event_seq` of a `CommandEvent`/`CommandResult` was chosen by the agent without an upper bound. It was converted to a 32-bit column value (wrap-around: `2^32+1` aliased seq 1, `2^31` violated the column check) and a `ResultAck` computes the highest contiguous sequence by scanning `1..max(seq)`, so one large value made the database do work proportional to it. Needs a valid agent certificate (a compromised host), affects only that agent's own commands. | **Fixed in this PR** (one constant, `server.MaxEventSeq = 4096`, refused by the gateway for 0 and above it, and refused again by the store before any lookup, so the 32-bit conversion and the `generate_series` scan never see a larger value; tests `TestEventSequenceNumbersAreBounded`, `TestEventSeqIsBoundedByTheStore`) |
| F2 | Low (hardening) | The hub role has a table-wide `SELECT` on `signer_journal` and `signer_cancels` (envelope and signature bytes) although no hub query reads them; docs/dev/runs.md says the hub cannot read envelopes. A hub that could be made to run arbitrary SQL could read still-valid envelopes (they cannot be delivered anywhere without the agent's own connection, so no capability is gained). | **Closed in #91:** migration 00022 revokes the hub's `SELECT` on both tables (no hub query read them, so no metadata column list is kept; `TestHubCannotReadTheSignerJournal`, `TestMigration00022Upgrade`, `TestRoleGrantMatrix`) |
| F3 | Info | Hub has no connection cap or general request-rate limit for authenticated routes. | Accepted for the lab, owner decision needed before a non-lab deployment: issue #93 |
| F4 | Info | `readJSON` answers a too-large body with 400 `bad_request` (the task and plan routes answer 413). Both stop reading at the limit; cosmetic. | **Accepted**: no security effect (both answers stop reading at the limit and reveal nothing); unifying the status code would change the documented error contract of existing routes for no gain. The route tests accept either 400 or 413. |
| F5 | Info | `WriteTimeout` of the hub is 30 s. SSE needs a per-response deadline. | **Closed in #88:** per-frame write deadline (`TestRunEventsOutliveServerTimeouts`) |

No finding allows an unauthenticated caller to do anything, an authenticated user to exceed its permissions, a command to run without a valid
signature, or a secret to leave a process.

## Checklist

### A. Signature, TTL, replay

| # | Threat | STRIDE | Asset | Control | Test | Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| A1 | A field of a signed envelope is changed (every member, command and cancel) | T | envelope | Ed25519 over the canonical bytes, `signing.checkSignature` | `TestEveryMemberOfBothEnvelopesIsCoveredByTheSignature`, `TestVectors` | closed |
| A2 | A cancel signature used as a command (and the reverse), or a plain signature without a domain | S | envelope | domain prefixes `sakuraops-command-v1` / `sakuraops-cancel-v1` | `TestSignaturesNeverCrossDomainsOrKeys`, vectors `wrong-domain`, `cancel-as-command` | closed |
| A3 | `key_id` substituted: an untrusted key naming itself, or naming a pinned id | S | trust set | pinned `TrustSet`, `key_id` inside the signed bytes | `TestSignaturesNeverCrossDomainsOrKeys`, `TestRotationTrustSet`, vector `unknown-key` | closed |
| A4 | TTL above 300 s, zero or negative | T | validity | `MaxTTL`, DB `CHECK` on the journal | `TestValidityWindowHasExactEdgesInBothDirections`, vector `ttl-too-long`, `TestMigration00011Upgrade` | closed |
| A5 | Clock skew in either direction | T | validity | `MaxSkew` 30 s, `now < expires_at`, agent refuses when its clock is not synchronised | `TestValidityWindowHasExactEdgesInBothDirections`, `TestSkewTightening`, `TestDrainAndClockUnsynced` | closed |
| A6 | Replay of a delivered command to the same agent | R | command | agent journal: same id and digest = stored result | `TestDuplicateTamperReplay`, `TestDuplicateOfferIsNotExecutedAgain`, lab `replay_tamper_...` | covered |
| A7 | Replay to another agent or host | S | command | `ExpectHostID`, `ExpectAgentID`+`RequireAgentID` | `TestVerificationFailures`, `TestVerifyOptions`, lab `replay_tamper_...` (`wrong_host`) | covered |
| A8 | Replay after an agent restart or crash at any point | R | journal | durable journal and nonce window | `TestCrashAtEveryKillPoint`, `TestPruneKeepsUnackedAndNonceWindow`, lab `kill9_*` | covered |
| A9 | Nonce reused under another command id | R | nonce | nonce record in the agent, `UNIQUE(nonce)` in the signer journal | `TestDuplicateTamperReplay`, `TestSignerIdempotencyAndConflicts` | covered |
| A10 | Signer idempotency abuse: same `command_id` for another step, run or plan; a second id for the same step | E | signer | `command_id_conflict`, `step_already_signed`, `UNIQUE(plan, host, step)` | `TestSignerIdempotencyAndConflicts`, `TestSignerRefusesACommandWhoseRunIsNotRunning` | covered |
| A11 | `run_id` / `agent_id` binding (identity replaced after signing) | S | binding | signer reads both itself; `agent_changed` | `TestSignerRepeatAfterTheIdentityChangedIsRefused`, `TestSignerAgentLookupIsInTheSameSnapshotAsTheRecheck`, `TestSignerRefusesAHostWithoutAnActiveAgentIdentity` | covered |
| A12 | Signer used as a signing oracle (caller chooses params, time, action) | E | signer | protocol has only ids; unknown members refused | `TestSignerRefusesRuntimeParams`, `TestSignerProtocolRefusesAnythingElse` | covered |
| A13 | Cancel for an unknown, foreign or already finished command | T | cancel | journal lookup, agent honours only known commands | `TestSignerCancel`, `TestCancel`, `TestDeliveryCancelOfACommandTheAgentHoldsDeliversASignedCancelAndTheResultWins` | covered |
| A14 | Malformed, truncated, over-long signature; non-canonical, duplicate-key, float or oversized JSON | T | verifier | strict decoder, canonical re-check, 64 KiB limit | `TestSignaturesNeverCrossDomainsOrKeys`, `TestOversizeAndGarbage`, `FuzzVerifyCommand`, `FuzzVerifyCancel` | closed |
| A15 | Signer key file readable, symlinked, wrong owner | I | private key | start refusals | `TestSignerServeRefusals`, `TestKeyFile` | covered |
| A16 | Compromised signer | E | signing key | separate process and role, peer-uid check, journal; **residual** | docs/20 | accepted: the signer limits only what its caller can ask; TOCTOU window <= 300 s |

### B. TOCTOU between plan, run, sign, deliver, execute

Layers: (1) run creation (hub, locks), (2) worker claim (recheck, no signer call), (3) signer (own role, own snapshot), (4) gateway (recheck
of certificate, identity, host every <= 5 s), (5) agent (signature, validity, binding, local policy).

| # | Change after the plan was frozen | Layers that stop it | Test | Verdict |
| --- | --- | --- | --- | --- |
| B1 | host suspended, retired | 1, 2, 3; 4 closes the stream of a retired host | `TestToctouEveryChangeStopsEveryBoundary`, `TestGatewayClosesTheStreamWhenTheHostIsRetired`, `TestLabSeamRefusesWhileFrozenOrHostNotActive` | closed |
| B2 | environment changed, profile reassigned, group membership changed | 1, 2, 3 | `TestToctouEveryChangeStopsEveryBoundary` | closed |
| B3 | creator's grant revoked, creator disabled | 1 (authorisation), 2, 3 | `TestToctouEveryChangeStopsEveryBoundary`, `TestPlanRecheckEveryReason` | closed |
| B4 | task retired, plan cancelled, plan expired | 1, 2, 3 | `TestToctouEveryChangeStopsEveryBoundary`, `TestRunRefusesAStalePlan`, `TestWorkerBlocksWhenThePlanIsCancelled`, `TestSignerRefusesStalePlans` | closed |
| B5 | agent identity revoked, certificate revoked | 2 (`agent_not_enrolled`), 3 (`agent_changed`), 4 (stream closed <= 5 s) | `TestWorkerBlocksAHostWithoutAnAgentIdentity`, `TestRevocationClosesAnOpenStream`, lab `revoke_identity_mid_lab` | covered |
| B6 | stored plan, task digest or journal row altered | 1, 2, 3 (digest and canonical form re-verified), DB triggers | `TestPlanRecheckEveryReason` (`plan_integrity_failed`, `task_digest_mismatch`), `TestPlanImmutability`, `TestOutboxIsAppendOnlyAndCommandsAreImmutable` | covered |
| B7 | two workers on one host run; a late worker | per-host unique index, fence on every write | `TestWorkerFencingLateWorkerIsANoOp`, `TestWorkerPerHostLockQueuesTheSecondRun`, `TestWorkersDrainManyHostsExactlyOnce` | covered |
| B8 | any change **after** the command was signed and delivered | 5 (validity <= 300 s, <= plan expiry); a signed cancel for a running command | `TestDeliveryCancel...`, lab | accepted: the window is the signed TTL (docs/dev/signing.md, docs/20). Nothing recalls a signed command except the cancel and expiry |
| B9 | outcome of an execution that crashed | `unknown` is terminal and never becomes success | `TestDeliveryStartedCommandPastItsDeadlineBecomesUnknownAndALateResultChangesNothing`, lab `kill9_*` | accepted: execution is not exactly-once (docs/20); resolving `unknown` is an open owner question (docs/dev/runs.md) |

### C. Fake agent

| # | Threat | STRIDE | Control | Test | Verdict |
| --- | --- | --- | --- | --- | --- |
| C1 | Certificate of another CA; self-signed with the exact profile | S | pinned agent CA, `RequireAndVerifyClientCert` | `TestForgedAgentCertificatesNeverGetAStream`, `TestTLSRequirements` | closed |
| C2 | Pinned CA but outside the profile: third SAN, two agent URIs, no SANs, server-auth EKU, RSA key | S | `agentident.CheckProfile` | `TestForgedAgentCertificatesNeverGetAStream`, `TestProfileRefusals`, `TestKeyTypesOtherThanP256AreRefused` | closed |
| C3 | Valid certificate, but the Hello names another host or agent | S | identity comes from the certificate only | `TestIdentityFromCertificateOnly`, `TestForgedAgentCertificatesNeverGetAStream` | closed |
| C4 | Valid certificate for an identity the registry does not know, or paired with the wrong host | S | revocation lookup (unknown = refused), host equality | `TestUnknownCertificateIsRevoked`, `TestForgedAgentCertificatesNeverGetAStream` | closed |
| C5 | Expired, not yet valid, revoked certificate; long connection outliving it | S | handshake and recheck, `NotAfter` close | `TestExpiredAndNotYetValidCertificatesRefused`, `TestRevokedCertificateRefusedAtHandshake`, `TestCertificateExpiryClosesALongLivedConnection` | covered |
| C6 | TLS 1.2, no client certificate, no h2 | S | TLS 1.3 only, ALPN h2 | `TestTLSRequirements`, `TestALPNNegotiatesH2` | covered |
| C7 | Forged `CommandResult` or event for a command of another agent | S, T | store filters by `agent_id`; ignored and not acknowledged | `TestDeliveryStaleEpochCannotOfferAndForeignAgentsCannotReport`, `TestDeliveryRoleGrants` | covered |
| C8 | Result payload oversized, garbage, outside the contract | T, D | frame limit, field bounds, `checkResult` | `TestOversizedFrameRefused`, `TestUnknownMessageFailsClosed`, `TestInvalidHello`, `TestCheckResultTable` | covered |
| C9 | Event sequence number out of range (wrap, max, gap) | T, D | `maxEventSeq`, contiguity in `ResultAck`, dedup on `(command, seq)` | `TestEventSequenceNumbersAreBounded` (F1), integration ingestion rules | closed |
| C10 | Stale epoch offer or report | T | epoch fencing | `TestStaleEpochOfferIsNeverExecuted`, `TestStaleEpochOfferIsCarriedAsGiven` | covered |
| C11 | Connection nonce reuse | R | per-connection nonce | `TestNonceReuseRefused` | covered |
| C12 | Compromised host forges truthful-looking results of its own commands | T | **residual** | docs/20 | accepted: the panel is not an attestation system; root on the host can lie about that host only |

### D. Clone and stolen identity

| # | Threat | Control | Test | Verdict |
| --- | --- | --- | --- | --- |
| D1 | Second live stream with the same key (copied agent) | the new stream is closed, the agent is frozen; not freed automatically | `TestDuplicateStreamFreezesAndClosesTheNewOne`, `TestLiveOldStreamIsARealDuplicate`, `TestGatewayDuplicateStreamFreezeAndOperatorClear` | covered |
| D2 | Same agent id with another key | freeze `key_conflict`, never auto-cleared | `TestSameAgentIdWithAnotherKeyFreezesAndNeverAutoClears` | covered |
| D3 | Clone after `clear-freeze` | freezes again; `clear-freeze` refused while a stream is live (409) | `TestCloneAfterClearFreezesAgain`, `TestClearFreezeThroughTheAPI` | covered |
| D4 | Half-open old stream after a crash (false clone) | liveness probe, takeover only of a proven-dead stream | `TestHalfOpenOldStreamIsProvenDeadAndTakenOver`, `TestOldStreamOfMinorZeroCannotBeProbedAndFreezes`, `TestStreamHeldByAnotherGatewayInstanceIsNotTakenOver` | covered |
| D5 | A frozen agent is given work | no offers while frozen | `TestFrozenAgentReceivesNoTask`, `TestLabSeamRefusesWhileFrozenOrHostNotActive` | covered |
| D6 | A live clone that does not answer the probe in 3 s is fenced instead of freezing | **residual** | docs/20 | accepted (written down by the owner decision of #28) |

### E. Credential and data leaks

| # | Threat | Control | Test | Verdict |
| --- | --- | --- | --- | --- |
| E1 | A secret-shaped value in a log call (password, token, csrf, cookie, DSN, key, envelope, signature, nonce...) | structured logging, no secret fields | `TestNoSecretShapedValueIsLogged` (AST scan of every logging call of cmd/ and internal/, with a reviewed allow-list), `TestNoPlaintextSecretsInDatabaseOrLogs` | closed |
| E2 | A database or driver message in an API or socket answer | constant messages, `store.Describe`, `internal_error` without text | `TestHostileInputNeverReachesAServerErrorOrALeak`, `TestNoConnectionDetailsOnFailures`, `TestInternalErrorsNeverLeakAMessage` | closed |
| E3 | A secret in the command line or environment of a process, or in a log (lab) | passwords from 0600 files, `env -i`, `.pgpass` | lab `CheckNoSecretLeak`, now also session cookies and CSRF tokens handed out in the run, database URLs, the body of the signer and CA keys, envelope members and bearer headers in logs | closed |
| E4 | File modes of keys, secrets, state directories | refusal at start; lab checks | `TestSignerServeRefusals`, `TestLoadRefusesUnsafeKeyFiles`, `TestCheckStateDir`, `TestLoadFileChecks`, lab `CheckFiles` | covered |
| E5 | Audit rows carry secrets | redaction | `TestAuditReadAPIAccessAndRedaction`, `TestAuditGuards` | covered |
| E6 | Envelope or signature in an API answer | hub has no `SELECT` on `commands (envelope, signature, cancel_*)` | `TestRoleGrantMatrix`, `TestWorkerAndHubRoleGrantsOnTheRunTables` | covered; F2 closed in #91: the hub role has no privilege on `signer_journal` or `signer_cancels` (`TestHubCannotReadTheSignerJournal`) |
| E7 | Session, CSRF and API tokens stored in clear | only hashes stored | `TestNoPlaintextSecretsInDatabaseOrLogs`, `TestShape` | covered |
| E8 | SQL built from strings | sqlc and constants with bound parameters | `TestNoSQLIsBuiltFromStrings`, hostile probes | closed |
| E9 | Account enumeration | identical answers and full-cost hashing | `TestLoginFailuresAreIndistinguishable`, `TestUnknownUserRunsFullHash`, `TestNoRouteIsAnExistenceOracle` | covered |

### F. Overload and denial of service

| # | Threat | Control | Test | Verdict |
| --- | --- | --- | --- | --- |
| F1 | Large request body on any state-changing route | `MaxBytesReader` per route | `TestEveryRouteBoundsWhatItReadsFromARequestBody` (9 MiB streamed to every unsafe route, measures what the handler consumed, ceiling per route) | closed |
| F2 | Login guessing and throttle bypass | per user and per address, persisted, shared with reauth and password change | `TestThrottle*`, `TestPasswordChangeSharesTheLoginThrottle` | covered |
| F3 | `login_throttle` rows grow with distinct usernames and addresses | rows only for counted attempts, per-address cap, 7-day cleanup | `TestThrottleBackoffDoublesAndAddressScope` | accepted: bounded by 20 attempts per address bucket per hour |
| F4 | Audit growth by refused requests | exact buckets, hard caps | `TestDeniedSpamIsBoundedAndExact`, `TestAnonymousDenialsAreBounded`, `TestForensicCapOverflowIsCountedExactly` | covered |
| F5 | Gateway: frames, streams, handshakes, inbound rate, probes | limits | `TestOversizedFrameRefused`, `TestMaxStreamsBounded`, `TestMaxConnectionsBounded`, `TestInboundRateLimit`, `TestHelloDeadline`, `TestProbeIsShared...`, `TestOptionsAreBounded` | covered |
| F6 | Signer and issuer sockets: connection exhaustion, silent client, oversized or hostile frames | `MaxConns`, request deadline, 64 KiB frames, peer uid | `TestSignerSocketBoundsConnectionsAndSilentClients`, `TestServerBoundsConnectionsAndSilentClients` (issuer), `TestServerProtocolIsStrict`, `TestSignerProtocolRefusesAnythingElse` | closed |
| F7 | Event rows per command | `event_seq` 1..4096 enforced in the gateway and again in the store (application checks; the database only has `seq >= 0`, the 32-bit column and the primary key, no upper bound); payload <= 8 KiB (database check on the stored JSON) | `TestEventSequenceNumbersAreBounded`, `TestEventSeqIsBoundedByTheStore` | closed (F1) |
| F8 | Plans, drafts, tokens without a cap | 50 ready plans, 50 drafts, token limit | `TestPlanReadyCapAndExpiryFreesIt`, `TestPlanCapHoldsUnderConcurrency`, `TestDraftLifecycle`, `TestTokenCreationValidation` | covered |
| F9 | Pagination and query abuse | `limit` 1-200, cursors validated | `TestHostileInputNeverReachesAServerErrorOrALeak`, `TestUsersListPaging` | closed |
| F10 | Worker starvation by one user | FIFO by `next_attempt_at`, SKIP LOCKED, per-host lock, plan cap | `TestWorkersDrainManyHostsExactlyOnce`, `TestWorkerPerHostLockQueuesTheSecondRun` | accepted: no per-user fairness; one user can queue at most 50 runs |
| F11 | No connection cap or request-rate limit on the hub | headers 16 KiB, timeouts | - | accepted for the lab; owner decision #93 |
| F12 | SSE streams (count, lifetime, slow readers, shutdown, authorisation during a stream) | 5 streams per user, 100 per hub, slot released on every path, 30 min lifetime, per-frame write deadline, heartbeat, session and visibility rechecked every 15 s (`Peek` does not extend idle expiry), 3 consecutive transient recheck failures close with `unavailable`, shutdown closes streams without cancelling requests | `TestRunEventsLimitsAndHeartbeat`, `TestRunEventsGlobalLimit`, `TestRunEventsSlotsAreExactUnderChurn`, `TestRunEventsClosedAtMaxLife`, `TestRunEventsOutliveServerTimeouts`, `TestRunEventsClosedWhenTheSessionEnds`, `TestRunEventsClosedWhenGrantsChange`, `TestRunEventsClosedWhenTheRunIsNoLongerVisible`, `TestRunEventsSurviveATransientSessionRecheckFailure`, `TestRunEventsEndUnavailableWhenTheSessionCannotBeVerified`, `TestRunEventsShutdownEndsStreamsButNotRequestsInFlight`, `TestRunEventsAccessRules`, route matrices | closed (#92) |

### G. Privilege boundaries

| # | Threat | Control | Test | Verdict |
| --- | --- | --- | --- | --- |
| G1 | A migration widens a role's access unnoticed | one allow-list of every privilege of every role on every relation (column level), sequence, function, schema, database, PUBLIC, default ACL, row security, owner, `SECURITY DEFINER` and its `search_path` | `TestRoleGrantMatrix` (`test/integration/testdata/role_grants.golden`) | closed |
| G2 | Role attributes, memberships, DDL by a runtime role | bootstrap hardening, no DDL grants | `TestRoleAttributes`, `TestBootstrapHardensExistingRoles`, `TestAppRoleCannotChangeSchema` | covered |
| G3 | Per-role write rules (append-only journals, state machines, immutability) | triggers for every role including the owner | `TestSignerRoleGrants`, `TestDeliveryRoleGrants`, `TestGatewayRoleGrants`, `TestAgentIdentityRoleGrantsAndTriggers`, `TestRunStateMachineTriggers`, `TestPublishedRowsAreImmutableInTheDatabase` | covered |
| G4 | Binaries link what they must not | link guards | `TestHubLinksNoSigningCode`, `TestHubLinksNoIssuerCode`, `TestIssuerLinksNoSignerCode`, `TestAgentLinksNoHubCode`, `TestHubLinksNoGatewayCode`, `TestGatewayLinksNoHubOrKeyCode`, `TestGatewayLabSeamNotInProduction`, `TestSignerClientLinksNoSignerLogic`, `TestWorkerBoundaries` | covered |
| G5 | Process spawning, shell, plugins, debug handlers | no `os/exec`, `plugin`, `net/http/cgi`, `pprof`, `expvar` in any binary's dependency closure; no `syscall.Exec` | `TestNoBinaryCanSpawnAProcessOrExposeADebugSurface`, `TestNoProcessExecutionInSource` | closed |
| G6 | Root, listening sockets, network reach of each process | refuse root; lab checks `/proc` | lab `network_boundary_and_no_root_*` | covered |
| G7 | Unix socket peers | `SO_PEERCRED` allow-list, mode 0660 | `TestSignerPeerUIDAndSocket`, `TestIssuerPeerUIDIsEnforced`, `TestServerClosesUnauthorizedPeersWithoutAReply` | covered |

### H. Recovery

| # | Scenario | Test | Verdict |
| --- | --- | --- | --- |
| H1 | agent killed (stopped, racing a run): never two starts, never success without execution | lab `kill9_stopped_agent_...`, `kill9_agent_racing_a_run_...`, `TestCrashAtEveryKillPoint` | covered |
| H2 | gateway down or restarted: runs wait, same bytes re-offered, agents reconnect with backoff | lab `gateway_down_...`, `TestDeliveryGatewayRestartReoffersTheSameBytes`, `TestGatewayRestartAgentReconnectsWithinTheBackoffWindow` | covered |
| H3 | database outage: gateway streams close within 5 s (fail closed); readiness and login answer 503 without detail | `TestGatewayDBOutageFailsClosedAtFiveSeconds`, `TestRegistryOutageClosesStreams`, `TestReadyzDatabaseStopped` | covered |
| H4 | signer down: worker backs off, signs nothing, retries, fails after 5 attempts | `TestWorkerRetriesWhenTheSignerIsDownThenFails`, lab `signer_down_run_waits_with_backoff_then_signs` | closed |
| H5 | issuer down: running agents and runs unaffected | lab `issuer_down_changes_nothing_for_running_agents` | closed |
| H6 | worker crash after signing; late worker; graceful stop | `TestWorkerCrashAfterSigningReusesTheCommandID`, `TestWorkerTakeoverAfterTheSignedCommandExpired`, `TestWorkerGracefulShutdownReleasesTheClaim` | covered |
| H7 | key files and state directories with loose modes refuse to start | `TestSignerServeRefusals`, `TestIssuerInitCAAndServeRefusals`, `TestCheckStateDir`, `TestCorruptJournalRefusesToStart` | covered |
| H8 | restore of an old database copy un-revokes certificates | docs/20, ADR-0003 | accepted: revoke must be repeated from the audit trail after a restore; unknown certificates are refused anyway |

### I. Web

| # | Threat | Control | Test | Verdict |
| --- | --- | --- | --- | --- |
| I1 | Unauthenticated access to any non-public route (no cookie, unknown cookie, empty cookie) | `serve` authenticates before anything else; the only public route is login | `TestWebRouteMatrix` (route table) | closed |
| I2 | CSRF: missing, wrong, other session's token; foreign, `null` or missing Origin | CSRF header bound to the session, Origin and fetch-metadata check | `TestWebRouteMatrix` for every unsafe route, `TestCSRF`, `TestOriginAndFetchMetadata` | closed |
| I3 | A bearer token on a route that did not declare it (any method); cookie plus token | `token_not_allowed`, `ambiguous_credentials` | `TestWebRouteMatrix`, `TestTokensOnAllMutatingRoutes`, `TestTokenAuthenticationRules` | closed |
| I4 | IDOR and existence oracle on every `{id}` route | hidden objects answer like missing ones | `TestNoRouteIsAnExistenceOracle`: for every route with an id, an existing object the caller may not see answers exactly like a missing one, with the missing id answering 404 (a comparison where the missing id answered 403 or a validation error is not counted; each route needs at least one counted comparison, except global-only permissions which a scoped caller can never hold). Callers: viewer and operator scoped to a group, a token holder (host.read), and for owner-private drafts and tokens a second global administrator. Host, plan, run, agent, draft and token ids, `TestGroupVisibilityAndIDOR`, `TestHostVisibilityIsScopedInTheQuery`, `TestTokenIDOR` | closed |
| I5 | Cookie flags and session lifecycle | `HttpOnly`, `Secure`, `SameSite=Strict`, `__Host-` prefix, rotation, idle and absolute TTL | `TestLoginSessionAndCookie`, `TestLoginRotatesPreAuthSession`, `TestSessionIdleAndAbsoluteExpiry`, `TestLogoutRevokesAndStolenCookieFails` | covered |
| I6 | Security headers and caching on API and SPA | CSP without `unsafe-inline` for scripts, `nosniff`, `DENY`, `no-referrer`, `no-store` on JSON | `TestWebRouteMatrix` (every route), `TestSecurityHeaders`, `TestCSPNoUnsafeInlineForScripts` | closed |
| I7 | Hostile ids, queries and headers | strict parsing | `TestHostileInputNeverReachesAServerErrorOrALeak` (about 1900 probes, no 5xx, no leaked internals) | closed |
| I8 | Privilege escalation through grants, reauth skipped | reauth and in-transaction recheck | `TestSelfEscalationIsImpossible`, `TestEveryMutatingRouteIsGuarded`, `TestMutationRecheckInTransaction` | covered |
| I9 | XSS in the UI, including live SSE frames, run, host and task names, reasons and skr output | Svelte escaping only. There is no raw-HTML sink anywhere in the application source: no `{@html}`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `DOMParser`, `javascript:` URL or `eval`. `href` values are built with `encodeURIComponent`, skr output is sanitised in `TerminalPane`, and the CSP has no `unsafe-inline` for scripts. | `frontend/src/lib/security/noRawHtml.test.ts` (with a self-test of every sink form), `TestCSPNoUnsafeInlineForScripts`, e2e and axe suites | closed (#92) |

## Mutation spot-checks

Each control was broken on purpose, the named tests were run, and the change was reverted (the working tree was clean afterwards).

| # | Mutation | Failing test(s) |
| --- | --- | --- |
| M1 | `VerifyCancel` verifies with the command domain | `TestEveryMemberOfBothEnvelopesIsCoveredByTheSignature`, `TestSignaturesNeverCrossDomainsOrKeys`, `TestVectors/good-cancel` |
| M2 | `MaxTTL` 300 -> 3000 | `TestValidityWindowHasExactEdgesInBothDirections`, `TestVectors/ttl-too-long` |
| M3 | `maxAuthBody` 8 KiB -> 8 MiB | `TestEveryRouteBoundsWhatItReadsFromARequestBody` |
| M4 | migration 00015 lets the worker role read `users.password_hash` | `TestRoleGrantMatrix` |
| M5 | CSRF verification disabled | `TestWebRouteMatrix` |
| M5b | bearer tokens accepted on every route | `TestWebRouteMatrix` |
| M6 | a `password` attribute added to a log call | `TestNoSecretShapedValueIsLogged` |
| M7 | the signer ignores the host's recheck reasons | `TestToctouEveryChangeStopsEveryBoundary` (7 of 8 changes) |
| M8 | the worker ignores the host's recheck reasons | `TestToctouEveryChangeStopsEveryBoundary` (7 of 8 changes) |
| M9 | the gateway no longer refuses `event_seq` 0 | `TestEventSequenceNumbersAreBounded` (the zero cases) |
| M10 | the store bound reverted to `math.MaxInt32` (the state before this round) | `TestEventSeqIsBoundedByTheStore` (4097 stored, as an event and as a result); the gateway test did not notice |
| M11 | a scratch migration `GRANT SELECT ON sakuraops.users TO pg_monitor` (and `GRANT USAGE ON SCHEMA sakuraops TO PUBLIC`) | `TestRoleGrantMatrix` now fails; the earlier version of the test, which looked only at `sakuraops_%` grantees, passed |
| M12 | as the superuser: `CREATE ROLE sakuraops_extra` and `GRANT pg_monitor TO sakuraops_app` before the dump | `TestRoleGrantMatrix` (role and membership lines) |
| M13 | the log scanner restricted to Debug/Info/Warn/Error again | `TestLogScannerFlagsEveryLoggingForm` (10 of the 16 fixture forms: Log, LogAttrs, With in a chain or assignment, slog.Attr values) |
| M14 | `GetTaskDraft` no longer filters on the owner | `TestNoRouteIsAnExistenceOracle` (another administrator reads the draft); the earlier version, with scoped callers only, passed |
| M15 | lab leak check as before (`Bearer sk` marker, signer and CA keys only) | `TestNoSecretLeakFlagsTokensAndEveryPrivateKeyBody`: a `sot_` token and the bodies of the gateway TLS key and of the agent keys were not flagged |
| M16 | `{@html}` added to `PlanView.svelte` | `noRawHtml.test.ts` (`lib/runs/PlanView.svelte: {@html}`) |
| M17 | stream shutdown signal ignored (coordinator, on #88) | `TestRunEventsShutdownEndsStreamsButNotRequestsInFlight` |
| M18 | transient recheck returns an empty subject again (coordinator, on #88) | `TestRecheckKeepsTheCurrentSubjectOnATransientFailure`, `TestRunEventsSurviveATransientSessionRecheckFailure` |

## Where the new tests are

| Area | Tests |
| --- | --- |
| Envelope | `internal/signing/secreview_test.go` |
| Gateway: forged certificates, event sequence numbers | `internal/gateway/server/secreview_test.go` |
| Issuer socket | `internal/issuer/secreview_test.go` |
| Source scans (no spawn, no secret in logs, no SQL from strings); scanner self-test on a fixture | `internal/boundary/secreview_test.go` |
| Route table: auth, CSRF, origin, tokens, headers, body ceilings, existence oracle, hostile input | `test/integration/secreview_web_test.go` |
| TOCTOU | `test/integration/secreview_toctou_test.go` |
| Signer socket | `test/integration/secreview_overload_test.go` |
| Privilege matrix: every grantee of every ACL (relations, columns, functions, types, schemas, languages, database, default ACLs), roles, memberships | `test/integration/grants_matrix_test.go` and `testdata/role_grants.golden` |
| Store bound of `event_seq` | `test/integration/delivery_cancel_test.go` (`TestEventSeqIsBoundedByTheStore`) |
| UI: no raw-HTML sink (I9) | `frontend/src/lib/security/noRawHtml.test.ts` |
| Lab: leak check, issuer and signer outage | `test/lab/labkit/check.go`, `test/lab/scenario_test.go` |

## Rules this review adds

- **A migration that changes a grant fails `TestRoleGrantMatrix`.** Read the printed lines, make sure each is wanted, and regenerate with
  `SAKURAOPS_UPDATE_GOLDEN=1 go test -tags integration -run TestRoleGrantMatrix ./test/integration/`. The diff of the golden file is the review.
- **A new route needs no new test to be covered by the matrix**, but it must pass: authentication, CSRF/Origin for unsafe methods, the token
  rule, headers, a body ceiling (named in `bodyCeiling` if it is larger than 8 KiB), the existence-oracle rule if it names an object, and the
  hostile-input probes.
- **A new log attribute that looks like a credential** (in Debug/Info/Warn/Error and their Context variants, `Log`, `LogAttrs`, or `With`, also inside `slog.String(...)`-style attributes) fails `TestNoSecretShapedValueIsLogged` until it is added to `allowedLogAttrs` with the reason. Matching is by receiver name containing `log`; a logger held in a variable of another name is not seen, and `TestLogScannerFlagsEveryLoggingForm` documents the forms that are.
- **The privilege matrix pins roles and memberships too.** A role or a `GRANT role TO role` shows up as a `role` or `membership` line; the `it_%` roles other tests create on the shared cluster and the server's own `pg_%` memberships are not pinned. Objects owned by extensions are skipped, and the owner's own implicit entry is not listed (the `owner` lines pin the owner).
- **The hub reads agent results only through `command_results`** (NEXT-022, migrations 00019/00020): the one result that decided a command, never the
  events table, an envelope or a signature. A new hub read of agent-supplied data goes through a view of this kind and a golden-file review.
- **A new binary or dependency that links `os/exec`, plugins or debug handlers** fails `TestNoBinaryCanSpawnAProcessOrExposeADebugSurface`.

## Follow-ups

- #92 NEXT-021b: done in this PR (rows F5, F12, I9, and the route matrices over the SSE route).
- #91 hardening: done (migration 00022 removes the hub's read access on `signer_journal` and `signer_cancels`).
- #93 hardening: hub connection cap and request-rate limit, or a deployment requirement for the proxy (owner decision).
- #95 Before D1/Z/SSH and production: a separate review (docs/20, docs/17).
