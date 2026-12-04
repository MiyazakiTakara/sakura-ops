# Agent gateway (NEXT-017b)

The gateway is the endpoint agents connect to: a gRPC bidirectional stream (`AgentHub.Connect`) over mutual TLS 1.3. It is its
own process (`cmd/sakuraops-gateway`), with its own database role (`sakuraops_gateway`), and holds no signing or CA key
(ADR 0001/0002). Wire format: `proto/sakuraops/agent/v1/agent.proto`; semantics: `docs/13-agent-protocol.md`.

What this release does and does not do:

- Does: authenticate each connection, Hello/ServerHello with version negotiation, heartbeat and offline detection, fencing epoch,
  duplicate-stream freeze, closing streams on revocation, retirement, certificate expiry and fencing, bounded resources.
- Since NEXT-018b the gateway delivers the signed `ready` commands of the queue and ingests what agents report (section "Delivery and
  ingestion" below). The `Sink` and the lab seam remain for protocol tests only (the seam is compiled only with `-tags gatewaylab`);
  the production binary uses `Config.Commands` (`internal/gateway/sqlstore.Commands`).

## Topology and ports (Gate 3i)

Decision: **agents connect to a dedicated TCP port on which the gateway itself terminates TLS.** A load balancer or firewall may
forward that port at L4 (TCP passthrough); the gateway must see the client's TLS handshake. Reasons: the agent's identity is its
client certificate, and mTLS cannot survive an L7 (TLS-terminating) proxy unless the proxy forwards the client certificate in a
header, which would make the proxy's header the identity and the gateway's certificate checks (chain, profile, registry, expiry)
unenforceable. **L7 termination in front of the agent endpoint is unsupported and insecure.** The browser/API listener and the
agent listener are different processes on different ports. ALPN `h2` is required; a client offering only `http/1.1` is refused.

Evidence (see "Gate evidence" and `internal/agent/transport/proxy_topology_test.go`): direct connection with ALPN `h2` and TLS 1.3
(`TestALPNNegotiatesH2`), HTTP/2 over the real agent. With test-only in-process proxies on loopback:

- **L4 passthrough works.** A TCP forwarder between the real agent transport and the real gateway server: ALPN `h2`, TLS 1.3, no resumption,
  the gateway's own certificate reaches the agent, the gateway verifies the agent's client certificate (chain, profile, registry), Hello and
  heartbeats work, and a revocation closes the stream through the forwarder. The agent verifies the configured `gateway.server_name`, never the dial
  address (the forwarder's address differs; a gateway certificate with only a DNS SAN is accepted under the configured name and refused under
  `127.0.0.1` or another name).
- **L7 termination is refused (fail closed).** A TLS-terminating proxy with its own certificate is refused by the agent because the certificate is not
  signed by the pinned server CA. If an agent were misconfigured to trust the proxy CA, the gateway still refuses: the proxy has no client certificate
  or one from a CA the gateway does not trust, so no session is accepted, no gateway state is created and no application data reaches the agent.
- **ALPN.** The agent refuses a server that negotiates `http/1.1` only or no ALPN (no HTTP/2 preface is sent). The gateway refuses a client offering
  only `http/1.1` and serves no HTTP/2 to a client that offers no ALPN. A L4 forwarder cannot alter ALPN without terminating TLS, which is the case above.
- **PROXY protocol is not supported.** The gateway takes the peer address from the TCP connection only; a PROXY header ahead of the handshake is
  not a TLS ClientHello and is refused. The client IP is not needed: the agent's identity is its certificate. (A trusted proxy for the browser/API
  listener is a separate concern: NEXT-047, #36.)

Not run: a real third-party proxy (HAProxy, nginx, Envoy). No installation was authorized; the semantics above are proven with in-process stand-ins.
Owner lab QA item: idle/keepalive timeouts of a real L4 proxy against the gateway's heartbeat interval and `-max-connection-age`.

## Certificates

Two independent trust roots, deliberately:

| Direction | Signed by | Pinned by | Checked |
| --- | --- | --- | --- |
| agent -> gateway (client certificate) | the issuer's agent CA (`ca.crt`, docs/dev/issuer.md) | the gateway (`-client-ca`, 1-4 CAs) | chain to exactly the pinned CA, agent profile (CN, 2 URI SANs, clientAuth only, P-256, <= 30 days), the registry row (issuer key id + serial + agent id), not revoked, identity active, host not retired, not expired |
| gateway -> agent (server certificate) | a separate server CA | each agent (`gateway.server_ca` in `agent.json`) | chain to the pinned server CA, serverAuth, and the name in `gateway.server_name` (DNS name or IP SAN). No insecure mode, no wildcard in the configuration, no default |

A leaked client CA cannot impersonate the gateway and the server CA cannot sign agents.

Lab server certificate: `sakuraops-gateway init-tls -out-dir DIR -name gateway.lab.test,127.0.0.1 [-valid-days 30]` writes
`server-ca.crt` (pin this), `server.crt`, `server.key` (0600). It creates a fresh P-256 CA, signs the certificate and **discards the
CA key** (rotation = run again and re-pin). Production deployments bring their own PKI; the gateway accepts any serverAuth leaf
with a SAN that matches its key and is valid now.

TLS: 1.3 only, `RequireAndVerifyClientCert`, session resumption off (every connection is verified from scratch), ALPN `h2`. The
verification runs in `tls.Config.VerifyConnection`: `agentident.VerifyPeer` (exactly one certificate), then
`revocation.Lookup` (no cache), then the host id of the registry must equal the host id in the certificate. A registry error
refuses the handshake (fail closed). Lookups during handshakes are limited to 64 in flight (a storm queues, it does not exhaust
the database). In TLS 1.3 the client considers the handshake complete before the server's verdict, so a refused agent sees the
failure on its first read (the agent logs `Unavailable`).

## Process: `sakuraops-gateway serve`

```
sakuraops-gateway serve -listen ADDR -tls-cert F -tls-key F -client-ca F -database-url-file F -instance-id ID
    [-heartbeat-interval 30s] [-recheck-interval 5s] [-probe-timeout 3s] [-max-streams 4096] [-max-connection-age 24h]
```

Refuses (exit 3) when: run as root; the server key is not 0600 / not owned by the user; the server certificate is invalid or does
not match its key; the agent CA bundle is not 1-4 clean agent CAs; the database role is not `sakuraops_gateway`; the connection
table is not usable (migration 00013 missing). Exit 2 for a missing flag or an out-of-range timing.

`-instance-id` must be unique among running gateways and **stable across restarts of the same instance**: at start and at stop the
gateway marks every stream its instance id left open as closed, so a crashed instance does not leave agents looking live.

| Parameter | Default | Limit | Meaning |
| --- | --- | --- | --- |
| Hello deadline | 10 s | fixed | no Hello in time: `ProtocolError(HANDSHAKE_TIMEOUT)`, close, rejection recorded |
| heartbeat interval | 30 s | 1-45 s | advertised in `ServerHello`; agents jitter it 0.8-1.2x |
| offline after | 90 s (3 intervals) | | no heartbeat for this long: the stream is closed (`heartbeat_timeout`); the API shows `offline` |
| revocation recheck | 5 s (jittered 0.8-1x; was 15 s until 2026-11-30) | 1 s..30 s (`-recheck-interval`) | every open stream's certificate is looked up again and its fence checked |
| max frame | 256 KiB | fixed | gRPC max message size, both directions |
| max connection age | 24 h (+30 s grace) | <= 24 h | forces a re-handshake: full re-verification |
| max streams | 4096 | | over the limit: `ResourceExhausted`, nothing else changes |
| max TCP connections | streams * 1.25 + 16 | | surplus closed before any TLS work |
| per-stream inbound budget | burst 256, 50 msg/s | fixed | beyond it: `ProtocolError(RATE_LIMITED)`, close |
| outbound queue | 16 messages | fixed | a full queue (slow reader) closes the stream (`backpressure`) |
| liveness probe | 3 s | 100 ms..10 s (`-probe-timeout`) | how long an older stream of the same key has to answer before it is closed and fenced ("Freeze and recovery") |
| keepalive | server pings every 20 s (timeout 10 s); minimum client ping interval 10 s | | detects dead peers |

### When a stream is closed (reason recorded in `agent_connections.last_close_reason`)

| Event | Reason | gRPC status | Bound |
| --- | --- | --- | --- |
| certificate `NotAfter` reached | `certificate_expired` | `Unauthenticated` | a timer set to NotAfter (to the second) |
| certificate / identity revoked, host retired, certificate unknown | `certificate_revoked`, `identity_revoked`, `host_retired` | `Unauthenticated` | recheck interval (1 s..30 s, default 5 s) plus one lookup; the revocation cache is off, so nothing adds to it |
| registry unreachable at a recheck | `lookup_failed` | `Unavailable` | same (deny on error) |
| a newer epoch owns the agent (reconnect with the same boot id, or another gateway took over) | `fenced` | `Aborted` | local takeover: immediately; another instance: next heartbeat write or recheck |
| no heartbeat for 90 s | `heartbeat_timeout` | `DeadlineExceeded` | offline window |
| protocol violation (unknown message, bad field, stale epoch, oversized frame...) | `protocol_error` | `InvalidArgument` / `ResourceExhausted` | immediate. For an oversized frame the gRPC server answers `ResourceExhausted` itself and no `ProtocolError` follows |
| outbound queue full | `backpressure` | `ResourceExhausted` | immediate |
| gateway stop | `gateway_shutdown` | `Unavailable` | graceful, 10 s |

There is no push channel from the hub to the gateway: the hub commits a revocation to PostgreSQL and the gateway polls. That keeps
the gateway stateless and every replica consistent; the price is the recheck interval. A suspended host is not revoked: the stream
stays and the (lab) dispatcher refuses to send tasks to a suspended host.

## Certificate renewal (`AgentHub.Renew`, NEXT-027)

A unary call on the same mTLS listener (additive RPC; `Connect` is unchanged). The caller is the handshake certificate (re-verified and looked up again); the request carries only a CSR;
the gateway asks the issuer (`-issuer-socket`, the gateway's uid is the issuer's `-renew-uid`) with the presented certificate's agent id, issuer key id and serial. Per-agent minimum gap 5 s,
8 issuer calls in flight, CSR at most 8 KiB, fixed refusal codes (never the issuer's error text). Without `-issuer-socket` the call is `Unimplemented`. The gateway links the issuer wire client
only (`TestGatewayLinksNoHubOrKeyCode`). Design and limits: [cert-lifecycle.md](cert-lifecycle.md).

## Hello, versions, identity

`Hello` carries `agent_id` and `host_id` (field 8, added in this change; additive) which are only CHECKED against the certificate and
the registry: identity comes from the certificate alone. A mismatch closes the stream (`ServerHello(REJECTED)`,
`ProtocolError(UNAUTHENTICATED)`, `last_reject_reason = identity_mismatch`). A protocol major other than 1 gets
`ServerHello(INCOMPATIBLE_VERSION, reason)` plus `ProtocolError(INCOMPATIBLE_VERSION)`, close, `version_incompatible` recorded, and
**no epoch is assigned**. The negotiated minor is the smaller of the two (this gateway speaks 1.0). Fields are validated (lengths,
character set, counts: capabilities <= 128, resume <= 64, nonce 16-64 bytes); the connection nonce must differ from the previous
accepted one. The well-formed `action/<id>@<version>` entries of an accepted Hello are stored per agent identity, replacing the previous
set, in the same transaction (docs/dev/capabilities.md); other entries are ignored. A changed `boot_id` is recorded (`boot_changed_at`). An unknown message type (oneof unset) is a protocol error and
closes the stream: fail closed. The first frame must be Hello; an envelope with another major is refused.

## Epoch, fencing and duplicate streams

`agent_connections` (migration 00013) has one row per agent identity, changed only under a row lock. Every accepted Hello increments
`epoch` (the trigger refuses any other change). The stream remembers its epoch; heartbeats must carry it; the heartbeat write
(`UPDATE ... WHERE epoch = $e AND gateway_instance_id = $i AND stream_open`) updates no row when the stream is no longer the owner,
and the stream is closed (`fenced`). Offers carry the epoch of the stream they are sent on and the agent drops one with any other
epoch (`ProtocolError(STALE_EPOCH)`, never executed).

Two streams for one certificate (docs/13): a Hello arrives while the row says a stream is live (open and authenticated contact within
90 s). The registry (never the client) decides, in one transaction under the agent's row lock; see "Freeze and recovery" below for the
full state machine. In short: same key and same `boot_id` = the same process reconnecting, the old stream is fenced; same key and another
`boot_id` = the old stream is **probed** and either proven dead (taken over) or alive (a clone: the new stream is closed, the agent frozen);
another key = frozen as `key_conflict`, never taken over.

## Freeze and recovery (owner decision 2026-11-30, ADR 0003)

Principle: **the freeze stays fail closed, and nothing automatic ever lifts it.** What changed is that a crashed agent that restarts is no
longer mistaken for a clone when its old connection is provably dead.

Liveness probe (protocol minor 1, `LivenessProbe` hub->agent, `LivenessReply` agent->hub, docs/13): an application-level round trip with a
random 16-byte nonce on the old stream. It is answered by the agent's read loop at once, never through the command core. (HTTP/2 PING
cannot be triggered on demand through grpc-go's server API, and a TCP write to a half-open connection succeeds, so the round trip has to
be ours.) It is sent only to a stream that negotiated minor >= 1 and is held by THIS gateway process; concurrent askers share one probe.
`-probe-timeout` (default 3 s, 100 ms..10 s) bounds the wait.

Decision table (`State.Open`; all in `agent_connections` under the row lock, `last_probe_outcome`/`last_probe_at` record the probe):

| Live old stream? | Key (SPKI fingerprint) | `boot_id` | Probe | Result |
| --- | --- | --- | --- | --- |
| no (closed, or silent for 90 s) | any | any | - | accepted, epoch+1 (a freeze, if any, stays) |
| yes | different or unknown | any | none | **frozen** `key_conflict`, new stream closed (`AlreadyExists`), no takeover, ever |
| yes | same | same | none | the same process reconnecting: accepted, epoch+1, old stream fenced |
| yes | same | different | no answer within the bound (`dead`) | old stream closed (`fenced`), **new stream accepted with epoch+1, not frozen** |
| yes | same | different | answered (`answered`) | a real duplicate: **frozen** `duplicate_stream`, new stream closed, old stream kept |
| yes | same | different | cannot be probed (`not_probeable`: held by another gateway instance, minor 0, full queue, no local stream) | **frozen** `duplicate_stream`, new stream closed |

`dead` is honoured only while the row still shows the probed epoch and instance; if another connection won in the meantime the gateway
looks again (at most three rounds, then `not_probeable`). Cross-instance probing needs a hub-to-gateway channel and is not built: with several
gateway instances the safe default (freeze) applies when the old stream lives on another one.

Recovery state machine of an agent:

```
disconnected --Hello--> connected --(second connection, same key, other boot)--> probe
probe --no answer--> connected (new epoch; old stream fenced; no freeze)
probe --answered / unproven--> frozen(duplicate_stream)           connected --(live stream, other key)--> frozen(key_conflict)
frozen --stream closes--> frozen (sticky; reconnects stay frozen)
frozen --operator: clear-freeze, only when NO stream is live--> disconnected/connected (audited agent.freeze_clear, cause clear_freeze)
frozen --operator: revoke identity (audited agent.revoke, cause freeze_recovery_revoke)--> certificates dead everywhere; re-enrol a new identity
```

Operator runbook for a frozen agent (needs `enrollment.manage` and a fresh password confirmation for both actions):

1. `GET /api/v1/hosts/{id}/agent`: `connection.status = frozen`, `frozen_reason` (coarse), `freeze_cause`, `last_probe_outcome`, `last_reject_*`.
2. Decide whether a second copy of the key exists. If the key may be copied or stolen: **revoke and re-enrol** (`POST /api/v1/agents/{agent_id}/revoke`, then
   `POST /api/v1/hosts/{id}/agent-identity` and enrol again). The old certificate is useless on every gateway at the next recheck (<= recheck interval).
3. If it was a legitimate double start: stop every agent process that uses this identity, wait until the connection is `offline` (stream closed; at most 90 s
   after a crash), then `POST /api/v1/agents/{agent_id}/clear-freeze`. **While any stream is live the hub answers 409 `stream_live`** and changes nothing (the refusal is
   audited as a failure with the code `stream_live`). Start the one legitimate agent. If a clone is still running it meets the live stream and freezes the agent again.
4. `key_conflict` means a second certificate with another key for the same agent id was presented while a stream was live. Treat it as an incident: revoke.

The gateway writes no audit row (no grant on `audit_events`): `agent_connections` (reasons, probe outcome, epochs) is its record; the operator's decision is audited by the hub.

## State, API, audit

`GET /api/v1/hosts/{id}/agent` now has `connection` per identity: `status` (`online` = a stream is open and contact within 90 s,
`offline`, `frozen`), `frozen_reason`, `epoch`, `connected_at`, `last_heartbeat_at`, `boot_changed_at`, `agent_version`,
`protocol_major/minor`, `last_close_reason/at`, `last_reject_reason/at`. Time is the database's `now()`. `host.read` scoped like the
rest of the endpoint. Absent when the agent never reached the gateway.

The gateway writes **no audit event** (its role has no grant on `audit_events`); `agent_connections` is its record, including the
last close and reject reasons. The hub's operator action (clearing a freeze) is audited.

## Database role (UPGRADE STEP)

**Existing deployments must re-run `db/bootstrap/roles.sql` with a gateway password (`SAKURAOPS_GATEWAY_PASSWORD_FILE` or
`-v gateway_password=...`) BEFORE applying migration 00013.** It is idempotent; without the role 00013 fails with
`role sakuraops_gateway does not exist: run db/bootstrap/roles.sql (idempotent) before migrating` and changes nothing. The bootstrap
now refuses to run without the gateway password. `make dev-secrets` creates `gateway_password` and `gateway_database_url`.

`sakuraops_gateway` grants:

| Object | Privilege |
| --- | --- |
| `agent_certificates` | SELECT `(issuer_key_id, serial, agent_id, host_id, key_fingerprint, not_after, revoked_at, revoked_reason)` (no DER) |
| `agent_identities` | SELECT `(id, host_id, state)` |
| `hosts` | SELECT `(id, state)` (no alias, no env) |
| `agent_connections` | SELECT, INSERT, UPDATE of its columns (not `agent_id`, `host_id`, `created_at`); no DELETE, no TRUNCATE |
| everything else, `audit_events`, DDL | nothing |

The hub (`sakuraops_app`) may SELECT `agent_connections` and UPDATE `(state, frozen_reason, frozen_at)`; the guard trigger accepts exactly
one change from it: `frozen` -> not frozen with the reason cleared. The trigger also forbids rebinding, deleting, and any epoch change other
than +1, and when a stream is opened it takes `FOR SHARE` on the host and the identity (SECURITY DEFINER) and refuses a retired host
or revoked identity, so no stream opens after a revoke commits. `scripts/dev-smoke.sh` and `TestGatewayRoleGrants` check these.

The gateway links `internal/store` (the typed queries) like the hub; what it may do is bounded by the role, and by the boundary tests:
it links no hub HTTP server, signer, issuer, signing key or CA key code, and the hub, signer and issuer link no gateway or gRPC code
(`internal/boundary`).

## Agent side (`internal/agent/transport`, `sakuraops-agent run`)

`agent.json` gains an optional `gateway` object (requires `cert_file`): `address` (host:port), `server_name`, `server_ca` (absolute path).
Without it the agent runs its core and does not connect. The agent only dials out; it has no listener and never will (boundary test).
Before every attempt `config.LoadIdentity` re-verifies the certificate (chain, profile, agent_id, host_id, key, validity at that moment):
an expired, not-yet-valid or mismatched certificate is not presented, and a renewed certificate file is picked up without restart.

Per connection: Hello (capabilities `action/<id>@<v>` and `adapter/<id>@<v>`, resume summary from the core, random 32-byte nonce, the
process's random boot id) -> ServerHello (status, version, epoch, interval, max frame) -> loop: heartbeat every 0.8-1.2x interval with
`active_command_ids` from `core.Active()`; `CommandOffer` -> epoch check -> `core.Offer` -> `CommandAck`; `CancelRequest` -> `core.Cancel`;
`Drain` -> `core.Drain`; `ResultAck` -> `core.AckResult`; pending events and results from `core.Pending` are sent, and **all unacknowledged ones are
resent on every new connection** (the hub deduplicates on `(command_id, event_seq)`; only a `ResultAck` releases the spool). An unknown hub
message closes the stream and the agent reconnects.

Reconnect backoff: uniform in `[2 s, cap]`, `cap = min(60 s, 10 s * 2^attempt)` (windows 2-10, 2-20, 2-40, 2-60 s). The counter resets only after a
stream stayed established for 60 s. A first window of 8 s rather than 2 s is what spreads a fleet that lost its gateway together.

The provisional result payload is JSON `{"code","outputs"}` with `result_schema = sakuraops.agent.core-result/draft1`; since NEXT-022 the stored result is shown typed (docs/dev/facts.md) and a complete `linux.facts` result also updates the host's facts in the same transaction; the wire schema is unchanged.

## Lab runbook (loopback, fictional ids)

```
# 0. database with migrations 00001..00013 applied and the five roles bootstrapped (see database.md); hub running (any way you like)
# 1. server certificate for the gateway (CA key is discarded)
sakuraops-gateway init-tls -out-dir ./tls -name gateway.lab.test,127.0.0.1
# 2. identity for a lab host (API: POST /api/v1/hosts/{id}/agent-identity), then agent key + certificate through the issuer
scripts/lab-issue-agent-cert.sh agent.json ./issuer.sock <agent_id> ./agent.crt     # docs/dev/issuer.md
# 3. agent.json: "cert_file", "ca_bundle" (the issuer's ca.crt) and
#      "gateway": {"address": "127.0.0.1:8443", "server_name": "gateway.lab.test", "server_ca": "/abs/path/tls/server-ca.crt"}
# 4. gateway (as the sakuraops_gateway role)
sakuraops-gateway serve -listen 127.0.0.1:8443 -tls-cert tls/server.crt -tls-key tls/server.key \
    -client-ca /path/to/issuer/ca.crt -database-url-file ./gateway_database_url -instance-id gateway-lab-1
# 5. agent
sakuraops-agent run -config agent.json
# 6. watch GET /api/v1/hosts/{id}/agent -> connection.status online; revoke -> offline within the recheck interval
```

Nothing here touches a network beyond 127.0.0.1.

## Lab push seam (tests only)

`internal/gateway/server/labseam.go` (build tag `gatewaylab`) adds `LabPushOffer`, `LabPushCancel`, `LabPushDrain`, `LabPushRaw`, `LabSetSink`.
It exists so tests can push a pre-signed offer through the real stream into the real agent and have a sink stand in for the worker's
durable store. It refuses to push to a frozen agent, a host that is not active/pending, or a fenced stream, and grants no authority (the
agent verifies everything). It is not compiled into any binary: `TestGatewayLabSeamNotInProduction` checks the file set with and without
the tag, that no untagged source refers to the seam, that the release-style build contains none of its strings and that no Make target
builds with the tag. `make test` and `make test-integration` pass the tag to tests only.

**Signer binding (NEXT-015c).** The review of the gateway found that the real signer signed `agent_id = null`, which the agent core refuses by
design. The signer now reads the host's active agent identity (migration 00014, SELECT on `agent_identities (id, host_id, state)` only) and signs
it into every command (docs/dev/signing.md). The end-to-end test `TestLabEndToEndSignedCommandThroughTheGatewayToTheRealAgent` no longer signs
in the test: plan (hub API) -> real `sakuraops-signer` process (Unix socket, peer uid allow-list, the signer role) -> envelope with `agent_id` ->
real gateway stream -> real `sakuraops-agent` process pinning that signer's public key -> ack accepted, started event, result succeeded,
ResultAck; a repeat is a duplicate; after the identity is revoked through the hub API the signer refuses (`plan_stale` for the old plan,
`agent_not_enrolled` for a new one). Lab stand-ins that remain: the push into the stream (`LabPushOffer`, the dispatcher is P07) and the sink
(the worker's store).

## Delivery and ingestion (NEXT-018b)

Code: `internal/gateway/server/delivery.go`, `resultcheck.go`, `internal/gateway/sqlstore/commands.go`; migration 00018. The queue is the
`commands` table. A worker `NOTIFY sakuraops_deliver` wakes every stream of the process (`LISTEN`); **polling every 2 s is the source of
truth**. The gateway never signs and links no signing package: it sends bytes the signer produced.

**Delivery (per stream, current epoch only).** Each tick the stream reads the agent's unfinished commands, oldest first, and considers
**only the first** (one in flight, matching the agent's `max_concurrent` 1):

| Command row | Action |
| --- | --- |
| `ready` | mark `offered` (epoch, attempts + 1), then send `CommandOffer` (bytes, signature, key_id, epoch) |
| `offered`, this epoch, answer due | wait; re-offer the same bytes after 15 s without any answer |
| `offered`, older epoch (reconnect, gateway restart) | offer the same bytes again on the new epoch; the agent answers `duplicate` |
| `offered`, back-off elapsed (agent said `busy`...) | offer the same bytes again |
| `acked`, `running` | nothing to offer; a stored signed cancel is sent (and resent every 10 s while valid) |
| less than 5 s of validity left, a stored cancel, agent frozen, host not active/pending | not offered (a cancel is still sent to a frozen agent) |
| the command's action@version is not in the set the agent's ACTIVE identity reported (issue #106) | not offered: a `ready` command ends `rejected` with `capability_missing` / `capability_unknown` (a `ready -> rejected` transition that migration 00025 allows only with these reasons); an already `offered` command is left alone and not offered again. The check and the mark share one transaction that locks the command `FOR UPDATE` and the connection row `FOR SHARE` (docs/dev/capabilities.md "The guarantee, and the race with Hello") |
| the command's action is `sakura.simulator.*` and this gateway runs with `-simulator=off` (the default, issue #105) | not offered, whatever the agent reported: a `ready` command ends `rejected` with `simulator_disabled` (migration 00026 adds this reason to the `ready -> rejected` transition); an `offered` one is left alone. docs/dev/simulator.md |

The mark is **fenced in SQL**: `UPDATE ... WHERE status IN ('ready','offered') AND expires_at > now()+5s AND cancel_envelope IS NULL AND EXISTS
(agent_connections row with this epoch, this instance, stream_open, not frozen)`. A stream that lost the agent (takeover, close, freeze) marks
nothing and sends nothing; the status is marked **before** the bytes leave, so a worker's cancel of a `ready` command can never race an offer
that was already sent. An expired command is never re-signed under the same id.

**Acks.** `accepted`/`duplicate` -> `acked`. `rejected` with a policy or verification code -> command `rejected` (reason = the agent's code), the
step fails with it, no retry. Transient codes (`busy`, `spool_full`, `journal_full`, `clock_unsynchronized`, `draining`, `cancelled`) keep
the command `offered` and set `next_offer_at` (5 s x attempts, at most 30 s); the same bytes go out again while valid. A refusal without a command id
belongs to the single command offered on this epoch. `unknown_command` / `already_terminal` are answers to a cancel and are ignored.

**Ingestion.** `CommandEvent`/`CommandResult` -> one transaction under the command's row lock: insert `command_events` (PK (command, seq) = dedup;
payload <= 8 KiB JSON), move the command, compute the highest contiguous seq, commit. **Only then** a `ResultAck(highest)` is queued (for a result;
`started` is released by the cumulative ack of the result). A failed transaction sends nothing; the agent resends after reconnect. Rules:

- `event_seq` is chosen by the agent, so it is bounded: 1..4096 (`server.MaxEventSeq`). The gateway answers `invalid_field` and closes the stream
  for 0 or a larger value; the store refuses it again (error, no row) because the column is 32 bits and the highest contiguous seq is a scan over
  `1..max(seq)` (NEXT-021, F1).
- `started` moves `offered/acked -> running`, sets `started_at` and `deadline_at = now + timeout_seconds + 60 s`.
- A result moves an `offered/acked/running` command to `succeeded | failed | cancelled | unknown`; for a command that is already terminal (worker
  timeout, expiry, cancel) it is **stored as an event only**; state never moves backwards (the trigger also refuses it).
- Reports are facts of the agent, accepted from any stream of that agent (a fenced old stream may still deliver a late result); they are
  refused (not stored, not acknowledged) when the command does not exist or belongs to another agent.
- The result is checked against the action contract: schema `sakuraops.agent.core-result/draft1`, outputs declared by the contract with their
  types, no unknown members, <= 8 KiB, and a success must claim `effect none` (D0). Garbage is **stored with `rejected: <reason>` and ends the
  command `failed / result_invalid`**, never `succeeded`, and is acknowledged (so the agent stops resending it).
- Mapping: `SUCCEEDED -> succeeded`; `FAILED -> failed` (agent code); `EXPIRED -> failed expired_before_start`; `TIMED_OUT -> failed timed_out`;
  `CANCELED -> cancelled`; `UNKNOWN -> unknown` (agent code, e.g. `agent_restarted`).

Grants of `sakuraops_gateway` added by 00018: SELECT `commands (command_id, agent_id, host_id, status, envelope, signature, key_id, expires_at, created_at,
offered_at, acked_at, offer_epoch, offer_attempts, next_offer_at, started_at, deadline_at, reason, cancel_envelope, cancel_signature, cancel_key_id,
cancel_expires_at)`; UPDATE `commands (status, offered_at, acked_at, finished_at, offer_epoch, offer_attempts, next_offer_at, started_at, deadline_at, reason)`;
SELECT, INSERT `command_events`. Nothing on runs, host runs, steps, plans or audit: the gateway never writes step or run state (the worker follows the
command, docs/dev/runs.md). **UPGRADE:** apply the migration; no bootstrap change. Old gateways keep connecting but deliver nothing.

Known limitation: a command offered (never acknowledged) whose answer was lost and which the agent really executed, when the agent stays offline
past `expires_at` + 30 s, is declared `expired / command_expired_undelivered` (D0: step failed); the agent's late result is stored as an event.

## Gate evidence

See `docs/dev/spike-results.md` (rows 3d, 3e, 3i) for the status with SHA and CI run. Tests: `internal/gateway/server`
(unit, fake state), `internal/agent/transport` (client, backoff, storm, lab end-to-end with the real core), `test/integration/gateway_*`
(real PostgreSQL; real `sakuraops-gateway` and `sakuraops-agent` binaries), `internal/boundary`.

## Limits and open items

- Results are stored as `result` events and read by the hub (NEXT-022, docs/dev/facts.md); the wire schema is still `core-result/draft1`.
- Revocation latency is polling (the recheck interval, default 5 s, at most 30 s); a PostgreSQL LISTEN/NOTIFY push is possible later.
- Two database statements per open stream per recheck interval (lookup + fence check): measured below for 200 and 500 streams; a fleet of 10 000 at 5 s would be about 4 000 statements/s (extrapolation, not measured; NEXT-050 owns the production load model).
- The gateway uses the hub's `internal/store` package; a smaller store split is possible later.
- No real third-party reverse proxy was run (3i, owner lab QA item); only in-process stand-ins; metrics endpoint: later.

## Revocation recheck: measurement

Owner decision 2026-11-30: measure at a representative lab load BEFORE changing the default from 15 s to 5 s. Harness:
`test/integration/gateway_load_test.go` (`TestGatewayRecheckLoad`, build tag `integration`), opt-in because it runs for minutes and a lab number is not a
gate: `make gateway-load` (or `SAKURAOPS_GATEWAY_LOAD=1`; `SAKURAOPS_GATEWAY_LOAD_WINDOW`, `_N`, `_RECHECKS` override 60 s, `200,500`, `15s,5s`).

Method: N real gRPC/mTLS streams on loopback (test CA, one certificate per agent, rows seeded in the registry) through the REAL `server.Server`, the REAL
`sqlstore` and revocation checker against a real local PostgreSQL 18 (Unix socket, `fsync=off` test cluster), the gateway's default pool (10 connections).
Every stream sends a heartbeat every 24-36 s like a real agent. After all streams are connected and every one has been rechecked at least once, a 60 s
steady-state window counts the gateway's statements through test wrappers around the two database seams (`Checker.Lookup`, `State.Check/Heartbeat`) and
cross-checks with `pg_stat_database` (`xact_commit + xact_rollback`; `pg_stat_statements` is not available in the local cluster). Then 50 agents are revoked
in ONE transaction and the time from the commit to each client's closed stream is recorded. CPU is the whole test process (gateway plus the in-process clients,
so it overstates the gateway). Hardware: 8 vCPU Intel Xeon E5-2640 v4 @ 2.40 GHz, 15 GiB RAM, one machine for clients, gateway and PostgreSQL.
**This is a lab measurement, not a production SLA**; network latency to a remote database adds to every figure.

| Streams | Recheck | Gateway statements/s (lookup + fence + heartbeat) | PostgreSQL xacts/s | Lookup p50 / p95 / p99 / max | Process CPU | Revoke to closed p50 / p95 / max (50 streams) |
| --- | --- | --- | --- | --- | --- | --- |
| 200 | 15 s | 33.8 (13.5 + 13.5 + 6.8) | 36.2 | 0.33 / 0.51 / 0.61 / 3.78 ms | 1.9 % of a core | 5.2 / 8.4 / 13.8 s |
| 200 | 5 s | 93.8 (43.6 + 43.6 + 6.7) | 96.6 | 0.32 / 0.56 / 0.64 / 2.65 ms | 3.5 % | 1.9 / 3.6 / 4.0 s |
| 500 | 15 s | 84.4 (33.7 + 33.7 + 17.0) | 85.6 | 0.27 / 0.47 / 0.54 / 2.53 ms | 4.3 % | 5.2 / 9.2 / 14.5 s |
| 500 | 5 s | 234.1 (108.7 + 108.7 + 16.7) | 238.4 | 0.24 / 0.41 / 0.49 / 4.31 ms | 7.7 % | 2.1 / 4.2 / 4.8 s |

Regression threshold, fixed before the change: lookup p99 > 50 ms, or more than 500 statements/s at 500 agents, or a stream outliving the revocation by more than
the interval plus 2 s. At 5 s and 500 streams: p99 0.49 ms (100 times below the threshold), 234 statements/s (47 % of the budget), longest revoke-to-closed 4.8 s
(inside the 5 s interval). **No regression, so the default is 5 s.** The cost is a linear 2.8x increase of database statements (84 to 234/s at 500 agents); the
benefit is a worst-case window of a stolen, revoked certificate of 5 s instead of 15 s (measured p95 4.2 s instead of 9.2 s). The percentiles are of the revoke
instant against the next jittered recheck, so they are spread over [0, interval].

Fail closed at 5 s (`TestGatewayDBOutageFailsClosedAtFiveSeconds`, always on): the database stops accepting connections to the gateway's database and its
backends are terminated; all 20 streams are closed with `lookup_failed` within the bound (recheck + lookup timeout + 1 s; observed 3.9 s), a Hello is not accepted
meanwhile (the handshake lookup fails: deny), and a new stream is accepted again once the database is back.
