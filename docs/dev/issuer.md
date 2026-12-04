# The certificate issuer, agent identity and persistent revocation (NEXT-017a)

Code: `cmd/sakuraops-issuer` (the process), `internal/issuer` (policy, service, socket server), `internal/issuer/cakey` (the CA key and its files: issuer
process only), `internal/issuer/sqlstore` (the issuer's PostgreSQL adapter), `internal/issuerwire` (wire protocol and client: no key; since issue #99 only the enrollment process `cmd/sakuraops-enroll` and the health probe link it, the hub does not),
`internal/agentident` (**verification only**: profile, strict parser, pinned roots, the `RevocationChecker` contract; the agent and the gateway link it),
`internal/agentident/agentkey` + `secretfile` (the agent's own key and CSR, key and certificate files), `internal/agents` (hub-side identity use cases),
`internal/gateway/revocation` (the gateway's database lookup), migration `00012_agent_identity.sql`. Design: ADR 0001/0002, docs/05-enrollment.md,
docs/13-agent-protocol.md ("Tożsamość i handshake"), docs/20-threat-model.md, docs/22-data-model.md.

**What exists:** a separate issuer process that holds the lab CA key and certifies an agent's public key; the identity and certificate tables; revocation that
survives restarts and is the same for every replica; the verification library; the agent's key and CSR generation and its identity check at start.
**What does not:** no gateway and no mTLS listener (NEXT-017b: Hello, heartbeat, reconnect, closing open streams on revoke), no enrollment (P08: invite, CSR claim over
HTTPS, approval UI, install), no production use, no rotation of the agent's KEY (renewal of the certificate with the same key: NEXT-027, [cert-lifecycle.md](cert-lifecycle.md)), no CRL/OCSP (the registry is the
list), no HSM, no container for the issuer in the dev Compose stack. Real certificates for real hosts are never issued by this lab issuer.

## Trust model in one picture

```
operator (browser, enrollment.manage + password)        hub (sakuraops_app)                     issuer process (sakuraops_issuer)
   POST /hosts/{id}/agent-identity  ------------------>  agent_identities INSERT + audit
                                                                                  agent host: sakuraops-agent keygen-csr -> key (0600) stays; CSR printed
   (P08 will carry the CSR; in the lab:  sakuraops-issuer request -socket S -agent-id ID -csr FILE -out CERT)
                                                                                  ---- unix socket, SO_PEERCRED allow-list ---->  validates, builds the certificate,
                                                                                                                                  signs with ca.key, INSERT agent_certificates
                                                                                                                                  + issuer_journal (one transaction)
   POST /agents/{id}/revoke  -------------------------->  identity revoked + all its certificates (trigger),
                                                           hosts.policy_rev + 1, audit agent.revoke
gateway (017b)  --- agentident.Roots.VerifyPeer + revocation.Checker.IsRevoked(issuer, serial, agent) ---> reads PostgreSQL
```

* The **hub holds no CA key and no issuance code** (`TestHubLinksNoIssuerCode`); it can create and revoke identities and read certificates, never insert or
  alter one (grants below). The **issuer holds the only CA key**, can read an identity and the minimum of a host, can insert a certificate and its journal row, and can
  update nothing: it can neither revoke nor un-revoke. The **signer** (NEXT-015b) and the issuer are different processes with different keys and roles
  (`TestIssuerLinksNoSignerCode`).
* The **agent's private key never leaves the host**: `sakuraops-agent keygen-csr` writes it to `<state_dir>/agent.key` (ECDSA P-256, 0600, never overwritten) and prints
  only a certificate request.

## CA: `init-ca`, files, custody

```
sakuraops-issuer init-ca -out-dir /absolute/dir [-name "SakuraOps lab agent CA"] [-valid-days 1825]
```

Creates `ca.key` (PKCS#8 PEM, **0600**) and `ca.crt` (0644) in the directory (created 0700 when absent), atomically (temporary file, `link`), **never overwriting**
(either file existing is a refusal), and prints only `issuer_key_id` and `not_after`. The CA is **ECDSA P-256 with an ECDSA-SHA256 signature**: the mTLS spike
(`internal/spike/mtls`) used it, every TLS 1.3 stack supports it for client authentication (Ed25519 client certificates are not universally accepted, and a single
curve keeps the verifier profile to one case), and Go's `crypto/tls` handles it natively. The CA certificate is `CA:true`, **pathlen 0**, KeyUsage certSign (+cRLSign) and
**ExtKeyUsage clientAuth only**: Go's chain verification then refuses any chain from this CA for a server purpose, so a copy of it pinned as a server root verifies nothing
(`agentident.CheckCA` demands exactly this of every pinned CA). Validity 5 years by default (1 day to 10 years).

`issuer_key_id` = `sha256:` + hex of SHA-256(CA SubjectPublicKeyInfo): it identifies the **CA key**, so it survives re-issuing the CA certificate for the same key and changes
with a new key. It is what the registry and every revocation lookup are keyed by, together with the serial (serials are unique per issuer).

**Key custody (lab).** The CA directory belongs to the user that runs the issuer; `serve` refuses (exit 3) a key file that is not a regular file, is a symlink, is not owned
by that user or has any group/world permission bit, a directory that is group- or world-writable, a certificate that is not a profile CA, expired, or not the key's, and a database
role other than `sakuraops_issuer`. Never commit it, never put it in a secret that the hub mounts, back it up like any CA key. A CA key theft lets the thief mint any identity
until the CA is replaced (below); the registry does not make a forged certificate valid (the gateway refuses a certificate the issuer's database never recorded), which is the
second line.

## Certificate profile (exact)

Built by `issuer.Template`, checked by the issuer itself before it stores anything and by every verifier (`agentident.CheckProfile`):

| Field | Value |
| --- | --- |
| Version, signature | X.509 v3, ECDSA-SHA256, issuer = the CA |
| Subject | exactly `CN=agent:<agent_id>` (no other attribute) |
| SubjectAltName | exactly two URIs, in this order: `urn:sakuraops:agent:<agent_id>`, `urn:sakuraops:host:<host_id>` (lower-case canonical UUIDs); no DNS, IP, e-mail or other names |
| KeyUsage | digitalSignature only |
| ExtKeyUsage | clientAuth only |
| BasicConstraints | present, `CA:false` |
| Other extensions | none (key identifiers allowed); any other extension, and any unknown critical one, is refused |
| Public key | the agent's, ECDSA P-256 |
| Serial | 128 random bits, never 0, rendered as 32 lower-case hex digits |
| Validity | `NotBefore` = issuing time - 1 minute (whole seconds), `NotAfter` = `NotBefore` + validity; validity 1 h to 30 days, default 7 days (`-validity`); never past the CA's own `NotAfter` |

The caller can pass **only** the agent id and a CSR. The CSR's subject, names, extensions and attributes are **ignored** (a request that asks for `CA:true`, another agent's URI,
DNS names or another subject yields a certificate identical in shape; tested). `host_id` comes from the database identity row, never from the caller. The CSR must be exactly one
`CERTIFICATE REQUEST` PEM block (at most 8 KiB, no trailing data), its **signature must verify** (proof of possession), and the key must be **ECDSA P-256**
(RSA, Ed25519, other curves: `key_type_not_allowed`).

## The issuer process

```
sakuraops-issuer serve -ca-dir DIR -database-url-file PATH -socket PATH -allowed-uid N[,M] [-direct-uid N[,M]] [-renew-uid N[,M]] [-validity 168h] [-envs lab[,prod]]
sakuraops-issuer request -socket PATH -agent-id UUID -csr FILE -out CERTFILE   # client: lab helper, goes through the socket
sakuraops-issuer info -socket PATH                                             # client: the CA certificate and issuer key id
```

No TCP listener at all. The socket is created with mode `0660`; on every accepted connection the issuer reads `SO_PEERCRED` and closes the connection **without a reply** when the
uid is not in `-allowed-uid` (required: not even the issuer's own uid is implicit). The caller is the enrollment process (`cmd/sakuraops-enroll`, uid 10008 in the lab Compose stack): list its uid and no other (not the hub's, the worker's or the gateway's); `TestEnrollProcessIsRefusedByTheIssuerForAnotherUID` shows that with another uid the certificate fetch is refused with no detail to the host. 16 concurrent connections, 10 s per request.

**Protocol.** One request and one reply per connection; each a 4-byte big-endian length (1..65536) plus JSON; strict request decoding (duplicate keys, unknown members and wrong
types are `invalid_request`):

| `op` | members | reply |
| --- | --- | --- |
| `issue` | `agent_id`, `csr_pem` | `{ok, cert_pem, chain_pem, serial, issuer_key_id, not_before, not_after}` |
| `info` | none | `{ok, issuer_key_id, chain_pem}` (the CA certificate) |
| `renew` | `agent_id`, `csr_pem`, `cert_issuer_key_id`, `cert_serial` | as `issue`. **NEXT-027**: only a `-renew-uid` peer (the gateway) may call it and it may call nothing else; bound to the presented certificate's serial, key and identity, see [cert-lifecycle.md](cert-lifecycle.md) |

A refusal is `{ok:false, code}`: `invalid_request`, `agent_not_found`, `identity_revoked`, `host_not_eligible` (host not pending/active: retired or suspended),
`env_not_allowed`, `invalid_csr`, `key_type_not_allowed`, `key_reused`, `internal_error` (never a database message).

**Why it is not an issuance oracle.** The caller cannot choose a name, host, validity, serial, extension or key usage; the only inputs that reach the certificate are the key (proved
by the CSR signature) and the identity row the database holds. An allowed caller can obtain certificates only for **existing, active identities** whose host is `pending` or `active`
and in an allowed environment (**`lab` only by default**; `-envs lab,prod` is an explicit operator decision, not made here). A key is **never issued twice** (unique key
fingerprint over non-renewal rows, across all agents; a renewal re-certifies the same key of the same agent): a lost response means a new key and request (`key_reused` otherwise); the idempotent claim belongs to P08's enrollment attempt. Concurrency
and a revoke that wins the race are settled by the database (next section). Refusals are logged (code and, when well-formed, the agent id; never the CSR) and **not**
journalled, so a caller cannot grow the database with refusals; every issuance is journalled.

## Database (migration 00012)

* `agent_identities`: `id` (= agent id), `host_id` (immutable, trigger), `state` `active|revoked` (terminal), created/revoked columns, `revoked_reason` from the closed vocabulary
  `key_compromise, host_compromise, decommissioned, replaced, registered_in_error, other`. **One active identity per host** (partial unique index); a host that is not `pending`/`active`
  gets none (trigger). No DELETE, no TRUNCATE, for any role.
* `agent_certificates` (**00029**: `renewed_from_*` and the partial unique key fingerprint, see cert-lifecycle.md): key `(issuer_key_id, serial)`; `agent_id`, `host_id` (composite foreign key to the identity's own host), `key_fingerprint` UNIQUE, `not_before/after` (<= 30 days),
  `cert_der` (public), `revoked_at/revoked_reason` (both or neither). **Append-only except the revocation pair, once**: a trigger refuses any change of another column, any change of a
  revoked row, DELETE and TRUNCATE.
* `issuer_journal`: the issuer's own append-only trail (certificate digest, key fingerprint, validity, **peer uid**); an insert trigger checks it against its certificate row. Like
  `signer_journal`, it is the issuer's audit trail.
* Revoking an identity revokes **all its certificates in the same statement** (`agent_identities_guard`, SECURITY DEFINER, fixed search_path), so neither the service nor an
  operator with `UPDATE` on the identity can revoke one without the other; the API also bumps `hosts.policy_rev` and audits `agent.revoke` in that transaction.
* **Issue against revoke.** The certificate insert trigger (SECURITY DEFINER, because the issuer has no `UPDATE` privilege and cannot lock) takes `FOR SHARE` on the host and then the
  identity and refuses an identity that is not active at that moment. Lock order everywhere: host, then identity. A concurrent revoke either waits for the issuance and then revokes the
  new certificate too, or commits first and the issuance is refused: **no live certificate can exist on a revoked identity** (race-tested: 6 issuers against a revoke, 5 rounds).
* Retiring a host revokes its active identity and certificates in the same transaction (`agent.revoke`, `cause: host_retire`), reason mapped from the retire reason.

### Grants

| Role | `agent_identities` | `agent_certificates` | `issuer_journal` | `hosts` | Other |
| --- | --- | --- | --- | --- | --- |
| `sakuraops_issuer` | `SELECT` | `SELECT, INSERT` | `SELECT, INSERT` | `SELECT (id, state, env)` | nothing else: no UPDATE/DELETE/TRUNCATE anywhere, no `FOR UPDATE/SHARE`, no audit, no DDL, no temp tables, no `CREATE ROLE`; cannot read aliases, users, sessions, plans, signer tables |
| `sakuraops_app` (hub) | `SELECT, INSERT`; `UPDATE (state, revoked_at, revoked_by, revoked_reason)` | `SELECT`; `UPDATE (revoked_at, revoked_reason)` | `SELECT` | unchanged | cannot INSERT or rewrite a certificate, cannot touch the journal |
| `sakuraops_signer` | none | none | none | unchanged | |

### UPGRADE STEP (an existing installation): re-run the bootstrap before migrating

Migration 00012 needs the role `sakuraops_issuer`, which only `db/bootstrap/roles.sql` can create (a migration cannot `CREATE ROLE`). As for 00011:

1. Provide the new password: `SAKURAOPS_ISSUER_PASSWORD_FILE` (or `-v issuer_password=...`); `scripts/dev-secrets.sh` creates `issuer_password` and `issuer_database_url`; the Compose
   `db-bootstrap` service already mounts it.
2. **Re-run the bootstrap** (idempotent; it also resets the passwords of the existing roles from their files) with a PostgreSQL superuser: `psql -v ON_ERROR_STOP=1 -d <db> -f db/bootstrap/roles.sql`.
   Without the new password it fails closed (empty or missing password is an error).
3. Then run `sakuraops-migrate up`. Without step 2, 00012 fails with `role sakuraops_issuer does not exist: run db/bootstrap/roles.sql (idempotent) before migrating`.
4. Forward-only; rollback is restore from backup. The new audit actions `agent.identity_create`, `agent.cert_issue`, `agent.revoke` widen the audit CHECK.

## Audit: who writes what

* **Hub, through `permTx`** (same transaction as the change, password confirmation required): `agent.identity_create`, `agent.revoke` (details: agent id, host id, reason, certificates
  revoked, new `policy_rev`); a refusal is audited as a failure with a fixed code. Host retire writes its own `agent.revoke` row for the cascade.
* **Issuer**: no `audit_events` access. Each issuance is one `issuer_journal` row (who: peer uid, not a person; what: digests, ids, validity; when). `agent.cert_issue` is in the audit
  vocabulary for the enrollment flow (P08), whose approval is an operator action the hub will audit.

## Revocation model and latency

The registry (PostgreSQL, the primary) is the single source of truth. There is no CRL file, no OCSP, no per-replica list. **API for the gateway (017b)**:

```go
// internal/agentident
type RevocationChecker interface {
    IsRevoked(ctx context.Context, issuerKeyID, serial, agentID string) (revoked bool, err error)
}
// internal/gateway/revocation   (implements it over internal/store; also: Lookup -> Result{Status, HostID, HostState, NotAfter, Reason})
func New(src Source, o Options{CacheTTL, Now}) (*Checker, error)
```

The gateway's sequence per connection: `agentident.Roots.VerifyPeer(cs.PeerCertificates, now)` (profile, chain of exactly two to a pinned CA, validity; it returns `AgentID`, `HostID`, `Serial`,
`IssuerKeyID`) -> `Checker.Lookup(ctx, id.IssuerKeyID, id.Serial, id.AgentID)`; **Hello's `agent_id`/`host_id` are only compared with the identity the certificate names, never trusted
by themselves**; then recheck every open stream at an interval and close it on any non-`Good` verdict.

A certificate is usable only if the row for `(issuer_key_id, serial)` exists (**an unknown certificate is refused**, whatever its signature), belongs to the presented agent id, is not
revoked, its identity is active, its host is not retired and `now < not_after`. A suspended host is **not** a revocation (the `Result` carries `HostState`; docs/13: freeze new tasks, the gateway
decides). Any lookup error means deny (`IsRevoked` returns `true` together with the error).

**Caching, bounded and off by default.** `CacheTTL` 0 (default): every call reads the database, so a revocation that commits is visible to **every replica on its next call**. An optional
cache keeps only "good" answers, at most 30 s (hard limit), never past the certificate's expiry, never refusals. **Maximum revocation latency of a replica = `CacheTTL` + the gateway's stream
recheck interval** (017b sets and documents the interval; with no cache it is the interval alone). Raising `CacheTTL` is a conscious trade of latency for database load. A flood of
handshakes with a revoked certificate costs one query each (the gateway must rate-limit by source; not here).

**Two streams for one certificate** (docs/13: freeze new tasks and review, do not evict the old one blindly) is gateway behaviour (017b, safe recovery: docs/dev/gateway.md "Freeze and recovery"); the registry gives it the serial to key on. **Production CA**: this document describes the LAB CA only. The separate production CA (offline root, online intermediate in this process, name constraints, rotation, compromise handling) is a decision record for future policy in [ADR 0003](../adr/0003-production-ca-and-agent-identity-recovery.md); production is not enabled and no production credential exists.

## Agent side

* `sakuraops-agent keygen-csr -config PATH`: needs `agent_id` in the configuration (create the identity first), a state directory that passes the usual check (0700, owned, no symlink) and
  refuses root; writes `<state_dir>/agent.key` (**never overwrites**; to start over the operator deletes it deliberately) and prints **only the CSR** on stdout.
* Configuration (`docs/dev/agent.md`): `cert_file` and `ca_bundle` (absolute paths; `cert_file` requires `ca_bundle` and `agent_id`). At start (`check`, `run`, `offer-file`) the agent verifies the
  certificate against the **pinned** bundle and the profile, that it names exactly its own `agent_id` and `host_id`, that the key in the state directory is its key, and that it is valid now.
  **Any mismatch, an expired or not-yet-valid certificate or a missing/loose key refuses the start (exit 3)** before the journal is opened. The bundle and certificate files must not be writable
  by group/others (a writable trust anchor lets another user choose what is trusted). The agent links `internal/agentident` only: no database, no hub, no issuer code, no network I/O
  (`TestAgentLinksNoHubCode`; `net` is linked only because `crypto/x509` imports it, checked, and the sources are scanned).

## Lab procedure: certifying an agent without enrollment

Enrollment (P08) is how real hosts get a certificate. In the lab, on disposable hosts only:

1. Operator: `POST /api/v1/hosts/{host_id}/agent-identity` (session, password confirmation) -> `agent_id`; put `host_id` and `agent_id` in `agent.json`.
2. Agent user: `sakuraops-agent keygen-csr -config agent.json > agent.csr`.
3. As an allowed uid: `sakuraops-issuer request -socket S -agent-id ID -csr agent.csr -out agent.crt` (this is a client of the socket; it cannot bypass any check). `scripts/lab-issue-agent-cert.sh`
   wraps steps 2-3 for a lab host. Copy `ca.crt` as the bundle; set `cert_file`, `ca_bundle`; `sakuraops-agent check -config agent.json` must print `identity: ok`.
4. Revoke: `POST /api/v1/agents/{agent_id}/revoke {"reason": "..."}`.

### Rotating the lab CA

1. `init-ca` a **new** directory (new key). 2. Pin **both** CA certificates in every agent's bundle and in the gateway's roots (`ParseRootsPEM`, up to 4). 3. Switch the issuer
(`-ca-dir` of the new CA, restart). 4. New certificates carry the new `issuer_key_id`; old ones stay valid and registered until they expire or are revoked. 5. When no live certificate of the
old issuer remains (`SELECT ... WHERE issuer_key_id = old AND revoked_at IS NULL AND not_after > now()`), remove the old CA from the bundles. A compromised CA key is removed from the
bundles at once and every identity re-certified from the new CA; the incident procedure is docs/20.

## Threats and limits

| Threat | Control | Residual |
| --- | --- | --- |
| CA key theft | separate process and DB role, 0600 + owner check, no TCP, allow-listed uid, hub/agent/gateway link no CA code (guards); the gateway refuses certificates absent from the registry | a thief of the key can sign but not register; a thief of the key **and** database write access (migrator or superuser) can do both; rotate the CA and re-certify |
| Issuance oracle | caller supplies only agent id + CSR; everything else derived from the database; existing active identity, eligible host, lab env, P-256, PoP; peer uid; strict protocol | a compromised **direct** uid (`-direct-uid`, the lab helper only; the Compose stack has none) can certify **a key of its choosing for an existing active identity**: bounded by the number of identities and by one-key-one-certificate. Every other allowed uid, the enrollment process `sakuraops-enroll` in particular, is **bound** (issue #99 review F1, migration 00028): in the same transaction as the signature an `approved` invite must have `agent_id` = the identity, its attempt's `key_fingerprint` must equal the key of the request and the attempt must have no certificate recorded yet; refusals are `no_approved_enrollment`, `enrollment_key_mismatch`, `enrollment_already_issued`. A compromised enrollment process therefore cannot get a certificate for an enrolled agent, for an identity nobody approved, or for another key than the one the operator approved by fingerprint; it can ask for the approved key's certificate once (which it would deliver anyway). Residual: the check reads committed state without a lock (an invite revoked a millisecond earlier is still seen as approved; the database guards on the identity and host still hold) |
| CSR forgery | subject/names/extensions ignored; signature verified; certificate self-checked against the profile before storage | none known |
| Key reuse / clone | unique key fingerprint across all agents; the key is generated on the host | a cloned VM carries the key and the certificate: the operator revokes (docs/05) |
| Revocation latency | database is the source; no cache by default; bounded optional cache; fail closed; unknown certificate refused | open streams are closed by the gateway's recheck (017b), until then not enforced on an established connection |
| Issue/revoke race | row locks in the insert trigger and cascade in the identity trigger; tested under concurrency | none known |
| Clock skew | `NotBefore` = now - 1 min; verifier uses its own clock; agent refuses an expired certificate at start | agent clock far behind: refuses a not-yet-valid certificate |

## Tests

Unit: `internal/agentident` (profile refusals one by one: extra/missing/wrong SAN URIs, scheme and case, CN mismatch, extra subject attribute, wrong/any/no EKU, CA:true leaf, missing BasicConstraints,
KeyUsage, expiry, not-yet-valid, foreign CA, intermediate chain, key types, extension allow-list, serial range; CA profile; bundle parsing; a real TLS 1.3 client-auth handshake with the
profile; fuzz `FuzzCheckProfile`, `FuzzParseRootsPEM`), `internal/issuer` (template exactness field by field, forged CSR ignored, every refusal, key reuse, CA near expiry, socket peer uid,
protocol strictness, no error leaks, fuzz `FuzzParseCSR`), `internal/issuer/cakey`, `internal/gateway/revocation`, `internal/agent/config`, `cmd/sakuraops-agent`, `internal/boundary`.
Integration (`test/integration/issuer_test.go`, real PostgreSQL): migration upgrade, issue for active identity and the rows it leaves, refusals, key reuse, peer uid, revoke (certificates,
policy bump, audit, final), guards (RBAC, reauth, token, hidden host), host retire cascade, role grants and triggers for every role, revocation visible across independent connections and a
separate hub instance, fail closed, issue-against-revoke concurrency, the real binaries (`init-ca`, `serve` refusals, `keygen-csr`, `request`, `check`).
