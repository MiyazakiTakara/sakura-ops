# Agent package and release artefacts (NEXT-024)

Code: `cmd/sakuraops-release` and `internal/release` (manifest, signing, verification, the one package layout `layout.go`, the deb
writer `deb.go`, the rpm spec generator `rpmspec.go`), `scripts/release-build.sh` (the build), `deployment/package/agent/` (what goes into
the package, and `expected-contents.txt`, the manifest of expected contents), `scripts/package-contents-check.sh`, `scripts/package-ci.sh`,
`scripts/package-container-check.sh`, `scripts/package-scripts_test.sh` (checks), `.github/workflows/package.yml` (CI).
Decisions: [ADR-0004](../adr/0004-agent-distribution.md) (Accepted by the owner 2026-12-02, recorded on #30) and
[ADR-0005](../adr/0005-release-key-ceremony.md) (production key ceremony: policy accepted, ceremony not performed).

**Packager (changed in this review).** nfpm is gone: its dependency `github.com/blakesmith/ar` carries GHSA-8r27-mm5g-38ww and the owner
allowed no exception. The **deb** is written by `sakuraops-release deb` (about 150 lines: `archive/tar`, `compress/gzip`, the `ar` container),
because `dpkg-deb --root-owner-group` can only record root:root and the layout needs the names `sakuraops-agent` (state directory, config group)
without such an account on the build machine. The **rpm** is built by the native `rpmbuild` from a generated spec
(`sakuraops-release rpmspec`; `%attr` by name needs no account). Both read one layout, so they cannot drift apart.

**What exists:** a deterministic build of the agent as `.deb` and `.rpm`, a canonical JSON manifest, an Ed25519 detached signature
over the manifest bytes, and a verifier. **What does not:** no release key (none was generated; only ephemeral keys in tests and CI),
no published artefact, no tag, no GitHub release, no repository, no installer (NEXT-025), no SBOM or provenance for the packages yet.
Nothing in this repository installs anything on the machine that runs it; the install checks run only in disposable containers in CI.

## Build, sign, verify (with an ephemeral key)

```sh
# 0. An ephemeral key for this experiment. Never keep it; never reuse it. (No release key exists: ADR-0004 section 5, ADR-0005.)
umask 077; k=$(mktemp -d)
openssl genpkey -algorithm ed25519 -out "$k/release.key"
openssl pkey -in "$k/release.key" -pubout -out "$k/release.pub"

# 1. Build the packages and the unsigned manifest. No key is needed to build.
export SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
scripts/release-build.sh -o /tmp/dist -v 0.2.0-alpha.1 -c "$(git rev-parse --short=12 HEAD)" -k "$k/release.pub" -a amd64,arm64

# 2. Sign (the key file must be 0600/0400, owned by you, not a symlink; it is never logged).
go run ./cmd/sakuraops-release sign -dir /tmp/dist -key "$k/release.key"

# 3. Verify with the PINNED public key (never the one from the download). -min-version is required: 0.0.0-0 accepts any version.
go run ./cmd/sakuraops-release verify -dir /tmp/dist -public-key "$k/release.pub" -min-version 0.2.0-alpha.1 -arch amd64
openssl pkeyutl -verify -rawin -pubin -inkey "$k/release.pub" -in /tmp/dist/manifest.json -sigfile /tmp/dist/manifest.json.sig   # OpenSSL >= 3.0

rm -rf "$k" /tmp/dist
```

`make package-ci-local` does all of this plus the negative checks, with a key that lives only in a temporary directory.
`make release-tool` builds `bin/sakuraops-release` (static). `scripts/release-build.sh` needs `go`, `find`/`touch` and, for the rpm, `rpmbuild` (`apt-get install rpm`; `-f deb` builds the deb only on a machine without it, and the rpm checks are then **NOT RUN**).

### Commands

| Command | Does |
| --- | --- |
| `scripts/release-build.sh -o DIR -v VERSION -c COMMIT -k PUBKEY [-e SDE] [-a amd64,arm64] [-f deb,rpm]` | Builds the agent per architecture, the deb with `sakuraops-release deb` and the rpm with `rpmbuild` (clean `HOME`, `env -i`), then calls `manifest`. `DIR` must be empty or absent. Validates every value that reaches `-ldflags` or a file name before building. Signs nothing. |
| `sakuraops-release deb -stage DIR -version V -arch A -source-date-epoch N -out FILE` | Writes the deb from the stage directory and the layout. Never overwrites; refuses a bad layout (setuid, setgid, sticky, world-writable, sudoers, PATH binary, unclean path), a symlinked or oversized stage file. |
| `sakuraops-release rpmspec -stage DIR -version V -arch A -source-date-epoch N` | Prints the spec for `rpmbuild` (macros for reproducibility, `%attr` by name, scriptlets with `%` escaped). |
| `sakuraops-release manifest -dir DIR ...` | Lists the packages in `DIR` (and refuses any other entry), measures size and SHA-256, writes the canonical `manifest.json`. Starts no process. |
| `sakuraops-release sign -dir DIR -key FILE` | Re-checks the manifest and every listed file, refuses a key whose `key_id` is not the manifest's, writes `manifest.json.sig` (never overwrites). |
| `sakuraops-release verify -dir DIR -public-key FILE -min-version V [-arch A]` | Verifies as in ADR-0004 section 2. Exit 0 or 1; 2 is usage. |

The key file checks (`LoadPrivateKey`): regular file (opened with `O_NOFOLLOW`), owned by the caller, no group/other bits, at most
4 KiB, exactly one PKCS#8 `PRIVATE KEY` PEM block holding an Ed25519 key. Errors name the path and the rule, never the content.

### The manifest

Canonical form: compact JSON, member order as below, no HTML escaping, no trailing newline. `verify` refuses any deviation
(whitespace, case, order, unknown or repeated member, a second value). Example (the golden fixture in
`internal/release/testdata/manifest.golden.json`):

| Member | Meaning |
| --- | --- |
| `schema` | `sakuraops.release-manifest/v1` |
| `product` | `sakuraops-agent` |
| `version` | SemVer 2.0 without build metadata (`0.2.0-alpha.1`) |
| `source_date_epoch` | the build time every packaged file was stamped with |
| `commit` | 7..40 lower-case hex digits; also compiled into the agent (`sakuraops-agent version`) |
| `go_version` | toolchain that compiled the binary (read from the binary) |
| `key_id` | `rel-ed25519:` + 32 hex; the verifier requires it to be the pinned key |
| `artefacts[]` | sorted by `file`: `file`, `format` (`deb`/`rpm`), `os_family`, `arch` (`amd64`/`arm64`), `size`, `sha256`, `min_protocol` (`{major,minor}`: the lowest hub protocol the build talks to, from `internal/agent/transport`), `maturity` (`lab` for amd64, `build-only-untested` for arm64 and the only value arm64 may have) |

Limits: manifest 64 KiB, 16 artefacts, 256 MiB per artefact, signature exactly 64 bytes, SemVer string 64 characters.

## Package content

| Path | Owner, mode | |
| --- | --- | --- |
| `/usr/lib/sakuraops/agent/sakuraops-agent` | root:root 0755 | static, stripped, `-trimpath` |
| `/usr/lib/systemd/system/sakuraops-agent.service` | root:root 0644 | hardened unit, not enabled |
| `/usr/lib/sysusers.d/sakuraops-agent.conf` | root:root 0644 | `u sakuraops-agent - "SakuraOps agent" /var/lib/sakuraops-agent /usr/sbin/nologin` |
| `/etc/sakuraops/` | root:sakuraops-agent 0750 | |
| `/etc/sakuraops/agent.json` | root:sakuraops-agent 0640, conffile (noreplace) | skeleton: see below |
| `/var/lib/sakuraops-agent/` | sakuraops-agent:sakuraops-agent 0700 | state directory |

No setuid or setgid file, no sudoers entry, no binary on `PATH`, no secret, no listening socket. The list is pinned in three places that
must agree (`TestPackageLayout`): the layout in `internal/release/layout.go`, `deployment/package/agent/expected-contents.txt` and a literal table in the test.

**Package contents check** (`scripts/package-contents-check.sh deb|rpm PACKAGE EXPECTED VERSION ARCH`): reads a built package (`dpkg-deb -c`, `rpm -qp`, nothing is
installed or run) and compares type, mode, owner, group and path of every entry with `expected-contents.txt` (the deb's implicit `root:root 0755` parents are the only
accepted extras), the config flag (`conffiles` / `%config(noreplace)`), the scriptlets (byte-identical to the repository scripts), and it fails on any setuid, setgid, sticky bit or non-regular entry.
It is an **allowlist**: the deb control archive holds exactly `control conffiles md5sums preinst postinst prerm` and the whole control file is compared field for field with `expected-control.deb.txt` (only the `Installed-Size` number is free); the rpm must have exactly the two self-provides, exactly the `shadow-utils` and `/bin/sh` requirements besides `rpmlib(...)`, no conflicts, obsoletes, weak dependencies, triggers, file capabilities or `%verifyscript`, every scriptlet under `/bin/sh`, no postun/pretrans/posttrans, and the fixed `BUILDHOST`.
Negative tests (Go test `TestContentsCheckDeb`, `package-ci.sh`): wrong owner, group or mode, an extra file, a missing file, a config that is not a config file, another licence or dependency,
a changed scriptlet, an expected manifest that disagrees, a corrupted package, a debconf `config` member, an extra `postrm`, injected `Essential`/`Provides`/`Conflicts`/`Pre-Depends`/`Replaces`/`Breaks` fields, and (in `package-ci.sh`, rpms built from the generated spec with one line changed) extra provides, conflicts, obsoletes, requires, a trigger, a `%verifyscript`, a `%postun`, a non-`/bin/sh` interpreter, file capabilities and another build host: all refused. The unmodified variants and repacks are shown to pass, so each refusal comes from the changed property.

**Validation shared by both writers** (`ValidateMeta`, `ValidateLayout`, `ValidateScriptlets`): metadata fields are one line without `%`, description lines non-empty or `.`, dependency names plain, owners and groups match `^[a-z_][a-z0-9_-]{0,31}$`, paths satisfy `path.Clean(p) == p` and are not `/`, hook names are plain lower-case. Pre-release identifiers may not contain `-` (`1.0.0-rc-1` is refused up front, in `ParseVersion` and in `release-build.sh`, because rpm cannot take it).

**The skeleton configuration.** Issue #97 (coordinator decision): the installed configuration allowed exactly `agent.ping`,
`agent.version` and `linux.facts` (version 1); since NEXT-037 it also allows `linux.resources@2`, `linux.status@1` and `linux.updates.status@1` (six in all, D0 read-only). `agent.json` also needs a `host_id` and 1 to 8 `trust_keys` before the agent accepts it, and
neither exists before enrollment. The package ships `host_id` = the all-zero UUID and `"trust_keys": []`, so `sakuraops-agent check` and `run`
**refuse** it until the installer (NEXT-025) provisions both: the all-zero `host_id` is refused (`config: host_id is the all-zero placeholder UUID`, added in the NEXT-024 review) and so is an empty `trust_keys`. `sakuraops-agent enroll` (NEXT-023) needs that pre-provisioned configuration (docs/dev/enrollment.md) and adds only `agent_id`, the certificate and the gateway. The binary's built-in
default is no longer the simulator: since issue #105 an absent `allow` allows nothing and the simulator needs `"simulator": true` (docs/dev/simulator.md); the skeleton lists its three actions explicitly. A test provisions the skeleton with a real-looking host id and a throwaway trust key and asserts `allow` is exactly the three actions.

**Maintainer scripts** (`deployment/package/agent/scripts`, POSIX sh, ShellCheck clean): `preinstall` creates the account if it is
missing and refuses an existing one that is root-equivalent: UID 0 or outside 1..999, primary gid 0, any supplementary group (systemd applies them via initgroups), a login shell, and an existing group of that name with gid 0; `postinstall` prints one line; `preremove` runs
`systemctl disable --now sakuraops-agent.service` on removal only, when systemd is running. They never enable, start, restart or
reload anything, contain no `curl`, `eval`, `sudo` or `set -x` (a test scans for them), and there is no `postrm`: removing the package
keeps the account and the state directory, because deleting an agent identity is the explicit de-enroll step (docs/05).

## Unit hardening: what was verified and what was found

The packaged unit supersedes `deployment/systemd/sakuraops-agent.service.example` (removed). Checking the example against the real
agent found three defects that would have broken it under systemd:

| Finding | Evidence | Fix |
| --- | --- | --- |
| `adjtimex` (the agent's clock check, `cmd/sakuraops-agent/clock_linux.go`) is not in `@system-service`; the default action is SIGSYS | `strace` of the real binary lists `adjtimex`; `systemd-analyze syscall-filter` shows it only in `@clock` | allow `adjtimex` by name, **after** the denylist: `@privileged` contains `@clock`, and systemd applies the lines in order (a first version of the unit had the wrong order and the test caught it) |
| `ProtectClock=true` blocks `adjtimex` altogether ("the system calls are blocked altogether", systemd.exec(5)); an unreadable clock refuses every command | systemd.exec(5) | not set; setting the clock still needs `CAP_SYS_TIME`, which the empty bounding set removes |
| `ProcSubset=pid` hides `/proc/uptime` and `/proc/sys/kernel/random/boot_id`, which `linux.facts` and the transport read | `internal/agent/action/facts.go` | not set (`ProtectProc=invisible` stays) |

Tests (`internal/release/unit_runtime_test.go`, `package_test.go`):

- `TestUnitHardening`: every required directive is present exactly once with the exact value; `ProcSubset`, `ProtectClock`, `PrivateNetwork`, `IPAddressDeny`, `SocketBindDeny`, `Listen*`, `Environment*`, `ExecStartPre` and similar must be absent.
- `TestUnitSyscallFilterCoversTheAgent`: evaluates the unit's `SystemCallFilter` lines the way systemd does (in order, `~` removes) and checks that every system call that `strace -f` records for `sakuraops-agent version`, `check`, a 2 s `run` and the test binaries of `internal/agent/action` and `internal/agent/core` is in the result. Local result: 73 distinct calls traced (the unit allows 365), 0 outside the filter. NEXT-030 adds only `openat`, `read` and `fstatfs` style calls (no `openat2`, which systemd 239 does not know).
- `TestAgentRunsWithMemoryDenyWriteExecuteAndNoNewPrivileges`: first shows that `PR_SET_MDWE` really refuses a W+X mapping in the test process, then runs `version`, `check` and a short `run` of the real binary under it. **Go allows `MemoryDenyWriteExecute=true`** (local kernel 7.0). This is the kernel property systemd requests, not a systemd run.
- `TestUnitIsAcceptedBySystemd`: `systemd-analyze verify` reports nothing about the unit.

`systemd-analyze security --offline=true` (systemd 259.9, local): overall exposure **1.3** on the staged unit and **1.6** with the unit
copied next to a dummy executable (the CI job runs the second form; its exposure is printed in the job log and the job fails above
3.0). The remaining findings are `PrivateNetwork` (the agent needs the network), `IPAddressDeny`, `PrivateUsers`, `ProcSubset`, `ProtectClock`
(deliberately not set), the `@clock` exception for `adjtimex` and the address families the agent needs. The CI job is pinned to `runs-on: ubuntu-24.04` so that
it runs systemd 255; measured in the CI job (run for pull request #100): systemd 255.4, overall exposure 1.6 OK (threshold 3.0).

## What the CI job (`Package`) runs

**Required-check context.** Workflow `Package` (`.github/workflows/package.yml`), job id `package`, job name **`Agent package`**: the check run, and so the
status context to name in branch protection, is `Agent package` (job names are what the other required checks use too). It is stable: the name is pinned by this
document, the job runs on every pull request to `v2/native-agent-blueprint` (no path filter, so it can never be "missing"), and `make workflow-lint`
covers the workflow. Renaming the job or the workflow would silently detach it from protection: do that only together with the protection rule. Making it
required is done by the coordinator after the merge and a green run on the exact head; this pull request does not change branch protection.

Pull requests only; pinned action SHAs; no secrets; no upload; nothing is published. In one job on `ubuntu-24.04` (pinned: systemd 255 and rpm 4.18 are what is measured):

1. `make package-shellcheck`, `make package-scripts-test` (the scripts against stub `getent`, `useradd`, `systemctl`; nothing is created).
2. `make release-test`: unit tests and the opt-in build tests (`SAKURAOPS_RELEASE_BUILD_TESTS=1`): two real builds with different output and temporary directories give identical manifests and packages (deb and rpm), a different `SOURCE_DATE_EPOCH` changes them, the contents of every built package are checked against `expected-contents.txt`. `SAKURAOPS_REQUIRE_UNIT_CHECKS=1` turns a missing `strace`, `systemd-analyze`, `dpkg-deb`, `rpmbuild` or `rpm` into a failure. The job installs `strace` and `rpm` with apt on the runner (`rpm` provides `rpmbuild` and `rpm -qp`).
3. `make release-vuln`: `govulncheck -mode=binary` on the built `sakuraops-release` (the source-level `govulncheck ./...` of the Go job covers the same code).
4. `make package-ci`: ephemeral key; build two versions; verify with the Go verifier and with `openssl` (the job fails on OpenSSL < 3); negative checks on the real artefacts (changed byte in a deb, in an rpm and in the manifest, other key, downgrade, truncated or foreign signature, swapped arch, loose key mode); reproducibility (second build, `cmp` and the sha256 of every package printed); the package contents check for both formats and both architectures, with negative runs against wrong expected manifests; no setuid/sudoers/PATH binary; ShellCheck; `systemd-analyze verify` and `security`; then, in disposable containers (`docker run --rm --network none`, images pinned by digest):

| Image | Package manager | Checked |
| --- | --- | --- |
| `ubuntu@sha256:261d8cb4...` (24.04) | `dpkg` | verification (Go), install, account (system UID, nologin, locked password, no sudo, no privileged group), owners and modes, no setuid, unit not enabled and no process, agent runs as the service user and refuses root, skeleton refused and accepted with a trust key (exactly three actions, state dir 0700), reinstall and upgrade keep state and edited configuration, remove keeps account and state, purge removes the configuration only |
| `oraclelinux@sha256:732d6210...` (8) | `rpm` | the same with `rpm -U`, `rpm -V`, `rpm -e` |

Before the install checks, each image runs `scripts/package-openssl-check.sh` in its own container (the only step with network, to `apt-get`/`dnf install openssl`; no secret is mounted): on Ubuntu 24.04 (OpenSSL 3.0.x) `pkeyutl -verify -rawin` must verify the signature and refuse a tampered manifest; on Oracle Linux 8 (OpenSSL 1.1.1) the same command is **asserted to fail** on the valid signature (the documented limit; the test fails if it ever works, so the docs get corrected). Hostile pre-existing accounts (login shell, supplementary `docker` group, primary gid 0) are created first and the install must be refused with nothing installed. These container checks are **not VM evidence** (see below).

### What a container cannot show (NOT RUN until a lab VM exists)

A container is not a VM: **no systemd runs there and SELinux is not enforcing**, so the following are **NOT RUN**: enabling and starting the
unit, the unit's sandbox (`ProtectSystem`, `SystemCallFilter` and the rest) in effect on a real host, `StateDirectory=` creating or
re-owning the directory, `preremove`'s `systemctl disable --now`, behaviour after a reboot, SELinux enforcing on Oracle Linux (file contexts,
the service domain, denials), the older systemd 239 of Oracle Linux 8 ignoring newer directives, a real fresh install of the supported
matrix, outbound TLS from the hardened service. The strace test and the MDWE test approximate the seccomp part on the build machine; they do not replace it.

OpenSSL on Oracle Linux 8 is 1.1.1, which has no `pkeyutl -rawin`: the container check prints whether `openssl` verified there (INFO); the
supported way on such a host is the static Go verifier.

## Mutation checks of the verification controls

Each line was applied to the code, the tests were run, and the change was reverted. KILLED = a test failed.

| Mutation | Result |
| --- | --- |
| signature check skipped | KILLED |
| `key_id` not bound to the pinned key | KILLED |
| anti-downgrade comparison disabled | KILLED |
| artefact SHA-256 comparison disabled | KILLED |
| unlisted `.deb` allowed | KILLED |
| unlisted `.rpm`, or an upper-case `.DEB`/`.Rpm` extension, allowed | found by the review: the old code and tests missed the case-insensitive and `.rpm` forms; fixed with tests that fail on the old code |
| signature length check removed | KILLED |
| required architecture not enforced | KILLED |
| canonical-form comparison removed | KILLED |
| duplicate-key scan removed | KILLED (also removed together with the canonical comparison: KILLED) |
| strict decoder (`DisallowUnknownFields`) removed alone | SURVIVED: equivalent, the canonical comparison refuses the same input; both removed together: KILLED |
| artefact size comparison removed | SURVIVED: equivalent, the bounded hash refuses the same input (the early check only avoids hashing) |
| arm64 may claim `lab` | KILLED |
| manifest size limit in `ParseManifest` removed | KILLED |
| artefact order or duplicates not enforced | KILLED (2 mutations) |
| pinned key of the wrong size accepted | KILLED |
| key file mode, owner or symlink check removed | KILLED (3 mutations) |
| `sign` skips the artefact check, or accepts another key id, or overwrites a signature | KILLED (3 mutations) |
| a release sorts below its own prerelease | KILLED |
| unit: `adjtimex` before the denylist, `ProcSubset`, `ProtectClock`, MDWE off, extra address family, state mode 0750, `NoNewPrivileges` off | KILLED (7) |
| scripts and config: `curl` in `preinstall`, `systemctl enable` in `postinstall`, `set -x`, `/etc/sakuraops` 0755, allow-list changed | KILLED (5) |
| config: a `"gateway": null` member added to the skeleton | SURVIVED: equivalent, the agent treats null as absent |
| scripts test: uid 0 check removed, any shell accepted, `preremove` disabling on upgrade | KILLED (3) |

## Supply chain of the packager

There is no third-party packager. The deb writer is first-party code in the main module (standard library only; no new dependency),
`rpmbuild` is the distribution's tool installed with apt on the CI runner and is not part of the Go module graph. `scripts/sbom.sh` scans the built
`bin/sakuraops-release` with the pinned syft (`release-binary.cdx.json`) next to the server binary, and `make license-check` checks the linked
set against `supply-chain/license-policy.json`. The two licence exceptions that were first proposed for nfpm (`dario.cat/mergo`, `nfpm`) are **removed**
because they became obsolete (see [licence-exceptions.md](licence-exceptions.md)); the licence check fails on an exception that matches nothing.
`github.com/blakesmith/ar` and `github.com/goreleaser/*` are in no `go.mod` or `go.sum` of the repository any more (`go list -m all`).

## Installer requirements (NEXT-025)

Implemented by `deployment/enroll/sakuraops-enroll.sh` (docs/dev/enroll-script.md), which does exactly what follows.

`Verify` returns file paths, so verification and use are separate steps. The installer must copy the downloaded files into a fresh
root-owned 0700 directory, verify inside that copy, and run `dpkg`/`rpm` on the same copy; never verify in a directory another user can write.

## GHSA-8r27-mm5g-38ww (`github.com/blakesmith/ar`): resolved by removal

The `Dependency review` job failed on this advisory (high, denial of service through a negative archive-member size when reading an
archive); it had no patched version. Decision of the owner (2026-12-02, #30): **no security exception and no weakening of Dependency review**;
the dependency path (nfpm, through `tools/nfpm/go.mod`) is removed instead. `tools/nfpm` is deleted, `dependency-review` in
`.github/workflows/supply-chain.yml` is unchanged (`fail-on-severity: high`, same licence deny list, no `allow-ghsas`).

## LAB release key (offline owner procedure)

**Policy (owner decision, #30, 2026-12-02).** Releases for the lab are signed with a **separate LAB-only release signing key**, held **offline by the
owner**. It is never in the repository, in CI, in the panel, in a deployed hub, in a log or in an issue or pull request. **CI uses only ephemeral keys**:
`scripts/package-ci.sh` generates a key in a `0700` temporary directory and deletes it on exit; the Go tests use a public known-answer test key
(`vectorKey()` in `internal/release`, a published vector, not a release key) and keys generated per test. Verified for this change: no workflow
references a secret other than the default read-only token, no workflow or script contains or reads a long-lived key, and the `Package` job has `contents: read`, no secrets, no upload.
Nothing here has generated, published or used a long-lived key: **the LAB key does not exist yet; the owner creates it with the procedure below.**

**Lab trust separation.** The LAB key is trusted only by lab hosts and the lab panel/hub: its `key_id` is pinned there and nowhere else. Production hosts pin a different key,
created by the ceremony of [ADR-0005](../adr/0005-release-key-ceremony.md). The two keys have different `key_id`s, so a package signed for the lab fails
verification on a production host (`key_id` mismatch) and the other way round; there is no shared key, no cross-signing and no automatic promotion of a lab
artefact to production (a production release is rebuilt and signed under ADR-0005, never re-signed from a lab one).

**Procedure (owner, offline).** The commands are for the owner's offline machine; nothing below is run by the repository or CI.

1. **Machine.** An offline computer (network off or no network hardware, or a clean live system booted without network), OpenSSL >= 3.0 (`openssl version`), and two
   encrypted removable volumes (for example LUKS) for the key and its backup. No cloud sync, no password manager that syncs, no shell history on a networked machine.
2. **Generate.** On the offline machine, with the key volume mounted at `$V`:
   ```sh
   umask 077
   openssl genpkey -algorithm ed25519 -out "$V/sakuraops-lab-release.key"
   openssl pkey -in "$V/sakuraops-lab-release.key" -pubout -out "$V/sakuraops-lab-release.pub"
   chmod 0400 "$V/sakuraops-lab-release.key"
   ```
3. **Fingerprint.** Compute the `key_id` the manifests will carry (it must match what `sakuraops-release` prints) and the SHA-256 of the SPKI, and store both next to the public key and on paper:
   ```sh
   echo "rel-ed25519:$(openssl pkey -pubin -in "$V/sakuraops-lab-release.pub" -outform DER | tail -c 32 | sha256sum | cut -c1-32)"
   openssl pkey -pubin -in "$V/sakuraops-lab-release.pub" -outform DER | sha256sum
   ```
4. **Publish the public key only.** Copy `sakuraops-lab-release.pub` (never the `.key`) out on read-only media; pin it on the lab hosts and in the lab panel by the independent channel of ADR-0004 section 3.
   Operators compare the `key_id` shown in the panel with the paper copy.
5. **Sign.** Bring the unsigned release directory (from CI, which signs nothing, or a local build) on read-only media. Rebuild it independently on a second builder with the same `SOURCE_DATE_EPOCH` and compare the sha256 of every package and `manifest.json`;
   continue only if they are identical. **Also verify the signing tool itself**: build `sakuraops-release` independently on the second builder (`make release-tool`, static, same Go toolchain) and compare its sha256 with the binary you carry to the offline machine (`sha256sum bin/sakuraops-release`); sign only if they match, because the tool that holds the key decides what it blesses. Then:
   ```sh
   sakuraops-release sign -dir "$DIR" -key "$V/sakuraops-lab-release.key"
   ```
6. **Verify before leaving the machine.**
   ```sh
   sakuraops-release verify -dir "$DIR" -public-key "$V/sakuraops-lab-release.pub" -min-version "$MIN" -arch amd64
   openssl pkeyutl -verify -rawin -pubin -inkey "$V/sakuraops-lab-release.pub" -in "$DIR/manifest.json" -sigfile "$DIR/manifest.json.sig"
   ```
   Both must succeed. Only `manifest.json.sig` goes back to the networked side.
7. **Back up.** Copy the private key to the second encrypted volume, kept in a second physical location; check it by signing a throwaway directory from the copy and verifying with the stored public key.
   Record dates and the location of the copies (not the passphrase) in the owner's records.
8. **Compromise or loss.** Order matters. First **remove or unpin the old key on every lab host and in the lab panel**: while it is pinned, an attacker can sign a manifest for version 999.0.0 and it verifies. Only then announce a new `key_id` by the independent channel and pin the new key. **Raising the minimum version is not a revocation**: the attacker signs a higher version, and once installed it becomes the host's floor and locks out the legitimate releases. A host that took a forged high version recovers only by an explicit reinstall of a package signed by the new key with `-min-version 0.0.0-0` and the package manager's downgrade flag (`dpkg -i --force-downgrade`, `rpm -U --oldpackage`); because the attacker's code ran as root at install time, treat that host as compromised (remove the package, wipe `/var/lib/sakuraops-agent`, de-enroll and enroll again). A lab key never becomes a production key.

## Honest limits

- No release key exists (neither the LAB key nor the production key); signing in CI proves the format, not a release process. No tag, release or publication was made.
- Anti-downgrade protects against an old signed manifest under a raised minimum; it does not detect a withheld newer release (freeze) or a revoked key (ADR-0004 section 4).
- Licence: the repository LICENSE (MIT) is merged (e584536) and the packages declare MIT; they do not ship a copyright file (a possible follow-up that would change the expected contents). Third-party notices: issue #107.
- Reproducibility is shown for one Go toolchain and one `rpmbuild` (4.18 of ubuntu-24.04, in CI; locally only the deb could be built, no `rpmbuild` here); other toolchains or `rpmbuild` versions may give other digests.
- The rpm is checked on the runner (`rpm -qp`) and installed in an `oraclelinux:8` container (rpm 4.14); the deb in `ubuntu:24.04`. **Containers are not VM evidence.** Real VM installs (Ubuntu 24.04, Oracle Linux 8 with SELinux enforcing, systemd start of the hardened unit) are approved for the owner's Proxmox but no access was granted: **NOT RUN**.
- The manifest says nothing about SBOM, provenance or CVE scan results of the package; docs/19 asks for them before a release.
- arm64 packages are compiled only and marked untested; no arm64 binary was executed.
- Debian 12/13, Ubuntu 22.04/26.04, Oracle Linux 9 and Rocky/Alma are not exercised at all.
