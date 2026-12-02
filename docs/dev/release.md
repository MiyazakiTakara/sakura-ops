# Agent package and release artefacts (NEXT-024)

Code: `cmd/sakuraops-release` and `internal/release` (manifest, signing, verification), `scripts/release-build.sh` (the build),
`deployment/package/agent/` (what goes into the package), `tools/nfpm` (the pinned packager), `scripts/package-ci.sh`,
`scripts/package-container-check.sh`, `scripts/package-scripts_test.sh` (checks), `.github/workflows/package.yml` (CI).
Decisions: [ADR-0004](../adr/0004-agent-distribution.md) (Proposed, awaiting owner acceptance).

**What exists:** a deterministic build of the agent as `.deb` and `.rpm`, a canonical JSON manifest, an Ed25519 detached signature
over the manifest bytes, and a verifier. **What does not:** no release key (none was generated; only ephemeral keys in tests and CI),
no published artefact, no tag, no GitHub release, no repository, no installer (NEXT-025), no SBOM or provenance for the packages yet.
Nothing in this repository installs anything on the machine that runs it; the install checks run only in disposable containers in CI.

## Build, sign, verify (with an ephemeral key)

```sh
# 0. An ephemeral key for this experiment. Never keep it; never reuse it. (The release key does not exist yet: ADR-0004 section 5.)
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
`make release-tool` builds `bin/sakuraops-release` (static). `scripts/release-build.sh` needs only `go` and `find`/`touch`.

### Commands

| Command | Does |
| --- | --- |
| `scripts/release-build.sh -o DIR -v VERSION -c COMMIT -k PUBKEY [-e SDE] [-a amd64,arm64]` | Builds the agent per architecture and the deb/rpm with the pinned nfpm, then calls `manifest`. `DIR` must be empty or absent. Validates every value that reaches `-ldflags` or a file name before building. Signs nothing. |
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

No setuid or setgid file, no sudoers entry, no binary on `PATH`, no secret, no listening socket. `internal/release` pins this list
(`TestPackageLayout`) and the built deb is inspected (`TestBuiltDebContent`, `scripts/package-ci.sh`, the container script).

**The skeleton configuration.** Issue #97 (coordinator decision): the installed configuration allows exactly `agent.ping`,
`agent.version` and `linux.facts` (version 1). `agent.json` also needs a `host_id` and 1 to 8 `trust_keys` before the agent accepts it, and
neither exists before enrollment. The package ships `host_id` = the all-zero UUID and `"trust_keys": []`, so `sakuraops-agent check` and `run`
**refuse** it until the installer (NEXT-025) provisions both: the all-zero `host_id` is refused (`config: host_id is the all-zero placeholder UUID`, added in the NEXT-024 review) and so is an empty `trust_keys`. `sakuraops-agent enroll` (NEXT-023) needs that pre-provisioned configuration (docs/dev/enrollment.md) and adds only `agent_id`, the certificate and the gateway. The binary's built-in
default (simulator only) is unchanged. A test provisions the skeleton with a real-looking host id and a throwaway trust key and asserts `allow` is exactly the three actions.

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
- `TestUnitSyscallFilterCoversTheAgent`: evaluates the unit's `SystemCallFilter` lines the way systemd does (in order, `~` removes) and checks that every system call that `strace -f` records for `sakuraops-agent version`, `check`, a 2 s `run` and the test binaries of `internal/agent/action` and `internal/agent/core` is in the result. Local result: 71 distinct calls traced (the unit allows 365), 0 outside the filter.
- `TestAgentRunsWithMemoryDenyWriteExecuteAndNoNewPrivileges`: first shows that `PR_SET_MDWE` really refuses a W+X mapping in the test process, then runs `version`, `check` and a short `run` of the real binary under it. **Go allows `MemoryDenyWriteExecute=true`** (local kernel 7.0). This is the kernel property systemd requests, not a systemd run.
- `TestUnitIsAcceptedBySystemd`: `systemd-analyze verify` reports nothing about the unit.

`systemd-analyze security --offline=true` (systemd 259.9, local): overall exposure **1.3** on the staged unit and **1.6** with the unit
copied next to a dummy executable (the CI job runs the second form; its exposure is printed in the job log and the job fails above
3.0). The remaining findings are `PrivateNetwork` (the agent needs the network), `IPAddressDeny`, `PrivateUsers`, `ProcSubset`, `ProtectClock`
(deliberately not set), the `@clock` exception for `adjtimex` and the address families the agent needs. The CI job is pinned to `runs-on: ubuntu-24.04` so that
it runs systemd 255; its score will be in the job log, but **that job has not run yet, so the 255 score is not measured**.

## What the CI job (`Package`) runs

Pull requests only; pinned action SHAs; no secrets; no upload; nothing is published. In one job on `ubuntu-latest`:

1. `make package-shellcheck`, `make package-scripts-test` (the scripts against stub `getent`, `useradd`, `systemctl`; nothing is created).
2. `make release-test`: unit tests and the opt-in build tests (`SAKURAOPS_RELEASE_BUILD_TESTS=1`): two real builds with different output and temporary directories give identical manifests and packages, a different `SOURCE_DATE_EPOCH` changes them, the deb contents are listed. `SAKURAOPS_REQUIRE_UNIT_CHECKS=1` turns a missing `strace`, `systemd-analyze` or `dpkg-deb` into a failure.
3. `make nfpm-vuln`: `govulncheck -mode=binary` on the built packager.
4. `make package-ci`: ephemeral key; build two versions; verify with the Go verifier and with `openssl` (the job fails on OpenSSL < 3); negative checks on the real artefacts (changed byte, other key, downgrade, truncated or foreign signature, swapped arch, loose key mode); reproducibility; deb listing and no setuid/sudoers/PATH binary; ShellCheck; `systemd-analyze verify` and `security`; then, in disposable containers (`docker run --rm --network none`, images pinned by digest):

| Image | Package manager | Checked |
| --- | --- | --- |
| `ubuntu@sha256:261d8cb4...` (24.04) | `dpkg` | verification (Go), install, account (system UID, nologin, locked password, no sudo, no privileged group), owners and modes, no setuid, unit not enabled and no process, agent runs as the service user and refuses root, skeleton refused and accepted with a trust key (exactly three actions, state dir 0700), reinstall and upgrade keep state and edited configuration, remove keeps account and state, purge removes the configuration only |
| `oraclelinux@sha256:732d6210...` (8) | `rpm` | the same with `rpm -U`, `rpm -V`, `rpm -e` |

Before the install checks, each image runs `scripts/package-openssl-check.sh` in its own container (the only step with network, to `apt-get`/`dnf install openssl`; no secret is mounted): on Ubuntu 24.04 (OpenSSL 3.0.x) `pkeyutl -verify -rawin` must verify the signature and refuse a tampered manifest; on Oracle Linux 8 (OpenSSL 1.1.1) the same command is **asserted to fail** on the valid signature (the documented limit; the test fails if it ever works, so the docs get corrected). Hostile pre-existing accounts (login shell, supplementary `docker` group, primary gid 0) are created first and the install must be refused with nothing installed. **None of this has run yet**: it needs the CI job.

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

`tools/nfpm` pins nfpm v2.49.0 (MIT) with its own `go.sum`; `go.yaml.in/yaml/v4` is held at the already approved v4.0.0. `scripts/sbom.sh` builds the
nfpm binary and scans it with the pinned syft; `make license-check` then checks the linked set against `supply-chain/license-policy.json`
. The scan finds two detection artefacts (a JSON test fixture in `dario.cat/mergo` and a test
licence placeholder in nfpm itself) that need exceptions; they are in the policy marked **PENDING owner approval** with file hashes in
[licence-exceptions.md](licence-exceptions.md). `github.com/xi2/xz` (public domain) is in nfpm's module graph for its rpm tests only and is not linked.
`govulncheck -mode=binary` on nfpm: no vulnerability reachable.

## Installer requirements (NEXT-025)

`Verify` returns file paths, so verification and use are separate steps. The installer must copy the downloaded files into a fresh
root-owned 0700 directory, verify inside that copy, and run `dpkg`/`rpm` on the same copy; never verify in a directory another user can write.

## Pending owner decision: GHSA-8r27-mm5g-38ww (`github.com/blakesmith/ar`)

The CI job `Dependency review` fails on this advisory (high, denial of service through a negative archive-member size when **reading** an
archive). `tools/nfpm/go.mod` requires `github.com/blakesmith/ar@v0.0.0-20190502131153-809d4375e1fb` (nfpm's deb writer). Checked: the advisory has no patched
version; upstream has no tags and its `master` is that same commit; nfpm v2.49.0 is the newest nfpm; nfpm uses only `ar.NewWriter`
(`deb/deb.go`), and `govulncheck -mode=binary` on nfpm reports nothing reachable. A `replace` cannot remove the `require` line that the
dependency graph reads. **Proposal, PENDING owner approval:** allow `GHSA-8r27-mm5g-38ww` in the dependency-review step (`allow-ghsas`) with the reasons above.
No allow entry was added and the job is unchanged. Alternatives for the owner: drop nfpm and write the deb (and rpm) in-repo with the standard library, or accept the failing check.
Details: [supply-chain.md](supply-chain.md).

## Honest limits

- The release key does not exist; signing in CI proves the format, not a release process.
- Anti-downgrade protects against an old signed manifest under a raised minimum; it does not detect a withheld newer release (freeze) or a revoked key (ADR-0004 section 4).
- Reproducibility is shown for one toolchain (Go 1.27.4) and one nfpm on one machine and in CI; other toolchains give other digests.
- The manifest says nothing about SBOM, provenance or CVE scan results of the package; docs/19 asks for them before a release.
- arm64 packages are compiled only and marked untested; no arm64 binary was executed.
- Debian 12/13, Ubuntu 22.04/26.04, Oracle Linux 9 and Rocky/Alma are not exercised at all.
