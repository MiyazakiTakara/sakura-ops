# The host installer script `sakuraops-enroll.sh` (NEXT-025)

Code: `deployment/enroll/sakuraops-enroll.sh` (POSIX `sh`, ShellCheck clean, about 900 lines), tests `scripts/enroll-script_test.sh` (stubs),
`scripts/enroll-script-container-check.sh` (disposable containers, started by `scripts/package-ci.sh`). Contract: docs/05-enrollment.md.
Distribution: [ADR-0004](../adr/0004-agent-distribution.md); the signed release and the verifier: [release.md](release.md); the agent side:
[enrollment.md](enrollment.md), [agent.md](agent.md).

**Status: lab only.** It has run in CI containers (ubuntu:24.04 and oraclelinux:8, `--network none`, ephemeral key) and under stub commands. It has **not** run
on a real VM, not under a running systemd, not with SELinux enforcing, and not through a successful enrollment (see "What was and was not run").
Nothing here installs anything on the machine that runs the tests.

## What it does, in order

```
verify (copy, then verify the copy)  ->  install the package (apt/dnf, LOCAL file)  ->  write /etc/sakuraops/agent.json  ->  copy the pinned CAs
 ->  sakuraops-agent enroll (as the service account)  ->  install the enrolled configuration  ->  restorecon  ->  systemctl enable --now
```

Everything before `enroll` can be undone by the script itself; the unit is enabled **only after** enrollment succeeded and the agent's own
`check` accepts the final configuration.

## Operator procedure (lab host, as root)

Inputs, all obtained out of band and kept on the host as root-owned files (the script refuses group/world-writable inputs and symbolic links):

| Input | Option | Notes |
| --- | --- | --- |
| signed release directory | `--release-dir` | `manifest.json`, `manifest.json.sig` and the packages; **a local directory, the script downloads nothing** |
| pinned release public key | `--public-key` | PEM. The one from the independent channel (docs/dev/release.md, ADR-0004 section 3), never one from the release directory |
| minimum version | `--min-version` | anti-downgrade; required |
| verifier | `--verifier`, `--verifier-sha256` | the static `sakuraops-release` binary (`make release-tool`). Pin its SHA-256 from an independent channel; without the pin the script says the verifier is trusted as given |
| release key id | `--release-key-id rel-ed25519:...` | from the independent channel; the verified release must be signed by exactly this key. **The standard procedure is `--verifier-sha256` together with `--release-key-id`**; without them the script only prints the values and asks you to compare |
| host id and command-signing trust keys | `--host-id`, `--trust-key ID=HEX` (1 to 8) | from the invite; public values |
| controller and CA | `--controller https://HOST[:PORT]`, `--controller-ca FILE`, `--invite-id ID` | |
| gateway | `--gateway-address HOST:PORT`, `--gateway-server-name NAME`, `--gateway-ca FILE` | written by the agent into the enrolled configuration |
| enrollment token | `--token-file FILE` (root-owned 0600, one line) **or** the terminal prompt | never argv, never environment |

```sh
# 1. Look first. Changes nothing (works as a normal user, with less information).
sudo sh /root/sakuraops/sakuraops-enroll.sh --check --release-dir /root/rel --public-key /root/release.pub --min-version 0.2.0 --verifier /root/sakuraops-release \
     --controller https://ops.example --controller-ca /root/controller-ca.crt
# 2. Enroll. It prints the plan and asks to confirm. The token is asked on the terminal (no echo, by this script; the agent never gets the terminal).
sudo sh /root/sakuraops/sakuraops-enroll.sh --release-dir /root/rel --public-key /root/release.pub --min-version 0.2.0 --verifier /root/sakuraops-release --verifier-sha256 HEX \
     --host-id UUID --trust-key ID=HEX --controller https://ops.example --controller-ca /root/controller-ca.crt --invite-id INVITE \
     --gateway-address gw.example:8443 --gateway-server-name gw.example --gateway-ca /root/gateway-ca.crt
# 3. The console shows the release key id (compare it with the release owner's copy) and, later, the host key fingerprint:
#    the administrator types THAT fingerprint into the panel's approval. Never copy it from a message or the panel.
```

For automation: `--yes --token-file /root/token` (`--yes` is refused without a token file or `--resume`: there is no terminal to ask on). The delivering
process removes the token file; the script never deletes the original and only keeps a private copy while the agent runs.

`--install-only` stops after the package and the configuration (no enrollment, nothing enabled); a later run without it enrolls and needs no release input.

## Design decisions

* **POSIX `sh`, not bash.** It runs under dash (Ubuntu) and Oracle Linux's `/bin/sh` and needs nothing but coreutils, util-linux (`runuser`, `flock`) and the package
  manager. The token prompt is done by the script with `stty -echo` and `read` (not by the agent, which would otherwise inherit root's terminal and could inject input into it with TIOCSTI): the token lives in one shell
  variable, goes to the account's 0600 file through a pipe (`printf` is a builtin, so it is on no command line) and the variable is cleared; echo is restored on every exit path. The script has no `eval`, no unquoted expansion, no `curl | sh`, no `set -x`; a test scans the code for these and for `setenforce`, `semanage`,
  `semodule`, `chcon`. `PATH` and `LC_ALL` are fixed at the top; `ENV`, `BASH_ENV`, `LD_*` are unset. The only inputs are options (validated by pattern, paths must be
  absolute) and files; no environment variable influences it. The three test seams (`ROOT`, `SAFE_PATH`, `ROOT_UID`) are constants that the test harness rewrites in a copy
  (the harness proves the copy differs in exactly those three lines).
* **Verification: the Go verifier, not openssl.** `sakuraops-release verify` checks the pinned key id, the signature, the minimum version, the architecture, the canonical form and every artefact
  digest (ADR-0004 section 2). Reproducing that in shell would need a JSON parser; `openssl pkeyutl -rawin` does not exist on Oracle Linux 8 (OpenSSL 1.1.1, docs/dev/release.md). The
  verifier is therefore an operator-supplied input. The chicken-and-egg problem (who verifies the verifier?) is stated, not hidden: the script prints the verifier's SHA-256, and
  `--verifier-sha256` pins it from an independent channel.
* **Copy, verify the copy, install the copy** (docs/dev/release.md, "Installer requirements"): the release directory, key and verifier are copied into a fresh root-owned 0700 directory under
  `/var/tmp`; only regular files are accepted; the package manager installs the verified copy.
* **Local file only; no network fetch.** `apt-get install FILE` (sandbox user root, so the 0700 copy is readable) and `dnf install --disablerepo='*' FILE` (dependencies come only from what
  the host already has: `shadow-utils` and `/bin/sh`; no repository is consulted, nothing is downloaded). The rejected alternative was an https-with-pinned-hash download option: it adds a network path, a redirect
  policy and a proxy question for no gain in a lab where the owner places the files. The package manager's own signature check is not used (the packages are not GPG signed;
  ADR-0004 decides the manifest signature is the trust root).
* **Supported matrix = tested matrix.** Ubuntu 24.04 (deb) and Oracle Linux 8.x (rpm), amd64. Anything else, and arm64 (`build-only-untested`), is refused with exit 3 and the reason; `/etc/os-release` is read as data
  (two keys, validated), never sourced.
* **The agent never runs as root and cannot write `/etc/sakuraops`** (0750 root:sakuraops-agent). `sakuraops-agent enroll` rewrites the configuration it is given with a temp file and a rename, which needs a writable
  directory. This was found while writing the script and is **a gap in the NEXT-023 design that the script works around**: the agent enrolls against a private 0600 copy in its own state directory
  (`.enroll-config.json`) and the script installs the result root-owned (`root:sakuraops-agent 0640`, atomic rename) **after comparing it** (see "Trust boundary with the service account"). Certificate
  and CA are in the state directory (absolute paths in the config), so nothing else moves. The token is handled the same way: the agent demands its own file (owner = agent, 0600), so a copy is created for the duration of the call and removed (on error, on every handled signal and at the next run).

## Trust boundary with the service account (review of #120)

The service account owns `/var/lib/sakuraops-agent` and must be assumed compromisable; the script runs as root. Therefore:

* **Root never opens, removes, copies into or chowns a path in the state directory by name.** Staging is done AS the account (`runuser -s /bin/sh -c`, clean environment, `/dev/null` as stdin): `rm -f` then
  `set -C; umask 077; cat >FILE` for the token and the config copy; the result is read back with `cat` run as the account into a root-owned file. A symbolic link planted by the account is therefore
  followed (if at all) with the account's own rights. Tests plant links at the token and config paths and show that no file outside the state directory changes in content or mode, that no `chown` names a path in it, and that a link to a root-only file never
  reaches `agent.json`; the container check does it with the real account.
* **The configuration the agent wrote is compared before root installs it.** Both files are compared whitespace-free, member by member in the agent's order: only `agent_id` (a lower-case UUID), `cert_file`
  and `ca_bundle` (the two fixed paths in the state directory) and `gateway` (exactly the three values given on the command line) may differ from the provisioned file. Any other change (allow-list, trust keys, simulator,
  state directory, host id, limits) refuses the install, keeps the old configuration and exits 1. The expected shape is a captured output of the agent's own `rewriteConfig`, so a format change in the agent fails the comparison closed.
* **Inputs are code and data that root reads: owner, mode and parent directories.** The verifier, public key, CA files and token file must be regular files owned by root, not group/world-writable; the whole directory chain of each
  (and the release directory) must be root-owned, real directories not writable by group or others (a sticky directory like `/tmp` is accepted), like ssh StrictModes. Then the files are copied before use.
* **`--check` runs the verifier under the same rules** (owner, mode, directory chain, `--verifier-sha256`, `--release-key-id`) and, when root, as `nobody` with no stdin and a clean environment; inputs that `nobody` cannot read make the check fail.
* **Signals.** HUP, QUIT, PIPE, INT and TERM run the cleanup (staged token and config removed as the account, echo restored, a rollback if one applies). A SIGKILL cannot be handled: the next run removes a stale `.enroll-token` and `.enroll-config.json` as the account before doing anything else.
* **The run lock is not inherited** by the account's processes.
* **Config content.** `host_id`, `trust_keys` (1 to 8), `agent_id` empty, `allow` exactly `agent.ping@1`, `agent.version@1`, `linux.facts@1`, `linux.resources@2`, `linux.status@1`, `linux.updates.status@1` (an existing `agent.json` is never rewritten, docs/dev/agent.md), `simulator: false`, `max_concurrent: 1`, `max_skew_seconds: 30`. Nothing
  else can be set from the command line: no arbitrary action, no systemd option, no URL payload. The controller must be a plain `https://host[:port]`; the agent pins TLS to the given CA with no system roots.
* **Fingerprint.** The agent prints it on the script's console (the script does not capture or reformat it). The script additionally prints the release key id that verified the package
  (compare with the release owner's copy) and the package SHA-256.
* **Lock.** One run at a time (`flock` on `/run/sakuraops-enroll.lock`; a lock file in tmpfs is the one thing a run touches before it decides).

## `--check` (changes nothing)

Reads and prints: distribution and version, package format, architecture, whether systemd is running, SELinux mode (`getenforce`), free space (`/usr`, `/var`, need 64 MiB each), the service account
(absent / ok / unsafe, same rules as the package `preinstall`), the installed agent (version) and package, the configuration state (`missing`, `skeleton`, `provisioned`, `enrolled`, `invalid`), a saved
enrollment attempt, the key file, whether the unit is enabled and active, and, given `--controller` and `--controller-ca`, whether the enrollment endpoint answers TLS **pinned to that CA**
(`curl --proto =https --tlsv1.2 --cacert CA --noproxy '*' --max-redirs 0`, one request, no body; skipped with a note when curl is absent: the agent pins TLS itself anyway). Given the release inputs it verifies the
release in place (an install copies first). Exit 0 when every requirement is met, 3 otherwise; it creates no file, no temporary directory and takes no lock. A test compares a hash of the whole root tree before and after.
Without root it cannot read the configuration (group-readable by the service account) and says so.

## Idempotence and partial states

| State found | What happens |
| --- | --- |
| enrolled, unit enabled and active | "already enrolled ... nothing changed", exit 0. Needs no release input. A different `--host-id` is a conflict (5) |
| enrolled, unit not enabled or not active | recovery: restorecon, agent `check`, enable and start; **no new enrollment** |
| package installed, configuration still the skeleton | provision, then enroll |
| provisioned for the same host and keys | reuse, then enroll |
| provisioned for another host or other keys | conflict (5); never overwritten (the way out is `--uninstall --purge`) |
| a saved enrollment attempt (`enroll-attempt.json`) | conflict (5) unless `--resume`; `--resume` runs the agent without a token (it continues with the attempt credential) |
| `--resume` with no saved attempt | conflict (5) |
| `agent.key` without a saved attempt | conflict (5): the agent never overwrites a key |
| a binary at `/usr/lib/sakuraops/agent/sakuraops-agent` the package manager does not own | conflict (5): an independent installation is never touched |
| the packaged binary or unit modified (`dpkg --verify`, `rpm -V`) | conflict (5) |
| the configuration is refused by `sakuraops-agent check` | conflict (5) |
| a pre-existing `sakuraops-agent` account that is root-equivalent | requirement not met (3), before anything changes |

An installed version that differs from the release is never upgraded or downgraded by this script (upgrades are a separate process, ADR-0004); the script does not compare versions of installed
packages, it verifies the release against `--min-version` only when it installs.

## Rollback

* Failure **before** the agent is run (package manager, configuration, CA copy, restorecon, agent check) and the package was installed **by this run**: the package is removed again (`apt-get remove` or `dnf remove`, never purge: the configuration, which holds nothing secret, and the state stay;
  the account stays too, the package scripts keep it on purpose). If that removal fails the exit code is 7 and the message says what to remove by hand.
* Failure **during or after** the agent ran: **nothing is rolled back that a resume needs** (the invite may be consumed; the key and the attempt are in the state directory). The unit is not enabled; the message says to run
  again with `--resume`. The staged token copy and the staged configuration are always removed.
* The unit failed to start: it is disabled again, enrollment is kept, and a rerun recovers it. On Enforcing hosts an AVC mentioning `sakuraops` found by `ausearch` is reported as a **policy decision**: no module is built,
  nothing is set permissive.
* `--uninstall`: asks to confirm, `systemctl disable --now sakuraops-agent.service` (only that unit), removes the package, **keeps** the configuration, the state directory (key, certificate), the CA copies and the
  account, and states that the host is still enrolled centrally and must be revoked or retired in the panel.
* `--uninstall --purge --confirm-purge purge-HOSTID`: additionally deletes `/etc/sakuraops`, `/var/lib/sakuraops-agent` and the account (and its group). The phrase contains the host id read from the configuration, so
  a copied command cannot purge the wrong host; on a terminal it is typed. A root-equivalent account of that name is never deleted. If the host id cannot be read from `agent.json` (or `agent.json.rpmsave`) the purge is refused rather than falling back to a fixed phrase. Nothing else on the host is touched.
* On rpm an edited `agent.json` is moved to `agent.json.rpmsave` by `rpm -e`; `--uninstall` (without purge) moves it back, so "configuration kept" is true on both formats (asserted in the container check).

## SELinux

The script never calls `setenforce`, `semanage`, `semodule`, `checkmodule` or `chcon` (a test fails if any appears in the code). On Enforcing and Permissive hosts it runs `restorecon -R` on
`/usr/lib/sakuraops`, `/etc/sakuraops`, `/var/lib/sakuraops-agent` and the unit file (default file contexts from the host's own policy) after the configuration is written, after the CA copies and after the enrolled configuration is installed; Enforcing
without `restorecon` is a requirement failure. After a start on an Enforcing host it prints the process label (`ps -Z`) and does **not** assert it. ADR-0004 section 9 expects `unconfined_service_t`; that expectation is
**unverified until a real Oracle Linux 8 VM in enforcing mode runs this** (NOT RUN). If the agent is denied there, a custom policy module (`sakuraops_agent_t`, planned in ADR-0004) becomes necessary; that is a material
decision for the owner and is not made here.

## Exit codes

`0` done or nothing to do; `1` failed (rolled back or left recoverable, message says which); `2` usage (also: no terminal and no token file, an unconfirmed plan); `3` requirement missing (including a token file with the
wrong mode, owner or shape, and an unsupported distribution); `4` TLS or API failure of the enrollment (agent exit 4); `5` conflict with an existing state; `6` invite rejected, expired or used (agent exit 6); `7` rollback incomplete;
`8` release verification failed. Exit 1 is an addition to the list in docs/05 (a runtime failure that is none of the others). An unreadable SELinux mode (neither `getenforce` nor `/sys/fs/selinux/enforce` gives 0/1/Enforcing/Permissive/Disabled) is a requirement failure (3), not a pass; without `getenforce`, `/sys/fs/selinux/enforce` is read.

## Secrets

The token is read by the agent from the terminal, or from a private copy (0600, agent-owned, in its 0700 state directory) of the operator's 0600 root-owned file; it is on no command line, in no environment and in no output
(tests assert it for every path, and `--token VALUE` is refused with a usage error that does not echo it). The script prints the shape check result, never the content. The verifier output and the release key id are public.

## What was and was not run

| Item | Result |
| --- | --- |
| ShellCheck (`make package-shellcheck`, includes `A && B \|\| C`) | run, clean |
| Stub tests (`make package-scripts-test`, `scripts/enroll-script_test.sh`): `--check`, usage, bad signature/wrong key/downgrade/digest (stub verifier), token file mode/symlink/shape, no TTY, unsupported distro/arch, Enforcing without restorecon, unsafe account, full path on Ubuntu (deb) and Oracle Linux (rpm; Enforcing and Permissive), idempotent rerun, enrollment failure and `--resume`, conflicts, modified binary, rollback before the agent, start failure and recovery, AVC report, uninstall, purge | run, see the job log for counts |
| Real script in `ubuntu:24.04` and `oraclelinux:8` containers (CI job `Agent package`): real verifier with negative runs (wrong key, downgrade, tampered signature, manifest and package, wrong verifier pin), real `apt-get`/`dnf` install of the local package, real maintainer scripts, real agent `check` on the written configuration, modified-binary refusal, real agent `enroll` up to a closed endpoint (exit 4, staged token consumed and removed, nothing enabled), uninstall, purge | CI only (no docker on the author's machine) |
| Successful enrollment through the script (claim, approval, certificate) | **NOT RUN.** The flow itself is covered by `make lab-test` (docs/dev/enrollment.md); the script's success path is covered with a stub agent |
| `systemctl enable --now` on a running systemd, the unit under its sandbox, reboot | **NOT RUN** (containers have no systemd; `systemctl` is a recording stub there) |
| SELinux Enforcing, `restorecon` on real labels, the service domain, AVC | **NOT RUN** (no VM) |
| Token prompt on a pseudo-terminal (`script(1)`), stub agent | run in the stub tests: the script prompts, the agent sees no tty on stdin, the typed token is not echoed |
| Token prompt on a real console through the real `runuser` and the real agent | **NOT RUN** |
| Oracle Linux 8 `runuser`, `dnf` behaviour on a host with repositories, Ubuntu 22.04 / 26.04 / Debian / OL9 / arm64 | **NOT RUN** / refused by the script |

## Deviations from the texts of ADR-0004 and docs/05 (for the owner to accept or reverse)

* ADR-0004 and docs/05 say the installer "fetches the file from the panel". This script takes a **local** release directory instead (the owner places the files; nothing is downloaded). Adding a strict
  https-with-pinned-hash fetch later is possible; it was left out as an additional network path with no lab need.
* docs/05 proposes `/var/lib/sakuraops-enroll` for installer state and a "managed marker". Not implemented: the state is recognised from what already exists (package ownership, configuration, the agent's own
  attempt file, key and certificate), which cannot drift from reality the way a marker can. Only a lock file in `/run` is created.
* docs/05 lists `--non-interactive`; the script has `--yes` (plus `--token-file` or `--resume`) for the same purpose.
* ADR-0004 asks for "a custom policy if needed": none is created here (see SELinux).

## Known limits

* Not a package upgrade tool. No certificate renewal or revoke (NEXT-027). The panel wizard that builds this script's command line from the hub's data is [add-server-wizard.md](add-server-wizard.md) (NEXT-026); the script itself is unchanged.
* The verifier is trusted as given unless `--verifier-sha256` is used.
* Two administrators or tools running it concurrently are serialised by the lock; another tool editing `/etc/sakuraops` during a run is not defended against beyond the atomic rename.
* The release directory is copied wholesale (at most 40 files); a large release directory costs disk in `/var/tmp` (the 64 MiB free-space check is a floor, not a computation).
