# Release artefact targets (NEXT-024, docs/dev/release.md). Included from the root Makefile.
# Nothing here publishes, tags, uploads or installs anything on the machine that runs it.

.PHONY: release-tool release-test package-scripts-test package-shellcheck package-ci package-ci-local nfpm-vuln

## release-tool: build bin/sakuraops-release (static).
release-tool:
	CGO_ENABLED=0 $(GO) build -trimpath -o bin/sakuraops-release ./cmd/sakuraops-release

## release-test: unit tests plus the opt-in build tests (compile the agent, run the pinned nfpm, build twice and compare).
## SAKURAOPS_REQUIRE_UNIT_CHECKS=1 turns a missing strace, systemd-analyze or dpkg-deb into a failure instead of a skip.
release-test:
	SAKURAOPS_RELEASE_BUILD_TESTS=1 $(GO) test -race -count=1 ./internal/release/... ./cmd/sakuraops-release/...

## package-scripts-test: the maintainer scripts against stub getent, useradd and systemctl (no account is created).
package-scripts-test:
	sh scripts/package-scripts_test.sh

## package-shellcheck: ShellCheck for the package scripts and the CI scripts of this feature.
package-shellcheck:
	shellcheck -s sh deployment/package/agent/scripts/*.sh scripts/package-scripts_test.sh scripts/package-container-check.sh scripts/package-openssl-check.sh
	shellcheck -s bash scripts/package-ci.sh scripts/release-build.sh

## package-ci: build, sign (ephemeral key), verify, inspect and install in disposable containers (needs docker, openssl 3, dpkg-deb).
package-ci:
	bash scripts/package-ci.sh

## package-ci-local: the same without containers (container checks print NOT RUN).
package-ci-local:
	bash scripts/package-ci.sh --no-containers

## nfpm-vuln: govulncheck on the built packager binary (the supply-chain job builds it into bin/tools/nfpm).
nfpm-vuln:
	cd tools/nfpm && $(GO) build -trimpath -o $(CURDIR)/bin/tools/nfpm github.com/goreleaser/nfpm/v2/cmd/nfpm
	$(TOOL) govulncheck -mode=binary bin/tools/nfpm
