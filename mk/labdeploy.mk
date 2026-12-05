# LAB Compose deployment (NEXT-046L part A, docs/dev/lab-deploy.md). Included by the root Makefile.
.PHONY: lab-deploy-test lab-deploy-lint

## lab-deploy-lint: ShellCheck of the lab deployment scripts.
lab-deploy-lint:
	shellcheck -x scripts/lib/lab-tls.sh scripts/lab-secrets.sh scripts/lab-compose-check.sh scripts/lab-install.sh scripts/lab-bootstrap-admin.sh scripts/lab-upgrade-drill.sh

## lab-deploy-test: the docker-free checks: compose and Dockerfile policy with its negative tests, the secret generator, the health probe. The docker checks run in CI (workflow "Lab Compose").
lab-deploy-test: lab-deploy-lint
	$(GO) test -race -count=1 ./internal/labdeploy/... ./cmd/sakuraops-probe/... ./cmd/sakuraops-front/...
