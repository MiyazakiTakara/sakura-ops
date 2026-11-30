# The local full-stack lab (NEXT-020, docs/dev/lab.md). Included by the root Makefile.
.PHONY: lab-up lab-down lab-smoke lab-lint lab-test

LAB_DIR ?= bin/lab/default

## lab-up: start the whole stack as separate non-root processes on 127.0.0.1 (needs PostgreSQL binaries: SAKURAOPS_LAB_PG_BIN).
lab-up:
	scripts/lab.sh up -dir $(abspath $(LAB_DIR))

## lab-smoke: run the smoke scenario against a running lab.
lab-smoke:
	scripts/lab.sh smoke -dir $(abspath $(LAB_DIR))

## lab-down: stop the lab, keep its data (LAB_PURGE=1 deletes it).
lab-down:
	scripts/lab.sh down -dir $(abspath $(LAB_DIR)) $(if $(LAB_PURGE),-purge)

## lab-lint: shellcheck of the lab script.
lab-lint:
	shellcheck scripts/lab.sh

## lab-test: opt-in. Starts its own lab (random loopback ports, throwaway PostgreSQL, 3 real agents), runs the scenarios (real agents,
## 50 simulated agents, revocation, kill -9, gateway down, replay and tamper, network boundary and no-root checks) and removes it.
## Needs PostgreSQL server binaries (SAKURAOPS_LAB_PG_BIN or /usr/lib/postgresql/*/bin); no docker, no root. Minutes, not seconds.
lab-test:
	$(GO) test -tags lab -count=1 -timeout 25m -v ./test/lab/...
