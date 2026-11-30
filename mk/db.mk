# Database targets. See docs/dev/database.md.
.PHONY: sqlc sqlc-check test-integration gateway-load

## sqlc: regenerate internal/store/dbgen from db/migrations and db/queries.
sqlc:
	$(TOOL) sqlc generate

## sqlc-check: regenerate and fail when committed generated code drifts (tracked or untracked).
sqlc-check: sqlc
	@if [ -n "$$(git status --porcelain -- internal/store/dbgen)" ]; then \
		echo "generated sqlc code is out of date; run 'make sqlc' and commit"; \
		git --no-pager status --short -- internal/store/dbgen; exit 1; fi

## test-integration: migrations, roles and /readyz against a throwaway PostgreSQL container (needs docker).
test-integration:
	$(GO) test -tags "integration gatewaylab" -race -count=1 -timeout 15m -v ./test/integration/...

## gateway-load: opt-in lab measurement of the gateway's revocation recheck (200 and 500 streams, 15 s vs 5 s; minutes; needs docker or
## SAKURAOPS_IT_LOCAL_PG_BIN). Numbers are a lab measurement, not an SLA (docs/dev/gateway.md "Revocation recheck: measurement").
gateway-load:
	SAKURAOPS_GATEWAY_LOAD=1 $(GO) test -tags "integration gatewaylab" -count=1 -timeout 30m -run 'TestGatewayRecheckLoad' -v ./test/integration/...
