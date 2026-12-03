# SakuraOps LAB deployment images: worker, signer, gateway, issuer, enroll and front (hub and migrator are the targets of hub.Dockerfile).
# LAB ONLY (docs/dev/lab-deploy.md): not a production image, not published, no release key, no signature.
# Build context is the repository root. Bases are pinned by digest (the tag is a comment), the same digests as hub.Dockerfile.
#
# Every runtime stage is distroless/static (no shell, no package manager), declares no USER of its own beyond the default
# non-root one (Compose sets the real uid:gid per service) and contains exactly one SakuraOps binary plus the health probe.
# No data, key, certificate or password is baked in. Socket directories exist as EMPTY directories with the right owner so that a
# fresh named volume inherits it (a named volume takes the ownership of the image directory it is mounted on).
#
# uid/gid plan (docs/dev/lab-deploy.md, "Identities"): signer 10004:10010 (group 10010 = the signer socket group, shared with
# the worker), issuer 10006:10011 (group 10011 = the issuer socket group, which the enrollment process joins),
# worker 10003, gateway 10005, enroll 10008 (the separate enrollment process, the issuer's only allowed peer), front 10009 (the TLS front). Keep these numbers in step with compose.lab.yaml (TestLabComposePolicy checks the pairing).

# --- Build: one static binary per service, built WITHOUT build tags ---
# golang:1.27.4-trixie
FROM golang@sha256:430985542100b871e108ccc00e8dcc5eef08ca14ee5825e98ebf563d8ffec4ee AS build
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY db/ ./db/
COPY schemas/ ./schemas/
COPY builtin/ ./builtin/
# No -tags: the gatewaylab seam (internal/gateway/server/labseam.go) and every other lab seam stay out of the binaries.
# The loop fails the build if a binary reports any build tag at all, and if the seam's symbols (LabPushRaw, "gateway lab seam") are in one.
RUN set -eu; \
    for b in sakuraops-worker sakuraops-signer sakuraops-gateway sakuraops-issuer sakuraops-enroll sakuraops-front sakuraops-probe; do \
      go build -trimpath -ldflags='-s -w' -o "/out/${b}" "./cmd/${b}"; \
      if go version -m "/out/${b}" | grep -Eq 'build[[:space:]]+-tags'; then echo "${b}: built with build tags" >&2; exit 1; fi; \
      if grep -aqE 'LabPushRaw|gateway lab seam' "/out/${b}"; then echo "${b}: contains the gatewaylab seam" >&2; exit 1; fi; \
    done

# Socket directories, owner and mode set here and copied with their metadata into the runtime stages.
FROM build AS dirs
RUN set -eu; \
    install -d -m 0750 -o 10004 -g 10010 /dirs/signer; \
    install -d -m 0750 -o 10006 -g 10011 /dirs/issuer

# gcr.io/distroless/static-debian13:nonroot
FROM gcr.io/distroless/static-debian13@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS signer
COPY --from=build /out/sakuraops-signer /sakuraops-signer
COPY --from=build /out/sakuraops-probe /sakuraops-probe
COPY --from=dirs --chown=10004:10010 /dirs/signer /run/sakuraops/signer
USER 10004:10010
ENTRYPOINT ["/sakuraops-signer"]

FROM gcr.io/distroless/static-debian13@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS issuer
COPY --from=build /out/sakuraops-issuer /sakuraops-issuer
COPY --from=build /out/sakuraops-probe /sakuraops-probe
COPY --from=dirs --chown=10006:10011 /dirs/issuer /run/sakuraops/issuer
USER 10006:10011
ENTRYPOINT ["/sakuraops-issuer"]

FROM gcr.io/distroless/static-debian13@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS worker
COPY --from=build /out/sakuraops-worker /sakuraops-worker
COPY --from=build /out/sakuraops-probe /sakuraops-probe
USER 10003:10003
ENTRYPOINT ["/sakuraops-worker"]

FROM gcr.io/distroless/static-debian13@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS gateway
COPY --from=build /out/sakuraops-gateway /sakuraops-gateway
COPY --from=build /out/sakuraops-probe /sakuraops-probe
USER 10005:10005
EXPOSE 8443
ENTRYPOINT ["/sakuraops-gateway"]

FROM gcr.io/distroless/static-debian13@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS enroll
COPY --from=build /out/sakuraops-enroll /sakuraops-enroll
COPY --from=build /out/sakuraops-probe /sakuraops-probe
USER 10008:10008
EXPOSE 8444
ENTRYPOINT ["/sakuraops-enroll"]

FROM gcr.io/distroless/static-debian13@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS front
COPY --from=build /out/sakuraops-front /sakuraops-front
COPY --from=build /out/sakuraops-probe /sakuraops-probe
USER 10009:10009
EXPOSE 9443
ENTRYPOINT ["/sakuraops-front"]
