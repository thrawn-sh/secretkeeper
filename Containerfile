# Build stage
# Base images are pinned by digest (tag kept for readability).
FROM docker.io/library/golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod go.sum ./
# Separate layer: dependencies are only re-downloaded when go.mod/go.sum change.
# Modules are verified against go.sum.
RUN go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
# Reproducible build; the same script is used for local builds.
COPY scripts/build-binary.sh ./
ARG VERSION=dev
RUN VERSION="${VERSION}" sh build-binary.sh /out/secretkeeper

# Runtime stage: the static binary and the CA certificates for upstream
# TLS, no shell, no packages.
FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/secretkeeper /secretkeeper
USER 65532:65532
# 8080: proxy, 9090: health, readiness, metrics
EXPOSE 8080 9090
HEALTHCHECK --interval=30s --timeout=5s CMD ["/secretkeeper", "health"]
ENTRYPOINT ["/secretkeeper"]
CMD ["serve"]
