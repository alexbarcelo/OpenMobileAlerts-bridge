# syntax=docker/dockerfile:1

# Go toolchain used to build the image. go.mod states the minimum version;
# images are built with a current, supported release.
ARG GO_VERSION=1.27

# The build stage runs on the build host's platform and cross-compiles for
# the target, so multi-platform builds never need emulation. On a native
# builder both platforms are the same.
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION} AS build
WORKDIR /src
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=bind,source=go.mod,target=go.mod \
    --mount=type=bind,source=go.sum,target=go.sum \
    go mod download
ARG TARGETOS TARGETARCH
ARG VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    --mount=type=bind,target=. \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/omabridge ./cmd/omabridge \
    && mkdir -p /out/state

FROM gcr.io/distroless/static-debian12:nonroot
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="omabridge" \
      org.opencontainers.image.description="Alertmanager webhook to Web Push bridge for the OpenMobileAlerts app" \
      org.opencontainers.image.url="https://github.com/alexbarcelo/openmobilealerts-bridge" \
      org.opencontainers.image.source="https://github.com/alexbarcelo/openmobilealerts-bridge" \
      org.opencontainers.image.documentation="https://github.com/alexbarcelo/openmobilealerts-bridge#readme" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
COPY --from=build /out/omabridge /usr/local/bin/omabridge
COPY --from=build --chown=65532:65532 /out/state /var/lib/omabridge
USER 65532:65532
VOLUME ["/var/lib/omabridge"]
EXPOSE 8787
ENTRYPOINT ["/usr/local/bin/omabridge"]
CMD ["--config", "/etc/omabridge/omabridge.yml"]
