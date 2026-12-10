# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM golang:1.27-alpine3.25@sha256:373193bcdbf03ded14f4fce730caddd5fd877bebf719d7829c50a75589e45c8d AS build
ARG TARGETOS TARGETARCH TARGETVARIANT
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH GOARM=${TARGETVARIANT#v} \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/pia-wg ./cmd/pia-wg

FROM alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
# nftables applies the kill switch; iproute2 and wireguard-tools are for debugging.
RUN apk add --no-cache nftables iproute2 wireguard-tools-wg ca-certificates
COPY --from=build /out/pia-wg /usr/local/bin/pia-wg
# Mullvad and IVPN save their device key here. Mount a volume to keep it.
RUN install -d -m 0700 /var/lib/pia-wg
EXPOSE 9586
HEALTHCHECK --interval=15s --timeout=5s --start-period=60s --retries=3 CMD ["pia-wg", "healthcheck"]
ENTRYPOINT ["pia-wg"]
CMD ["run"]

LABEL org.opencontainers.image.title="pia-wg" \
      org.opencontainers.image.description="WireGuard VPN exit for NetBird (PIA, Mullvad, IVPN, Proton VPN, AirVPN), fail closed" \
      org.opencontainers.image.source="https://github.com/lludlow/netbird-pia-exit" \
      org.opencontainers.image.licenses="MIT"
