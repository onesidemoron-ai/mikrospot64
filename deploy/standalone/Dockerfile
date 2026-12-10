# syntax=docker/dockerfile:1
# Standalone MikroTik HotSpot authorization service.
# Supports linux/amd64 (CHR / x86 Docker), linux/arm64 (ARM64 RouterOS)
# and linux/arm/v7 (ARM32 RouterOS).
# Build one architecture at a time with --platform; no multi-arch manifest is published.

ARG TARGETARCH=amd64
FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine AS build
ARG TARGETOS=linux
ARG TARGETARCH
ARG TARGETVARIANT
ARG VERSION=dev
WORKDIR /src
RUN apk add --no-cache ca-certificates
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN GOARM=""; if [ "$TARGETARCH" = "arm" ]; then GOARM="${TARGETVARIANT#v}"; [ -n "$GOARM" ] || GOARM=7; fi; \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} GOARM=${GOARM} \
    go build -trimpath -buildvcs=false \
    -ldflags="-s -w -X main.Version=${VERSION}" \
    -o /out/hotspotd ./cmd/hotspotd

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/hotspotd /hotspotd
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

VOLUME ["/data"]
EXPOSE 8080 8081 8443 8444 1812/udp 1813/udp 3799/udp 5060/udp 5060/tcp 5061/tcp 2055/udp 9090
USER nonroot:nonroot
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD ["/hotspotd", "healthcheck"]
ENTRYPOINT ["/hotspotd"]
