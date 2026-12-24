### Build stage for the website frontend
FROM --platform=$BUILDPLATFORM node:26.13.1-trixie@sha256:f8e5d4bb28fa55c74f1345166a082a10b7c68f22304350c1ce0d18358ae94996 AS website
WORKDIR /code
COPY ./website/package.json ./
COPY ./website/package-lock.json ./
RUN npm ci --no-audit --prefer-offline
COPY ./website/ ./
RUN npm run build

### Cross-compilation helpers for the stage below
FROM --platform=$BUILDPLATFORM tonistiigi/xx:1.10.0@sha256:40fe21f44bb8cddf1eb1226db190d0a984118f62ee02a91b77d99448d28264a6 AS xx

### Build stage for the website backend server
# Pinned to the build machine: the Go toolchain and the linker run there and
# produce the target's binary, instead of the whole toolchain running under
# emulation once per published platform.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS server
COPY --from=xx / /
RUN apk add --no-cache clang lld
WORKDIR /code
ENV CGO_ENABLED=1
COPY ./go.mod ./
COPY ./go.sum ./
RUN go mod download
RUN go mod verify
COPY ./proto/proto/ ./proto/proto/
COPY ./main.go ./main.go
COPY ./cmd/ ./cmd/
COPY ./internal/ ./internal/
COPY ./buildinfo/ ./buildinfo/
# Everything above is the same for every platform and is built once. What
# depends on the target comes only now: its C library, and the build itself.
ARG TARGETPLATFORM
RUN xx-apk add --no-cache gcc musl-dev
ARG VERSION=development
ARG COMMIT="-"
RUN echo "Using: Version: ${VERSION}, Commit: ${COMMIT}"
RUN go generate buildinfo/buildinfo.go
RUN xx-go build -o wg-access-server && xx-verify wg-access-server

### Server
FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
# Upgrade what the base image still ships outdated (busybox CVEs, fixed in r35).
# The minimum version only renews a cached layer: r32 is what every platform has,
# newer ones are taken where available. Remove once the base image has caught up.
RUN apk upgrade --no-cache && apk add --no-cache "busybox>=1.37.0-r32" ca-certificates iptables ip6tables nftables wireguard-tools curl openssl
ENV WG_CONFIG="/config.yaml"
# An empty config file at the path above, so that the server starts on its
# defaults and the environment variables when no config file is mounted over
# it. Without the file, reading the configured path fails and the server
# refuses to start - which is what an operator wants for a path they typed
# themselves, but this path is the image's own.
RUN touch /config.yaml
ENV WG_STORAGE="sqlite3:///data/db.sqlite3"
# Keep the generated self-signed certificate on the data volume, otherwise a
# recreated container serves a new certificate and every browser warns again
ENV WG_HTTPS_CERT_FILE="/data/wg-access-server.crt"
ENV WG_HTTPS_KEY_FILE="/data/wg-access-server.key"
COPY --from=server /code/wg-access-server /usr/local/bin/wg-access-server
COPY --from=website /code/build /website/build
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8000/health || curl -fk https://localhost:8443/health || exit 1
CMD ["wg-access-server", "serve"]
