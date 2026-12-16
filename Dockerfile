# syntax=docker/dockerfile:1.7
#
# Multi-architecture image (linux/amd64, linux/arm64):
#   docker buildx build --platform linux/amd64,linux/arm64 -t dfirlab:latest .
#
# Build arguments:
#   SEED=true|false  pre-download every built-in source (tools, rules,
#                    collection definitions) into the image so the platform
#                    works offline on first start. Sources are still updated
#                    at runtime into the /data volume.

ARG GO_VERSION=1.26
ARG NODE_VERSION=24

# ---------------------------------------------------------------- frontend
FROM --platform=$BUILDPLATFORM node:${NODE_VERSION}-trixie-slim AS web
WORKDIR /web
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# ---------------------------------------------------------------- backend
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-trixie AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY backend/go.mod backend/go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY backend/ ./
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /out/dfirlab ./cmd/dfirlab \
 && CGO_ENABLED=0 go build -trimpath -o /out/seeder ./cmd/dfirlab \
 && CGO_ENABLED=0 GOOS=windows GOARCH=386 \
    go build -trimpath -ldflags="-s -w" -o /out/wintools/dfirlab-webconf.exe ./cmd/dfirlab-webconf

# ---------------------------------------------------------------- offline seed
# Runs natively on the build platform and downloads the binaries matching
# the *target* architecture (HOST_ARCH).
FROM --platform=$BUILDPLATFORM debian:trixie-slim AS seed
ARG TARGETARCH
ARG SEED=true
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/seeder /usr/local/bin/seeder
RUN --mount=type=secret,id=github_token,required=false \
    mkdir -p /seed && if [ "$SEED" = "true" ]; then \
      GITHUB_TOKEN="$(cat /run/secrets/github_token 2>/dev/null || true)" HOST_ARCH=$TARGETARCH seeder seed /seed; \
    fi

# ---------------------------------------------------------------- runtime
FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates tini 7zip yara tzdata \
      python3 python3-pefile python3-yara python3-capstone python3-pycryptodome \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin dfirlab \
 && mkdir -p /data && chown dfirlab:dfirlab /data
COPY --from=build /out/dfirlab /usr/local/bin/dfirlab
COPY --from=web /web/dist /app/web
COPY --from=seed /seed /opt/dfirlab/seed
COPY --from=build /out/wintools /opt/dfirlab/wintools
ENV DATA_DIR=/data STATIC_DIR=/app/web SEED_DIR=/opt/dfirlab/seed LISTEN_ADDR=:8080 HOME=/data TMPDIR=/data/tmp
USER dfirlab
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s CMD ["/usr/local/bin/dfirlab", "healthcheck"]
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["/usr/local/bin/dfirlab"]
