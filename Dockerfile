# syntax=docker/dockerfile:1

# Build stages pin to the BUILD platform: they run ONCE, natively, on the
# builder's architecture. Nothing here needs emulation — the web build emits
# arch-independent static files and Go cross-compiles with CGO_ENABLED=0.
# This removes QEMU from ~95% of the build (was the dominant cost of the
# old multi-platform build: ~16 min, now ~3-4 min).

FROM --platform=$BUILDPLATFORM node:22-alpine AS web-build

WORKDIR /src/web/frontend

COPY web/frontend/package.json web/frontend/package-lock.json ./
RUN npm ci

COPY web/frontend/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine AS go-build

WORKDIR /src

RUN apk add --no-cache ca-certificates git

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN rm -rf internal/adminui/dist

COPY --from=web-build \
    /src/internal/adminui/dist \
    /src/internal/adminui/dist

# Compile every binary for BOTH target architectures natively in this single
# stage. Go cross-compilation with CGO_ENABLED=0 needs no emulated toolchain.
RUN for arch in amd64 arm64; do \
      for cmd in iam-server iam-migrate iamctl iam-keygen; do \
        CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build \
          -trimpath \
          -ldflags="-s -w" \
          -o /out/$arch/$cmd \
          ./cmd/$cmd; \
      done; \
    done

# Final stage runs per target platform (buildx default): only apk + COPY,
# so the emulated arm64 portion is seconds, not minutes.
FROM alpine:3.21

ARG TARGETARCH

RUN apk add --no-cache ca-certificates wget \
    && addgroup -S -g 10001 iam \
    && adduser -S -D -H -u 10001 -G iam iam

WORKDIR /app

COPY --from=go-build /out/${TARGETARCH}/iam-server /app/iam-server
COPY --from=go-build /out/${TARGETARCH}/iam-migrate /app/iam-migrate
COPY --from=go-build /out/${TARGETARCH}/iamctl /app/iamctl
COPY --from=go-build /out/${TARGETARCH}/iam-keygen /app/iam-keygen

USER 10001:10001

EXPOSE 8080

CMD ["/app/iam-server"]
