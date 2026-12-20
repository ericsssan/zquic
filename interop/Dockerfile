# Multi-stage build for quic-interop-runner.
#
# Stage 1: Build the server binary (static musl target).
# Stage 2: Minimal Alpine runtime image.
# Supports multiple architectures (amd64, arm64).

FROM debian:bookworm-slim AS builder

RUN apt-get update && apt-get install -y --no-install-recommends wget xz-utils ca-certificates \
    && rm -rf /var/lib/apt/lists/*

ENV ZIG_VERSION=0.17.1

# Zig 0.17.1 SHA-256 checksums from https://ziglang.org/download/index.json
RUN set -e; \
    ARCH=$(uname -m); \
    if [ "$ARCH" = "x86_64" ]; then \
      ZIG_ARCH="x86_64"; \
      ZIG_SHA256="3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a"; \
      TARGET="x86_64-linux-musl"; \
    elif [ "$ARCH" = "aarch64" ]; then \
      ZIG_ARCH="aarch64"; \
      ZIG_SHA256="a1546d5646eb184437918d6635ca6b762a0e889eac09cef720ee7a1ed3fe7795"; \
      TARGET="aarch64-linux-musl"; \
    else \
      echo "Unsupported architecture: $ARCH"; \
      exit 1; \
    fi; \
    ZIG_TARBALL="zig-${ZIG_ARCH}-linux-${ZIG_VERSION}.tar.xz"; \
    wget -q "https://ziglang.org/download/${ZIG_VERSION}/${ZIG_TARBALL}"; \
    printf '%s  %s\n' "${ZIG_SHA256}" "${ZIG_TARBALL}" | sha256sum -c -; \
    tar xf "${ZIG_TARBALL}"; \
    rm "${ZIG_TARBALL}"; \
    ln -s "zig-${ZIG_ARCH}-linux-${ZIG_VERSION}" /zig; \
    echo "export TARGET=${TARGET}" > /build_env.sh; \
    echo "export PATH=/zig:\$PATH" >> /build_env.sh

ENV PATH="/zig:${PATH}"

WORKDIR /build
# Cache-bust arg must be declared after FROM to invalidate COPY + RUN steps.
ARG CACHEBUST=1
COPY . .

RUN set -e; \
    . /build_env.sh; \
    zig build -Doptimize=ReleaseSafe -Dtarget="${TARGET}" -Dcongestion=bbr

# Stage 2: Runtime image with network simulator support.
FROM martenseemann/quic-network-simulator-endpoint:latest

LABEL org.opencontainers.image.title="zquic-interop" \
      org.opencontainers.image.description="zquic interop testing image for quic-interop-runner. Not intended for production use." \
      org.opencontainers.image.source="https://github.com/ericsssan/zquic" \
      org.opencontainers.image.licenses="MIT"

COPY --from=builder /build/zig-out/bin/server /server
COPY --from=builder /build/zig-out/bin/client /client
COPY interop/run_endpoint.sh /run_endpoint.sh

RUN chmod +x /run_endpoint.sh && mkdir -p /logs /certs

EXPOSE 443/udp
EXPOSE 4433/udp

ENV PORT=443
ENV TESTCASE=transfer
ENV CERTS=/certs
ENV WWW=/www

ENTRYPOINT ["/run_endpoint.sh"]
