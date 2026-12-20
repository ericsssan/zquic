# Dockerfile for running zig build test inside Docker.
# Works around macOS Xcode SDK arm64e linker issue.
#
# Usage:
#   docker build -f Dockerfile.test -t zquic-test .
#   docker run --rm zquic-test

FROM debian:bookworm-slim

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
    echo "export TARGET=${TARGET}" > /build_env.sh

ENV PATH="/zig:${PATH}"

WORKDIR /build
COPY . .

RUN . /build_env.sh && zig build test -Dtarget="${TARGET}" -Dcongestion=bbr
