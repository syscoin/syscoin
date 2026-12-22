#!/usr/bin/env bash
# SYSCOIN: Stage the Linux engine for the install target before Guix goes offline.
set -euo pipefail
revision=6156bc8fbd660e7b10e24b7c370723bf09193f0b
checksum=7216c5b5fcedd57bde91e7e1df9d2498e61f9faecba7f14e30e5bd1a230aeda0
checksum_arm64=3ce6c9d7d37b4fc86fb7beecaedee511b9ad6a1a241d2580cad83c5acdbaa9a8
sources=${SOURCES_PATH:-$(cd "$(dirname "$0")/.." && pwd)/depends/sources}
# Cross builds share SOURCES_PATH and may run on a different architecture.
# Preserve the existing x86-64 cache key for previously staged builds.
arch=${SYSGETH_ARCH-$(uname -m)}
case "$arch" in
    x86_64|amd64)
        platform=linux/amd64
        image=ea30e25680a5470bac02b08bb0e0a735fb75bd0ab7d431b9b95ee0abef362586
        binary="$sources/sysgeth-$revision"
        ;;
    aarch64|arm64)
        platform=linux/arm64
        image=e8e55b7bf3a0faeba720580aa7e4acc04d516e424a5b275eee4f55e98f28dffd
        checksum=$checksum_arm64
        binary="$sources/sysgeth-$revision-arm64"
        ;;
    *)
        echo "Unsupported Linux Sysgeth target architecture: $arch" >&2
        exit 1
        ;;
esac

if [[ ! -f $binary && -z ${GUIX_ENVIRONMENT:-} ]]; then
    mkdir -p "$sources"
    tmp=$(mktemp "$binary.XXXXXX")
    trap 'rm -f "$tmp"' EXIT
    docker run --rm --platform "$platform" \
        "golang@sha256:$image" \
        sh -ec '
            # Alpine rotates packages on stable mirrors. Only identical output can
            # pass the architecture-specific checksum before entering the cache.
            if ! apk add --no-cache gcc=15.2.0-r5 musl-dev=1.2.6-r3 linux-headers=7.0.0-r1 git=2.54.1-r0 >&2; then
                echo "Pinned packages unavailable. Trying signed repository packages with the same binary digest." >&2
                apk add --no-cache gcc musl-dev linux-headers git >&2
            fi
            git init -q /src
            cd /src
            git fetch -q --depth 1 https://github.com/syscoin/go-ethereum.git "$1"
            git checkout -q --detach "$1"
            export TZ=UTC CGO_CFLAGS="-O2 -g -D__BLST_PORTABLE__" GOTOOLCHAIN=local GOFLAGS=-mod=readonly
            go run build/ci.go install -static ./cmd/geth >&2
            cat build/bin/geth
        ' sh "$revision" >"$tmp"
    echo "$checksum  $tmp" | sha256sum -c -
    chmod 644 "$tmp"
    mv "$tmp" "$binary"
fi
echo "$checksum  $binary" | sha256sum -c -
if [[ $# -gt 0 ]]; then
    install -m 755 "$binary" "$1"
    echo "$checksum  $1" | sha256sum -c -
fi
