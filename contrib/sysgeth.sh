#!/usr/bin/env bash
# SYSCOIN: Stage the Linux engine for the install target before Guix goes offline.
set -euo pipefail
revision=dc9707746132b8e9f5b027ee48c98c501afde2bb
checksum=55e315dd489da3ea8a492a36ca06d492c311c59a9f07fe0665ad2f699d00406b
checksum_arm64=8dcbbda4e4d42231d3770c3965ca5ebb6328e1b77524a08dff49ba5f707a309d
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
            apk add --no-cache gcc=15.2.0-r5 musl-dev=1.2.6-r3 linux-headers=7.0.0-r1 git=2.54.1-r0 >&2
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
