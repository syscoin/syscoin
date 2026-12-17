#!/usr/bin/env bash
# Build and verify the Core-paired Linux x86-64 engine before offline installation.
set -euo pipefail
revision=1a0da128bf75128511dcddca727c8700d58acd33
checksum=ecb72ebcca1c9c32b4eb2a37f2ed666aba0b0ddaa108831f98d131f6faf95109
sources=${SOURCES_PATH:-$(cd "$(dirname "$0")/.." && pwd)/depends/sources}
binary="$sources/sysgeth-$revision"

if [[ ! -f $binary && -z ${GUIX_ENVIRONMENT:-} ]]; then
    mkdir -p "$sources"
    tmp=$(mktemp "$binary.XXXXXX")
    trap 'rm -f "$tmp"' EXIT
    docker run --rm --platform linux/amd64 \
        golang@sha256:ea30e25680a5470bac02b08bb0e0a735fb75bd0ab7d431b9b95ee0abef362586 \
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
