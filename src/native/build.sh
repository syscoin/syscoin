#!/bin/sh
set -eu
out=$1
cd "$(dirname "$0")"
# Autoconf and Rust use different vendor names for the same targets.
case "$2" in
    arm64-apple-darwin*) target=aarch64-apple-darwin ;;
    riscv64-*-linux-gnu|riscv64-linux-gnu) target=riscv64gc-unknown-linux-gnu ;;
    *-apple-darwin*) target=${2%%-*}-apple-darwin ;;
    *-w64-mingw32) target=${2%%-*}-pc-windows-gnu ;;
    *-linux-android*) target=${2%%-*}-linux-android ;;
    *-linux-*) target=${2%%-*}-unknown-linux-${2##*-linux-} ;;
    *) target=${CARGO_BUILD_TARGET:-$(rustc -vV | sed -n 's/^host: //p')} ;;
esac
if [ "$out" = --print-target ]; then echo "$target"; exit 0; fi
if [ -n "${CI:-}" ] && [ "${CARGO_NET_OFFLINE:-}" != true ]; then rustup target add "$target"; fi
cargo build --locked --release --target-dir "$out/target" --target "$target"
lib="$out/target/$target/release/libsyscoin_native.a"
case "$target" in
    *-apple-darwin)
        # Keep the Rust runtime local when also linking the owner-wallet archive.
        printf '%s\n' _sysnat_verify > "$out/target/exports"
        "${CC:-clang}" -r -nostdlib -Wl,-u,_sysnat_verify,-fatal_warnings \
            -Xlinker -exported_symbols_list -Xlinker "$out/target/exports" \
            "$lib" -o "$out/target/private.o"
        ZERO_AR_DATE=1 "${AR:-ar}" rcs "$out/libsyscoin_native.a" "$out/target/private.o"
        ;;
    *) cp "$lib" "$out/libsyscoin_native.a" ;;
esac
