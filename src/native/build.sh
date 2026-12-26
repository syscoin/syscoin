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
set -- --locked --release --target-dir "$out/target" --target "$target"
if [ "${USE_MEMORY_SANITIZER:-}" = true ]; then
    # Rust and its allocator must propagate the same shadow state as the Clang caller.
    if [ "${CARGO_NET_OFFLINE:-}" != true ]; then rustup component add rust-src; fi
    export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }-Zsanitizer=memory -Zsanitizer-memory-track-origins=2 -Zexternal-clangrt"
    set -- "$@" -Zbuild-std
fi
cargo build "$@"
cp "$out/target/$target/release/libsyscoin_native.a" "$out/libsyscoin_native.a"
