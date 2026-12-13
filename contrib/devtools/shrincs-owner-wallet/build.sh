#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?Usage: build.sh NEW_BUILD_DIRECTORY}
mkdir -- "$out"
out=$(cd "$out" && pwd)
ref=0ba917d9f0a9989d033d9fc2a31b97de9e1de35f
git init -q "$out/implementation"
git -C "$out/implementation" fetch -q --depth=1 "${SHRINCS_SOURCE:-https://github.com/AppliedPQC/shrincs-rs.git}" "$ref"
git -C "$out/implementation" checkout -q --detach "$ref"
git -C "$out/implementation" apply "$here/grind-padding.patch" "$here/native-sha256.patch"
mkdir "$out/wrapper"
cp "$here"/{Cargo.toml,Cargo.lock,signer.rs} "$out/wrapper/"
# Both static libraries link into Core and must use the same Rust runtime.
cd "$here/../../../src/native"
cargo build --locked --release --manifest-path "$out/wrapper/Cargo.toml"
