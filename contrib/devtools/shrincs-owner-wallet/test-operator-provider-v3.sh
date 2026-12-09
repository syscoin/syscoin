#!/usr/bin/env bash
set -euo pipefail
archive=$(realpath "${1:?Usage: test-operator-provider-v3.sh RUST_SIGNER_ARCHIVE}")
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../../.."
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
test_file="$here/test-operator-provider-v3.cpp"
"${CXX:-g++}" -std=c++20 -O2 -ffunction-sections -fdata-sections -DHAVE_ENDIAN_H \
    -DCLIENT_VERSION_MAJOR=5 -DCLIENT_VERSION_MINOR=1 -DCLIENT_VERSION_BUILD=3 \
    -DCLIENT_VERSION_IS_RELEASE=0 -DCOPYRIGHT_YEAR=2026 \
    -Isrc -Isrc/immer -Isrc/univalue/include -Isrc/secp256k1/include ${CXXFLAGS:-} \
    "$test_file" src/evo/pq_operator_provider_v3.cpp src/evo/specialtx.cpp \
    src/llmq/pq_operator_shrincs.cpp src/llmq/pq_chainlock_types.cpp src/llmq/pq_global_auth.cpp \
    src/primitives/transaction.cpp src/script/p2mr.cpp src/script/script.cpp src/script/interpreter.cpp \
    src/hash.cpp src/crypto/shrincs_dev.cpp src/crypto/sha256.cpp src/support/cleanse.cpp \
    "$archive" -Wl,--gc-sections -o "$out/test" -ldl -pthread -lm
"$out/test"
