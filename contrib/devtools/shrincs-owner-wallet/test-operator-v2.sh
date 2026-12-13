#!/usr/bin/env bash
set -euo pipefail
archive=$(realpath "${1:?Usage: test-operator-v2.sh RUST_SIGNER_ARCHIVE}")
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../../.."
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
flags=()
if [[ ${SHRINCS_TEST_SHA_NI:-0} == 1 ]]; then
    flags+=(-DUSE_ASM -DENABLE_X86_SHANI -msha -msse4.1
        src/crypto/sha256_x86_shani.cpp src/crypto/sha256_sse4.cpp)
fi
# This isolated test harness uses GCC/ELF section collection, not a node build.
"${CXX:-g++}" -std=c++20 -O2 -ffunction-sections -fdata-sections -Isrc -Isrc/immer \
    -DHAVE_ENDIAN_H "${flags[@]}" ${CXXFLAGS:-} \
    "$here/test-operator-v2.cpp" src/llmq/pq_operator_shrincs.cpp \
    src/llmq/pq_chainlock_types.cpp src/llmq/pq_global_auth.cpp \
    src/crypto/shrincs_dev.cpp src/crypto/sha256.cpp src/support/cleanse.cpp \
    "$archive" -Wl,--gc-sections -ldl -pthread -lm -o "$out/test"
"$out/test"
