#!/usr/bin/env bash
# Local, dependency-light x86 benchmark. No daemon, key-store, network or profile activation.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
CC="${CC:-cc}"
CXX="${CXX:-c++}"
opts=(-O3 -std=c++20 -I src -ffunction-sections -fdata-sections)
vendor=src/crypto/slhdsa/vendor
for name in sha3_api sha3_f1600 slh_dsa slh_shake; do
    "$CC" -O3 -std=c99 -ffunction-sections -fdata-sections -c "$vendor/$name.c" -o "$work/$name.o"
done
"$CXX" "${opts[@]}" -DENABLE_X86_SHANI -msha -mssse3 -msse4.1 -c src/crypto/sha256_x86_shani.cpp -o "$work/sha256_x86_shani.o"
"$CXX" "${opts[@]}" -DCLIENT_VERSION_MAJOR=0 -DCLIENT_VERSION_MINOR=0 \
    -DCLIENT_VERSION_BUILD=0 -DCLIENT_VERSION_IS_RELEASE=0 -DCOPYRIGHT_YEAR=2026 \
    -c src/llmq/pq_child_key_tree.cpp -o "$work/outer.o"
"$CXX" "${opts[@]}" -DUSE_ASM -DENABLE_X86_SHANI -DHAVE_WOTS_X86_SIMD -Wl,--gc-sections -pthread \
    contrib/devtools/shrincs-scheduled-wots/benchmark.cpp \
    src/crypto/sha256.cpp src/crypto/sha256_sse4.cpp src/crypto/slhdsa/secure.cpp \
    src/crypto/scheduled_wots/{hidden_slots,hidden_slots_sha256,wots_simd}.cpp \
    "$work"/*.o -o "$work/benchmark"
python3 contrib/devtools/shrincs-scheduled-wots/reference.py
grep -m1 'model name' /proc/cpuinfo || :
"$CXX" --version | head -1
"$work/benchmark" "$@"
