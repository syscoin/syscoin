#!/usr/bin/env bash
#
# Copyright (c) 2018-present The Syscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

export LC_ALL=C.UTF-8

set -ex
set -o errtrace

trap 'cat "${BASE_SCRATCH_DIR}"/sanitizer-output/* 2>/dev/null || true' ERR

export ASAN_OPTIONS="detect_stack_use_after_return=1:check_initialization_order=1:strict_init_order=1"
export LSAN_OPTIONS="suppressions=${BASE_ROOT_DIR}/test/sanitizer_suppressions/lsan"
export TSAN_OPTIONS="suppressions=${BASE_ROOT_DIR}/test/sanitizer_suppressions/tsan:halt_on_error=1:log_path=${BASE_SCRATCH_DIR}/sanitizer-output/tsan"
export UBSAN_OPTIONS="suppressions=${BASE_ROOT_DIR}/test/sanitizer_suppressions/ubsan:print_stacktrace=1:halt_on_error=1:report_error_type=1"

if [ "$CI_OS_NAME" == "macos" ]; then
  top -l 1 -s 0 | awk ' /PhysMem/ {print}'
  echo "Number of CPUs: $(sysctl -n hw.logicalcpu)"
else
  free -m -h
  echo "Number of CPUs (nproc): $(nproc)"
  echo "System info: $(uname --kernel-name --kernel-release)"
  lscpu
fi
echo "Free disk space:"
df -h

# What host to compile for. See also ./depends/README.md
# Tests that need cross-compilation export the appropriate HOST.
# Tests that run natively guess the host
export HOST=${HOST:-$("$BASE_ROOT_DIR/depends/config.guess")}

(
  # compact->outputs[i].file_size is uninitialized memory, so reading it is UB.
  # The statistic bytes_written is only used for logging, which is disabled in
  # CI, so as a temporary minimal fix to work around UB and CI failures, leave
  # bytes_written unmodified.
  # See https://github.com/bitcoin/bitcoin/pull/28359#issuecomment-1698694748
  echo 'diff --git a/src/leveldb/db/db_impl.cc b/src/leveldb/db/db_impl.cc
index 65e31724bc..f61b471953 100644
--- a/src/leveldb/db/db_impl.cc
+++ b/src/leveldb/db/db_impl.cc
@@ -1028,9 +1028,6 @@ Status DBImpl::DoCompactionWork(CompactionState* compact) {
       stats.bytes_read += compact->compaction->input(which, i)->file_size;
     }
   }
-  for (size_t i = 0; i < compact->outputs.size(); i++) {
-    stats.bytes_written += compact->outputs[i].file_size;
-  }

   mutex_.Lock();
   stats_[compact->compaction->level() + 1].Add(stats);' | patch -p1
  git diff
)

if [ "$RUN_FUZZ_TESTS" = "true" ]; then
  export DIR_FUZZ_IN=${DIR_QA_ASSETS}/fuzz_seed_corpus/
  if [ ! -d "$DIR_FUZZ_IN" ]; then
    ${CI_RETRY_EXE} git clone --depth=1 https://github.com/bitcoin-core/qa-assets "${DIR_QA_ASSETS}"
  fi
  (
    cd "${DIR_QA_ASSETS}"
    echo "Using qa-assets repo from commit ..."
    git log -1
  )
elif [ "$RUN_UNIT_TESTS" = "true" ] || [ "$RUN_UNIT_TESTS_SEQUENTIAL" = "true" ]; then
  export DIR_UNIT_TEST_DATA=${DIR_QA_ASSETS}/unit_test_data/
  if [ ! -d "$DIR_UNIT_TEST_DATA" ]; then
    mkdir -p "$DIR_UNIT_TEST_DATA"
    ${CI_RETRY_EXE} curl --location --fail https://github.com/bitcoin-core/qa-assets/raw/main/unit_test_data/script_assets_test.json -o "${DIR_UNIT_TEST_DATA}/script_assets_test.json"
  fi
fi

mkdir -p "${BASE_SCRATCH_DIR}/sanitizer-output/"

if [ "$USE_BUSY_BOX" = "true" ]; then
  echo "Setup to use BusyBox utils"
  # tar excluded for now because it requires passing in the exact archive type in ./depends (fixed in later BusyBox version)
  # ar excluded for now because it does not recognize the -q option in ./depends (unknown if fixed)
  for util in $(busybox --list | grep -v "^ar$" | grep -v "^tar$" ); do ln -s "$(command -v busybox)" "${BINS_SCRATCH_DIR}/$util"; done
  # Print BusyBox version
  patch --help
fi

# Make sure default datadir does not exist and is never read by creating a dummy file
if [ "$CI_OS_NAME" == "macos" ]; then
  echo > "${HOME}/Library/Application Support/Syscoin"
else
  echo > "${HOME}/.syscoin"
fi

if [ -z "$NO_DEPENDS" ]; then
  if [[ $CI_IMAGE_NAME_TAG == *centos* ]]; then
    SHELL_OPTS="CONFIG_SHELL=/bin/dash"
  else
    SHELL_OPTS="CONFIG_SHELL="
  fi
  bash -c "$SHELL_OPTS make $MAKEJOBS -C depends HOST=$HOST $DEP_OPTS LOG=1"
fi
if [ "$DOWNLOAD_PREVIOUS_RELEASES" = "true" ]; then
  test/get_previous_releases.py -b -t "$PREVIOUS_RELEASES_DIR"
fi

# The test container has no Docker daemon. Guix stages the paired engine separately.
SYSCOIN_CONFIG_ALL="--disable-dependency-tracking --without-sysgeth"
if [ -z "$NO_DEPENDS" ]; then
  SYSCOIN_CONFIG_ALL="${SYSCOIN_CONFIG_ALL} CONFIG_SITE=$DEPENDS_DIR/$HOST/share/config.site"
fi
if [ -z "$NO_WERROR" ]; then
  SYSCOIN_CONFIG_ALL="${SYSCOIN_CONFIG_ALL} --enable-werror"
fi

ccache --zero-stats
PRINT_CCACHE_STATISTICS="ccache --version | head -n 1 && ccache --show-stats"

if [ -n "$ANDROID_TOOLS_URL" ]; then
  make distclean || true
  ./autogen.sh
  bash -c "./configure $SYSCOIN_CONFIG_ALL $SYSCOIN_CONFIG" || ( (cat config.log) && false)
  make "${MAKEJOBS}" && cd src/qt && ANDROID_HOME=${ANDROID_HOME} ANDROID_NDK_HOME=${ANDROID_NDK_HOME} make apk
  bash -c "${PRINT_CCACHE_STATISTICS}"
  exit 0
fi

SYSCOIN_CONFIG_ALL="${SYSCOIN_CONFIG_ALL} --enable-external-signer --prefix=$BASE_OUTDIR"

if [ -n "$CONFIG_SHELL" ]; then
  "$CONFIG_SHELL" -c "./autogen.sh"
else
  ./autogen.sh
fi

mkdir -p "${BASE_BUILD_DIR}"
cd "${BASE_BUILD_DIR}"

bash -c "${BASE_ROOT_DIR}/configure --cache-file=config.cache $SYSCOIN_CONFIG_ALL $SYSCOIN_CONFIG" || ( (cat config.log) && false)

make distdir VERSION="$HOST"

cd "${BASE_BUILD_DIR}/syscoin-$HOST"

bash -c "./configure --cache-file=../config.cache $SYSCOIN_CONFIG_ALL $SYSCOIN_CONFIG" || ( (cat config.log) && false)

if [[ "${RUN_TIDY}" == "true" ]]; then
  MAYBE_BEAR="bear --config src/.bear-tidy-config"
  MAYBE_TOKEN="--"
fi

bash -c "${MAYBE_BEAR} ${MAYBE_TOKEN} make $MAKEJOBS $GOAL" || ( echo "Build failure. Verbose build follows." && make "$GOAL" V=1 ; false )

bash -c "${PRINT_CCACHE_STATISTICS}"
du -sh "${DEPENDS_DIR}"/*/
du -sh "${PREVIOUS_RELEASES_DIR}"

if [[ $HOST = *-mingw32 ]]; then
  # Generate all binaries, so that they can be wrapped
  make "$MAKEJOBS" -C src/secp256k1 VERBOSE=1
  make "$MAKEJOBS" -C src minisketch/test.exe VERBOSE=1
  "${BASE_ROOT_DIR}/ci/test/wrap-wine.sh"
fi

if [ -n "$USE_VALGRIND" ]; then
  "${BASE_ROOT_DIR}/ci/test/wrap-valgrind.sh"
fi

if [ "$RUN_UNIT_TESTS" = "true" ]; then
  unit_test_shard_arg=""
  if [ -n "${CI_UNIT_TESTS_SHARD}" ]; then
    case "${CI_UNIT_TESTS_SHARD}" in
      [1-4]|registry-population|chainlock-integration) ;;
      *) echo "CI_UNIT_TESTS_SHARD must be 1, 2, 3, 4, registry-population or chainlock-integration" >&2; exit 1 ;;
    esac
    unit_test_sources=$(make --no-print-directory -s -C src print-unit-test-sources)
    if [ "${CI_UNIT_TESTS_SHARD}" = registry-population ]; then
      # Keep the full real-crypto population scenario on an otherwise separate
      # runner. All other registry cases remain in the ordinary source shards.
      unit_test_sources=$(printf '%s\n' "${unit_test_sources}" | grep -Fx 'test/pq_registry_tests.cpp')
      registry_cases=population
      echo "Running isolated Boost registry population case:"
    elif [ "${CI_UNIT_TESTS_SHARD}" = chainlock-integration ]; then
      unit_test_sources=$(printf '%s\n' "${unit_test_sources}" | grep -Fx 'test/pq_chainlock_integration_tests.cpp')
      registry_cases=""
      echo "Running isolated Boost ChainLock integration source:"
    else
      # Round-robin the same configured sources. Exclude only the dedicated
      # population case wherever the registry source lands in this ordering.
      unit_test_sources=$(printf '%s\n' "${unit_test_sources}" | awk -v shard="${CI_UNIT_TESTS_SHARD}" '(NR - 1) % 4 + 1 == shard')
      # Filter after assignment so moving this source does not reshuffle others.
      unit_test_sources=$(printf '%s\n' "${unit_test_sources}" | grep -Fvx 'test/pq_chainlock_integration_tests.cpp')
      registry_cases=remaining
      echo "Running Boost source shard ${CI_UNIT_TESTS_SHARD}/4:"
    fi
    test -n "${unit_test_sources}"
    printf '%s\n' "${unit_test_sources}"
    printf -v unit_test_shard_arg 'SYSCOIN_TESTS_TO_RUN=%q SYSCOIN_PQ_REGISTRY_CASES=%q' "${unit_test_sources//$'\n'/ }" "${registry_cases}"
  fi
  bash -c "${TEST_RUNNER_ENV} DIR_UNIT_TEST_DATA=${DIR_UNIT_TEST_DATA} LD_LIBRARY_PATH=${DEPENDS_DIR}/${HOST}/lib make $MAKEJOBS check VERBOSE=1 ${unit_test_shard_arg}"
fi

if [ "$RUN_UNIT_TESTS_SEQUENTIAL" = "true" ]; then
  unit_command="${TEST_RUNNER_ENV} DIR_UNIT_TEST_DATA=${DIR_UNIT_TEST_DATA} LD_LIBRARY_PATH=${DEPENDS_DIR}/${HOST}/lib ${BASE_OUTDIR}/bin/test_syscoin"
  unit_flags="--catch_system_errors=no -l test_suite"
  if [ "${USE_MEMORY_SANITIZER}" = "true" ] && [ -z "${UNIT_TESTS_CONFIG}" ]; then
    # SYSCOIN: Release the instrumented process and its origin data between
    # Boost suites. The compiled registry also includes standalone root cases.
    list="${BASE_SCRATCH_DIR}/msan-test-list"
    bash -c "${unit_command} --list_content" 2>"${list}" || { cat "${list}" >&2; exit 1; }
    sed -En 's/^([^[:space:]*][^*]*)\*(: .*)?$/\1/p' "${list}" > "${list}.roots"
    test -s "${list}.roots"
    # SYSCOIN: Partition the work list only. The Boost exclusion filter below
    # still needs every root, including the ones assigned to other runners.
    msan_roots="${list}.roots"
    if [ -n "${CI_UNIT_TESTS_SHARD}" ]; then
      case "${CI_UNIT_TESTS_SHARD}" in
        handler-integration|persistence|remaining) ;;
        *) echo "Unknown MSan shard: ${CI_UNIT_TESTS_SHARD}" >&2; exit 1 ;;
      esac
      msan_roots="${list}.selected"
      # SYSCOIN: Assign each root once, including new standalone cases.
      # Reject duplicate roots and missing dedicated suites before dispatch.
      awk -v shard="${CI_UNIT_TESTS_SHARD}" '
        BEGIN {
          dedicated["pq_chainlock_handler_tests"] = "handler-integration"
          dedicated["pq_chainlock_integration_tests"] = "handler-integration"
          dedicated["pq_chainlock_persistence_tests"] = "persistence"
        }
        {
          count[$0]++
          owner = ($0 in dedicated) ? dedicated[$0] : "remaining"
          if (owner == shard) print
        }
        END {
          for (root in dedicated) if (!(root in count)) {
            print "Missing MSan root: " root > "/dev/stderr"
            exit 1
          }
          for (root in count) if (count[root] != 1) {
            print "Duplicate MSan root: " root > "/dev/stderr"
            exit 1
          }
        }
      ' "${list}.roots" > "$msan_roots"
      test -s "$msan_roots"
    fi
    # SYSCOIN: On slower runners these two historical base replays alone
    # took 108 minutes. Move just those cases to the lighter remaining job.
    # A positive Boost selector can enable disabled tests, so require both
    # cases to be present and enabled in the compiled suite before splitting.
    if [ "${CI_UNIT_TESTS_SHARD}" = handler-integration ] || [ "${CI_UNIT_TESTS_SHARD}" = remaining ]; then
      base_cases="payment_preseal_signed_historical_base_replays_without_audit_archives,payment_preseal_historical_base_does_not_cover_later_audit"
      base_filter="pq_chainlock_handler_tests/${base_cases}"
      awk -v cases="${base_cases}" '
        BEGIN { n = split(cases, names, ",") }
        /^[^[:space:]]/ { handler = ($1 == "pq_chainlock_handler_tests*") }
        handler { for (i = 1; i <= n; ++i) if ($1 == (names[i] "*")) seen[i]++ }
        END {
          for (i = 1; i <= n; ++i) if (seen[i] != 1) {
            print "Expected an enabled MSan handler case: " names[i] > "/dev/stderr"
            exit 1
          }
        }
      ' "${list}"
    fi
    # Log the selected root without tracing the full exclusion list each time.
    set +x
    while IFS= read -r unit <&3; do
      echo "Running MSan Boost test: ${unit}"
      # Excluding the other roots preserves default-disabled children of this suite.
      other_roots=$(awk -v keep="${unit}" '$0 != keep {printf "%s%s", sep, $0; sep=","}' "${list}.roots")
      if [ "${CI_UNIT_TESTS_SHARD}" = handler-integration ] && [ "$unit" = pq_chainlock_handler_tests ]; then
        other_roots="${other_roots}:!${base_filter}"
      fi
      bash -c "${unit_command} ${unit_flags} \"\$@\"" _ ${other_roots:+"--run_test=!${other_roots}"}
    done 3< "$msan_roots"
    if [ "${CI_UNIT_TESTS_SHARD}" = remaining ]; then
      echo "Running MSan Boost test: ${base_filter}"
      bash -c "${unit_command} ${unit_flags} \"\$@\"" _ "--run_test=${base_filter}"
    fi
    set -x
  else
    bash -c "${unit_command} ${UNIT_TESTS_CONFIG} ${unit_flags}"
  fi
fi

if [ "$RUN_FUNCTIONAL_TESTS" = "true" ]; then
  functional_progress_pid=""
  functional_progress_dir=""
  # This isolated, stateful test already logs its phases. Forward those logs
  # independently so a job-level timeout does not hide the last phase reached.
  if [[ "${GITHUB_ACTIONS}" == "true" && "${TEST_RUNNER_FILTER}" == '^feature_governance_dynamic\.py' ]]; then
    if functional_progress_dir=$(mktemp -d); then
      python3 "${BASE_ROOT_DIR}/test/util/ci-test-progress.py" \
        --mode functional --path "${BASE_SCRATCH_DIR}/test_runner/" \
        --parent-pid "$$" --ready-file "${functional_progress_dir}/ready" &
      functional_progress_pid=$!
      # Wait only for the old-log snapshot, never for diagnostic availability.
      for ((attempt = 0; attempt < 20; ++attempt)); do
        if [[ -e "${functional_progress_dir}/ready" ]] || ! kill -0 "${functional_progress_pid}" 2>/dev/null; then break; fi
        sleep 0.1
      done
    fi
  fi
  functional_test_status=0
  bash -c "LD_LIBRARY_PATH=${DEPENDS_DIR}/${HOST}/lib ${TEST_RUNNER_ENV} test/functional/test_runner.py --ci $MAKEJOBS --tmpdirprefix ${BASE_SCRATCH_DIR}/test_runner/ --ansi --combinedlogslen=99999999 --timeout-factor=${TEST_RUNNER_TIMEOUT_FACTOR} ${TEST_RUNNER_EXTRA} --failfast" || functional_test_status=$?
  if [[ -n "${functional_progress_pid}" ]]; then
    kill -TERM "${functional_progress_pid}" 2>/dev/null || true
    for ((attempt = 0; attempt < 20; ++attempt)); do
      if ! kill -0 "${functional_progress_pid}" 2>/dev/null; then break; fi
      sleep 0.1
    done
    if kill -0 "${functional_progress_pid}" 2>/dev/null; then
      kill -KILL "${functional_progress_pid}" 2>/dev/null || true
    fi
    if ! kill -0 "${functional_progress_pid}" 2>/dev/null; then
      wait "${functional_progress_pid}" 2>/dev/null || true
    fi
  fi
  if [[ -n "${functional_progress_dir}" ]]; then
    rm -f "${functional_progress_dir}/ready" || true
    rmdir "${functional_progress_dir}" || true
  fi
  # Preserve the runner's status after diagnostic cleanup and the ERR trap.
  (exit "${functional_test_status}")
fi

if [ "${RUN_TIDY}" = "true" ]; then
  cmake -B /tidy-build -DLLVM_DIR=/usr/lib/llvm-"${TIDY_LLVM_V}"/cmake -DCMAKE_BUILD_TYPE=Release -S "${BASE_ROOT_DIR}"/contrib/devtools/syscoin-tidy
  cmake --build /tidy-build "$MAKEJOBS"
  cmake --build /tidy-build --target syscoin-tidy-tests "$MAKEJOBS"

  set -eo pipefail
  cd "${BASE_BUILD_DIR}/syscoin-$HOST/src/"
  ( run-clang-tidy-"${TIDY_LLVM_V}" -quiet -load="/tidy-build/libbitcoin-tidy.so" "${MAKEJOBS}" ) | grep -C5 "error"
  # Filter out files by regex here, because regex may not be
  # accepted in src/.bear-tidy-config
  # Filter out:
  # * qt qrc and moc generated files
  jq 'map(select(.file | test("src/qt/qrc_.*\\.cpp$|/moc_.*\\.cpp$") | not))' ../compile_commands.json > tmp.json
  mv tmp.json ../compile_commands.json
  cd "${BASE_BUILD_DIR}/syscoin-$HOST/"
  python3 "/include-what-you-use/iwyu_tool.py" \
           -p . "${MAKEJOBS}" \
           -- -Xiwyu --cxx17ns -Xiwyu --mapping_file="${BASE_BUILD_DIR}/syscoin-$HOST/contrib/devtools/iwyu/syscoin.core.imp" \
           -Xiwyu --max_line_length=160 \
           2>&1 | tee /tmp/iwyu_ci.out
  cd "${BASE_ROOT_DIR}/src"
  python3 "/include-what-you-use/fix_includes.py" --nosafe_headers < /tmp/iwyu_ci.out
  git --no-pager diff
fi

if [ "$RUN_FUZZ_TESTS" = "true" ]; then
  bash -c "LD_LIBRARY_PATH=${DEPENDS_DIR}/${HOST}/lib test/fuzz/test_runner.py ${FUZZ_TESTS_CONFIG} $MAKEJOBS -l DEBUG ${DIR_FUZZ_IN} --empty_min_time=60"
fi
