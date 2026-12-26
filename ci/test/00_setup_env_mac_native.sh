#!/usr/bin/env bash
#
# Copyright (c) 2019-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

export LC_ALL=C.UTF-8

# SYSCOIN: Let 06_script_b.sh detect the native Apple host with config.guess.
export PIP_PACKAGES="zmq"
export PIP_INSTALL_FLAGS="--break-system-packages"
export GOAL="install"
# SYSCOIN: Require the SQLite wallet exercised by this lane.
export SYSCOIN_CONFIG="--with-gui --with-sqlite --with-miniupnpc --with-natpmp --enable-reduce-exports"
# SYSCOIN: Generic MN/governance fixtures use lightweight test commitments,
# so include them in the regular functional batch.
export TEST_RUNNER_EXTRA="--exclude interface_zmq_nevm"
export CI_OS_NAME="macos"
export NO_DEPENDS=1
export OSX_SDK=""
export CCACHE_MAXSIZE=400M
export CPATH="/opt/homebrew/include"
export LDFLAGS="-L/opt/homebrew/lib -L/opt/homebrew/opt $LDFLAGS"
export RUN_FUZZ_TESTS=true
export FUZZ_TESTS_CONFIG="--exclude banman"  # https://github.com/bitcoin/bitcoin/issues/27924
