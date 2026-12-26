// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>
#include <crypto/shrincs_dev.h>
#include <test/data/shrincs_scheduled_share_vector.h>
#include <util/strencodings.h>

#include <stdexcept>

static void ScheduledShrincsVerify(benchmark::Bench& bench)
{
    namespace v = shrincs_scheduled_share_vector;
    const auto key{ParseHex(v::KEY)};
    const auto digest{ParseHex(v::DIGEST)};
    const auto signature{ParseHex(v::COMPACT)};
    bench.run([&] {
        if (!shrincs_dev::VerifyScheduledShare(key, digest, signature, 234)) {
            throw std::runtime_error("invalid scheduled SHRINCS fixture");
        }
    });
}

BENCHMARK(ScheduledShrincsVerify, benchmark::PriorityLevel::HIGH);
