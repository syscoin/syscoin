// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/pq_recovery_refresh.h>

#include <arith_uint256.h>
#include <auxpow.h>
#include <chain.h>
#include <chainparams.h>
#include <evo/auxiliary_history_gc.h>
#include <evo/pq_registry.h>
#include <llmq/pq_operator_key_state.h>
#include <llmq/pq_roster_beacon.h>
#include <llmq/quorums_chainlocks.h>
#include <pow.h>
#include <primitives/block.h>
#include <streams.h>
#include <test/util/pq_refresh_handoff.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <iterator>
#include <limits>
#include <vector>

using namespace llmq::pq;

namespace {

struct RecoveryRefreshTestingSetup : BasicTestingSetup {
    RecoveryRefreshTestingSetup() : BasicTestingSetup{ChainType::REGTEST} {}
};

uint256 TestHash(uint64_t value)
{
    return ArithToUint256(arith_uint256{value});
}

RecoveryRefreshConfig RefreshConfig()
{
    return RecoveryRefreshConfig{
        .activation_height = 0,
        .grace_groups = 1,
        .snapshot_lag_blocks = 10,
        .entropy_delay_blocks = 20,
        .carrier_delay_blocks = 10,
        .carrier_min_depth_blocks = 20,
        .snapshot_min_work_blocks = 20,
        .carrier_min_work_blocks = 20,
        .readiness_window_blocks = 20,
    };
}

template <typename T>
std::vector<uint8_t> Encode(const T& value)
{
    CDataStream stream{SER_NETWORK, PROTOCOL_VERSION};
    stream << value;
    const auto bytes{MakeUCharSpan(stream)};
    return {bytes.begin(), bytes.end()};
}

uint256 SetValidAuxpow(CBlockHeader& header, const Consensus::Params& consensus,
                      uint32_t merkle_nonce = 0,
                      const std::vector<uint8_t>& coinbase_output_data = {})
{
    header.SetAuxpowVersion(true);
    const auto hash{header.GetHash()};
    std::vector<uint8_t> merged{std::begin(pchMergedMiningHeader), std::end(pchMergedMiningHeader)};
    merged.insert(merged.end(), std::make_reverse_iterator(hash.end()),
                  std::make_reverse_iterator(hash.begin()));
    CDataStream suffix{SER_NETWORK, PROTOCOL_VERSION};
    suffix << uint32_t{1} << merkle_nonce;
    const auto suffix_bytes{MakeUCharSpan(suffix)};
    merged.insert(merged.end(), suffix_bytes.begin(), suffix_bytes.end());
    CMutableTransaction transaction;
    transaction.vin.resize(1);
    transaction.vin[0].prevout.SetNull();
    transaction.vin[0].scriptSig = CScript{} << merged;
    if (!coinbase_output_data.empty()) {
        transaction.vout.emplace_back(0, CScript{} << OP_RETURN << coinbase_output_data);
    }
    const auto coinbase{MakeTransactionRef(transaction)};
    CPureBlockHeader parent;
    parent.nVersion = 1;
    parent.hashMerkleRoot = coinbase->GetHash();
    while (!CheckProofOfWork(parent.GetHash(), header.nBits, consensus)) ++parent.nNonce;
    CDataStream proof{SER_NETWORK, PROTOCOL_VERSION};
    proof << coinbase << uint256{} << std::vector<uint256>{} << int32_t{0}
          << std::vector<uint256>{} << int32_t{0} << parent;
    auto auxpow{std::make_unique<CAuxPow>()};
    proof >> *auxpow;
    header.SetAuxpow(std::move(auxpow));
    return parent.GetHash();
}

struct WorkBranch {
    ChainLockScheduleConfig chainlock{.epoch_origin = 0};
    BTCCScheduleConfig btcc{.candidate_origin = 0};
    RecoveryRefreshConfig config{RefreshConfig()};
    RecoveryRefreshCoordinates coordinates{
        *DeriveRecoveryRefreshCoordinates(chainlock, btcc, config, 1)};
    std::vector<uint256> hashes;
    std::vector<CBlockIndex> indices;
    CBlockHeader entropy_header;
    RecoveryRefreshWorkCommitment commitment;

    explicit WorkBranch(const Consensus::Params& consensus, bool harder_snapshot = false)
        : hashes(coordinates.authority_height + 1),
          indices(coordinates.authority_height + 1)
    {
        LOCK(::cs_main);
        for (int32_t height{0}; height <= coordinates.authority_height; ++height) {
            CBlockHeader header;
            header.SetBaseVersion(1, consensus.nAuxpowChainId);
            header.hashPrevBlock = height == 0 ? uint256{} : hashes[height - 1];
            header.hashMerkleRoot = TestHash(height + 1);
            header.nTime = 1'600'000'000 + height;
            header.nBits = harder_snapshot && height == coordinates.snapshot_height
                ? 0x203fffff : 0x207fffff;
            header.nNonce = height;
            if (height == coordinates.entropy_height) {
                const auto parent_hash{SetValidAuxpow(header, consensus)};
                entropy_header = header;
                commitment.group = coordinates.group;
                commitment.entropy_block_hash = header.GetHash();
                commitment.parent_work_hash = parent_hash;
                commitment.proof = Encode(*header.auxpow);
            }
            hashes[height] = header.GetHash();
            auto& index{indices[height]};
            index.nHeight = height;
            index.phashBlock = &hashes[height];
            index.pprev = height == 0 ? nullptr : &indices[height - 1];
            index.nVersion = header.nVersion;
            index.hashMerkleRoot = header.hashMerkleRoot;
            index.nTime = header.nTime;
            index.nBits = header.nBits;
            index.nNonce = header.nNonce;
            index.nStatus = BLOCK_VALID_SCRIPTS;
            index.nChainWork = GetBlockProof(index) +
                (index.pprev ? index.pprev->nChainWork : arith_uint256{});
            index.BuildSkip();
        }
    }

    CBlockIndex& Carrier() { return indices[coordinates.carrier_height]; }
    CBlockIndex& Authority() { return indices[coordinates.authority_height]; }

    std::optional<ValidatedRecoveryRefreshWorkSample> Verify(
        const Consensus::Params& consensus) const
    {
        return VerifyRecoveryRefreshWorkCommitment(chainlock, btcc, config,
            coordinates, indices[coordinates.carrier_height], commitment, consensus);
    }

    void Index(const ValidatedRecoveryRefreshWorkSample& sample)
    {
        auto& carrier{Carrier()};
        carrier.pqRecoveryRefreshGroup = sample.Group();
        carrier.pqRecoveryRefreshEntropyBlockHash = sample.EntropyBlockHash();
        carrier.pqRecoveryRefreshParentWorkHash = sample.ParentWorkHash();
        carrier.pqRecoveryRefreshCommitmentHash = sample.CommitmentHash();
        carrier.pqRecoveryRefreshWorkValidated = true;
    }
};

CBlock CoinbaseBlock(const std::vector<uint8_t>& data)
{
    CMutableTransaction coinbase;
    coinbase.vin.resize(1);
    coinbase.vin[0].prevout.SetNull();
    coinbase.vin[0].scriptSig = CScript{} << 1 << OP_0;
    coinbase.vout.emplace_back(0, CScript{} << OP_RETURN << data);
    CBlock block;
    block.vtx.push_back(MakeTransactionRef(coinbase));
    return block;
}

} // namespace

RecoveryRefreshWorkCommitment llmq::pq::test::MineRefreshWork(
    CBlockHeader& header, const Consensus::Params& consensus, uint32_t group)
{
    RecoveryRefreshWorkCommitment work;
    work.group = group;
    work.parent_work_hash = SetValidAuxpow(header, consensus);
    work.entropy_block_hash = header.GetHash();
    work.proof = Encode(*header.auxpow);
    return work;
}

BOOST_FIXTURE_TEST_SUITE(pq_recovery_refresh_tests, RecoveryRefreshTestingSetup)

BOOST_AUTO_TEST_CASE(public_recovery_follows_pq_without_a_second_fork)
{
    // SYSCOIN: Exercise both real profiles using a private copy with a
    // synthetic fork and receipt anchor. No public height is selected here.
    for (const bool mainnet : {true, false}) {
        const auto network{mainnet ? CChainParams::Main({}) : CChainParams::TestNet()};
        auto params{network->GetConsensus()};
        BOOST_REQUIRE(params.fPQRecoveryRefreshAtActivation);
        params.nPQActivationHeight = std::numeric_limits<int>::max();
        const auto before{evo::MakeAuxiliaryHistoryGCDeployment(params)};
        BOOST_CHECK(GetRecoveryRefreshConfig(params).IsDisabled());
        params.fPQRecoveryRefreshAtActivation = false;
        BOOST_CHECK(evo::MakeAuxiliaryHistoryGCDeployment(params) == before);
        params.fPQRecoveryRefreshAtActivation = true;

        constexpr int32_t offset{2'880'000};
        params.nPQPreparationHeight = offset + 1'000;
        params.nPQChainLockEpochOrigin = offset + 1'440;
        params.nPQRegistrationCutoffBlocks = 288;
        params.nPQFutureHorizonEpochs = 8;
        params.nPQActivationHeight = offset + 2'305;
        params.nPQBTCCCandidateOrigin = params.nPQActivationHeight;
        params.nPQBTCCReceiptAnchorHeight = params.nPQPreparationHeight;
        params.hashPQBTCCReceiptAnchorBlock = TestHash(42);
        const auto refresh{GetRecoveryRefreshConfig(params)};
        const RecoveryRefreshConfig expected{params.nPQActivationHeight, 1, 144, 60, 60, 5, 60, 5, 128};
        BOOST_REQUIRE(refresh == expected);
        PQRegistryConfig registry;
        BOOST_REQUIRE(GetPQRegistryConfig(params, registry) == PQRegistryDeploymentResult::VALID);
        const auto roster{llmq::MakePQQuorumBuildConfig(params)};
        const auto store{llmq::MakePQChainLockFinalityStoreConfig(params)};
        BOOST_REQUIRE(roster && store);
        BOOST_CHECK(registry.recovery_refresh == refresh);
        BOOST_CHECK(roster->recovery_refresh == refresh);
        BOOST_CHECK(store->recovery_refresh == refresh);
        const auto& chainlock{registry.schedule};
        const auto& btcc{registry.btcc_schedule};
        const auto mode = [&](int32_t height, int32_t last) {
            return GetRecoveryRefreshMode(chainlock, btcc, refresh, offset + height, offset + last);
        };
        BOOST_CHECK(!DeriveRecoveryRefreshCoordinates(chainlock, btcc, refresh, 0));
        BOOST_CHECK(mode(3'465, 2'355) == RecoveryRefreshMode::FROZEN_SOURCE);
        BOOST_CHECK(mode(4'615, 2'355) == RecoveryRefreshMode::POW_REFRESHED_SOURCE);
        BOOST_CHECK(!mode(4'620, 2'355));
        BOOST_CHECK(mode(5'765, 4'615) == RecoveryRefreshMode::FROZEN_SOURCE);
        const auto group{DeriveRecoveryRefreshCoordinates(chainlock, btcc, refresh, 2)};
        BOOST_REQUIRE(group);
        BOOST_CHECK_EQUAL(group->readiness_reference_height, offset + 3'472);
        BOOST_CHECK_EQUAL(group->snapshot_height, offset + 3'600);
        BOOST_CHECK_EQUAL(group->entropy_height, offset + 3'660);
        BOOST_CHECK_EQUAL(group->carrier_height, offset + 3'720);
        BOOST_CHECK_EQUAL(group->authority_height, offset + 4'610);
        BOOST_CHECK_EQUAL(group->target_height, offset + 4'615);

        // A change in the effective profile must invalidate retained-history
        // provenance even when the fork and genesis stay identical.
        const auto scheduled{evo::MakeAuxiliaryHistoryGCDeployment(params)};
        params.fPQRecoveryRefreshAtActivation = false;
        BOOST_CHECK(evo::MakeAuxiliaryHistoryGCDeployment(params) != scheduled);
        params.fPQRecoveryRefreshAtActivation = true;
        params.nPQActivationHeight += 10;
        BOOST_CHECK_EQUAL(GetRecoveryRefreshConfig(params).activation_height, params.nPQActivationHeight);
        params.nPQBTCCCandidateOrigin = std::numeric_limits<int>::max();
        BOOST_CHECK(GetPQRegistryConfig(params, registry) == PQRegistryDeploymentResult::INVALID_CONFIGURATION);
    }
    BOOST_CHECK(!Params().GetConsensus().fPQRecoveryRefreshAtActivation);
    BOOST_CHECK(GetRecoveryRefreshConfig(Params().GetConsensus()).IsDisabled());
}

BOOST_AUTO_TEST_CASE(fork_recovery_checks_chain_work_across_retargets)
{
    for (const bool mainnet : {true, false}) {
        const auto network{mainnet ? CChainParams::Main({}) : CChainParams::TestNet()};
        auto params{network->GetConsensus()};
        const ChainLockScheduleConfig chainlock{.epoch_origin = 2'880'000};
        params.nPQActivationHeight = chainlock.epoch_origin + 865;
        const BTCCScheduleConfig btcc{.candidate_origin = params.nPQActivationHeight};
        const auto config{GetRecoveryRefreshConfig(params)};
        const auto group{DeriveRecoveryRefreshCoordinates(chainlock, btcc, config, 2)};
        const auto retry{DeriveRecoveryRefreshCoordinates(chainlock, btcc, config, 3)};
        BOOST_REQUIRE(group && retry);
        BOOST_CHECK(GetRecoveryRefreshMode(chainlock, btcc, config, retry->target_height,
            params.nPQActivationHeight + 50) == RecoveryRefreshMode::POW_REFRESHED_SOURCE);
        const auto interval{params.DifficultyAdjustmentInterval(group->snapshot_height)};
        BOOST_REQUIRE_EQUAL(interval, 144);
        BOOST_CHECK_EQUAL(group->snapshot_height % interval, 0);
        BOOST_CHECK_LT(group->carrier_height - group->snapshot_height, interval);
        // Start on a retarget. Compute every intervening target, including the
        // special minimum-difficulty rule on Tanenbaum after a long block.
        for (const bool delay : {false, true}) {
            std::vector<CBlockIndex> chain(retry->authority_height - group->snapshot_height + 1);
            auto& snapshot{chain.front()};
            snapshot.nHeight = group->snapshot_height;
            snapshot.nTime = 1'700'000'000;
            snapshot.nBits = 0x1c123456;
            snapshot.nChainWork = GetBlockProof(snapshot);
            for (size_t i{1}; i < chain.size(); ++i) {
                auto& block{chain[i]};
                block.pprev = &chain[i - 1];
                block.nHeight = block.pprev->nHeight + 1;
                CBlockHeader header;
                header.nTime = block.pprev->nTime + (delay && i == 1 ? 8 * params.nPowTargetSpacing + 1
                                                                      : params.nPowTargetSpacing);
                block.nTime = header.nTime;
                block.nBits = GetNextWorkRequired(block.pprev, &header, params);
                block.nChainWork = block.pprev->nChainWork + GetBlockProof(block);
            }
            const bool covered{ValidateRecoveryRefreshWorkDepth(
                chainlock, btcc, config, *group, chain.at(group->authority_height - snapshot.nHeight))};
            BOOST_CHECK_EQUAL(covered, mainnet || !delay);
            // A missed window cannot lower the work floor or disable a later
            // group whose own sample meets both cumulative-work checks.
            BOOST_CHECK(!ValidateRecoveryRefreshWorkDepth(chainlock, btcc, config, *group, chain.back()));
            BOOST_CHECK(ValidateRecoveryRefreshWorkDepth(chainlock, btcc, config, *retry, chain.back()));
        }
    }
}

BOOST_AUTO_TEST_CASE(config_coordinates_activation_and_one_grace_attempt)
{
    const ChainLockScheduleConfig chainlock{.epoch_origin = 0};
    const BTCCScheduleConfig btcc{.candidate_origin = 0};
    const RecoveryRefreshConfig disabled;
    BOOST_CHECK(disabled.IsDisabled());
    BOOST_CHECK(disabled.IsValid(chainlock, btcc));
    BOOST_CHECK(!DeriveRecoveryRefreshCoordinates(chainlock, btcc, disabled, 1));
    auto config{RefreshConfig()};
    BOOST_REQUIRE(config.IsValid(chainlock, btcc));
    const auto coordinates{DeriveRecoveryRefreshCoordinates(chainlock, btcc, config, 1)};
    BOOST_REQUIRE(coordinates);
    BOOST_CHECK_EQUAL(coordinates->first_epoch, 4);
    BOOST_CHECK_EQUAL(coordinates->readiness_reference_height, 1122);
    BOOST_CHECK_EQUAL(coordinates->snapshot_height, 1142);
    BOOST_CHECK_EQUAL(coordinates->entropy_height, 1162);
    BOOST_CHECK_EQUAL(coordinates->carrier_height, 1172);
    BOOST_CHECK_EQUAL(coordinates->target_height, 2020);
    BOOST_CHECK_EQUAL(coordinates->authority_height, 2015);
    BOOST_CHECK(RecoveryRefreshCoordinatesForCarrierHeight(
        chainlock, btcc, config, 1172) == coordinates);
    BOOST_CHECK(RecoveryRefreshCoordinatesForSnapshotHeight(
        chainlock, btcc, config, 1142) == coordinates);
    BOOST_CHECK(!RecoveryRefreshCoordinatesForCarrierHeight(chainlock, btcc, config, 1173));
    BOOST_CHECK(!RecoveryRefreshCoordinatesForSnapshotHeight(chainlock, btcc, config, 1143));
    BOOST_CHECK(!DeriveRecoveryRefreshCoordinates(chainlock, btcc, config, 0));
    BOOST_CHECK(!DeriveRecoveryRefreshCoordinates(chainlock, btcc, config,
        std::numeric_limits<uint32_t>::max()));
    config.activation_height = coordinates->readiness_reference_height;
    BOOST_CHECK(DeriveRecoveryRefreshCoordinates(chainlock, btcc, config, 1));
    ++config.activation_height;
    BOOST_CHECK(!DeriveRecoveryRefreshCoordinates(chainlock, btcc, config, 1));
    config = RefreshConfig();
    config.grace_groups = 2;
    BOOST_CHECK(!config.IsValid(chainlock, btcc));
    config = RefreshConfig();
    config.readiness_window_blocks = 4 * PQ_EPOCH_BLOCKS;
    BOOST_CHECK(!config.IsValid(chainlock, btcc));
    config = RefreshConfig();
    config.entropy_delay_blocks = std::numeric_limits<uint32_t>::max();
    BOOST_CHECK(!config.IsValid(chainlock, btcc));
    config = RefreshConfig();
    config.carrier_min_work_blocks = 0;
    BOOST_CHECK(!config.IsValid(chainlock, btcc));

    config = RefreshConfig();
    constexpr int32_t last_receipt{870};
    BOOST_CHECK(FirstStaleRecoveryGroup(chainlock, btcc, last_receipt) == 1);
    BOOST_CHECK(GetRecoveryRefreshMode(chainlock, btcc, config, 2020, last_receipt) ==
                RecoveryRefreshMode::FROZEN_SOURCE);
    const auto refreshed{DeriveRecoveryRefreshCoordinates(chainlock, btcc, config, 2)};
    BOOST_REQUIRE(refreshed);
    BOOST_CHECK(GetRecoveryRefreshMode(chainlock, btcc, config,
        refreshed->target_height, last_receipt) == RecoveryRefreshMode::POW_REFRESHED_SOURCE);
    BOOST_CHECK(!GetRecoveryRefreshMode(chainlock, btcc, config,
        refreshed->target_height + 5, last_receipt));
    config.activation_height = refreshed->readiness_reference_height + 1;
    BOOST_CHECK(!GetRecoveryRefreshMode(chainlock, btcc, config,
        refreshed->target_height, last_receipt));
    BOOST_CHECK(GetRecoveryRefreshMode(chainlock, btcc, disabled,
        refreshed->target_height, last_receipt) == RecoveryRefreshMode::FROZEN_SOURCE);
}

BOOST_AUTO_TEST_CASE(cold_restart_retries_with_new_snapshots_until_receipted)
{
    const ChainLockScheduleConfig chainlock{.epoch_origin = 1440};
    const BTCCScheduleConfig btcc{.candidate_origin = 2315};
    // Match the readiness RPC rehearsal and the heights of the cold Sentry test.
    const RecoveryRefreshConfig config{
        .activation_height = 2315,
        .grace_groups = 1,
        .snapshot_lag_blocks = 142,
        .entropy_delay_blocks = 3,
        .carrier_delay_blocks = 10,
        .carrier_min_depth_blocks = 8,
        .snapshot_min_work_blocks = 1,
        .carrier_min_work_blocks = 1,
        .readiness_window_blocks = 24,
    };
    constexpr int32_t last_receipt{2355};
    const auto mode = [&](int32_t target, int32_t receipt) {
        return GetRecoveryRefreshMode(chainlock, btcc, config, target, receipt);
    };
    BOOST_REQUIRE(config.IsValid(chainlock, btcc));
    BOOST_CHECK(FirstStaleRecoveryGroup(chainlock, btcc, last_receipt) == 1);
    BOOST_CHECK(mode(3465, last_receipt) == RecoveryRefreshMode::FROZEN_SOURCE);
    const auto second{DeriveRecoveryRefreshCoordinates(chainlock, btcc, config, 2)};
    const auto third{DeriveRecoveryRefreshCoordinates(chainlock, btcc, config, 3)};
    BOOST_REQUIRE(second && third);
    BOOST_CHECK_EQUAL(second->readiness_reference_height, 3578);
    BOOST_CHECK_EQUAL(second->snapshot_height, 3602);
    BOOST_CHECK_EQUAL(second->entropy_height, 3605);
    BOOST_CHECK_EQUAL(second->carrier_height, 3615);
    BOOST_CHECK_EQUAL(second->target_height, 4615);
    BOOST_CHECK_EQUAL(third->readiness_reference_height, 4730);
    BOOST_CHECK_EQUAL(third->snapshot_height, 4754);
    BOOST_CHECK_EQUAL(third->authority_height, 5760);
    BOOST_CHECK_EQUAL(third->target_height, 5765);
    for (const auto target : {second->target_height, third->target_height}) {
        BOOST_CHECK(mode(target, last_receipt) == RecoveryRefreshMode::POW_REFRESHED_SOURCE);
        BOOST_CHECK(!mode(target - 5, last_receipt));
        BOOST_CHECK(!mode(target + 5, last_receipt));
    }
    // A recovered receipt resets the grace period. A failed attempt does not.
    BOOST_CHECK(mode(third->target_height, second->target_height) == RecoveryRefreshMode::FROZEN_SOURCE);
    BOOST_CHECK(GetObjectiveRosterAuthorizationMode(chainlock, btcc, 15, 5780, third->target_height) ==
                ObjectiveRosterAuthorizationMode::NORMAL);
    BOOST_CHECK(!mode(5780, third->target_height));
}

BOOST_AUTO_TEST_CASE(operator_horizon_covers_complete_refresh_group)
{
    const ChainLockScheduleConfig chainlock{.epoch_origin = 1440};
    const BTCCScheduleConfig btcc{.candidate_origin = 2305};
    auto config{RefreshConfig()};
    config.activation_height = 2305;
    config.snapshot_lag_blocks = 864;
    config.readiness_window_blocks = 128;
    BOOST_REQUIRE(config.IsValid(chainlock, btcc));
    BOOST_CHECK(!IsRecoveryRefreshOperatorScheduleValid(chainlock, btcc, config, 288, 4));
    BOOST_CHECK(IsRecoveryRefreshOperatorScheduleValid(chainlock, btcc, config, 288, 5));
    for (const uint32_t group : {2U, 4U, 5U, 6U, 1000U, 1'000'000U}) {
        const auto coordinates{DeriveRecoveryRefreshCoordinates(chainlock, btcc, config, group)};
        BOOST_REQUIRE(coordinates);
        const auto short_view{DeriveOperatorKeyScheduleView(chainlock, coordinates->snapshot_height, 288, 4)};
        const auto complete_view{DeriveOperatorKeyScheduleView(chainlock, coordinates->snapshot_height, 288, 5)};
        BOOST_REQUIRE(short_view && complete_view);
        BOOST_CHECK_EQUAL(short_view->last_admissible_epoch + 1, coordinates->first_epoch + ACTIVE_QUORUMS - 1);
        BOOST_CHECK_EQUAL(complete_view->last_admissible_epoch, coordinates->first_epoch + ACTIVE_QUORUMS - 1);
        BOOST_CHECK_LE(complete_view->first_retained_frozen_epoch, coordinates->first_epoch);
        if (group == 4) {
            BOOST_CHECK_EQUAL(coordinates->snapshot_height, 5184);
            BOOST_CHECK_EQUAL(short_view->first_mutable_epoch, 15);
            BOOST_CHECK_EQUAL(short_view->last_admissible_epoch, 18);
        }
    }
    config.snapshot_lag_blocks = 576;
    BOOST_CHECK(IsRecoveryRefreshOperatorScheduleValid(chainlock, btcc, config, 288, 4));
    config = {};
    BOOST_CHECK(IsRecoveryRefreshOperatorScheduleValid(chainlock, {}, config, 288, 4));
}

BOOST_AUTO_TEST_CASE(operator_horizon_checks_early_and_late_schedule_boundaries)
{
    const ChainLockScheduleConfig chainlock{.epoch_origin = 14'400};
    BTCCScheduleConfig btcc{.candidate_origin = 0};
    auto config{RefreshConfig()};
    config.snapshot_lag_blocks = 864;
    const auto early{DeriveRecoveryRefreshCoordinates(chainlock, btcc, config, 0)};
    BOOST_REQUIRE(early);
    const auto early_view{DeriveOperatorKeyScheduleView(chainlock, early->snapshot_height, 288, 4)};
    BOOST_REQUIRE(early_view);
    BOOST_CHECK_EQUAL(early_view->has_current_epoch, 0);
    BOOST_CHECK_EQUAL(early_view->last_admissible_epoch, ACTIVE_QUORUMS - 1);
    // Epoch-zero clipping hides this incompatibility if only the first
    // available group is checked.
    BOOST_CHECK(!IsRecoveryRefreshOperatorScheduleValid(chainlock, btcc, config, 288, 4));
    BOOST_CHECK(IsRecoveryRefreshOperatorScheduleValid(chainlock, btcc, config, 288, 5));
    btcc.candidate_origin = 1'000'000;
    BOOST_CHECK(IsRecoveryRefreshOperatorScheduleValid(chainlock, btcc, config, 288, 5));
    ++btcc.candidate_origin;
    BOOST_CHECK(!IsRecoveryRefreshOperatorScheduleValid(chainlock, btcc, config, 288, 5));

    btcc.candidate_origin = 0;
    config = RefreshConfig();
    const auto first{DeriveRecoveryRefreshCoordinates(chainlock, btcc, config, 0)};
    BOOST_REQUIRE(first);
    BOOST_REQUIRE(DeriveOperatorKeyScheduleView(chainlock, first->snapshot_height, 2304, 4));
    constexpr uint32_t last_group{
        (std::numeric_limits<int32_t>::max() - 14'400) / (ACTIVE_QUORUMS * PQ_EPOCH_BLOCKS) - 1};
    const auto last{DeriveRecoveryRefreshCoordinates(chainlock, btcc, config, last_group)};
    BOOST_REQUIRE(last);
    BOOST_CHECK(!DeriveOperatorKeyScheduleView(chainlock, last->snapshot_height, 2304, 4));
    BOOST_CHECK(!IsRecoveryRefreshOperatorScheduleValid(chainlock, btcc, config, 2304, 4));
    BOOST_CHECK(IsRecoveryRefreshOperatorScheduleValid(chainlock, btcc, config, 288, 4));
    config.activation_height = std::numeric_limits<int32_t>::max();
    BOOST_CHECK(!IsRecoveryRefreshOperatorScheduleValid(chainlock, btcc, config, 288, 4));
    config = RefreshConfig();
    config.snapshot_lag_blocks = std::numeric_limits<uint32_t>::max();
    BOOST_CHECK(!IsRecoveryRefreshOperatorScheduleValid(chainlock, btcc, config, 288, 4));
    config = RefreshConfig();
    BOOST_CHECK(!IsRecoveryRefreshOperatorScheduleValid(chainlock, btcc, config, 288, 0));
    BOOST_CHECK(!IsRecoveryRefreshOperatorScheduleValid(chainlock, btcc, config, 288,
        std::numeric_limits<uint32_t>::max()));
}

BOOST_AUTO_TEST_CASE(commitment_framing_is_bounded_unique_and_optional)
{
    WorkBranch branch{Params().GetConsensus()};
    const auto encoded{EncodeRecoveryRefreshWorkCommitment(branch.commitment)};
    BOOST_REQUIRE(encoded);
    BOOST_CHECK(DecodeRecoveryRefreshWorkCommitment(*encoded) == branch.commitment);
    auto trailing{*encoded};
    trailing.push_back(0);
    BOOST_CHECK(!DecodeRecoveryRefreshWorkCommitment(trailing));
    trailing = *encoded;
    trailing.pop_back();
    BOOST_CHECK(!DecodeRecoveryRefreshWorkCommitment(trailing));
    auto wrong_version{branch.commitment};
    wrong_version.version = 2;
    BOOST_CHECK(!EncodeRecoveryRefreshWorkCommitment(wrong_version));
    auto oversized{branch.commitment};
    oversized.proof.resize(RECOVERY_REFRESH_MAX_PROOF_BYTES + 1);
    BOOST_CHECK(!EncodeRecoveryRefreshWorkCommitment(oversized));

    std::vector<uint8_t> frame;
    BOOST_REQUIRE(AppendRecoveryRefreshWorkCommitment(frame, branch.commitment));
    std::optional<RecoveryRefreshWorkCommitment> decoded;
    BOOST_CHECK(ExtractRecoveryRefreshWorkCommitment(CoinbaseBlock({1, 2, 3}), decoded));
    BOOST_CHECK(!decoded);
    BOOST_CHECK(ExtractRecoveryRefreshWorkCommitment(CoinbaseBlock(frame), decoded));
    BOOST_CHECK(decoded == branch.commitment);
    BOOST_CHECK(!AppendRecoveryRefreshWorkCommitment(frame, branch.commitment));
    auto duplicate{frame};
    duplicate.insert(duplicate.end(), frame.begin(), frame.end());
    BOOST_CHECK(!ExtractRecoveryRefreshWorkCommitment(CoinbaseBlock(duplicate), decoded));
    auto multiple_outputs{CoinbaseBlock(frame)};
    CMutableTransaction coinbase{*multiple_outputs.vtx[0]};
    coinbase.vout.push_back(coinbase.vout.front());
    multiple_outputs.vtx[0] = MakeTransactionRef(coinbase);
    BOOST_CHECK(!ExtractRecoveryRefreshWorkCommitment(multiple_outputs, decoded));
    frame.pop_back();
    BOOST_CHECK(!ExtractRecoveryRefreshWorkCommitment(CoinbaseBlock(frame), decoded));
    BOOST_CHECK(!ExtractRecoveryRefreshWorkCommitment(CoinbaseBlock({'p', 'q', 'r', 'w'}), decoded));
    BOOST_CHECK(!decoded);
}

BOOST_AUTO_TEST_CASE(coinbase_frames_preserve_opaque_nevm_hashes_and_recovery_proofs)
{
    const auto& consensus{Params().GetConsensus()};
    WorkBranch branch{consensus};
    BOOST_REQUIRE(!IsBTCCReceiptCarrierHeight(branch.btcc, branch.coordinates.carrier_height));
    const auto entropy_hash{branch.entropy_header.GetHash()};
    branch.commitment.parent_work_hash = SetValidAuxpow(
        branch.entropy_header, consensus, 0, {'b', 't', 'c', 'r', 'p', 'q', 'r', 'w'});
    branch.commitment.proof = Encode(*branch.entropy_header.auxpow);
    BOOST_REQUIRE_EQUAL(branch.entropy_header.GetHash(), entropy_hash);
    BOOST_REQUIRE(CheckProofOfWork(branch.entropy_header.auxpow->getParentBlockHash(),
                                   branch.entropy_header.nBits, consensus));
    BOOST_REQUIRE(branch.entropy_header.auxpow->check(
        entropy_hash, branch.entropy_header.GetChainId(), consensus));
    BOOST_REQUIRE(branch.Verify(consensus));

    CNEVMHeader nevm;
    const std::vector<uint8_t> markers{'b', 't', 'c', 'r', 'p', 'q', 'r', 'w'};
    std::copy(markers.begin(), markers.end(), nevm.nReceiptRoot.begin());
    std::vector<uint8_t> extra{'n', 'e', 'v', 'm'};
    const auto header{Encode(nevm)};
    extra.insert(extra.end(), header.begin(), header.end());
    std::optional<RecoveryRefreshWorkCommitment> decoded;
    const auto nevm_only{CoinbaseBlock(extra)};
    BOOST_CHECK(!HasBTCCReceiptCommitment(nevm_only));
    BOOST_CHECK(ExtractRecoveryRefreshWorkCommitment(nevm_only, decoded));
    BOOST_CHECK(!decoded);

    BOOST_REQUIRE(AppendRecoveryRefreshWorkCommitment(extra, branch.commitment));
    const auto carrier{CoinbaseBlock(extra)};
    BOOST_CHECK(!HasBTCCReceiptCommitment(carrier));
    BOOST_REQUIRE(ExtractRecoveryRefreshWorkCommitment(carrier, decoded));
    BOOST_CHECK(decoded == branch.commitment);

    const auto receipt{Encode(BTCCReceipt{})};
    extra.insert(extra.end(), std::begin(BTCC_RECEIPT_MAGIC_BYTES), std::end(BTCC_RECEIPT_MAGIC_BYTES));
    extra.insert(extra.end(), receipt.begin(), receipt.end());
    extra.insert(extra.end(), std::begin(BTCPREV_MAGIC_BYTES), std::end(BTCPREV_MAGIC_BYTES));
    extra.insert(extra.end(), nevm.nReceiptRoot.begin(), nevm.nReceiptRoot.end());
    const auto with_receipt{CoinbaseBlock(extra)};
    BTCCReceipt btcc;
    BOOST_CHECK(HasBTCCReceiptCommitment(with_receipt));
    BOOST_CHECK(ExtractBTCCReceipt(with_receipt, btcc));
    BOOST_REQUIRE(ExtractRecoveryRefreshWorkCommitment(with_receipt, decoded));
    BOOST_CHECK(decoded == branch.commitment);
}

BOOST_AUTO_TEST_CASE(proof_is_bound_to_f_and_g_not_a_mutable_local_wrapper)
{
    const auto& consensus{Params().GetConsensus()};
    WorkBranch branch{consensus};
    const auto first{branch.Verify(consensus)};
    BOOST_REQUIRE(first);
    BOOST_CHECK_EQUAL(first->EntropyBlockHash(), branch.entropy_header.GetHash());
    BOOST_CHECK_EQUAL(first->CarrierHash(), branch.Carrier().GetBlockHash());
    const auto original{branch.commitment};
    branch.commitment.group++;
    BOOST_CHECK(!branch.Verify(consensus));
    branch.commitment = original;
    branch.commitment.entropy_block_hash = TestHash(456);
    BOOST_CHECK(!branch.Verify(consensus));
    branch.commitment = original;
    branch.commitment.parent_work_hash = TestHash(789);
    BOOST_CHECK(!branch.Verify(consensus));
    branch.commitment = original;
    branch.commitment.proof.push_back(0);
    BOOST_CHECK(!branch.Verify(consensus));
    branch.commitment = original;
    const size_t ignored_hash_offset{Encode(branch.entropy_header.auxpow->getCoinbaseTx()).size()};
    BOOST_REQUIRE(ignored_hash_offset < branch.commitment.proof.size());
    branch.commitment.proof[ignored_hash_offset] = 1;
    BOOST_CHECK(!branch.Verify(consensus));
    branch.commitment = original;
    branch.commitment.proof[ignored_hash_offset + 32 + 1] = 1;
    BOOST_CHECK(!branch.Verify(consensus));
    branch.commitment = original;
    const auto original_header_hash{branch.entropy_header.GetHash()};
    // This fresh work sample is not required to reproduce F's accepted
    // mutable wrapper or establish a Bitcoin tip / Nexus reference claim.
    const auto replacement_parent_hash{SetValidAuxpow(branch.entropy_header, consensus, 1)};
    BOOST_CHECK(replacement_parent_hash != original.parent_work_hash);
    BOOST_CHECK_EQUAL(branch.entropy_header.GetHash(), original_header_hash);
    BOOST_CHECK(branch.Verify(consensus));
    branch.commitment.parent_work_hash = replacement_parent_hash;
    branch.commitment.proof = Encode(*branch.entropy_header.auxpow);
    const auto replacement{branch.Verify(consensus)};
    BOOST_REQUIRE(replacement);
    BOOST_CHECK(replacement->CommitmentHash() != first->CommitmentHash());
    BOOST_CHECK(GetRecoveryRefreshEntropyHash(consensus.hashGenesisBlock, TestHash(1), *first) !=
                GetRecoveryRefreshEntropyHash(consensus.hashGenesisBlock, TestHash(1), *replacement));
    BOOST_CHECK(!VerifyRecoveryRefreshWorkCommitment(branch.chainlock, branch.btcc, branch.config,
        branch.coordinates, branch.Authority(), original, consensus));
}

BOOST_AUTO_TEST_CASE(work_depth_and_full_validation_provenance_are_both_required)
{
    LOCK(::cs_main);
    const auto& consensus{Params().GetConsensus()};
    WorkBranch branch{consensus};
    const auto sample{branch.Verify(consensus)};
    BOOST_REQUIRE(sample);
    BOOST_CHECK(ValidateRecoveryRefreshWorkDepth(branch.chainlock, branch.btcc,
        branch.config, branch.coordinates, branch.Authority()));
    const auto indexed = [&] {
        return ValidateIndexedRecoveryRefreshWork(branch.chainlock, branch.btcc,
            branch.config, branch.coordinates, branch.Authority());
    };
    BOOST_CHECK(!indexed());
    branch.Index(*sample);
    BOOST_CHECK(indexed());
    auto& carrier{branch.Carrier()};
    carrier.nStatus |= BLOCK_ASSUMED_VALID;
    BOOST_CHECK(!indexed());
    carrier.nStatus &= ~BLOCK_ASSUMED_VALID;
    carrier.nStatus |= BLOCK_FAILED_VALID;
    BOOST_CHECK(!indexed());
    carrier.nStatus = BLOCK_VALID_TRANSACTIONS;
    BOOST_CHECK(!indexed());
    carrier.nStatus = BLOCK_VALID_SCRIPTS;
    carrier.pqRecoveryRefreshGroup++;
    BOOST_CHECK(!indexed());
    branch.Index(*sample);
    carrier.pqRecoveryRefreshEntropyBlockHash = TestHash(555);
    BOOST_CHECK(!indexed());
    branch.Index(*sample);
    auto& entropy{branch.indices[branch.coordinates.entropy_height]};
    const auto entropy_work{entropy.nChainWork};
    entropy.nChainWork = branch.indices[branch.coordinates.snapshot_height].nChainWork + 1;
    BOOST_CHECK(branch.Verify(consensus));
    BOOST_CHECK(!indexed());
    entropy.nChainWork = entropy_work;
    const auto authority_work{branch.Authority().nChainWork};
    branch.Authority().nChainWork = carrier.nChainWork + 1;
    BOOST_CHECK(!indexed());
    branch.Authority().nChainWork = authority_work;
    BOOST_CHECK(indexed());
    const auto seed{GetRecoveryRefreshEntropyHash(consensus.hashGenesisBlock, TestHash(42), *sample)};
    BOOST_REQUIRE(seed);
    const auto modifier{GetRecoveryRefreshRosterModifier(consensus.hashGenesisBlock, *seed, 1, 4)};
    BOOST_REQUIRE(modifier);
    BOOST_CHECK(modifier != GetRecoveryRefreshRosterModifier(consensus.hashGenesisBlock, *seed, 1, 5));
    BOOST_CHECK(!GetRecoveryRefreshRosterModifier(consensus.hashGenesisBlock, *seed, 1, 8));
    BOOST_CHECK(!GetRecoveryRefreshEntropyHash(uint256{}, TestHash(42), *sample));
    BOOST_CHECK(!GetRecoveryRefreshEntropyHash(consensus.hashGenesisBlock, uint256{}, *sample));

    WorkBranch falling_difficulty{consensus, /*harder_snapshot=*/true};
    BOOST_CHECK(falling_difficulty.Verify(consensus));
    BOOST_CHECK(!ValidateRecoveryRefreshWorkDepth(falling_difficulty.chainlock,
        falling_difficulty.btcc, falling_difficulty.config,
        falling_difficulty.coordinates, falling_difficulty.Authority()));
}

BOOST_AUTO_TEST_CASE(index_round_trip_retains_exact_sample_provenance)
{
    WorkBranch branch{Params().GetConsensus()};
    const auto sample{branch.Verify(Params().GetConsensus())};
    BOOST_REQUIRE(sample);
    branch.Index(*sample);
    CDataStream stream{SER_DISK, PROTOCOL_VERSION};
    stream << CDiskBlockIndex{&branch.Carrier()};
    CDiskBlockIndex decoded;
    stream >> decoded;
    BOOST_CHECK(stream.empty());
    BOOST_CHECK(decoded.pqRecoveryRefreshWorkValidated);
    BOOST_CHECK_EQUAL(decoded.pqRecoveryRefreshGroup, sample->Group());
    BOOST_CHECK_EQUAL(decoded.pqRecoveryRefreshEntropyBlockHash, sample->EntropyBlockHash());
    BOOST_CHECK_EQUAL(decoded.pqRecoveryRefreshParentWorkHash, sample->ParentWorkHash());
    BOOST_CHECK_EQUAL(decoded.pqRecoveryRefreshCommitmentHash, sample->CommitmentHash());
    CBlockIndex legacy;
    legacy.nHeight = 1;
    stream << CDiskBlockIndex{&legacy};
    CDiskBlockIndex decoded_legacy;
    stream >> decoded_legacy;
    BOOST_CHECK(stream.empty());
    BOOST_CHECK(!decoded_legacy.pqRecoveryRefreshWorkValidated);
    BOOST_CHECK(decoded_legacy.pqRecoveryRefreshEntropyBlockHash.IsNull());
}

BOOST_AUTO_TEST_SUITE_END()
