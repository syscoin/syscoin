// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <masternode/activemasternode.h>
#include <masternode/pq_operatorkeys.h>

#include <evo/deterministicmns.h>
#include <llmq/pq_global_auth.h>
#include <test/util/pq_active_child_cache.h>
#include <test/util/setup_common.h>
#include <llmq/pq_operator_key_state.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

using namespace llmq::pq;

namespace {

uint256 NonNullHash(uint8_t value)
{
    uint256 hash;
    hash.begin()[0] = value == 0 ? 1 : value;
    return hash;
}

slhdsa::SecretKey DeterministicGlobalKey()
{
    slhdsa::KeyGenerationSeed seed{};
    for (std::size_t i{0}; i < seed.size(); ++i) {
        seed[i] = static_cast<uint8_t>(0x40 + i);
    }
    auto key = slhdsa::GenerateSecretKey(seed);
    BOOST_REQUIRE(key);
    return std::move(*key);
}

LocalOperatorKeyManager DeterministicManager(uint8_t seed_offset = 0xa0)
{
    ChainLockMasterSeed seed{};
    for (std::size_t i{0}; i < seed.size(); ++i) {
        seed[i] = static_cast<uint8_t>(seed_offset + i);
    }
    return LocalOperatorKeyManager{DeterministicGlobalKey(), std::move(seed)};
}

ChildKeyTreeCommitment Commitment(uint8_t tag)
{
    ChildKeyTreeCommitment commitment;
    commitment.generation = 1;
    commitment.tree_id = NonNullHash(tag);
    commitment.root = NonNullHash(static_cast<uint8_t>(tag + 1));
    BOOST_REQUIRE(commitment.IsStructurallyValid());
    return commitment;
}

class ActiveMasternodeInfoGuard final {
public:
    ActiveMasternodeInfoGuard()
    {
        LOCK(activeMasternodeInfoCs);
        m_previous_mode = fMasternodeMode;
        m_previous = std::move(activeMasternodeInfo);
        activeMasternodeInfo = {};
        activeMasternodeInfo.identityGeneration =
            m_previous.identityGeneration + 1;
        fMasternodeMode = false;
    }

    ~ActiveMasternodeInfoGuard()
    {
        LOCK(activeMasternodeInfoCs);
        const uint64_t next_generation{
            activeMasternodeInfo.identityGeneration + 1};
        activeMasternodeInfo = std::move(m_previous);
        activeMasternodeInfo.identityGeneration = next_generation;
        fMasternodeMode = m_previous_mode;
    }

    ActiveMasternodeInfoGuard(const ActiveMasternodeInfoGuard&) = delete;
    ActiveMasternodeInfoGuard& operator=(
        const ActiveMasternodeInfoGuard&) = delete;

private:
    bool m_previous_mode{false};
    CActiveMasternodeInfo m_previous;
};

} // namespace

static_assert(!std::is_copy_constructible_v<LocalOperatorKeyManager>);
static_assert(!std::is_copy_assignable_v<LocalOperatorKeyManager>);
static_assert(std::is_nothrow_move_constructible_v<LocalOperatorKeyManager>);
static_assert(scheduled_wots::KEY_GENERATION_SEED_SIZE == 48);
static_assert(!std::is_copy_constructible_v<scheduled_wots::SecretKey>);
static_assert(!std::is_copy_assignable_v<scheduled_wots::SecretKey>);
static_assert(std::is_nothrow_move_constructible_v<scheduled_wots::SecretKey>);
static_assert(std::is_nothrow_move_assignable_v<scheduled_wots::SecretKey>);

BOOST_AUTO_TEST_SUITE(pq_operator_keys_tests)

BOOST_AUTO_TEST_CASE(canonical_registry_hash_matches_generic_hash)
{
    OperatorKeyScheduleView schedule;
    schedule.block_height = 100;
    schedule.first_mutable_epoch = 0;
    schedule.last_admissible_epoch = 7;
    BOOST_REQUIRE(schedule.IsStructurallyValid());

    std::vector<OperatorKeyState> states{
        OperatorKeyState::ForOperator(NonNullHash(2)),
        OperatorKeyState::ForOperator(NonNullHash(1)),
    };
    for (auto& state : states) {
        BOOST_REQUIRE(state.Advance(schedule) ==
                      OperatorKeyStateResult::OK);
    }
    std::sort(states.begin(), states.end(), [](const auto& lhs,
                                               const auto& rhs) {
        return lhs.pro_tx_hash < rhs.pro_tx_hash;
    });

    const uint256 genesis{NonNullHash(3)};
    const auto canonical{GetCanonicalPQKeyConsensusStateHash(
        genesis, states)};
    const auto generic{
        GetPQKeyConsensusStateHash(genesis, states)};
    BOOST_REQUIRE(canonical);
    BOOST_CHECK_EQUAL(canonical->ToString(),
        "f23b8fae7b896bc5c26408dc4d418df9435bce0b219979f3919febd607060ba7");
    BOOST_CHECK(canonical == generic);

    const std::vector<OperatorKeyState> empty;
    const auto canonical_empty{GetCanonicalPQKeyConsensusStateHash(
        genesis, empty)};
    BOOST_REQUIRE(canonical_empty);
    BOOST_CHECK(*canonical_empty == uint256S(
        "952f29534176f375e3cdd686f65cc66143a28d3a965d65566b7ed13a8cbce87c"));
    BOOST_CHECK(canonical_empty == GetPQKeyConsensusStateHash(
                                       genesis, empty));

    std::reverse(states.begin(), states.end());
    BOOST_CHECK(!GetCanonicalPQKeyConsensusStateHash(
        genesis, states));
    BOOST_CHECK(GetPQKeyConsensusStateHash(
                    genesis, states) == canonical);

    states[1] = states[0];
    BOOST_CHECK(!GetCanonicalPQKeyConsensusStateHash(
        genesis, states));
    BOOST_CHECK(!GetPQKeyConsensusStateHash(
        genesis, states));

    std::vector<OperatorKeyState> invalid(1);
    BOOST_CHECK(!GetCanonicalPQKeyConsensusStateHash(
        genesis, invalid));
    BOOST_CHECK(!GetPQKeyConsensusStateHash(
        genesis, invalid));
}

BOOST_AUTO_TEST_CASE(global_key_is_private_and_signing_is_purpose_scoped)
{
    auto manager = DeterministicManager();
    BOOST_REQUIRE(manager.IsValid());

    GlobalKeyRecord record;
    record.key_version = 1;
    record.activated_height = 100;
    record.public_key = manager.GetGlobalPublicKey();
    record.child_key_commitment = Commitment(20);
    BOOST_CHECK(manager.Matches(record));
    ++record.key_version;
    BOOST_CHECK(manager.Matches(record));
    record.public_key[0] ^= 1;
    BOOST_CHECK(!manager.Matches(record));

    const uint256 digest = NonNullHash(7);
    GlobalSignature signature{};
    BOOST_REQUIRE(manager.SignMNAUTH(digest, signature));
    BOOST_CHECK(slhdsa::Verify(
        manager.GetGlobalPublicKey(),
        std::span<const uint8_t>{digest.begin(), digest.size()},
        GetGlobalAuthContext(GlobalAuthPurpose::MNAUTH), signature));
    BOOST_CHECK(!slhdsa::Verify(
        manager.GetGlobalPublicKey(),
        std::span<const uint8_t>{digest.begin(), digest.size()},
        GetGlobalAuthContext(GlobalAuthPurpose::GLOBAL_ROTATION), signature));

    BOOST_REQUIRE(manager.SignGovernanceTrigger(digest, signature));
    BOOST_CHECK(slhdsa::Verify(
        manager.GetGlobalPublicKey(),
        std::span<const uint8_t>{digest.begin(), digest.size()},
        GetGlobalAuthContext(GlobalAuthPurpose::GOVERNANCE_TRIGGER),
        signature));
    BOOST_CHECK(!slhdsa::Verify(
        manager.GetGlobalPublicKey(),
        std::span<const uint8_t>{digest.begin(), digest.size()},
        GetGlobalAuthContext(GlobalAuthPurpose::GOVERNANCE_VOTE), signature));

    BOOST_REQUIRE(manager.SignGovernanceVote(digest, signature));
    BOOST_CHECK(slhdsa::Verify(
        manager.GetGlobalPublicKey(),
        std::span<const uint8_t>{digest.begin(), digest.size()},
        GetGlobalAuthContext(GlobalAuthPurpose::GOVERNANCE_VOTE), signature));
    BOOST_CHECK(!slhdsa::Verify(
        manager.GetGlobalPublicKey(),
        std::span<const uint8_t>{digest.begin(), digest.size()},
        GetGlobalAuthContext(GlobalAuthPurpose::GOVERNANCE_TRIGGER),
        signature));

    BOOST_REQUIRE(manager.SignGovernanceProposalVote(digest, signature));
    BOOST_CHECK(slhdsa::Verify(
        manager.GetGlobalPublicKey(),
        std::span<const uint8_t>{digest.begin(), digest.size()},
        GetGlobalAuthContext(
            GlobalAuthPurpose::GOVERNANCE_PROPOSAL_VOTE),
        signature));
    BOOST_CHECK(!slhdsa::Verify(
        manager.GetGlobalPublicKey(),
        std::span<const uint8_t>{digest.begin(), digest.size()},
        GetGlobalAuthContext(GlobalAuthPurpose::GOVERNANCE_VOTE),
        signature));

    uint256 null_digest;
    BOOST_CHECK(!manager.SignMNAUTH(null_digest, signature));
    BOOST_CHECK(std::all_of(signature.begin(), signature.end(),
                            [](uint8_t byte) { return byte == 0; }));
}

BOOST_AUTO_TEST_CASE(active_identity_reads_do_not_wait_for_global_signing)
{
    ActiveMasternodeInfoGuard active_info_guard;
    ChainLockMasterSeed seed{};
    for (std::size_t i{0}; i < seed.size(); ++i) {
        seed[i] = static_cast<uint8_t>(0xc0 + i);
    }
    auto manager = std::make_shared<LocalOperatorKeyManager>(
        DeterministicGlobalKey(), std::move(seed));
    BOOST_REQUIRE(manager->IsValid());

    const uint256 pro_tx_hash{NonNullHash(31)};
    constexpr uint32_t KEY_VERSION{7};
    {
        LOCK(activeMasternodeInfoCs);
        activeMasternodeInfo.operatorKeyManager = manager;
        activeMasternodeInfo.proTxHash = pro_tx_hash;
        activeMasternodeInfo.globalKeyVersion = KEY_VERSION;
        ++activeMasternodeInfo.identityGeneration;
        fMasternodeMode = true;
    }

    const uint256 digest{NonNullHash(32)};
    GlobalSignature signature{};
    bool sign_result{true};
    std::atomic_bool finished{false};
    std::thread signer{[&] {
        sign_result = SignActiveMasternodeMNAUTH(
            pro_tx_hash, KEY_VERSION, digest, signature);
        finished.store(true, std::memory_order_release);
    }};

    const auto observation_deadline{
        std::chrono::steady_clock::now() + std::chrono::seconds{30}};
    while (GetActiveMasternodeGlobalSigningCount() == 0 &&
           !finished.load(std::memory_order_acquire) &&
           std::chrono::steady_clock::now() < observation_deadline) {
        std::this_thread::yield();
    }
    const bool observed_inflight{
        GetActiveMasternodeGlobalSigningCount() == 1};

    uint256 observed_pro_tx_hash;
    uint32_t observed_key_version{0};
    GlobalPublicKey observed_public_key{};
    CService observed_service;
    const bool identity_read{GetActiveMasternodeIdentity(
        observed_pro_tx_hash, observed_key_version, observed_public_key,
        observed_service)};
    const bool identity_read_while_signing{
        GetActiveMasternodeGlobalSigningCount() == 1};

    bool rotated_while_signing{false};
    {
        LOCK(activeMasternodeInfoCs);
        if (GetActiveMasternodeGlobalSigningCount() == 1) {
            ++activeMasternodeInfo.globalKeyVersion;
            ++activeMasternodeInfo.identityGeneration;
            rotated_while_signing = true;
        }
    }
    signer.join();

    BOOST_REQUIRE(observed_inflight);
    BOOST_REQUIRE(identity_read);
    BOOST_CHECK(observed_pro_tx_hash == pro_tx_hash);
    BOOST_CHECK_EQUAL(observed_key_version, KEY_VERSION);
    BOOST_CHECK(observed_public_key == manager->GetGlobalPublicKey());
    BOOST_CHECK(identity_read_while_signing);
    BOOST_REQUIRE(rotated_while_signing);
    BOOST_CHECK(!sign_result);
    BOOST_CHECK(std::all_of(signature.begin(), signature.end(),
                            [](uint8_t byte) { return byte == 0; }));
}

BOOST_FIXTURE_TEST_CASE(superseded_child_build_yields_to_cached_root_and_epoch_lease_rejects_rotation, BasicTestingSetup)
{
    ActiveMasternodeInfoGuard guard;
    const auto genesis{NonNullHash(54)}, operator_id{NonNullHash(55)};
    const auto manager{std::make_shared<LocalOperatorKeyManager>(DeterministicManager())};
    const auto directory{m_path_root / "active-child-cache"};
    auto old{Commitment(1)};
    old.tree_id = GetChildKeyTreeId(genesis, operator_id, old.generation, old.first_epoch).value();
    auto current{old};
    ++current.generation;
    current.tree_id = GetChildKeyTreeId(genesis, operator_id, current.generation, current.first_epoch).value();
    const auto config{ChildKeyTreeConfig::FromCommitment(genesis, current)};
    BOOST_REQUIRE(config);
    // Only these two epochs will sign. Populate the rest of the public file with
    // synthetic keys to exercise the production-depth loader without 65,536 WOTS builds.
    const auto first{manager->BuildHiddenEpochTree(genesis, operator_id, current, 0)};
    const auto second{manager->BuildHiddenEpochTree(genesis, operator_id, current, 1)};
    BOOST_REQUIRE(first && second);
    ChildPublicKey padding{};
    padding.fill(5);
    const auto tree{ChildKeyTree::BuildFromEpochKeys(*config, [&](uint32_t epoch) -> ChildPublicKey {
        if (epoch == 0) return first->Root();
        if (epoch == 1) return second->Root();
        return padding;
    }, 1, nullptr)};
    BOOST_REQUIRE(tree);
    current.root = tree->GetRoot();
    BOOST_REQUIRE(tree->Save(ChildKeyTreeCachePath(directory, current)));

    const auto cache{std::make_shared<ActiveChildKeyCache>(manager, directory)};
    const auto wait_for = [](auto condition) {
        const auto deadline{std::chrono::steady_clock::now() + std::chrono::seconds{10}};
        while (!condition()) {
            if (std::chrono::steady_clock::now() >= deadline) return false;
            std::this_thread::sleep_for(std::chrono::milliseconds{2});
        }
        return true;
    };
    cache->Request(genesis, operator_id, {old});
    BOOST_REQUIRE(wait_for([&] { return ActiveChildKeyCacheTestAccess::IsBuilding(*cache, old); }));
    cache->RequestRecovery(genesis, {old});
    cache->Request(genesis, operator_id, {current});
    BOOST_CHECK(ActiveChildKeyCacheTestAccess::IsBuilding(*cache, old));
    cache->RequestRecovery(genesis, {});
    BOOST_CHECK(!ActiveChildKeyCacheTestAccess::IsBuilding(*cache, old));

    FrozenChildRootRecord record{operator_id, 1, 0, current};
    BOOST_REQUIRE(wait_for([&] { return cache->GetSigningMaterial(genesis, operator_id, record).has_value(); }));
    {
        LOCK(activeMasternodeInfoCs);
        fMasternodeMode = true;
        activeMasternodeInfo.proTxHash = operator_id;
        activeMasternodeInfo.globalKeyVersion = 1;
        activeMasternodeInfo.operatorKeyManager = manager;
        activeMasternodeInfo.childKeyCache = cache;
    }
    record.epoch = 1;
    auto gate{ActiveChildKeyCacheTestAccess::PauseEpochDerivation(*cache)};
    const auto references{cache.use_count()};
    std::optional<ActiveChildSigningMaterial> result;
    std::thread lookup{[&] { result = GetActiveMasternodeChildSigningMaterial(genesis, operator_id, record); }};
    const bool pinned{wait_for([&] { return cache.use_count() > references; })};
    const bool rotated{pinned && wait_for([&] {
        TRY_LOCK(activeMasternodeInfoCs, lock);
        if (!lock) return false;
        ++activeMasternodeInfo.identityGeneration;
        return true;
    })};
    gate.unlock();
    lookup.join();
    BOOST_CHECK(pinned);
    BOOST_CHECK(rotated);
    BOOST_CHECK(!result);
    BOOST_CHECK(GetActiveMasternodeChildSigningMaterial(genesis, operator_id, record));
}

BOOST_AUTO_TEST_CASE(active_child_material_lease_tracks_current_identity)
{
    ActiveMasternodeInfoGuard active_info_guard;
    auto manager = std::make_shared<LocalOperatorKeyManager>(
        DeterministicManager(0xc8));
    BOOST_REQUIRE(manager->IsValid());

    const uint256 pro_tx_hash{NonNullHash(36)};
    constexpr uint32_t ACTIVE_KEY_VERSION{7};
    constexpr uint32_t FROZEN_KEY_VERSION{3};
    uint64_t identity_generation{0};
    {
        LOCK(activeMasternodeInfoCs);
        activeMasternodeInfo.operatorKeyManager = manager;
        activeMasternodeInfo.proTxHash = pro_tx_hash;
        activeMasternodeInfo.globalKeyVersion = ACTIVE_KEY_VERSION;
        identity_generation = ++activeMasternodeInfo.identityGeneration;
        fMasternodeMode = true;
    }

    FrozenChildRootRecord frozen{
        pro_tx_hash, FROZEN_KEY_VERSION, 0, Commitment(37)};
    BOOST_REQUIRE(frozen.IsStructurallyValid());
    BOOST_REQUIRE_LT(frozen.global_key_version, ACTIVE_KEY_VERSION);

    ActiveChildSigningMaterial material;
    material.active_key_manager = manager;
    material.active_global_key_version = ACTIVE_KEY_VERSION;
    material.active_identity_generation = identity_generation;
    BOOST_CHECK(IsActiveMasternodeChildSigningMaterialCurrent(
        frozen.pro_tx_hash, material));

    uint64_t rotated_generation{0};
    {
        LOCK(activeMasternodeInfoCs);
        ++activeMasternodeInfo.globalKeyVersion;
        rotated_generation = ++activeMasternodeInfo.identityGeneration;
    }
    BOOST_CHECK(!IsActiveMasternodeChildSigningMaterialCurrent(
        frozen.pro_tx_hash, material));

    // The old frozen record remains usable after rotation when the current
    // manager can still derive its exact committed root; only the active
    // identity lease changes.
    material.active_global_key_version = ACTIVE_KEY_VERSION + 1;
    material.active_identity_generation = rotated_generation;
    BOOST_CHECK(IsActiveMasternodeChildSigningMaterialCurrent(
        frozen.pro_tx_hash, material));
}

BOOST_AUTO_TEST_CASE(mnauth_waiter_precedes_queued_governance_signing)
{
    ActiveMasternodeInfoGuard active_info_guard;
    ChainLockMasterSeed seed{};
    for (std::size_t i{0}; i < seed.size(); ++i) {
        seed[i] = static_cast<uint8_t>(0xd0 + i);
    }
    auto manager = std::make_shared<LocalOperatorKeyManager>(
        DeterministicGlobalKey(), std::move(seed));
    BOOST_REQUIRE(manager->IsValid());

    const uint256 pro_tx_hash{NonNullHash(41)};
    constexpr uint32_t KEY_VERSION{9};
    {
        LOCK(activeMasternodeInfoCs);
        activeMasternodeInfo.operatorKeyManager = manager;
        activeMasternodeInfo.proTxHash = pro_tx_hash;
        activeMasternodeInfo.globalKeyVersion = KEY_VERSION;
        ++activeMasternodeInfo.identityGeneration;
        fMasternodeMode = true;
    }

    std::atomic_bool release_waiters{false};
    std::atomic_bool mnauth_ready{false};
    std::atomic_bool governance_ready{false};
    std::atomic_bool first_finished{false};
    std::atomic<int> completion_sequence{0};
    int first_order{0};
    int mnauth_order{0};
    int second_governance_order{0};
    bool first_result{false};
    bool mnauth_result{false};
    bool second_governance_result{false};
    GlobalSignature first_signature{};
    GlobalSignature mnauth_signature{};
    GlobalSignature second_governance_signature{};

    std::thread mnauth_waiter{[&] {
        mnauth_ready.store(true, std::memory_order_release);
        while (!release_waiters.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
        mnauth_result = SignActiveMasternodeMNAUTH(
            pro_tx_hash, KEY_VERSION, NonNullHash(42), mnauth_signature);
        mnauth_order = completion_sequence.fetch_add(
                            1, std::memory_order_acq_rel) +
                        1;
    }};
    std::thread governance_waiter{[&] {
        governance_ready.store(true, std::memory_order_release);
        while (!release_waiters.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
        second_governance_result =
            SignActiveMasternodeGovernanceProposalVote(
                pro_tx_hash, KEY_VERSION, NonNullHash(43),
                second_governance_signature);
        second_governance_order = completion_sequence.fetch_add(
                                      1, std::memory_order_acq_rel) +
                                  1;
    }};

    const auto readiness_deadline{
        std::chrono::steady_clock::now() + std::chrono::seconds{30}};
    while ((!mnauth_ready.load(std::memory_order_acquire) ||
            !governance_ready.load(std::memory_order_acquire)) &&
           std::chrono::steady_clock::now() < readiness_deadline) {
        std::this_thread::yield();
    }

    std::thread first_governance{[&] {
        first_result = SignActiveMasternodeGovernanceTrigger(
            pro_tx_hash, KEY_VERSION, NonNullHash(44), first_signature);
        first_order = completion_sequence.fetch_add(
                          1, std::memory_order_acq_rel) +
                      1;
        first_finished.store(true, std::memory_order_release);
    }};
    const auto active_deadline{
        std::chrono::steady_clock::now() + std::chrono::seconds{30}};
    bool observed_first_active{false};
    while (!first_finished.load(std::memory_order_acquire) &&
           std::chrono::steady_clock::now() < active_deadline) {
        if (GetActiveMasternodeGlobalSigningCount() == 1) {
            observed_first_active = true;
            break;
        }
        std::this_thread::yield();
    }

    release_waiters.store(true, std::memory_order_release);
    const auto queued_deadline{
        std::chrono::steady_clock::now() + std::chrono::seconds{30}};
    bool observed_competing_waiters{false};
    while (!first_finished.load(std::memory_order_acquire) &&
           std::chrono::steady_clock::now() < queued_deadline) {
        const auto stats{GetActiveMasternodeGlobalSigningStats()};
        if (stats.mnauth_waiters == 1 && stats.governance_waiters == 1) {
            observed_competing_waiters = true;
            break;
        }
        std::this_thread::yield();
    }

    first_governance.join();
    mnauth_waiter.join();
    governance_waiter.join();

    BOOST_CHECK(mnauth_ready.load(std::memory_order_acquire));
    BOOST_CHECK(governance_ready.load(std::memory_order_acquire));
    BOOST_REQUIRE(observed_first_active);
    BOOST_REQUIRE(observed_competing_waiters);
    BOOST_REQUIRE(first_result);
    BOOST_REQUIRE(mnauth_result);
    BOOST_REQUIRE(second_governance_result);
    BOOST_CHECK_EQUAL(first_order, 1);
    BOOST_CHECK_EQUAL(mnauth_order, 2);
    BOOST_CHECK_EQUAL(second_governance_order, 3);
}

BOOST_AUTO_TEST_CASE(committed_child_kdf_is_deterministic_and_tree_bound)
{
    auto first_manager = DeterministicManager();
    auto second_manager = DeterministicManager();
    const uint256 genesis = NonNullHash(1);
    const uint256 operator_id = NonNullHash(2);
    const auto commitment_for = [](const uint256& network, const uint256& id, uint32_t generation) {
        ChildKeyTreeCommitment commitment;
        commitment.generation = generation;
        commitment.tree_id = GetChildKeyTreeId(network, id, generation, 0).value();
        commitment.root = NonNullHash(3);
        return commitment;
    };
    const auto original{commitment_for(genesis, operator_id, 1)};
    const auto first{first_manager.BuildHiddenEpochTree(genesis, operator_id, original, 9)};
    const auto second{second_manager.BuildHiddenEpochTree(genesis, operator_id, original, 9)};
    BOOST_REQUIRE(first && second);
    BOOST_CHECK(first->Root() == second->Root());
    const auto other_network{NonNullHash(4)};
    const auto other_id{NonNullHash(5)};
    const auto network{first_manager.BuildHiddenEpochTree(other_network, operator_id,
        commitment_for(other_network, operator_id, 1), 9)};
    const auto identity{first_manager.BuildHiddenEpochTree(genesis, other_id,
        commitment_for(genesis, other_id, 1), 9)};
    const auto generation{first_manager.BuildHiddenEpochTree(genesis, operator_id,
        commitment_for(genesis, operator_id, 2), 9)};
    const auto epoch{first_manager.BuildHiddenEpochTree(genesis, operator_id, original, 10)};
    const auto master{DeterministicManager(0xb0).BuildHiddenEpochTree(genesis, operator_id, original, 9)};
    BOOST_REQUIRE(network && identity && generation && epoch && master);
    BOOST_CHECK(first->Root() != network->Root());
    BOOST_CHECK(first->Root() != identity->Root());
    BOOST_CHECK(first->Root() != generation->Root());
    BOOST_CHECK(first->Root() != epoch->Root());
    BOOST_CHECK(first->Root() != master->Root());
    BOOST_CHECK(!first_manager.BuildHiddenEpochTree(other_network, operator_id, original, 9));
    BOOST_CHECK(!first_manager.BuildHiddenEpochTree(genesis, other_id, original, 9));
    BOOST_CHECK(!first_manager.BuildHiddenEpochTree(genesis, operator_id, original, CHILD_KEY_TREE_LEAF_COUNT));
    ChainLockMasterSeed seed{}, imported{};
    seed.front() = 1;
    BOOST_CHECK(ImportChainLockMasterSeed(seed, imported) && imported == seed);
    BOOST_CHECK(!ImportChainLockMasterSeed(ChainLockMasterSeed{}, imported));
    BOOST_CHECK(imported == ChainLockMasterSeed{});
}

BOOST_AUTO_TEST_SUITE_END()
