// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <evo/pq_registry.h>
#include <llmq/pq_chainlock_test_fixture.h>

#include <arith_uint256.h>
#include <chain.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <masternode/pq_operatorkeys.h>
#include <test/util/pq_role_key.h>
#include <evo/providertx.h>
#include <evo/specialtx.h>
#include <hash.h>
#include <key.h>
#include <llmq/pq_global_auth.h>
#include <llmq/pq_quorum_builder.h>
#include <messagesigner.h>
#include <node/blockstorage.h>
#include <pow.h>
#include <test/util/pq_crypto_batch.h>
#include <test/util/pq_refresh_handoff.h>
#include <test/util/setup_common.h>
#include <util/fs.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <ios>
#include <limits>
#include <map>
#include <new>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using namespace llmq::pq;

namespace llmq::pq::test {

struct PQRegistryReconstructionStats {
    uint64_t authenticated_records{0};
    uint64_t reused_records{0};
    uint64_t state_hashes{0};
    std::size_t cached_views{0};
    std::size_t cached_payment_views{0};
    uint64_t gc_floor_revision{0};
    uint64_t gc_floor_state_revision{0};
    uint64_t snapshot_content_revision{0};
    bool has_validated_gc_pass{false};
    uint64_t gc_context_authentications{0};
};

class PQRegistryManagerTestAccess {
public:
    static bool PaymentEligibilityCacheIsConsistent(
        const PQRegistryManager& manager)
    {
        LOCK(manager.m_mutex);
        if (manager.m_payment_eligibility_cache.size() >
                PQ_PAYMENT_ELIGIBILITY_CACHE_SIZE ||
            manager.m_payment_eligibility_cache.size() !=
                manager.m_payment_eligibility_cache_index.size()) {
            return false;
        }
        for (auto entry{manager.m_payment_eligibility_cache.begin()};
             entry != manager.m_payment_eligibility_cache.end(); ++entry) {
            const auto indexed{
                manager.m_payment_eligibility_cache_index.find(entry->first)};
            if (indexed == manager.m_payment_eligibility_cache_index.end() ||
                indexed->second != entry) {
                return false;
            }
        }
        return true;
    }

    static PQRegistryReconstructionStats Stats(
        const PQRegistryManager& manager)
    {
        LOCK(manager.m_mutex);
        return {manager.m_reconstruction_authenticated_records,
                manager.m_reconstruction_reused_records,
                manager.m_reconstruction_state_hashes,
                manager.m_snapshot_cache.size(),
                manager.m_payment_eligibility_cache.size(),
                manager.m_gc_floor_revision,
                manager.m_gc_floor_state_revision,
                manager.m_snapshot_content_revision,
                manager.m_validated_gc_pass.has_value(),
                manager.m_gc_context_authentications};
    }

    static void ResetReconstructionStats(
        const PQRegistryManager& manager)
    {
        LOCK(manager.m_mutex);
        manager.m_reconstruction_authenticated_records = 0;
        manager.m_reconstruction_reused_records = 0;
        manager.m_reconstruction_state_hashes = 0;
        manager.m_gc_context_authentications = 0;
    }

    static void DropAllCaches(PQRegistryManager& manager)
    {
        LOCK(manager.m_mutex);
        manager.m_snapshot_cache.clear();
        manager.m_snapshot_cache_index.clear();
        manager.m_payment_eligibility_cache.clear();
        manager.m_payment_eligibility_cache_index.clear();
        manager.m_validated_gc_pass.reset();
        manager.m_snapshot_db->SetReadCacheSize(0);
        manager.m_snapshot_db->SetReadCacheSize(
            PQ_REGISTRY_SNAPSHOT_CACHE_SIZE);
    }

    static void DropCachedSnapshot(
        PQRegistryManager& manager,
        const uint256& block_hash)
    {
        LOCK(manager.m_mutex);
        const auto cached{
            manager.m_snapshot_cache_index.find(block_hash)};
        if (cached == manager.m_snapshot_cache_index.end()) return;
        manager.m_snapshot_cache.erase(cached->second);
        manager.m_snapshot_cache_index.erase(cached);
    }

    static bool ReadExactDiskSnapshot(
        PQRegistryManager& manager,
        const uint256& block_hash,
        PQRegistryDiskSnapshot& snapshot)
    {
        LOCK(manager.m_mutex);
        using ExactReadResult = typename CEvoDB<
            uint256, PQRegistryDiskSnapshot,
            StaticSaltedHasher>::ExactDiskReadResult;
        return manager.m_snapshot_db->ReadExactDiskForGC(
                   block_hash, snapshot,
                   PQRegistryDiskSnapshot::MAX_SERIALIZED_SIZE) ==
               ExactReadResult::FOUND;
    }

    static bool EraseExactDiskSnapshot(
        PQRegistryManager& manager,
        const uint256& block_hash)
    {
        LOCK(manager.m_mutex);
        const std::array<uint256, 1> keys{block_hash};
        if (!manager.NoteSnapshotContentMutationLocked()) return false;
        return manager.m_snapshot_db->EraseExactDiskKeysForGC(
            keys, /*fSync=*/true);
    }

    static bool EraseExactDiskSnapshots(
        PQRegistryManager& manager,
        std::span<const uint256> block_hashes)
    {
        LOCK(manager.m_mutex);
        if (!manager.NoteSnapshotContentMutationLocked()) return false;
        return manager.m_snapshot_db->EraseExactDiskKeysForGC(
            block_hashes, /*fSync=*/true);
    }

    static bool AppendTrailingDiskByte(
        PQRegistryManager& manager,
        const uint256& block_hash)
    {
        LOCK(manager.m_mutex);
        if (!manager.NoteSnapshotContentMutationLocked()) return false;
        return manager.m_snapshot_db->AppendTrailingValueByteForTesting(
            block_hash);
    }

    static bool RewriteExactDiskSnapshot(
        PQRegistryManager& manager,
        const uint256& block_hash,
        const PQRegistryDiskSnapshot& snapshot)
    {
        LOCK(manager.m_mutex);
        const auto cached{manager.m_snapshot_cache_index.find(block_hash)};
        if (cached != manager.m_snapshot_cache_index.end()) {
            manager.m_snapshot_cache.erase(cached->second);
            manager.m_snapshot_cache_index.erase(cached);
        }
        if (!manager.NoteSnapshotContentMutationLocked()) return false;
        return manager.m_snapshot_db->WriteThrough(
            block_hash, snapshot, /*fSync=*/true);
    }

    static std::vector<std::pair<uint256, std::size_t>>
    PersistedDiskValueSizes(PQRegistryManager& manager)
    {
        LOCK(manager.m_mutex);
        LOCK(manager.m_snapshot_db->cs);
        std::vector<std::pair<uint256, std::size_t>> values;
        std::unique_ptr<CDBIterator> cursor{
            manager.m_snapshot_db->NewIterator()};
        if (!cursor) return values;
        cursor->SeekToFirst();
        while (cursor->Valid()) {
            uint256 key;
            if (!cursor->GetKeyExact(key)) return {};
            values.emplace_back(key, cursor->GetValueSize());
            cursor->Next();
        }
        cursor->CheckStatus();
        return values;
    }

    static CEvoDB<uint256, PQRegistryDiskSnapshot, StaticSaltedHasher>&
    SnapshotDB(PQRegistryManager& manager)
    {
        return *manager.m_snapshot_db;
    }
};

} // namespace llmq::pq::test

namespace {

CEvoDB<uint256, PQRegistryDiskSnapshot, StaticSaltedHasher>&
SnapshotDB(PQRegistryManager& manager)
{
    return test::PQRegistryManagerTestAccess::SnapshotDB(manager);
}

uint256 NonNullHash(uint32_t value)
{
    uint256 hash;
    hash.begin()[0] = value & 0xff;
    hash.begin()[1] = (value >> 8) & 0xff;
    hash.begin()[2] = (value >> 16) & 0xff;
    hash.begin()[3] = (value >> 24) & 0xff;
    if (hash.IsNull()) hash.begin()[0] = 1;
    return hash;
}

PQRegistryConfig Config()
{
    PQRegistryConfig config;
    config.preparation_height = 1000;
    config.schedule.epoch_origin = 1440;
    config.registration_cutoff_blocks = 144;
    config.future_horizon_epochs = 8;
    return config;
}

PQRegistryConfig FastConfig()
{
    auto config{Config()};
    // Epoch zero freezes one block after preparation. This keeps cutoff and
    // historical-root tests fast without changing the consensus cadence.
    config.preparation_height = 1295;
    return config;
}

DBParams MemoryDB(uint32_t id)
{
    return DBParams{
        .path = fs::PathFromString(
            "testdb_pq_registry_roots_" + std::to_string(id)),
        .cache_bytes = static_cast<std::size_t>(1 << 20),
        .memory_only = true,
        .wipe_data = true,
    };
}

OperatorCredential DeterministicKey(uint8_t offset)
{
    std::array<uint8_t, OperatorCredential::SEED_SIZE> seed;
    for (std::size_t i{0}; i < seed.size(); ++i) {
        seed[i] = static_cast<uint8_t>(i + offset);
    }
    auto key{OperatorCredential::FromSeed(NonNullHash(1), seed)};
    BOOST_REQUIRE(key);
    return std::move(*key);
}

GlobalSignature SignDigest(const OperatorCredential& key,
                           GlobalAuthPurpose purpose,
                           const uint256& digest)
{
    GlobalSignature signature;
    BOOST_REQUIRE(key.Sign(purpose, digest, signature));
    return signature;
}

ChildKeyTreeCommitment CommitmentAt(const PQRegistryConfig& config,
                                    const uint256& genesis,
                                    const uint256& pro_tx_hash,
                                    int32_t height,
                                    uint32_t generation,
                                    uint32_t tag)
{
    const auto view{DeriveOperatorKeyScheduleView(
        config.schedule, height, config.registration_cutoff_blocks,
        config.future_horizon_epochs)};
    BOOST_REQUIRE(view);
    ChildKeyTreeCommitment commitment;
    commitment.generation = generation;
    commitment.first_epoch = view->first_mutable_epoch;
    const auto tree_id{GetChildKeyTreeId(
        genesis, pro_tx_hash, generation, commitment.first_epoch)};
    BOOST_REQUIRE(tree_id);
    commitment.tree_id = *tree_id;
    commitment.root = NonNullHash(60'000 + tag);
    BOOST_REQUIRE(commitment.IsStructurallyValid());
    return commitment;
}

GlobalKeyRecord Candidate(const OperatorCredential& key,
                          uint32_t key_version,
                          const ChildKeyTreeCommitment& commitment)
{
    GlobalKeyRecord candidate;
    candidate.key_version = key_version;
    candidate.child_key_commitment = commitment;
    BOOST_REQUIRE(key.GetPublicKey(candidate.public_key));
    BOOST_REQUIRE(IsGlobalKeyCandidateStructurallyValid(candidate));
    return candidate;
}

GlobalKeyRecord Candidate(const GlobalPublicKey& public_key,
                          uint32_t key_version,
                          const ChildKeyTreeCommitment& commitment)
{
    GlobalKeyRecord candidate;
    candidate.key_version = key_version;
    candidate.child_key_commitment = commitment;
    candidate.public_key = public_key;
    BOOST_REQUIRE(IsGlobalKeyCandidateStructurallyValid(candidate));
    return candidate;
}

CMutableTransaction BaseTransaction(uint32_t id, int32_t version)
{
    CMutableTransaction tx;
    tx.nVersion = version;
    tx.vin.emplace_back(COutPoint{NonNullHash(10'000 + id), id});
    tx.vout.emplace_back(1, CScript{} << OP_TRUE);
    return tx;
}

CTransactionRef GlobalRegistration(const uint256& genesis,
                                   const uint256& pro_tx_hash,
                                   const OperatorCredential& key,
                                   const CKey& owner_key,
                                   const ChildKeyTreeCommitment& commitment,
                                   uint32_t id)
{
    CMutableTransaction tx{BaseTransaction(id, PQ_GLOBAL_KEY_TX_VERSION)};
    GlobalKeyTxPayload payload;
    payload.operation = GlobalKeyOperation::INITIAL;
    payload.pro_tx_hash = pro_tx_hash;
    payload.candidate = Candidate(key, /*key_version=*/1, commitment);
    payload.transaction_inputs_hash = CalcTxInputsHash(CTransaction{tx});
    const auto owner_digest{
        GetGlobalOwnerRegistrationAuthorizationHash(genesis, payload)};
    BOOST_REQUIRE(owner_digest);
    std::vector<unsigned char> owner_signature;
    BOOST_REQUIRE(CHashSigner::SignHash(
        *owner_digest, owner_key, owner_signature));
    BOOST_REQUIRE_EQUAL(owner_signature.size(),
                        COMPACT_ECDSA_SIGNATURE_SIZE);
    std::copy(owner_signature.begin(), owner_signature.end(),
              payload.owner_authorization.begin());
    const auto digest{GetGlobalRegistrationAuthorizationHash(
        genesis, pro_tx_hash, payload.candidate,
        payload.transaction_inputs_hash)};
    BOOST_REQUIRE(digest);
    payload.authorization = SignDigest(
        key, GlobalAuthPurpose::GLOBAL_REGISTRATION, *digest);
    SetTxPayload(tx, payload);
    return MakeTransactionRef(std::move(tx));
}

CTransactionRef GlobalRotation(const uint256& genesis,
                               const uint256& pro_tx_hash,
                               const GlobalKeyRecord& current,
                               const OperatorCredential& current_key,
                               const OperatorCredential& replacement_key,
                               const ChildKeyTreeCommitment& commitment,
                               uint32_t id)
{
    CMutableTransaction tx{BaseTransaction(id, PQ_GLOBAL_KEY_TX_VERSION)};
    GlobalKeyTxPayload payload;
    payload.operation = GlobalKeyOperation::ROTATE;
    payload.pro_tx_hash = pro_tx_hash;
    payload.candidate = Candidate(
        replacement_key, current.key_version + 1, commitment);
    payload.transaction_inputs_hash = CalcTxInputsHash(CTransaction{tx});
    const auto digest{GetGlobalRotationAuthorizationHash(
        genesis, pro_tx_hash, current, payload.candidate,
        payload.transaction_inputs_hash)};
    BOOST_REQUIRE(digest);
    payload.authorization = SignDigest(
        current_key, GlobalAuthPurpose::GLOBAL_ROTATION, *digest);
    payload.candidate_pop = SignDigest(replacement_key, GlobalAuthPurpose::ROTATION_POSSESSION, *digest);
    SetTxPayload(tx, payload);
    return MakeTransactionRef(std::move(tx));
}

CTransactionRef GlobalRecovery(const uint256& genesis,
                               const uint256& pro_tx_hash,
                               const GlobalKeyRecord& current,
                               const OperatorCredential& recovery_key,
                               const CKey& owner_key,
                               const ChildKeyTreeCommitment& commitment,
                               uint32_t id)
{
    CMutableTransaction tx{BaseTransaction(id, PQ_GLOBAL_KEY_TX_VERSION)};
    GlobalKeyTxPayload payload;
    payload.operation = GlobalKeyOperation::INITIAL;
    payload.pro_tx_hash = pro_tx_hash;
    payload.candidate = Candidate(
        recovery_key, current.key_version + 1, commitment);
    payload.transaction_inputs_hash = CalcTxInputsHash(CTransaction{tx});
    const auto owner_digest{
        GetGlobalOwnerRegistrationAuthorizationHash(genesis, payload)};
    BOOST_REQUIRE(owner_digest);
    std::vector<unsigned char> owner_signature;
    BOOST_REQUIRE(CHashSigner::SignHash(
        *owner_digest, owner_key, owner_signature));
    BOOST_REQUIRE_EQUAL(owner_signature.size(),
                        COMPACT_ECDSA_SIGNATURE_SIZE);
    std::copy(owner_signature.begin(), owner_signature.end(),
              payload.owner_authorization.begin());
    const auto digest{GetGlobalRecoveryAuthorizationHash(
        genesis, pro_tx_hash, current, payload.candidate,
        payload.transaction_inputs_hash)};
    BOOST_REQUIRE(digest);
    payload.authorization = SignDigest(
        recovery_key, GlobalAuthPurpose::RECOVERY_POSSESSION, *digest);
    SetTxPayload(tx, payload);
    return MakeTransactionRef(std::move(tx));
}

CTransactionRef ProviderRevocation(const uint256& genesis,
                                   const uint256& pro_tx_hash,
                                   const GlobalKeyRecord& current,
                                   const OperatorCredential& current_key,
                                   uint32_t id)
{
    CMutableTransaction tx{
        BaseTransaction(id, SYSCOIN_TX_VERSION_MN_UPDATE_REVOKE)};
    CProUpRevTx payload;
    payload.nVersion = CProUpRevTx::PQ_VERSION;
    payload.proTxHash = pro_tx_hash;
    payload.nReason = CProUpRevTx::REASON_COMPROMISED_KEYS;
    payload.inputsHash = CalcTxInputsHash(CTransaction{tx});
    payload.globalKeyVersion = current.key_version;

    ProviderRevokeAuthorization authorization;
    authorization.payload_version = payload.nVersion;
    authorization.pro_tx_hash = pro_tx_hash;
    authorization.global_key_version = payload.globalKeyVersion;
    authorization.reason = payload.nReason;
    authorization.transaction_inputs_hash = payload.inputsHash;
    const auto digest{GetProviderRevokeAuthorizationHash(
        genesis, current, authorization)};
    BOOST_REQUIRE(digest);
    payload.pqSig = SignDigest(
        current_key, GlobalAuthPurpose::PROVIDER_REVOKE, *digest);
    SetTxPayload(tx, payload);
    return MakeTransactionRef(std::move(tx));
}

CTransactionRef OrdinaryTransaction(uint32_t id)
{
    return MakeTransactionRef(BaseTransaction(id, /*version=*/2));
}

CTransactionRef RecoveryReadinessTransaction(
    const uint256& genesis, const uint256& pro_tx_hash,
    const GlobalKeyRecord& current, const OperatorCredential& key,
    const RecoveryRefreshCoordinates& coordinates,
    const uint256& reference_hash, uint32_t id)
{
    auto tx{BaseTransaction(id, PQ_RECOVERY_READINESS_TX_VERSION)};
    RecoveryReadinessTxPayload payload;
    payload.readiness.pro_tx_hash = pro_tx_hash;
    payload.readiness.global_key_version = current.key_version;
    payload.readiness.group = coordinates.group;
    payload.readiness.reference_height = coordinates.readiness_reference_height;
    payload.readiness.reference_hash = reference_hash;
    payload.readiness.transaction_inputs_hash = CalcTxInputsHash(CTransaction(tx));
    const auto digest{GetRecoveryReadinessAuthorizationHash(genesis, current, payload.readiness)};
    BOOST_REQUIRE(digest);
    payload.signature = SignDigest(key, GlobalAuthPurpose::RECOVERY_READINESS, *digest);
    SetTxPayload(tx, payload);
    return MakeTransactionRef(std::move(tx));
}

CTransactionRef CorruptAuthorization(const CTransactionRef& transaction)
{
    CMutableTransaction corrupted{*transaction};
    GlobalKeyTxPayload payload;
    BOOST_REQUIRE(GetTxPayload(corrupted, payload));
    payload.authorization[payload.authorization.size() / 2] ^= 0x5a;
    SetTxPayload(corrupted, payload);
    return MakeTransactionRef(std::move(corrupted));
}

CBlock Block(const uint256& previous,
             uint32_t id,
             std::vector<CTransactionRef> transactions)
{
    CBlock block;
    block.nVersion = 1;
    block.hashPrevBlock = previous;
    block.hashMerkleRoot = NonNullHash(20'000 + id);
    block.nTime = 1'700'000'000 + id;
    block.nBits = 0x207fffff;
    block.nNonce = id;
    block.vtx = std::move(transactions);
    return block;
}

PQRegistryCallbacks Members(const uint256& genesis_hash,
                            std::vector<uint256> before,
                            std::vector<uint256> after,
                            const CKeyID& owner_key_id,
                            bool owner_authorized = true)
{
    const auto contains = [](const std::vector<uint256>& members,
                             const uint256& hash) {
        return std::find(members.begin(), members.end(), hash) !=
               members.end();
    };
    return PQRegistryCallbacks{
        [before = std::move(before), contains](const uint256& hash) {
            return contains(before, hash);
        },
        [after = std::move(after), contains](const uint256& hash) {
            return contains(after, hash);
        },
        [=](const GlobalKeyTxPayload& payload,
            const uint256& authorization_hash) {
            const auto expected{
                GetGlobalOwnerRegistrationAuthorizationHash(
                    genesis_hash, payload)};
            return owner_authorized && expected &&
                   *expected == authorization_hash &&
                   VerifyGlobalOwnerRegistrationAuthorization(
                       genesis_hash, payload, owner_key_id);
        },
    };
}

PQRegistryCallbacks Member(const uint256& genesis_hash,
                           const uint256& pro_tx_hash,
                           const CKeyID& owner_key_id,
                           bool exists_after = true,
                           bool owner_authorized = true)
{
    return Members(genesis_hash, {pro_tx_hash},
                   exists_after ? std::vector<uint256>{pro_tx_hash}
                                : std::vector<uint256>{},
                   owner_key_id, owner_authorized);
}

const OperatorKeyState& OnlyOperator(const PQRegistrySnapshot& snapshot)
{
    BOOST_REQUIRE_EQUAL(snapshot.operator_states.size(), 1U);
    return snapshot.operator_states.front();
}

const OperatorKeyState& RequiredOperator(const PQRegistrySnapshot& snapshot,
                                         const uint256& pro_tx_hash)
{
    const auto* state{snapshot.FindOperator(pro_tx_hash)};
    BOOST_REQUIRE(state != nullptr);
    return *state;
}

evo::AuxiliaryHistoryGCAuthorization FloorAuthorization(int32_t height,
                                                        uint32_t tag)
{
    return {
        evo::AuxiliaryHistoryGCAuthorizationSource::
            ENFORCED_DURABLE_CHAINLOCK,
        {height, NonNullHash(tag)},
    };
}

evo::AuxiliaryHistoryGCComponent FloorComponent(
    const evo::PQRegistryGCClosure& closure)
{
    const auto encoded{evo::EncodePQRegistryGCClosure(closure)};
    BOOST_REQUIRE(encoded);
    evo::AuxiliaryHistoryGCComponent component{
        evo::PQRegistryGCClosure::VERSION,
        closure.generation,
        *encoded,
    };
    BOOST_REQUIRE(component.IsValid());
    return component;
}

evo::AuxiliaryHistoryGCState PendingPQGCState(
    const uint256& configuration_id,
    const evo::AuxiliaryHistoryGCAuthorization& authorization,
    const evo::AuxiliaryHistoryGCComponent& target,
    const evo::PQRegistryGCEraseManifest& manifest,
    const std::optional<evo::AuxiliaryHistoryGCComponent>& previous,
    uint32_t tag)
{
    const auto payload{evo::EncodePQRegistryGCEraseManifest(manifest)};
    BOOST_REQUIRE(payload);
    evo::AuxiliaryHistoryGCState state;
    uint64_t sequence{1};
    if (previous) {
        evo::AuxiliaryHistoryGCWatermark watermark;
        watermark.sequence = 1;
        watermark.configuration_id = configuration_id;
        watermark.authorization = authorization;
        BOOST_REQUIRE_GT(watermark.authorization.block.height, 0);
        --watermark.authorization.block.height;
        watermark.authorization.block.block_hash = NonNullHash(tag++);
        watermark.frontier.pq_registry = previous;
        watermark.completed_intent_id = NonNullHash(tag++);
        watermark.watermark_id = NonNullHash(tag++);
        state.watermark = std::move(watermark);
        sequence = 2;
    }
    evo::AuxiliaryHistoryGCIntent intent;
    intent.sequence = sequence;
    intent.configuration_id = configuration_id;
    intent.target.authorization = authorization;
    if (state.watermark) {
        intent.target.frontier = state.watermark->frontier;
    }
    intent.target.frontier.pq_registry = target;
    intent.target.pq_erase_manifest = evo::AuxiliaryHistoryGCManifest{
        evo::PQRegistryGCEraseManifest::VERSION, *payload};
    intent.intent_id = NonNullHash(tag);
    state.intent = std::move(intent);
    return state;
}

struct EmptyRootedGCHistory {
    PQRegistryConfig config{FastConfig()};
    uint256 genesis;
    uint256 configuration_id;
    int32_t initial_checkpoint_height;
    int32_t second_checkpoint_height;
    std::vector<CBlock> blocks;
    std::vector<evo::AuxiliaryHistoryGCBlockIdentity> identities;
    std::unique_ptr<PQRegistryManager> manager;

    explicit EmptyRootedGCHistory(uint32_t id)
        : genesis{NonNullHash(id)},
          configuration_id{NonNullHash(id + 1)},
          initial_checkpoint_height{
              config.preparation_height + PQ_REGISTRY_CHECKPOINT_INTERVAL},
          second_checkpoint_height{
              initial_checkpoint_height + PQ_REGISTRY_CHECKPOINT_INTERVAL}
    {
        uint32_t block_id{id + 10'000};
        uint256 previous{NonNullHash(block_id++)};
        blocks.reserve(static_cast<std::size_t>(
            second_checkpoint_height - config.preparation_height + 1));
        identities.reserve(blocks.capacity());
        for (int32_t height{config.preparation_height};
             height <= second_checkpoint_height; ++height) {
            blocks.push_back(Block(
                previous, block_id,
                {OrdinaryTransaction(block_id)}));
            previous = blocks.back().GetHash();
            identities.push_back({height, previous});
            ++block_id;
        }
        manager = std::make_unique<PQRegistryManager>(
            MemoryDB(id), genesis, config, configuration_id);
        PQRegistryError error;
        for (std::size_t i{0}; i < blocks.size(); ++i) {
            BOOST_REQUIRE(manager->ProcessBlock(
                blocks[i], identities[i].height,
                Members(genesis, {}, {}, CKeyID{}), {},
                /*fJustCheck=*/false, error));
        }
    }

    const evo::AuxiliaryHistoryGCBlockIdentity& Identity(
        int32_t height) const
    {
        BOOST_REQUIRE_GE(height, config.preparation_height);
        BOOST_REQUIRE_LE(height, second_checkpoint_height);
        return identities[static_cast<std::size_t>(
            height - config.preparation_height)];
    }

    PQRegistryGCAuthenticationContext Context(int32_t target) const
    {
        PQRegistryGCAuthenticationContext context;
        const auto first{identities.begin()};
        const int32_t segment_base{
            target - PQ_REGISTRY_CHECKPOINT_INTERVAL};
        context.rooted_segment.assign(
            first + (segment_base - config.preparation_height),
            first + (target - config.preparation_height + 1));
        BOOST_REQUIRE(context.IsStructurallyValid());
        return context;
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_registry_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(recovery_readiness_branch_window_atomic_snapshot_and_undo)
{
    auto config{FastConfig()};
    config.btcc_schedule.candidate_origin = 1440;
    config.recovery_refresh = RecoveryRefreshConfig{
        .activation_height = 1000,
        .grace_groups = 1,
        .snapshot_lag_blocks = 140,
        .entropy_delay_blocks = 2,
        .carrier_delay_blocks = 2,
        .carrier_min_depth_blocks = 2,
        .snapshot_min_work_blocks = 1,
        .carrier_min_work_blocks = 1,
        .readiness_window_blocks = 4,
    };
    BOOST_REQUIRE(config.IsValid());
    const auto coordinates{DeriveRecoveryRefreshCoordinates(
        config.schedule, config.btcc_schedule, config.recovery_refresh, 0)};
    BOOST_REQUIRE(coordinates);
    BOOST_REQUIRE_EQUAL(coordinates->readiness_reference_height, 1296);
    BOOST_REQUIRE_EQUAL(coordinates->snapshot_height, 1300);
    const uint256 genesis{NonNullHash(970)};
    const uint256 pro_tx_hash{NonNullHash(971)};
    auto key{DeterministicKey(97)};
    CKey owner_key;
    owner_key.MakeNewKey(/*fCompressed=*/true);
    const auto commitment{CommitmentAt(config, genesis, pro_tx_hash, 1295, 1, 970)};
    const auto registration{GlobalRegistration(genesis, pro_tx_hash, key, owner_key, commitment, 970)};
    const auto initial{Block(NonNullHash(972), 970, {registration})};
    auto callbacks{Member(genesis, pro_tx_hash, owner_key.GetPubKey().GetID())};
    PQRegistryManager manager(MemoryDB(970), genesis, config);
    PQRegistryError error;
    BOOST_REQUIRE(manager.ProcessBlock(initial, 1295, callbacks, {}, false, error));
    PQRegistrySnapshot initial_snapshot;
    BOOST_REQUIRE(manager.GetSnapshot(initial.GetHash(), initial.hashPrevBlock, 1295, initial_snapshot, error));
    BOOST_CHECK(!OnlyOperator(initial_snapshot).recovery_readiness);
    const auto reference{Block(initial.GetHash(), 971, {OrdinaryTransaction(971)})};
    BOOST_REQUIRE(manager.ProcessBlock(reference, 1296, callbacks, {}, false, error));
    callbacks.lookup_block_hash = [&](int32_t height) -> std::optional<uint256> {
        return height == 1296 ? std::optional<uint256>{reference.GetHash()} : std::nullopt;
    };
    const auto ready{RecoveryReadinessTransaction(genesis, pro_tx_hash,
        OnlyOperator(initial_snapshot).global_key, key, *coordinates, reference.GetHash(), 972)};
    BOOST_CHECK(!manager.ValidateTransaction(*ready, initial.GetHash(), 1296, callbacks, true, error));
    BOOST_CHECK(error.result == PQRegistryResult::INVALID_RECOVERY_READINESS);
    BOOST_REQUIRE(manager.ValidateTransaction(*ready, reference.GetHash(), 1297, callbacks, true, error));

    auto wrong_branch{callbacks};
    wrong_branch.lookup_block_hash = [](int32_t) { return std::optional<uint256>{NonNullHash(973)}; };
    BOOST_CHECK(!manager.ValidateTransaction(*ready, reference.GetHash(), 1297, wrong_branch, true, error));
    BOOST_CHECK(error.result == PQRegistryResult::INVALID_RECOVERY_READINESS);
    auto missing_callback{callbacks};
    missing_callback.lookup_block_hash = {};
    BOOST_CHECK(!manager.ValidateTransaction(*ready, reference.GetHash(), 1297, missing_callback, true, error));
    BOOST_CHECK(error.result == PQRegistryResult::CALLBACK_MISSING);
    auto throwing_callback{callbacks};
    throwing_callback.lookup_block_hash = [](int32_t) -> std::optional<uint256> { throw std::runtime_error("missing local branch"); };
    BOOST_CHECK(!manager.ValidateTransaction(*ready, reference.GetHash(), 1297, throwing_callback, true, error));
    BOOST_CHECK(error.result == PQRegistryResult::CALLBACK_FAILED);

    auto changed_inputs{CMutableTransaction{*ready}};
    changed_inputs.vin[0].prevout = COutPoint{NonNullHash(974), 1};
    BOOST_CHECK(!manager.ValidateTransaction(CTransaction(changed_inputs), reference.GetHash(), 1297, callbacks, true, error));
    BOOST_CHECK(error.result == PQRegistryResult::TRANSACTION_INPUTS_HASH_MISMATCH);
    auto corrupted{CMutableTransaction{*ready}};
    RecoveryReadinessTxPayload payload;
    BOOST_REQUIRE(GetTxPayload(corrupted, payload));
    payload.signature[17] ^= 1;
    SetTxPayload(corrupted, payload);
    BOOST_CHECK(!manager.ValidateTransaction(CTransaction(corrupted), reference.GetHash(), 1297, callbacks, true, error));
    BOOST_CHECK(error.state_result == OperatorKeyStateResult::RECOVERY_READINESS_AUTH_FAILED);
    BOOST_REQUIRE(manager.ValidateTransaction(CTransaction(corrupted), reference.GetHash(), 1297, callbacks, false, error));
    PQRegistryPreparedBlock corrupt_prepared;
    BOOST_CHECK(!manager.PrepareBlock(Block(reference.GetHash(), 974, {MakeTransactionRef(corrupted)}),
        1297, callbacks, {}, corrupt_prepared, error));
    BOOST_CHECK(error.state_result == OperatorKeyStateResult::RECOVERY_READINESS_AUTH_FAILED);
    const auto duplicate{Block(reference.GetHash(), 975, {ready, ready})};
    PQRegistryPreparedBlock ignored;
    BOOST_CHECK(!manager.PrepareBlock(duplicate, 1297, callbacks, {}, ignored, error));
    BOOST_CHECK(error.result == PQRegistryResult::DUPLICATE_OPERATOR_UPDATE);

    const auto included{Block(reference.GetHash(), 972, {ready})};
    PQRegistryPreparedBlock prepared;
    BOOST_REQUIRE(manager.PrepareBlock(included, 1297, callbacks, {}, prepared, error));
    const auto ready_root{prepared.ConsensusStateRoot()};
    SnapshotDB(manager).FailNextWriteThroughForTesting();
    BOOST_CHECK_THROW((void)manager.CommitPreparedBlock(prepared, error), dbwrapper_error);
    BOOST_CHECK(prepared.IsValid());
    BOOST_CHECK(!SnapshotDB(manager).ExistsCache(included.GetHash()));
    BOOST_REQUIRE(manager.CommitPreparedBlock(prepared, error));
    BOOST_REQUIRE(manager.Flush());
    test::PQRegistryManagerTestAccess::DropAllCaches(manager);
    PQRegistrySnapshot ready_snapshot;
    BOOST_REQUIRE(manager.GetSnapshot(included.GetHash(), reference.GetHash(), 1297, ready_snapshot, error));
    BOOST_CHECK(ready_snapshot.consensus_state_root == ready_root);
    PQRegistryMempoolView mempool_view;
    BOOST_REQUIRE(manager.GetMempoolView(included.GetHash(), 1297, {}, mempool_view, error));
    BOOST_CHECK_EQUAL(mempool_view.tip_height, 1297);
    BOOST_CHECK(mempool_view.config == config);
    BOOST_CHECK(OnlyOperator(ready_snapshot).IsRecoveryReady(0, 1296, reference.GetHash(), 1300));
    BOOST_REQUIRE(manager.PreflightUndoBlock(included.GetHash(), reference.GetHash(), 1297, error));
    PQRegistrySnapshot parent_snapshot;
    BOOST_REQUIRE(manager.GetSnapshot(reference.GetHash(), initial.GetHash(), 1296, parent_snapshot, error));
    BOOST_CHECK(!OnlyOperator(parent_snapshot).recovery_readiness);

    uint256 previous{included.GetHash()};
    for (int32_t height{1298}; height <= 1301; ++height) {
        if (height == 1300 || height == 1301) {
            const bool valid{manager.ValidateTransaction(*ready, previous, height, callbacks, true, error)};
            BOOST_CHECK_EQUAL(valid, height == 1300);
            if (!valid) BOOST_CHECK(error.result == PQRegistryResult::INVALID_RECOVERY_READINESS);
        }
        const auto next{Block(previous, static_cast<uint32_t>(height), {OrdinaryTransaction(height)})};
        BOOST_REQUIRE(manager.ProcessBlock(next, height, callbacks, {}, false, error));
        previous = next.GetHash();
    }
    BOOST_CHECK(OnlyOperator(ready_snapshot).IsRecoveryReady(0, 1296, reference.GetHash(), 1300));
    auto disabled_config{config};
    disabled_config.recovery_refresh = {};
    PQRegistryManager disabled(MemoryDB(971), genesis, disabled_config);
    BOOST_REQUIRE(disabled.ProcessBlock(initial, 1295, callbacks, {}, false, error));
    BOOST_REQUIRE(disabled.ProcessBlock(reference, 1296, callbacks, {}, false, error));
    BOOST_CHECK(!disabled.ValidateTransaction(*ready, reference.GetHash(), 1297, callbacks, true, error));
    BOOST_CHECK(error.result == PQRegistryResult::INVALID_RECOVERY_READINESS);
}

BOOST_FIXTURE_TEST_CASE(authenticated_new_population_replaces_only_refreshed_recovery_source, RegTestingSetup)
{
    const std::size_t subprocess_workers{pq_test_crypto::RequestedWorkerCount()};
    const std::size_t available_workers{
        std::max(1U, std::thread::hardware_concurrency())};
    // Some supported libc++ releases lack jthread. Joining before any main-
    // thread assertion also keeps Boost's shared test logger out of workers.
    struct WorkerJoinGuard {
        std::vector<std::thread>& workers;
        ~WorkerJoinGuard()
        {
            for (auto& worker : workers) {
                if (worker.joinable()) worker.join();
            }
        }
    };
    const auto parallel_crypto = [&](std::size_t count, const char* phase, const auto& job) {
        const std::size_t worker_count{std::min(count, available_workers)};
        BOOST_TEST_MESSAGE("PQ population " << phase << ": " << count
                           << " jobs, " << worker_count << " workers");
        std::atomic_size_t next{0};
        std::vector<uint8_t> completed(count, 0);
        std::vector<std::exception_ptr> failures(count);
        std::exception_ptr launch_failure;
        {
            std::vector<std::thread> workers;
            WorkerJoinGuard join_guard{workers};
            workers.reserve(worker_count);
            try {
                for (std::size_t worker{0}; worker < worker_count; ++worker) {
                    workers.emplace_back([&] {
                        while (true) {
                            const std::size_t index{next.fetch_add(1, std::memory_order_relaxed)};
                            if (index >= count) return;
                            try {
                                completed[index] = static_cast<uint8_t>(job(index));
                            } catch (...) {
                                failures[index] = std::current_exception();
                            }
                        }
                    });
                }
            } catch (...) {
                launch_failure = std::current_exception();
            }
        }
        BOOST_REQUIRE_MESSAGE(!launch_failure, "PQ population " << phase << ": worker launch failed");
        for (std::size_t index{0}; index < count; ++index) {
            BOOST_REQUIRE_MESSAGE(!failures[index], "PQ population " << phase
                                  << ": job " << index << " threw an exception");
            BOOST_REQUIRE_MESSAGE(completed[index] != 0, "PQ population " << phase
                                  << ": job " << index << " failed");
        }
        BOOST_TEST_MESSAGE("PQ population " << phase << ": complete ("
                           << worker_count << " workers joined)");
    };

    auto& chainman{*Assert(m_node.chainman)};
    auto params{chainman.GetConsensus()};
    params.nPQActivationHeight = 2'305;
    params.fPQRecoveryRefreshAtActivation = true;
    auto config{Config()};
    config.registration_cutoff_blocks = 288;
    config.btcc_schedule.candidate_origin = params.nPQActivationHeight;
    config.recovery_refresh = GetRecoveryRefreshConfig(params);
    BOOST_REQUIRE(config.IsValid());
    const auto grace{DeriveRecoveryRefreshCoordinates(
        config.schedule, config.btcc_schedule, config.recovery_refresh, 1)};
    const auto refresh{DeriveRecoveryRefreshCoordinates(
        config.schedule, config.btcc_schedule, config.recovery_refresh, 2)};
    const auto later{DeriveRecoveryRefreshCoordinates(
        config.schedule, config.btcc_schedule, config.recovery_refresh, 3)};
    BOOST_REQUIRE(grace && refresh && later);
    BOOST_REQUIRE_EQUAL(refresh->readiness_reference_height, 3'472);
    BOOST_REQUIRE_EQUAL(refresh->snapshot_height, 3'600);
    BOOST_REQUIRE_EQUAL(refresh->entropy_height, 3'660);
    BOOST_REQUIRE_EQUAL(refresh->carrier_height, 3'720);
    BOOST_REQUIRE_EQUAL(refresh->target_height, 4'615);
    BOOST_REQUIRE_EQUAL(later->target_height, 5'765);
    constexpr int32_t last_normal{2'355};
    BOOST_CHECK(GetRecoveryRefreshMode(config.schedule, config.btcc_schedule,
        config.recovery_refresh, grace->target_height, last_normal) == RecoveryRefreshMode::FROZEN_SOURCE);
    BOOST_CHECK(GetRecoveryRefreshMode(config.schedule, config.btcc_schedule,
        config.recovery_refresh, refresh->target_height, last_normal) == RecoveryRefreshMode::POW_REFRESHED_SOURCE);

    constexpr std::size_t OLD_COUNT{QUORUM_SIZE};
    constexpr std::size_t FRESH_COUNT{QUORUM_SIZE};
    constexpr std::size_t LATE_INDEX{OLD_COUNT + FRESH_COUNT};
    constexpr std::size_t POPULATION{LATE_INDEX + 1};
    static_assert(POPULATION <= pq_test_crypto::MAX_JOBS);
    constexpr int32_t NEW_REGISTRATION_HEIGHT{2300};
    const int32_t late_registration_height{refresh->snapshot_height + 2};
    // Continue through the next ordinary epoch to test the readiness floor
    // after the recovered beacon rotates out of the first quorum slot.
    constexpr int32_t tip_height{6'100};
    const uint256 genesis{params.hashGenesisBlock};
    std::vector<uint256> hashes(static_cast<std::size_t>(tip_height) + 1);
    std::vector<CBlockIndex*> indexes(hashes.size());
    {
        LOCK(cs_main);
        indexes[0] = chainman.ActiveTip();
        BOOST_REQUIRE(indexes[0] && indexes[0]->GetBlockHash() == genesis);
    }
    hashes[0] = genesis;
    std::vector<uint256> pro_tx_hashes;
    std::vector<OperatorCredential> keys;
    std::vector<CKey> owner_keys;
    std::vector<GlobalKeyRecord> registered_keys;
    std::vector<CDeterministicMNCPtr> members;
    std::map<uint256, std::size_t> population_index;
    std::vector<CTransactionRef> old_registrations;
    std::vector<CTransactionRef> fresh_registrations;
    CTransactionRef late_registration;
    keys.reserve(POPULATION);
    owner_keys.reserve(POPULATION);
    registered_keys.reserve(POPULATION);
    members.reserve(POPULATION);
    const auto dmn_height = [&](std::size_t index) {
        return index < OLD_COUNT ? config.preparation_height - 1
            : index < LATE_INDEX ? NEW_REGISTRATION_HEIGHT - 1
                                : late_registration_height - 1;
    };

    std::vector<std::optional<OperatorCredential>> generated_keys(POPULATION);
    std::vector<GlobalPublicKey> public_keys(POPULATION);
    const auto population_seed = [](std::size_t member) {
        const uint32_t tag{static_cast<uint32_t>(member)};
        std::array<uint8_t, OperatorCredential::SEED_SIZE> seed{};
        seed[0] = 0x72;
        for (std::size_t byte{0}; byte < sizeof(tag); ++byte) {
            seed[1 + byte] = static_cast<uint8_t>(tag >> (8 * byte));
        }
        return seed;
    };
    const auto run_subprocesses = [&](const pq_test_crypto::Request& request, const char* phase) {
        BOOST_TEST_MESSAGE("PQ population subprocess " << phase << ": " << request.jobs.size()
                           << " jobs, " << subprocess_workers << " workers");
        const auto& suite = boost::unit_test::framework::master_test_suite();
        BOOST_REQUIRE(suite.argc > 0 && suite.argv[0] != nullptr);
        auto results = pq_test_crypto::RunBatches(
            std::filesystem::path{suite.argv[0]}, m_path_root / fs::PathFromString(std::string{"pq-crypto-"} + phase),
            request, subprocess_workers);
        BOOST_REQUIRE_EQUAL(results.size(), request.jobs.size());
        BOOST_TEST_MESSAGE("PQ population subprocess " << phase << ": complete (all workers reaped)");
        return results;
    };
    if (subprocess_workers != 0) {
        pq_test_crypto::Request request{pq_test_crypto::Operation::Keygen, genesis, {}};
        for (std::size_t member{0}; member < POPULATION; ++member) {
            request.jobs.push_back({static_cast<uint32_t>(member), population_seed(member), {}});
        }
        const auto results = run_subprocesses(request, "keygen");
        for (std::size_t member{0}; member < POPULATION; ++member) public_keys[member] = results[member].public_key;
    } else {
        parallel_crypto(POPULATION, "key generation", [&](std::size_t member) {
            generated_keys[member] = OperatorCredential::FromSeed(genesis, population_seed(member));
            return generated_keys[member].has_value();
        });
    }
    // Import only the two individually used keys in subprocess mode to
    // avoid recomputing every operator root in the main process.
    std::map<std::size_t, OperatorCredential> individual_keys;
    const auto individual_key = [&](std::size_t member) -> const OperatorCredential& {
        if (subprocess_workers == 0) return keys.at(member);
        auto found = individual_keys.find(member);
        if (found == individual_keys.end()) {
            auto key = OperatorCredential::FromSeed(genesis, population_seed(member));
            BOOST_REQUIRE(key);
            GlobalPublicKey public_key{};
            BOOST_REQUIRE(key->GetPublicKey(public_key));
            BOOST_REQUIRE(public_key == public_keys.at(member));
            found = individual_keys.emplace(member, std::move(*key)).first;
        }
        return found->second;
    };
    const auto sign_subprocesses = [&](std::size_t first_member, const std::vector<uint256>& digests,
                                       GlobalAuthPurpose purpose, const char* phase) {
        const auto operation = purpose == GlobalAuthPurpose::GLOBAL_REGISTRATION
            ? pq_test_crypto::Operation::Register : pq_test_crypto::Operation::Readiness;
        pq_test_crypto::Request request{operation, genesis, {}};
        for (std::size_t index{0}; index < digests.size(); ++index) {
            const std::size_t member{first_member + index};
            pq_test_crypto::Job job{static_cast<uint32_t>(member), population_seed(member), {}};
            std::copy(digests[index].begin(), digests[index].end(), job.digest.begin());
            request.jobs.push_back(job);
        }
        const auto results = run_subprocesses(request, phase);
        std::vector<GlobalSignature> signatures(results.size());
        for (std::size_t index{0}; index < results.size(); ++index) {
            BOOST_REQUIRE(results[index].public_key == public_keys.at(first_member + index));
            BOOST_REQUIRE(VerifyOperatorSignature(results[index].public_key, purpose,
                                                  digests[index], results[index].signature));
            signatures[index] = results[index].signature;
        }
        return signatures;
    };
    std::vector<CMutableTransaction> registration_transactions;
    registration_transactions.reserve(POPULATION);
    std::vector<GlobalKeyTxPayload> registration_payloads(POPULATION);
    std::vector<uint256> registration_digests(POPULATION);
    std::vector<GlobalSignature> registration_signatures(POPULATION);
    BOOST_TEST_MESSAGE("PQ population registration preparation: " << POPULATION
                       << " owners and payloads on the main thread");
    for (std::size_t member{0}; member < POPULATION; ++member) {
        const uint32_t tag{static_cast<uint32_t>(member)};
        const uint256 pro_tx_hash{NonNullHash(981'000 + tag)};
        pro_tx_hashes.push_back(pro_tx_hash);
        population_index.emplace(pro_tx_hash, member);
        if (subprocess_workers == 0) {
            BOOST_REQUIRE(generated_keys[member]);
            keys.push_back(std::move(*generated_keys[member]));
        }
        CKey owner;
        owner.MakeNewKey(/*fCompressed=*/true);
        owner_keys.push_back(owner);
        const int32_t key_height{dmn_height(member) + 1};
        const auto commitment{CommitmentAt(config, genesis, pro_tx_hash, key_height, 1, 981'000 + tag)};
        auto current{subprocess_workers != 0 ? Candidate(public_keys[member], 1, commitment)
                                            : Candidate(keys.back(), 1, commitment)};
        current.activated_height = static_cast<uint32_t>(key_height);
        registered_keys.push_back(current);
        registration_transactions.push_back(BaseTransaction(981'000 + tag, PQ_GLOBAL_KEY_TX_VERSION));
        auto& payload{registration_payloads[member]};
        payload.operation = GlobalKeyOperation::INITIAL;
        payload.pro_tx_hash = pro_tx_hash;
        payload.candidate = subprocess_workers != 0 ? Candidate(public_keys[member], 1, commitment)
                                                   : Candidate(keys.back(), 1, commitment);
        payload.transaction_inputs_hash = CalcTxInputsHash(CTransaction(registration_transactions.back()));
        const auto owner_digest{GetGlobalOwnerRegistrationAuthorizationHash(genesis, payload)};
        BOOST_REQUIRE(owner_digest);
        std::vector<unsigned char> owner_signature;
        BOOST_REQUIRE(CHashSigner::SignHash(*owner_digest, owner, owner_signature));
        BOOST_REQUIRE_EQUAL(owner_signature.size(), COMPACT_ECDSA_SIGNATURE_SIZE);
        std::copy(owner_signature.begin(), owner_signature.end(), payload.owner_authorization.begin());
        const auto digest{GetGlobalRegistrationAuthorizationHash(
            genesis, pro_tx_hash, payload.candidate, payload.transaction_inputs_hash)};
        BOOST_REQUIRE(digest);
        registration_digests[member] = *digest;

        auto dmn{std::make_shared<CDeterministicMN>(tag + 1)};
        dmn->proTxHash = pro_tx_hash;
        dmn->collateralOutpoint = COutPoint{NonNullHash(982'000 + tag), tag};
        auto state{std::make_shared<CDeterministicMNState>()};
        state->keyIDOwner = owner.GetPubKey().GetID();
        state->nRegisteredHeight = dmn_height(member);
        state->pqOwnerKey = llmq::pq::test::FixtureEnrolledOwner(pro_tx_hash, state->nRegisteredHeight);
        state->UpdateConfirmedHash(pro_tx_hash, NonNullHash(983'000 + tag));
        dmn->pdmnState = std::move(state);
        members.push_back(std::move(dmn));
    }
    constexpr auto registration_purpose{GlobalAuthPurpose::GLOBAL_REGISTRATION};
    if (subprocess_workers != 0) {
        registration_signatures = sign_subprocesses(0, registration_digests, registration_purpose, "registration");
    } else {
        parallel_crypto(POPULATION, "registration signing", [&](std::size_t member) {
            const auto& digest{registration_digests[member]};
            return keys[member].Sign(registration_purpose, digest, registration_signatures[member]);
        });
    }
    for (std::size_t member{0}; member < POPULATION; ++member) {
        registration_payloads[member].authorization = registration_signatures[member];
        SetTxPayload(registration_transactions[member], registration_payloads[member]);
        auto transaction{MakeTransactionRef(std::move(registration_transactions[member]))};
        if (member < OLD_COUNT) old_registrations.push_back(std::move(transaction));
        else if (member < LATE_INDEX) fresh_registrations.push_back(std::move(transaction));
        else late_registration = std::move(transaction);
    }
    registration_transactions.clear();
    registration_payloads.clear();
    registration_digests.clear();
    registration_signatures.clear();
    generated_keys.clear();

    PQRegistryManager manager(MemoryDB(980), genesis, config);
    PQRegistryError registry_error;
    const auto callbacks_at = [&](const CBlockIndex& parent) {
        const int32_t height{parent.nHeight + 1};
        PQRegistryCallbacks callbacks;
        callbacks.dmn_exists_before = [&, height](const uint256& pro_tx_hash) {
            const auto found{population_index.find(pro_tx_hash)};
            return found != population_index.end() && dmn_height(found->second) < height;
        };
        callbacks.dmn_exists_after = [&, height](const uint256& pro_tx_hash) {
            const auto found{population_index.find(pro_tx_hash)};
            return found != population_index.end() && dmn_height(found->second) <= height;
        };
        callbacks.verify_owner_authorization =
            [&](const GlobalKeyTxPayload& payload, const uint256& digest) {
                const auto found{population_index.find(payload.pro_tx_hash)};
                return found != population_index.end() &&
                    GetGlobalOwnerRegistrationAuthorizationHash(genesis, payload) == digest &&
                    VerifyGlobalOwnerRegistrationAuthorization(genesis, payload,
                        owner_keys[found->second].GetPubKey().GetID());
            };
        callbacks.lookup_block_hash = [&parent](int32_t requested) -> std::optional<uint256> {
            const auto* ancestor{parent.GetAncestor(requested)};
            if (!ancestor) return std::nullopt;
            return ancestor->GetBlockHash();
        };
        return callbacks;
    };
    std::map<int32_t, std::vector<CTransactionRef>> declarations;
    const auto declare_ready = [&](const RecoveryRefreshCoordinates& round, const char* phase) {
        BOOST_TEST_MESSAGE("PQ population readiness preparation: " << FRESH_COUNT
                           << " payloads at height " << round.readiness_reference_height + 1 << " on the main thread");
        std::vector<CMutableTransaction> readiness_transactions;
        readiness_transactions.reserve(FRESH_COUNT);
        std::vector<RecoveryReadinessTxPayload> payloads(FRESH_COUNT);
        std::vector<uint256> digests(FRESH_COUNT);
        std::vector<GlobalSignature> signatures(FRESH_COUNT);
        for (std::size_t index{0}; index < FRESH_COUNT; ++index) {
            const std::size_t member{OLD_COUNT + index};
            readiness_transactions.push_back(BaseTransaction(
                985'000 + round.group * 1'000 + static_cast<uint32_t>(member), PQ_RECOVERY_READINESS_TX_VERSION));
            auto& payload{payloads[index]};
            payload.readiness.pro_tx_hash = pro_tx_hashes[member];
            payload.readiness.global_key_version = registered_keys[member].key_version;
            payload.readiness.group = round.group;
            payload.readiness.reference_height = round.readiness_reference_height;
            payload.readiness.reference_hash = hashes[round.readiness_reference_height];
            payload.readiness.transaction_inputs_hash = CalcTxInputsHash(CTransaction(readiness_transactions.back()));
            const auto digest{GetRecoveryReadinessAuthorizationHash(genesis,
                registered_keys[member], payload.readiness)};
            BOOST_REQUIRE(digest);
            digests[index] = *digest;
        }
        constexpr auto readiness_purpose{GlobalAuthPurpose::RECOVERY_READINESS};
        if (subprocess_workers != 0) {
            signatures = sign_subprocesses(OLD_COUNT, digests, readiness_purpose, phase);
        } else {
            parallel_crypto(FRESH_COUNT, "readiness signing", [&](std::size_t index) {
                const auto& digest{digests[index]};
                return keys[OLD_COUNT + index].Sign(readiness_purpose, digest, signatures[index]);
            });
        }
        for (std::size_t index{0}; index < FRESH_COUNT; ++index) {
            payloads[index].signature = signatures[index];
            SetTxPayload(readiness_transactions[index], payloads[index]);
            // Use every block in the window and reserve the last declaration
            // for the snapshot itself, so the other branch differs by just one.
            const auto offset{index * (config.recovery_refresh.readiness_window_blocks - 1) / (FRESH_COUNT - 1)};
            const auto height{round.readiness_reference_height + 1 + static_cast<int32_t>(offset)};
            declarations[height].push_back(MakeTransactionRef(std::move(readiness_transactions[index])));
        }
        BOOST_REQUIRE_EQUAL(declarations.at(round.snapshot_height).size(), 1U);
    };

    // SYSCOIN: Verify both actual entropy headers and their serialized
    // coinbase commitments before publishing any validated carrier fields.
    const auto connect = [&](const CBlockIndex& previous, std::vector<CTransactionRef> transactions,
                             const RecoveryRefreshCoordinates& round, RecoveryRefreshWorkCommitment& work) {
        const auto height{previous.nHeight + 1};
        std::vector<uint8_t> extra;
        if (height == round.carrier_height) BOOST_REQUIRE(AppendRecoveryRefreshWorkCommitment(extra, work));
        CMutableTransaction coinbase;
        coinbase.vin.resize(1);
        coinbase.vin[0].scriptSig = CScript{} << height << OP_0;
        coinbase.vout.emplace_back(0, CScript{} << OP_RETURN << extra);
        transactions.insert(transactions.begin(), MakeTransactionRef(std::move(coinbase)));
        auto block{Block(previous.GetBlockHash(), 988'000 + static_cast<uint32_t>(height), std::move(transactions))};
        block.SetBaseVersion(1, params.nAuxpowChainId);
        block.hashMerkleRoot = BlockMerkleRoot(block);
        if (height == round.entropy_height) {
            work = test::MineRefreshWork(block, params, round.group);
        } else {
            while (!CheckProofOfWork(block.GetHash(), block.nBits, params)) ++block.nNonce;
        }
        CBlockIndex* index;
        {
            LOCK(cs_main);
            index = chainman.m_blockman.AddToBlockIndex(block, chainman.m_best_header);
            BOOST_REQUIRE(index && index->pprev == &previous);
            index->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA |
                BLOCK_PQ_BTCC_INDEX_VALIDATED | BLOCK_PQ_RECEIPT_INDEX_VALIDATED | BLOCK_GOVERNANCE_VALIDATED;
            index->nTx = block.vtx.size();
            index->nChainTx = previous.nChainTx + index->nTx;
            index->pqPaymentProbationStateHash = NonNullHash(950'000);
        }
        if (height == round.carrier_height) {
            std::optional<RecoveryRefreshWorkCommitment> decoded;
            BOOST_REQUIRE(ExtractRecoveryRefreshWorkCommitment(block, decoded) && decoded);
            const auto sample{VerifyRecoveryRefreshWorkCommitment(config.schedule, config.btcc_schedule,
                config.recovery_refresh, round, *index, *decoded, params)};
            BOOST_REQUIRE(sample);
            index->pqRecoveryRefreshGroup = sample->Group();
            index->pqRecoveryRefreshEntropyBlockHash = sample->EntropyBlockHash();
            index->pqRecoveryRefreshParentWorkHash = sample->ParentWorkHash();
            index->pqRecoveryRefreshCommitmentHash = sample->CommitmentHash();
            index->pqRecoveryRefreshWorkValidated = true;
        }
        if (height == round.authority_height) {
            BOOST_REQUIRE(ValidateIndexedRecoveryRefreshWork(config.schedule, config.btcc_schedule,
                config.recovery_refresh, round, *index));
        }
        if (height >= config.preparation_height) {
            BOOST_REQUIRE_MESSAGE(manager.ProcessBlock(block, height, callbacks_at(previous), {}, false, registry_error),
                "Registry replay failed at " << height << ": " << PQRegistryResultString(registry_error.result));
        }
        return index;
    };
    RecoveryRefreshWorkCommitment work;
    for (int32_t height{1}; height <= tip_height; ++height) {
        if (height == refresh->readiness_reference_height + 1) declare_ready(*refresh, "readiness");
        if (height == later->readiness_reference_height + 1) declare_ready(*later, "renewal");
        std::vector<CTransactionRef> transactions;
        if (height == config.preparation_height) transactions = old_registrations;
        else if (height == NEW_REGISTRATION_HEIGHT) transactions = fresh_registrations;
        else if (height == late_registration_height) transactions = {late_registration};
        else if (height == grace->readiness_reference_height + 1) {
            transactions.push_back(RecoveryReadinessTransaction(genesis, pro_tx_hashes[0],
                registered_keys[0], individual_key(0), *grace, hashes[grace->readiness_reference_height], 984'000));
        } else if (auto it{declarations.find(height)}; it != declarations.end()) {
            transactions = std::move(it->second);
        }
        const auto& round{height <= refresh->target_height ? *refresh : *later};
        indexes[height] = connect(*indexes[height - 1], std::move(transactions), round, work);
        hashes[height] = indexes[height]->GetBlockHash();
    }
    {
        LOCK(cs_main);
        chainman.ActiveChainstate().m_chain.SetTip(*indexes.back());
    }
    // Both shortage controls use the matching branch ancestry and valid merged work.
    const auto withhold_last = [&](const RecoveryRefreshCoordinates& round) {
        RecoveryRefreshWorkCommitment fork_work;
        CBlockIndex* tip{indexes[round.snapshot_height - 1]};
        const auto end{round.target_height + static_cast<int32_t>(PQ_BTCC_NEVM_LAG + PQ_CL_SIGN_LAG)};
        while (tip->nHeight < end) tip = connect(*tip, {}, round, fork_work);
        BOOST_REQUIRE(tip->nChainWork > indexes[round.target_height]->nChainWork);
        return tip;
    };
    const auto* short_first{withhold_last(*refresh)};
    const auto* short_retry{withhold_last(*later)};
    BOOST_REQUIRE_EQUAL(short_retry->nHeight, 5'780);
    BOOST_REQUIRE(manager.Flush());
    test::PQRegistryManagerTestAccess::DropAllCaches(manager);

    const auto snapshot_lookup = [&](const CBlockIndex& index) -> std::optional<QuorumSnapshotState> {
        PQRegistryReadView view;
        if (!manager.GetReadView(index.GetBlockHash(), index.pprev->GetBlockHash(),
                index.nHeight, view, registry_error)) return std::nullopt;
        const std::size_t count{index.nHeight >= dmn_height(LATE_INDEX) ? POPULATION
            : index.nHeight >= dmn_height(OLD_COUNT) ? LATE_INDEX : OLD_COUNT};
        CDeterministicMNList list{index.GetBlockHash(), index.nHeight, static_cast<uint32_t>(count)};
        for (std::size_t member{0}; member < count; ++member) list.AddMN(members[member], false);
        return QuorumSnapshotState{std::move(list), view.ShareOperatorStates()};
    };
    QuorumBuildConfig build_config{config.schedule, 288, config.registration_cutoff_blocks,
        config.future_horizon_epochs, config.btcc_schedule, config.recovery_refresh};
    auto cache{FrozenQuorumRosterCache::Create(genesis, build_config, snapshot_lookup, false)};
    BOOST_REQUIRE(cache);
    RecoveryRosterAuthoritySource old_source;
    auto& beacon{old_source.normal_beacon};
    beacon.state = RosterBeaconState::READY;
    beacon.epoch = 3;
    beacon.anchor_cursor = BTCCursor{2303, hashes[2303], NonNullHash(989'002)};
    beacon.anchor_btc_height = 800'000;
    beacon.future_btc_hash = NonNullHash(989'003);
    BOOST_REQUIRE(old_source.IsStructurallyValid());
    QuorumBuildError build_error;
    const auto old_universe{cache->GetOrCaptureRecoveryUniverse(old_source, *indexes.back(), &build_error)};
    BOOST_REQUIRE(old_universe);
    BOOST_CHECK_EQUAL(old_universe->Members().size(), OLD_COUNT);
    for (const auto& member : old_universe->Members()) {
        BOOST_CHECK(population_index.at(member.pro_tx_hash) < OLD_COUNT);
    }
    const auto grace_window{MakeRecoveryRosterBeaconWindow(old_source, grace->first_epoch + ACTIVE_QUORUMS - 1)};
    BOOST_REQUIRE(grace_window);
    const auto old_rosters{cache->GetActive(grace->target_height, *indexes.back(), grace_window->active, &build_error)};
    BOOST_REQUIRE(old_rosters);
    for (const auto& roster : *old_rosters) {
        for (const auto& member : roster.members) BOOST_CHECK(population_index.at(member.pro_tx_hash) < OLD_COUNT);
    }

    const auto fresh_universe{cache->BuildPoWRefreshUniverse(refresh->group, *indexes.back(), &build_error)};
    BOOST_REQUIRE(fresh_universe);
    BOOST_CHECK_EQUAL(fresh_universe->Members().size(), FRESH_COUNT);
    for (const auto& member : fresh_universe->Members()) {
        const auto member_index{population_index.at(member.pro_tx_hash)};
        BOOST_CHECK(member_index >= OLD_COUNT && member_index < LATE_INDEX);
    }
    const auto refreshed_window{MakeRecoveryRosterBeaconWindow(fresh_universe->Source(), refresh->first_epoch + ACTIVE_QUORUMS - 1)};
    BOOST_REQUIRE(refreshed_window);
    const auto fresh_rosters{cache->GetActive(refresh->target_height, *indexes.back(), refreshed_window->active, &build_error)};
    BOOST_REQUIRE(fresh_rosters);
    for (const auto& roster : *fresh_rosters) {
        BOOST_CHECK_EQUAL(roster.descriptor.valid_count, QUORUM_SIZE);
        for (const auto& member : roster.members) {
            const auto member_index{population_index.at(member.pro_tx_hash)};
            BOOST_CHECK(member_index >= OLD_COUNT && member_index < LATE_INDEX);
            BOOST_CHECK(member.eligible && member.child_root);
        }
    }

    PQRegistryReadView frozen;
    BOOST_REQUIRE(manager.GetReadView(hashes[refresh->snapshot_height], hashes[refresh->snapshot_height - 1],
        refresh->snapshot_height, frozen, registry_error));
    BOOST_REQUIRE(frozen.FindOperator(pro_tx_hashes[0])->recovery_readiness);
    BOOST_CHECK_EQUAL(frozen.FindOperator(pro_tx_hashes[0])->recovery_readiness->group, grace->group);
    BOOST_CHECK(!frozen.FindOperator(pro_tx_hashes[1])->recovery_readiness);
    BOOST_CHECK(frozen.FindOperator(pro_tx_hashes[0])->HasActiveGlobalKey());
    BOOST_CHECK(frozen.FindOperator(pro_tx_hashes[LATE_INDEX]) == nullptr);
    PQRegistryReadView live;
    BOOST_REQUIRE(manager.GetReadView(hashes[tip_height], hashes[tip_height - 1], tip_height, live, registry_error));
    BOOST_REQUIRE(live.FindOperator(pro_tx_hashes[OLD_COUNT])->recovery_readiness);
    BOOST_CHECK_EQUAL(live.FindOperator(pro_tx_hashes[OLD_COUNT])->recovery_readiness->group, later->group);
    BOOST_CHECK_EQUAL(frozen.FindOperator(pro_tx_hashes[OLD_COUNT])->recovery_readiness->group, refresh->group);
    BOOST_CHECK(live.FindOperator(pro_tx_hashes[LATE_INDEX])->HasActiveGlobalKey());
    const auto late_ready{RecoveryReadinessTransaction(genesis, pro_tx_hashes[LATE_INDEX],
        registered_keys[LATE_INDEX], individual_key(LATE_INDEX), *refresh,
        hashes[refresh->readiness_reference_height], 989'004)};
    BOOST_CHECK(!manager.ValidateTransaction(*late_ready, hashes[late_registration_height],
        late_registration_height + 1, callbacks_at(*indexes[late_registration_height]), true, registry_error));
    BOOST_CHECK(registry_error.result == PQRegistryResult::INVALID_RECOVERY_READINESS);
    const auto reconstructed{cache->BuildPoWRefreshUniverse(refresh->group, *indexes[refresh->target_height], &build_error)};
    BOOST_REQUIRE(reconstructed);
    BOOST_CHECK(*reconstructed == *fresh_universe);

    const auto check_window = [&](const RecoveryRefreshCoordinates& round, const CBlockIndex& fork) {
        for (const auto* tip : std::array<const CBlockIndex*, 2>{indexes.back(), &fork}) {
            const auto* snapshot{tip->GetAncestor(round.snapshot_height)};
            BOOST_REQUIRE(snapshot);
            const auto state{snapshot_lookup(*snapshot)};
            BOOST_REQUIRE(state && state->operator_key_states);
            const auto& keys_at_snapshot{*state->operator_key_states};
            const auto count{std::count_if(keys_at_snapshot.begin(), keys_at_snapshot.end(),
                [&](const OperatorKeyState& key) {
                    return key.IsRecoveryReady(round.group, round.readiness_reference_height,
                        hashes[round.readiness_reference_height], round.snapshot_height);
                })};
            BOOST_REQUIRE_EQUAL(count, tip == &fork ? 399 : 400);
        }
        BOOST_REQUIRE(!cache->BuildPoWRefreshUniverse(round.group, fork, &build_error));
        BOOST_REQUIRE(build_error == QuorumBuildError::INSUFFICIENT_ELIGIBLE_MEMBERS);
        BOOST_TEST_MESSAGE("Group " << round.group << " work validated at F=" << round.entropy_height
                           << ", G=" << round.carrier_height << ". 399 declarations rejected through "
                           << fork.nHeight << ". 400 admitted on the other branch.");
    };
    check_window(*refresh, *short_first);
    check_window(*later, *short_retry);
    const auto renewed{cache->BuildPoWRefreshUniverse(later->group, *indexes.back(), &build_error)};
    BOOST_REQUIRE(renewed);
    BOOST_REQUIRE_EQUAL(renewed->Members().size(), FRESH_COUNT);
    BOOST_CHECK(renewed->Source() != fresh_universe->Source());
    for (const auto& member : renewed->Members()) {
        const auto index{population_index.at(member.pro_tx_hash)};
        BOOST_REQUIRE(index >= OLD_COUNT && index < LATE_INDEX);
    }
    test::CheckRefreshHandoff(m_node, indexes, snapshot_lookup, renewed);
}

BOOST_AUTO_TEST_CASE(local_failures_are_not_candidate_failures)
{
    constexpr std::array LOCAL_FAILURES{
        PQRegistryResult::INVALID_CONFIGURATION,
        PQRegistryResult::MISSING_PARENT_SNAPSHOT,
        PQRegistryResult::INVALID_SCHEDULE,
        PQRegistryResult::CALLBACK_MISSING,
        PQRegistryResult::CALLBACK_FAILED,
        PQRegistryResult::PARENT_DMN_MISMATCH,
        PQRegistryResult::SNAPSHOT_NOT_FOUND,
        PQRegistryResult::SNAPSHOT_CORRUPT,
        PQRegistryResult::SNAPSHOT_CONFLICT,
        PQRegistryResult::HISTORY_PRUNED,
        PQRegistryResult::FLOOR_CONFLICT,
        PQRegistryResult::PERSISTENCE_FAILED,
        PQRegistryResult::UNDO_MISMATCH,
        PQRegistryResult::INTERNAL_ERROR,
    };
    for (const auto result : LOCAL_FAILURES) {
        BOOST_CHECK(IsPQRegistryLocalFailure(result));
    }

    constexpr std::array CANDIDATE_FAILURES{
        PQRegistryResult::INVALID_BLOCK,
        PQRegistryResult::PQ_TX_BEFORE_PREPARATION,
        PQRegistryResult::DMN_MISSING_AT_PARENT,
        PQRegistryResult::DMN_REMOVED_IN_BLOCK,
        PQRegistryResult::DUPLICATE_OPERATOR_UPDATE,
        PQRegistryResult::DUPLICATE_GLOBAL_KEY,
        PQRegistryResult::INVALID_GLOBAL_KEY_PAYLOAD,
        PQRegistryResult::INVALID_RECOVERY_READINESS_PAYLOAD,
        PQRegistryResult::INVALID_RECOVERY_READINESS,
        PQRegistryResult::INVALID_PROVIDER_REVOCATION_PAYLOAD,
        PQRegistryResult::TRANSACTION_INPUTS_HASH_MISMATCH,
        PQRegistryResult::OWNER_AUTHORIZATION_FAILED,
        PQRegistryResult::OPERATOR_STATE_TRANSITION_FAILED,
        PQRegistryResult::INVALID_RESULTING_STATE,
    };
    for (const auto result : CANDIDATE_FAILURES) {
        BOOST_CHECK(!IsPQRegistryLocalFailure(result));
    }
}

BOOST_AUTO_TEST_CASE(empty_registry_consensus_root_is_frozen)
{
    PQRegistrySnapshot empty;
    const auto root{empty.RecomputeConsensusStateRoot(NonNullHash(3))};
    BOOST_REQUIRE(root);
    BOOST_CHECK(*root == uint256S(
        "952f29534176f375e3cdd686f65cc66143a28d3a965d65566b7ed13a8cbce87c"));
}

BOOST_AUTO_TEST_CASE(configuration_requires_real_preparation_window)
{
    auto config{Config()};
    BOOST_REQUIRE(config.IsValid());
    BOOST_REQUIRE(FastConfig().IsValid());
    config.preparation_height = 1296;
    BOOST_CHECK(!config.IsValid());
    config = Config();
    config.preparation_height = config.schedule.epoch_origin;
    BOOST_CHECK(!config.IsValid());
    config = Config();
    config.future_horizon_epochs = ACTIVE_QUORUMS - 1;
    BOOST_CHECK(!config.IsValid());

    Consensus::Params params{};
    PQRegistryConfig from_consensus;
    BOOST_CHECK(GetPQRegistryConfig(params, from_consensus) ==
                PQRegistryDeploymentResult::DISABLED);
    params.nPQPreparationHeight = 1000;
    BOOST_CHECK(GetPQRegistryConfig(params, from_consensus) ==
                PQRegistryDeploymentResult::INVALID_CONFIGURATION);
    params.DIP0003Height = 500;
    params.nPQActivationHeight = 1100;
    params.nPQChainLockEpochOrigin = 1440;
    params.nPQRegistrationCutoffBlocks = 144;
    params.nPQFutureHorizonEpochs = 8;
    BOOST_CHECK(GetPQRegistryConfig(params, from_consensus) ==
                PQRegistryDeploymentResult::VALID);
    auto expected_config{Config()};
    expected_config.activation_height = params.nPQActivationHeight;
    expected_config.btcc_schedule = GetBTCCScheduleConfig(params);
    expected_config.shrincs_preparation_start = 1000;
    BOOST_CHECK(from_consensus == expected_config);
    params.nPQPreparationHeight = params.nPQActivationHeight;
    BOOST_CHECK(GetPQRegistryConfig(params, from_consensus) ==
                PQRegistryDeploymentResult::INVALID_CONFIGURATION);
    params.nPQPreparationHeight = params.nPQActivationHeight + 1;
    BOOST_CHECK(GetPQRegistryConfig(params, from_consensus) ==
                PQRegistryDeploymentResult::INVALID_CONFIGURATION);
    params.nPQPreparationHeight = 1000;
    params.nPQBTCCCandidateOrigin = 1440;
    params.nPQRecoveryRefreshActivationHeight = params.nPQActivationHeight;
    params.nPQRecoveryRefreshGraceGroups = 1;
    params.nPQRecoveryRefreshSnapshotLagBlocks = 140;
    params.nPQRecoveryRefreshEntropyDelayBlocks = 2;
    params.nPQRecoveryRefreshCarrierDelayBlocks = 2;
    params.nPQRecoveryRefreshCarrierMinDepthBlocks = 2;
    params.nPQRecoveryRefreshSnapshotMinWorkBlocks = 1;
    params.nPQRecoveryRefreshCarrierMinWorkBlocks = 1;
    params.nPQRecoveryReadinessWindowBlocks = 4;
    BOOST_CHECK(GetPQRegistryConfig(params, from_consensus) ==
                PQRegistryDeploymentResult::VALID);
    --params.nPQRecoveryRefreshActivationHeight;
    BOOST_CHECK(GetPQRegistryConfig(params, from_consensus) ==
                PQRegistryDeploymentResult::INVALID_CONFIGURATION);
    params.nPQActivationHeight = std::numeric_limits<int>::max();
    BOOST_CHECK(GetPQRegistryConfig(params, from_consensus) ==
                PQRegistryDeploymentResult::INVALID_CONFIGURATION);
}

BOOST_AUTO_TEST_CASE(configuration_requires_refresh_roots_inside_snapshot_key_horizon)
{
    auto config{Config()};
    config.registration_cutoff_blocks = 288;
    config.activation_height = 1100;
    config.future_horizon_epochs = 4;
    config.btcc_schedule.candidate_origin = 2305;
    config.recovery_refresh = RecoveryRefreshConfig{
        .activation_height = 1100,
        .grace_groups = 1,
        .snapshot_lag_blocks = 864,
        .entropy_delay_blocks = 60,
        .carrier_delay_blocks = 60,
        .carrier_min_depth_blocks = 5,
        .snapshot_min_work_blocks = 60,
        .carrier_min_work_blocks = 5,
        .readiness_window_blocks = 128,
    };
    BOOST_REQUIRE(config.recovery_refresh.IsValid(
        config.schedule, config.btcc_schedule));
    BOOST_CHECK(!config.IsValid());
    config.future_horizon_epochs = 5;
    BOOST_CHECK(config.IsValid());

    Consensus::Params params{};
    params.DIP0003Height = 500;
    params.nPQPreparationHeight = config.preparation_height;
    params.nPQActivationHeight = config.activation_height;
    params.nPQChainLockEpochOrigin = config.schedule.epoch_origin;
    params.nPQRegistrationCutoffBlocks = config.registration_cutoff_blocks;
    params.nPQFutureHorizonEpochs = 4;
    params.nPQBTCCCandidateOrigin = config.btcc_schedule.candidate_origin;
    params.nPQRecoveryRefreshActivationHeight = config.recovery_refresh.activation_height;
    params.nPQRecoveryRefreshGraceGroups = config.recovery_refresh.grace_groups;
    params.nPQRecoveryRefreshSnapshotLagBlocks = config.recovery_refresh.snapshot_lag_blocks;
    params.nPQRecoveryRefreshEntropyDelayBlocks = config.recovery_refresh.entropy_delay_blocks;
    params.nPQRecoveryRefreshCarrierDelayBlocks = config.recovery_refresh.carrier_delay_blocks;
    params.nPQRecoveryRefreshCarrierMinDepthBlocks = config.recovery_refresh.carrier_min_depth_blocks;
    params.nPQRecoveryRefreshSnapshotMinWorkBlocks = config.recovery_refresh.snapshot_min_work_blocks;
    params.nPQRecoveryRefreshCarrierMinWorkBlocks = config.recovery_refresh.carrier_min_work_blocks;
    params.nPQRecoveryReadinessWindowBlocks = config.recovery_refresh.readiness_window_blocks;
    PQRegistryConfig from_consensus;
    BOOST_CHECK(GetPQRegistryConfig(params, from_consensus) ==
                PQRegistryDeploymentResult::INVALID_CONFIGURATION);
    params.nPQFutureHorizonEpochs = 5;
    BOOST_CHECK(GetPQRegistryConfig(params, from_consensus) ==
                PQRegistryDeploymentResult::VALID);
    config.shrincs_preparation_start = 1000;
    BOOST_CHECK(from_consensus == config);

    config.future_horizon_epochs = 4;
    config.recovery_refresh = {};
    BOOST_CHECK(config.IsValid());
}

BOOST_AUTO_TEST_CASE(read_views_share_state_but_preserve_exact_block_identity)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(301)};
    PQRegistryManager manager(MemoryDB(301), genesis, config);
    PQRegistryError error;

    PQRegistryReadView genesis_view;
    BOOST_CHECK(!genesis_view.IsStructurallyValid());
    BOOST_CHECK(!genesis_view.RecomputeConsensusStateRoot(genesis));
    const uint256 genesis_block{NonNullHash(302)};
    BOOST_REQUIRE(manager.GetReadView(
        genesis_block, uint256{}, 0, genesis_view, error));
    BOOST_CHECK(genesis_view.IsValid());
    BOOST_CHECK(genesis_view.IsStructurallyValid());
    const auto genesis_root{
        genesis_view.RecomputeConsensusStateRoot(genesis)};
    BOOST_REQUIRE(genesis_root);
    BOOST_CHECK(*genesis_root == genesis_view.ConsensusStateRoot());
    BOOST_CHECK_EQUAL(genesis_view.Height(), 0);
    BOOST_CHECK(genesis_view.BlockHash() == genesis_block);
    BOOST_CHECK(genesis_view.PreviousBlockHash().IsNull());

    const auto preparation{Block(
        NonNullHash(303), 304, {OrdinaryTransaction(304)})};
    const auto cutoff{Block(
        preparation.GetHash(), 305, {OrdinaryTransaction(305)})};
    const auto steady_a{Block(
        cutoff.GetHash(), 306, {OrdinaryTransaction(306)})};
    const auto steady_b{Block(
        cutoff.GetHash(), 307, {OrdinaryTransaction(307)})};
    const auto callbacks{Members(genesis, {}, {}, CKeyID{})};
    BOOST_REQUIRE(manager.ProcessBlock(
        preparation, config.preparation_height, callbacks, {}, false, error));
    BOOST_REQUIRE(manager.ProcessBlock(
        cutoff, config.preparation_height + 1, callbacks, {}, false, error));
    BOOST_REQUIRE(manager.ProcessBlock(
        steady_a, config.preparation_height + 2, callbacks, {}, false, error));
    BOOST_REQUIRE(manager.ProcessBlock(
        steady_b, config.preparation_height + 2, callbacks, {}, false, error));

    PQRegistryReadView preparation_view;
    PQRegistryReadView cutoff_view;
    PQRegistryReadView steady_a_view;
    PQRegistryReadView steady_b_view;
    BOOST_REQUIRE(manager.GetReadView(
        preparation.GetHash(), preparation.hashPrevBlock,
        config.preparation_height, preparation_view, error));
    BOOST_REQUIRE(manager.GetReadView(
        cutoff.GetHash(), preparation.GetHash(),
        config.preparation_height + 1, cutoff_view, error));
    BOOST_REQUIRE(manager.GetReadView(
        steady_a.GetHash(), cutoff.GetHash(),
        config.preparation_height + 2, steady_a_view, error));
    BOOST_REQUIRE(manager.GetReadView(
        steady_b.GetHash(), cutoff.GetHash(),
        config.preparation_height + 2, steady_b_view, error));

    BOOST_CHECK(!preparation_view.SharesStateWith(cutoff_view));
    BOOST_CHECK(cutoff_view.SharesStateWith(steady_a_view));
    BOOST_CHECK(steady_a_view.SharesStateWith(steady_b_view));
    const auto retained_operators{cutoff_view.ShareOperatorStates()};
    BOOST_REQUIRE(retained_operators);
    BOOST_CHECK(retained_operators == steady_a_view.ShareOperatorStates());
    BOOST_CHECK(retained_operators == steady_b_view.ShareOperatorStates());
    BOOST_CHECK(steady_a_view.BlockHash() != steady_b_view.BlockHash());
    BOOST_CHECK(steady_a_view.PreviousBlockHash() == cutoff.GetHash());
    BOOST_CHECK(steady_b_view.PreviousBlockHash() == cutoff.GetHash());
    BOOST_CHECK(steady_a_view.ConsensusStateRoot() ==
                steady_b_view.ConsensusStateRoot());
    for (const auto* view : {&preparation_view, &cutoff_view,
                             &steady_a_view, &steady_b_view}) {
        BOOST_REQUIRE(view->IsStructurallyValid());
        const auto recomputed{view->RecomputeConsensusStateRoot(genesis)};
        BOOST_REQUIRE(recomputed);
        BOOST_CHECK(*recomputed == view->ConsensusStateRoot());
    }
    const std::size_t retained_operator_count{cutoff_view.OperatorCount()};
    cutoff_view = {};
    steady_a_view = {};
    steady_b_view = {};

    PQRegistryReadView previous_historical;
    for (int32_t height{1};
         height <= static_cast<int32_t>(PQ_REGISTRY_SNAPSHOT_CACHE_SIZE + 1);
         ++height) {
        PQRegistryReadView historical;
        BOOST_REQUIRE(manager.GetReadView(
            NonNullHash(400 + height), NonNullHash(399 + height), height,
            historical, error));
        if (previous_historical.IsValid()) {
            BOOST_CHECK(previous_historical.SharesStateWith(historical));
        }
        previous_historical = std::move(historical);
    }
    BOOST_CHECK(genesis_view.IsValid());
    BOOST_CHECK(genesis_view.BlockHash() == genesis_block);
    // Evicting snapshot views cannot invalidate a quorum-owned operator view.
    BOOST_CHECK_EQUAL(retained_operators->size(), retained_operator_count);
}

BOOST_AUTO_TEST_CASE(memory_stats_distinguish_cache_ownership_from_reader_pins)
{
    const auto config{FastConfig()};
    PQRegistryManager manager(MemoryDB(308), NonNullHash(308), config);
    const uint256 block_hash{NonNullHash(309)};
    PQRegistryError error;
    PQRegistryReadView view;

    BOOST_REQUIRE(manager.GetReadView(
        block_hash, uint256{}, 0, view, error));
    auto retained_operators{view.ShareOperatorStates()};
    BOOST_REQUIRE(retained_operators);
    const auto cached{manager.GetMemoryStats()};
    BOOST_CHECK_GT(cached.cache_owned_bytes, 0U);
    BOOST_CHECK_EQUAL(cached.externally_pinned_state_bytes, 0U);
    BOOST_CHECK_EQUAL(cached.live_registry_views, 1U);

    test::PQRegistryManagerTestAccess::DropCachedSnapshot(
        manager, block_hash);
    const auto pinned{manager.GetMemoryStats()};
    BOOST_CHECK_EQUAL(pinned.cache_owned_bytes, 0U);
    BOOST_CHECK_EQUAL(pinned.externally_pinned_state_bytes,
                      cached.cache_owned_bytes);
    BOOST_CHECK_EQUAL(pinned.live_registry_views, 1U);

    view = {};
    const auto vector_only{manager.GetMemoryStats()};
    BOOST_CHECK_EQUAL(vector_only.cache_owned_bytes, 0U);
    BOOST_CHECK_GT(vector_only.externally_pinned_state_bytes, 0U);
    BOOST_CHECK_LT(vector_only.externally_pinned_state_bytes,
                   pinned.externally_pinned_state_bytes);
    BOOST_CHECK_EQUAL(vector_only.live_registry_views, 0U);

    retained_operators.reset();
    const auto released{manager.GetMemoryStats()};
    BOOST_CHECK_EQUAL(released.cache_owned_bytes, 0U);
    BOOST_CHECK_EQUAL(released.externally_pinned_state_bytes, 0U);
    BOOST_CHECK_EQUAL(released.live_registry_views, 0U);
}

BOOST_AUTO_TEST_CASE(preparation_token_before_registry_activation_never_persists)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(191)};
    const auto block{Block(
        NonNullHash(192), 193, {OrdinaryTransaction(193)})};
    PQRegistryManager manager(MemoryDB(191), genesis, config);
    PQRegistryError error;
    PQRegistryPreparedBlock prepared;

    BOOST_REQUIRE(manager.PrepareBlock(
        block, config.preparation_height - 1, {}, {}, prepared, error));
    BOOST_CHECK(prepared.IsValid());
    BOOST_CHECK(!prepared.ConsensusStateRoot().IsNull());
    BOOST_CHECK_EQUAL(SnapshotDB(manager).CountPersistedEntries(), 0);
    BOOST_CHECK(!SnapshotDB(manager).ExistsCache(block.GetHash()));

    BOOST_REQUIRE(manager.CommitPreparedBlock(prepared, error));
    BOOST_CHECK(!prepared.IsValid());
    BOOST_CHECK(prepared.ConsensusStateRoot().IsNull());
    BOOST_CHECK_EQUAL(SnapshotDB(manager).CountPersistedEntries(), 0);
    BOOST_CHECK(!SnapshotDB(manager).ExistsCache(block.GetHash()));
}

BOOST_AUTO_TEST_CASE(initial_root_registration_prepares_purely_and_commits_exactly)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(1)};
    const uint256 pro_tx_hash{NonNullHash(2)};
    const uint256 parent{NonNullHash(3)};
    auto key{DeterministicKey(0)};
    CKey owner_key;
    owner_key.MakeNewKey(/*fCompressed=*/true);
    const CKeyID owner_key_id{owner_key.GetPubKey().GetID()};
    const auto commitment{CommitmentAt(
        config, genesis, pro_tx_hash, 1295, 1, 1)};
    const auto registration{GlobalRegistration(
        genesis, pro_tx_hash, key, owner_key, commitment, 2)};
    const auto block{Block(parent, 1,
                           {OrdinaryTransaction(1), registration})};

    PQRegistryManager manager(MemoryDB(1), genesis, config);
    PQRegistryError error;
    const auto callbacks{Member(genesis, pro_tx_hash, owner_key_id)};
    BOOST_REQUIRE(manager.ValidateTransaction(
        *registration, parent, 1295, callbacks,
        /*check_sigs=*/true, error));

    PQRegistryPreparedBlock prepared;
    BOOST_REQUIRE(manager.PrepareBlock(
        block, 1295, callbacks, {}, prepared, error));
    BOOST_CHECK(prepared.IsValid());
    const uint256 prepared_root{prepared.ConsensusStateRoot()};
    BOOST_CHECK(!prepared_root.IsNull());
    BOOST_CHECK_EQUAL(SnapshotDB(manager).CountPersistedEntries(), 0);
    PQRegistrySnapshot missing;
    BOOST_CHECK(!manager.GetSnapshot(
        block.GetHash(), parent, 1295, missing, error));
    BOOST_CHECK(error.result == PQRegistryResult::SNAPSHOT_NOT_FOUND);

    SnapshotDB(manager).FailNextWriteThroughForTesting();
    BOOST_CHECK_THROW((void)manager.CommitPreparedBlock(prepared, error),
                      dbwrapper_error);
    BOOST_CHECK(prepared.IsValid());
    BOOST_CHECK(!SnapshotDB(manager).ExistsCache(block.GetHash()));
    BOOST_CHECK(!manager.GetSnapshot(
        block.GetHash(), parent, 1295, missing, error));
    BOOST_CHECK(error.result == PQRegistryResult::SNAPSHOT_NOT_FOUND);

    // The failed commit has materialized the exact non-empty checkpoint in
    // the token. Moving it must retain that disk payload for the retry.
    PQRegistryPreparedBlock moved{std::move(prepared)};
    BOOST_CHECK(!prepared.IsValid());
    BOOST_CHECK(!manager.CommitPreparedBlock(prepared, error));
    BOOST_CHECK(error.result == PQRegistryResult::INTERNAL_ERROR);
    BOOST_CHECK(moved.IsValid());
    BOOST_REQUIRE(manager.CommitPreparedBlock(moved, error));
    BOOST_CHECK(!moved.IsValid());
    BOOST_CHECK(!manager.CommitPreparedBlock(moved, error));
    BOOST_CHECK(error.result == PQRegistryResult::INTERNAL_ERROR);

    PQRegistrySnapshot snapshot;
    BOOST_REQUIRE(manager.GetSnapshot(
        block.GetHash(), parent, 1295, snapshot, error));
    BOOST_CHECK(snapshot.consensus_state_root == prepared_root);
    const auto& state{OnlyOperator(snapshot)};
    BOOST_CHECK(state.pro_tx_hash == pro_tx_hash);
    BOOST_CHECK(state.HasActiveGlobalKey());
    BOOST_CHECK_EQUAL(state.global_key.activated_height, 1295U);
    BOOST_CHECK(state.global_key.child_key_commitment == commitment);
    BOOST_CHECK(state.ResolveChildRoot(0).status ==
                ChildRootResolutionStatus::MUTABLE_PRESENT);

    PQRegistryDiskSnapshot first_disk;
    BOOST_REQUIRE(SnapshotDB(manager).ReadCache(
        block.GetHash(), first_disk));
    BOOST_CHECK_EQUAL(first_disk.is_checkpoint, 1U);
    BOOST_CHECK(first_disk.operator_states == snapshot.operator_states);
    BOOST_CHECK(first_disk.checkpoint_operator_states ==
                snapshot.operator_states);
    BOOST_CHECK(first_disk.removed_operators.empty());
    const auto empty_root{
        PQRegistrySnapshot{}.RecomputeConsensusStateRoot(genesis)};
    BOOST_REQUIRE(empty_root);
    BOOST_CHECK(first_disk.previous_consensus_state_root == *empty_root);
    BOOST_CHECK(first_disk.consensus_state_root == prepared_root);
    const auto persisted_entries{
        SnapshotDB(manager).CountPersistedEntries()};
    PQRegistryPreparedBlock replay;
    BOOST_REQUIRE(manager.PrepareBlock(
        block, 1295, callbacks, {}, replay, error));
    BOOST_CHECK(replay.ConsensusStateRoot() == prepared_root);
    BOOST_REQUIRE(manager.CommitPreparedBlock(replay, error));
    BOOST_CHECK_EQUAL(SnapshotDB(manager).CountPersistedEntries(),
                      persisted_entries);
    PQRegistryDiskSnapshot replay_disk;
    BOOST_REQUIRE(SnapshotDB(manager).ReadCache(
        block.GetHash(), replay_disk));
    BOOST_CHECK(replay_disk == first_disk);

    std::vector<uint256> requested{
        pro_tx_hash, NonNullHash(4)};
    std::sort(requested.begin(), requested.end());
    PQRegistryMempoolView mempool_view;
    BOOST_REQUIRE(manager.GetMempoolView(
        block.GetHash(), 1295, requested, mempool_view, error));
    BOOST_CHECK_EQUAL(mempool_view.operator_state_count, 1U);
    BOOST_CHECK_EQUAL(mempool_view.operators.size(), requested.size());
    BOOST_CHECK_EQUAL(mempool_view.has_next_block_schedule, 1U);
    const auto next_schedule{DeriveOperatorKeyScheduleView(
        config.schedule, 1296, config.registration_cutoff_blocks,
        config.future_horizon_epochs)};
    BOOST_REQUIRE(next_schedule);
    BOOST_CHECK_EQUAL(mempool_view.next_first_mutable_epoch,
                      next_schedule->first_mutable_epoch);
    const auto* current{mempool_view.FindOperator(pro_tx_hash)};
    BOOST_REQUIRE(current);
    BOOST_CHECK_EQUAL(current->state_exists, 1U);
    BOOST_CHECK_EQUAL(current->has_global_key, 1U);
    BOOST_CHECK(current->current_commitment == commitment);
    const auto* absent{mempool_view.FindOperator(NonNullHash(4))};
    BOOST_REQUIRE(absent);
    BOOST_CHECK_EQUAL(absent->state_exists, 0U);
}

BOOST_AUTO_TEST_CASE(per_block_journal_is_async_and_sync_flush_is_a_barrier)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(151)};
    const uint256 parent{NonNullHash(152)};
    const auto block{Block(parent, 153, {OrdinaryTransaction(153)})};
    PQRegistryManager manager(MemoryDB(151), genesis, config);
    PQRegistryError error;

    // SYSCOIN: Connecting an ordinary block must publish its reconstruction
    // link without a synchronous write-through. A later explicit flush is the
    // durability boundary shared with the UTXO best-block marker.
    SnapshotDB(manager)
        .FailNextSynchronousWriteThroughForTesting();
    BOOST_REQUIRE(manager.ProcessBlock(
        block, config.preparation_height,
        Members(genesis, {}, {}, CKeyID{}), {}, /*fJustCheck=*/false, error));
    BOOST_CHECK_EQUAL(
        SnapshotDB(manager).GetReadWriteCacheSize(), 0U);
    BOOST_CHECK_EQUAL(
        SnapshotDB(manager).CountPersistedEntries(), 1);

    PQRegistryDiskSnapshot persisted;
    BOOST_REQUIRE(SnapshotDB(manager).ReadCache(
        block.GetHash(), persisted));
    BOOST_CHECK_THROW(
        (void)manager.WriteExactSnapshotForTesting(block.GetHash(), persisted),
        dbwrapper_error);

    SnapshotDB(manager).FailNextFlushBatchForTesting();
    BOOST_REQUIRE(manager.Flush(/*fSync=*/false));
    BOOST_CHECK_THROW((void)manager.Flush(/*fSync=*/true), dbwrapper_error);
    BOOST_REQUIRE(manager.Flush(/*fSync=*/true));
}

BOOST_AUTO_TEST_CASE(prepared_block_is_manager_bound)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(171)};
    const auto block{Block(
        NonNullHash(172), 173, {OrdinaryTransaction(173)})};
    const auto callbacks{Members(genesis, {}, {}, CKeyID{})};
    PQRegistryManager first(MemoryDB(171), genesis, config);
    PQRegistryManager second(MemoryDB(172), genesis, config);
    PQRegistryError error;
    PQRegistryPreparedBlock prepared;
    BOOST_REQUIRE(first.PrepareBlock(
        block, config.preparation_height, callbacks, {}, prepared, error));
    BOOST_CHECK(prepared.IsValid());

    BOOST_CHECK(!second.CommitPreparedBlock(prepared, error));
    BOOST_CHECK(error.result == PQRegistryResult::INTERNAL_ERROR);
    BOOST_CHECK(prepared.IsValid());
    PQRegistrySnapshot missing;
    BOOST_CHECK(!second.GetSnapshot(
        block.GetHash(), block.hashPrevBlock, config.preparation_height,
        missing, error));
    BOOST_CHECK(error.result == PQRegistryResult::SNAPSHOT_NOT_FOUND);

    BOOST_REQUIRE(first.CommitPreparedBlock(prepared, error));
    BOOST_CHECK(!prepared.IsValid());
    PQRegistrySnapshot committed;
    BOOST_REQUIRE(first.GetSnapshot(
        block.GetHash(), block.hashPrevBlock, config.preparation_height,
        committed, error));
}

BOOST_AUTO_TEST_CASE(prepared_block_rejects_recreated_manager_incarnation)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(174)};
    const auto block{Block(
        NonNullHash(175), 176, {OrdinaryTransaction(176)})};
    const auto callbacks{Members(genesis, {}, {}, CKeyID{})};
    std::optional<PQRegistryManager> manager;
    manager.emplace(MemoryDB(174), genesis, config);
    const void* const manager_address{static_cast<const void*>(&*manager)};
    PQRegistryPreparedBlock prepared;
    PQRegistryError error;
    BOOST_REQUIRE(manager->PrepareBlock(
        block, config.preparation_height, callbacks, {}, prepared, error));

    manager.reset();
    manager.emplace(MemoryDB(175), genesis, config);
    BOOST_CHECK(static_cast<const void*>(&*manager) == manager_address);
    BOOST_CHECK(!manager->CommitPreparedBlock(prepared, error));
    BOOST_CHECK(error.result == PQRegistryResult::INTERNAL_ERROR);
    BOOST_CHECK(prepared.IsValid());
}

BOOST_AUTO_TEST_CASE(prepared_write_failure_does_not_publish_and_can_retry)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(181)};
    const auto callbacks{Members(genesis, {}, {}, CKeyID{})};
    PQRegistryManager manager(MemoryDB(181), genesis, config);
    PQRegistryError error;
    PQRegistrySnapshot missing;

    const auto preparation{Block(
        NonNullHash(182), 183, {OrdinaryTransaction(183)})};
    PQRegistryPreparedBlock prepared;
    BOOST_REQUIRE(manager.PrepareBlock(
        preparation, config.preparation_height, callbacks, {}, prepared,
        error));
    const uint256 preparation_root{prepared.ConsensusStateRoot()};
    SnapshotDB(manager).FailNextWriteThroughForTesting();
    BOOST_CHECK_THROW((void)manager.CommitPreparedBlock(prepared, error),
                      dbwrapper_error);
    BOOST_CHECK(prepared.IsValid());
    BOOST_CHECK(!SnapshotDB(manager).ExistsCache(
        preparation.GetHash()));
    BOOST_CHECK(!manager.GetSnapshot(
        preparation.GetHash(), preparation.hashPrevBlock,
        config.preparation_height, missing, error));
    BOOST_CHECK(error.result == PQRegistryResult::SNAPSHOT_NOT_FOUND);
    PQRegistryPreparedBlock moved{std::move(prepared)};
    BOOST_CHECK(!prepared.IsValid());
    BOOST_CHECK(moved.IsValid());
    BOOST_CHECK(moved.ConsensusStateRoot() == preparation_root);
    BOOST_REQUIRE(manager.CommitPreparedBlock(moved, error));
    BOOST_CHECK(!moved.IsValid());
    PQRegistryReadView preparation_view;
    BOOST_REQUIRE(manager.GetReadView(
        preparation.GetHash(), preparation.hashPrevBlock,
        config.preparation_height, preparation_view, error));
    PQRegistryDiskSnapshot preparation_disk;
    BOOST_REQUIRE(SnapshotDB(manager).ReadCache(
        preparation.GetHash(), preparation_disk));
    BOOST_CHECK(preparation_view.ConsensusStateRoot() == preparation_root);
    BOOST_CHECK(preparation_disk.consensus_state_root == preparation_root);

    const auto cutoff{Block(
        preparation.GetHash(), 184, {OrdinaryTransaction(184)})};
    BOOST_REQUIRE(manager.ProcessBlock(
        cutoff, config.preparation_height + 1, callbacks, {}, false,
        error));
    const auto steady{Block(
        cutoff.GetHash(), 185, {OrdinaryTransaction(185)})};
    PQRegistryPreparedBlock unchanged;
    BOOST_REQUIRE(manager.PrepareBlock(
        steady, config.preparation_height + 2, callbacks, {}, unchanged,
        error));
    SnapshotDB(manager).FailNextWriteThroughForTesting();
    BOOST_CHECK_THROW((void)manager.CommitPreparedBlock(unchanged, error),
                      dbwrapper_error);
    BOOST_CHECK(unchanged.IsValid());
    BOOST_CHECK(!SnapshotDB(manager).ExistsCache(steady.GetHash()));
    BOOST_CHECK(!manager.GetSnapshot(
        steady.GetHash(), steady.hashPrevBlock,
        config.preparation_height + 2, missing, error));
    BOOST_CHECK(error.result == PQRegistryResult::SNAPSHOT_NOT_FOUND);
    BOOST_REQUIRE(manager.CommitPreparedBlock(unchanged, error));
    BOOST_CHECK(!unchanged.IsValid());

    PQRegistryReadView cutoff_view;
    PQRegistryReadView steady_view;
    BOOST_REQUIRE(manager.GetReadView(
        cutoff.GetHash(), preparation.GetHash(),
        config.preparation_height + 1, cutoff_view, error));
    BOOST_REQUIRE(manager.GetReadView(
        steady.GetHash(), cutoff.GetHash(),
        config.preparation_height + 2, steady_view, error));
    BOOST_CHECK(cutoff_view.SharesStateWith(steady_view));
    BOOST_CHECK(cutoff_view.ConsensusStateRoot() ==
                steady_view.ConsensusStateRoot());
    PQRegistryDiskSnapshot steady_disk;
    BOOST_REQUIRE(SnapshotDB(manager).ReadCache(
        steady.GetHash(), steady_disk));
    BOOST_CHECK_EQUAL(steady_disk.is_checkpoint, 0U);
    BOOST_CHECK(steady_disk.operator_states.empty());
    BOOST_CHECK(steady_disk.removed_operators.empty());
    BOOST_CHECK(steady_disk.previous_consensus_state_root ==
                cutoff_view.ConsensusStateRoot());
    BOOST_CHECK(steady_disk.consensus_state_root ==
                steady_view.ConsensusStateRoot());
}

BOOST_AUTO_TEST_CASE(activation_requires_parent_enrollment_for_registry_updates)
{
    auto config{FastConfig()};
    config.activation_height = config.preparation_height + 1;
    const uint256 genesis{NonNullHash(751)}, pro_tx_hash{NonNullHash(752)};
    const auto key{DeterministicKey(75)};
    CKey legacy_owner;
    legacy_owner.MakeNewKey(/*fCompressed=*/true);
    auto callbacks{Member(genesis, pro_tx_hash, legacy_owner.GetPubKey().GetID())};
    const auto commitment{CommitmentAt(config, genesis, pro_tx_hash, config.preparation_height, 1, 753)};
    const auto install{GlobalRegistration(genesis, pro_tx_hash, key, legacy_owner, commitment, 754)};
    const auto preparation{Block(NonNullHash(755), 755, {OrdinaryTransaction(755), install})};
    PQRegistryManager manager(MemoryDB(751), genesis, config);
    PQRegistryError error;
    BOOST_REQUIRE(manager.ProcessBlock(preparation, config.preparation_height, callbacks, {}, false, error));
    PQRegistrySnapshot snapshot;
    BOOST_REQUIRE(manager.GetSnapshot(preparation.GetHash(), preparation.hashPrevBlock, config.preparation_height, snapshot, error));
    const auto& current{OnlyOperator(snapshot).global_key};
    const auto rotate{GlobalRotation(genesis, pro_tx_hash, current, key, DeterministicKey(76), commitment, 756)};
    const auto revoke{ProviderRevocation(genesis, pro_tx_hash, current, key, 757)};

    const auto check = [&](const CTransactionRef& tx, PQRegistryResult expected) {
        // Provider revoke has its own standalone admission path. The registry
        // handles its authorization once, on block connection.
        if (tx->nVersion == PQ_GLOBAL_KEY_TX_VERSION) {
            for (const bool verify_sigs : {false, true}) {
                BOOST_CHECK_EQUAL(manager.ValidateTransaction(*tx, preparation.GetHash(), config.activation_height,
                    callbacks, verify_sigs, error), expected == PQRegistryResult::OK);
                BOOST_CHECK_MESSAGE(error.result == expected, PQRegistryResultString(error.result));
            }
        }
        const auto block{Block(preparation.GetHash(), 758, {OrdinaryTransaction(758), tx})};
        BOOST_CHECK_EQUAL(manager.ProcessBlock(block, config.activation_height, callbacks, {}, true, error),
                          expected == PQRegistryResult::OK);
        BOOST_CHECK_MESSAGE(error.result == expected, PQRegistryResultString(error.result));
    };
    check(rotate, PQRegistryResult::CALLBACK_MISSING);
    check(revoke, PQRegistryResult::CALLBACK_MISSING);
    callbacks.enrolled_owner_at_parent = [](const uint256&) { return false; };
    check(rotate, PQRegistryResult::OWNER_ENROLLMENT_REQUIRED);
    check(revoke, PQRegistryResult::OWNER_ENROLLMENT_REQUIRED);
    callbacks.enrolled_owner_at_parent = [&](const uint256& target) { return target == pro_tx_hash; };
    check(rotate, PQRegistryResult::OWNER_ENROLLMENT_REQUIRED);
    check(revoke, PQRegistryResult::OK);
}

BOOST_AUTO_TEST_CASE(shrincs_successor_registration_during_preparation)
{
    auto config{FastConfig()};
    const int P{config.preparation_height};
    config.shrincs_preparation_start = P;
    const uint256 genesis{NonNullHash(761)}, pro_tx_hash{NonNullHash(762)};
    const llmq::pq::test::OwnerKey owner{77};
    const auto operator_key{DeterministicKey(78)};
    CMutableTransaction tx{BaseTransaction(763, PQ_GLOBAL_KEY_TX_VERSION)};
    GlobalKeyTxPayload payload;
    payload.owner_type = GlobalKeyOwner::P2MR;
    payload.pro_tx_hash = pro_tx_hash;
    payload.candidate = Candidate(operator_key, 1, CommitmentAt(config, genesis, pro_tx_hash, P, 1, 764));
    payload.transaction_inputs_hash = CalcTxInputsHash(CTransaction{tx});
    payload.owner_key_version = 1;
    payload.owner_leaf_version = shrincs_dev::OWNER_SUITE;
    payload.shrincs_owner_opening = owner.public_key;
    payload.next_owner_suite = shrincs_dev::OWNER_SUITE;
    const shrincs_dev::PublicKey successor{42};
    const auto root{p2mr::ShrincsOwnerRoot(genesis, successor)};
    std::copy(root.begin(), root.end(), payload.next_owner_commitment.begin());
    const auto owner_digest{GetGlobalOwnerRegistrationAuthorizationHash(genesis, payload)};
    BOOST_REQUIRE(owner_digest);
    payload.shrincs_owner_authorization = owner.Sign(*owner_digest);
    const auto operator_digest{GetGlobalRegistrationAuthorizationHash(
        genesis, pro_tx_hash, payload.candidate, payload.transaction_inputs_hash)};
    BOOST_REQUIRE(operator_digest);
    payload.authorization = SignDigest(operator_key, GlobalAuthPurpose::GLOBAL_REGISTRATION, *operator_digest);
    SetTxPayload(tx, payload);

    auto callbacks{Member(genesis, pro_tx_hash, CKeyID{})};
    OwnerKeyRecord current_owner;
    BOOST_REQUIRE(current_owner.UpdateCommitment(OwnerAuthorityCommitment(genesis, payload.shrincs_owner_opening), P - 1));
    callbacks.verify_owner_authorization = [&](const GlobalKeyTxPayload& input, const uint256&) {
        return VerifyGlobalOwnerRegistrationAuthorization(genesis, input, CKeyID{}, current_owner);
    };
    const auto preparation{Block(NonNullHash(765), 765, {OrdinaryTransaction(765), MakeTransactionRef(std::move(tx))})};
    PQRegistryError error;
    PQRegistryManager ready(MemoryDB(761), genesis, config);
    BOOST_REQUIRE_MESSAGE(ready.ProcessBlock(preparation, P, callbacks, {}, /*check_sigs=*/true, error),
        PQRegistryResultString(error.result));

    ++config.shrincs_preparation_start; // For example, SegWit is not active at P.
    PQRegistryManager not_ready(MemoryDB(762), genesis, config);
    BOOST_CHECK(!not_ready.ProcessBlock(preparation, P, callbacks, {}, /*check_sigs=*/true, error));
    BOOST_CHECK(error.result == PQRegistryResult::INVALID_GLOBAL_KEY_PAYLOAD);
}

BOOST_AUTO_TEST_CASE(mempool_prepass_defers_owner_and_slh_authorization)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(201)};
    const uint256 pro_tx_hash{NonNullHash(202)};
    const uint256 parent{NonNullHash(203)};
    auto key{DeterministicKey(83)};
    CKey owner_key;
    owner_key.MakeNewKey(/*fCompressed=*/true);
    const CKeyID owner_key_id{owner_key.GetPubKey().GetID()};
    const auto valid{GlobalRegistration(
        genesis, pro_tx_hash, key, owner_key,
        CommitmentAt(config, genesis, pro_tx_hash, 1295, 1, 201), 201)};
    const auto corrupted{CorruptAuthorization(valid)};
    PQRegistryManager manager(MemoryDB(2), genesis, config);
    PQRegistryError error;

    auto callbacks{Member(genesis, pro_tx_hash, owner_key_id)};
    const auto verify_owner{callbacks.verify_owner_authorization};
    std::size_t owner_calls{0};
    callbacks.verify_owner_authorization =
        [&](const GlobalKeyTxPayload& payload, const uint256& digest) {
            ++owner_calls;
            return verify_owner(payload, digest);
        };

    BOOST_REQUIRE(manager.ValidateTransaction(
        *corrupted, parent, 1295, callbacks, /*check_sigs=*/false, error));
    BOOST_CHECK_EQUAL(owner_calls, 0U);
    BOOST_CHECK(!manager.ValidateTransaction(
        *corrupted, parent, 1295, callbacks, /*check_sigs=*/true, error));
    BOOST_CHECK_EQUAL(owner_calls, 1U);
    BOOST_CHECK(error.result ==
                PQRegistryResult::OPERATOR_STATE_TRANSITION_FAILED);
    BOOST_CHECK(error.state_result ==
                OperatorKeyStateResult::GLOBAL_REGISTRATION_AUTH_FAILED);

    // SYSCOIN: Block processing is the consensus owner of tx86
    // authorization after the structural special-tx prepass. Its public API
    // must never inherit the prepass's check_sigs=false optimization.
    const auto corrupted_block{Block(
        parent, 202,
        {OrdinaryTransaction(202), corrupted})};
    BOOST_CHECK(!manager.ProcessBlock(
        corrupted_block, 1295, callbacks, {}, /*fJustCheck=*/true, error));
    BOOST_CHECK(error.result ==
                PQRegistryResult::OPERATOR_STATE_TRANSITION_FAILED);
    BOOST_CHECK(error.state_result ==
                OperatorKeyStateResult::GLOBAL_REGISTRATION_AUTH_FAILED);
    BOOST_CHECK_EQUAL(owner_calls, 2U);

    CMutableTransaction skipped_version{*valid};
    GlobalKeyTxPayload skipped_payload;
    BOOST_REQUIRE(GetTxPayload(skipped_version, skipped_payload));
    skipped_payload.candidate.key_version = 2;
    SetTxPayload(skipped_version, skipped_payload);
    BOOST_CHECK(!manager.ValidateTransaction(
        CTransaction{skipped_version}, parent, 1295, callbacks,
        /*check_sigs=*/false, error));
    BOOST_CHECK(error.result ==
                PQRegistryResult::OPERATOR_STATE_TRANSITION_FAILED);
    BOOST_CHECK(error.state_result ==
                OperatorKeyStateResult::GLOBAL_REGISTRATION_AUTH_FAILED);

    CMutableTransaction skipped_generation{*valid};
    BOOST_REQUIRE(GetTxPayload(skipped_generation, skipped_payload));
    skipped_payload.candidate.child_key_commitment.generation = 2;
    SetTxPayload(skipped_generation, skipped_payload);
    BOOST_CHECK(!manager.ValidateTransaction(
        CTransaction{skipped_generation}, parent, 1295, callbacks,
        /*check_sigs=*/false, error));
    BOOST_CHECK(error.result ==
                PQRegistryResult::OPERATOR_STATE_TRANSITION_FAILED);
    BOOST_CHECK(error.state_result ==
                OperatorKeyStateResult::INVALID_CHILD_ROOT_COMMITMENT);

    CMutableTransaction exhausted_generation{*valid};
    BOOST_REQUIRE(GetTxPayload(exhausted_generation, skipped_payload));
    skipped_payload.candidate.child_key_commitment.generation =
        CHILD_KEY_TREE_MAX_GENERATION + 1;
    BOOST_CHECK_THROW(SetTxPayload(exhausted_generation, skipped_payload),
                      std::ios_base::failure);

    BOOST_REQUIRE(manager.ValidateTransaction(
        *valid, parent, 1295, callbacks, /*check_sigs=*/true, error));
    BOOST_CHECK_EQUAL(owner_calls, 3U);
}

BOOST_AUTO_TEST_CASE(branches_preserve_exact_cutoff_roots)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(11)};
    const uint256 pro_tx_hash{NonNullHash(12)};
    auto key{DeterministicKey(7)};
    auto key_a{DeterministicKey(8)};
    auto key_b{DeterministicKey(9)};
    auto key_c{DeterministicKey(10)};
    CKey owner_key;
    owner_key.MakeNewKey(/*fCompressed=*/true);
    const CKeyID owner_key_id{owner_key.GetPubKey().GetID()};
    PQRegistryManager manager(MemoryDB(3), genesis, config);
    PQRegistryError error;
    const auto old_commitment{CommitmentAt(
        config, genesis, pro_tx_hash, 1295, 1, 11)};
    const auto registration{Block(
        NonNullHash(13), 10,
        {OrdinaryTransaction(10),
         GlobalRegistration(genesis, pro_tx_hash, key, owner_key,
                            old_commitment, 11)})};
    BOOST_REQUIRE(manager.ProcessBlock(
        registration, 1295, Member(genesis, pro_tx_hash, owner_key_id), {},
        false, error));
    PQRegistrySnapshot registered;
    BOOST_REQUIRE(manager.GetSnapshot(
        registration.GetHash(), registration.hashPrevBlock, 1295,
        registered, error));
    const GlobalKeyRecord current{OnlyOperator(registered).global_key};

    const auto commitment_a{CommitmentAt(
        config, genesis, pro_tx_hash, 1296, 2, 12)};
    const auto commitment_b{CommitmentAt(
        config, genesis, pro_tx_hash, 1296, 2, 13)};
    const auto branch_a{Block(
        registration.GetHash(), 20,
        {OrdinaryTransaction(20),
         GlobalRotation(genesis, pro_tx_hash, current, key, key_a,
                        commitment_a, 21)})};
    const auto branch_b{Block(
        registration.GetHash(), 30,
        {OrdinaryTransaction(30),
         GlobalRotation(genesis, pro_tx_hash, current, key, key_b,
                        commitment_b, 31)})};
    const auto key_only_branch{Block(
        registration.GetHash(), 40,
        {OrdinaryTransaction(40),
         GlobalRotation(genesis, pro_tx_hash, current, key, key_c,
                        old_commitment, 41)})};
    const auto callbacks{Member(genesis, pro_tx_hash, owner_key_id)};
    BOOST_REQUIRE(manager.ProcessBlock(branch_a, 1296, callbacks, {}, false,
                                       error));
    BOOST_REQUIRE(manager.ProcessBlock(branch_b, 1296, callbacks, {}, false,
                                       error));
    BOOST_REQUIRE(manager.ProcessBlock(key_only_branch, 1296, callbacks, {},
                                       false, error));

    PQRegistrySnapshot a;
    PQRegistrySnapshot b;
    PQRegistrySnapshot key_only;
    BOOST_REQUIRE(manager.GetSnapshot(
        branch_a.GetHash(), registration.GetHash(), 1296, a, error));
    BOOST_REQUIRE(manager.GetSnapshot(
        branch_b.GetHash(), registration.GetHash(), 1296, b, error));
    BOOST_REQUIRE(manager.GetSnapshot(
        key_only_branch.GetHash(), registration.GetHash(), 1296, key_only,
        error));
    BOOST_CHECK(a.consensus_state_root != b.consensus_state_root);

    PQRegistryReadView registered_view;
    PQRegistryReadView a_view;
    PQRegistryReadView b_view;
    PQRegistryReadView key_only_view;
    BOOST_REQUIRE(manager.GetReadView(
        registration.GetHash(), registration.hashPrevBlock, 1295,
        registered_view, error));
    BOOST_REQUIRE(manager.GetReadView(
        branch_a.GetHash(), registration.GetHash(), 1296, a_view, error));
    BOOST_REQUIRE(manager.GetReadView(
        branch_b.GetHash(), registration.GetHash(), 1296, b_view, error));
    BOOST_REQUIRE(manager.GetReadView(
        key_only_branch.GetHash(), registration.GetHash(), 1296,
        key_only_view, error));
    BOOST_CHECK(!registered_view.SharesStateWith(key_only_view));

    const auto& state_a{OnlyOperator(a)};
    const auto frozen{state_a.ResolveChildRoot(0)};
    const auto future{state_a.ResolveChildRoot(1)};
    BOOST_REQUIRE(frozen.record);
    BOOST_REQUIRE(future.record);
    BOOST_CHECK(frozen.status ==
                ChildRootResolutionStatus::FROZEN_PRESENT);
    BOOST_CHECK(frozen.record->commitment == old_commitment);
    BOOST_CHECK(future.status ==
                ChildRootResolutionStatus::MUTABLE_PRESENT);
    BOOST_CHECK(future.record->commitment == commitment_a);

    BOOST_REQUIRE(manager.PreflightUndoBlock(
        registration.GetHash(), registration.hashPrevBlock, 1295, error));
    BOOST_REQUIRE(manager.PreflightUndoBlock(
        branch_a.GetHash(), registration.GetHash(), 1296, error));
}

BOOST_AUTO_TEST_CASE(payment_eligibility_reuses_unchanged_registry_state)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(161)};
    const uint256 pro_tx_hash{NonNullHash(162)};
    auto key{DeterministicKey(84)};
    CKey owner_key;
    owner_key.MakeNewKey(/*fCompressed=*/true);
    const CKeyID owner_key_id{owner_key.GetPubKey().GetID()};
    const auto callbacks{Member(genesis, pro_tx_hash, owner_key_id)};
    const auto registration{Block(
        NonNullHash(163), 164,
        {OrdinaryTransaction(164),
         GlobalRegistration(
             genesis, pro_tx_hash, key, owner_key,
             CommitmentAt(
                 config, genesis, pro_tx_hash, 1295, 1, 165), 165)})};
    const auto cutoff{Block(
        registration.GetHash(), 166, {OrdinaryTransaction(166)})};
    const auto steady{Block(
        cutoff.GetHash(), 167, {OrdinaryTransaction(167)})};

    PQRegistryManager manager(MemoryDB(161), genesis, config);
    PQRegistryError error;
    BOOST_REQUIRE(manager.ProcessBlock(
        registration, 1295, callbacks, {}, false, error));
    BOOST_REQUIRE(manager.ProcessBlock(cutoff, 1296, callbacks, {}, false,
                                       error));
    uint256 checked_steady_root;
    BOOST_REQUIRE(manager.ProcessBlock(
        steady, 1297, callbacks, {}, true, error, &checked_steady_root));
    BOOST_CHECK(!SnapshotDB(manager).ExistsCache(steady.GetHash()));

    uint256 steady_root;
    BOOST_REQUIRE(manager.ProcessBlock(
        steady, 1297, callbacks, {}, false, error, &steady_root));
    BOOST_CHECK(steady_root == checked_steady_root);

    PQPaymentEligibleProTxHashesPtr first;
    PQPaymentEligibleProTxHashesPtr repeated;
    PQPaymentEligibleProTxHashesPtr next_block;
    BOOST_REQUIRE(manager.GetPaymentEligibleProTxHashes(
        cutoff.GetHash(), registration.GetHash(), 1296, 0, first, error));
    BOOST_REQUIRE(manager.GetPaymentEligibleProTxHashes(
        cutoff.GetHash(), registration.GetHash(), 1296, 0, repeated,
        error));
    BOOST_REQUIRE(manager.GetPaymentEligibleProTxHashes(
        steady.GetHash(), cutoff.GetHash(), 1297, 0, next_block, error));
    BOOST_REQUIRE(first);
    BOOST_CHECK(std::binary_search(first->begin(), first->end(),
                                   pro_tx_hash));
    BOOST_CHECK(first == repeated);
    // SYSCOIN: The block hash changes, but an unchanged registry root and
    // payment epoch must retain the same derived admission view.
    BOOST_CHECK(first == next_block);

    PQRegistryReadView cutoff_view;
    PQRegistryReadView steady_view;
    BOOST_REQUIRE(manager.GetReadView(
        cutoff.GetHash(), registration.GetHash(), 1296, cutoff_view,
        error));
    BOOST_REQUIRE(manager.GetReadView(
        steady.GetHash(), cutoff.GetHash(), 1297, steady_view, error));
    BOOST_CHECK(cutoff_view.SharesStateWith(steady_view));
    BOOST_CHECK(steady_root == cutoff_view.ConsensusStateRoot());
    BOOST_CHECK_EQUAL(cutoff_view.OperatorCount(), 1U);

    PQRegistryDiskSnapshot steady_delta;
    BOOST_REQUIRE(SnapshotDB(manager).ReadCache(
        steady.GetHash(), steady_delta));
    BOOST_CHECK_EQUAL(steady_delta.is_checkpoint, 0U);
    BOOST_CHECK(steady_delta.operator_states.empty());
    BOOST_CHECK(steady_delta.removed_operators.empty());
    BOOST_CHECK(steady_delta.consensus_state_root ==
                cutoff_view.ConsensusStateRoot());

    PQPaymentEligibleProTxHashesPtr next_epoch;
    BOOST_REQUIRE(manager.GetPaymentEligibleProTxHashes(
        steady.GetHash(), cutoff.GetHash(), 1297, 1, next_epoch, error));
    BOOST_REQUIRE(next_epoch);
    BOOST_CHECK(next_epoch != first);
}

BOOST_AUTO_TEST_CASE(payment_eligibility_index_allocation_failure_is_retryable)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(181)};
    const uint256 pro_tx_hash{NonNullHash(182)};
    auto key{DeterministicKey(85)};
    CKey owner_key;
    owner_key.MakeNewKey(/*fCompressed=*/true);
    const auto callbacks{
        Member(genesis, pro_tx_hash, owner_key.GetPubKey().GetID())};
    const auto registration{Block(
        NonNullHash(183), 184,
        {OrdinaryTransaction(184),
         GlobalRegistration(
             genesis, pro_tx_hash, key, owner_key,
             CommitmentAt(
                 config, genesis, pro_tx_hash, 1295, 1, 185), 185)})};
    const auto cutoff{Block(
        registration.GetHash(), 186, {OrdinaryTransaction(186)})};
    PQRegistryManager manager(MemoryDB(181), genesis, config);
    PQRegistryError error;
    BOOST_REQUIRE(manager.ProcessBlock(
        registration, 1295, callbacks, {}, false, error));
    BOOST_REQUIRE(manager.ProcessBlock(
        cutoff, 1296, callbacks, {}, false, error));
    const auto get_eligible = [&](uint32_t epoch,
                                  PQPaymentEligibleProTxHashesPtr& eligible) {
        return manager.GetPaymentEligibleProTxHashes(
            cutoff.GetHash(), registration.GetHash(), 1296, epoch,
            eligible, error);
    };
    const auto cache_consistent = [&] {
        return test::PQRegistryManagerTestAccess::
            PaymentEligibilityCacheIsConsistent(manager);
    };

    std::array<PQPaymentEligibleProTxHashesPtr,
               PQ_PAYMENT_ELIGIBILITY_CACHE_SIZE> original;
    for (uint32_t epoch{0}; epoch < original.size(); ++epoch) {
        BOOST_REQUIRE(get_eligible(epoch, original[epoch]));
        BOOST_REQUIRE(original[epoch]);
    }
    BOOST_REQUIRE(std::binary_search(
        original[0]->begin(), original[0]->end(), pro_tx_hash));
    BOOST_REQUIRE(cache_consistent());

    manager.FailNextPaymentEligibilityCacheIndexInsertForTesting();
    PQPaymentEligibleProTxHashesPtr failed{original[0]};
    constexpr uint32_t failed_epoch{PQ_PAYMENT_ELIGIBILITY_CACHE_SIZE};
    BOOST_CHECK_THROW(get_eligible(failed_epoch, failed), std::bad_alloc);
    BOOST_CHECK(!failed);
    BOOST_CHECK(cache_consistent());
    BOOST_CHECK_EQUAL(test::PQRegistryManagerTestAccess::Stats(manager)
                          .cached_payment_views,
                      original.size());
    for (uint32_t epoch{0}; epoch < original.size(); ++epoch) {
        PQPaymentEligibleProTxHashesPtr retained;
        BOOST_REQUIRE(get_eligible(epoch, retained));
        BOOST_CHECK(retained == original[epoch]);
    }

    PQPaymentEligibleProTxHashesPtr retried;
    BOOST_REQUIRE(get_eligible(failed_epoch, retried));
    BOOST_REQUIRE(retried);
    BOOST_CHECK(cache_consistent());
    PQPaymentEligibleProTxHashesPtr repeated;
    BOOST_REQUIRE(get_eligible(failed_epoch, repeated));
    BOOST_CHECK(repeated == retried);

    for (uint32_t epoch{failed_epoch + 1};
         epoch <= failed_epoch + PQ_PAYMENT_ELIGIBILITY_CACHE_SIZE; ++epoch) {
        PQPaymentEligibleProTxHashesPtr inserted;
        BOOST_REQUIRE(get_eligible(epoch, inserted));
        BOOST_CHECK(cache_consistent());
        BOOST_CHECK_EQUAL(test::PQRegistryManagerTestAccess::Stats(manager)
                              .cached_payment_views,
                          PQ_PAYMENT_ELIGIBILITY_CACHE_SIZE);
    }
    PQPaymentEligibleProTxHashesPtr rebuilt;
    BOOST_REQUIRE(get_eligible(failed_epoch, rebuilt));
    BOOST_REQUIRE(rebuilt);
    BOOST_CHECK(rebuilt != retried);
    BOOST_CHECK(*rebuilt == *retried);
    BOOST_CHECK(cache_consistent());
    BOOST_REQUIRE(get_eligible(failed_epoch, repeated));
    BOOST_CHECK(repeated == rebuilt);
}

BOOST_AUTO_TEST_CASE(removal_drops_operator_state)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(21)};
    const uint256 pro_tx_hash{NonNullHash(22)};
    auto key{DeterministicKey(19)};
    CKey owner_key;
    owner_key.MakeNewKey(/*fCompressed=*/true);
    const CKeyID owner_key_id{owner_key.GetPubKey().GetID()};
    const auto commitment{CommitmentAt(
        config, genesis, pro_tx_hash, 1295, 1, 21)};
    PQRegistryManager manager(MemoryDB(4), genesis, config);
    PQRegistryError error;
    const auto registration{Block(
        NonNullHash(23), 40,
        {OrdinaryTransaction(40),
         GlobalRegistration(genesis, pro_tx_hash, key, owner_key,
                            commitment, 41)})};
    BOOST_REQUIRE(manager.ProcessBlock(
        registration, 1295, Member(genesis, pro_tx_hash, owner_key_id), {},
        false, error));
    const auto removed{Block(registration.GetHash(), 42,
                             {OrdinaryTransaction(42)})};
    const std::vector<uint256> net_removed{pro_tx_hash};
    auto removal_callbacks{Member(
        genesis, pro_tx_hash, owner_key_id,
        /*exists_after=*/false)};
    std::size_t after_calls{0};
    const auto exists_after{removal_callbacks.dmn_exists_after};
    removal_callbacks.dmn_exists_after = [&](const uint256& hash) {
        ++after_calls;
        return exists_after(hash);
    };
    BOOST_REQUIRE(manager.ProcessBlock(
        removed, 1296, removal_callbacks, net_removed, false, error));
    BOOST_CHECK_EQUAL(after_calls, 0U);

    PQRegistryReadView registered_view;
    PQRegistryReadView removed_view;
    BOOST_REQUIRE(manager.GetReadView(
        registration.GetHash(), registration.hashPrevBlock, 1295,
        registered_view, error));
    BOOST_REQUIRE(manager.GetReadView(
        removed.GetHash(), registration.GetHash(), 1296, removed_view,
        error));
    BOOST_CHECK(!registered_view.SharesStateWith(removed_view));

    PQRegistryDiskSnapshot delta;
    BOOST_REQUIRE(SnapshotDB(manager).ReadCache(
        removed.GetHash(), delta));
    BOOST_CHECK_EQUAL(delta.is_checkpoint, 0U);
    BOOST_REQUIRE_EQUAL(delta.removed_operators.size(), 1U);
    BOOST_CHECK(delta.removed_operators.front() == pro_tx_hash);

    PQRegistrySnapshot snapshot;
    BOOST_REQUIRE(manager.GetSnapshot(
        removed.GetHash(), registration.GetHash(), 1296, snapshot, error));
    BOOST_CHECK(snapshot.operator_states.empty());
}

BOOST_AUTO_TEST_CASE(removal_merge_is_exact_check_only_is_pure_and_forks_reconstruct)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(401)};
    std::vector<uint256> hashes{
        NonNullHash(402), NonNullHash(403), NonNullHash(404),
        NonNullHash(405)};
    std::sort(hashes.begin(), hashes.end());
    const uint256& first{hashes[0]};
    const uint256& middle{hashes[1]};
    const uint256& absent{hashes[2]};
    const uint256& last{hashes[3]};
    const std::vector<uint256> registered_hashes{first, middle, last};

    auto first_key{DeterministicKey(121)};
    auto middle_key{DeterministicKey(122)};
    auto last_key{DeterministicKey(123)};
    CKey owner_key;
    owner_key.MakeNewKey(/*fCompressed=*/true);
    const CKeyID owner_key_id{owner_key.GetPubKey().GetID()};
    const auto registration{Block(
        NonNullHash(406), 407,
        {OrdinaryTransaction(407),
         GlobalRegistration(
             genesis, first, first_key, owner_key,
             CommitmentAt(config, genesis, first, 1295, 1, 401), 408),
         GlobalRegistration(
             genesis, middle, middle_key, owner_key,
             CommitmentAt(config, genesis, middle, 1295, 1, 402), 409),
         GlobalRegistration(
             genesis, last, last_key, owner_key,
             CommitmentAt(config, genesis, last, 1295, 1, 403), 410)})};
    PQRegistryManager manager(MemoryDB(401), genesis, config);
    PQRegistryError error;
    BOOST_REQUIRE(manager.ProcessBlock(
        registration, 1295,
        Members(genesis, registered_hashes, registered_hashes,
                owner_key_id),
        {}, /*fJustCheck=*/false, error));

    PQRegistrySnapshot parent;
    BOOST_REQUIRE(manager.GetSnapshot(
        registration.GetHash(), registration.hashPrevBlock, 1295, parent,
        error));
    BOOST_REQUIRE_EQUAL(parent.operator_states.size(), 3U);
    BOOST_CHECK(parent.FindOperator(absent) == nullptr);

    const std::vector<uint256> net_removed{first, absent, last};
    auto replacement_key{DeterministicKey(124)};
    const auto* first_state{parent.FindOperator(first)};
    BOOST_REQUIRE(first_state != nullptr);
    const auto conflicting_removal{Block(
        registration.GetHash(), 413,
        {OrdinaryTransaction(413),
         GlobalRotation(
             genesis, first, first_state->global_key, first_key,
             replacement_key,
             CommitmentAt(config, genesis, first, 1296, 2, 404), 414)})};
    const std::vector<uint256> conflicting_net_removed{first};
    BOOST_CHECK(!manager.ProcessBlock(
        conflicting_removal, 1296,
        Members(genesis, registered_hashes, {middle, last}, owner_key_id),
        conflicting_net_removed, /*fJustCheck=*/true, error));
    BOOST_CHECK(error.result == PQRegistryResult::DMN_REMOVED_IN_BLOCK);
    BOOST_CHECK_EQUAL(error.transaction_index, 1U);
    BOOST_CHECK(error.pro_tx_hash == first);

    const auto removed{Block(
        registration.GetHash(), 411, {OrdinaryTransaction(411)})};
    const auto removal_callbacks{Members(
        genesis, registered_hashes, {middle}, owner_key_id)};
    BOOST_REQUIRE(manager.ProcessBlock(
        removed, 1296, removal_callbacks, net_removed,
        /*fJustCheck=*/true, error));
    PQRegistrySnapshot missing;
    BOOST_CHECK(!manager.GetSnapshot(
        removed.GetHash(), registration.GetHash(), 1296, missing, error));
    BOOST_CHECK(error.result == PQRegistryResult::SNAPSHOT_NOT_FOUND);

    BOOST_REQUIRE(manager.ProcessBlock(
        removed, 1296, removal_callbacks, net_removed,
        /*fJustCheck=*/false, error));
    PQRegistrySnapshot removed_snapshot;
    BOOST_REQUIRE(manager.GetSnapshot(
        removed.GetHash(), registration.GetHash(), 1296, removed_snapshot,
        error));
    BOOST_REQUIRE_EQUAL(removed_snapshot.operator_states.size(), 1U);
    BOOST_CHECK(removed_snapshot.operator_states.front().pro_tx_hash ==
                middle);

    PQRegistryDiskSnapshot removed_delta;
    BOOST_REQUIRE(SnapshotDB(manager).ReadCache(
        removed.GetHash(), removed_delta));
    const std::vector<uint256> expected_disk_removals{first, last};
    BOOST_CHECK(removed_delta.removed_operators == expected_disk_removals);

    const auto sibling{Block(
        registration.GetHash(), 412, {OrdinaryTransaction(412)})};
    BOOST_REQUIRE(manager.ProcessBlock(
        sibling, 1296,
        Members(genesis, registered_hashes, registered_hashes,
                owner_key_id),
        {}, /*fJustCheck=*/false, error));
    PQRegistrySnapshot sibling_snapshot;
    BOOST_REQUIRE(manager.GetSnapshot(
        sibling.GetHash(), registration.GetHash(), 1296, sibling_snapshot,
        error));
    BOOST_REQUIRE_EQUAL(sibling_snapshot.operator_states.size(), 3U);
    for (const auto& pro_tx_hash : registered_hashes) {
        BOOST_CHECK(sibling_snapshot.FindOperator(pro_tx_hash) != nullptr);
    }
    PQRegistryDiskSnapshot sibling_delta;
    BOOST_REQUIRE(SnapshotDB(manager).ReadCache(
        sibling.GetHash(), sibling_delta));
    BOOST_CHECK(sibling_delta.removed_operators.empty());

    std::vector<uint256> rootless_before{registered_hashes};
    rootless_before.push_back(absent);
    std::sort(rootless_before.begin(), rootless_before.end());
    const auto rootless_removal{Block(
        sibling.GetHash(), 415, {OrdinaryTransaction(415)})};
    const std::vector<uint256> rootless_delta{absent};
    BOOST_REQUIRE(manager.ProcessBlock(
        rootless_removal, 1297,
        Members(genesis, rootless_before, registered_hashes, owner_key_id),
        rootless_delta, /*fJustCheck=*/false, error));
    PQRegistryReadView sibling_view;
    PQRegistryReadView rootless_view;
    BOOST_REQUIRE(manager.GetReadView(
        sibling.GetHash(), registration.GetHash(), 1296, sibling_view,
        error));
    BOOST_REQUIRE(manager.GetReadView(
        rootless_removal.GetHash(), sibling.GetHash(), 1297, rootless_view,
        error));
    BOOST_CHECK(sibling_view.SharesStateWith(rootless_view));
    BOOST_CHECK(sibling_view.ConsensusStateRoot() ==
                rootless_view.ConsensusStateRoot());
    PQRegistryDiskSnapshot rootless_disk;
    BOOST_REQUIRE(SnapshotDB(manager).ReadCache(
        rootless_removal.GetHash(), rootless_disk));
    BOOST_CHECK_EQUAL(rootless_disk.is_checkpoint, 0U);
    BOOST_CHECK(rootless_disk.operator_states.empty());
    BOOST_CHECK(rootless_disk.removed_operators.empty());
    BOOST_CHECK(rootless_disk.previous_consensus_state_root ==
                sibling_view.ConsensusStateRoot());
    BOOST_CHECK(rootless_disk.consensus_state_root ==
                rootless_view.ConsensusStateRoot());

    BOOST_CHECK(!manager.PreflightUndoBlock(
        rootless_removal.GetHash(), removed.GetHash(), 1297, error));
    BOOST_CHECK(error.result == PQRegistryResult::UNDO_MISMATCH);
    BOOST_REQUIRE(manager.PreflightUndoBlock(
        rootless_removal.GetHash(), sibling.GetHash(), 1297, error));

    BOOST_REQUIRE(manager.PreflightUndoBlock(
        removed.GetHash(), registration.GetHash(), 1296, error));
}

BOOST_AUTO_TEST_CASE(malformed_removal_spans_are_rejected)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(421)};
    PQRegistryManager manager(MemoryDB(421), genesis, config);
    PQRegistryError error;
    const auto block{Block(
        NonNullHash(422), 423, {OrdinaryTransaction(423)})};
    const auto callbacks{Members(genesis, {}, {}, CKeyID{})};

    const std::vector<uint256> null_removal{uint256{}};
    BOOST_CHECK(!manager.ProcessBlock(
        block, config.preparation_height + 1, callbacks, null_removal,
        /*fJustCheck=*/true, error));
    BOOST_CHECK(error.result == PQRegistryResult::INTERNAL_ERROR);

    const uint256 duplicate{NonNullHash(424)};
    const std::vector<uint256> duplicate_removals{duplicate, duplicate};
    BOOST_CHECK(!manager.ProcessBlock(
        block, config.preparation_height + 1, callbacks,
        duplicate_removals, /*fJustCheck=*/true, error));
    BOOST_CHECK(error.result == PQRegistryResult::INTERNAL_ERROR);

    std::vector<uint256> descending{
        NonNullHash(425), NonNullHash(426)};
    std::sort(descending.rbegin(), descending.rend());
    BOOST_CHECK(!manager.ProcessBlock(
        block, config.preparation_height + 1, callbacks, descending,
        /*fJustCheck=*/true, error));
    BOOST_CHECK(error.result == PQRegistryResult::INTERNAL_ERROR);
}

BOOST_AUTO_TEST_CASE(revocation_requires_delayed_fresh_owner_recovery)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(111)};
    const uint256 pro_tx_hash{NonNullHash(112)};
    auto key{DeterministicKey(69)};
    auto recovery_key{DeterministicKey(117)};
    CKey owner_key;
    owner_key.MakeNewKey(/*fCompressed=*/true);
    const CKeyID owner_key_id{owner_key.GetPubKey().GetID()};
    const auto first_tree{CommitmentAt(
        config, genesis, pro_tx_hash, 1295, 1, 111)};
    PQRegistryManager manager(MemoryDB(5), genesis, config);
    PQRegistryError error;
    const auto registration{Block(
        NonNullHash(113), 110,
        {OrdinaryTransaction(110),
         GlobalRegistration(genesis, pro_tx_hash, key, owner_key,
                            first_tree, 111)})};
    BOOST_REQUIRE(manager.ProcessBlock(
        registration, 1295, Member(genesis, pro_tx_hash, owner_key_id), {},
        false, error));
    PQRegistrySnapshot registered;
    BOOST_REQUIRE(manager.GetSnapshot(
        registration.GetHash(), registration.hashPrevBlock, 1295,
        registered, error));
    const GlobalKeyRecord current{OnlyOperator(registered).global_key};
    const auto revoke{Block(
        registration.GetHash(), 112,
        {OrdinaryTransaction(112),
         ProviderRevocation(genesis, pro_tx_hash, current, key, 113)})};
    BOOST_REQUIRE(manager.ProcessBlock(
        revoke, 1296, Member(genesis, pro_tx_hash, owner_key_id), {}, false,
        error));

    PQRegistrySnapshot historical;
    PQRegistrySnapshot revoked;
    BOOST_REQUIRE(manager.GetSnapshot(
        registration.GetHash(), registration.hashPrevBlock, 1295,
        historical, error));
    BOOST_REQUIRE(manager.GetSnapshot(
        revoke.GetHash(), registration.GetHash(), 1296, revoked, error));
    BOOST_CHECK(OnlyOperator(historical).HasActiveGlobalKey());
    BOOST_CHECK(!OnlyOperator(revoked).HasActiveGlobalKey());
    BOOST_CHECK(OnlyOperator(revoked).frozen_child_roots.empty());

    PQRegistryReadView historical_view;
    PQRegistryReadView revoked_view;
    BOOST_REQUIRE(manager.GetReadView(
        registration.GetHash(), registration.hashPrevBlock, 1295,
        historical_view, error));
    BOOST_REQUIRE(manager.GetReadView(
        revoke.GetHash(), registration.GetHash(), 1296, revoked_view,
        error));
    const auto active_owner{historical_view.FindActiveOperatorByGlobalKey(
        OnlyOperator(historical).global_key.public_key)};
    BOOST_REQUIRE(active_owner);
    BOOST_CHECK(*active_owner == pro_tx_hash);
    BOOST_CHECK(!revoked_view.FindActiveOperatorByGlobalKey(
        OnlyOperator(revoked).global_key.public_key));

    const auto recovery_tree{CommitmentAt(
        config, genesis, pro_tx_hash, 1297, 2, 112)};
    const auto recovery{Block(
        revoke.GetHash(), 114,
        {OrdinaryTransaction(114),
         GlobalRecovery(genesis, pro_tx_hash,
                        OnlyOperator(revoked).global_key, recovery_key,
                        owner_key, recovery_tree, 115)})};
    BOOST_CHECK(!manager.ProcessBlock(
        recovery, 1297, Member(genesis, pro_tx_hash, owner_key_id), {}, true,
        error));
    BOOST_CHECK(error.result ==
                PQRegistryResult::OPERATOR_STATE_TRANSITION_FAILED);
    BOOST_CHECK(error.state_result ==
                OperatorKeyStateResult::GLOBAL_RECOVERY_NOT_ALLOWED);
}

BOOST_AUTO_TEST_CASE(restart_reconstructs_frozen_root)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(71)};
    const uint256 pro_tx_hash{NonNullHash(72)};
    auto key{DeterministicKey(37)};
    CKey owner_key;
    owner_key.MakeNewKey(/*fCompressed=*/true);
    const CKeyID owner_key_id{owner_key.GetPubKey().GetID()};
    const auto commitment{CommitmentAt(
        config, genesis, pro_tx_hash, 1295, 1, 71)};
    auto db{MemoryDB(6)};
    db.path = m_path_root / "pq_registry_root_restart";
    db.memory_only = false;
    uint256 registration_hash;
    uint256 cutoff_hash;
    uint256 steady_hash;
    uint256 checkpoint_grandparent_hash;
    uint256 checkpoint_previous_hash;
    uint256 checkpoint_hash;

    {
        PQRegistryManager manager(db, genesis, config);
        PQRegistryError error;
        const auto registration{Block(
            NonNullHash(73), 70,
            {OrdinaryTransaction(70),
             GlobalRegistration(genesis, pro_tx_hash, key, owner_key,
                                commitment, 71)})};
        BOOST_REQUIRE(manager.ProcessBlock(
            registration, 1295,
            Member(genesis, pro_tx_hash, owner_key_id), {}, false, error));
        registration_hash = registration.GetHash();
        const auto cutoff{Block(registration_hash, 72,
                                {OrdinaryTransaction(72)})};
        BOOST_REQUIRE(manager.ProcessBlock(
            cutoff, 1296, Member(genesis, pro_tx_hash, owner_key_id), {}, false,
            error));
        cutoff_hash = cutoff.GetHash();
        const auto steady{Block(cutoff_hash, 74,
                                {OrdinaryTransaction(74)})};
        BOOST_REQUIRE(manager.ProcessBlock(
            steady, 1297, Member(genesis, pro_tx_hash, owner_key_id), {}, false,
            error));
        BOOST_REQUIRE(manager.ProcessBlock(
            steady, 1297, Member(genesis, pro_tx_hash, owner_key_id), {}, false,
            error));
        steady_hash = steady.GetHash();
        BOOST_REQUIRE(manager.Flush(/*fSync=*/true));
    }

    db.wipe_data = false;
    {
        PQRegistryManager restarted(db, genesis, config);
        PQRegistryError error;
        PQRegistrySnapshot snapshot;
        BOOST_REQUIRE(restarted.GetSnapshot(
            steady_hash, cutoff_hash, 1297, snapshot, error));
        const auto frozen{OnlyOperator(snapshot).ResolveChildRoot(0)};
        BOOST_REQUIRE(frozen.record);
        BOOST_CHECK(frozen.status ==
                    ChildRootResolutionStatus::FROZEN_PRESENT);
        BOOST_CHECK(frozen.record->commitment == commitment);
        BOOST_CHECK(snapshot.RecomputeConsensusStateRoot(genesis) ==
                    snapshot.consensus_state_root);

        uint256 cursor{steady_hash};
        uint32_t block_id{75};
        CBlock checkpoint;
        for (int32_t height{1298};
             height <= config.preparation_height +
                           PQ_REGISTRY_CHECKPOINT_INTERVAL;
             ++height) {
            auto next{Block(cursor, block_id,
                            {OrdinaryTransaction(block_id)})};
            ++block_id;
            BOOST_REQUIRE(restarted.ProcessBlock(
                next, height,
                Member(genesis, pro_tx_hash, owner_key_id), {}, false,
                error));
            cursor = next.GetHash();
            if (height == config.preparation_height +
                              PQ_REGISTRY_CHECKPOINT_INTERVAL - 1) {
                checkpoint_grandparent_hash = next.hashPrevBlock;
                checkpoint_previous_hash = cursor;
            } else if (height == config.preparation_height +
                                     PQ_REGISTRY_CHECKPOINT_INTERVAL) {
                checkpoint = std::move(next);
                checkpoint_hash = cursor;
            }
        }

        const auto before_checkpoint_schedule{
            DeriveOperatorKeyScheduleView(
                config.schedule,
                config.preparation_height +
                    PQ_REGISTRY_CHECKPOINT_INTERVAL - 1,
                config.registration_cutoff_blocks,
                config.future_horizon_epochs)};
        const auto checkpoint_schedule{DeriveOperatorKeyScheduleView(
            config.schedule,
            config.preparation_height + PQ_REGISTRY_CHECKPOINT_INTERVAL,
            config.registration_cutoff_blocks,
            config.future_horizon_epochs)};
        BOOST_REQUIRE(before_checkpoint_schedule);
        BOOST_REQUIRE(checkpoint_schedule);
        BOOST_REQUIRE(OperatorKeyScheduleState::FromView(
                          *before_checkpoint_schedule) ==
                      OperatorKeyScheduleState::FromView(
                          *checkpoint_schedule));

        PQRegistryReadView before_checkpoint_view;
        PQRegistryReadView checkpoint_view;
        BOOST_REQUIRE(restarted.GetReadView(
            checkpoint_previous_hash, checkpoint_grandparent_hash,
            config.preparation_height +
                PQ_REGISTRY_CHECKPOINT_INTERVAL - 1,
            before_checkpoint_view, error));
        BOOST_REQUIRE(restarted.GetReadView(
            checkpoint_hash, checkpoint_previous_hash,
            config.preparation_height + PQ_REGISTRY_CHECKPOINT_INTERVAL,
            checkpoint_view, error));
        BOOST_CHECK(before_checkpoint_view.SharesStateWith(checkpoint_view));

        PQRegistryDiskSnapshot checkpoint_disk;
        BOOST_REQUIRE(SnapshotDB(restarted).ReadCache(
            checkpoint_hash, checkpoint_disk));
        BOOST_CHECK_EQUAL(checkpoint_disk.is_checkpoint, 1U);
        BOOST_CHECK(checkpoint_disk.operator_states.empty());
        BOOST_REQUIRE_EQUAL(
            checkpoint_disk.checkpoint_operator_states.size(), 1U);

        BOOST_REQUIRE(restarted.ProcessBlock(
            checkpoint,
            config.preparation_height + PQ_REGISTRY_CHECKPOINT_INTERVAL,
            Member(genesis, pro_tx_hash, owner_key_id), {}, false, error));
        BOOST_REQUIRE(restarted.Flush(/*fSync=*/true));
    }

    PQRegistryManager checkpoint_restarted(db, genesis, config);
    PQRegistryError error;
    BOOST_REQUIRE(checkpoint_restarted.PreflightUndoBlock(
        checkpoint_hash, checkpoint_previous_hash,
        config.preparation_height + PQ_REGISTRY_CHECKPOINT_INTERVAL,
        error));
    PQRegistrySnapshot checkpoint_snapshot;
    BOOST_REQUIRE(checkpoint_restarted.GetSnapshot(
        checkpoint_hash, checkpoint_previous_hash,
        config.preparation_height + PQ_REGISTRY_CHECKPOINT_INTERVAL,
        checkpoint_snapshot, error));
    BOOST_CHECK(checkpoint_snapshot.RecomputeConsensusStateRoot(genesis) ==
                checkpoint_snapshot.consensus_state_root);
}

BOOST_AUTO_TEST_CASE(cold_reconstruction_reuses_long_no_op_suffix)
{
    auto config{Config()};
    config.schedule.epoch_origin = 10'080;
    BOOST_REQUIRE(config.IsValid());
    const uint256 genesis{NonNullHash(691)};
    const uint256 journal_parent{NonNullHash(692)};
    auto db{MemoryDB(691)};
    db.path = m_path_root / "pq_registry_cold_no_op_suffix";
    db.memory_only = false;

    constexpr std::size_t record_count{96};
    std::vector<uint256> hashes;
    hashes.reserve(record_count);
    {
        PQRegistryManager writer(db, genesis, config);
        PQRegistryError error;
        const auto callbacks{Members(genesis, {}, {}, CKeyID{})};
        uint256 cursor{journal_parent};
        for (std::size_t offset{0}; offset < record_count; ++offset) {
            const uint32_t id{89'000 + static_cast<uint32_t>(offset)};
            const auto block{Block(
                cursor, id, {OrdinaryTransaction(id)})};
            BOOST_REQUIRE(writer.ProcessBlock(
                block,
                config.preparation_height + static_cast<int32_t>(offset),
                callbacks, {}, /*fJustCheck=*/false, error));
            hashes.push_back(block.GetHash());
            cursor = block.GetHash();
        }
        BOOST_REQUIRE(writer.Flush(/*fSync=*/true));
    }

    db.wipe_data = false;
    PQRegistryManager reader(db, genesis, config);
    test::PQRegistryManagerTestAccess::ResetReconstructionStats(reader);
    PQRegistryError error;
    PQRegistryReadView tip;
    BOOST_REQUIRE(reader.GetReadView(
        hashes.back(), hashes[hashes.size() - 2],
        config.preparation_height + static_cast<int32_t>(record_count) - 1,
        tip, error));
    const auto stats{test::PQRegistryManagerTestAccess::Stats(reader)};
    BOOST_CHECK_EQUAL(stats.authenticated_records, record_count);
    BOOST_CHECK_EQUAL(stats.reused_records, record_count - 1);
    BOOST_CHECK_EQUAL(stats.state_hashes, 1U);
    BOOST_CHECK_EQUAL(stats.cached_views,
                      PQ_REGISTRY_SNAPSHOT_CACHE_SIZE);

    PQRegistryReadView parent;
    BOOST_REQUIRE(reader.GetReadView(
        hashes[hashes.size() - 2], hashes[hashes.size() - 3],
        config.preparation_height + static_cast<int32_t>(record_count) - 2,
        parent, error));
    BOOST_CHECK(tip.SharesStateWith(parent));
    BOOST_CHECK_EQUAL(
        test::PQRegistryManagerTestAccess::Stats(reader)
            .authenticated_records,
        record_count);
}

BOOST_AUTO_TEST_CASE(cold_reconstruction_has_exact_two_interval_bound)
{
    auto config{Config()};
    config.schedule.epoch_origin = 10'080;
    BOOST_REQUIRE(config.IsValid());
    const uint256 genesis{NonNullHash(696)};
    const uint256 journal_parent{NonNullHash(697)};
    auto db{MemoryDB(696)};
    db.path = m_path_root / "pq_registry_two_interval_bound";
    db.memory_only = false;

    constexpr std::size_t record_count{
        2U * static_cast<std::size_t>(PQ_REGISTRY_CHECKPOINT_INTERVAL)};
    const int32_t target_height{
        config.preparation_height + static_cast<int32_t>(record_count) - 1};
    uint256 target_hash;
    uint256 target_parent;
    PQRegistrySnapshot expected;
    {
        PQRegistryManager writer(db, genesis, config);
        PQRegistryError error;
        const auto callbacks{Members(genesis, {}, {}, CKeyID{})};
        uint256 cursor{journal_parent};
        for (std::size_t offset{0}; offset < record_count; ++offset) {
            const uint32_t id{89'500 + static_cast<uint32_t>(offset)};
            const auto block{Block(
                cursor, id, {OrdinaryTransaction(id)})};
            BOOST_REQUIRE(writer.ProcessBlock(
                block,
                config.preparation_height +
                    static_cast<int32_t>(offset),
                callbacks, {}, /*fJustCheck=*/false, error));
            target_parent = cursor;
            cursor = block.GetHash();
        }
        target_hash = cursor;
        BOOST_REQUIRE(writer.GetSnapshot(
            target_hash, target_parent, target_height, expected, error));
        BOOST_REQUIRE(writer.Flush(/*fSync=*/true));
    }

    db.wipe_data = false;
    PQRegistryManager reader(db, genesis, config);
    test::PQRegistryManagerTestAccess::ResetReconstructionStats(reader);
    PQRegistryError error;
    PQRegistrySnapshot reconstructed;
    BOOST_REQUIRE(reader.GetSnapshot(
        target_hash, target_parent, target_height, reconstructed, error));
    BOOST_CHECK(reconstructed == expected);
    BOOST_CHECK_EQUAL(
        test::PQRegistryManagerTestAccess::Stats(reader)
            .authenticated_records,
        record_count);
}

BOOST_AUTO_TEST_CASE(gc_floor_long_restart_uses_bounded_checkpoint_base)
{
    const auto config{FastConfig()};
    BOOST_REQUIRE(config.IsValid());
    const uint256 genesis{NonNullHash(69'800)};
    const uint256 configuration_id{NonNullHash(69'801)};
    const uint256 journal_parent{NonNullHash(69'802)};
    constexpr int32_t target_suffix{17};
    const int32_t floor_height{
        config.preparation_height + PQ_REGISTRY_CHECKPOINT_INTERVAL};
    const int32_t target_height{
        floor_height + 2 * PQ_REGISTRY_CHECKPOINT_INTERVAL +
        target_suffix};

    auto db{MemoryDB(69'800)};
    db.path = m_path_root / "pq_registry_gc_floor_long_restart";
    db.memory_only = false;

    std::vector<CBlock> blocks;
    std::vector<evo::AuxiliaryHistoryGCBlockIdentity> identities;
    blocks.reserve(static_cast<std::size_t>(
        target_height - config.preparation_height + 1));
    identities.reserve(blocks.capacity());
    uint256 cursor{journal_parent};
    uint32_t block_id{99'000};
    for (int32_t height{config.preparation_height};
         height <= target_height; ++height) {
        blocks.push_back(Block(
            cursor, block_id, {OrdinaryTransaction(block_id)}));
        cursor = blocks.back().GetHash();
        identities.push_back({height, cursor});
        ++block_id;
    }
    const auto identity = [&](int32_t height)
        -> const evo::AuxiliaryHistoryGCBlockIdentity& {
        BOOST_REQUIRE_GE(height, config.preparation_height);
        BOOST_REQUIRE_LE(height, target_height);
        return identities[static_cast<std::size_t>(
            height - config.preparation_height)];
    };

    PQRegistryGCAuthenticationContext context;
    context.rooted_segment.assign(
        identities.begin(),
        identities.begin() +
            (floor_height - config.preparation_height + 1));
    BOOST_REQUIRE(context.IsStructurallyValid());

    evo::PQRegistryGCClosure closure;
    PQRegistrySnapshot expected;
    {
        PQRegistryManager writer(db, genesis, config, configuration_id);
        PQRegistryError error;
        const auto callbacks{Members(genesis, {}, {}, CKeyID{})};
        for (std::size_t index{0}; index < blocks.size(); ++index) {
            BOOST_REQUIRE(writer.ProcessBlock(
                blocks[index], identities[index].height, callbacks, {},
                /*fJustCheck=*/false, error));
        }
        BOOST_REQUIRE(writer.BuildGCFloorClosure(
            /*generation=*/1, std::nullopt, context, nullptr, closure,
            error));
        BOOST_REQUIRE(writer.GetSnapshot(
            identity(target_height).block_hash,
            identity(target_height - 1).block_hash, target_height,
            expected, error));
        BOOST_REQUIRE(writer.Flush(/*fSync=*/true));
    }

    db.wipe_data = false;
    PQRegistryManager reader(db, genesis, config, configuration_id);
    PQRegistryError error;
    BOOST_REQUIRE(reader.InstallGCFloor(
        FloorComponent(closure),
        FloorAuthorization(target_height + 100, 69'803), error,
        context));
    test::PQRegistryManagerTestAccess::ResetReconstructionStats(reader);

    PQRegistrySnapshot reconstructed;
    BOOST_REQUIRE(reader.GetSnapshot(
        identity(target_height).block_hash,
        identity(target_height - 1).block_hash, target_height,
        reconstructed, error));
    BOOST_CHECK(reconstructed == expected);
    const auto stats{test::PQRegistryManagerTestAccess::Stats(reader)};
    BOOST_CHECK_EQUAL(
        stats.authenticated_records,
        static_cast<uint64_t>(PQ_REGISTRY_CHECKPOINT_INTERVAL +
                              target_suffix + 1));
    BOOST_CHECK_LE(
        stats.authenticated_records,
        2U * static_cast<uint64_t>(PQ_REGISTRY_CHECKPOINT_INTERVAL));

    PQRegistrySnapshot rejected;
    BOOST_CHECK(!reader.GetSnapshot(
        NonNullHash(69'804), identity(floor_height - 1).block_hash,
        floor_height, rejected, error));
    BOOST_CHECK(error.result == PQRegistryResult::FLOOR_CONFLICT);

    PQRegistryDiskSnapshot target_record;
    BOOST_REQUIRE(test::PQRegistryManagerTestAccess::ReadExactDiskSnapshot(
        reader, identity(target_height).block_hash, target_record));
    const auto original_target_record{target_record};
    target_record.previous_consensus_state_root = NonNullHash(69'805);
    BOOST_REQUIRE(test::PQRegistryManagerTestAccess::RewriteExactDiskSnapshot(
        reader, identity(target_height).block_hash, target_record));
    BOOST_CHECK(!reader.GetSnapshot(
        identity(target_height).block_hash,
        identity(target_height - 1).block_hash, target_height, rejected,
        error));
    BOOST_CHECK(error.result == PQRegistryResult::SNAPSHOT_CORRUPT);
    BOOST_REQUIRE(test::PQRegistryManagerTestAccess::RewriteExactDiskSnapshot(
        reader, identity(target_height).block_hash,
        original_target_record));
}

BOOST_AUTO_TEST_CASE(cold_sequential_undo_reuses_authenticated_replay_tail)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(701)};
    const uint256 pro_tx_hash{NonNullHash(702)};
    const uint256 journal_parent{NonNullHash(703)};
    auto key{DeterministicKey(91)};
    CKey owner_key;
    owner_key.MakeNewKey(/*fCompressed=*/true);
    const CKeyID owner_key_id{owner_key.GetPubKey().GetID()};
    const auto commitment{CommitmentAt(
        config, genesis, pro_tx_hash,
        config.preparation_height, 1, 701)};
    auto db{MemoryDB(701)};
    db.path = m_path_root / "pq_registry_cold_sequential_undo";
    db.memory_only = false;

    constexpr std::size_t record_count{
        static_cast<std::size_t>(PQ_REGISTRY_CHECKPOINT_INTERVAL)};
    std::vector<uint256> hashes;
    std::vector<uint256> roots;
    hashes.reserve(record_count);
    roots.reserve(record_count);
    {
        PQRegistryManager writer(db, genesis, config);
        PQRegistryError error;
        uint256 cursor{journal_parent};
        for (std::size_t offset{0}; offset < record_count; ++offset) {
            const int32_t height{
                config.preparation_height + static_cast<int32_t>(offset)};
            const uint32_t id{90'000 + static_cast<uint32_t>(offset)};
            std::vector<CTransactionRef> transactions{
                OrdinaryTransaction(id)};
            if (offset == 0) {
                transactions.push_back(GlobalRegistration(
                    genesis, pro_tx_hash, key, owner_key, commitment,
                    id + 1'000));
            }
            const auto block{Block(cursor, id, std::move(transactions))};
            uint256 root;
            BOOST_REQUIRE(writer.ProcessBlock(
                block, height,
                Member(genesis, pro_tx_hash, owner_key_id), {},
                /*fJustCheck=*/false, error, &root));
            BOOST_REQUIRE(!root.IsNull());
            hashes.push_back(block.GetHash());
            roots.push_back(root);
            cursor = block.GetHash();
        }
        BOOST_REQUIRE(writer.Flush(/*fSync=*/true));
    }

    db.wipe_data = false;
    PQRegistryManager reader(db, genesis, config);
    test::PQRegistryManagerTestAccess::ResetReconstructionStats(reader);
    PQRegistryError error;
    for (std::size_t remaining{record_count}; remaining > 0; --remaining) {
        const std::size_t index{remaining - 1};
        const uint256& parent{
            index == 0 ? journal_parent : hashes[index - 1]};
        BOOST_REQUIRE(reader.PreflightUndoBlock(
            hashes[index], parent,
            config.preparation_height + static_cast<int32_t>(index), error));
        if (index == record_count - 1) {
            const auto first_stats{
                test::PQRegistryManagerTestAccess::Stats(reader)};
            BOOST_CHECK_EQUAL(first_stats.authenticated_records,
                              record_count);
            BOOST_CHECK_EQUAL(first_stats.cached_views,
                              PQ_REGISTRY_SNAPSHOT_CACHE_SIZE);
        }
    }

    uint64_t expected_authentications{0};
    for (std::size_t remaining{record_count}; remaining > 0;) {
        expected_authentications += remaining;
        if (remaining <= PQ_REGISTRY_SNAPSHOT_CACHE_SIZE) break;
        remaining -= PQ_REGISTRY_SNAPSHOT_CACHE_SIZE;
    }
    BOOST_CHECK_EQUAL(expected_authentications, 800U);
    const auto stats{test::PQRegistryManagerTestAccess::Stats(reader)};
    BOOST_CHECK_EQUAL(stats.authenticated_records,
                      expected_authentications);
    BOOST_CHECK_LE(stats.cached_views, PQ_REGISTRY_SNAPSHOT_CACHE_SIZE);

    PQRegistryReadView preparation;
    PQRegistryReadView cutoff;
    PQRegistryReadView steady;
    BOOST_REQUIRE(reader.GetReadView(
        hashes[0], journal_parent, config.preparation_height,
        preparation, error));
    BOOST_REQUIRE(reader.GetReadView(
        hashes[1], hashes[0], config.preparation_height + 1,
        cutoff, error));
    BOOST_REQUIRE(reader.GetReadView(
        hashes[2], hashes[1], config.preparation_height + 2,
        steady, error));
    BOOST_CHECK(preparation.ConsensusStateRoot() == roots[0]);
    BOOST_CHECK(cutoff.ConsensusStateRoot() == roots[1]);
    BOOST_CHECK(steady.ConsensusStateRoot() == roots[2]);
    BOOST_CHECK(!preparation.SharesStateWith(cutoff));
    BOOST_CHECK(cutoff.SharesStateWith(steady));
    BOOST_CHECK_EQUAL(preparation.OperatorCount(), 1U);
    BOOST_CHECK_EQUAL(cutoff.OperatorCount(), 1U);
    BOOST_CHECK_EQUAL(steady.OperatorCount(), 1U);
    BOOST_CHECK_EQUAL(
        test::PQRegistryManagerTestAccess::Stats(reader)
            .authenticated_records,
        expected_authentications);
}

BOOST_AUTO_TEST_CASE(corrupt_reconstruction_does_not_publish_replay_prefix)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(711)};
    const uint256 journal_parent{NonNullHash(712)};
    auto db{MemoryDB(711)};
    db.path = m_path_root / "pq_registry_corrupt_replay_prefix";
    db.memory_only = false;
    constexpr std::size_t record_count{8};
    std::vector<uint256> hashes;
    hashes.reserve(record_count);
    {
        PQRegistryManager writer(db, genesis, config);
        PQRegistryError error;
        const auto callbacks{Members(genesis, {}, {}, CKeyID{})};
        uint256 cursor{journal_parent};
        for (std::size_t offset{0}; offset < record_count; ++offset) {
            const uint32_t id{91'000 + static_cast<uint32_t>(offset)};
            const auto block{Block(
                cursor, id, {OrdinaryTransaction(id)})};
            BOOST_REQUIRE(writer.ProcessBlock(
                block,
                config.preparation_height + static_cast<int32_t>(offset),
                callbacks, {}, /*fJustCheck=*/false, error));
            hashes.push_back(block.GetHash());
            cursor = block.GetHash();
        }
        PQRegistryDiskSnapshot corrupt;
        BOOST_REQUIRE(SnapshotDB(writer).ReadCache(
            hashes.back(), corrupt));
        corrupt.consensus_state_root.begin()[0] ^= 1;
        BOOST_REQUIRE(writer.WriteExactSnapshotForTesting(
            hashes.back(), corrupt));
        BOOST_REQUIRE(writer.Flush(/*fSync=*/true));
    }

    db.wipe_data = false;
    PQRegistryManager reader(db, genesis, config);
    BOOST_CHECK_EQUAL(
        test::PQRegistryManagerTestAccess::Stats(reader).cached_views, 0U);
    PQRegistryError error;
    PQRegistrySnapshot rejected;
    BOOST_CHECK(!reader.GetSnapshot(
        hashes.back(), hashes[hashes.size() - 2],
        config.preparation_height + static_cast<int32_t>(record_count) - 1,
        rejected, error));
    BOOST_CHECK(error.result == PQRegistryResult::SNAPSHOT_CORRUPT);
    const auto stats{test::PQRegistryManagerTestAccess::Stats(reader)};
    BOOST_CHECK_EQUAL(stats.authenticated_records, record_count - 1);
    BOOST_CHECK_EQUAL(stats.cached_views, 0U);
}

BOOST_AUTO_TEST_CASE(reconstruction_rejects_broken_root_link)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(101)};
    const uint256 pro_tx_hash{NonNullHash(102)};
    auto key{DeterministicKey(61)};
    CKey owner_key;
    owner_key.MakeNewKey(/*fCompressed=*/true);
    const CKeyID owner_key_id{owner_key.GetPubKey().GetID()};
    PQRegistryManager manager(MemoryDB(7), genesis, config);
    PQRegistryError error;
    const auto registration{Block(
        NonNullHash(103), 100,
        {OrdinaryTransaction(100),
         GlobalRegistration(genesis, pro_tx_hash, key, owner_key,
                            CommitmentAt(
                                config, genesis, pro_tx_hash,
                                1295, 1, 101), 101)})};
    BOOST_REQUIRE(manager.ProcessBlock(
        registration, 1295, Member(genesis, pro_tx_hash, owner_key_id), {},
        false, error));
    const auto child{Block(registration.GetHash(), 102,
                           {OrdinaryTransaction(102)})};
    BOOST_REQUIRE(manager.ProcessBlock(
        child, 1296, Member(genesis, pro_tx_hash, owner_key_id), {}, false,
        error));

    PQRegistryDiskSnapshot corrupt;
    BOOST_REQUIRE(SnapshotDB(manager).ReadCache(
        child.GetHash(), corrupt));
    corrupt.previous_consensus_state_root = NonNullHash(104);
    BOOST_REQUIRE(manager.WriteExactSnapshotForTesting(
        child.GetHash(), corrupt));
    test::PQRegistryManagerTestAccess::DropCachedSnapshot(
        manager, child.GetHash());

    PQRegistrySnapshot rejected;
    BOOST_CHECK(!manager.GetSnapshot(
        child.GetHash(), registration.GetHash(), 1296, rejected, error));
    BOOST_CHECK(error.result == PQRegistryResult::SNAPSHOT_CORRUPT);
}

BOOST_AUTO_TEST_CASE(rejects_early_noncanonical_mismatched_and_duplicate_updates)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(31)};
    const uint256 pro_tx_hash{NonNullHash(32)};
    auto key{DeterministicKey(29)};
    CKey owner_key;
    owner_key.MakeNewKey(/*fCompressed=*/true);
    const CKeyID owner_key_id{owner_key.GetPubKey().GetID()};
    const auto commitment{CommitmentAt(
        config, genesis, pro_tx_hash, 1295, 1, 31)};
    PQRegistryManager manager(MemoryDB(8), genesis, config);
    PQRegistryError error;

    const auto early{Block(
        NonNullHash(33), 50,
        {OrdinaryTransaction(50),
         GlobalRegistration(genesis, pro_tx_hash, key, owner_key,
                            commitment, 51)})};
    BOOST_CHECK(!manager.ProcessBlock(
        early, 1294, Member(genesis, pro_tx_hash, owner_key_id), {}, false,
        error));
    BOOST_CHECK(error.result ==
                PQRegistryResult::PQ_TX_BEFORE_PREPARATION);

    CMutableTransaction noncanonical{
        *GlobalRegistration(genesis, pro_tx_hash, key, owner_key,
                            commitment, 52)};
    const int payload_output{GetSyscoinDataOutput(noncanonical)};
    BOOST_REQUIRE(payload_output >= 0);
    noncanonical.vout[payload_output].scriptPubKey << OP_TRUE;
    const auto noncanonical_block{Block(
        NonNullHash(34), 52,
        {OrdinaryTransaction(52),
         MakeTransactionRef(std::move(noncanonical))})};
    BOOST_CHECK(!manager.ProcessBlock(
        noncanonical_block, 1295,
        Member(genesis, pro_tx_hash, owner_key_id), {}, false, error));
    BOOST_CHECK(error.result ==
                PQRegistryResult::INVALID_GLOBAL_KEY_PAYLOAD);

    CMutableTransaction changed{
        *GlobalRegistration(genesis, pro_tx_hash, key, owner_key,
                            commitment, 53)};
    changed.vin[0].prevout = COutPoint{NonNullHash(99), 99};
    const auto mismatch{Block(
        NonNullHash(35), 53,
        {OrdinaryTransaction(53), MakeTransactionRef(std::move(changed))})};
    BOOST_CHECK(!manager.ProcessBlock(
        mismatch, 1295, Member(genesis, pro_tx_hash, owner_key_id), {}, false,
        error));
    BOOST_CHECK(error.result ==
                PQRegistryResult::TRANSACTION_INPUTS_HASH_MISMATCH);

    const auto denied{Block(
        NonNullHash(36), 54,
        {OrdinaryTransaction(54),
         GlobalRegistration(genesis, pro_tx_hash, key, owner_key,
                            commitment, 55)})};
    BOOST_CHECK(!manager.ProcessBlock(
        denied, 1295,
        Member(genesis, pro_tx_hash, owner_key_id, true,
               /*owner_authorized=*/false), {},
        false, error));
    BOOST_CHECK(error.result ==
                PQRegistryResult::OWNER_AUTHORIZATION_FAILED);

    const auto duplicate{Block(
        NonNullHash(37), 56,
        {OrdinaryTransaction(56),
         GlobalRegistration(genesis, pro_tx_hash, key, owner_key,
                            commitment, 57),
         GlobalRegistration(genesis, pro_tx_hash, key, owner_key,
                            commitment, 58)})};
    BOOST_CHECK(!manager.ProcessBlock(
        duplicate, 1295, Member(genesis, pro_tx_hash, owner_key_id), {}, false,
        error));
    BOOST_CHECK(error.result ==
                PQRegistryResult::DUPLICATE_OPERATOR_UPDATE);
    BOOST_CHECK_EQUAL(error.transaction_index, 2U);
    BOOST_CHECK(error.pro_tx_hash == pro_tx_hash);
}

BOOST_AUTO_TEST_CASE(global_keys_are_unique_and_tree_ids_are_derived)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(81)};
    const uint256 first{NonNullHash(82)};
    const uint256 second{NonNullHash(83)};
    auto key{DeterministicKey(47)};
    auto other_key{DeterministicKey(48)};
    CKey owner_key;
    owner_key.MakeNewKey(/*fCompressed=*/true);
    const CKeyID owner_key_id{owner_key.GetPubKey().GetID()};
    const auto first_tree{CommitmentAt(
        config, genesis, first, 1295, 1, 81)};
    const auto second_tree{CommitmentAt(
        config, genesis, second, 1295, 1, 82)};
    const auto callbacks{Members(genesis, {first, second}, {first, second},
                                 owner_key_id)};

    PQRegistryManager duplicate_key_manager(MemoryDB(9), genesis, config);
    PQRegistryError error;
    const auto duplicate_key_block{Block(
        NonNullHash(84), 80,
        {OrdinaryTransaction(80),
         GlobalRegistration(genesis, first, key, owner_key, first_tree, 81),
         GlobalRegistration(genesis, second, key, owner_key, second_tree,
                            82)})};
    BOOST_CHECK(!duplicate_key_manager.ProcessBlock(
        duplicate_key_block, 1295, callbacks, {}, false, error));
    BOOST_CHECK(error.result == PQRegistryResult::DUPLICATE_GLOBAL_KEY);
    BOOST_CHECK_EQUAL(error.transaction_index, 2U);
    BOOST_CHECK(error.pro_tx_hash == second);

    PQRegistryManager wrong_tree_manager(MemoryDB(10), genesis, config);
    auto reused_tree{first_tree};
    reused_tree.root = NonNullHash(99'999);
    const auto wrong_tree_block{Block(
        NonNullHash(85), 83,
        {OrdinaryTransaction(83),
         GlobalRegistration(genesis, first, key, owner_key, first_tree, 84),
         GlobalRegistration(genesis, second, other_key, owner_key,
                            reused_tree, 85)})};
    BOOST_CHECK(!wrong_tree_manager.ProcessBlock(
        wrong_tree_block, 1295, callbacks, {}, false, error));
    BOOST_CHECK(error.result ==
                PQRegistryResult::OPERATOR_STATE_TRANSITION_FAILED);
    BOOST_CHECK(error.state_result ==
                OperatorKeyStateResult::INVALID_CHILD_ROOT_COMMITMENT);
    BOOST_CHECK_EQUAL(error.transaction_index, 2U);
    BOOST_CHECK(error.pro_tx_hash == second);
}

BOOST_AUTO_TEST_CASE(batch_overlay_global_key_handoffs_are_ordered)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(501)};
    std::vector<uint256> operators{
        NonNullHash(502), NonNullHash(503), NonNullHash(504)};
    std::sort(operators.begin(), operators.end());
    const uint256& first{operators[0]};
    const uint256& second{operators[1]};
    const uint256& third{operators[2]};

    auto first_key{DeterministicKey(131)};
    auto second_key{DeterministicKey(132)};
    auto third_key{DeterministicKey(133)};
    auto replacement_key{DeterministicKey(134)};
    CKey owner_key;
    owner_key.MakeNewKey(/*fCompressed=*/true);
    const CKeyID owner_key_id{owner_key.GetPubKey().GetID()};
    const auto first_tree{CommitmentAt(
        config, genesis, first, 1295, 1, 501)};
    const auto second_tree{CommitmentAt(
        config, genesis, second, 1295, 1, 502)};
    const auto third_tree{CommitmentAt(
        config, genesis, third, 1295, 1, 503)};
    const auto registration{Block(
        NonNullHash(505), 506,
        {OrdinaryTransaction(506),
         GlobalRegistration(
             genesis, first, first_key, owner_key, first_tree, 507),
         GlobalRegistration(
             genesis, second, second_key, owner_key, second_tree, 508),
         GlobalRegistration(
             genesis, third, third_key, owner_key, third_tree, 509)})};
    const auto callbacks{Members(
        genesis, operators, operators, owner_key_id)};
    PQRegistryManager manager(MemoryDB(501), genesis, config);
    PQRegistryError error;
    BOOST_REQUIRE(manager.ProcessBlock(
        registration, 1295, callbacks, {}, /*fJustCheck=*/false, error));

    PQRegistrySnapshot parent;
    BOOST_REQUIRE(manager.GetSnapshot(
        registration.GetHash(), registration.hashPrevBlock, 1295, parent,
        error));
    const GlobalKeyRecord first_current{
        RequiredOperator(parent, first).global_key};
    const GlobalKeyRecord second_current{
        RequiredOperator(parent, second).global_key};
    const GlobalKeyRecord third_current{
        RequiredOperator(parent, third).global_key};

    const auto first_next_tree{CommitmentAt(
        config, genesis, first, 1296, 2, 504)};
    const auto second_next_tree{CommitmentAt(
        config, genesis, second, 1296, 2, 505)};
    const auto first_to_replacement{GlobalRotation(
        genesis, first, first_current, first_key, replacement_key,
        first_next_tree, 510)};
    const auto second_to_first{GlobalRotation(
        genesis, second, second_current, second_key, first_key,
        second_next_tree, 511)};

    const auto forward{Block(
        registration.GetHash(), 512,
        {OrdinaryTransaction(512), first_to_replacement,
         second_to_first})};
    BOOST_REQUIRE(manager.ProcessBlock(
        forward, 1296, callbacks, {}, /*fJustCheck=*/false, error));
    PQRegistrySnapshot forward_snapshot;
    BOOST_REQUIRE(manager.GetSnapshot(
        forward.GetHash(), registration.GetHash(), 1296, forward_snapshot,
        error));
    GlobalPublicKey replacement_public_key;
    BOOST_REQUIRE(replacement_key.GetPublicKey(replacement_public_key));
    GlobalPublicKey first_public_key;
    BOOST_REQUIRE(first_key.GetPublicKey(first_public_key));
    GlobalPublicKey second_public_key;
    BOOST_REQUIRE(second_key.GetPublicKey(second_public_key));
    GlobalPublicKey third_public_key;
    BOOST_REQUIRE(third_key.GetPublicKey(third_public_key));
    BOOST_CHECK(RequiredOperator(forward_snapshot, first)
                    .global_key.public_key == replacement_public_key);
    BOOST_CHECK(RequiredOperator(forward_snapshot, second)
                    .global_key.public_key == first_public_key);
    PQRegistryReadView forward_view;
    BOOST_REQUIRE(manager.GetReadView(
        forward.GetHash(), registration.GetHash(), 1296, forward_view,
        error));
    const auto replacement_owner{
        forward_view.FindRetainedGlobalKeyOwner(replacement_public_key)};
    const auto handed_off_owner{
        forward_view.FindRetainedGlobalKeyOwner(first_public_key)};
    const auto released_second{
        forward_view.FindRetainedGlobalKeyOwner(second_public_key)};
    const auto unchanged_third{
        forward_view.FindRetainedGlobalKeyOwner(third_public_key)};
    BOOST_REQUIRE(replacement_owner);
    BOOST_REQUIRE(handed_off_owner);
    BOOST_REQUIRE(unchanged_third);
    BOOST_CHECK(*replacement_owner == first);
    BOOST_CHECK(*handed_off_owner == second);
    BOOST_CHECK(!released_second);
    BOOST_CHECK(*unchanged_third == third);

    const auto reverse{Block(
        registration.GetHash(), 513,
        {OrdinaryTransaction(513), second_to_first,
         first_to_replacement})};
    BOOST_CHECK(!manager.ProcessBlock(
        reverse, 1296, callbacks, {}, /*fJustCheck=*/false, error));
    BOOST_CHECK(error.result == PQRegistryResult::DUPLICATE_GLOBAL_KEY);
    BOOST_CHECK_EQUAL(error.transaction_index, 1U);
    BOOST_CHECK(error.pro_tx_hash == second);
    BOOST_CHECK(!SnapshotDB(manager).ExistsCache(reverse.GetHash()));

    const auto first_to_second{GlobalRotation(
        genesis, first, first_current, first_key, second_key,
        CommitmentAt(config, genesis, first, 1296, 2, 506), 514)};
    const auto swap{Block(
        registration.GetHash(), 515,
        {OrdinaryTransaction(515), first_to_second, second_to_first})};
    BOOST_CHECK(!manager.ProcessBlock(
        swap, 1296, callbacks, {}, /*fJustCheck=*/false, error));
    BOOST_CHECK(error.result == PQRegistryResult::DUPLICATE_GLOBAL_KEY);
    BOOST_CHECK_EQUAL(error.transaction_index, 1U);
    BOOST_CHECK(error.pro_tx_hash == first);
    BOOST_CHECK(!SnapshotDB(manager).ExistsCache(swap.GetHash()));

    const auto third_to_first{GlobalRotation(
        genesis, third, third_current, third_key, first_key,
        CommitmentAt(config, genesis, third, 1296, 2, 507), 516)};
    const auto third_claimant{Block(
        registration.GetHash(), 517,
        {OrdinaryTransaction(517), first_to_replacement,
         second_to_first, third_to_first})};
    BOOST_CHECK(!manager.ProcessBlock(
        third_claimant, 1296, callbacks, {}, /*fJustCheck=*/false, error));
    BOOST_CHECK(error.result == PQRegistryResult::DUPLICATE_GLOBAL_KEY);
    BOOST_CHECK_EQUAL(error.transaction_index, 3U);
    BOOST_CHECK(error.pro_tx_hash == third);
    BOOST_CHECK(
        !SnapshotDB(manager).ExistsCache(third_claimant.GetHash()));
}

BOOST_AUTO_TEST_CASE(removal_releases_global_key_next_block)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(521)};
    std::vector<uint256> operators{NonNullHash(522), NonNullHash(523)};
    std::sort(operators.begin(), operators.end());
    const uint256& removed_operator{operators[0]};
    const uint256& surviving_operator{operators[1]};
    auto removed_key{DeterministicKey(141)};
    auto surviving_key{DeterministicKey(142)};
    auto unused_key{DeterministicKey(143)};
    CKey owner_key;
    owner_key.MakeNewKey(/*fCompressed=*/true);
    const CKeyID owner_key_id{owner_key.GetPubKey().GetID()};
    const auto removed_tree{CommitmentAt(
        config, genesis, removed_operator, 1295, 1, 521)};
    const auto surviving_tree{CommitmentAt(
        config, genesis, surviving_operator, 1295, 1, 522)};
    const auto registration{Block(
        NonNullHash(524), 525,
        {OrdinaryTransaction(525),
         GlobalRegistration(genesis, removed_operator, removed_key,
                            owner_key, removed_tree, 526),
         GlobalRegistration(genesis, surviving_operator, surviving_key,
                            owner_key, surviving_tree, 527)})};
    PQRegistryManager manager(MemoryDB(521), genesis, config);
    PQRegistryError error;
    BOOST_REQUIRE(manager.ProcessBlock(
        registration, 1295,
        Members(genesis, operators, operators, owner_key_id), {},
        /*fJustCheck=*/false, error));

    PQRegistrySnapshot parent;
    BOOST_REQUIRE(manager.GetSnapshot(
        registration.GetHash(), registration.hashPrevBlock, 1295, parent,
        error));
    const GlobalKeyRecord surviving_current{
        RequiredOperator(parent, surviving_operator).global_key};
    GlobalPublicKey removed_public_key;
    BOOST_REQUIRE(removed_key.GetPublicKey(removed_public_key));
    GlobalPublicKey surviving_public_key;
    BOOST_REQUIRE(surviving_key.GetPublicKey(surviving_public_key));
    const auto same_block_claim{GlobalRotation(
        genesis, surviving_operator, surviving_current, surviving_key,
        removed_key,
        CommitmentAt(
            config, genesis, surviving_operator, 1296, 2, 523), 528)};
    const auto claim_while_removing{Block(
        registration.GetHash(), 529,
        {OrdinaryTransaction(529), same_block_claim})};
    const std::vector<uint256> net_removed{removed_operator};
    const auto removal_callbacks{Members(
        genesis, operators, {surviving_operator}, owner_key_id)};
    BOOST_CHECK(!manager.ProcessBlock(
        claim_while_removing, 1296, removal_callbacks, net_removed,
        /*fJustCheck=*/false, error));
    BOOST_CHECK(error.result == PQRegistryResult::DUPLICATE_GLOBAL_KEY);
    BOOST_CHECK_EQUAL(error.transaction_index, 1U);
    BOOST_CHECK(error.pro_tx_hash == surviving_operator);
    BOOST_CHECK(!SnapshotDB(manager).ExistsCache(
        claim_while_removing.GetHash()));

    const auto removal{Block(
        registration.GetHash(), 530, {OrdinaryTransaction(530)})};
    BOOST_REQUIRE(manager.ProcessBlock(
        removal, 1296, removal_callbacks, net_removed,
        /*fJustCheck=*/false, error));
    PQRegistrySnapshot after_removal;
    BOOST_REQUIRE(manager.GetSnapshot(
        removal.GetHash(), registration.GetHash(), 1296, after_removal,
        error));
    BOOST_CHECK(after_removal.FindOperator(removed_operator) == nullptr);
    PQRegistryReadView removal_view;
    BOOST_REQUIRE(manager.GetReadView(
        removal.GetHash(), registration.GetHash(), 1296, removal_view,
        error));
    BOOST_CHECK(!removal_view.FindRetainedGlobalKeyOwner(
        removed_public_key));
    const auto surviving_owner{
        removal_view.FindRetainedGlobalKeyOwner(surviving_public_key)};
    BOOST_REQUIRE(surviving_owner);
    BOOST_CHECK(*surviving_owner == surviving_operator);

    const GlobalKeyRecord surviving_after_removal{
        RequiredOperator(after_removal, surviving_operator).global_key};
    const auto claimed_tree{CommitmentAt(
        config, genesis, surviving_operator, 1297, 2, 524)};
    const auto next_block_claim{GlobalRotation(
        genesis, surviving_operator, surviving_after_removal,
        surviving_key, removed_key, claimed_tree, 531)};
    const auto claimed{Block(
        removal.GetHash(), 532,
        {OrdinaryTransaction(532), next_block_claim})};
    const auto surviving_callbacks{Member(
        genesis, surviving_operator, owner_key_id)};
    BOOST_REQUIRE(manager.ProcessBlock(
        claimed, 1297, surviving_callbacks, {}, /*fJustCheck=*/false,
        error));
    PQRegistrySnapshot claimed_snapshot;
    BOOST_REQUIRE(manager.GetSnapshot(
        claimed.GetHash(), removal.GetHash(), 1297, claimed_snapshot,
        error));
    BOOST_CHECK(RequiredOperator(claimed_snapshot, surviving_operator)
                    .global_key.public_key == removed_public_key);
    PQRegistryReadView claimed_view;
    BOOST_REQUIRE(manager.GetReadView(
        claimed.GetHash(), removal.GetHash(), 1297, claimed_view, error));
    const auto claimed_owner{
        claimed_view.FindRetainedGlobalKeyOwner(removed_public_key)};
    BOOST_REQUIRE(claimed_owner);
    BOOST_CHECK(*claimed_owner == surviving_operator);
    BOOST_CHECK(!claimed_view.FindRetainedGlobalKeyOwner(
        surviving_public_key));

    auto reused_tree{CommitmentAt(
        config, genesis, surviving_operator, 1297, 2, 525)};
    reused_tree.tree_id = removed_tree.tree_id;
    BOOST_REQUIRE(reused_tree.IsStructurallyValid());
    const auto mismatched_tree_claim{GlobalRotation(
        genesis, surviving_operator, surviving_after_removal,
        surviving_key, unused_key, reused_tree, 533)};
    const auto mismatched_tree_sibling{Block(
        removal.GetHash(), 534,
        {OrdinaryTransaction(534), mismatched_tree_claim})};
    BOOST_CHECK(!manager.ProcessBlock(
        mismatched_tree_sibling, 1297, surviving_callbacks, {},
        /*fJustCheck=*/false, error));
    BOOST_CHECK(error.result ==
                PQRegistryResult::OPERATOR_STATE_TRANSITION_FAILED);
    BOOST_CHECK(error.state_result ==
                OperatorKeyStateResult::INVALID_CHILD_ROOT_COMMITMENT);
    BOOST_CHECK_EQUAL(error.transaction_index, 1U);
    BOOST_CHECK(error.pro_tx_hash == surviving_operator);
    BOOST_CHECK(!SnapshotDB(manager).ExistsCache(
        mismatched_tree_sibling.GetHash()));
}

BOOST_AUTO_TEST_CASE(mixed_batch_merge_is_canonical_across_permutations)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(541)};
    std::vector<uint256> operators{
        NonNullHash(542), NonNullHash(543), NonNullHash(544),
        NonNullHash(545)};
    std::sort(operators.begin(), operators.end());
    const uint256& first{operators[0]};
    const uint256& removed{operators[1]};
    const uint256& added{operators[2]};
    const uint256& last{operators[3]};
    const std::vector<uint256> parent_operators{first, removed, last};
    const std::vector<uint256> resulting_operators{first, added, last};

    auto first_key{DeterministicKey(151)};
    auto removed_key{DeterministicKey(152)};
    auto added_key{DeterministicKey(153)};
    auto last_key{DeterministicKey(154)};
    auto first_replacement{DeterministicKey(155)};
    auto last_replacement{DeterministicKey(156)};
    CKey owner_key;
    owner_key.MakeNewKey(/*fCompressed=*/true);
    const CKeyID owner_key_id{owner_key.GetPubKey().GetID()};
    const auto first_tree{CommitmentAt(
        config, genesis, first, 1295, 1, 541)};
    const auto removed_tree{CommitmentAt(
        config, genesis, removed, 1295, 1, 542)};
    const auto last_tree{CommitmentAt(
        config, genesis, last, 1295, 1, 543)};
    const auto registration{Block(
        NonNullHash(546), 547,
        {OrdinaryTransaction(547),
         GlobalRegistration(
             genesis, first, first_key, owner_key, first_tree, 548),
         GlobalRegistration(genesis, removed, removed_key, owner_key,
                            removed_tree, 549),
         GlobalRegistration(
             genesis, last, last_key, owner_key, last_tree, 550)})};
    PQRegistryManager manager(MemoryDB(541), genesis, config);
    PQRegistryError error;
    BOOST_REQUIRE(manager.ProcessBlock(
        registration, 1295,
        Members(genesis, parent_operators, parent_operators, owner_key_id),
        {}, /*fJustCheck=*/false, error));

    PQRegistrySnapshot parent;
    BOOST_REQUIRE(manager.GetSnapshot(
        registration.GetHash(), registration.hashPrevBlock, 1295, parent,
        error));
    const GlobalKeyRecord first_current{
        RequiredOperator(parent, first).global_key};
    const GlobalKeyRecord last_current{
        RequiredOperator(parent, last).global_key};
    const auto first_next_tree{CommitmentAt(
        config, genesis, first, 1296, 2, 544)};
    const auto added_tree{CommitmentAt(
        config, genesis, added, 1296, 1, 545)};
    const auto last_next_tree{CommitmentAt(
        config, genesis, last, 1296, 2, 546)};
    const auto update_first{GlobalRotation(
        genesis, first, first_current, first_key, first_replacement,
        first_next_tree, 551)};
    const auto add_middle{GlobalRegistration(
        genesis, added, added_key, owner_key, added_tree, 552)};
    const auto update_last{GlobalRotation(
        genesis, last, last_current, last_key, last_replacement,
        last_next_tree, 553)};
    const auto callbacks{Members(
        genesis, operators, resulting_operators, owner_key_id)};
    const std::vector<uint256> net_removed{removed};
    const auto descending{Block(
        registration.GetHash(), 554,
        {OrdinaryTransaction(554), update_last, add_middle,
         update_first})};
    const auto ascending{Block(
        registration.GetHash(), 555,
        {OrdinaryTransaction(555), update_first, add_middle,
         update_last})};

    PQRegistryPreparedBlock descending_prepared;
    PQRegistryPreparedBlock ascending_prepared;
    BOOST_REQUIRE(manager.PrepareBlock(
        descending, 1296, callbacks, net_removed, descending_prepared,
        error));
    BOOST_REQUIRE(manager.PrepareBlock(
        ascending, 1296, callbacks, net_removed, ascending_prepared,
        error));
    BOOST_CHECK(descending_prepared.ConsensusStateRoot() ==
                ascending_prepared.ConsensusStateRoot());
    const uint256 prepared_root{
        descending_prepared.ConsensusStateRoot()};
    BOOST_REQUIRE(manager.CommitPreparedBlock(ascending_prepared, error));
    BOOST_CHECK(!ascending_prepared.IsValid());
    BOOST_CHECK(descending_prepared.IsValid());
    BOOST_CHECK(descending_prepared.ConsensusStateRoot() == prepared_root);
    BOOST_CHECK(!SnapshotDB(manager).ExistsCache(
        descending.GetHash()));
    BOOST_REQUIRE(manager.CommitPreparedBlock(descending_prepared, error));
    BOOST_CHECK(!descending_prepared.IsValid());

    PQRegistrySnapshot descending_snapshot;
    PQRegistrySnapshot ascending_snapshot;
    BOOST_REQUIRE(manager.GetSnapshot(
        descending.GetHash(), registration.GetHash(), 1296,
        descending_snapshot, error));
    BOOST_REQUIRE(manager.GetSnapshot(
        ascending.GetHash(), registration.GetHash(), 1296,
        ascending_snapshot, error));
    BOOST_CHECK(descending_snapshot.operator_states ==
                ascending_snapshot.operator_states);
    BOOST_CHECK(descending_snapshot.consensus_state_root ==
                ascending_snapshot.consensus_state_root);

    std::vector<uint256> actual_operators;
    for (const auto& state : descending_snapshot.operator_states) {
        actual_operators.push_back(state.pro_tx_hash);
    }
    BOOST_CHECK(actual_operators == resulting_operators);
    BOOST_CHECK(descending_snapshot.FindOperator(removed) == nullptr);
    auto expected_first{Candidate(
        first_replacement, first_current.key_version + 1,
        first_next_tree)};
    expected_first.activated_height = 1296;
    auto expected_added{Candidate(added_key, 1, added_tree)};
    expected_added.activated_height = 1296;
    auto expected_last{Candidate(
        last_replacement, last_current.key_version + 1,
        last_next_tree)};
    expected_last.activated_height = 1296;
    BOOST_CHECK(RequiredOperator(descending_snapshot, first).global_key ==
                expected_first);
    BOOST_CHECK(RequiredOperator(descending_snapshot, added).global_key ==
                expected_added);
    BOOST_CHECK(RequiredOperator(descending_snapshot, last).global_key ==
                expected_last);

    const auto check_disk_delta = [&](const CBlock& block) {
        PQRegistryDiskSnapshot disk;
        BOOST_REQUIRE(SnapshotDB(manager).ReadCache(
            block.GetHash(), disk));
        BOOST_CHECK_EQUAL(disk.is_checkpoint, 0U);
        BOOST_CHECK(disk.removed_operators ==
                    std::vector<uint256>{removed});
        std::vector<uint256> changed_operators;
        for (const auto& state : disk.operator_states) {
            changed_operators.push_back(state.pro_tx_hash);
        }
        BOOST_CHECK(changed_operators == resulting_operators);
        BOOST_CHECK(disk.previous_consensus_state_root ==
                    parent.consensus_state_root);
        BOOST_CHECK(disk.consensus_state_root ==
                    descending_snapshot.consensus_state_root);
    };
    check_disk_delta(descending);
    check_disk_delta(ascending);

    test::PQRegistryManagerTestAccess::DropCachedSnapshot(
        manager, descending.GetHash());
    PQRegistrySnapshot reconstructed_descending;
    BOOST_REQUIRE(manager.GetSnapshot(
        descending.GetHash(), registration.GetHash(), 1296,
        reconstructed_descending, error));
    BOOST_CHECK(reconstructed_descending == descending_snapshot);

    test::PQRegistryManagerTestAccess::DropCachedSnapshot(
        manager, ascending.GetHash());
    PQRegistrySnapshot reconstructed_ascending;
    BOOST_REQUIRE(manager.GetSnapshot(
        ascending.GetHash(), registration.GetHash(), 1296,
        reconstructed_ascending, error));
    BOOST_CHECK(reconstructed_ascending == ascending_snapshot);

    PQRegistryDiskSnapshot original_descending;
    PQRegistryDiskSnapshot original_ascending;
    BOOST_REQUIRE(SnapshotDB(manager).ReadCache(
        descending.GetHash(), original_descending));
    BOOST_REQUIRE(SnapshotDB(manager).ReadCache(
        ascending.GetHash(), original_ascending));

    auto overlapping{original_descending};
    overlapping.operator_states.push_back(
        RequiredOperator(parent, removed));
    std::sort(overlapping.operator_states.begin(),
              overlapping.operator_states.end(),
              [](const auto& left, const auto& right) {
                  return left.pro_tx_hash < right.pro_tx_hash;
              });
    BOOST_CHECK(!overlapping.IsStructurallyValid());

    auto duplicate{original_descending};
    duplicate.operator_states.push_back(duplicate.operator_states.front());
    std::sort(duplicate.operator_states.begin(),
              duplicate.operator_states.end(),
              [](const auto& left, const auto& right) {
                  return left.pro_tx_hash < right.pro_tx_hash;
              });
    BOOST_CHECK(!duplicate.IsStructurallyValid());

    auto missing_removal{original_descending};
    missing_removal.removed_operators = {NonNullHash(999'999)};
    auto missing_removal_result{descending_snapshot};
    missing_removal_result.operator_states.push_back(
        RequiredOperator(parent, removed));
    std::sort(missing_removal_result.operator_states.begin(),
              missing_removal_result.operator_states.end(),
              [](const auto& left, const auto& right) {
                  return left.pro_tx_hash < right.pro_tx_hash;
              });
    const auto missing_removal_root{
        missing_removal_result.RecomputeConsensusStateRoot(genesis)};
    BOOST_REQUIRE(missing_removal_root);
    missing_removal.consensus_state_root = *missing_removal_root;
    BOOST_REQUIRE(missing_removal.IsStructurallyValid());
    BOOST_REQUIRE(manager.WriteExactSnapshotForTesting(
        descending.GetHash(), missing_removal));
    test::PQRegistryManagerTestAccess::DropCachedSnapshot(
        manager, descending.GetHash());
    PQRegistrySnapshot rejected;
    BOOST_CHECK(!manager.GetSnapshot(
        descending.GetHash(), registration.GetHash(), 1296, rejected,
        error));
    BOOST_CHECK(error.result == PQRegistryResult::SNAPSHOT_CORRUPT);

    auto no_op_update{original_ascending};
    const auto first_update{std::lower_bound(
        no_op_update.operator_states.begin(),
        no_op_update.operator_states.end(), first,
        [](const OperatorKeyState& state, const uint256& pro_tx_hash) {
            return state.pro_tx_hash < pro_tx_hash;
        })};
    BOOST_REQUIRE(first_update != no_op_update.operator_states.end());
    BOOST_REQUIRE(first_update->pro_tx_hash == first);
    *first_update = RequiredOperator(parent, first);
    auto no_op_result{ascending_snapshot};
    const auto no_op_first{std::lower_bound(
        no_op_result.operator_states.begin(),
        no_op_result.operator_states.end(), first,
        [](const OperatorKeyState& state, const uint256& pro_tx_hash) {
            return state.pro_tx_hash < pro_tx_hash;
        })};
    BOOST_REQUIRE(no_op_first != no_op_result.operator_states.end());
    BOOST_REQUIRE(no_op_first->pro_tx_hash == first);
    *no_op_first = RequiredOperator(parent, first);
    const auto no_op_root{
        no_op_result.RecomputeConsensusStateRoot(genesis)};
    BOOST_REQUIRE(no_op_root);
    no_op_update.consensus_state_root = *no_op_root;
    BOOST_REQUIRE(no_op_update.IsStructurallyValid());
    BOOST_REQUIRE(manager.WriteExactSnapshotForTesting(
        ascending.GetHash(), no_op_update));
    test::PQRegistryManagerTestAccess::DropCachedSnapshot(
        manager, ascending.GetHash());
    BOOST_CHECK(!manager.GetSnapshot(
        ascending.GetHash(), registration.GetHash(), 1296, rejected,
        error));
    BOOST_CHECK(error.result == PQRegistryResult::SNAPSHOT_CORRUPT);
}

BOOST_AUTO_TEST_CASE(membership_reconciliation_is_checkpoint_only)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(551)};
    const uint256 first{NonNullHash(552)};
    const uint256 target{NonNullHash(553)};
    const uint256 removed{NonNullHash(554)};
    auto first_key{DeterministicKey(141)};
    auto target_key{DeterministicKey(142)};
    auto removed_key{DeterministicKey(143)};
    auto replacement_key{DeterministicKey(144)};
    CKey owner_key;
    owner_key.MakeNewKey(/*fCompressed=*/true);
    const CKeyID owner_key_id{owner_key.GetPubKey().GetID()};
    std::vector<uint256> all_operators{first, target, removed};
    std::sort(all_operators.begin(), all_operators.end());

    const auto registration{Block(
        NonNullHash(555), 551,
        {GlobalRegistration(
             genesis, first, first_key, owner_key,
             CommitmentAt(config, genesis, first,
                          config.preparation_height, 1, 551), 552),
         GlobalRegistration(
             genesis, target, target_key, owner_key,
             CommitmentAt(config, genesis, target,
                          config.preparation_height, 1, 552), 553),
         GlobalRegistration(
             genesis, removed, removed_key, owner_key,
             CommitmentAt(config, genesis, removed,
                          config.preparation_height, 1, 553),
             554)})};
    PQRegistryManager manager(MemoryDB(551), genesis, config);
    PQRegistryError error;
    BOOST_REQUIRE(manager.ProcessBlock(
        registration, config.preparation_height,
        Members(genesis, all_operators, all_operators, owner_key_id), {},
        /*fJustCheck=*/false, error));

    std::vector<uint256> before_members{all_operators};
    std::vector<uint256> after_members{all_operators};
    std::vector<uint256> before_calls;
    std::vector<uint256> after_calls;
    const auto contains = [](const std::vector<uint256>& members,
                             const uint256& hash) {
        return std::binary_search(members.begin(), members.end(), hash);
    };
    PQRegistryCallbacks callbacks{
        [&](const uint256& hash) {
            before_calls.push_back(hash);
            return contains(before_members, hash);
        },
        [&](const uint256& hash) {
            after_calls.push_back(hash);
            return contains(after_members, hash);
        },
        Members(genesis, {}, {}, owner_key_id).verify_owner_authorization};

    uint32_t block_id{555};
    int32_t height{config.preparation_height + 1};
    const uint32_t ordinary_id{block_id++};
    auto ordinary{Block(registration.GetHash(), ordinary_id,
                        {OrdinaryTransaction(ordinary_id)})};
    BOOST_REQUIRE(manager.ProcessBlock(
        ordinary, height++, callbacks, {}, /*fJustCheck=*/false, error));
    BOOST_CHECK(before_calls.empty());
    BOOST_CHECK(after_calls.empty());

    PQRegistrySnapshot parent;
    BOOST_REQUIRE(manager.GetSnapshot(
        ordinary.GetHash(), registration.GetHash(), height - 1, parent,
        error));
    const auto rotation{GlobalRotation(
        genesis, target, RequiredOperator(parent, target).global_key,
        target_key, replacement_key,
        CommitmentAt(config, genesis, target, height, 2, 554),
        block_id++)};
    auto rotated{Block(ordinary.GetHash(), block_id++, {rotation})};
    BOOST_REQUIRE(manager.ProcessBlock(
        rotated, height++, callbacks, {}, /*fJustCheck=*/false, error));
    BOOST_REQUIRE_EQUAL(before_calls.size(), 1U);
    BOOST_REQUIRE_EQUAL(after_calls.size(), 1U);
    BOOST_CHECK(before_calls.front() == target);
    BOOST_CHECK(after_calls.front() == target);

    before_calls.clear();
    after_calls.clear();
    before_members = all_operators;
    after_members = all_operators;
    const auto removed_member{std::lower_bound(
        after_members.begin(), after_members.end(), removed)};
    BOOST_REQUIRE(removed_member != after_members.end());
    BOOST_REQUIRE(*removed_member == removed);
    after_members.erase(removed_member);
    const std::vector<uint256> removals{removed};
    const uint32_t removal_id{block_id++};
    auto removal{Block(rotated.GetHash(), removal_id,
                       {OrdinaryTransaction(removal_id)})};
    BOOST_REQUIRE(manager.ProcessBlock(
        removal, height++, callbacks, removals,
        /*fJustCheck=*/false, error));
    BOOST_CHECK(before_calls.empty());
    BOOST_CHECK(after_calls.empty());

    before_members = after_members;
    uint256 cursor{removal.GetHash()};
    const int32_t checkpoint_height{
        config.preparation_height + PQ_REGISTRY_CHECKPOINT_INTERVAL};
    while (height < checkpoint_height) {
        const uint32_t next_id{block_id++};
        auto next{Block(cursor, next_id, {OrdinaryTransaction(next_id)})};
        BOOST_REQUIRE(manager.ProcessBlock(
            next, height++, callbacks, {}, /*fJustCheck=*/false, error));
        BOOST_CHECK(before_calls.empty());
        BOOST_CHECK(after_calls.empty());
        cursor = next.GetHash();
    }

    const uint32_t checkpoint_id{block_id++};
    auto checkpoint{Block(cursor, checkpoint_id,
                          {OrdinaryTransaction(checkpoint_id)})};
    const uint256 missing{before_members.front()};
    PQRegistryCallbacks mismatched{
        [&](const uint256& hash) {
            before_calls.push_back(hash);
            return hash != missing && contains(before_members, hash);
        },
        callbacks.dmn_exists_after,
        {}};
    BOOST_CHECK(!manager.ProcessBlock(
        checkpoint, checkpoint_height, mismatched, {},
        /*fJustCheck=*/true, error));
    BOOST_REQUIRE_EQUAL(before_calls.size(), 1U);
    BOOST_CHECK(before_calls.front() == missing);
    BOOST_CHECK(after_calls.empty());
    BOOST_CHECK(error.result == PQRegistryResult::PARENT_DMN_MISMATCH);
    BOOST_CHECK(error.pro_tx_hash == missing);
    BOOST_CHECK(!SnapshotDB(manager).ExistsCache(
        checkpoint.GetHash()));

    before_calls.clear();
    BOOST_REQUIRE(manager.ProcessBlock(
        checkpoint, checkpoint_height, callbacks, {},
        /*fJustCheck=*/false, error));
    BOOST_CHECK(before_calls == before_members);
    BOOST_CHECK(after_calls.empty());
}

BOOST_AUTO_TEST_CASE(checkpoint_retains_and_authenticates_exact_block_delta)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(651)};
    const uint256 updated{NonNullHash(652)};
    const uint256 removed{NonNullHash(653)};
    const uint256 added{NonNullHash(654)};
    auto updated_key{DeterministicKey(151)};
    auto removed_key{DeterministicKey(152)};
    auto replacement_key{DeterministicKey(153)};
    auto added_key{DeterministicKey(154)};
    CKey owner_key;
    owner_key.MakeNewKey(/*fCompressed=*/true);
    const CKeyID owner_key_id{owner_key.GetPubKey().GetID()};
    std::vector<uint256> all_members{updated, removed, added};
    std::sort(all_members.begin(), all_members.end());

    uint32_t block_id{70'000};
    const auto updated_initial{CommitmentAt(
        config, genesis, updated,
        config.preparation_height, 1, block_id++)};
    const auto removed_initial{CommitmentAt(
        config, genesis, removed,
        config.preparation_height, 1, block_id++)};
    const uint256 preparation_parent{NonNullHash(block_id++)};
    const uint32_t preparation_id{block_id++};
    const uint32_t updated_registration_id{block_id++};
    const uint32_t removed_registration_id{block_id++};
    const auto preparation{Block(
        preparation_parent, preparation_id,
        {GlobalRegistration(genesis, updated, updated_key, owner_key,
                            updated_initial, updated_registration_id),
         GlobalRegistration(genesis, removed, removed_key, owner_key,
                            removed_initial, removed_registration_id)})};
    PQRegistryManager manager(MemoryDB(651), genesis, config);
    PQRegistryError error;
    BOOST_REQUIRE(manager.ProcessBlock(
        preparation, config.preparation_height,
        Members(genesis, all_members, all_members, owner_key_id), {},
        /*fJustCheck=*/false, error));

    uint256 cursor{preparation.GetHash()};
    uint256 cursor_parent{preparation.hashPrevBlock};
    for (int32_t height{config.preparation_height + 1};
         height < config.preparation_height +
                      PQ_REGISTRY_CHECKPOINT_INTERVAL;
         ++height) {
        const auto ordinary{Block(
            cursor, block_id, {OrdinaryTransaction(block_id)})};
        ++block_id;
        BOOST_REQUIRE(manager.ProcessBlock(
            ordinary, height,
            Members(genesis, all_members, all_members, owner_key_id), {},
            /*fJustCheck=*/false, error));
        cursor_parent = cursor;
        cursor = ordinary.GetHash();
    }

    const int32_t checkpoint_height{
        config.preparation_height + PQ_REGISTRY_CHECKPOINT_INTERVAL};
    PQRegistrySnapshot parent;
    BOOST_REQUIRE(manager.GetSnapshot(
        cursor, cursor_parent, checkpoint_height - 1, parent, error));
    const auto updated_next{CommitmentAt(
        config, genesis, updated, checkpoint_height, 2, block_id++)};
    const auto added_initial{CommitmentAt(
        config, genesis, added, checkpoint_height, 1, block_id++)};
    const auto rotation{GlobalRotation(
        genesis, updated, RequiredOperator(parent, updated).global_key,
        updated_key, replacement_key, updated_next, block_id++)};
    const auto registration{GlobalRegistration(
        genesis, added, added_key, owner_key, added_initial, block_id++)};
    const auto checkpoint{Block(
        cursor, block_id++, {rotation, registration})};
    std::vector<uint256> resulting_members{updated, added};
    std::sort(resulting_members.begin(), resulting_members.end());
    const std::vector<uint256> removals{removed};
    BOOST_REQUIRE(manager.ProcessBlock(
        checkpoint, checkpoint_height,
        Members(genesis, all_members, resulting_members, owner_key_id),
        removals, /*fJustCheck=*/false, error));

    PQRegistrySnapshot expected;
    BOOST_REQUIRE(manager.GetSnapshot(
        checkpoint.GetHash(), cursor, checkpoint_height, expected, error));
    PQRegistryDiskSnapshot original;
    BOOST_REQUIRE(SnapshotDB(manager).ReadCache(
        checkpoint.GetHash(), original));
    BOOST_REQUIRE_EQUAL(original.is_checkpoint, 1U);
    BOOST_CHECK(original.removed_operators == removals);
    BOOST_REQUIRE_EQUAL(original.operator_states.size(), 2U);
    std::vector<uint256> delta_operators;
    for (const auto& state : original.operator_states) {
        delta_operators.push_back(state.pro_tx_hash);
    }
    BOOST_CHECK(delta_operators == resulting_members);
    BOOST_CHECK(original.checkpoint_operator_states ==
                expected.operator_states);

    test::PQRegistryManagerTestAccess::ResetReconstructionStats(manager);
    test::PQRegistryManagerTestAccess::DropCachedSnapshot(
        manager, checkpoint.GetHash());
    PQRegistrySnapshot reconstructed;
    BOOST_REQUIRE(manager.GetSnapshot(
        checkpoint.GetHash(), cursor, checkpoint_height, reconstructed,
        error));
    BOOST_CHECK(reconstructed == expected);
    BOOST_CHECK_LE(
        test::PQRegistryManagerTestAccess::Stats(manager)
            .authenticated_records,
        static_cast<uint64_t>(PQ_REGISTRY_CHECKPOINT_INTERVAL + 1));

    const auto reject_tamper = [&](PQRegistryDiskSnapshot tampered) {
        BOOST_REQUIRE(tampered.IsStructurallyValid());
        BOOST_REQUIRE(manager.WriteExactSnapshotForTesting(
            checkpoint.GetHash(), tampered));
        test::PQRegistryManagerTestAccess::DropCachedSnapshot(
            manager, checkpoint.GetHash());
        PQRegistrySnapshot rejected;
        BOOST_CHECK(!manager.GetSnapshot(
            checkpoint.GetHash(), cursor, checkpoint_height, rejected,
            error));
        BOOST_CHECK(error.result == PQRegistryResult::SNAPSHOT_CORRUPT);
        BOOST_REQUIRE(manager.WriteExactSnapshotForTesting(
            checkpoint.GetHash(), original));
    };

    auto missing_operator_delta{original};
    missing_operator_delta.operator_states.erase(
        missing_operator_delta.operator_states.begin());
    reject_tamper(std::move(missing_operator_delta));

    auto missing_removal_delta{original};
    missing_removal_delta.removed_operators.clear();
    reject_tamper(std::move(missing_removal_delta));

    auto wrong_tree_id{original};
    auto& changed_delta{wrong_tree_id.operator_states.front()};
    const auto changed_checkpoint{std::find_if(
        wrong_tree_id.checkpoint_operator_states.begin(),
        wrong_tree_id.checkpoint_operator_states.end(),
        [&](const OperatorKeyState& state) {
            return state.pro_tx_hash == changed_delta.pro_tx_hash;
        })};
    BOOST_REQUIRE(changed_checkpoint !=
                  wrong_tree_id.checkpoint_operator_states.end());
    const uint256 invalid_tree_id{NonNullHash(999'998)};
    BOOST_REQUIRE(invalid_tree_id !=
                  changed_delta.global_key.child_key_commitment.tree_id);
    // Keep the sparse and checkpoint copies mutually consistent so the
    // canonical state hash must reject the non-derived commitment identity.
    changed_delta.global_key.child_key_commitment.tree_id = invalid_tree_id;
    changed_checkpoint->global_key.child_key_commitment.tree_id =
        invalid_tree_id;
    reject_tamper(std::move(wrong_tree_id));

    test::PQRegistryManagerTestAccess::DropCachedSnapshot(
        manager, checkpoint.GetHash());
    BOOST_REQUIRE(manager.GetSnapshot(
        checkpoint.GetHash(), cursor, checkpoint_height, reconstructed,
        error));
    BOOST_CHECK(reconstructed == expected);
}

BOOST_AUTO_TEST_CASE(direct_validation_matches_single_transaction_block_checks)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(301)};
    const uint256 pro_tx_hash{NonNullHash(302)};
    const uint256 second_pro_tx_hash{NonNullHash(306)};
    auto key{DeterministicKey(121)};
    auto replacement_key{DeterministicKey(122)};
    auto duplicate_tree_key{DeterministicKey(123)};
    CKey owner_key;
    owner_key.MakeNewKey(/*fCompressed=*/true);
    const CKeyID owner_key_id{owner_key.GetPubKey().GetID()};
    const auto first_tree{CommitmentAt(
        config, genesis, pro_tx_hash, 1295, 1, 301)};
    PQRegistryManager manager(MemoryDB(301), genesis, config);
    PQRegistryError error;
    const auto registration{Block(
        NonNullHash(303), 301,
        {GlobalRegistration(genesis, pro_tx_hash, key, owner_key,
                            first_tree, 302)})};
    const auto callbacks{Members(
        genesis, {pro_tx_hash, second_pro_tx_hash},
        {pro_tx_hash, second_pro_tx_hash}, owner_key_id)};
    BOOST_REQUIRE(manager.ProcessBlock(registration, 1295, callbacks, {},
                                       /*fJustCheck=*/false, error));

    PQRegistrySnapshot parent;
    BOOST_REQUIRE(manager.GetSnapshot(
        registration.GetHash(), registration.hashPrevBlock, 1295, parent,
        error));
    const GlobalKeyRecord current{OnlyOperator(parent).global_key};
    const auto next_tree{CommitmentAt(
        config, genesis, pro_tx_hash, 1296, 2, 303)};
    const auto valid{GlobalRotation(
        genesis, pro_tx_hash, current, key, replacement_key, next_tree,
        303)};

    uint32_t block_id{304};
    const auto check_parity =
        [&](const CTransactionRef& candidate, bool expected_ok,
            PQRegistryResult expected_result) {
            PQRegistryError direct_error;
            const bool direct_ok{manager.ValidateTransaction(
                *candidate, registration.GetHash(), 1296, callbacks,
                /*check_sigs=*/true, direct_error)};
            PQRegistryError block_error;
            const auto candidate_block{Block(
                registration.GetHash(), block_id++, {candidate})};
            const bool block_ok{manager.ProcessBlock(
                candidate_block, 1296, callbacks, {},
                /*fJustCheck=*/true, block_error)};
            BOOST_CHECK_EQUAL(direct_ok, expected_ok);
            BOOST_CHECK_EQUAL(block_ok, expected_ok);
            BOOST_CHECK(direct_error.result == expected_result);
            BOOST_CHECK(direct_error == block_error);
        };

    check_parity(valid, /*expected_ok=*/true, PQRegistryResult::OK);
    CMutableTransaction reused_outgoing_key{*valid};
    GlobalKeyTxPayload rotation;
    BOOST_REQUIRE(GetTxPayload(*valid, rotation));
    rotation.owner_type = GlobalKeyOwner::P2MR;
    rotation.owner_key_version = 1;
    rotation.owner_leaf_version = shrincs_dev::OWNER_SUITE;
    rotation.shrincs_owner_opening.fill(0x65);
    rotation.next_owner_commitment = OwnerAuthorityCommitment(genesis, current.public_key);
    rotation.shrincs_owner_authorization.resize(shrincs_dev::STATELESS_SIGNATURE_BYTES, 255);
    SetTxPayload(reused_outgoing_key, rotation);
    check_parity(MakeTransactionRef(reused_outgoing_key), /*expected_ok=*/false, PQRegistryResult::INVALID_GLOBAL_KEY_PAYLOAD);
    check_parity(CorruptAuthorization(valid), /*expected_ok=*/false,
                 PQRegistryResult::OPERATOR_STATE_TRANSITION_FAILED);

    CMutableTransaction changed_inputs{*valid};
    changed_inputs.vin[0].prevout = COutPoint{NonNullHash(304), 304};
    check_parity(MakeTransactionRef(std::move(changed_inputs)),
                 /*expected_ok=*/false,
                 PQRegistryResult::TRANSACTION_INPUTS_HASH_MISMATCH);

    CMutableTransaction noncanonical{*valid};
    const int payload_output{GetSyscoinDataOutput(noncanonical)};
    BOOST_REQUIRE(payload_output >= 0);
    noncanonical.vout[payload_output].scriptPubKey << OP_TRUE;
    check_parity(MakeTransactionRef(std::move(noncanonical)),
                 /*expected_ok=*/false,
                 PQRegistryResult::INVALID_GLOBAL_KEY_PAYLOAD);

    auto reused_tree{CommitmentAt(
        config, genesis, second_pro_tx_hash, 1296, 1, 305)};
    reused_tree.tree_id = first_tree.tree_id;
    BOOST_REQUIRE(reused_tree.IsStructurallyValid());
    check_parity(GlobalRegistration(
                     genesis, second_pro_tx_hash, duplicate_tree_key,
                     owner_key, reused_tree, 305),
                 /*expected_ok=*/false,
                 PQRegistryResult::OPERATOR_STATE_TRANSITION_FAILED);
}

BOOST_AUTO_TEST_CASE(direct_validation_stops_at_target_membership_failure)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(311)};
    const uint256 pro_tx_hash{NonNullHash(312)};
    const uint256 parent{NonNullHash(313)};
    auto key{DeterministicKey(124)};
    CKey owner_key;
    owner_key.MakeNewKey(/*fCompressed=*/true);
    const auto registration{GlobalRegistration(
        genesis, pro_tx_hash, key, owner_key,
        CommitmentAt(config, genesis, pro_tx_hash, 1295, 1, 311), 311)};
    PQRegistryManager manager(MemoryDB(311), genesis, config);
    PQRegistryError error;
    std::string calls;

    PQRegistryCallbacks callbacks{
        [&](const uint256&) -> bool {
            calls += 'b';
            throw std::runtime_error{"before"};
        },
        [&](const uint256&) {
            calls += 'a';
            return true;
        },
        {}};
    BOOST_CHECK(!manager.ValidateTransaction(
        *registration, parent, 1295, callbacks,
        /*check_sigs=*/false, error));
    BOOST_CHECK_EQUAL(calls, "b");
    BOOST_CHECK(error.result == PQRegistryResult::CALLBACK_FAILED);
    BOOST_CHECK_EQUAL(error.transaction_index, 0U);
    BOOST_CHECK(error.pro_tx_hash == pro_tx_hash);

    calls.clear();
    callbacks.dmn_exists_before = [&](const uint256&) {
        calls += 'b';
        return false;
    };
    BOOST_CHECK(!manager.ValidateTransaction(
        *registration, parent, 1295, callbacks,
        /*check_sigs=*/false, error));
    BOOST_CHECK_EQUAL(calls, "b");
    BOOST_CHECK(error.result == PQRegistryResult::DMN_MISSING_AT_PARENT);

    calls.clear();
    callbacks.dmn_exists_before = [&](const uint256&) {
        calls += 'b';
        return true;
    };
    callbacks.dmn_exists_after = [&](const uint256&) -> bool {
        calls += 'a';
        throw std::runtime_error{"after"};
    };
    BOOST_CHECK(!manager.ValidateTransaction(
        *registration, parent, 1295, callbacks,
        /*check_sigs=*/false, error));
    BOOST_CHECK_EQUAL(calls, "ba");
    BOOST_CHECK(error.result == PQRegistryResult::CALLBACK_FAILED);

    calls.clear();
    callbacks.dmn_exists_after = [&](const uint256&) {
        calls += 'a';
        return false;
    };
    BOOST_CHECK(!manager.ValidateTransaction(
        *registration, parent, 1295, callbacks,
        /*check_sigs=*/false, error));
    BOOST_CHECK_EQUAL(calls, "ba");
    BOOST_CHECK(error.result == PQRegistryResult::DMN_REMOVED_IN_BLOCK);

    calls.clear();
    callbacks.dmn_exists_after = [&](const uint256&) {
        calls += 'a';
        return true;
    };
    BOOST_REQUIRE(manager.ValidateTransaction(
        *registration, parent, 1295, callbacks,
        /*check_sigs=*/false, error));
    BOOST_CHECK_EQUAL(calls, "ba");

    calls.clear();
    BOOST_CHECK(!manager.ValidateTransaction(
        *registration, NonNullHash(314), 1296, callbacks,
        /*check_sigs=*/false, error));
    BOOST_CHECK(calls.empty());
    BOOST_CHECK(error.result == PQRegistryResult::MISSING_PARENT_SNAPSHOT);
}

BOOST_AUTO_TEST_CASE(direct_validation_does_not_visit_unrelated_operators)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(321)};
    const uint256 first{NonNullHash(322)};
    const uint256 target{NonNullHash(323)};
    const uint256 third{NonNullHash(324)};
    auto first_key{DeterministicKey(125)};
    auto target_key{DeterministicKey(126)};
    auto third_key{DeterministicKey(127)};
    auto replacement_key{DeterministicKey(128)};
    CKey owner_key;
    owner_key.MakeNewKey(/*fCompressed=*/true);
    const CKeyID owner_key_id{owner_key.GetPubKey().GetID()};
    const std::vector<uint256> operators{first, target, third};
    const auto registration{Block(
        NonNullHash(325), 321,
        {GlobalRegistration(
             genesis, first, first_key, owner_key,
             CommitmentAt(config, genesis, first, 1295, 1, 321), 322),
         GlobalRegistration(
             genesis, target, target_key, owner_key,
             CommitmentAt(config, genesis, target, 1295, 1, 322), 323),
         GlobalRegistration(
             genesis, third, third_key, owner_key,
             CommitmentAt(config, genesis, third, 1295, 1, 323), 324)})};
    PQRegistryManager manager(MemoryDB(321), genesis, config);
    PQRegistryError error;
    BOOST_REQUIRE(manager.ProcessBlock(
        registration, 1295,
        Members(genesis, operators, operators, owner_key_id), {},
        /*fJustCheck=*/false, error));

    PQRegistrySnapshot parent;
    BOOST_REQUIRE(manager.GetSnapshot(
        registration.GetHash(), registration.hashPrevBlock, 1295, parent,
        error));
    const auto target_state{std::find_if(
        parent.operator_states.begin(), parent.operator_states.end(),
        [&](const OperatorKeyState& state) {
            return state.pro_tx_hash == target;
        })};
    BOOST_REQUIRE(target_state != parent.operator_states.end());
    const auto rotation{GlobalRotation(
        genesis, target, target_state->global_key, target_key,
        replacement_key,
        CommitmentAt(config, genesis, target, 1296, 2, 324), 325)};

    std::vector<uint256> before_calls;
    std::vector<uint256> after_calls;
    PQRegistryCallbacks direct_callbacks{
        [&](const uint256& hash) {
            before_calls.push_back(hash);
            if (hash != target) {
                throw std::runtime_error{"unrelated before lookup"};
            }
            return true;
        },
        [&](const uint256& hash) {
            after_calls.push_back(hash);
            if (hash != target) {
                throw std::runtime_error{"unrelated after lookup"};
            }
            return true;
        },
        {}};
    BOOST_REQUIRE(manager.ValidateTransaction(
        *rotation, registration.GetHash(), 1296, direct_callbacks,
        /*check_sigs=*/false, error));
    // SYSCOIN: The accepted-parent integrity check and the candidate-local
    // membership check both touch the target, but neither may walk unrelated
    // registry operators.
    BOOST_REQUIRE_EQUAL(before_calls.size(), 2U);
    BOOST_REQUIRE_EQUAL(after_calls.size(), 1U);
    BOOST_CHECK(before_calls.front() == target);
    BOOST_CHECK(before_calls.back() == target);
    BOOST_CHECK(after_calls.front() == target);
}

BOOST_AUTO_TEST_CASE(direct_validation_rejects_key_retained_after_revocation)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(331)};
    const uint256 first{NonNullHash(332)};
    const uint256 second{NonNullHash(333)};
    auto retained_key{DeterministicKey(129)};
    CKey owner_key;
    owner_key.MakeNewKey(/*fCompressed=*/true);
    const CKeyID owner_key_id{owner_key.GetPubKey().GetID()};
    PQRegistryManager manager(MemoryDB(331), genesis, config);
    PQRegistryError error;
    const auto registration{Block(
        NonNullHash(334), 331,
        {GlobalRegistration(
            genesis, first, retained_key, owner_key,
            CommitmentAt(config, genesis, first, 1295, 1, 331), 332)})};
    BOOST_REQUIRE(manager.ProcessBlock(
        registration, 1295,
        Member(genesis, first, owner_key_id), {},
        /*fJustCheck=*/false, error));

    PQRegistrySnapshot registered;
    BOOST_REQUIRE(manager.GetSnapshot(
        registration.GetHash(), registration.hashPrevBlock, 1295,
        registered, error));
    const auto revoke{Block(
        registration.GetHash(), 333,
        {ProviderRevocation(
            genesis, first, OnlyOperator(registered).global_key,
            retained_key, 334)})};
    BOOST_REQUIRE(manager.ProcessBlock(
        revoke, 1296, Member(genesis, first, owner_key_id), {},
        /*fJustCheck=*/false, error));

    PQRegistryReadView revoked_view;
    BOOST_REQUIRE(manager.GetReadView(
        revoke.GetHash(), registration.GetHash(), 1296, revoked_view,
        error));
    const auto retained_owner{revoked_view.FindRetainedGlobalKeyOwner(
        OnlyOperator(registered).global_key.public_key)};
    BOOST_REQUIRE(retained_owner);
    BOOST_CHECK(*retained_owner == first);
    BOOST_CHECK(!revoked_view.FindActiveOperatorByGlobalKey(
        OnlyOperator(registered).global_key.public_key));

    const auto collision{GlobalRegistration(
        genesis, second, retained_key, owner_key,
        CommitmentAt(config, genesis, second, 1297, 1, 332), 335)};
    auto callbacks{Members(genesis, {first, second}, {first, second},
                           owner_key_id)};
    std::size_t owner_calls{0};
    const auto verify_owner{callbacks.verify_owner_authorization};
    callbacks.verify_owner_authorization =
        [&](const GlobalKeyTxPayload& payload, const uint256& digest) {
            ++owner_calls;
            return verify_owner(payload, digest);
        };
    PQRegistryError direct_error;
    BOOST_CHECK(!manager.ValidateTransaction(
        *collision, revoke.GetHash(), 1297, callbacks,
        /*check_sigs=*/true, direct_error));
    BOOST_CHECK(direct_error.result ==
                PQRegistryResult::DUPLICATE_GLOBAL_KEY);
    BOOST_CHECK_EQUAL(direct_error.transaction_index, 0U);
    BOOST_CHECK(direct_error.pro_tx_hash == second);
    BOOST_CHECK_EQUAL(owner_calls, 0U);

    PQRegistryError block_error;
    const auto collision_block{Block(
        revoke.GetHash(), 335, {collision})};
    BOOST_CHECK(!manager.ProcessBlock(
        collision_block, 1297, callbacks, {},
        /*fJustCheck=*/true, block_error));
    BOOST_CHECK(direct_error == block_error);
    BOOST_CHECK_EQUAL(owner_calls, 0U);
}

BOOST_AUTO_TEST_CASE(gc_rooted_floor_is_branch_bound_and_monotonic)
{
    EmptyRootedGCHistory history{80'100};
    auto& manager{*history.manager};
    PQRegistryError error;
    const auto initial_context{
        history.Context(history.initial_checkpoint_height)};
    const auto later_context{
        history.Context(history.second_checkpoint_height)};
    const auto authorization{FloorAuthorization(
        history.second_checkpoint_height + 100, 80'101)};
    const uint256 cursor_one{NonNullHash(1)};
    const uint256 cursor_two{NonNullHash(2)};
    const auto& floor_identity{
        history.Identity(history.initial_checkpoint_height)};
    const auto& floor_parent{
        history.Identity(history.initial_checkpoint_height - 1)};
    const auto& floor_grandparent{
        history.Identity(history.initial_checkpoint_height - 2)};
    const CBlock competing_floor{Block(
        floor_parent.block_hash, 80'105,
        {OrdinaryTransaction(80'105)})};
    BOOST_REQUIRE(manager.ProcessBlock(
        competing_floor, history.initial_checkpoint_height,
        Members(history.genesis, {}, {}, CKeyID{}), {},
        /*fJustCheck=*/false, error));

    evo::PQRegistryGCClosure first;
    BOOST_REQUIRE(manager.BuildGCFloorClosure(
        /*generation=*/1, cursor_one, initial_context, nullptr,
        first, error));
    BOOST_REQUIRE(manager.InstallGCFloor(
        FloorComponent(first), authorization, error, initial_context));
    const auto first_stats{
        test::PQRegistryManagerTestAccess::Stats(manager)};
    BOOST_CHECK_EQUAL(first_stats.gc_floor_revision, 1U);
    BOOST_CHECK_EQUAL(first_stats.gc_floor_state_revision, 1U);

    PQRegistrySnapshot snapshot;
    BOOST_CHECK(!manager.GetSnapshot(
        floor_parent.block_hash, floor_grandparent.block_hash,
        floor_parent.height, snapshot, error));
    BOOST_CHECK(error.result == PQRegistryResult::HISTORY_PRUNED);
    BOOST_CHECK(!manager.GetSnapshot(
        competing_floor.GetHash(), floor_parent.block_hash,
        history.initial_checkpoint_height, snapshot, error));
    BOOST_CHECK(error.result == PQRegistryResult::FLOOR_CONFLICT);
    BOOST_REQUIRE(manager.GetSnapshot(
        floor_identity.block_hash, floor_parent.block_hash,
        floor_identity.height, snapshot, error));
    const auto& floor_child{
        history.Identity(history.initial_checkpoint_height + 1)};
    BOOST_REQUIRE(manager.GetSnapshot(
        floor_child.block_hash, floor_identity.block_hash,
        floor_child.height, snapshot, error));

    const CBlock below_floor_candidate{Block(
        floor_grandparent.block_hash, 80'106,
        {OrdinaryTransaction(80'106)})};
    PQRegistryPreparedBlock boundary_prepared;
    BOOST_CHECK(!manager.PrepareBlock(
        below_floor_candidate, floor_parent.height,
        Members(history.genesis, {}, {}, CKeyID{}), {},
        boundary_prepared, error));
    BOOST_CHECK(error.result == PQRegistryResult::HISTORY_PRUNED);
    const std::vector<uint256> no_operators;
    PQRegistryMempoolView mempool_view;
    BOOST_CHECK(!manager.GetMempoolView(
        floor_parent.block_hash, floor_parent.height,
        no_operators, mempool_view, error));
    BOOST_CHECK(error.result == PQRegistryResult::HISTORY_PRUNED);
    BOOST_CHECK(!manager.PreflightUndoBlock(
        floor_identity.block_hash, floor_parent.block_hash,
        floor_identity.height, error));
    BOOST_CHECK(error.result == PQRegistryResult::HISTORY_PRUNED);

    evo::PQRegistryGCClosure cursor_progress;
    BOOST_REQUIRE(manager.BuildGCFloorClosure(
        /*generation=*/2, cursor_two, initial_context, &first,
        cursor_progress, error));
    BOOST_CHECK(cursor_progress.lineage_base_commitment ==
                first.lineage_base_commitment);
    BOOST_CHECK(cursor_progress.rooted_lineage_commitment ==
                first.rooted_lineage_commitment);
    BOOST_REQUIRE(manager.InstallGCFloor(
        FloorComponent(cursor_progress), authorization, error,
        initial_context));
    BOOST_CHECK_EQUAL(
        test::PQRegistryManagerTestAccess::Stats(manager)
            .gc_floor_revision,
        first_stats.gc_floor_revision);
    BOOST_CHECK_EQUAL(
        test::PQRegistryManagerTestAccess::Stats(manager)
            .gc_floor_state_revision,
        first_stats.gc_floor_state_revision + 1);

    auto mutated_rooted{cursor_progress};
    mutated_rooted.generation = 3;
    mutated_rooted.rooted_lineage_commitment = NonNullHash(80'102);
    mutated_rooted.scan_after_key.reset();
    mutated_rooted.scan_complete = evo::PQRegistryGCClosure::COMPLETE;
    BOOST_CHECK(!manager.InstallGCFloor(
        FloorComponent(mutated_rooted), authorization, error,
        initial_context));
    BOOST_CHECK(error.result == PQRegistryResult::FLOOR_CONFLICT);
    BOOST_CHECK_EQUAL(
        test::PQRegistryManagerTestAccess::Stats(manager)
            .gc_floor_revision,
        first_stats.gc_floor_revision);

    auto mutated_base{cursor_progress};
    mutated_base.generation = 3;
    mutated_base.lineage_base_commitment = NonNullHash(80'103);
    mutated_base.scan_after_key.reset();
    mutated_base.scan_complete = evo::PQRegistryGCClosure::COMPLETE;
    BOOST_CHECK(!manager.InstallGCFloor(
        FloorComponent(mutated_base), authorization, error,
        initial_context));
    BOOST_CHECK(error.result == PQRegistryResult::FLOOR_CONFLICT);

    evo::PQRegistryGCClosure complete;
    BOOST_REQUIRE(manager.BuildGCFloorClosure(
        /*generation=*/3, std::nullopt, initial_context,
        &cursor_progress, complete, error));
    BOOST_REQUIRE(manager.InstallGCFloor(
        FloorComponent(complete), authorization, error,
        initial_context));

    evo::PQRegistryGCClosure later;
    BOOST_REQUIRE(manager.BuildGCFloorClosure(
        /*generation=*/4, NonNullHash(3), later_context, &complete,
        later, error));
    BOOST_CHECK(later.lineage_base_commitment ==
                complete.rooted_lineage_commitment);
    BOOST_REQUIRE(manager.InstallGCFloor(
        FloorComponent(later), authorization, error, later_context));
    BOOST_CHECK_EQUAL(
        test::PQRegistryManagerTestAccess::Stats(manager)
            .gc_floor_revision,
        first_stats.gc_floor_revision + 1);

    evo::PQRegistryGCClosure later_complete;
    BOOST_REQUIRE(manager.BuildGCFloorClosure(
        /*generation=*/5, std::nullopt, later_context, &later,
        later_complete, error));
    BOOST_REQUIRE(manager.InstallGCFloor(
        FloorComponent(later_complete), authorization, error,
        later_context));

    // Once C1 roots the next bounded segment, records below C0 are no longer
    // part of the retained checkpoint witness.
    for (int32_t height{history.config.preparation_height};
         height < history.initial_checkpoint_height; ++height) {
        BOOST_REQUIRE(
            test::PQRegistryManagerTestAccess::EraseExactDiskSnapshot(
                manager, history.Identity(height).block_hash));
    }
    evo::AuxiliaryHistoryGCWatermark restarted;
    restarted.sequence = 5;
    restarted.configuration_id = history.configuration_id;
    restarted.authorization = authorization;
    restarted.frontier.pq_registry = FloorComponent(later_complete);
    restarted.completed_intent_id = NonNullHash(80'107);
    restarted.watermark_id = NonNullHash(80'108);
    BOOST_REQUIRE(manager.InstallEffectiveGCFloor(
        {restarted, std::nullopt}, error, later_context));

    evo::PQRegistryGCClosure regressed;
    BOOST_CHECK(!manager.BuildGCFloorClosure(
        /*generation=*/6, NonNullHash(4), initial_context,
        &later_complete,
        regressed, error));
    BOOST_CHECK(error.result == PQRegistryResult::FLOOR_CONFLICT);

    evo::PQRegistryGCClosure skipped;
    BOOST_CHECK(!manager.BuildGCFloorClosure(
        /*generation=*/1, NonNullHash(4), later_context, nullptr,
        skipped, error));
    BOOST_CHECK(error.result == PQRegistryResult::FLOOR_CONFLICT);
}

BOOST_AUTO_TEST_CASE(gc_rooted_floor_starts_at_first_checkpoint_interval)
{
    EmptyRootedGCHistory history{80'150};
    PQRegistryError error;
    const auto context{
        history.Context(history.initial_checkpoint_height)};

    evo::PQRegistryGCClosure closure;
    BOOST_REQUIRE(history.manager->BuildGCFloorClosure(
        /*generation=*/1, std::nullopt, context, nullptr,
        closure, error));
    BOOST_CHECK(closure.checkpoint ==
                history.Identity(history.initial_checkpoint_height));
    BOOST_REQUIRE_EQUAL(
        context.rooted_segment.size(),
        static_cast<std::size_t>(PQ_REGISTRY_CHECKPOINT_INTERVAL + 1));
    BOOST_CHECK(context.rooted_segment.front() ==
                history.Identity(history.config.preparation_height));
}

BOOST_AUTO_TEST_CASE(gc_rooted_floor_rejects_wrong_or_damaged_paths)
{
    EmptyRootedGCHistory history{80'200};
    auto& manager{*history.manager};
    PQRegistryError error;
    const auto context{history.Context(history.initial_checkpoint_height)};
    evo::PQRegistryGCClosure canonical;
    BOOST_REQUIRE(manager.BuildGCFloorClosure(
        /*generation=*/1, NonNullHash(1), context, nullptr,
        canonical, error));

    auto wrong_target{context};
    wrong_target.rooted_segment.back().block_hash = NonNullHash(80'201);
    BOOST_CHECK(!manager.InstallGCFloor(
        FloorComponent(canonical),
        FloorAuthorization(history.second_checkpoint_height + 10, 80'202),
        error, wrong_target));
    BOOST_CHECK(error.result == PQRegistryResult::SNAPSHOT_NOT_FOUND);

    auto wrong_base{context};
    wrong_base.rooted_segment.front().block_hash = NonNullHash(80'204);
    BOOST_CHECK(!manager.InstallGCFloor(
        FloorComponent(canonical),
        FloorAuthorization(history.second_checkpoint_height + 10, 80'205),
        error, wrong_base));
    BOOST_CHECK(error.result == PQRegistryResult::SNAPSHOT_NOT_FOUND);

    auto mislinked{context};
    std::swap(mislinked.rooted_segment[1].block_hash,
              mislinked.rooted_segment[2].block_hash);
    BOOST_CHECK(!manager.InstallGCFloor(
        FloorComponent(canonical),
        FloorAuthorization(history.second_checkpoint_height + 10, 80'203),
        error, mislinked));
    BOOST_CHECK(error.result == PQRegistryResult::SNAPSHOT_CORRUPT);

    BOOST_REQUIRE(test::PQRegistryManagerTestAccess::AppendTrailingDiskByte(
        manager, context.rooted_segment.front().block_hash));
    BOOST_CHECK(!manager.InstallGCFloor(
        FloorComponent(canonical),
        FloorAuthorization(history.second_checkpoint_height + 10, 80'206),
        error, context));
    BOOST_CHECK(error.result == PQRegistryResult::SNAPSHOT_CORRUPT);
    BOOST_CHECK_EQUAL(
        test::PQRegistryManagerTestAccess::Stats(manager)
            .gc_floor_revision,
        0U);

    EmptyRootedGCHistory missing{80'210};
    const auto missing_context{
        missing.Context(missing.initial_checkpoint_height)};
    BOOST_REQUIRE(test::PQRegistryManagerTestAccess::EraseExactDiskSnapshot(
        *missing.manager,
        missing_context.rooted_segment.front().block_hash));
    evo::PQRegistryGCClosure missing_closure;
    BOOST_CHECK(!missing.manager->BuildGCFloorClosure(
        /*generation=*/1, NonNullHash(1), missing_context, nullptr,
        missing_closure, error));
    BOOST_CHECK(error.result == PQRegistryResult::SNAPSHOT_NOT_FOUND);
}

BOOST_AUTO_TEST_CASE(gc_rooted_floor_restart_requires_retained_segment_base)
{
    EmptyRootedGCHistory history{80'250};
    PQRegistryError error;
    const auto initial_context{
        history.Context(history.initial_checkpoint_height)};
    const auto later_context{
        history.Context(history.second_checkpoint_height)};
    evo::PQRegistryGCClosure initial;
    BOOST_REQUIRE(history.manager->BuildGCFloorClosure(
        /*generation=*/1, std::nullopt, initial_context, nullptr,
        initial, error));
    evo::PQRegistryGCClosure later;
    BOOST_REQUIRE(history.manager->BuildGCFloorClosure(
        /*generation=*/2, std::nullopt, later_context, &initial,
        later, error));

    const auto& retained_base{later_context.rooted_segment.front()};
    BOOST_REQUIRE(retained_base == initial.checkpoint);
    BOOST_REQUIRE(test::PQRegistryManagerTestAccess::EraseExactDiskSnapshot(
        *history.manager, retained_base.block_hash));

    evo::AuxiliaryHistoryGCWatermark watermark;
    watermark.sequence = 2;
    watermark.configuration_id = history.configuration_id;
    watermark.authorization = FloorAuthorization(
        history.second_checkpoint_height + 10, 80'251);
    watermark.frontier.pq_registry = FloorComponent(later);
    watermark.completed_intent_id = NonNullHash(80'252);
    watermark.watermark_id = NonNullHash(80'253);
    BOOST_CHECK(!history.manager->InstallEffectiveGCFloor(
        {watermark, std::nullopt}, error, later_context));
    BOOST_CHECK(error.result == PQRegistryResult::SNAPSHOT_NOT_FOUND);
    BOOST_CHECK_EQUAL(
        test::PQRegistryManagerTestAccess::Stats(*history.manager)
            .gc_floor_revision,
        0U);
}

BOOST_AUTO_TEST_CASE(gc_rooted_floor_requires_configuration_and_exact_record)
{
    const auto config{FastConfig()};
    const uint256 genesis{NonNullHash(80'300)};
    PQRegistryManager empty{MemoryDB(80'300), genesis, config};
    PQRegistryError error;
    evo::PQRegistryGCClosure closure;
    PQRegistryGCAuthenticationContext empty_context;
    BOOST_CHECK(!empty.BuildGCFloorClosure(
        /*generation=*/1, NonNullHash(1), empty_context, nullptr,
        closure, error));
    BOOST_CHECK(error.result == PQRegistryResult::INVALID_CONFIGURATION);
    BOOST_REQUIRE(empty.InstallEffectiveGCFloor({}, error));

    EmptyRootedGCHistory exact{80'310};
    auto context{exact.Context(exact.initial_checkpoint_height)};
    BOOST_REQUIRE(exact.manager->BuildGCFloorClosure(
        /*generation=*/1, NonNullHash(1), context, nullptr,
        closure, error));
    BOOST_CHECK(!empty.InstallGCFloor(
        FloorComponent(closure),
        FloorAuthorization(exact.second_checkpoint_height + 10, 80'312),
        error, context));
    BOOST_CHECK(error.result == PQRegistryResult::INVALID_CONFIGURATION);
    evo::AuxiliaryHistoryGCWatermark nonempty;
    nonempty.sequence = 1;
    nonempty.configuration_id = NonNullHash(80'313);
    nonempty.authorization =
        FloorAuthorization(exact.second_checkpoint_height + 10, 80'314);
    nonempty.frontier.pq_registry = FloorComponent(closure);
    nonempty.completed_intent_id = NonNullHash(80'315);
    nonempty.watermark_id = NonNullHash(80'316);
    BOOST_CHECK(!empty.InstallEffectiveGCFloor(
        {nonempty, std::nullopt}, error, context));
    BOOST_CHECK(error.result == PQRegistryResult::INVALID_CONFIGURATION);
    BOOST_REQUIRE(test::PQRegistryManagerTestAccess::EraseExactDiskSnapshot(
        *exact.manager, context.rooted_segment.back().block_hash));
    BOOST_CHECK(!exact.manager->InstallGCFloor(
        FloorComponent(closure),
        FloorAuthorization(exact.second_checkpoint_height + 10, 80'311),
        error, context));
    BOOST_CHECK(error.result == PQRegistryResult::SNAPSHOT_NOT_FOUND);
    BOOST_CHECK_EQUAL(
        test::PQRegistryManagerTestAccess::Stats(*exact.manager)
            .gc_floor_revision,
        0U);
}

BOOST_AUTO_TEST_CASE(gc_effective_floor_protects_rooted_exact_keys)
{
    EmptyRootedGCHistory history{80'400};
    auto& manager{*history.manager};
    PQRegistryError error;
    const auto context{history.Context(history.initial_checkpoint_height)};
    evo::PQRegistryGCClosure closure;
    uint256 scan_max;
    std::fill(scan_max.begin(), scan_max.end(), 0xff);
    BOOST_REQUIRE(manager.BuildGCFloorClosure(
        /*generation=*/1, scan_max, context, nullptr,
        closure, error));
    const auto component{FloorComponent(closure)};
    const auto authorization{FloorAuthorization(
        history.second_checkpoint_height + 10, 80'401)};

    evo::PQRegistryGCEraseManifest decoded;
    decoded.target_component_hash =
        *evo::GetAuxiliaryHistoryGCComponentHash(component);
    decoded.scan_through = closure.scan_after_key;
    decoded.candidates.push_back({
        context.rooted_segment.front().block_hash,
        context.rooted_segment.front().height,
        NonNullHash(80'402)});
    const auto encoded{evo::EncodePQRegistryGCEraseManifest(decoded)};
    BOOST_REQUIRE(encoded);
    evo::AuxiliaryHistoryGCIntent intent;
    intent.sequence = 1;
    intent.configuration_id = history.configuration_id;
    intent.target.authorization = authorization;
    intent.target.frontier.pq_registry = component;
    intent.target.pq_erase_manifest = evo::AuxiliaryHistoryGCManifest{
        evo::PQRegistryGCEraseManifest::VERSION, *encoded};
    intent.intent_id = NonNullHash(80'403);
    BOOST_CHECK(!manager.InstallEffectiveGCFloor(
        {std::nullopt, intent}, error, context));
    BOOST_CHECK(error.result == PQRegistryResult::FLOOR_CONFLICT);
    BOOST_CHECK_EQUAL(
        test::PQRegistryManagerTestAccess::Stats(manager)
            .gc_floor_revision,
        0U);

    // A key at the same height but on another branch is not part of the
    // authenticated segment and therefore remains a valid erase candidate.
    const CBlock side_q{Block(
        history.blocks.front().hashPrevBlock, 80'404,
        {OrdinaryTransaction(80'404)})};
    BOOST_REQUIRE(manager.ProcessBlock(
        side_q, history.config.preparation_height,
        Members(history.genesis, {}, {}, CKeyID{}), {},
        /*fJustCheck=*/false, error));
    PQRegistryDiskSnapshot side_disk;
    BOOST_REQUIRE(test::PQRegistryManagerTestAccess::ReadExactDiskSnapshot(
        manager, side_q.GetHash(), side_disk));
    decoded.candidates.front().key = side_q.GetHash();
    decoded.candidates.front().exact_record_hash =
        ::SerializeHash(side_disk);
    const auto side_encoded{
        evo::EncodePQRegistryGCEraseManifest(decoded)};
    BOOST_REQUIRE(side_encoded);
    intent.target.pq_erase_manifest->payload = *side_encoded;
    test::PQRegistryManagerTestAccess::ResetReconstructionStats(manager);
    BOOST_REQUIRE(manager.InstallEffectiveGCFloor(
        {std::nullopt, intent}, error, context));
    BOOST_CHECK_EQUAL(
        test::PQRegistryManagerTestAccess::Stats(manager)
            .gc_context_authentications,
        1U);
    BOOST_CHECK_EQUAL(
        test::PQRegistryManagerTestAccess::Stats(manager)
            .gc_floor_revision,
        1U);
}

BOOST_AUTO_TEST_CASE(gc_erase_batch_advances_physical_scan_cursor)
{
    EmptyRootedGCHistory history{80'500};
    auto& manager{*history.manager};
    PQRegistryError error;
    const auto context{
        history.Context(history.initial_checkpoint_height)};
    BOOST_REQUIRE(manager.FlushForGC(error));
    const auto persisted_sizes{
        test::PQRegistryManagerTestAccess::PersistedDiskValueSizes(manager)};
    BOOST_REQUIRE_GE(persisted_sizes.size(), 3U);

    evo::AuxiliaryHistoryGCComponent invalid_target;
    evo::PQRegistryGCEraseManifest invalid_manifest;
    BOOST_CHECK(!manager.BuildGCEraseBatch(
        context, std::nullopt,
        evo::PQRegistryGCEraseManifest::MAX_CANDIDATES,
        /*max_scanned_value_bytes=*/0,
        /*max_candidates=*/1,
        invalid_target, invalid_manifest, error));
    BOOST_CHECK(error.result == PQRegistryResult::INVALID_CONFIGURATION);
    BOOST_CHECK(!invalid_target.IsValid());
    BOOST_CHECK(!invalid_manifest.IsValid());
    BOOST_CHECK(!manager.BuildGCEraseBatch(
        context, std::nullopt,
        evo::PQRegistryGCEraseManifest::MAX_CANDIDATES,
        PQ_REGISTRY_GC_MAX_SCANNED_VALUE_BYTES + 1,
        /*max_candidates=*/1,
        invalid_target, invalid_manifest, error));
    BOOST_CHECK(error.result == PQRegistryResult::INVALID_CONFIGURATION);
    BOOST_CHECK(!invalid_target.IsValid());
    BOOST_CHECK(!invalid_manifest.IsValid());

    evo::AuxiliaryHistoryGCComponent first;
    evo::PQRegistryGCEraseManifest first_manifest;
    test::PQRegistryManagerTestAccess::ResetReconstructionStats(manager);
    BOOST_REQUIRE(manager.BuildGCEraseBatch(
        context, std::nullopt,
        evo::PQRegistryGCEraseManifest::MAX_CANDIDATES,
        /*max_scanned_value_bytes=*/persisted_sizes[0].second,
        evo::PQRegistryGCEraseManifest::MAX_CANDIDATES,
        first, first_manifest, error));
    BOOST_CHECK_EQUAL(
        test::PQRegistryManagerTestAccess::Stats(manager)
            .gc_context_authentications,
        1U);
    const auto first_closure{
        evo::DecodePQRegistryGCClosure(first.closure)};
    BOOST_REQUIRE(first_closure);
    BOOST_CHECK_EQUAL(first_closure->generation, 1U);
    BOOST_CHECK_EQUAL(first_closure->scan_complete,
                      evo::PQRegistryGCClosure::SCANNING);
    BOOST_CHECK(!first_manifest.from_cursor);
    BOOST_REQUIRE(first_manifest.scan_through);
    BOOST_CHECK(*first_manifest.scan_through == persisted_sizes[0].first);
    BOOST_CHECK(first_closure->scan_after_key ==
                first_manifest.scan_through);
    BOOST_CHECK_EQUAL(first_manifest.reached_eof, 0U);
    BOOST_CHECK_LE(first_manifest.candidates.size(), 1U);

    evo::AuxiliaryHistoryGCComponent second;
    evo::PQRegistryGCEraseManifest second_manifest;
    BOOST_REQUIRE(manager.BuildGCEraseBatch(
        context, first,
        evo::PQRegistryGCEraseManifest::MAX_CANDIDATES,
        /*max_scanned_value_bytes=*/1,
        evo::PQRegistryGCEraseManifest::MAX_CANDIDATES,
        second, second_manifest, error));
    BOOST_CHECK_EQUAL(
        test::PQRegistryManagerTestAccess::Stats(manager)
            .gc_context_authentications,
        2U);
    const auto second_closure{
        evo::DecodePQRegistryGCClosure(second.closure)};
    BOOST_REQUIRE(second_closure);
    BOOST_CHECK_EQUAL(second_closure->generation, 2U);
    BOOST_CHECK_EQUAL(second_closure->scan_complete,
                      evo::PQRegistryGCClosure::SCANNING);
    BOOST_CHECK(second_manifest.from_cursor ==
                first_manifest.scan_through);
    BOOST_REQUIRE(second_manifest.scan_through);
    BOOST_CHECK(*second_manifest.scan_through == persisted_sizes[1].first);
    BOOST_CHECK(*first_manifest.scan_through <
                *second_manifest.scan_through);
    BOOST_CHECK(second_closure->scan_after_key ==
                second_manifest.scan_through);
    BOOST_CHECK_LE(second_manifest.candidates.size(), 1U);

    // Logical checkpoint authentication is independent of physical cursor
    // completion. Advancing the floor makes the inherited cursor dirty because
    // newly eligible keys may sort before it.
    const auto later_context{
        history.Context(history.second_checkpoint_height)};
    evo::AuxiliaryHistoryGCComponent advanced;
    evo::PQRegistryGCEraseManifest advanced_manifest;
    BOOST_REQUIRE(manager.BuildGCEraseBatch(
        later_context, second,
        /*max_scanned_records=*/1,
        PQ_REGISTRY_GC_MAX_SCANNED_VALUE_BYTES,
        evo::PQRegistryGCEraseManifest::MAX_CANDIDATES,
        advanced, advanced_manifest, error));
    const auto advanced_closure{
        evo::DecodePQRegistryGCClosure(advanced.closure)};
    BOOST_REQUIRE(advanced_closure);
    BOOST_CHECK_EQUAL(advanced_closure->generation, 3U);
    BOOST_CHECK(advanced_closure->checkpoint ==
                history.Identity(history.second_checkpoint_height));
    BOOST_CHECK_EQUAL(advanced_closure->scan_complete,
                      evo::PQRegistryGCClosure::SCANNING_DIRTY);
    BOOST_CHECK(advanced_manifest.from_cursor ==
                second_closure->scan_after_key);
    BOOST_REQUIRE(second_closure->scan_after_key);
    BOOST_REQUIRE(advanced_manifest.scan_through);
    BOOST_CHECK(*second_closure->scan_after_key <
                *advanced_manifest.scan_through);
    const auto authorization{FloorAuthorization(
        history.second_checkpoint_height + 10, 80'501)};
    auto incorrectly_clean{*advanced_closure};
    incorrectly_clean.scan_complete =
        evo::PQRegistryGCClosure::SCANNING;
    const auto incorrectly_clean_component{
        FloorComponent(incorrectly_clean)};
    auto incorrectly_clean_manifest{advanced_manifest};
    incorrectly_clean_manifest.target_component_hash =
        *evo::GetAuxiliaryHistoryGCComponentHash(
            incorrectly_clean_component);
    const auto incorrectly_clean_state{PendingPQGCState(
        history.configuration_id, authorization,
        incorrectly_clean_component, incorrectly_clean_manifest,
        second, 80'502)};
    BOOST_CHECK(!manager.InstallEffectiveGCFloor(
        incorrectly_clean_state, error, later_context));
    BOOST_CHECK(error.result == PQRegistryResult::FLOOR_CONFLICT);

    const auto advanced_state{PendingPQGCState(
        history.configuration_id, authorization, advanced,
        advanced_manifest, second, 80'503)};
    BOOST_REQUIRE(manager.InstallEffectiveGCFloor(
        advanced_state, error, later_context));

    // EOF on a dirty pass cannot certify a complete sweep for the newer floor.
    // Persist the restart marker so a crash resumes from SeekToFirst().
    evo::AuxiliaryHistoryGCComponent restart;
    evo::PQRegistryGCEraseManifest restart_manifest;
    BOOST_REQUIRE(manager.BuildGCEraseBatch(
        later_context, advanced,
        evo::PQRegistryGCEraseManifest::MAX_CANDIDATES,
        PQ_REGISTRY_GC_MAX_SCANNED_VALUE_BYTES,
        evo::PQRegistryGCEraseManifest::MAX_CANDIDATES,
        restart, restart_manifest, error));
    const auto restart_closure{
        evo::DecodePQRegistryGCClosure(restart.closure)};
    BOOST_REQUIRE(restart_closure);
    BOOST_CHECK_EQUAL(restart_closure->generation, 4U);
    BOOST_CHECK_EQUAL(restart_closure->scan_complete,
                      evo::PQRegistryGCClosure::RESTART_REQUIRED);
    BOOST_CHECK(!restart_closure->scan_after_key);
    BOOST_CHECK(restart_manifest.from_cursor ==
                advanced_closure->scan_after_key);
    BOOST_CHECK_EQUAL(restart_manifest.reached_eof, 1U);
    const auto restart_state{PendingPQGCState(
        history.configuration_id, authorization, restart,
        restart_manifest, advanced, 80'504)};
    BOOST_REQUIRE(manager.InstallEffectiveGCFloor(
        restart_state, error, later_context));

    evo::AuxiliaryHistoryGCComponent completed;
    evo::PQRegistryGCEraseManifest completed_manifest;
    BOOST_REQUIRE(manager.BuildGCEraseBatch(
        later_context, restart,
        evo::PQRegistryGCEraseManifest::MAX_CANDIDATES,
        PQ_REGISTRY_GC_MAX_SCANNED_VALUE_BYTES,
        evo::PQRegistryGCEraseManifest::MAX_CANDIDATES,
        completed, completed_manifest, error));
    const auto completed_closure{
        evo::DecodePQRegistryGCClosure(completed.closure)};
    BOOST_REQUIRE(completed_closure);
    BOOST_CHECK_EQUAL(completed_closure->generation, 5U);
    BOOST_CHECK_EQUAL(completed_closure->scan_complete,
                      evo::PQRegistryGCClosure::COMPLETE);
    BOOST_CHECK(!completed_manifest.from_cursor);
    BOOST_CHECK_EQUAL(completed_manifest.reached_eof, 1U);
    const auto completed_state{PendingPQGCState(
        history.configuration_id, authorization, completed,
        completed_manifest, restart, 80'505)};
    BOOST_REQUIRE(manager.InstallEffectiveGCFloor(
        completed_state, error, later_context));
}

BOOST_AUTO_TEST_CASE(gc_erase_batch_caps_nonerasable_scan_work)
{
    EmptyRootedGCHistory history{80'525};
    auto& manager{*history.manager};
    PQRegistryError error;
    const auto context{
        history.Context(history.initial_checkpoint_height)};
    const auto& checkpoint{
        history.Identity(history.initial_checkpoint_height)};
    for (uint32_t offset{0};
         offset < evo::PQRegistryGCEraseManifest::MAX_CANDIDATES;
         ++offset) {
        const uint32_t tag{82'000 + offset};
        const CBlock above_floor{Block(
            checkpoint.block_hash, tag,
            {OrdinaryTransaction(tag)})};
        BOOST_REQUIRE(manager.ProcessBlock(
            above_floor, checkpoint.height + 1,
            Members(history.genesis, {}, {}, CKeyID{}), {},
            /*fJustCheck=*/false, error));
    }
    BOOST_REQUIRE(manager.FlushForGC(error));

    evo::AuxiliaryHistoryGCComponent target;
    evo::PQRegistryGCEraseManifest manifest;
    test::PQRegistryManagerTestAccess::ResetReconstructionStats(manager);
    BOOST_REQUIRE(manager.BuildGCEraseBatch(
        context, std::nullopt,
        /*max_scanned_records=*/4096,
        PQ_REGISTRY_GC_MAX_SCANNED_VALUE_BYTES,
        /*max_candidates=*/256,
        target, manifest, error));
    const auto closure{evo::DecodePQRegistryGCClosure(target.closure)};
    BOOST_REQUIRE(closure);
    BOOST_CHECK_EQUAL(closure->scan_complete,
                      evo::PQRegistryGCClosure::SCANNING);
    BOOST_CHECK_EQUAL(manifest.reached_eof, 0U);
    BOOST_CHECK(manifest.candidates.empty());
    BOOST_REQUIRE(manifest.scan_through);
    BOOST_CHECK(closure->scan_after_key == manifest.scan_through);
}

BOOST_AUTO_TEST_CASE(gc_erase_batch_protects_paths_and_is_idempotent)
{
    EmptyRootedGCHistory history{80'550};
    auto& manager{*history.manager};
    PQRegistryError error;
    const auto context{
        history.Context(history.initial_checkpoint_height)};
    const CBlock side_q{Block(
        history.blocks.front().hashPrevBlock, 80'551,
        {OrdinaryTransaction(80'551)})};
    BOOST_REQUIRE(manager.ProcessBlock(
        side_q, history.config.preparation_height,
        Members(history.genesis, {}, {}, CKeyID{}), {},
        /*fJustCheck=*/false, error));
    const CBlock side_c{Block(
        history.Identity(history.initial_checkpoint_height - 1).block_hash,
        80'552, {OrdinaryTransaction(80'552)})};
    BOOST_REQUIRE(manager.ProcessBlock(
        side_c, history.initial_checkpoint_height,
        Members(history.genesis, {}, {}, CKeyID{}), {},
        /*fJustCheck=*/false, error));
    BOOST_REQUIRE(manager.FlushForGC(error));

    evo::AuxiliaryHistoryGCComponent target;
    evo::PQRegistryGCEraseManifest manifest;
    BOOST_REQUIRE(manager.BuildGCEraseBatch(
        context, std::nullopt,
        evo::PQRegistryGCEraseManifest::MAX_CANDIDATES,
        PQ_REGISTRY_GC_MAX_SCANNED_VALUE_BYTES,
        /*max_candidates=*/256,
        target, manifest, error));
    const auto closure{evo::DecodePQRegistryGCClosure(target.closure)};
    BOOST_REQUIRE(closure);
    BOOST_CHECK_EQUAL(closure->scan_complete,
                      evo::PQRegistryGCClosure::COMPLETE);
    BOOST_CHECK_EQUAL(manifest.reached_eof, 1U);
    BOOST_REQUIRE_EQUAL(manifest.candidates.size(), 2U);
    const auto find_candidate = [&](const uint256& key) {
        return std::find_if(
            manifest.candidates.begin(), manifest.candidates.end(),
            [&](const auto& candidate) { return candidate.key == key; });
    };
    const auto side_q_candidate{find_candidate(side_q.GetHash())};
    BOOST_REQUIRE(side_q_candidate != manifest.candidates.end());
    BOOST_CHECK_EQUAL(side_q_candidate->height,
                      history.config.preparation_height);
    const auto side_c_candidate{find_candidate(side_c.GetHash())};
    BOOST_REQUIRE(side_c_candidate != manifest.candidates.end());
    BOOST_CHECK_EQUAL(side_c_candidate->height,
                      history.initial_checkpoint_height);

    const auto& protected_q{context.rooted_segment.front()};
    PQRegistryDiskSnapshot protected_disk;
    BOOST_REQUIRE(
        test::PQRegistryManagerTestAccess::ReadExactDiskSnapshot(
            manager, protected_q.block_hash, protected_disk));
    const auto state{PendingPQGCState(
        history.configuration_id,
        FloorAuthorization(history.second_checkpoint_height + 10,
                           80'553),
        target, manifest, std::nullopt, 80'554)};
    BOOST_REQUIRE(manager.InstallEffectiveGCFloor(state, error, context));
    BOOST_REQUIRE(manager.EraseInstalledGCIntent(state, error));
    BOOST_CHECK_EQUAL(
        test::PQRegistryManagerTestAccess::Stats(manager)
            .gc_context_authentications,
        1U);

    PQRegistryDiskSnapshot erased;
    BOOST_CHECK(!test::PQRegistryManagerTestAccess::ReadExactDiskSnapshot(
        manager, side_q.GetHash(), erased));
    BOOST_CHECK(!test::PQRegistryManagerTestAccess::ReadExactDiskSnapshot(
        manager, side_c.GetHash(), erased));
    BOOST_REQUIRE(
        test::PQRegistryManagerTestAccess::ReadExactDiskSnapshot(
            manager, protected_q.block_hash, protected_disk));
    const auto& protected_c{context.rooted_segment.back()};
    BOOST_REQUIRE(
        test::PQRegistryManagerTestAccess::ReadExactDiskSnapshot(
            manager, protected_c.block_hash, protected_disk));
    BOOST_CHECK(!manager.EraseInstalledGCIntent(state, error));
    BOOST_CHECK(error.result == PQRegistryResult::FLOOR_CONFLICT);
}

BOOST_AUTO_TEST_CASE(gc_erase_manifest_resumes_only_over_missing_prefix)
{
    EmptyRootedGCHistory history{80'600};
    auto& manager{*history.manager};
    PQRegistryError error;
    const auto context{
        history.Context(history.initial_checkpoint_height)};
    for (uint32_t tag{80'601}; tag <= 80'603; ++tag) {
        const CBlock side{Block(
            history.blocks.front().hashPrevBlock, tag,
            {OrdinaryTransaction(tag)})};
        BOOST_REQUIRE(manager.ProcessBlock(
            side, history.config.preparation_height,
            Members(history.genesis, {}, {}, CKeyID{}), {},
            /*fJustCheck=*/false, error));
    }
    BOOST_REQUIRE(manager.FlushForGC(error));

    evo::AuxiliaryHistoryGCComponent target;
    evo::PQRegistryGCEraseManifest manifest;
    BOOST_REQUIRE(manager.BuildGCEraseBatch(
        context, std::nullopt,
        evo::PQRegistryGCEraseManifest::MAX_CANDIDATES,
        PQ_REGISTRY_GC_MAX_SCANNED_VALUE_BYTES,
        /*max_candidates=*/256,
        target, manifest, error));
    BOOST_REQUIRE_EQUAL(manifest.candidates.size(), 3U);
    BOOST_REQUIRE(test::PQRegistryManagerTestAccess::EraseExactDiskSnapshot(
        manager, manifest.candidates.front().key));
    const auto state{PendingPQGCState(
        history.configuration_id,
        FloorAuthorization(history.second_checkpoint_height + 10,
                           80'604),
        target, manifest, std::nullopt, 80'605)};
    test::PQRegistryManagerTestAccess::ResetReconstructionStats(manager);
    BOOST_REQUIRE(manager.InstallEffectiveGCFloor(state, error, context));
    BOOST_REQUIRE(manager.InstallEffectiveGCFloor(state, error, context));
    BOOST_REQUIRE(manager.EraseInstalledGCIntent(state, error));
    BOOST_CHECK_EQUAL(
        test::PQRegistryManagerTestAccess::Stats(manager)
            .gc_context_authentications,
        1U);
    for (const auto& candidate : manifest.candidates) {
        PQRegistryDiskSnapshot disk;
        BOOST_CHECK(
            !test::PQRegistryManagerTestAccess::ReadExactDiskSnapshot(
                manager, candidate.key, disk));
    }
    BOOST_CHECK(!manager.EraseInstalledGCIntent(state, error));
    BOOST_CHECK(error.result == PQRegistryResult::FLOOR_CONFLICT);
}

BOOST_AUTO_TEST_CASE(gc_erase_batch_caps_dense_candidates_and_retries)
{
    EmptyRootedGCHistory history{80'625};
    auto& manager{*history.manager};
    PQRegistryError error;
    const auto context{
        history.Context(history.initial_checkpoint_height)};
    std::vector<uint256> side_hashes;
    side_hashes.reserve(257);
    for (uint32_t offset{0}; offset < 257; ++offset) {
        const uint32_t tag{81'000 + offset};
        const CBlock side{Block(
            history.blocks.front().hashPrevBlock, tag,
            {OrdinaryTransaction(tag)})};
        BOOST_REQUIRE(manager.ProcessBlock(
            side, history.config.preparation_height,
            Members(history.genesis, {}, {}, CKeyID{}), {},
            /*fJustCheck=*/false, error));
        side_hashes.push_back(side.GetHash());
    }
    BOOST_REQUIRE(manager.FlushForGC(error));

    evo::AuxiliaryHistoryGCComponent target;
    evo::PQRegistryGCEraseManifest manifest;
    BOOST_REQUIRE(manager.BuildGCEraseBatch(
        context, std::nullopt,
        evo::PQRegistryGCEraseManifest::MAX_CANDIDATES,
        PQ_REGISTRY_GC_MAX_SCANNED_VALUE_BYTES,
        /*max_candidates=*/256,
        target, manifest, error));
    BOOST_REQUIRE_EQUAL(manifest.candidates.size(), 256U);
    const auto closure{evo::DecodePQRegistryGCClosure(target.closure)};
    BOOST_REQUIRE(closure);
    BOOST_CHECK_EQUAL(closure->scan_complete,
                      evo::PQRegistryGCClosure::SCANNING);
    BOOST_CHECK_EQUAL(manifest.reached_eof, 0U);
    const auto state{PendingPQGCState(
        history.configuration_id,
        FloorAuthorization(history.second_checkpoint_height + 10,
                           80'626),
        target, manifest, std::nullopt, 80'627)};

    std::vector<uint256> durable_prefix;
    durable_prefix.reserve(128);
    for (std::size_t i{0}; i < 128; ++i) {
        durable_prefix.push_back(manifest.candidates[i].key);
    }
    BOOST_REQUIRE(
        test::PQRegistryManagerTestAccess::EraseExactDiskSnapshots(
            manager, durable_prefix));
    BOOST_REQUIRE(manager.InstallEffectiveGCFloor(state, error, context));
    auto altered_state{state};
    altered_state.intent->intent_id = NonNullHash(80'628);
    BOOST_CHECK(!manager.EraseInstalledGCIntent(altered_state, error));
    BOOST_CHECK(error.result == PQRegistryResult::FLOOR_CONFLICT);
    BOOST_REQUIRE(manager.InstallEffectiveGCFloor(state, error, context));
    SnapshotDB(manager)
        .FailNextSynchronousFlushBatchForTesting();
    BOOST_CHECK(!manager.EraseInstalledGCIntent(state, error));
    BOOST_CHECK(error.result == PQRegistryResult::PERSISTENCE_FAILED);

    PQRegistryDiskSnapshot last;
    BOOST_REQUIRE(test::PQRegistryManagerTestAccess::ReadExactDiskSnapshot(
        manager, manifest.candidates.back().key, last));
    BOOST_REQUIRE(manager.InstallEffectiveGCFloor(state, error, context));
    BOOST_REQUIRE(manager.EraseInstalledGCIntent(state, error));
    std::size_t remaining_side_records{0};
    for (const auto& side_hash : side_hashes) {
        remaining_side_records +=
            test::PQRegistryManagerTestAccess::ReadExactDiskSnapshot(
                manager, side_hash, last)
            ? 1
            : 0;
    }
    BOOST_CHECK_EQUAL(remaining_side_records, 1U);
}

BOOST_AUTO_TEST_CASE(gc_erase_manifest_rejects_gaps_and_tampering)
{
    EmptyRootedGCHistory history{80'650};
    auto& manager{*history.manager};
    PQRegistryError error;
    const auto context{
        history.Context(history.initial_checkpoint_height)};
    for (uint32_t tag{80'651}; tag <= 80'653; ++tag) {
        const CBlock side{Block(
            history.blocks.front().hashPrevBlock, tag,
            {OrdinaryTransaction(tag)})};
        BOOST_REQUIRE(manager.ProcessBlock(
            side, history.config.preparation_height,
            Members(history.genesis, {}, {}, CKeyID{}), {},
            /*fJustCheck=*/false, error));
    }
    BOOST_REQUIRE(manager.FlushForGC(error));

    evo::AuxiliaryHistoryGCComponent target;
    evo::PQRegistryGCEraseManifest manifest;
    BOOST_REQUIRE(manager.BuildGCEraseBatch(
        context, std::nullopt,
        evo::PQRegistryGCEraseManifest::MAX_CANDIDATES,
        PQ_REGISTRY_GC_MAX_SCANNED_VALUE_BYTES,
        /*max_candidates=*/256,
        target, manifest, error));
    BOOST_REQUIRE_EQUAL(manifest.candidates.size(), 3U);
    const auto authorization{FloorAuthorization(
        history.second_checkpoint_height + 10, 80'654)};

    auto false_empty_eof{manifest};
    false_empty_eof.scan_through.reset();
    false_empty_eof.candidates.clear();
    BOOST_REQUIRE(false_empty_eof.IsValid());
    const auto false_empty_state{PendingPQGCState(
        history.configuration_id, authorization, target,
        false_empty_eof, std::nullopt, 80'655)};
    BOOST_CHECK(!manager.InstallEffectiveGCFloor(
        false_empty_state, error, context));
    BOOST_CHECK(error.result == PQRegistryResult::FLOOR_CONFLICT);

    auto wrong_hash{manifest};
    wrong_hash.candidates.front().exact_record_hash =
        NonNullHash(80'656);
    const auto wrong_hash_state{PendingPQGCState(
        history.configuration_id, authorization, target,
        wrong_hash, std::nullopt, 80'657)};
    BOOST_CHECK(!manager.InstallEffectiveGCFloor(
        wrong_hash_state, error, context));
    BOOST_CHECK(error.result == PQRegistryResult::SNAPSHOT_CORRUPT);

    auto omitted{manifest};
    omitted.candidates.erase(omitted.candidates.begin() + 1);
    const auto omitted_state{PendingPQGCState(
        history.configuration_id, authorization, target,
        omitted, std::nullopt, 80'658)};
    BOOST_CHECK(!manager.InstallEffectiveGCFloor(
        omitted_state, error, context));
    BOOST_CHECK(error.result == PQRegistryResult::FLOOR_CONFLICT);

    BOOST_REQUIRE(test::PQRegistryManagerTestAccess::EraseExactDiskSnapshot(
        manager, manifest.candidates[1].key));
    const auto correct_state{PendingPQGCState(
        history.configuration_id, authorization, target,
        manifest, std::nullopt, 80'659)};
    BOOST_CHECK(!manager.InstallEffectiveGCFloor(
        correct_state, error, context));
    BOOST_CHECK(error.result == PQRegistryResult::FLOOR_CONFLICT);
    PQRegistryDiskSnapshot disk;
    BOOST_REQUIRE(test::PQRegistryManagerTestAccess::ReadExactDiskSnapshot(
        manager, manifest.candidates.front().key, disk));
    BOOST_REQUIRE(test::PQRegistryManagerTestAccess::ReadExactDiskSnapshot(
        manager, manifest.candidates.back().key, disk));
}

BOOST_AUTO_TEST_CASE(gc_erase_empty_resume_ignores_later_above_floor_record)
{
    EmptyRootedGCHistory history{80'675};
    auto& manager{*history.manager};
    PQRegistryError error;
    const auto context{
        history.Context(history.initial_checkpoint_height)};
    BOOST_REQUIRE(manager.FlushForGC(error));

    evo::AuxiliaryHistoryGCComponent probe_target;
    evo::PQRegistryGCEraseManifest probe_manifest;
    BOOST_REQUIRE(manager.BuildGCEraseBatch(
        context, std::nullopt,
        evo::PQRegistryGCEraseManifest::MAX_CANDIDATES,
        PQ_REGISTRY_GC_MAX_SCANNED_VALUE_BYTES,
        /*max_candidates=*/256,
        probe_target, probe_manifest, error));
    BOOST_REQUIRE_EQUAL(probe_manifest.reached_eof, 1U);
    BOOST_REQUIRE(probe_manifest.scan_through);

    evo::PQRegistryGCClosure previous_closure;
    BOOST_REQUIRE(manager.BuildGCFloorClosure(
        /*generation=*/1, probe_manifest.scan_through, context,
        /*previous=*/nullptr, previous_closure, error));
    BOOST_REQUIRE_EQUAL(previous_closure.scan_complete,
                        evo::PQRegistryGCClosure::SCANNING);
    const auto previous{FloorComponent(previous_closure)};

    evo::AuxiliaryHistoryGCComponent target;
    evo::PQRegistryGCEraseManifest manifest;
    BOOST_REQUIRE(manager.BuildGCEraseBatch(
        context, previous,
        evo::PQRegistryGCEraseManifest::MAX_CANDIDATES,
        PQ_REGISTRY_GC_MAX_SCANNED_VALUE_BYTES,
        /*max_candidates=*/256,
        target, manifest, error));
    const auto target_closure{
        evo::DecodePQRegistryGCClosure(target.closure)};
    BOOST_REQUIRE(target_closure);
    BOOST_CHECK_EQUAL(target_closure->scan_complete,
                      evo::PQRegistryGCClosure::COMPLETE);
    BOOST_CHECK(manifest.from_cursor == probe_manifest.scan_through);
    BOOST_CHECK(!manifest.scan_through);
    BOOST_CHECK_EQUAL(manifest.reached_eof, 1U);
    BOOST_CHECK(manifest.candidates.empty());

    const auto authorization{FloorAuthorization(
        history.second_checkpoint_height + 10, 80'676)};
    const auto state{PendingPQGCState(
        history.configuration_id, authorization, target, manifest,
        previous, 80'677)};
    BOOST_REQUIRE(manager.InstallEffectiveGCFloor(state, error, context));

    std::optional<CBlock> later;
    const auto& checkpoint{context.rooted_segment.back()};
    for (uint32_t tag{800'000}; tag < 900'000; ++tag) {
        CBlock candidate{Block(
            checkpoint.block_hash, tag,
            {OrdinaryTransaction(tag)})};
        if (*manifest.from_cursor < candidate.GetHash()) {
            later = std::move(candidate);
            break;
        }
    }
    BOOST_REQUIRE(later);
    BOOST_REQUIRE(manager.ProcessBlock(
        *later, checkpoint.height + 1,
        Members(history.genesis, {}, {}, CKeyID{}), {},
        /*fJustCheck=*/false, error));
    BOOST_REQUIRE(manager.FlushForGC(error));

    PQRegistryDiskSnapshot disk;
    BOOST_REQUIRE(test::PQRegistryManagerTestAccess::ReadExactDiskSnapshot(
        manager, later->GetHash(), disk));
    const auto auth_before{
        test::PQRegistryManagerTestAccess::Stats(manager)
            .gc_context_authentications};
    BOOST_REQUIRE(manager.InstallEffectiveGCFloor(state, error, context));
    BOOST_CHECK_EQUAL(
        test::PQRegistryManagerTestAccess::Stats(manager)
            .gc_context_authentications,
        auth_before + 1);
    BOOST_REQUIRE(manager.EraseInstalledGCIntent(state, error));
    BOOST_REQUIRE(test::PQRegistryManagerTestAccess::ReadExactDiskSnapshot(
        manager, later->GetHash(), disk));
}


BOOST_AUTO_TEST_SUITE_END()
