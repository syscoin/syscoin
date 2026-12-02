// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_TEST_PQ_TEST_UTIL_H
#define SYSCOIN_TEST_PQ_TEST_UTIL_H

#include <hash.h>
#include <llmq/pq_chainlock_collector.h>
#include <llmq/pq_child_key_tree.h>
#include <llmq/pq_hidden_slot_proof.h>
#include <llmq/pq_chainlock_verify.h>
#include <llmq/pq_roster_beacon.h>
#include <span.h>

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <set>
#include <string_view>
#include <utility>

namespace llmq_tests {

class ChainLockCollectorTestAccess {
public:
    static void InsertFrom(llmq::pq::ChainLockCollector& collector,
                           std::size_t quorum_slot,
                           std::size_t first_member,
                           std::size_t count,
                           uint8_t tag)
    {
        for (std::size_t member{first_member};
             member < first_member + count; ++member) {
            llmq::pq::AuthenticatedChildSignature signature;
            signature.body[0] = tag;
            signature.body[1] = static_cast<uint8_t>(member);
            signature.body[2] = static_cast<uint8_t>(member >> 8);
            collector.m_shares[quorum_slot].emplace(
                static_cast<uint16_t>(member), std::move(signature));
        }
    }

    static void Insert(llmq::pq::ChainLockCollector& collector,
                       std::size_t quorum_slot,
                       std::size_t count,
                       uint8_t tag)
    {
        InsertFrom(collector, quorum_slot, 0, count, tag);
    }
};

} // namespace llmq_tests

namespace llmq::pq {

/** Mint only the opaque verifier capabilities needed by seam tests. */
class ChainLockStoreTestContextFactory final {
public:
    [[nodiscard]] static VerifiedRosterSetPtr CreateRosterSet(
        const uint256& genesis_hash)
    {
        auto rosters{std::make_shared<const FrozenQuorumRosters>()};
        return VerifiedRosterSetPtr{
            new VerifiedRosterSet(genesis_hash, std::move(rosters))};
    }

    [[nodiscard]] static VerifiedRosterSetPtr CreateCanonicalRosterSet(
        const uint256& genesis_hash,
        FrozenQuorumRostersPtr rosters,
        ChainLockVerificationError* error = nullptr)
    {
        auto detached{VerifiedRosterSet::Create(
            genesis_hash, std::move(rosters), error)};
        if (!detached) return {};
        return VerifiedRosterSetPtr{new VerifiedRosterSet(
            genesis_hash, detached->RostersPtr(),
            VerifiedRosterSet::NewBuildProvenance())};
    }

    [[nodiscard]] static PreparedChainLockContextPtr Create(
        ChainLockScheduleConfig schedule,
        const ChainLockStatement& statement,
        VerifiedRosterSetPtr roster_set,
        uint8_t authorization_mask = 0b1111,
        RosterAuthorizationVerificationContext authorization = {})
    {
        if (!roster_set) return {};
        return PreparedChainLockContextPtr{new PreparedChainLockContext(
            std::move(schedule), statement, std::move(roster_set), std::move(authorization),
            authorization_mask)};
    }

    [[nodiscard]] static PreparedChainLockContextPtr Create(
        const uint256& genesis_hash,
        ChainLockScheduleConfig schedule,
        const ChainLockStatement& statement)
    {
        return Create(std::move(schedule), statement,
                      CreateRosterSet(genesis_hash));
    }

    [[nodiscard]] static PreparedChainLockContextPtr
    CreateTrustedPersistence(
        const uint256& genesis_hash,
        ChainLockScheduleConfig schedule,
        const ChainLockStatement& statement)
    {
        RosterAuthorizationVerificationContext authorization;
        authorization.admission =
            RosterAuthorizationAdmission::TRUSTED_PERSISTENCE;
        return PreparedChainLockContextPtr{new PreparedChainLockContext(
            std::move(schedule), statement,
            CreateRosterSet(genesis_hash), std::move(authorization),
            /*authorization_mask=*/0b1111)};
    }

    /** Intrinsically valid generic rosters for local persistence seam tests. */
    [[nodiscard]] static PreparedChainLockContextPtr CreateDurable(
        const uint256& genesis_hash,
        ChainLockScheduleConfig schedule,
        const ChainLockStatement& statement)
    {
        auto rosters{std::make_unique<FrozenQuorumRosters>()};
        for (std::size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
            auto& roster{(*rosters)[slot]};
            auto& descriptor{roster.descriptor};
            descriptor.epoch = static_cast<uint32_t>(slot);
            descriptor.base_height = static_cast<int32_t>(slot + 1);
            descriptor.snapshot_height = static_cast<int32_t>(slot);
            descriptor.base_hash.begin()[0] =
                static_cast<uint8_t>(1 + slot);
            descriptor.snapshot_hash.begin()[0] =
                static_cast<uint8_t>(11 + slot);
            descriptor.roster_beacon_hash.begin()[0] =
                static_cast<uint8_t>(21 + slot);
            for (std::size_t member{0}; member < QUORUM_SIZE; ++member) {
                auto& frozen{roster.members[member]};
                const uint64_t identity{
                    1 + slot * QUORUM_SIZE + member};
                for (std::size_t byte{0}; byte < sizeof(identity); ++byte) {
                    frozen.pro_tx_hash.begin()[byte] =
                        static_cast<uint8_t>(identity >> (8 * byte));
                }
            }
            descriptor.member_root =
                ComputeQuorumMemberRoot(genesis_hash, roster);
            descriptor.child_key_root =
                ComputeQuorumChildKeyRoot(genesis_hash, roster);
        }
        ChainLockVerificationError error{ChainLockVerificationError::NONE};
        auto roster_set{VerifiedRosterSet::Create(
            genesis_hash, FrozenQuorumRostersPtr{std::move(rosters)},
            &error)};
        if (!roster_set) return {};
        return Create(schedule, statement, std::move(roster_set));
    }
};

} // namespace llmq::pq

namespace llmq::pq::test {

/** A genuinely signable hidden epoch in a sparse depth-16 registration fixture. */
struct HiddenTestKey {
    using Hash = hidden_slot::crypto::Hash;
    Hash master;
    hidden_slot::crypto::Context context;
    hidden_slot::crypto::EpochTree epoch_tree;

    static std::optional<HiddenTestKey> Create(const uint256& genesis, const uint256& operator_id,
                                               uint32_t epoch, const Hash& master)
    {
        const auto id = GetChildKeyTreeId(genesis, operator_id, 1, 0);
        if (!id) return std::nullopt;
        const auto bytes = [](const uint256& v) {
            Hash h;
            std::copy(v.begin(), v.end(), h.begin());
            return h;
        };
        hidden_slot::crypto::Context context{bytes(genesis), bytes(operator_id), bytes(*id), 1, epoch};
        auto tree = hidden_slot::crypto::EpochTree::Build(master, context);
        if (!tree) return std::nullopt;
        return HiddenTestKey{master, context, std::move(*tree)};
    }

    bool SignProof(const hidden_slot::ShareBinding& binding, const hidden_slot::OuterPath& outer,
                   AuthenticatedChildSignature& proof, std::optional<uint8_t> slot_override = {}) const
    {
        if (binding.SigningContext() != context) return false;
        const auto slot = slot_override.value_or(binding.Slot());
        const auto body = hidden_slot::crypto::Sign(master, context, slot, binding.OuterRoot(), binding.Message());
        const auto path = epoch_tree.Path(slot);
        if (!body || !path) return false;
        proof = {*body, *path, outer};
        return true;
    }

    template<typename Schedule, typename Transcript>
    bool SignForRoster(const uint256& genesis, const FrozenQuorumRoster& roster,
                       const Schedule& schedule, const Transcript& transcript,
                       const hidden_slot::OuterPath& outer, AuthenticatedChildSignature& proof,
                       std::optional<uint8_t> slot_override = {}) const
    {
        auto authority = hidden_slot::FrozenAuthority::FromRoster(genesis, roster, transcript.member_index);
        if (!authority) return false;
        const auto binding = hidden_slot::MakeBinding(*authority, schedule, transcript);
        return binding && SignProof(*binding, outer, proof, slot_override);
    }
};

struct SyntheticChildAuthorization {
    FrozenChildRootRecord record;
    ChildKeyProof proof;
};

inline uint256 SyntheticHash(std::string_view domain,
                             const uint256& genesis_hash,
                             const uint256& pro_tx_hash,
                             uint64_t discriminator,
                             uint16_t level)
{
    CHashWriter writer{SER_GETHASH, 0};
    writer.write(AsBytes(Span{domain.data(), domain.size()}));
    writer << genesis_hash << pro_tx_hash << discriminator << level;
    return writer.GetHash();
}

/**
 * Build a valid fixed-depth membership witness without constructing all
 * 65,536 leaves. Synthetic siblings define a test-only tree whose root still
 * exercises the exact production verification and wire format.
 */
inline SyntheticChildAuthorization MakeSyntheticChildAuthorization(
    const uint256& genesis_hash,
    const uint256& pro_tx_hash,
    uint32_t epoch,
    const ChildPublicKey& public_key,
    uint64_t discriminator)
{
    ChildKeyTreeCommitment commitment;
    commitment.generation = 1;
    commitment.first_epoch = 0;
    const auto tree_id{GetChildKeyTreeId(
        genesis_hash, pro_tx_hash, commitment.generation,
        commitment.first_epoch)};
    assert(tree_id);
    commitment.tree_id = *tree_id;

    const ChildKeyTreeConfig config{
        genesis_hash,
        commitment.tree_id,
        commitment.generation,
        commitment.first_epoch,
        commitment.depth,
        commitment.profile,
    };
    ChildKeyProof proof;
    proof.public_key = public_key;
    uint256 current{GetChildKeyTreeLeafHash(config, epoch, public_key)};
    std::size_t path{static_cast<std::size_t>(epoch)};
    for (uint16_t level{1}; level <= CHILD_KEY_TREE_DEPTH; ++level) {
        proof.siblings[level - 1] = SyntheticHash(
            "SYS_PQ_TEST_SIBLING_V1", genesis_hash, pro_tx_hash,
            discriminator, level);
        current = (path & 1U) != 0
            ? GetChildKeyTreeNodeHash(config, level,
                                      proof.siblings[level - 1], current)
            : GetChildKeyTreeNodeHash(config, level, current,
                                      proof.siblings[level - 1]);
        path >>= 1;
    }
    commitment.root = current;
    return {
        FrozenChildRootRecord{pro_tx_hash, 1, epoch, commitment},
        proof,
    };
}

/** Genuine proofs for a small declared set of slots. Unopened subtrees in
 * these fixed-input fixtures are opaque, just as they are to a full node. */
struct SparseHiddenTestKey {
    hidden_slot::crypto::Hash master;
    SyntheticChildAuthorization authorization;
    std::map<uint8_t, hidden_slot::crypto::InnerPath> paths;

    static SparseHiddenTestKey Create(const uint256& genesis, const uint256& id,
                                      uint32_t epoch, uint64_t tag, const std::set<uint8_t>& slots)
    {
        using namespace hidden_slot;
        const auto bytes = [](const uint256& hash) {
            crypto::Hash value;
            std::copy(hash.begin(), hash.end(), value.begin());
            return value;
        };
        const auto tree_id = GetChildKeyTreeId(genesis, id, 1, 0).value();
        const crypto::Context context{bytes(genesis), bytes(id), bytes(tree_id), 1, epoch};
        const auto master = bytes(SyntheticHash("SYS_PQ_TEST_SLOT_MASTER", genesis, id, tag, 0));
        crypto::PairRoots pairs{};
        std::map<uint8_t, crypto::Hash> siblings;
        for (uint32_t pair = 0; pair < pairs.size(); ++pair) {
            const auto left = static_cast<uint8_t>(pair * 2);
            const auto right = static_cast<uint8_t>(left + 1);
            if (!slots.contains(left) && !slots.contains(right)) {
                pairs[pair] = bytes(SyntheticHash("SYS_PQ_TEST_CLOSED_PAIR", genesis, id, tag, pair));
                continue;
            }
            const auto leaf = [&](uint8_t slot) {
                if (slot >= crypto::AUTHORIZED_SLOTS) return crypto::PaddingLeaf(context, slot);
                if (slots.contains(slot)) return crypto::PublicLeaf(master, context, slot).value();
                return bytes(SyntheticHash("SYS_PQ_TEST_CLOSED_SLOT", genesis, id, tag, slot));
            };
            const auto left_hash = leaf(left);
            const auto right_hash = leaf(right);
            pairs[pair] = crypto::PairRoot(context, pair, left_hash, right_hash);
            if (slots.contains(left)) siblings.emplace(left, right_hash);
            if (slots.contains(right)) siblings.emplace(right, left_hash);
        }
        const auto tree = crypto::PairTree::Build(context, pairs);
        SparseHiddenTestKey key{master, MakeSyntheticChildAuthorization(genesis, id, epoch, tree.Root(), tag), {}};
        for (const auto& [slot, sibling] : siblings) {
            auto& path = key.paths[slot];
            path[0] = sibling;
            const auto upper = tree.Path(slot / 2).value();
            std::copy(upper.begin(), upper.end(), path.begin() + 1);
        }
        return key;
    }

    template<typename Schedule, typename Transcript>
    AuthenticatedChildSignature Sign(const uint256& genesis, const FrozenQuorumRoster& roster,
                                     const Schedule& schedule, const Transcript& transcript) const
    {
        const auto authority = hidden_slot::FrozenAuthority::FromRoster(genesis, roster, transcript.member_index).value();
        const auto binding = hidden_slot::MakeBinding(authority, schedule, transcript).value();
        return {hidden_slot::crypto::Sign(master, binding.SigningContext(), binding.Slot(), binding.OuterRoot(),
                                          binding.Message()).value(),
                paths.at(binding.Slot()), authorization.proof.siblings};
    }
};

/**
 * Reconstruct the external normal-path facts represented by a synthetic test
 * statement. Production must obtain these facts from chain ancestry and the
 * active Bitcoin header view instead.
 */
inline NormalRosterAuthorizationInput
MakeSyntheticNormalRosterAuthorizationInput(
    const ChainLockStatement& statement,
    const RosterAuthorizationPriorState& previous)
{
    NormalRosterAuthorizationInput input;
    input.newest_epoch =
        statement.roster_beacons.active.seeds.back().epoch;
    input.target_height = statement.height;
    input.target_block_hash = statement.block_hash;
    input.predecessor_height = statement.previous_chainlock_height;
    input.predecessor_block_hash =
        statement.previous_chainlock_hash;
    input.authorization_base = statement.roster_authorization_base;
    input.previous = previous;
    input.previous_btcc_cursor = statement.previous_btcc_cursor;
    input.accepted_btcc_cursor = statement.accepted_btcc_cursor;
    input.btcc_advance = statement.btcc_advance;
    input.recovery_authority_source =
        statement.roster_beacons.active.recovery_authority_source;
    if (input.recovery_authority_source !=
        previous.window.active.recovery_authority_source) {
        input.recovery_source_evaluation =
            NormalRosterAuthorizationInput::RecoverySourceEvaluation{
                input.recovery_authority_source, true};
    }
    input.next_snapshot = RosterBeaconSnapshotCoverage{
        input.newest_epoch + 1, statement.previous_chainlock_height + 1,
        {}, false};

    const auto active_range = [](const RosterBeaconSeed& seed) {
        ValidatedRosterBeaconRange range;
        const auto future_height{seed.FutureBTCHeight()};
        if (!future_height) return range;
        range.anchor_hash = seed.anchor_cursor.btc_hash;
        range.anchor_height = seed.anchor_btc_height;
        range.future_hash = seed.future_btc_hash;
        range.future_height = *future_height;
        range.active_tip_height =
            *future_height +
            static_cast<int32_t>(
                ROSTER_BEACON_MIN_FUTURE_CONFIRMATIONS) -
            1;
        range.is_active = true;
        return range;
    };

    if (statement.roster_transition ==
        RosterAuthorizationTransitionKind::ROTATE) {
        if (previous.window.next.IsReady()) {
            input.ready_rotation = active_range(previous.window.next);
        } else if (previous.window.next.state ==
                   RosterBeaconState::PENDING) {
            input.pending_reveal = active_range(
                statement.roster_beacons.active.seeds.back());
        }
    } else if (statement.roster_transition ==
               RosterAuthorizationTransitionKind::REVEAL) {
        input.pending_reveal = active_range(statement.roster_beacons.next);
    }

    const bool observed_next{
        (statement.roster_transition ==
             RosterAuthorizationTransitionKind::OBSERVE ||
         statement.roster_transition ==
             RosterAuthorizationTransitionKind::ROTATE) &&
        statement.roster_beacons.next.state ==
            RosterBeaconState::PENDING};
    if (observed_next) {
        input.next_snapshot.height = input.authorization_base.height;
        input.next_snapshot.hash = input.authorization_base.block_hash;
        input.next_snapshot.prior_authorization_is_descendant = true;
        input.accepted_anchor = ValidatedRosterBeaconAnchor{
            statement.roster_beacons.next.anchor_cursor,
            statement.roster_beacons.next.anchor_btc_height,
            statement.roster_beacons.next.anchor_btc_height,
            true};
    }
    return input;
}

} // namespace llmq::pq::test

#endif // SYSCOIN_TEST_PQ_TEST_UTIL_H
