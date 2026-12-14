// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/scheduled_wots/hidden_slots.h>
#include <crypto/sha256.h>
#include <llmq/pq_chainlock_verify.h>
#include <llmq/pq_child_key_tree.h>
#include <llmq/pq_hidden_slot_certificate.h>
#include <llmq/pq_hidden_slot_tree.h>
#include <llmq/pq_hidden_slot_proof.h>
#include <llmq/pq_hidden_slot_signer.h>
#include <llmq/pq_chainlock_store.h>
#include <test/util/setup_common.h>
#include <streams.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <numeric>
#include <optional>
#include <vector>

namespace llmq::test {
class HiddenSlotJournalTestAccess {
public:
    static PQSignerJournalResult Record(CPQSignerJournal& journal, const uint256& genesis,
        const uint256& operator_id, const pq::FinalChainLockRecordMetadata& seal)
    {
        return journal.ReconcileDurableAcceptedChainLock(genesis, operator_id, seal);
    }
};
} // namespace llmq::test

using namespace llmq::pq;
namespace crypto = scheduled_wots::hidden;
namespace profile = llmq::pq::hidden_slot;

namespace {

crypto::Hash Bytes(const uint256& value)
{
    crypto::Hash result;
    std::copy(value.begin(), value.end(), result.begin());
    return result;
}

ChainLockStatement Statement(const ChainLockScheduleConfig& schedule, int32_t height)
{
    ChainLockStatement statement;
    statement.child_profile = crypto::PROFILE_ID;
    statement.height = height;
    statement.block_hash = uint256{1};
    statement.previous_chainlock_height = height - static_cast<int32_t>(PQ_CL_PERIOD);
    statement.previous_chainlock_hash = uint256{2};
    statement.quorum_context_hash = uint256{3};
    statement.payment_probation_state_hash = uint256{4};
    statement.roster_transition = RosterAuthorizationTransitionKind::KEEP;
    statement.roster_authorization_base = {statement.previous_chainlock_height,
                                           statement.previous_chainlock_hash, uint256{5}};
    statement.roster_authorization_state_hash = uint256{6};
    const auto active{ActiveEpochsAtHeight(schedule, height).value()};
    for (size_t i{0}; i < active.size(); ++i) {
        auto& beacon{statement.roster_beacons.active.seeds[i]};
        beacon.state = RosterBeaconState::READY;
        beacon.epoch = active[i].epoch;
        beacon.anchor_cursor = {active[i].base_height, uint256{7}, uint256{8}};
        beacon.anchor_btc_height = 800'000 + static_cast<int32_t>(i);
        beacon.future_btc_hash = uint256{9};
    }
    statement.roster_beacons.active.recovery_authority_source.normal_beacon =
        statement.roster_beacons.active.seeds.back();
    statement.roster_beacons.next.epoch = active.back().epoch + 1;
    return statement;
}

uint256 OuterRoot(const ChildKeyTreeConfig& cfg, uint32_t epoch, const crypto::Hash& epoch_root,
                  const profile::OuterPath& path)
{
    auto node{GetChildKeyTreeLeafHash(cfg, epoch, epoch_root)};
    auto position{cfg.IndexForEpoch(epoch).value()};
    for (size_t i{0}; i < path.size(); ++i) {
        const auto level{static_cast<uint16_t>(i + 1)};
        node = (position & 1U) ? GetChildKeyTreeNodeHash(cfg, level, path[i], node)
                               : GetChildKeyTreeNodeHash(cfg, level, node, path[i]);
        position >>= 1;
    }
    return node;
}

struct Fixture {
    ChainLockScheduleConfig chain{MakeChainLockScheduleConfig(0).value()};
    PaymentAuditScheduleConfig audit{chain, BTCCScheduleConfig{.candidate_origin = 865}};
    profile::FrozenAuthority authority;
    crypto::Hash master{};
    crypto::Context context;
    std::optional<crypto::EpochTree> tree;
    profile::OuterPath outer{};

    explicit Fixture(uint32_t first_epoch = 7, uint32_t generation = 3)
    {
        // A mixed left/right production-depth path. Epoch is a multiple of five
        // so this active roster sees all 231 ordinary ChainLock slots.
        authority.epoch = 42'320;
        authority.profile = crypto::PROFILE_ID;
        authority.operator_id = uint256{11};
        authority.quorum_base_hash = uint256{12};
        authority.member_index = 37;
        auto& cfg{authority.tree};
        cfg.genesis_hash = uint256{13};
        cfg.generation = generation;
        cfg.first_epoch = first_epoch;
        cfg.depth = CHILD_KEY_TREE_DEPTH;
        cfg.profile = crypto::PROFILE_ID;
        cfg.tree_id = GetChildKeyTreeId(cfg.genesis_hash, authority.operator_id,
                                        cfg.generation, cfg.first_epoch).value();
        context = {Bytes(cfg.genesis_hash), Bytes(authority.operator_id), Bytes(cfg.tree_id),
                   cfg.generation, authority.epoch};
        std::iota(master.begin(), master.end(), uint8_t{0x41});
        tree = crypto::EpochTree::Build(master, context);
        BOOST_REQUIRE(tree);
        // Sibling subtrees are opaque to a receiver. Construct a commitment
        // independently of the adapter using the branch's actual outer hashes.

        for (size_t i{0}; i < outer.size(); ++i) {
            outer[i] = uint256{static_cast<uint8_t>(20 + i)};
        }
        authority.outer_root = OuterRoot(cfg, authority.epoch, tree->Root(), outer);
    }

    ChainLockShareTranscript ChainVote(uint8_t slot) const
    {
        const auto targets{EligibleTargetsForEpoch(chain, authority.epoch).value()};
        const auto height{targets.first_height + slot * static_cast<int32_t>(chain.chainlock_period)};
        return {Statement(chain, height), authority.epoch, authority.quorum_base_hash,
                authority.member_index, authority.operator_id};
    }

    PaymentAuditShareTranscript AuditVote(uint8_t slot) const
    {
        const auto subject{static_cast<uint32_t>(authority.epoch + slot -
                                                SCHEDULED_WOTS_PAYMENT_AUDIT_LEAF_BASE - 1)};
        const auto schedule{BuildPaymentAuditEpochSchedule(audit, subject).value()};
        PaymentAuditCommitment commitment;
        commitment.child_profile = crypto::PROFILE_ID;
        commitment.subject_epoch = subject;
        commitment.subject_quorum_base_hash = uint256{40};
        commitment.subject_descriptor_hash = uint256{41};
        commitment.subject_valid_members.fill(0xff);
        commitment.seed = {subject,
                           {schedule.anchor_height, uint256{42},
                            {schedule.anchor_height, uint256{43}, uint256{44}}, BTCCAdvance::ADVANCE},
                           800'000, 800'000 + PAYMENT_AUDIT_FUTURE_BTC_HEIGHT_DELTA, uint256{45}};
        const auto round{SelectPaymentAuditRound(audit, schedule, authority.tree.genesis_hash,
                                                 commitment.subject_descriptor_hash, commitment.seed).value()};
        commitment.selected_row = round.selected_row;
        commitment.response_height = round.response_height;
        commitment.deadline_height = round.deadline_height;
        commitment.seal_height = round.seal_height;
        commitment.response_chainlock_logical_id = uint256{46};
        const auto seal{Statement(chain, round.seal_height)};
        commitment.previous_probation_state_hash = seal.payment_probation_state_hash;
        QuorumBitmap observations{};
        observations[0] = 0x03;
        return {{commitment, seal}, observations, authority.epoch, authority.quorum_base_hash,
                authority.member_index, authority.operator_id};
    }

    profile::FullProof MakeProof(const profile::ShareBinding& binding) const
    {
        BOOST_REQUIRE(binding.SigningContext() == context);
        const auto body{crypto::Sign(master, context, binding.Slot(), Bytes(authority.outer_root),
                                     binding.Message()).value()};
        return {body, tree->Path(binding.Slot()).value(), outer};
    }

    profile::PairCache Cache() const
    {
        return profile::PairCache::Build(authority, {tree->Pairs(), outer}).value();
    }
};

struct MemberFixture {
    profile::FrozenAuthority authority;
    crypto::Context context;
    crypto::Hash master;
    crypto::InnerPath inner;
    profile::PairDescriptor descriptor;
};

// Build one real WOTS key for the assigned slot. All unvisited siblings are
// opaque test commitments, except for protocol-defined padding, which PairTree
// constructs exactly as the receiver does.
MemberFixture CertificateMember(const uint256& genesis, uint16_t member_index,
                                const QuorumDescriptor& roster, uint8_t slot)
{
    MemberFixture member{};
    auto& authority{member.authority};
    auto& cfg{authority.tree};
    authority.operator_id = TaggedHash("TEST_HIDDEN_OPERATOR", genesis, roster.epoch, member_index);
    authority.profile = crypto::PROFILE_ID;
    authority.epoch = roster.epoch;
    authority.quorum_base_hash = roster.base_hash;
    authority.member_index = member_index;
    cfg.genesis_hash = genesis;
    cfg.generation = 1;
    cfg.first_epoch = 0;
    cfg.depth = CHILD_KEY_TREE_DEPTH;
    cfg.profile = crypto::PROFILE_ID;
    cfg.tree_id = GetChildKeyTreeId(genesis, authority.operator_id, cfg.generation, cfg.first_epoch).value();
    member.context = {Bytes(genesis), Bytes(authority.operator_id), Bytes(cfg.tree_id), cfg.generation, roster.epoch};
    member.master = Bytes(TaggedHash("TEST_HIDDEN_MASTER", genesis, roster.epoch, member_index));
    const auto leaf{crypto::PublicLeaf(member.master, member.context, slot).value()};
    const auto neighbor{Bytes(TaggedHash("TEST_HIDDEN_NEIGHBOR", genesis, roster.epoch, member_index))};
    auto& desc{member.descriptor};
    for (size_t i{0}; i < desc.pairs.size(); ++i) {
        desc.pairs[i] = Bytes(TaggedHash("TEST_HIDDEN_OPAQUE_PAIR", genesis, roster.epoch, member_index,
                                        static_cast<uint16_t>(i)));
    }
    const uint32_t pair{slot / 2U};
    desc.pairs[pair] = (slot & 1U) ? crypto::PairRoot(member.context, pair, neighbor, leaf)
                                   : crypto::PairRoot(member.context, pair, leaf, neighbor);
    const auto tree{crypto::PairTree::Build(member.context, desc.pairs)};
    member.inner.front() = neighbor;
    const auto path{tree.Path(pair).value()};
    std::copy(path.begin(), path.end(), member.inner.begin() + 1);
    for (size_t i{0}; i < desc.outer.size(); ++i) {
        desc.outer[i] = uint256{static_cast<uint8_t>(31 + i)};
    }
    authority.outer_root = OuterRoot(cfg, roster.epoch, tree.Root(), desc.outer);
    return member;
}

} // namespace

BOOST_AUTO_TEST_SUITE(pq_hidden_slot_tests)

BOOST_AUTO_TEST_CASE(canonical_padding_and_pair_vectors)
{
    // Independent Python hashlib and hmac vectors for the SHA-256 profile.
    crypto::Hash master, outer, message;
    crypto::Context context{{}, {}, {}, 7, 860};
    master.fill(0x11);
    context.genesis.fill(0x22);
    context.operator_id.fill(0x33);
    context.tree_id.fill(0x44);
    outer.fill(0x55);
    message.fill(0x66);
    const auto tree{crypto::EpochTree::Build(master, context)};
    BOOST_REQUIRE(tree);
    BOOST_CHECK_EQUAL(HexStr(tree->Root()), "4a92720fd6e4d52b91b2b28341dd137a37fc0d343e0086b734e50b62f424fa20");
    const auto leaf{crypto::PublicLeaf(master, context, 234)};
    BOOST_REQUIRE(leaf);
    BOOST_CHECK_EQUAL(HexStr(*leaf), "ab8e0f58d8e58300b5f279fc2fec7b0bfb0cbe4f5857b13a7c78befd1941ca08");
    const auto proof{crypto::Sign(master, context, 233, outer, message)};
    BOOST_REQUIRE(proof);
    crypto::Hash digest;
    CSHA256().Write(proof->data(), proof->size()).Finalize(digest.data());
    BOOST_CHECK_EQUAL(HexStr(digest), "c4746ce59d77ef4828836801e5f9dff47b581f840a93c82133592c350e7bcf2b");
    const auto recovered{crypto::RecoverLeaf(context, 233, outer, message, *proof)};
    BOOST_REQUIRE(recovered);
    const auto path{tree->Path(233)};
    BOOST_REQUIRE(path);
    BOOST_CHECK(crypto::RootFromPath(context, 233, *recovered, *path) == tree->Root());
}

BOOST_FIXTURE_TEST_CASE(registration_tree_derives_each_epoch_and_authenticates_its_profile, BasicTestingSetup)
{
    const uint256 genesis{12}, operator_id{35};
    ChildKeyTreeConfig cfg{genesis, GetChildKeyTreeId(genesis, operator_id, 1, 19).value(),
                           1, 19, 2, crypto::PROFILE_ID};
    crypto::Hash master{};
    std::iota(master.begin(), master.end(), uint8_t{13});
    const auto registered{profile::BuildRegistrationTree(master, operator_id, cfg, 2)};
    BOOST_REQUIRE(registered);
    auto legacy_cfg{cfg};
    legacy_cfg.profile = CHILD_SCHEDULED_WOTS_SHAKE_128_V1;
    BOOST_CHECK(!profile::BuildRegistrationTree(master, operator_id, legacy_cfg));
    const auto cache_path{m_path_root / "hidden-slot-tree.dat"};
    BOOST_REQUIRE(registered->Save(cache_path));
    const auto restored{ChildKeyTree::Load(cache_path, cfg, registered->GetRoot())};
    BOOST_REQUIRE(restored);
    BOOST_CHECK(!ChildKeyTree::Load(cache_path, legacy_cfg, registered->GetRoot()));
    for (uint32_t offset{0}; offset < cfg.LeafCount(); ++offset) {
        const uint32_t epoch{cfg.first_epoch + offset};
        const crypto::Context context{Bytes(genesis), Bytes(operator_id), Bytes(cfg.tree_id), cfg.generation, epoch};
        const auto inner{crypto::EpochTree::Build(master, context).value()};
        const auto proof{registered->GetProof(inner.Root(), epoch)};
        BOOST_REQUIRE(proof);
        const auto restored_proof{restored->GetProof(inner.Root(), epoch)};
        BOOST_REQUIRE(restored_proof);
        BOOST_CHECK(restored_proof->siblings == proof->siblings);
        BOOST_CHECK(VerifyChildKeyTreeProof(cfg, registered->GetRoot(), epoch, *proof));
        BOOST_CHECK(!VerifyChildKeyTreeProof(legacy_cfg, registered->GetRoot(), epoch, *proof));
        BOOST_CHECK(!registered->GetProof(inner.Root(), cfg.first_epoch + ((offset + 1) % cfg.LeafCount())));
    }
    std::atomic<bool> cancelled{true};
    cfg.depth = CHILD_KEY_TREE_DEPTH;
    BOOST_CHECK(!profile::BuildRegistrationTree(master, operator_id, cfg, 2, &cancelled));
}

BOOST_AUTO_TEST_CASE(cold_and_compact_reconstruct_the_same_witness_across_purposes)
{
    Fixture fixture;
    const auto vote{fixture.ChainVote(230)};
    const auto audit{fixture.AuditVote(231)};
    const auto chain_binding{profile::MakeBinding(fixture.authority, fixture.chain, vote).value()};
    const auto audit_binding{profile::MakeBinding(fixture.authority, fixture.audit, audit).value()};
    BOOST_REQUIRE_EQUAL(chain_binding.Slot(), 230);
    BOOST_REQUIRE_EQUAL(audit_binding.Slot(), 231);
    BOOST_CHECK(chain_binding.Message() == Bytes(GetChainLockShareHash(fixture.authority.tree.genesis_hash, vote)));
    BOOST_CHECK(audit_binding.Message() == Bytes(GetPaymentAuditShareHash(fixture.authority.tree.genesis_hash, audit)));
    const auto full{fixture.MakeProof(chain_binding)};
    const auto audit_full{fixture.MakeProof(audit_binding)};
    BOOST_REQUIRE(profile::VerifyFull(chain_binding, full));
    BOOST_REQUIRE(profile::VerifyFull(audit_binding, audit_full));
    BOOST_CHECK(!profile::VerifyFull(chain_binding, audit_full));
    BOOST_CHECK(!profile::VerifyFull(audit_binding, full));
    BOOST_CHECK(!std::equal(full.body.end() - 16, full.body.end(), audit_full.body.end() - 16));

    auto cache{fixture.Cache()};
    BOOST_REQUIRE(cache.NeedsSibling(230));
    BOOST_CHECK(!cache.Expand(chain_binding, full.body, std::nullopt));
    auto wrong_sibling{full.inner.front()};
    wrong_sibling[0] ^= 1;
    BOOST_CHECK(!cache.Expand(chain_binding, full.body, wrong_sibling));
    BOOST_CHECK(cache.NeedsSibling(230));
    const auto warm{cache.Expand(chain_binding, full.body, full.inner.front())};
    BOOST_REQUIRE(warm);
    BOOST_CHECK(*warm == full);
    BOOST_CHECK(!cache.NeedsSibling(231));
    const auto adjacent{cache.Expand(audit_binding, audit_full.body, std::nullopt)};
    BOOST_REQUIRE(adjacent);
    BOOST_CHECK(*adjacent == audit_full);
    // A payment-audit opening can arrive before the corresponding ChainLock.
    auto audit_first{fixture.Cache()};
    BOOST_CHECK(audit_first.Expand(audit_binding, audit_full.body, audit_full.inner.front()) == audit_full);
    BOOST_CHECK(!audit_first.NeedsSibling(230));
    BOOST_CHECK(audit_first.Expand(chain_binding, full.body, std::nullopt) == full);
    DataStream cold_bytes, warm_bytes;
    cold_bytes << audit_full;
    warm_bytes << *adjacent;
    BOOST_CHECK_EQUAL(cold_bytes.size(), 1360U);
    BOOST_CHECK(std::equal(cold_bytes.begin(), cold_bytes.end(), warm_bytes.begin(), warm_bytes.end()));
    profile::FullProof decoded;
    cold_bytes >> decoded;
    BOOST_CHECK(cold_bytes.empty());
    BOOST_CHECK(decoded == audit_full);

    auto changed_vote{vote};
    changed_vote.statement.block_hash = uint256{77};
    const auto wrong_statement{profile::MakeBinding(fixture.authority, fixture.chain, changed_vote).value()};
    BOOST_CHECK(!profile::VerifyFull(wrong_statement, full));
    BOOST_CHECK(!cache.Expand(wrong_statement, full.body, std::nullopt));
    auto changed_report{audit};
    changed_report.reporter_observed_members[0] ^= 1;
    const auto wrong_report{profile::MakeBinding(fixture.authority, fixture.audit, changed_report).value()};
    BOOST_CHECK(!profile::VerifyFull(wrong_report, audit_full));
    BOOST_CHECK(!cache.Expand(wrong_report, audit_full.body, std::nullopt));
    BOOST_CHECK(cache.Expand(audit_binding, audit_full.body, std::nullopt) == adjacent);
}

BOOST_AUTO_TEST_CASE(last_slot_and_invalid_authority)
{
    // Exercise the opposite outer-path parity to the previous test.
    Fixture fixture{8};
    const auto vote{fixture.AuditVote(234)};
    const auto binding{profile::MakeBinding(fixture.authority, fixture.audit, vote).value()};
    const auto proof{fixture.MakeProof(binding)};
    BOOST_REQUIRE(profile::VerifyFull(binding, proof));
    auto cache{fixture.Cache()};
    BOOST_CHECK(!cache.NeedsSibling(234));
    BOOST_CHECK(cache.Expand(binding, proof.body, std::nullopt) == proof);
    BOOST_CHECK(!crypto::Sign(fixture.master, fixture.context, 235, binding.OuterRoot(), binding.Message()));
    BOOST_CHECK(!fixture.tree->Path(235));

    auto changed_proof{proof};
    changed_proof.outer.back().begin()[0] ^= 1;
    BOOST_CHECK(!profile::VerifyFull(binding, changed_proof));

    auto different_root{fixture.authority};
    different_root.outer_root.begin()[0] ^= 1;
    const auto wrong_root{profile::MakeBinding(different_root, fixture.audit, vote).value()};
    BOOST_CHECK(!profile::VerifyFull(wrong_root, proof));
    // Even before path verification, the frozen root affects the WOTS digest.
    const auto leaf{crypto::RecoverLeaf(binding.SigningContext(), binding.Slot(), binding.OuterRoot(),
                                        binding.Message(), proof.body)};
    const auto other_leaf{crypto::RecoverLeaf(wrong_root.SigningContext(), wrong_root.Slot(),
                                              wrong_root.OuterRoot(), wrong_root.Message(), proof.body)};
    BOOST_REQUIRE(leaf && other_leaf);
    BOOST_CHECK(*leaf != *other_leaf);
    BOOST_CHECK(!cache.Expand(wrong_root, proof.body, std::nullopt));
    auto descriptor{profile::PairDescriptor{fixture.tree->Pairs(), fixture.outer}};
    DataStream descriptor_bytes;
    descriptor_bytes << descriptor;
    BOOST_CHECK_EQUAL(descriptor_bytes.size(), crypto::PAIR_COUNT * 32 + CHILD_KEY_TREE_DEPTH * 32);
    profile::PairDescriptor decoded_descriptor;
    descriptor_bytes >> decoded_descriptor;
    BOOST_CHECK(descriptor_bytes.empty());
    BOOST_CHECK(decoded_descriptor.pairs == descriptor.pairs);
    BOOST_CHECK(decoded_descriptor.outer == descriptor.outer);
    BOOST_CHECK(!profile::PairCache::Build(different_root, descriptor));
    for (uint16_t old_profile : {uint16_t{0}, CHILD_SCHEDULED_WOTS_SHAKE_128_V1, uint16_t{2}, uint16_t{0x8003}}) {
        auto wrong_profile{fixture.authority};
        wrong_profile.profile = old_profile;
        BOOST_CHECK(!profile::MakeBinding(wrong_profile, fixture.audit, vote));
        BOOST_CHECK(!profile::PairCache::Build(wrong_profile, descriptor));
    }
    descriptor.pairs.back()[0] ^= 1;
    BOOST_CHECK(!profile::PairCache::Build(fixture.authority, descriptor));

    auto changed_vote{vote};
    ++changed_vote.member_index;
    BOOST_CHECK(!profile::MakeBinding(fixture.authority, fixture.audit, changed_vote));
    changed_vote = vote;
    changed_vote.statement.commitment.child_profile = CHILD_SCHEDULED_WOTS_SHAKE_128_V1;
    BOOST_CHECK(!profile::MakeBinding(fixture.authority, fixture.audit, changed_vote));
    auto other_tree{fixture.authority};
    ++other_tree.tree.generation;
    BOOST_CHECK(!profile::MakeBinding(other_tree, fixture.audit, vote));
}

BOOST_AUTO_TEST_CASE(all_801_independent_signatures_reconstruct_one_exact_certificate)
{
    const uint256 genesis{83};
    const auto schedule{MakeChainLockScheduleConfig(0).value()};
    const int32_t height{1445};
    auto statement{Statement(schedule, height)};
    const auto epochs{ActiveEpochsAtHeight(schedule, height).value()};
    FrozenQuorumRosters rosters{};
    std::array<QuorumDescriptor, ACTIVE_QUORUMS> descriptors;
    ChainLockSignerBitmaps signers{};
    std::vector<MemberFixture> members;
    members.reserve(FINAL_SIGNATURE_COUNT);
    for (size_t roster_index{0}; roster_index < rosters.size(); ++roster_index) {
        auto& roster{rosters[roster_index]};
        auto& d{roster.descriptor};
        d.profile = crypto::PROFILE_ID;
        d.epoch = epochs[roster_index].epoch;
        d.base_height = epochs[roster_index].base_height;
        d.base_hash = uint256{static_cast<uint8_t>(91 + roster_index)};
        d.snapshot_height = d.base_height - 1;
        d.snapshot_hash = uint256{static_cast<uint8_t>(101 + roster_index)};
        d.roster_beacon_hash = uint256{static_cast<uint8_t>(111 + roster_index)};
        d.valid_members.fill(0xff);
        d.valid_count = QUORUM_SIZE;
        const auto slot{ChainLockLeafIndex(schedule, d.epoch, height).value()};
        for (uint16_t i{0}; i < QUORUM_SIZE; ++i) {
            auto& entry{roster.members[i]};
            entry.pro_tx_hash = TaggedHash("TEST_HIDDEN_OPERATOR", genesis, d.epoch, i);
            ChildKeyTreeCommitment commitment;
            commitment.profile = crypto::PROFILE_ID;
            commitment.generation = 1;
            commitment.tree_id = GetChildKeyTreeId(genesis, entry.pro_tx_hash, 1, 0).value();
            if (roster_index < REQUIRED_QUORUMS && i < QUORUM_THRESHOLD) {
                const auto& m{members.emplace_back(CertificateMember(genesis, i, d, slot))};
                commitment.root = m.authority.outer_root;
                signers[roster_index][i / 8] |= static_cast<uint8_t>(1U << (i % 8));
            } else {
                commitment.root = TaggedHash("TEST_HIDDEN_ABSENT_SIGNER_ROOT", genesis, d.epoch, i);
            }
            entry.eligible = true;
            entry.child_root = FrozenChildRootRecord{entry.pro_tx_hash, 1, d.epoch, commitment};
        }
        d.member_root = ComputeQuorumMemberRoot(genesis, roster);
        d.child_key_root = ComputeQuorumChildKeyRoot(genesis, roster);
        descriptors[roster_index] = d;
    }
    BOOST_REQUIRE_EQUAL(members.size(), FINAL_SIGNATURE_COUNT);
    constexpr uint8_t selected{0b0111};
    BOOST_REQUIRE(AreChainLockSignerBitmapsValid(selected, signers));
    auto& first_member{rosters.front().members.front()};
    auto& registered_profile{first_member.child_root->commitment.profile};
    registered_profile = CHILD_SCHEDULED_WOTS_SHAKE_128_V1;
    BOOST_CHECK(!profile::FrozenAuthority::FromRoster(genesis, rosters.front(), 0));
    registered_profile = crypto::PROFILE_ID;
    rosters.front().descriptor.profile = CHILD_SCHEDULED_WOTS_SHAKE_128_V1;
    BOOST_CHECK(!profile::FrozenAuthority::FromRoster(genesis, rosters.front(), 0));
    rosters.front().descriptor.profile = crypto::PROFILE_ID;
    statement.quorum_context_hash = GetQuorumContextHash(genesis, height, statement.block_hash, descriptors);
    profile::FullCertificate cold{statement, selected, signers, {}};
    std::vector<profile::PairCache> caches;
    std::vector<profile::PairCache*> receivers;
    caches.reserve(members.size());
    for (size_t index{0}; index < members.size(); ++index) {
        const auto& member{members[index]};
        const auto& roster{rosters[index / QUORUM_THRESHOLD]};
        const auto authority{profile::FrozenAuthority::FromRoster(genesis, roster,
                                                                 index % QUORUM_THRESHOLD).value()};
        const ChainLockShareTranscript transcript{statement, authority.epoch, authority.quorum_base_hash,
                                                  authority.member_index, authority.operator_id};
        const auto binding{profile::MakeBinding(authority, schedule, transcript).value()};
        const auto body{crypto::Sign(member.master, member.context, binding.Slot(),
                                     binding.OuterRoot(), binding.Message()).value()};
        const profile::FullProof proof{body, member.inner, member.descriptor.outer};
        BOOST_REQUIRE(profile::VerifyFull(binding, proof));
        receivers.push_back(&caches.emplace_back(profile::PairCache::Build(authority, member.descriptor).value()));
        cold.signatures.push_back(proof);
    }
    const auto offer{profile::Announce(genesis, cold).value()};
    BOOST_CHECK(offer.witness_id == TaggedHash(CHAINLOCK_WITNESS_ID_DOMAIN, genesis, cold));
    const auto full_wire{profile::EncodeFull(cold).value()};
    BOOST_CHECK_EQUAL(full_wire.size(), 1'091'284U);
    BOOST_CHECK(profile::DecodeFull(genesis, schedule, rosters, selected, offer, full_wire) == cold);
    const profile::CompactRequest first_open{offer, signers};
    const auto first_wire{profile::EncodeAdaptive(genesis, cold, first_open).value()};
    BOOST_CHECK_EQUAL(first_wire.size(), 501'748U);
    BOOST_CHECK(profile::DecodeAdaptive(genesis, schedule, rosters, selected, first_open, receivers, first_wire) == cold);

    const profile::CompactRequest warm_request{offer, {}};
    const auto warm_wire{profile::EncodeAdaptive(genesis, cold, warm_request).value()};
    BOOST_CHECK_EQUAL(warm_wire.size(), 476'116U);
    const auto warmed{profile::DecodeAdaptive(genesis, schedule, rosters, selected, warm_request, receivers, warm_wire)};
    BOOST_REQUIRE(warmed);
    BOOST_CHECK(profile::EncodeFull(*warmed).value() == full_wire);

    // Every second signer is freshly enrolled at this receiver. The request
    // pins the exact 400 sibling positions and the canonical witness ID.
    profile::CompactRequest mixed{offer, {}};
    for (size_t index{1}; index < members.size(); index += 2) {
        const auto roster{index / QUORUM_THRESHOLD};
        const auto member{index % QUORUM_THRESHOLD};
        mixed.needed_siblings[roster][member / 8] |= static_cast<uint8_t>(1U << (member % 8));
        caches[index] = profile::PairCache::Build(members[index].authority, members[index].descriptor).value();
    }
    const auto mixed_wire{profile::EncodeAdaptive(genesis, cold, mixed).value()};
    BOOST_CHECK_EQUAL(mixed_wire.size(), 476'116U + 400U * 32U);
    DataStream request_wire;
    request_wire << mixed;
    BOOST_CHECK_EQUAL(request_wire.size(), ChainLockAnnouncement::WIRE_SIZE + ACTIVE_QUORUMS * BITMAP_SIZE);
    profile::CompactRequest decoded_request;
    request_wire >> decoded_request;
    BOOST_CHECK(request_wire.empty());
    BOOST_CHECK(decoded_request.offer == offer);
    BOOST_CHECK(decoded_request.needed_siblings == mixed.needed_siblings);
    auto truncated{mixed_wire};
    truncated.pop_back();
    BOOST_CHECK(!profile::DecodeAdaptive(genesis, schedule, rosters, selected, mixed, receivers, truncated));
    auto trailing{mixed_wire};
    trailing.push_back(0);
    BOOST_CHECK(!profile::DecodeAdaptive(genesis, schedule, rosters, selected, mixed, receivers, trailing));
    auto wrong_signers{mixed};
    // Exchange two bits, retaining the legal count but changing signer identity.
    wrong_signers.offer.signer_bitmaps[0][0] ^= 1;
    wrong_signers.offer.signer_bitmaps[0][QUORUM_THRESHOLD / 8] ^= static_cast<uint8_t>(1U << (QUORUM_THRESHOLD % 8));
    BOOST_CHECK(!profile::EncodeAdaptive(genesis, cold, wrong_signers));
    BOOST_CHECK(!profile::DecodeAdaptive(genesis, schedule, rosters, selected, wrong_signers, receivers, mixed_wire));
    auto wrong_witness{mixed};
    wrong_witness.offer.witness_id.begin()[0] ^= 1;
    BOOST_CHECK(!profile::EncodeAdaptive(genesis, cold, wrong_witness));
    BOOST_CHECK(!profile::DecodeAdaptive(genesis, schedule, rosters, selected, wrong_witness, receivers, mixed_wire));
    BOOST_CHECK(!profile::DecodeFull(genesis, schedule, rosters, selected, wrong_witness.offer, full_wire));
    BOOST_CHECK(!profile::DecodeAdaptive(genesis, schedule, rosters, 0b1011, decoded_request, receivers, mixed_wire));
    const auto reconstructed{profile::DecodeAdaptive(genesis, schedule, rosters, selected, mixed, receivers, mixed_wire)};
    BOOST_REQUIRE(reconstructed);
    BOOST_CHECK(profile::EncodeFull(*reconstructed).value() == full_wire);
    BOOST_CHECK(profile::Announce(genesis, *reconstructed).value().witness_id == offer.witness_id);
}

BOOST_FIXTURE_TEST_CASE(journal_preserves_physical_slot_across_roots_and_restart, BasicTestingSetup)
{
    using Journal = llmq::CPQSignerJournal;
    using Outcome = llmq::PQSignerJournalOutcome;
    Fixture fixture;
    const auto vote{fixture.ChainVote(230)};
    const auto path{fixture.tree->Path(230).value()};
    const auto db{m_path_root / "hidden_chainlock"};
    std::optional<crypto::Body> body;
    {
        Journal journal{db, 1 << 20, {}, crypto::PROFILE_ID};
        auto wrong_master{fixture.master};
        wrong_master.front() ^= 1;
        const auto wrong{profile::SignChainLock(journal, wrong_master, fixture.authority,
            fixture.chain, vote, path, fixture.outer, std::nullopt)};
        BOOST_CHECK(wrong.outcome == Outcome::INVALID_ARGUMENT && !wrong.body);
        const auto first{profile::SignChainLock(journal, fixture.master, fixture.authority,
            fixture.chain, vote, path, fixture.outer, std::nullopt)};
        BOOST_REQUIRE(first.outcome == Outcome::STORED && first.body);
        body = first.body;
        const auto binding{profile::MakeBinding(fixture.authority, fixture.chain, vote).value()};
        BOOST_REQUIRE(profile::VerifyFull(binding, {*body, path, fixture.outer}));
    }
    {
        Journal other_profile{db, 1 << 20, {}, CHILD_SCHEDULED_WOTS_SHAKE_128_V1};
        BOOST_CHECK(!other_profile.IsHealthy());
    }
    Journal journal{db, 1 << 20, {}, crypto::PROFILE_ID};
    const auto expected{journal.GetBranchLock(fixture.authority.tree.genesis_hash,
        fixture.authority.operator_id, vote.statement.height)};
    BOOST_REQUIRE(expected);
    const auto replay{profile::SignChainLock(journal, fixture.master, fixture.authority,
        fixture.chain, vote, path, fixture.outer, expected)};
    BOOST_REQUIRE(replay.outcome == Outcome::REPLAY && replay.body == body);

    // The same physical secret and epoch root can appear under another valid
    // outer tree. It must conflict with this leaf's already signed transcript.
    auto replacement_path{fixture.outer};
    replacement_path[3].begin()[0] ^= 1;
    auto replacement{fixture.authority};
    replacement.outer_root = OuterRoot(replacement.tree, replacement.epoch, fixture.tree->Root(), replacement_path);
    const auto refused{profile::SignChainLock(journal, fixture.master, replacement,
        fixture.chain, vote, path, replacement_path, expected)};
    BOOST_CHECK(refused.outcome == Outcome::CONFLICT && !refused.body);
    auto conflicting_vote{vote};
    conflicting_vote.statement.block_hash = uint256{222};
    const auto changed{profile::SignChainLock(journal, fixture.master, fixture.authority,
        fixture.chain, conflicting_vote, path, fixture.outer, expected)};
    BOOST_CHECK(changed.outcome == Outcome::BRANCH_CONFLICT && !changed.body);
}

BOOST_FIXTURE_TEST_CASE(rotation_keeps_frozen_tree_replay_and_the_height_lock, BasicTestingSetup)
{
    using Outcome = llmq::PQSignerJournalOutcome;
    Fixture original{7, 3}, rotated{7, 4};
    const auto vote{original.ChainVote(230)};
    const auto seal{llmq::PQSignerBranchLock{vote.statement.height, vote.statement.block_hash,
        GetLogicalChainLockId(original.authority.tree.genesis_hash, vote.statement)}};
    const auto db{m_path_root / "hidden_rotation"};
    std::optional<crypto::Body> before;
    {
        llmq::CPQSignerJournal journal{db};
        auto first{profile::SignChainLock(journal, original.master, original.authority, original.chain,
            vote, original.tree->Path(230).value(), original.outer, std::nullopt)};
        BOOST_REQUIRE(first.outcome == Outcome::STORED && first.body);
        before = first.body;
    }
    llmq::CPQSignerJournal journal{db};
    auto replacement_vote{vote};
    replacement_vote.statement.block_hash = uint256{99};
    auto denied{profile::SignChainLock(journal, rotated.master, rotated.authority, rotated.chain,
        replacement_vote, rotated.tree->Path(230).value(), rotated.outer, seal)};
    BOOST_CHECK(denied.outcome == Outcome::BRANCH_CONFLICT && !denied.body);
    const auto same_height{profile::SignChainLock(journal, rotated.master, rotated.authority, rotated.chain,
        vote, rotated.tree->Path(230).value(), rotated.outer, seal)};
    BOOST_REQUIRE(same_height.outcome == Outcome::STORED && same_height.body != before);
    const auto old_replay{profile::SignChainLock(journal, original.master, original.authority, original.chain,
        vote, original.tree->Path(230).value(), original.outer, seal)};
    BOOST_CHECK(old_replay.outcome == Outcome::REPLAY && old_replay.body == before);
}

BOOST_FIXTURE_TEST_CASE(reserved_hidden_slot_remains_consumed_after_restart, BasicTestingSetup)
{
    using Outcome = llmq::PQSignerJournalOutcome;
    Fixture fixture;
    const auto vote{fixture.ChainVote(230)};
    const auto binding{profile::MakeBinding(fixture.authority, fixture.chain, vote).value()};
    const auto key{profile::JournalKey(fixture.authority, binding.Slot(), vote.statement.height)};
    const auto replay_hash{TaggedHash("SYS_PQ_HIDDEN_SLOT_REPLAY_V1", key.genesis_hash, key,
                                      fixture.authority.outer_root, binding.Message())};
    const llmq::PQSignerBranchLock branch{vote.statement.height, vote.statement.block_hash,
        GetLogicalChainLockId(key.genesis_hash, vote.statement)};
    const auto db{m_path_root / "hidden_interrupted_signing"};
    {
        llmq::CPQSignerJournal journal{db, 1 << 20, {}, crypto::PROFILE_ID};
        BOOST_REQUIRE(journal.Reserve(key, replay_hash, branch, std::nullopt).outcome == Outcome::RESERVED);
        // Reopen at the exact durable boundary before the signed row exists.
    }
    llmq::CPQSignerJournal reopened{db, 1 << 20, {}, crypto::PROFILE_ID};
    const auto result{profile::SignChainLock(reopened, fixture.master, fixture.authority, fixture.chain,
        vote, fixture.tree->Path(binding.Slot()).value(), fixture.outer, branch)};
    BOOST_CHECK(result.outcome == Outcome::CONSUMED);
    BOOST_CHECK(!result.body);
}

BOOST_FIXTURE_TEST_CASE(corrupt_persisted_replay_latches_journal_failure, BasicTestingSetup)
{
    using Outcome = llmq::PQSignerJournalOutcome;
    Fixture fixture;
    const auto vote{fixture.ChainVote(230)};
    const auto binding{profile::MakeBinding(fixture.authority, fixture.chain, vote).value()};
    const auto key{profile::JournalKey(fixture.authority, binding.Slot(), vote.statement.height)};
    const auto replay_hash{TaggedHash("SYS_PQ_HIDDEN_SLOT_REPLAY_V1", key.genesis_hash, key,
                                      fixture.authority.outer_root, binding.Message())};
    const llmq::PQSignerBranchLock branch{vote.statement.height, vote.statement.block_hash,
        GetLogicalChainLockId(key.genesis_hash, vote.statement)};
    const auto db{m_path_root / "hidden_corrupt_replay"};
    {
        llmq::CPQSignerJournal journal{db};
        BOOST_REQUIRE(journal.Reserve(key, replay_hash, branch, std::nullopt).outcome == Outcome::RESERVED);
        auto damaged{fixture.MakeProof(binding).body};
        damaged.back() ^= 1;
        BOOST_REQUIRE(journal.StoreSignature(key, replay_hash, damaged).outcome == Outcome::STORED);
    }
    std::vector<std::string> failures;
    llmq::CPQSignerJournal reopened{db, 1 << 20, [&](const std::string& reason) { failures.push_back(reason); }};
    const auto result{profile::SignChainLock(reopened, fixture.master, fixture.authority, fixture.chain,
        vote, fixture.tree->Path(binding.Slot()).value(), fixture.outer, branch)};
    BOOST_CHECK(result.outcome == Outcome::CORRUPT && !result.body);
    BOOST_CHECK(!reopened.IsHealthy());
    const auto next{fixture.ChainVote(229)};
    const auto refused{profile::SignChainLock(reopened, fixture.master, fixture.authority, fixture.chain,
        next, fixture.tree->Path(229).value(), fixture.outer, std::nullopt)};
    BOOST_CHECK(refused.outcome == Outcome::CORRUPT && !refused.body);
    BOOST_REQUIRE_EQUAL(failures.size(), 1U);
    BOOST_CHECK(failures.front().find("stored signature") != std::string::npos);
}

BOOST_FIXTURE_TEST_CASE(journal_pins_audit_seal_and_observed_members, BasicTestingSetup)
{
    using Outcome = llmq::PQSignerJournalOutcome;
    Fixture fixture;
    const auto audit{fixture.AuditVote(231)};
    const auto path{fixture.tree->Path(231).value()};
    const auto db{m_path_root / "hidden_audit"};
    const auto& genesis{fixture.authority.tree.genesis_hash};
    const auto& seal{audit.statement.seal_statement};
    const FinalChainLockRecordMetadata sealed{GetLogicalChainLockId(genesis, seal), uint256{98}, seal};
    const auto sign = [&](llmq::CPQSignerJournal& journal, const PaymentAuditShareTranscript& report) {
        return profile::SignPaymentAudit(journal, fixture.master, fixture.authority,
            fixture.audit, report, path, fixture.outer);
    };
    std::optional<crypto::Body> before;
    {
        llmq::CPQSignerJournal journal{db};
        const auto before_seal{sign(journal, audit)};
        BOOST_CHECK(before_seal.outcome == Outcome::BRANCH_CONFLICT && !before_seal.body);
        const auto accepted{llmq::test::HiddenSlotJournalTestAccess::Record(journal, genesis, fixture.authority.operator_id, sealed)};
        BOOST_REQUIRE(accepted.outcome == Outcome::CERTIFICATE_RECORDED);
        const auto first{sign(journal, audit)};
        BOOST_REQUIRE(first.outcome == Outcome::STORED && first.body);
        before = first.body;
        const auto binding{profile::MakeBinding(fixture.authority, fixture.audit, audit).value()};
        BOOST_CHECK(profile::VerifyFull(binding, {*first.body, path, fixture.outer}));
    }
    llmq::CPQSignerJournal reopened{db};
    const auto replay{sign(reopened, audit)};
    BOOST_CHECK(replay.outcome == Outcome::REPLAY && replay.body == before);
    auto wrong_seal{audit};
    wrong_seal.statement.seal_statement.block_hash = uint256{77};
    BOOST_CHECK(sign(reopened, wrong_seal).outcome == Outcome::BRANCH_CONFLICT);
    auto changed{audit};
    changed.reporter_observed_members[0] ^= 1;
    const auto refused{sign(reopened, changed)};
    BOOST_CHECK(refused.outcome == Outcome::CONFLICT && !refused.body);
    auto replacement_path{fixture.outer};
    replacement_path.front().begin()[0] ^= 1;
    auto rerooted{fixture.authority};
    rerooted.outer_root = OuterRoot(rerooted.tree, rerooted.epoch, fixture.tree->Root(), replacement_path);
    const auto replaced{profile::SignPaymentAudit(reopened, fixture.master, rerooted,
        fixture.audit, audit, path, replacement_path)};
    BOOST_CHECK(replaced.outcome == Outcome::CONFLICT && !replaced.body);
}

BOOST_AUTO_TEST_SUITE_END()
