// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/pq_chainlock_store.h>
#include <llmq/pq_scheduled_signer.h>
#include <test/pq_test_util.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <numeric>

namespace llmq::test {
class ScheduledShareJournalTestAccess {
public:
    static PQSignerJournalResult Record(CPQSignerJournal& journal, const uint256& genesis,
        const uint256& operator_id, const pq::FinalChainLockRecordMetadata& seal)
    {
        return journal.ReconcileDurableAcceptedChainLock(genesis, operator_id, seal);
    }
};
} // namespace llmq::test

using namespace llmq::pq;
namespace profile = llmq::pq::scheduled_share;

namespace {

ChainLockStatement Statement(const ChainLockScheduleConfig& schedule, int32_t height)
{
    ChainLockStatement statement;
    statement.child_profile = CHILD_SHRINCS_V1;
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

uint256 OuterRoot(const ChildKeyTreeConfig& cfg, uint32_t epoch, const ChildPublicKey& epoch_root,
                  const std::array<uint256, CHILD_KEY_TREE_DEPTH>& path)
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
    ChainLockMasterSeed master{};
    ChildKeyProof proof;

    explicit Fixture(uint32_t first_epoch = 7, uint32_t generation = 3)
    {
        // A mixed left/right production-depth path. Epoch is a multiple of five
        // so this active roster sees all 231 ordinary ChainLock slots.
        authority.epoch = 42'320;
        authority.profile = CHILD_SHRINCS_V1;
        authority.operator_id = uint256{11};
        authority.quorum_base_hash = uint256{12};
        authority.member_index = 37;
        auto& cfg{authority.tree};
        cfg.genesis_hash = uint256{13};
        cfg.generation = generation;
        cfg.first_epoch = first_epoch;
        cfg.depth = CHILD_KEY_TREE_DEPTH;
        cfg.profile = CHILD_SHRINCS_V1;
        cfg.tree_id = GetChildKeyTreeId(cfg.genesis_hash, authority.operator_id,
                                        cfg.generation, cfg.first_epoch).value();
        std::iota(master.begin(), master.end(), uint8_t{0x41});
        proof.public_key = DeriveCommittedChildPublicKey(master, cfg.genesis_hash, cfg.tree_id,
                                                         generation, authority.epoch).value();
        for (size_t i{0}; i < proof.siblings.size(); ++i) {
            proof.siblings[i] = uint256{static_cast<uint8_t>(20 + i)};
        }
        authority.outer_root = OuterRoot(cfg, authority.epoch, proof.public_key, proof.siblings);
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
                                                SCHEDULED_PAYMENT_AUDIT_LEAF_BASE - 1)};
        const auto schedule{BuildPaymentAuditEpochSchedule(audit, subject).value()};
        PaymentAuditCommitment commitment;
        commitment.child_profile = CHILD_SHRINCS_V1;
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

    AuthenticatedChildSignature MakeProof(const profile::ShareBinding& binding) const
    {
        const auto& cfg{authority.tree};
        AuthenticatedChildSignature result;
        result.key_proof.siblings = proof.siblings;
        BOOST_REQUIRE(llmq::pq::test::syscoin_shrincs_epoch(master.data(), cfg.genesis_hash.data(),
            cfg.tree_id.data(), cfg.generation, authority.epoch, binding.Slot(), binding.Message().data(),
            result.key_proof.public_key.data(), result.body.data()));
        BOOST_REQUIRE(result.key_proof == proof);
        return result;
    }
};
} // namespace

BOOST_AUTO_TEST_SUITE(pq_scheduled_share_tests)

BOOST_AUTO_TEST_CASE(all_assigned_slots_bind_the_exact_role_and_epoch)
{
    const Fixture fixture;
    for (uint16_t slot{0}; slot < SCHEDULED_USAGE_CAP; ++slot) {
        const auto binding{slot < SCHEDULED_CHAINLOCK_LEAF_COUNT
            ? profile::MakeBinding(fixture.authority, fixture.chain, fixture.ChainVote(slot))
            : profile::MakeBinding(fixture.authority, fixture.audit, fixture.AuditVote(slot))};
        BOOST_REQUIRE(binding);
        BOOST_REQUIRE_EQUAL(binding->Slot(), slot);
        auto witness{fixture.MakeProof(*binding)};
        BOOST_CHECK(profile::VerifyFull(*binding, witness));
        const auto& key{witness.key_proof.public_key};
        const auto& digest{binding->Message()};
        BOOST_CHECK(!shrincs_dev::VerifyScheduledShare(key, digest, witness.body, (slot + 1) % SCHEDULED_USAGE_CAP));
        BOOST_CHECK(!shrincs_dev::VerifyStatelessOperator(key, digest, witness.body));
        BOOST_CHECK(!shrincs_dev::VerifyOwner(key, digest, witness.body));
        BOOST_CHECK(!shrincs_dev::VerifyOwnerSpend(key, digest, witness.body));
        BOOST_CHECK(!shrincs_dev::VerifyColdCollateralSpend(key, digest, witness.body));
        BOOST_CHECK(!shrincs_dev::VerifyPayment(key, digest, witness.body));
        witness.key_proof.siblings[slot % CHILD_KEY_TREE_DEPTH].data()[0] ^= 1;
        BOOST_CHECK(!profile::VerifyFull(*binding, witness));
    }
}

BOOST_AUTO_TEST_CASE(frozen_authority_excludes_retired_profiles_and_changed_rosters)
{
    const Fixture fixture;
    const auto vote{fixture.ChainVote(230)};
    const auto binding{profile::MakeBinding(fixture.authority, fixture.chain, vote).value()};
    const auto proof{fixture.MakeProof(binding)};
    BOOST_REQUIRE(profile::VerifyFull(binding, proof));
    for (const uint16_t old : std::array<uint16_t, 4>{0, 1, 3, 4}) {
        auto authority{fixture.authority};
        authority.profile = authority.tree.profile = old;
        auto changed{vote};
        changed.statement.child_profile = old;
        BOOST_CHECK(!profile::MakeBinding(authority, fixture.chain, changed));
        BOOST_CHECK(!profile::MakeBinding(fixture.authority, fixture.chain, changed));
    }
    auto other{fixture.authority};
    ++other.member_index;
    BOOST_CHECK(!profile::MakeBinding(other, fixture.chain, vote));
    auto changed{vote};
    changed.member_index = other.member_index;
    const auto other_binding{profile::MakeBinding(other, fixture.chain, changed)};
    BOOST_REQUIRE(other_binding);
    BOOST_CHECK(!profile::VerifyFull(*other_binding, proof));
    const Fixture rotated{8, 4};
    const auto rotated_binding{profile::MakeBinding(rotated.authority, rotated.chain, vote)};
    BOOST_REQUIRE(rotated_binding);
    BOOST_CHECK(!profile::VerifyFull(*rotated_binding, proof));
}

BOOST_FIXTURE_TEST_CASE(legacy_slot_schema_cannot_reopen_for_shrincs, BasicTestingSetup)
{
    const auto path{m_path_root / "old_profile"};
    {
        CDBWrapper db{DBParams{.path = path, .cache_bytes = 1 << 20}};
        const auto old{std::tuple{llmq::CPQSignerJournal::DB_FORMAT_VERSION,
            uint32_t{0x50514a31}, uint16_t{2}, uint16_t{235}, uint32_t{592}}};
        BOOST_REQUIRE(db.Write(uint8_t{0x70}, old, true));
    }
    llmq::CPQSignerJournal journal{path};
    BOOST_CHECK(!journal.IsHealthy());
}

BOOST_FIXTURE_TEST_CASE(journal_preserves_physical_slot_across_roots_and_restart, BasicTestingSetup)
{
    using Journal = llmq::CPQSignerJournal;
    using Outcome = llmq::PQSignerJournalOutcome;
    Fixture fixture;
    const auto vote{fixture.ChainVote(230)};
    const auto db{m_path_root / "scheduled_chainlock"};
    std::optional<ChildSignature> body;
    {
        Journal journal{db};
        auto wrong_master{fixture.master};
        wrong_master.front() ^= 1;
        const auto wrong{profile::SignChainLock(journal, wrong_master, fixture.authority,
            fixture.chain, vote, fixture.proof, std::nullopt)};
        BOOST_CHECK(wrong.outcome == Outcome::INVALID_ARGUMENT && !wrong.body);
        const auto first{profile::SignChainLock(journal, fixture.master, fixture.authority,
            fixture.chain, vote, fixture.proof, std::nullopt)};
        BOOST_REQUIRE(first.outcome == Outcome::STORED && first.body);
        body = first.body;
        const auto binding{profile::MakeBinding(fixture.authority, fixture.chain, vote).value()};
        BOOST_REQUIRE(profile::VerifyFull(binding, {*body, fixture.proof}));
    }
    Journal journal{db};
    const auto expected{journal.GetBranchLock(fixture.authority.tree.genesis_hash,
        fixture.authority.operator_id, vote.statement.height)};
    BOOST_REQUIRE(expected);
    const auto replay{profile::SignChainLock(journal, fixture.master, fixture.authority,
        fixture.chain, vote, fixture.proof, expected)};
    BOOST_REQUIRE(replay.outcome == Outcome::REPLAY && replay.body == body);

    // The same physical secret and epoch root can appear under another valid
    // outer tree. It must conflict with this leaf's already signed transcript.
    auto replacement_path{fixture.proof.siblings};
    replacement_path[3].begin()[0] ^= 1;
    auto replacement{fixture.authority};
    replacement.outer_root = OuterRoot(replacement.tree, replacement.epoch, fixture.proof.public_key, replacement_path);
    const auto refused{profile::SignChainLock(journal, fixture.master, replacement,
        fixture.chain, vote, ChildKeyProof{fixture.proof.public_key, replacement_path}, expected)};
    BOOST_CHECK(refused.outcome == Outcome::CONFLICT && !refused.body);
    auto conflicting_vote{vote};
    conflicting_vote.statement.block_hash = uint256{222};
    const auto changed{profile::SignChainLock(journal, fixture.master, fixture.authority,
        fixture.chain, conflicting_vote, fixture.proof, expected)};
    BOOST_CHECK(changed.outcome == Outcome::BRANCH_CONFLICT && !changed.body);
}

BOOST_FIXTURE_TEST_CASE(rotation_keeps_frozen_tree_replay_and_the_height_lock, BasicTestingSetup)
{
    using Outcome = llmq::PQSignerJournalOutcome;
    Fixture original{7, 3}, rotated{7, 4};
    const auto vote{original.ChainVote(230)};
    const auto seal{llmq::PQSignerBranchLock{vote.statement.height, vote.statement.block_hash,
        GetLogicalChainLockId(original.authority.tree.genesis_hash, vote.statement)}};
    const auto db{m_path_root / "scheduled_rotation"};
    std::optional<ChildSignature> before;
    {
        llmq::CPQSignerJournal journal{db};
        auto first{profile::SignChainLock(journal, original.master, original.authority, original.chain,
            vote, original.proof, std::nullopt)};
        BOOST_REQUIRE(first.outcome == Outcome::STORED && first.body);
        before = first.body;
    }
    llmq::CPQSignerJournal journal{db};
    auto replacement_vote{vote};
    replacement_vote.statement.block_hash = uint256{99};
    auto denied{profile::SignChainLock(journal, rotated.master, rotated.authority, rotated.chain,
        replacement_vote, rotated.proof, seal)};
    BOOST_CHECK(denied.outcome == Outcome::BRANCH_CONFLICT && !denied.body);
    const auto same_height{profile::SignChainLock(journal, rotated.master, rotated.authority, rotated.chain,
        vote, rotated.proof, seal)};
    BOOST_REQUIRE(same_height.outcome == Outcome::STORED && same_height.body != before);
    const auto old_replay{profile::SignChainLock(journal, original.master, original.authority, original.chain,
        vote, original.proof, seal)};
    BOOST_CHECK(old_replay.outcome == Outcome::REPLAY && old_replay.body == before);
}

BOOST_FIXTURE_TEST_CASE(reserved_scheduled_share_remains_consumed_after_restart, BasicTestingSetup)
{
    using Outcome = llmq::PQSignerJournalOutcome;
    Fixture fixture;
    const auto vote{fixture.ChainVote(230)};
    const auto binding{profile::MakeBinding(fixture.authority, fixture.chain, vote).value()};
    const auto key{profile::JournalKey(fixture.authority, binding.Slot(), vote.statement.height)};
    const auto replay_hash{binding.Message()};
    const llmq::PQSignerBranchLock branch{vote.statement.height, vote.statement.block_hash,
        GetLogicalChainLockId(key.genesis_hash, vote.statement)};
    const auto db{m_path_root / "scheduled_interrupted_signing"};
    {
        llmq::CPQSignerJournal journal{db};
        BOOST_REQUIRE(journal.Reserve(key, replay_hash, branch, std::nullopt).outcome == Outcome::RESERVED);
        // Reopen at the exact durable boundary before the signed row exists.
    }
    llmq::CPQSignerJournal reopened{db};
    const auto result{profile::SignChainLock(reopened, fixture.master, fixture.authority, fixture.chain,
        vote, fixture.proof, branch)};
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
    const auto replay_hash{binding.Message()};
    const llmq::PQSignerBranchLock branch{vote.statement.height, vote.statement.block_hash,
        GetLogicalChainLockId(key.genesis_hash, vote.statement)};
    const auto db{m_path_root / "scheduled_corrupt_replay"};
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
        vote, fixture.proof, branch)};
    BOOST_CHECK(result.outcome == Outcome::CORRUPT && !result.body);
    BOOST_CHECK(!reopened.IsHealthy());
    const auto next{fixture.ChainVote(229)};
    const auto refused{profile::SignChainLock(reopened, fixture.master, fixture.authority, fixture.chain,
        next, fixture.proof, std::nullopt)};
    BOOST_CHECK(refused.outcome == Outcome::CORRUPT && !refused.body);
    BOOST_REQUIRE_EQUAL(failures.size(), 1U);
    BOOST_CHECK(failures.front().find("stored signature") != std::string::npos);
}

BOOST_FIXTURE_TEST_CASE(journal_pins_audit_seal_and_observed_members, BasicTestingSetup)
{
    using Outcome = llmq::PQSignerJournalOutcome;
    Fixture fixture;
    const auto audit{fixture.AuditVote(231)};
    const auto db{m_path_root / "scheduled_audit"};
    const auto& genesis{fixture.authority.tree.genesis_hash};
    const auto& seal{audit.statement.seal_statement};
    const FinalChainLockRecordMetadata sealed{GetLogicalChainLockId(genesis, seal), uint256{98}, seal};
    const auto sign = [&](llmq::CPQSignerJournal& journal, const PaymentAuditShareTranscript& report) {
        return profile::SignPaymentAudit(journal, fixture.master, fixture.authority,
            fixture.audit, report, fixture.proof);
    };
    std::optional<ChildSignature> before;
    {
        llmq::CPQSignerJournal journal{db};
        const auto before_seal{sign(journal, audit)};
        BOOST_CHECK(before_seal.outcome == Outcome::BRANCH_CONFLICT && !before_seal.body);
        const auto accepted{llmq::test::ScheduledShareJournalTestAccess::Record(journal, genesis, fixture.authority.operator_id, sealed)};
        BOOST_REQUIRE(accepted.outcome == Outcome::CERTIFICATE_RECORDED);
        const auto first{sign(journal, audit)};
        BOOST_REQUIRE(first.outcome == Outcome::STORED && first.body);
        before = first.body;
        const auto binding{profile::MakeBinding(fixture.authority, fixture.audit, audit).value()};
        BOOST_CHECK(profile::VerifyFull(binding, {*first.body, fixture.proof}));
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
    auto replacement_path{fixture.proof.siblings};
    replacement_path.front().begin()[0] ^= 1;
    auto rerooted{fixture.authority};
    rerooted.outer_root = OuterRoot(rerooted.tree, rerooted.epoch, fixture.proof.public_key, replacement_path);
    const auto replaced{profile::SignPaymentAudit(reopened, fixture.master, rerooted,
        fixture.audit, audit, ChildKeyProof{fixture.proof.public_key, replacement_path})};
    BOOST_CHECK(replaced.outcome == Outcome::CONFLICT && !replaced.body);
}

BOOST_AUTO_TEST_SUITE_END()
