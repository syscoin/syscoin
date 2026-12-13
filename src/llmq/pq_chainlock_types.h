// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_LLMQ_PQ_CHAINLOCK_TYPES_H
#define SYSCOIN_LLMQ_PQ_CHAINLOCK_TYPES_H

#include <crypto/scheduled_wots/scheduled_wots.h>
#include <crypto/scheduled_wots/hidden_slots.h>
#include <hash.h>
#include <serialize.h>
#include <span.h>
#include <uint256.h>

#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <ios>
#include <limits>
#include <optional>
#include <string_view>
#include <vector>

namespace llmq::pq {

inline void WriteDomain(HashWriter& writer, std::string_view domain)
{
    // Consensus transcript tags are raw bytes, without CompactSize framing.
    writer.write(AsBytes(Span{domain.data(), domain.size()}));
}

template <typename... Args>
uint256 TaggedHash(std::string_view domain,
                   const uint256& genesis_hash,
                   const Args&... args)
{
    CHashWriter writer{SER_GETHASH, 0};
    WriteDomain(writer, domain);
    writer << genesis_hash;
    (writer << ... << args);
    return writer.GetHash();
}

inline constexpr uint16_t GLOBAL_KEY_RECORD_VERSION{1};
inline constexpr uint16_t CHILD_KEY_TREE_COMMITMENT_VERSION{1};
inline constexpr uint16_t QUORUM_DESCRIPTOR_VERSION{1};
inline constexpr uint16_t CHAINLOCK_VERSION{1};

inline constexpr uint16_t GLOBAL_SLH_DSA_SHAKE_128S_V1{1};
inline constexpr uint16_t CHILD_SCHEDULED_WOTS_SHAKE_128_V1{1}; // Legacy primitive vectors only.
inline constexpr uint16_t CHILD_HIDDEN_SLOT_WOTS_V1{scheduled_wots::hidden::PROFILE_ID};

inline constexpr std::size_t GLOBAL_PUBLIC_KEY_SIZE{32};
inline constexpr std::size_t GLOBAL_SIGNATURE_SIZE{7856};
inline constexpr std::size_t CHILD_PUBLIC_KEY_SIZE{32};
inline constexpr std::size_t CHILD_SIGNATURE_SIZE{sizeof(scheduled_wots::hidden::Body)};
inline constexpr uint16_t CHILD_KEY_TREE_DEPTH{16};
/** One initial tree plus at most fifteen exceptional root replacements. */
inline constexpr uint32_t CHILD_KEY_TREE_MAX_GENERATION{16};
inline constexpr std::size_t CHILD_KEY_TREE_LEAF_COUNT{
    std::size_t{1} << CHILD_KEY_TREE_DEPTH};
inline constexpr std::size_t CHILD_KEY_PROOF_SIZE{
    CHILD_PUBLIC_KEY_SIZE + CHILD_KEY_TREE_DEPTH * 32};

inline constexpr uint16_t SCHEDULED_WOTS_TREE_HEIGHT{8};
inline constexpr uint16_t SCHEDULED_WOTS_TREE_LEAF_COUNT{256};
inline constexpr uint16_t SCHEDULED_WOTS_CHAINLOCK_LEAF_COUNT{231};
inline constexpr uint16_t SCHEDULED_WOTS_PAYMENT_AUDIT_LEAF_BASE{
    SCHEDULED_WOTS_CHAINLOCK_LEAF_COUNT};
inline constexpr uint16_t SCHEDULED_WOTS_PAYMENT_AUDIT_LEAF_COUNT{4};
inline constexpr uint16_t SCHEDULED_WOTS_USAGE_CAP{235};
static_assert(SCHEDULED_WOTS_USAGE_CAP ==
              SCHEDULED_WOTS_CHAINLOCK_LEAF_COUNT +
                  SCHEDULED_WOTS_PAYMENT_AUDIT_LEAF_COUNT);
static_assert(SCHEDULED_WOTS_USAGE_CAP <=
              SCHEDULED_WOTS_TREE_LEAF_COUNT);
inline constexpr std::size_t QUORUM_SIZE{400};
inline constexpr uint16_t QUORUM_MIN_VALID{300};
inline constexpr std::size_t QUORUM_MAX_BYZANTINE{
    (QUORUM_SIZE - 1) / 3};
// With n=400 and f=133, any two 267-member certificates over this same roster
// intersect in at least 134 members. A conflicting pair therefore requires an
// honest signer to equivocate when this roster contains at most 133 Byzantine
// members; this does not assert the same intersection across different views.
inline constexpr std::size_t QUORUM_THRESHOLD{267};
inline constexpr std::size_t ACTIVE_QUORUMS{4};
inline constexpr std::size_t REQUIRED_QUORUMS{3};
inline constexpr std::size_t BITMAP_SIZE{QUORUM_SIZE / 8};
inline constexpr std::size_t FINAL_SIGNATURE_COUNT{REQUIRED_QUORUMS * QUORUM_THRESHOLD};
inline constexpr std::size_t MAX_CHAINLOCK_SIZE{4'000'000};
inline constexpr std::string_view GLOBAL_REGISTER_DOMAIN{"SYS_PQ_GLOBAL_REGISTER_V1"};
inline constexpr std::string_view GLOBAL_ROTATE_DOMAIN{"SYS_PQ_GLOBAL_ROTATE_V1"};
inline constexpr std::string_view CHILD_KEY_TREE_ID_DOMAIN{"SYS_PQ_CHILD_TREE_ID_V1"};
inline constexpr std::string_view CHILD_ROOT_LEAF_DOMAIN{"SYS_PQ_CHILD_ROOT_LEAF_V1"};
inline constexpr std::string_view QUORUM_CONTEXT_DOMAIN{"SYS_PQ_QUORUM_CONTEXT_V1"};
inline constexpr std::string_view CHAINLOCK_SHARE_DOMAIN{"SYS_PQ_CHAINLOCK_SHARE_V1"};
inline constexpr std::string_view CHAINLOCK_SHARE_ID_DOMAIN{"SYS_PQ_CHAINLOCK_SHARE_ID_V1"};
inline constexpr std::string_view CHAINLOCK_LOGICAL_ID_DOMAIN{"SYS_PQ_CHAINLOCK_LOGICAL_ID_V1"};
inline constexpr std::string_view CHAINLOCK_WITNESS_ID_DOMAIN{"SYS_PQ_CHAINLOCK_WITNESS_ID_V1"};

static_assert(QUORUM_SIZE % 8 == 0);
static_assert(QUORUM_THRESHOLD == 2 * QUORUM_MAX_BYZANTINE + 1);
static_assert(2 * QUORUM_THRESHOLD - QUORUM_SIZE > QUORUM_MAX_BYZANTINE);
static_assert(QUORUM_THRESHOLD <= QUORUM_SIZE - QUORUM_MAX_BYZANTINE);
static_assert(ACTIVE_QUORUMS * QUORUM_SIZE <=
              std::numeric_limits<uint16_t>::max());

[[nodiscard]] inline constexpr bool IsValidChildKeyTreeGeneration(
    uint32_t generation) noexcept
{
    return generation >= 1 &&
           generation <= CHILD_KEY_TREE_MAX_GENERATION;
}

[[nodiscard]] inline constexpr bool CanAdvanceChildKeyTreeGeneration(
    uint32_t generation) noexcept
{
    return generation >= 1 &&
           generation < CHILD_KEY_TREE_MAX_GENERATION;
}

/** Consensus-assigned namespace for one operator's child-key tree. */
[[nodiscard]] std::optional<uint256> GetChildKeyTreeId(
    const uint256& genesis_hash,
    const uint256& pro_tx_hash,
    uint32_t generation,
    uint32_t first_epoch) noexcept;

// Experimental v1 operator record/proof. Never use these constants to size
// an owner/voter commitment or a role opening.
using GlobalPublicKey = std::array<uint8_t, GLOBAL_PUBLIC_KEY_SIZE>;
using GlobalSignature = std::array<uint8_t, GLOBAL_SIGNATURE_SIZE>;
using ChildPublicKey = std::array<uint8_t, CHILD_PUBLIC_KEY_SIZE>;
using QuorumBitmap = std::array<uint8_t, BITMAP_SIZE>;
using ChainLockSignerBitmaps = std::array<QuorumBitmap, ACTIVE_QUORUMS>;

[[nodiscard]] inline bool IsQuorumMemberSet(
    const QuorumBitmap& bitmap, std::size_t member) noexcept
{
    return member < QUORUM_SIZE &&
           (bitmap[member / 8] &
            static_cast<uint8_t>(uint8_t{1} << (member % 8))) != 0;
}

inline void SetQuorumMember(QuorumBitmap& bitmap,
                            std::size_t member) noexcept
{
    assert(member < QUORUM_SIZE);
    if (member >= QUORUM_SIZE) return;
    bitmap[member / 8] |=
        static_cast<uint8_t>(uint8_t{1} << (member % 8));
}

inline void ClearQuorumMember(QuorumBitmap& bitmap,
                              std::size_t member) noexcept
{
    assert(member < QUORUM_SIZE);
    if (member >= QUORUM_SIZE) return;
    bitmap[member / 8] &=
        static_cast<uint8_t>(~(uint8_t{1} << (member % 8)));
}

[[nodiscard]] inline bool IsQuorumBitmapSubset(
    const QuorumBitmap& subset, const QuorumBitmap& superset) noexcept
{
    for (std::size_t byte{0}; byte < BITMAP_SIZE; ++byte) {
        if ((subset[byte] & static_cast<uint8_t>(~superset[byte])) != 0) {
            return false;
        }
    }
    return true;
}

/** One fixed 2^16-epoch commitment authorized by the global operator key. */
struct ChildKeyTreeCommitment {
    static constexpr std::size_t WIRE_SIZE{
        4 * sizeof(uint16_t) + 2 * sizeof(uint32_t) + 2 * 32};

    uint16_t version{CHILD_KEY_TREE_COMMITMENT_VERSION};
    uint16_t profile{CHILD_HIDDEN_SLOT_WOTS_V1};
    uint16_t usage_cap{SCHEDULED_WOTS_USAGE_CAP};
    uint16_t depth{CHILD_KEY_TREE_DEPTH};
    uint32_t generation{0};
    uint32_t first_epoch{0};
    uint256 tree_id;
    uint256 root;

    SERIALIZE_METHODS(ChildKeyTreeCommitment, obj)
    {
        READWRITE(obj.version, obj.profile, obj.usage_cap, obj.depth,
                  obj.generation, obj.first_epoch, obj.tree_id, obj.root);
    }

    [[nodiscard]] bool IsStructurallyValid() const noexcept;
    [[nodiscard]] bool CoversEpoch(uint32_t epoch) const noexcept;
    friend bool operator==(const ChildKeyTreeCommitment&,
                           const ChildKeyTreeCommitment&) = default;
};

static_assert(ChildKeyTreeCommitment::WIRE_SIZE == 80);

enum class BTCCAdvance : uint8_t {
    KEEP = 0,
    ADVANCE = 1,
};

struct GlobalKeyRecord {
    uint16_t version{GLOBAL_KEY_RECORD_VERSION};
    uint16_t profile{GLOBAL_SLH_DSA_SHAKE_128S_V1};
    uint32_t key_version{0};
    GlobalPublicKey public_key{};
    ChildKeyTreeCommitment child_key_commitment;
    uint32_t activated_height{0};

    SERIALIZE_METHODS(GlobalKeyRecord, obj)
    {
        READWRITE(obj.version, obj.profile, obj.key_version, obj.public_key,
                  obj.child_key_commitment, obj.activated_height);
    }

    [[nodiscard]] bool IsStructurallyValid() const;
    friend bool operator==(const GlobalKeyRecord&, const GlobalKeyRecord&) = default;
};

/** Root metadata frozen for one operator at one quorum-registration cutoff. */
struct FrozenChildRootRecord {
    uint256 pro_tx_hash;
    uint32_t global_key_version{0};
    uint32_t epoch{0};
    ChildKeyTreeCommitment commitment;

    SERIALIZE_METHODS(FrozenChildRootRecord, obj)
    {
        READWRITE(obj.pro_tx_hash, obj.global_key_version, obj.epoch,
                  obj.commitment);
    }

    [[nodiscard]] bool IsStructurallyValid() const noexcept;
    friend bool operator==(const FrozenChildRootRecord&,
                           const FrozenChildRootRecord&) = default;
};

/** Exact, allocation-free membership witness carried by every share. */
struct ChildKeyProof {
    static constexpr std::size_t WIRE_SIZE{CHILD_KEY_PROOF_SIZE};

    ChildPublicKey public_key{};
    std::array<uint256, CHILD_KEY_TREE_DEPTH> siblings{};

    SERIALIZE_METHODS(ChildKeyProof, obj)
    {
        READWRITE(obj.public_key);
        for (auto& sibling : obj.siblings) READWRITE(sibling);
    }

    [[nodiscard]] bool IsStructurallyValid() const noexcept;
    friend bool operator==(const ChildKeyProof&, const ChildKeyProof&) = default;
};

/** Public relay material. Both the outer key proof and the inner roots must
 * be authenticated before their paths may be used to expand a certificate. */
struct ChildRelayDescriptor {
    scheduled_wots::hidden::PairRoots pairs{};
    std::array<uint256, CHILD_KEY_TREE_DEPTH> outer{};
    static constexpr std::size_t WIRE_SIZE{sizeof(pairs) + sizeof(outer)};
    static_assert(WIRE_SIZE == 4'288);

    SERIALIZE_METHODS(ChildRelayDescriptor, obj)
    {
        for (auto& root : obj.pairs) READWRITE(root);
        for (auto& sibling : obj.outer) READWRITE(sibling);
    }
    friend bool operator==(const ChildRelayDescriptor&, const ChildRelayDescriptor&) = default;
};

struct ChainLockRelayAvailability {
    std::array<uint256, ACTIVE_QUORUMS> roster_ids{};
    std::array<QuorumBitmap, ACTIVE_QUORUMS> members{};

    // The receiver can expand both leaves for the advertised pair. Each roster
    // advances independently. Empty bitmaps never assert a cached commitment.
    std::array<uint8_t, ACTIVE_QUORUMS> pair_indices{};
    std::array<QuorumBitmap, ACTIVE_QUORUMS> pair_members{};
    static constexpr size_t WIRE_SIZE{ACTIVE_QUORUMS * (uint256::size() + 2 * BITMAP_SIZE + 1)};
    SERIALIZE_METHODS(ChainLockRelayAvailability, obj)
    {
        for (auto& id : obj.roster_ids) READWRITE(id);
        for (auto& bitmap : obj.members) READWRITE(bitmap);
        READWRITE(obj.pair_indices);
        for (auto& bitmap : obj.pair_members) READWRITE(bitmap);
        SER_READ(obj, for (size_t slot = 0; slot < ACTIVE_QUORUMS; ++slot) {
            if (obj.pair_indices[slot] >= scheduled_wots::hidden::PAIR_COUNT ||
                !IsQuorumBitmapSubset(obj.pair_members[slot], obj.members[slot])) {
                throw std::ios_base::failure("invalid ChainLock pair availability");
            }
        });
    }
    friend bool operator==(const ChainLockRelayAvailability&, const ChainLockRelayAvailability&) = default;
};

/** Canonical frozen-root proof. Recover the signed slot from the body, then
 * reconstruct the epoch and registered outer roots from the two paths. */
struct AuthenticatedChildSignature {
    scheduled_wots::hidden::Body body{};
    scheduled_wots::hidden::InnerPath inner{};
    std::array<uint256, CHILD_KEY_TREE_DEPTH> outer{};
    static constexpr std::size_t WIRE_SIZE{sizeof(body) + sizeof(inner) + CHILD_KEY_TREE_DEPTH * uint256::size()};

    SERIALIZE_METHODS(AuthenticatedChildSignature, obj)
    {
        READWRITE(obj.body);
        for (auto& sibling : obj.inner) READWRITE(sibling);
        for (auto& sibling : obj.outer) READWRITE(sibling);
    }

    // The fixed-width witness has no redundant fields. Authenticity requires
    // VerifyFull against the bound roster, statement and physical slot.
    [[nodiscard]] bool IsStructurallyValid() const noexcept { return true; }
    friend bool operator==(const AuthenticatedChildSignature&, const AuthenticatedChildSignature&) = default;
};
static_assert(AuthenticatedChildSignature::WIRE_SIZE == 1360);

struct BTCCursor {
    static constexpr std::size_t WIRE_SIZE{sizeof(int32_t) + 2 * 32};

    int32_t sys_height{-1};
    uint256 sys_hash;
    uint256 btc_hash;

    SERIALIZE_METHODS(BTCCursor, obj)
    {
        READWRITE(obj.sys_height, obj.sys_hash, obj.btc_hash);
    }

    [[nodiscard]] bool IsNull() const;
    [[nodiscard]] bool IsStructurallyValid() const;
    friend bool operator==(const BTCCursor&, const BTCCursor&) = default;
};

inline constexpr uint16_t ROSTER_BEACON_VERSION{1};
inline constexpr uint16_t ROSTER_BEACON_BUNDLE_VERSION{1};
inline constexpr uint32_t ROSTER_BEACON_FUTURE_BTC_HEIGHT_DELTA{37};
inline constexpr uint32_t ROSTER_BEACON_MAX_ANCHOR_BTC_LAG{6};

enum class RosterBeaconAnchorKind : uint8_t {
    NORMAL = 1,
    RECOVERY = 2,
    POW_RECOVERY = 3,
};

enum class RosterBeaconState : uint8_t {
    EMPTY = 0,
    PENDING = 1,
    READY = 2,
};

/**
 * Non-self-referential delayed-Bitcoin observation for one roster epoch.
 * The future height is implied by anchor_btc_height + 37, so PENDING can be
 * signed before the corresponding Bitcoin hash is knowable.
 */
struct RosterBeaconSeed {
    static constexpr std::size_t WIRE_SIZE{
        sizeof(uint16_t) + 2 * sizeof(uint8_t) + 2 * sizeof(uint32_t) +
        sizeof(int32_t) + 2 * 32 + BTCCursor::WIRE_SIZE};

    uint16_t version{ROSTER_BEACON_VERSION};
    RosterBeaconAnchorKind anchor_kind{RosterBeaconAnchorKind::NORMAL};
    RosterBeaconState state{RosterBeaconState::EMPTY};
    uint32_t epoch{0};
    /** Zero before refresh; otherwise normal admission requires readiness at q >= floor - 1. */
    uint32_t readiness_group_floor_plus_one{0};
    BTCCursor anchor_cursor;
    /**
     * NORMAL: active-Bitcoin height of anchor_cursor.btc_hash.
     * RECOVERY: copied from the last durable normal delayed-beacon source.
     */
    int32_t anchor_btc_height{-1};
    /**
     * NORMAL READY: delayed active-Bitcoin F hash.
     * RECOVERY READY: copied delayed F hash; recovery never invents entropy.
     */
    uint256 future_btc_hash;
    uint256 recovery_entropy_hash;

    SERIALIZE_METHODS(RosterBeaconSeed, obj)
    {
        uint8_t anchor_kind{static_cast<uint8_t>(obj.anchor_kind)};
        uint8_t state{static_cast<uint8_t>(obj.state)};
        READWRITE(obj.version, anchor_kind, state, obj.epoch,
                  obj.readiness_group_floor_plus_one,
                  obj.anchor_cursor, obj.anchor_btc_height,
                  obj.future_btc_hash, obj.recovery_entropy_hash);
        SER_READ(obj, obj.anchor_kind =
                          static_cast<RosterBeaconAnchorKind>(anchor_kind));
        SER_READ(obj, obj.state = static_cast<RosterBeaconState>(state));
        SER_READ(obj, if (!obj.IsStructurallyValid()) {
            throw std::ios_base::failure("non-canonical roster beacon seed");
        });
    }

    [[nodiscard]] bool IsStructurallyValid() const noexcept;
    [[nodiscard]] bool IsReady() const noexcept;
    [[nodiscard]] bool IsRecovery() const noexcept;
    [[nodiscard]] std::optional<int32_t> FutureBTCHeight() const noexcept;
    friend bool operator==(const RosterBeaconSeed&,
                           const RosterBeaconSeed&) = default;
};

static_assert(RosterBeaconSeed::WIRE_SIZE == 148);

enum class RecoveryRosterSourceKind : uint8_t {
    NORMAL_BEACON = 1,
    POW_REFRESH = 2,
};

struct RecoveryRefreshSource {
    static constexpr std::size_t WIRE_SIZE{4 * sizeof(uint32_t) + 6 * 32};

    uint32_t group{0};
    int32_t snapshot_height{-1};
    uint256 snapshot_hash;
    uint256 universe_root;
    int32_t entropy_height{-1};
    uint256 entropy_block_hash;
    int32_t carrier_height{-1};
    uint256 carrier_block_hash;
    uint256 parent_work_hash;
    uint256 seed;

    SERIALIZE_METHODS(RecoveryRefreshSource, obj)
    {
        READWRITE(obj.group, obj.snapshot_height, obj.snapshot_hash,
                  obj.universe_root, obj.entropy_height,
                  obj.entropy_block_hash, obj.carrier_height,
                  obj.carrier_block_hash, obj.parent_work_hash, obj.seed);
    }

    [[nodiscard]] bool IsNull() const noexcept;
    [[nodiscard]] bool IsStructurallyValid() const noexcept;
    friend bool operator==(const RecoveryRefreshSource&,
                           const RecoveryRefreshSource&) = default;
};

/** The signed provenance is explicit: a refreshed source makes no BTC claim. */
struct RecoveryRosterAuthoritySource {
    static constexpr std::size_t WIRE_SIZE{
        sizeof(uint8_t) + RosterBeaconSeed::WIRE_SIZE +
        RecoveryRefreshSource::WIRE_SIZE};

    RosterBeaconSeed normal_beacon;
    RecoveryRosterSourceKind kind{RecoveryRosterSourceKind::NORMAL_BEACON};
    RecoveryRefreshSource refresh{};

    SERIALIZE_METHODS(RecoveryRosterAuthoritySource, obj)
    {
        uint8_t kind{static_cast<uint8_t>(obj.kind)};
        READWRITE(kind, obj.normal_beacon, obj.refresh);
        SER_READ(obj, obj.kind = static_cast<RecoveryRosterSourceKind>(kind));
        SER_READ(obj, if (!obj.IsStructurallyValid()) {
            throw std::ios_base::failure(
                "non-canonical recovery roster authority source");
        });
    }

    [[nodiscard]] bool IsNull() const noexcept;
    [[nodiscard]] bool IsStructurallyValid() const noexcept;
    friend bool operator==(const RecoveryRosterAuthoritySource&,
                           const RecoveryRosterAuthoritySource&) = default;
};

static_assert(RecoveryRosterAuthoritySource::WIRE_SIZE == 357);

/** Oldest-to-newest READY beacon identities for the four active rosters. */
struct ActiveRosterBeaconBundle {
    static constexpr std::size_t WIRE_SIZE{
        sizeof(uint16_t) + ACTIVE_QUORUMS * RosterBeaconSeed::WIRE_SIZE +
        RecoveryRosterAuthoritySource::WIRE_SIZE};

    uint16_t version{ROSTER_BEACON_BUNDLE_VERSION};
    std::array<RosterBeaconSeed, ACTIVE_QUORUMS> seeds{};
    /** Exact immutable source fixing the recovery identity universe and entropy. */
    RecoveryRosterAuthoritySource recovery_authority_source;

    SERIALIZE_METHODS(ActiveRosterBeaconBundle, obj)
    {
        READWRITE(obj.version);
        for (auto& seed : obj.seeds) READWRITE(seed);
        READWRITE(obj.recovery_authority_source);
        SER_READ(obj, if (!obj.IsStructurallyValid()) {
            throw std::ios_base::failure(
                "non-canonical active roster beacon bundle");
        });
    }

    [[nodiscard]] bool IsStructurallyValid() const noexcept;
    [[nodiscard]] bool IsForNewestEpoch(uint32_t newest_epoch) const noexcept;
    friend bool operator==(const ActiveRosterBeaconBundle&,
                           const ActiveRosterBeaconBundle&) = default;
};

static_assert(ActiveRosterBeaconBundle::WIRE_SIZE == 951);

/** The active four READY beacons plus the next EMPTY/PENDING/READY record. */
struct RosterBeaconWindow {
    static constexpr std::size_t WIRE_SIZE{
        ActiveRosterBeaconBundle::WIRE_SIZE + RosterBeaconSeed::WIRE_SIZE};

    ActiveRosterBeaconBundle active;
    RosterBeaconSeed next;

    SERIALIZE_METHODS(RosterBeaconWindow, obj)
    {
        READWRITE(obj.active, obj.next);
        SER_READ(obj, if (!obj.IsStructurallyValid()) {
            throw std::ios_base::failure(
                "non-canonical roster beacon window");
        });
    }

    [[nodiscard]] bool IsStructurallyValid() const noexcept;
    friend bool operator==(const RosterBeaconWindow&,
                           const RosterBeaconWindow&) = default;
};

static_assert(RosterBeaconWindow::WIRE_SIZE == 1099);

enum class RosterAuthorizationTransitionKind : uint8_t {
    INITIALIZE = 0,
    KEEP = 1,
    OBSERVE = 2,
    REVEAL = 3,
    ROTATE = 4,
    RECOVER = 5,
};

/**
 * Compact branch-local accumulator over accepted on-chain BTCC receipts.
 * Every ChainLock signs this state, so the first verified descendant seals
 * the exact ordered receipt history without retaining each full
 * witness.
 */
struct BTCCReceiptState {
    static constexpr std::size_t WIRE_SIZE{3 * sizeof(int32_t) + 3 * 32};

    BTCCursor cursor;
    uint256 cumulative_hash;
    /** Target and carrier of the newest non-null receipt in this prefix. */
    int32_t latest_chainlock_target_height{-1};
    int32_t latest_receipt_carrier_height{-1};

    SERIALIZE_METHODS(BTCCReceiptState, obj)
    {
        READWRITE(obj.cursor, obj.cumulative_hash,
                  obj.latest_chainlock_target_height,
                  obj.latest_receipt_carrier_height);
    }

    [[nodiscard]] bool IsStructurallyValid() const;
    friend bool operator==(const BTCCReceiptState&,
                           const BTCCReceiptState&) = default;
};

static_assert(BTCCReceiptState::WIRE_SIZE == 108);

/** Compact branch-local accumulator over accepted payment-audit receipts. */
struct PaymentAuditReceiptCursor {
    static constexpr std::size_t WIRE_SIZE{
        sizeof(int32_t) + sizeof(uint32_t) + 3 * 32};

    int32_t carrier_height{-1};
    uint32_t epoch{0};
    uint256 seal_block_hash;
    uint256 audit_logical_id;
    uint256 audit_witness_id;

    SERIALIZE_METHODS(PaymentAuditReceiptCursor, obj)
    {
        READWRITE(obj.carrier_height, obj.epoch, obj.seal_block_hash,
                  obj.audit_logical_id, obj.audit_witness_id);
    }

    [[nodiscard]] bool IsNull() const noexcept;
    [[nodiscard]] bool IsStructurallyValid() const noexcept;
    friend bool operator==(const PaymentAuditReceiptCursor&,
                           const PaymentAuditReceiptCursor&) = default;
};

struct PaymentAuditReceiptState {
    static constexpr std::size_t WIRE_SIZE{
        PaymentAuditReceiptCursor::WIRE_SIZE + 32};

    PaymentAuditReceiptCursor cursor;
    uint256 cumulative_hash;

    SERIALIZE_METHODS(PaymentAuditReceiptState, obj)
    {
        READWRITE(obj.cursor, obj.cumulative_hash);
    }

    [[nodiscard]] bool IsStructurallyValid() const noexcept;
    friend bool operator==(const PaymentAuditReceiptState&,
                           const PaymentAuditReceiptState&) = default;
};

static_assert(PaymentAuditReceiptState::WIRE_SIZE == 136);

/** Exact certificate whose authenticated roster state authorizes a transition. */
struct RosterAuthorizationBaseIdentity {
    static constexpr std::size_t WIRE_SIZE{sizeof(int32_t) + 2 * 32};

    int32_t height{-1};
    uint256 block_hash;
    uint256 logical_id;

    SERIALIZE_METHODS(RosterAuthorizationBaseIdentity, obj)
    {
        READWRITE(obj.height, obj.block_hash, obj.logical_id);
    }

    [[nodiscard]] bool IsNull() const noexcept;
    [[nodiscard]] bool IsStructurallyValid() const noexcept;
    friend bool operator==(const RosterAuthorizationBaseIdentity&,
                           const RosterAuthorizationBaseIdentity&) = default;
};

static_assert(RosterAuthorizationBaseIdentity::WIRE_SIZE == 68);

struct QuorumDescriptor {
    uint16_t version{QUORUM_DESCRIPTOR_VERSION};
    uint32_t epoch{0};
    int32_t base_height{-1};
    uint256 base_hash;
    int32_t snapshot_height{-1};
    uint256 snapshot_hash;
    uint256 roster_beacon_hash;
    uint16_t profile{CHILD_HIDDEN_SLOT_WOTS_V1};
    uint16_t usage_cap{SCHEDULED_WOTS_USAGE_CAP};
    QuorumBitmap valid_members{};
    uint256 member_root;
    uint256 child_key_root;
    uint16_t valid_count{0};

    SERIALIZE_METHODS(QuorumDescriptor, obj)
    {
        READWRITE(obj.version, obj.epoch, obj.base_height, obj.base_hash,
                  obj.snapshot_height, obj.snapshot_hash,
                  obj.roster_beacon_hash, obj.profile, obj.usage_cap,
                  obj.valid_members, obj.member_root, obj.child_key_root,
                  obj.valid_count);
    }

    [[nodiscard]] bool IsStructurallyValid(uint16_t expected_child_profile = CHILD_HIDDEN_SLOT_WOTS_V1) const;
    friend bool operator==(const QuorumDescriptor&, const QuorumDescriptor&) = default;
};

struct ChainLockStatement {
    static constexpr std::size_t WIRE_SIZE{
        2 * sizeof(uint16_t) + 2 * sizeof(int32_t) + 3 * 32 +
        sizeof(uint8_t) + RosterBeaconWindow::WIRE_SIZE + 32 +
        RosterAuthorizationBaseIdentity::WIRE_SIZE +
        2 * BTCCursor::WIRE_SIZE + sizeof(uint8_t) +
        BTCCReceiptState::WIRE_SIZE +
        PaymentAuditReceiptState::WIRE_SIZE + 32};
    uint16_t version{CHAINLOCK_VERSION};
    uint16_t child_profile{CHILD_HIDDEN_SLOT_WOTS_V1};
    int32_t height{-1};
    uint256 block_hash;
    int32_t previous_chainlock_height{-1};
    uint256 previous_chainlock_hash;
    uint256 quorum_context_hash;
    RosterAuthorizationTransitionKind roster_transition{
        RosterAuthorizationTransitionKind::INITIALIZE};
    RosterBeaconWindow roster_beacons;
    uint256 roster_authorization_state_hash;
    RosterAuthorizationBaseIdentity roster_authorization_base;
    BTCCursor previous_btcc_cursor;
    BTCCursor accepted_btcc_cursor;
    BTCCAdvance btcc_advance{BTCCAdvance::KEEP};
    BTCCReceiptState btcc_receipt_state;
    PaymentAuditReceiptState payment_audit_receipt_state;
    uint256 payment_probation_state_hash;

    SERIALIZE_METHODS(ChainLockStatement, obj)
    {
        uint8_t btcc_advance{static_cast<uint8_t>(obj.btcc_advance)};
        uint8_t roster_transition{
            static_cast<uint8_t>(obj.roster_transition)};
        READWRITE(obj.version, obj.child_profile, obj.height, obj.block_hash,
                  obj.previous_chainlock_height, obj.previous_chainlock_hash,
                  obj.quorum_context_hash, roster_transition,
                  obj.roster_beacons, obj.roster_authorization_state_hash,
                  obj.roster_authorization_base,
                  obj.previous_btcc_cursor,
                  obj.accepted_btcc_cursor, btcc_advance,
                  obj.btcc_receipt_state,
                  obj.payment_audit_receipt_state,
                  obj.payment_probation_state_hash);
        SER_READ(obj, obj.btcc_advance = static_cast<BTCCAdvance>(btcc_advance));
        SER_READ(obj, obj.roster_transition =
                          static_cast<RosterAuthorizationTransitionKind>(
                              roster_transition));
    }

    [[nodiscard]] bool IsStructurallyValid(uint16_t expected_child_profile = CHILD_HIDDEN_SLOT_WOTS_V1) const;
    friend bool operator==(const ChainLockStatement&, const ChainLockStatement&) = default;
};

struct ChainLockShareTranscript {
    static constexpr std::size_t WIRE_SIZE{
        ChainLockStatement::WIRE_SIZE + sizeof(uint32_t) +
        sizeof(uint16_t) + 2 * 32};

    ChainLockStatement statement;
    uint32_t quorum_epoch{0};
    uint256 quorum_base_hash;
    uint16_t member_index{std::numeric_limits<uint16_t>::max()};
    uint256 member_pro_tx_hash;

    SERIALIZE_METHODS(ChainLockShareTranscript, obj)
    {
        READWRITE(obj.statement, obj.quorum_epoch, obj.quorum_base_hash,
                  obj.member_index, obj.member_pro_tx_hash);
    }

    [[nodiscard]] bool IsStructurallyValid(uint16_t expected_child_profile = CHILD_HIDDEN_SLOT_WOTS_V1) const;
    friend bool operator==(const ChainLockShareTranscript&, const ChainLockShareTranscript&) = default;
};

/**
 * One member's fixed-width ChainLock vote. Shares are restricted to
 * authenticated quorum links; the final CLSIG remains the public object.
 */
struct ChainLockShare {
    static constexpr std::size_t WIRE_SIZE{
        ChainLockShareTranscript::WIRE_SIZE +
        AuthenticatedChildSignature::WIRE_SIZE};
    static_assert(WIRE_SIZE == 3'151);

    ChainLockShareTranscript transcript;
    AuthenticatedChildSignature authenticated_signature;

    SERIALIZE_METHODS(ChainLockShare, obj)
    {
        READWRITE(obj.transcript, obj.authenticated_signature);
        SER_READ(obj, if (!obj.IsStructurallyValid()) {
            throw std::ios_base::failure("non-canonical PQ ChainLock share");
        });
    }

    [[nodiscard]] bool IsStructurallyValid() const;
    [[nodiscard]] const ChainLockStatement& GetStatement() const noexcept
    {
        return transcript.statement;
    }
    [[nodiscard]] uint256 GetId(const uint256& genesis_hash) const;
    friend bool operator==(const ChainLockShare&, const ChainLockShare&) = default;
};

struct ChainLockShareSignerPosition {
    uint8_t quorum_slot{0};
    uint16_t member_index{0};

    friend bool operator==(const ChainLockShareSignerPosition&,
                           const ChainLockShareSignerPosition&) = default;
};

/** Statement and roster position identify one verified share in a live collector.
 * Sent alone when the receiver needs the descriptor-independent body. */
struct ChainLockShareRef {
    static constexpr std::size_t WIRE_SIZE{32 + sizeof(uint16_t)};
    uint256 statement_logical_id;
    uint16_t signer_position{std::numeric_limits<uint16_t>::max()};

    SERIALIZE_METHODS(ChainLockShareRef, obj)
    {
        READWRITE(obj.statement_logical_id, obj.signer_position);
        SER_READ(obj, if (!obj.IsStructurallyValid()) {
            throw std::ios_base::failure("invalid PQ ChainLock share reference");
        });
    }

    [[nodiscard]] bool IsStructurallyValid() const noexcept;
    [[nodiscard]] std::optional<ChainLockShareSignerPosition> GetSignerPosition() const noexcept;
    friend bool operator==(const ChainLockShareRef&, const ChainLockShareRef&) = default;
};

/**
 * Live P2P envelope for a share whose immutable statement and rosters are
 * already published locally. Historical evidence retains the self-contained
 * ChainLockShare above.
 */
struct CompactChainLockShare : ChainLockShareRef {
    static constexpr std::size_t WIRE_SIZE{
        ChainLockShareRef::WIRE_SIZE + AuthenticatedChildSignature::WIRE_SIZE};
    static_assert(WIRE_SIZE == 1'394);

    AuthenticatedChildSignature authenticated_signature;

    SERIALIZE_METHODS(CompactChainLockShare, obj)
    {
        READWRITE(AsBase<ChainLockShareRef>(obj), obj.authenticated_signature);
        SER_READ(obj, if (!obj.IsStructurallyValid()) {
            throw std::ios_base::failure(
                "non-canonical compact PQ ChainLock share");
        });
    }

    [[nodiscard]] bool IsStructurallyValid() const noexcept;
    friend bool operator==(const CompactChainLockShare&,
                           const CompactChainLockShare&) = default;
};

/** For a recipient that advertised this exact roster member's descriptor. */
struct DescriptorChainLockShare : ChainLockShareRef {
    static constexpr std::size_t WIRE_SIZE{ChainLockShareRef::WIRE_SIZE + sizeof(scheduled_wots::hidden::Body)};
    static_assert(WIRE_SIZE == 626);
    scheduled_wots::hidden::Body signature{};

    SERIALIZE_METHODS(DescriptorChainLockShare, obj)
    {
        READWRITE(AsBase<ChainLockShareRef>(obj), obj.signature);
    }

    [[nodiscard]] static DescriptorChainLockShare FromFull(const CompactChainLockShare& full);

    static constexpr std::size_t WITH_SIBLING_SIZE{WIRE_SIZE + sizeof(scheduled_wots::hidden::Hash)};

};

[[nodiscard]] std::optional<uint16_t> PackChainLockShareSignerPosition(
    uint8_t quorum_slot, uint16_t member_index) noexcept;

[[nodiscard]] std::size_t CountSet(const QuorumBitmap& bitmap);
[[nodiscard]] bool IsSelectedQuorumMask(uint8_t mask);
[[nodiscard]] bool IsSigningRosterAuthorizationMask(uint8_t mask);

[[nodiscard]] bool AreChainLockSignerBitmapsValid(
    uint8_t selected_quorum_mask, const std::array<QuorumBitmap, ACTIVE_QUORUMS>& bitmaps);

/** Full and compact relay certificates have the same validated fixed header. */
template <typename Type, typename Stream, typename Operation>
void SerializeFinalChainLockHeader(Type& obj, Stream& s, Operation ser_action, uint16_t expected_profile)
{
    READWRITE(obj.statement, obj.selected_quorum_mask);
    SER_READ(obj, if (!obj.statement.IsStructurallyValid(expected_profile) ||
                      !IsSelectedQuorumMask(obj.selected_quorum_mask)) {
        throw std::ios_base::failure("invalid PQ ChainLock header");
    });
    for (auto& bitmap : obj.signer_bitmaps) READWRITE(bitmap);
    SER_READ(obj, if (!AreChainLockSignerBitmapsValid(obj.selected_quorum_mask, obj.signer_bitmaps)) {
        throw std::ios_base::failure("invalid PQ ChainLock signer bitmap");
    });
    uint16_t signature_count{static_cast<uint16_t>(obj.signatures.size())};
    SER_WRITE(obj, if (obj.signatures.size() != FINAL_SIGNATURE_COUNT) {
        throw std::ios_base::failure("invalid PQ ChainLock signature count");
    });
    READWRITE(signature_count);
    SER_READ(obj, if (signature_count != FINAL_SIGNATURE_COUNT) {
        throw std::ios_base::failure("invalid PQ ChainLock signature count");
    });
}

template <typename Type, typename Stream, typename Operation>
void SerializeFinalChainLock(Type& obj, Stream& s, Operation ser_action,
                             uint16_t expected_profile = CHILD_HIDDEN_SLOT_WOTS_V1)
{
    SerializeFinalChainLockHeader(obj, s, ser_action, expected_profile);
    SER_READ(obj, obj.signatures.resize(FINAL_SIGNATURE_COUNT));
    for (auto& signature : obj.signatures) READWRITE(signature);
    SER_READ(obj, if (!obj.IsStructurallyValid()) {
        throw std::ios_base::failure("non-canonical PQ ChainLock");
    });
}

struct FinalChainLock {
    static constexpr std::size_t HEADER_SIZE{
        ChainLockStatement::WIRE_SIZE + sizeof(uint8_t) + ACTIVE_QUORUMS * BITMAP_SIZE + sizeof(uint16_t)};
    static constexpr std::size_t WIRE_SIZE{HEADER_SIZE + FINAL_SIGNATURE_COUNT * AuthenticatedChildSignature::WIRE_SIZE};
    static_assert(WIRE_SIZE < MAX_CHAINLOCK_SIZE);
    static_assert(WIRE_SIZE == 1'091'284);

    ChainLockStatement statement;
    uint8_t selected_quorum_mask{0};
    std::array<QuorumBitmap, ACTIVE_QUORUMS> signer_bitmaps{};
    std::vector<AuthenticatedChildSignature> signatures;

    SERIALIZE_METHODS(FinalChainLock, obj)
    {
        SerializeFinalChainLock(obj, s, ser_action);
    }

    [[nodiscard]] bool IsStructurallyValid() const;
    [[nodiscard]] uint256 GetLogicalId(const uint256& genesis_hash) const;
    [[nodiscard]] uint256 GetWitnessId(const uint256& genesis_hash) const;
    [[nodiscard]] std::optional<std::size_t> SignatureOffset(uint8_t quorum_slot,
                                                            uint16_t member_index) const;
    friend bool operator==(const FinalChainLock&, const FinalChainLock&) = default;
};

/** Bounded relay advertisement for one exact witness. The roster context and
 * signer bitmaps let the receiver select its encoding before the transfer. */
struct ChainLockAnnouncement {
    static constexpr std::size_t WIRE_SIZE{4 * uint256::size() + sizeof(int32_t) +
                                           sizeof(uint8_t) + ACTIVE_QUORUMS * BITMAP_SIZE};
    static_assert(WIRE_SIZE == 333);

    uint256 logical_id;
    uint256 witness_id;
    int32_t height{-1};
    uint256 block_hash;
    uint256 quorum_context_hash;
    uint8_t selected_quorum_mask{0};
    std::array<QuorumBitmap, ACTIVE_QUORUMS> signer_bitmaps{};

    SERIALIZE_METHODS(ChainLockAnnouncement, obj)
    {
        READWRITE(obj.logical_id, obj.witness_id, obj.height, obj.block_hash,
                  obj.quorum_context_hash, obj.selected_quorum_mask);
        for (auto& bitmap : obj.signer_bitmaps) READWRITE(bitmap);
    }

    [[nodiscard]] bool IsStructurallyValid() const;
    /** Both IDs must come from this certificate's canonical bytes. */
    [[nodiscard]] static ChainLockAnnouncement FromFull(const FinalChainLock& full,
                                                         const uint256& logical_id,
                                                         const uint256& witness_id);
    friend bool operator==(const ChainLockAnnouncement&, const ChainLockAnnouncement&) = default;
};

/** Transport encoding of the same votes. Receivers supply the authenticated
 * paths from their roster descriptors and validate the resulting FinalChainLock. */
struct CompactFinalChainLock {
    static constexpr std::size_t WIRE_SIZE{
        ChainLockStatement::WIRE_SIZE + sizeof(uint8_t) +
        ACTIVE_QUORUMS * BITMAP_SIZE + sizeof(uint16_t) +
        FINAL_SIGNATURE_COUNT * sizeof(scheduled_wots::hidden::Body)};
    static_assert(WIRE_SIZE == 476'116);

    ChainLockStatement statement;
    uint8_t selected_quorum_mask{0};
    std::array<QuorumBitmap, ACTIVE_QUORUMS> signer_bitmaps{};
    std::vector<scheduled_wots::hidden::Body> signatures;
    // On the wire siblings follow only the bodies selected by the request.
    std::vector<scheduled_wots::hidden::Hash> siblings;
    ChainLockSignerBitmaps needed_siblings{};

    SERIALIZE_METHODS(CompactFinalChainLock, obj)
    {
        SER_WRITE(obj, if (!obj.IsStructurallyValid()) throw std::ios_base::failure("invalid compact ChainLock"));
        SerializeFinalChainLockHeader(obj, s, ser_action, CHILD_HIDDEN_SLOT_WOTS_V1);
        size_t ordinal{0}, sibling{0};
        SER_READ(obj, obj.signatures.resize(FINAL_SIGNATURE_COUNT); obj.siblings.clear());
        for (size_t slot = 0; slot < ACTIVE_QUORUMS; ++slot) {
            if (!IsQuorumBitmapSubset(obj.needed_siblings[slot], obj.signer_bitmaps[slot]))
                throw std::ios_base::failure("invalid compact sibling selection");
            for (size_t member = 0; member < QUORUM_SIZE; ++member) {
                if (!IsQuorumMemberSet(obj.signer_bitmaps[slot], member)) continue;
                READWRITE(obj.signatures.at(ordinal++));
                if (IsQuorumMemberSet(obj.needed_siblings[slot], member)) {
                    SER_READ(obj, obj.siblings.emplace_back());
                    READWRITE(obj.siblings.at(sibling++));
                }
            }
        }
    }

    [[nodiscard]] static size_t WireSize(const ChainLockSignerBitmaps& needed)
    {
        size_t count{0};
        for (const auto& bits : needed) count += CountSet(bits);
        return WIRE_SIZE + count * sizeof(scheduled_wots::hidden::Hash);
    }
    [[nodiscard]] static std::optional<CompactFinalChainLock> FromFull(const FinalChainLock& full, const ChainLockSignerBitmaps& needed = {});
    [[nodiscard]] bool IsStructurallyValid() const;
    friend bool operator==(const CompactFinalChainLock&, const CompactFinalChainLock&) = default;
};

[[nodiscard]] uint256 GetGlobalRegistrationHash(const uint256& genesis_hash,
                                                const uint256& pro_tx_hash,
                                                const GlobalKeyRecord& record,
                                                const uint256& transaction_inputs_hash);
[[nodiscard]] uint256 GetGlobalRotationHash(const uint256& genesis_hash,
                                            const uint256& pro_tx_hash,
                                            const GlobalKeyRecord& old_record,
                                            const GlobalKeyRecord& new_record,
                                            const uint256& transaction_inputs_hash);
[[nodiscard]] uint256 GetChildRootLeafHash(
    const uint256& genesis_hash,
    uint16_t slot,
    const FrozenChildRootRecord& record);
[[nodiscard]] uint256 GetQuorumContextHash(
    const uint256& genesis_hash,
    int32_t target_height,
    const uint256& target_block_hash,
    const std::array<QuorumDescriptor, ACTIVE_QUORUMS>& descriptors);
[[nodiscard]] uint256 GetChainLockShareHash(const uint256& genesis_hash,
                                           const ChainLockShareTranscript& transcript);
[[nodiscard]] uint256 GetChainLockShareId(const uint256& genesis_hash,
                                         const ChainLockShare& share);
[[nodiscard]] uint256 GetLogicalChainLockId(const uint256& genesis_hash,
                                           const ChainLockStatement& statement);
[[nodiscard]] uint256 GetWitnessId(const uint256& genesis_hash, const FinalChainLock& chainlock);

template <typename Stream>
FinalChainLock ReadFinalChainLock(Stream& stream, std::size_t payload_size)
{
    if (payload_size != FinalChainLock::WIRE_SIZE || payload_size > MAX_CHAINLOCK_SIZE) {
        throw std::ios_base::failure("invalid PQ ChainLock payload size");
    }
    FinalChainLock chainlock;
    stream >> chainlock;
    return chainlock;
}

template <typename Stream>
CompactFinalChainLock ReadCompactFinalChainLock(Stream& stream, std::size_t payload_size, const ChainLockSignerBitmaps& needed = {})
{
    if (payload_size != CompactFinalChainLock::WireSize(needed)) {
        throw std::ios_base::failure("invalid compact PQ ChainLock payload size");
    }
    CompactFinalChainLock chainlock;
    chainlock.needed_siblings = needed;
    stream >> chainlock;
    return chainlock;
}

[[nodiscard]] constexpr std::size_t FinalChainLockSerializedSize()
{
    return FinalChainLock::WIRE_SIZE;
}

static_assert(FinalChainLockSerializedSize() < MAX_CHAINLOCK_SIZE);
static_assert(ChainLockShareTranscript::WIRE_SIZE == 1'791);
static_assert(ChainLockShare::WIRE_SIZE == 3'151);
static_assert(CompactChainLockShare::WIRE_SIZE == 1'394);
static_assert(FinalChainLockSerializedSize() == 1'091'284);

} // namespace llmq::pq

#endif // SYSCOIN_LLMQ_PQ_CHAINLOCK_TYPES_H
