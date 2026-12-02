// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/pq_hidden_slot_certificate.h>
#include <streams.h>

namespace llmq::pq::hidden_slot {
namespace {

template <typename Visit>
bool VisitSigners(const ChainLockSignerBitmaps& bitmaps, Visit visit)
{
    std::size_t ordinal{0};
    for (std::size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        for (std::size_t member{0}; member < QUORUM_SIZE; ++member) {
            if (IsQuorumMemberSet(bitmaps[slot], member) && !visit(slot, member, ordinal++)) {
                return false;
            }
        }
    }
    return ordinal == FINAL_SIGNATURE_COUNT;
}

bool MatchesOffer(const uint256& genesis, const FullCertificate& full, const ChainLockAnnouncement& offer)
{
    const auto& statement{full.statement};
    return full.selected_quorum_mask == offer.selected_quorum_mask && full.signer_bitmaps == offer.signer_bitmaps &&
           statement.height == offer.height && statement.block_hash == offer.block_hash &&
           statement.quorum_context_hash == offer.quorum_context_hash &&
           GetLogicalChainLockId(genesis, statement) == offer.logical_id;
}

bool MatchesRosters(const uint256& genesis, const ChainLockScheduleConfig& schedule,
                    const FrozenQuorumRosters& rosters, const FullCertificate& full)
{
    const auto epochs{ActiveEpochsAtHeight(schedule, full.statement.height)};
    if (!epochs) return false;
    std::array<QuorumDescriptor, ACTIVE_QUORUMS> descriptors;
    for (std::size_t i{0}; i < rosters.size(); ++i) {
        const auto& descriptor{rosters[i].descriptor};
        if (descriptor.profile != crypto::PROFILE_ID || descriptor.epoch != (*epochs)[i].epoch ||
            descriptor.base_height != (*epochs)[i].base_height ||
            !IsQuorumBitmapSubset(full.signer_bitmaps[i], descriptor.valid_members)) return false;
        descriptors[i] = descriptor;
    }
    return GetQuorumContextHash(genesis, full.statement.height, full.statement.block_hash, descriptors) ==
           full.statement.quorum_context_hash;
}

template <typename ReadProof>
std::optional<FullCertificate> Decode(const uint256& genesis, const ChainLockScheduleConfig& schedule,
    const FrozenQuorumRosters& rosters, uint8_t authorization_mask, const ChainLockAnnouncement& offer,
    std::span<const uint8_t> bytes, ReadProof read_proof)
{
    if (genesis.IsNull() || !offer.IsStructurallyValid() || !IsSigningRosterAuthorizationMask(authorization_mask) ||
        (offer.selected_quorum_mask & ~authorization_mask) != 0) return std::nullopt;
    try {
        SpanReader reader{0, Span<const uint8_t>{bytes.data(), bytes.size()}};
        FullCertificate full;
        SerializeFinalChainLockHeader(full, reader, ActionUnserialize{}, crypto::PROFILE_ID);
        if (!MatchesOffer(genesis, full, offer) || !MatchesRosters(genesis, schedule, rosters, full)) {
            return std::nullopt;
        }
        full.signatures.reserve(FINAL_SIGNATURE_COUNT);
        const bool complete{VisitSigners(full.signer_bitmaps, [&](std::size_t slot, std::size_t member, std::size_t ordinal) {
            const auto authority{FrozenAuthority::FromRoster(genesis, rosters[slot], member)};
            if (!authority) return false;
            const ChainLockShareTranscript transcript{full.statement, authority->epoch, authority->quorum_base_hash,
                                                      authority->member_index, authority->operator_id};
            const auto binding{MakeBinding(*authority, schedule, transcript)};
            if (!binding) return false;
            auto proof{read_proof(reader, *binding, slot, member, ordinal)};
            if (!proof) return false;
            full.signatures.push_back(std::move(*proof));
            return true;
        })};
        if (!complete || !reader.empty() ||
            TaggedHash(CHAINLOCK_WITNESS_ID_DOMAIN, genesis, full) != offer.witness_id) return std::nullopt;
        return full;
    } catch (const std::ios_base::failure&) {
        return std::nullopt;
    }
}
} // namespace

bool FullCertificate::IsStructurallyValid() const
{
    return statement.IsStructurallyValid(crypto::PROFILE_ID) && IsSelectedQuorumMask(selected_quorum_mask) &&
           AreChainLockSignerBitmapsValid(selected_quorum_mask, signer_bitmaps) && signatures.size() == FINAL_SIGNATURE_COUNT;
}

bool CompactRequest::IsStructurallyValid() const
{
    if (!offer.IsStructurallyValid()) return false;
    for (std::size_t slot{0}; slot < ACTIVE_QUORUMS; ++slot) {
        if (!IsQuorumBitmapSubset(needed_siblings[slot], offer.signer_bitmaps[slot])) return false;
    }
    return true;
}

std::size_t CompactRequest::ResponseSize() const
{
    std::size_t siblings{0};
    for (const auto& bits : needed_siblings) siblings += CountSet(bits);
    return FullCertificate::HEADER_SIZE + sizeof(crypto::Body) * FINAL_SIGNATURE_COUNT + sizeof(crypto::Hash) * siblings;
}

std::optional<ChainLockAnnouncement> Announce(const uint256& genesis, const FullCertificate& full)
{
    if (genesis.IsNull() || !full.IsStructurallyValid()) return std::nullopt;
    const auto& statement{full.statement};
    return ChainLockAnnouncement{GetLogicalChainLockId(genesis, statement),
        TaggedHash(CHAINLOCK_WITNESS_ID_DOMAIN, genesis, full), statement.height, statement.block_hash,
        statement.quorum_context_hash, full.selected_quorum_mask, full.signer_bitmaps};
}

std::optional<std::vector<uint8_t>> EncodeFull(const FullCertificate& full)
{
    if (!full.IsStructurallyValid()) return std::nullopt;
    std::vector<uint8_t> bytes;
    bytes.reserve(FullCertificate::WIRE_SIZE);
    CVectorWriter writer{0, bytes, 0};
    writer << full;
    return bytes;
}

std::optional<std::vector<uint8_t>> EncodeAdaptive(const uint256& genesis,
    const FullCertificate& full, const CompactRequest& request)
{
    if (!request.IsStructurallyValid() || Announce(genesis, full) != request.offer) return std::nullopt;
    std::vector<uint8_t> bytes;
    bytes.reserve(request.ResponseSize());
    CVectorWriter writer{0, bytes, 0};
    SerializeFinalChainLockHeader(full, writer, ActionSerialize{}, crypto::PROFILE_ID);
    const bool complete{VisitSigners(full.signer_bitmaps, [&](std::size_t slot, std::size_t member, std::size_t ordinal) {
        const auto& proof{full.signatures[ordinal]};
        writer << proof.body;
        if (IsQuorumMemberSet(request.needed_siblings[slot], member)) writer << proof.inner.front();
        return true;
    })};
    if (!complete) return std::nullopt;
    return bytes;
}

std::optional<FullCertificate> DecodeFull(const uint256& genesis, const ChainLockScheduleConfig& schedule,
    const FrozenQuorumRosters& rosters, uint8_t authorization_mask, const ChainLockAnnouncement& offer,
    std::span<const uint8_t> bytes)
{
    if (bytes.size() != FullCertificate::WIRE_SIZE || genesis.IsNull() || !offer.IsStructurallyValid()) {
        return std::nullopt;
    }
    // A cold response is the entire witness, so reject an unrelated upload
    // before any WOTS work. Decode also checks the reserialized canonical ID.
    CHashWriter wire{SER_GETHASH, 0};
    WriteDomain(wire, CHAINLOCK_WITNESS_ID_DOMAIN);
    wire << genesis;
    wire.write(AsBytes(Span{bytes.data(), bytes.size()}));
    if (wire.GetHash() != offer.witness_id) return std::nullopt;
    return Decode(genesis, schedule, rosters, authorization_mask, offer, bytes,
        [](SpanReader& reader, const ShareBinding& binding, std::size_t, std::size_t, std::size_t) -> std::optional<FullProof> {
            FullProof proof;
            reader >> proof;
            if (!VerifyFull(binding, proof)) return std::nullopt;
            return proof;
        });
}

std::optional<FullCertificate> DecodeAdaptive(const uint256& genesis, const ChainLockScheduleConfig& schedule,
    const FrozenQuorumRosters& rosters, uint8_t authorization_mask, const CompactRequest& request,
    std::span<PairCache* const> caches, std::span<const uint8_t> bytes)
{
    if (caches.size() != FINAL_SIGNATURE_COUNT || !request.IsStructurallyValid() ||
        bytes.size() != request.ResponseSize()) return std::nullopt;
    return Decode(genesis, schedule, rosters, authorization_mask, request.offer, bytes,
        [&](SpanReader& reader, const ShareBinding& binding, std::size_t slot, std::size_t member,
            std::size_t ordinal) -> std::optional<FullProof> {
            if (!caches[ordinal]) return std::nullopt;
            crypto::Body body;
            reader >> body;
            std::optional<crypto::Hash> sibling;
            if (IsQuorumMemberSet(request.needed_siblings[slot], member)) reader >> sibling.emplace();
            return caches[ordinal]->Expand(binding, body, sibling);
        });
}
} // namespace llmq::pq::hidden_slot
