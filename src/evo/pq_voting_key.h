// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource/licenses/mit-license.php.

#ifndef SYSCOIN_EVO_PQ_VOTING_KEY_H
#define SYSCOIN_EVO_PQ_VOTING_KEY_H

#include <llmq/pq_chainlock_types.h>
#include <script/p2mr.h>
#include <span.h>

#include <algorithm>
#include <cstdint>
#include <ios>
#include <limits>
#include <string_view>

namespace llmq::pq {

[[nodiscard]] inline bool IsNullVotingPublicKey(const GlobalPublicKey& public_key) noexcept
{
    return std::all_of(public_key.begin(), public_key.end(),
                       [](uint8_t byte) { return byte == 0; });
}

/** Commitment recorded at delegation. A funding vote supplies the opening key. */
[[nodiscard]] inline GlobalPublicKey VotingAuthorityCommitment(const uint256& genesis,
                                                               const GlobalPublicKey& public_key)
{
    if (genesis.IsNull() || IsNullVotingPublicKey(public_key)) return {};
    constexpr auto role{p2mr::Role::VOTING};
    const uint256 digest{p2mr::AuthorityRoot(genesis, p2mr::KeyCommitment(genesis, public_key, role), role)};
    GlobalPublicKey commitment{};
    std::copy(digest.begin(), digest.end(), commitment.begin());
    return commitment;
}

/** Owner-delegated funding authority, independent of the operator key lifecycle. */
struct VotingKeyRecord {
    GlobalPublicKey commitment{};
    uint32_t key_version{0};
    int32_t activated_height{-1};

    [[nodiscard]] bool IsStructurallyValid() const noexcept
    {
        return key_version == 0
            ? activated_height == -1 && IsNullVotingPublicKey(commitment)
            : activated_height >= 0;
    }

    [[nodiscard]] bool HasActiveKey() const noexcept
    {
        return IsStructurallyValid() && key_version != 0 &&
               !IsNullVotingPublicKey(commitment);
    }

    [[nodiscard]] bool UpdateCommitment(const GlobalPublicKey& next_commitment,
                                      int32_t height) noexcept
    {
        if (!IsStructurallyValid() || height < 0) return false;
        if (commitment == next_commitment) return true;
        if (key_version == std::numeric_limits<uint32_t>::max()) return false;
        commitment = next_commitment;
        ++key_version;
        activated_height = height;
        return true;
    }

    SERIALIZE_METHODS(VotingKeyRecord, obj)
    {
        SER_WRITE(obj, if (!obj.IsStructurallyValid()) {
            throw std::ios_base::failure("non-canonical PQ voting-key record");
        });
        READWRITE(obj.commitment, obj.key_version, obj.activated_height);
        SER_READ(obj, if (!obj.IsStructurallyValid()) {
            throw std::ios_base::failure("non-canonical PQ voting-key record");
        });
    }

    friend bool operator==(const VotingKeyRecord&, const VotingKeyRecord&) = default;
};

template <typename Stream>
void SerializeVotingKeyCommitment(Stream& stream, const VotingKeyRecord& record)
{
    if (!record.IsStructurallyValid()) {
        throw std::ios_base::failure("non-canonical PQ voting-key commitment");
    }
    // Empty historical records must not change pre-PQ branch commitments.
    if (record.key_version == 0) return;
    constexpr std::string_view domain{"SYS_PQ_DMN_VOTING_KEY_V1"};
    stream.write(AsBytes(Span{domain.data(), domain.size()}));
    stream << record;
}

} // namespace llmq::pq

#endif // SYSCOIN_EVO_PQ_VOTING_KEY_H
