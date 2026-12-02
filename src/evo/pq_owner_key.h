// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource/licenses/mit-license.php.

#ifndef SYSCOIN_EVO_PQ_OWNER_KEY_H
#define SYSCOIN_EVO_PQ_OWNER_KEY_H

#include <llmq/pq_chainlock_types.h>
#include <script/p2mr.h>
#include <span.h>

#include <algorithm>
#include <cstdint>
#include <ios>
#include <limits>
#include <string_view>

namespace llmq::pq {

inline constexpr std::string_view PQ_OWNER_UPDATE_CONTEXT{"SYS_PQ_OWNER_UPDATE_V1"};
inline constexpr std::string_view PQ_GLOBAL_OWNER_REGISTER_CONTEXT{"SYS_PQ_GLOBAL_OWNER_REGISTER_V2"};

[[nodiscard]] inline bool IsNullOwnerPublicKey(const GlobalPublicKey& public_key) noexcept
{
    return std::all_of(public_key.begin(), public_key.end(), [](uint8_t byte) { return byte == 0; });
}

/** Only the incumbent key opens on chain. Its successor stays private in the owner's wallet. */
[[nodiscard]] inline GlobalPublicKey OwnerAuthorityCommitment(const uint256& genesis,
                                                               const GlobalPublicKey& public_key)
{
    if (genesis.IsNull() || IsNullOwnerPublicKey(public_key)) return {};
    constexpr auto role{p2mr::Role::OWNER};
    const uint256 digest{p2mr::AuthorityRoot(genesis, p2mr::KeyCommitment(genesis, public_key, role), role)};
    GlobalPublicKey commitment{};
    std::copy(digest.begin(), digest.end(), commitment.begin());
    return commitment;
}

struct OwnerKeyRecord {
    GlobalPublicKey commitment{};
    uint32_t key_version{0};
    int32_t activated_height{-1};
    // Zero selects an independently supplied key. A nonzero nonce selects a wallet-derived successor.
    uint256 derivation_nonce;

    [[nodiscard]] bool IsStructurallyValid() const noexcept
    {
        return key_version == 0
            ? activated_height == -1 && IsNullOwnerPublicKey(commitment) && derivation_nonce.IsNull()
            : activated_height >= 0 && !IsNullOwnerPublicKey(commitment) && (key_version > 1 || derivation_nonce.IsNull());
    }
    [[nodiscard]] bool HasActiveKey() const noexcept
    {
        return key_version != 0 && IsStructurallyValid();
    }
    [[nodiscard]] bool UpdateCommitment(const GlobalPublicKey& next, int32_t height, const uint256& nonce = {}) noexcept
    {
        if (!IsStructurallyValid() || height < 0 || IsNullOwnerPublicKey(next) ||
            commitment == next || (key_version == 0 && !nonce.IsNull()) || key_version == std::numeric_limits<uint32_t>::max()) return false;
        commitment = next;
        derivation_nonce = nonce;
        ++key_version;
        activated_height = height;
        return true;
    }
    SERIALIZE_METHODS(OwnerKeyRecord, obj)
    {
        SER_WRITE(obj, if (!obj.IsStructurallyValid()) {
            throw std::ios_base::failure("non-canonical PQ owner-key record");
        });
        READWRITE(obj.commitment, obj.key_version, obj.activated_height);
        if (obj.key_version > 1) {
            READWRITE(obj.derivation_nonce);
        } else {
            SER_READ(obj, obj.derivation_nonce.SetNull());
        }
        SER_READ(obj, if (!obj.IsStructurallyValid()) {
            throw std::ios_base::failure("non-canonical PQ owner-key record");
        });
    }
    friend bool operator==(const OwnerKeyRecord&, const OwnerKeyRecord&) = default;
};

template <typename Stream>
void SerializeOwnerKeyCommitment(Stream& stream, const OwnerKeyRecord& record)
{
    if (!record.IsStructurallyValid()) throw std::ios_base::failure("non-canonical PQ owner-key commitment");
    // Historical states retain their exact commitments before opt-in enrollment.
    if (record.key_version == 0) return;
    constexpr std::string_view domain{"SYS_PQ_DMN_OWNER_KEY_V1"};
    stream.write(AsBytes(Span{domain.data(), domain.size()}));
    stream << record;
}

} // namespace llmq::pq

#endif // SYSCOIN_EVO_PQ_OWNER_KEY_H
