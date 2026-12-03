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
inline constexpr std::string_view PQ_GLOBAL_OWNER_REGISTER_CONTEXT{"SYS_PQ_GLOBAL_P2MR_OWNER_REGISTER_V1"};

[[nodiscard]] inline bool IsNullOwnerPublicKey(const GlobalPublicKey& public_key) noexcept
{
    return std::all_of(public_key.begin(), public_key.end(), [](uint8_t byte) { return byte == 0; });
}

/** Only the incumbent key opens on chain. Its successor stays private in the owner's wallet. */
[[nodiscard]] inline GlobalPublicKey OwnerAuthorityCommitment(const uint256& genesis,
                                                               const GlobalPublicKey& public_key,
                                                               uint8_t leaf_version = p2mr::SLH_LEAF_VERSION)
{
    return p2mr::OpenAuthority(genesis, public_key, p2mr::Role::OWNER, leaf_version);
}

struct OwnerKeyRecord {
    GlobalPublicKey commitment{};
    uint32_t key_version{0};
    int32_t activated_height{-1};
    // First PQ enrollment on this branch, retained when the owner rotates.
    int32_t enrolled_height{-1};
    // Zero selects an independently supplied key. A nonzero nonce selects a wallet-derived successor.
    uint256 derivation_nonce;

    [[nodiscard]] bool IsStructurallyValid() const noexcept
    {
        return key_version == 0
            ? activated_height == -1 && enrolled_height == -1 && IsNullOwnerPublicKey(commitment) && derivation_nonce.IsNull()
            : enrolled_height >= 0 && enrolled_height <= activated_height && !IsNullOwnerPublicKey(commitment) &&
              (key_version > 1 || enrolled_height == activated_height);
    }
    [[nodiscard]] bool HasActiveKey() const noexcept
    {
        return key_version != 0 && IsStructurallyValid();
    }
    [[nodiscard]] bool WasEnrolledAt(int32_t height) const noexcept
    {
        return HasActiveKey() && enrolled_height <= height;
    }
    [[nodiscard]] bool UpdateCommitment(const GlobalPublicKey& next, int32_t height, const uint256& nonce = {}) noexcept
    {
        if (!IsStructurallyValid() || height < 0 || height < activated_height || IsNullOwnerPublicKey(next) ||
            commitment == next || (key_version == 0 && !nonce.IsNull()) || key_version == std::numeric_limits<uint32_t>::max()) return false;
        if (key_version == 0) enrolled_height = height;
        commitment = next;
        derivation_nonce = nonce;
        ++key_version;
        activated_height = height;
        return true;
    }
    [[nodiscard]] bool EnrollBoundOwner(const GlobalPublicKey& next, int32_t height, const uint256& nonce) noexcept
    {
        if (key_version != 0 || nonce.IsNull() || !UpdateCommitment(next, height)) return false;
        derivation_nonce = nonce;
        return true;
    }
    SERIALIZE_METHODS(OwnerKeyRecord, obj)
    {
        SER_WRITE(obj, if (!obj.IsStructurallyValid()) {
            throw std::ios_base::failure("non-canonical PQ owner-key record");
        });
        // SYSCOIN: an impossible activation height tags a derived first owner. Other records
        // retain their exact bytes so pre-enrollment checkpoints and state roots stay stable.
        constexpr int32_t BOUND_OWNER_HEIGHT_TAG{-2};
        int32_t height{obj.key_version == 1 && !obj.derivation_nonce.IsNull() ? BOUND_OWNER_HEIGHT_TAG : obj.activated_height};
        READWRITE(obj.commitment, obj.key_version, height);
        if (height == BOUND_OWNER_HEIGHT_TAG && obj.key_version == 1) {
            READWRITE(obj.activated_height, obj.derivation_nonce);
            if (obj.derivation_nonce.IsNull()) throw std::ios_base::failure("missing bound owner nonce");
            SER_READ(obj, obj.enrolled_height = obj.activated_height);
        } else if (obj.key_version > 1) {
            SER_READ(obj, obj.activated_height = height);
            READWRITE(obj.derivation_nonce, obj.enrolled_height);
        } else {
            SER_READ(obj, obj.activated_height = height; obj.derivation_nonce.SetNull(); obj.enrolled_height = height);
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
