// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see COPYING.
#ifndef SYSCOIN_LLMQ_PQ_OPERATOR_SHRINCS_H
#define SYSCOIN_LLMQ_PQ_OPERATOR_SHRINCS_H

#include <crypto/shrincs_dev.h>
#include <llmq/pq_global_auth.h>
#include <streams.h>
#include <version.h>

#include <algorithm>
#include <array>
#include <ios>
#include <limits>
#include <optional>
#include <utility>

namespace llmq::pq::operator_v2 {

inline constexpr uint16_t RECORD_VERSION{2};
inline constexpr uint16_t SHA256_SHRINCS_PROFILE{2};
inline constexpr uint8_t TRANSITION_VERSION{1};
inline constexpr uint16_t MNAUTH_WIRE_VERSION{2};
using PublicKey = shrincs_dev::PublicKey;
using Signature = std::array<uint8_t, 5777>;

inline bool IsStatelessProof(const Signature& signature)
{
    return signature.front() == 0xff;
}

struct OperatorRecord {
    static constexpr size_t WIRE_SIZE{4 + 4 + PublicKey{}.size() + ChildKeyTreeCommitment::WIRE_SIZE + 4};
    uint16_t version{RECORD_VERSION};
    uint16_t profile{SHA256_SHRINCS_PROFILE};
    uint32_t key_version{0};
    PublicKey public_key{};
    ChildKeyTreeCommitment child;
    uint32_t activated_height{0};

    bool IsValid() const
    {
        return version == RECORD_VERSION && profile == SHA256_SHRINCS_PROFILE &&
               key_version != 0 && child.IsStructurallyValid() &&
               std::any_of(public_key.begin(), public_key.end(), [](uint8_t byte) { return byte != 0; });
    }

    SERIALIZE_METHODS(OperatorRecord, obj)
    {
        SER_WRITE(obj, if (!obj.IsValid()) throw std::ios_base::failure("invalid SHA256 operator record"));
        READWRITE(obj.version, obj.profile);
        SER_READ(obj, if (obj.version != RECORD_VERSION || obj.profile != SHA256_SHRINCS_PROFILE) {
            throw std::ios_base::failure("unsupported operator record version or scheme");
        });
        READWRITE(obj.key_version, obj.public_key, obj.child, obj.activated_height);
        SER_READ(obj, if (!obj.IsValid()) throw std::ios_base::failure("invalid SHA256 operator record"));
    }

    friend bool operator==(const OperatorRecord&, const OperatorRecord&) = default;
};

enum class Operation : uint8_t { INITIAL = 0, RECOVERY = 1, ROTATE = 2 };

/** Inner proof only. The provider envelope still must independently authorize the owner. */
struct KeyTransition {
    static constexpr size_t WIRE_SIZE{2 + 32 + 32 + OperatorRecord::WIRE_SIZE + Signature{}.size()};
    static constexpr size_t ROTATE_WIRE_SIZE{WIRE_SIZE + Signature{}.size()};

    uint8_t version{TRANSITION_VERSION};
    Operation operation{Operation::INITIAL};
    uint256 protx;
    uint256 inputs_hash;
    OperatorRecord candidate;
    Signature candidate_pop{};
    Signature current_authorization{};

    bool IsHeaderValid() const
    {
        return version == TRANSITION_VERSION && (operation == Operation::INITIAL ||
            operation == Operation::RECOVERY || operation == Operation::ROTATE) &&
            !protx.IsNull() && !inputs_hash.IsNull();
    }

    bool IsValid() const
    {
        if (!IsHeaderValid() || !candidate.IsValid() || candidate.activated_height != 0 ||
            !IsStatelessProof(candidate_pop)) return false;
        return operation == Operation::ROTATE ? IsStatelessProof(current_authorization) :
            std::all_of(current_authorization.begin(), current_authorization.end(), [](uint8_t byte) { return byte == 0; });
    }

    SERIALIZE_METHODS(KeyTransition, obj)
    {
        SER_WRITE(obj, if (!obj.IsValid()) throw std::ios_base::failure("invalid SHA256 operator transition"));
        auto operation{static_cast<uint8_t>(obj.operation)};
        READWRITE(obj.version, operation, obj.protx, obj.inputs_hash);
        SER_READ(obj, obj.operation = static_cast<operator_v2::Operation>(operation));
        SER_READ(obj, if (!obj.IsHeaderValid()) throw std::ios_base::failure("invalid SHA256 operator transition header"));
        READWRITE(obj.candidate, obj.candidate_pop);
        if (obj.operation == operator_v2::Operation::ROTATE) {
            READWRITE(obj.current_authorization);
        } else {
            SER_READ(obj, obj.current_authorization = {});
        }
        SER_READ(obj, if (!obj.IsValid()) throw std::ios_base::failure("invalid SHA256 operator transition"));
    }

    friend bool operator==(const KeyTransition&, const KeyTransition&) = default;
};

struct MNAUTHMessage {
    static constexpr size_t WIRE_SIZE{2 + 32 + 4 + 1 + Signature{}.size()};
    uint16_t version{MNAUTH_WIRE_VERSION};
    uint256 protx;
    uint32_t key_version{0};
    MNAUTHSignerRole role{MNAUTHSignerRole::INITIATOR};
    Signature signature{};

    bool IsHeaderValid() const
    {
        return version == MNAUTH_WIRE_VERSION && !protx.IsNull() && key_version != 0 &&
            (role == MNAUTHSignerRole::INITIATOR || role == MNAUTHSignerRole::RESPONDER);
    }

    SERIALIZE_METHODS(MNAUTHMessage, obj)
    {
        SER_WRITE(obj, if (!obj.IsHeaderValid() || !IsStatelessProof(obj.signature)) {
            throw std::ios_base::failure("invalid SHA256 operator MNAUTH");
        });
        auto role{static_cast<uint8_t>(obj.role)};
        READWRITE(obj.version, obj.protx, obj.key_version, role);
        SER_READ(obj, obj.role = static_cast<MNAUTHSignerRole>(role));
        SER_READ(obj, if (!obj.IsHeaderValid()) throw std::ios_base::failure("invalid SHA256 operator MNAUTH header"));
        READWRITE(obj.signature);
        SER_READ(obj, if (!IsStatelessProof(obj.signature)) throw std::ios_base::failure("non-stateless operator MNAUTH"));
    }

    friend bool operator==(const MNAUTHMessage&, const MNAUTHMessage&) = default;
};

static_assert(OperatorRecord::WIRE_SIZE == 140);
static_assert(KeyTransition::WIRE_SIZE == 5983 && KeyTransition::ROTATE_WIRE_SIZE == 11760);
static_assert(MNAUTHMessage::WIRE_SIZE == 5816);

template<class Value>
[[nodiscard]] bool DecodeExact(Span<const unsigned char> bytes, Value& destination,
                              size_t additional_size = Value::WIRE_SIZE)
{
    if (bytes.size() != Value::WIRE_SIZE && bytes.size() != additional_size) return false;
    try {
        SpanReader stream{SER_NETWORK, PROTOCOL_VERSION, bytes};
        Value message;
        stream >> message;
        if (!stream.empty()) return false;
        destination = std::move(message);
        return true;
    } catch (const std::ios_base::failure&) {
        return false;
    }
}

inline bool DecodeStoredOperatorRecord(Span<const unsigned char> bytes, OperatorRecord& record)
{
    OperatorRecord candidate;
    if (!DecodeExact(bytes, candidate) || candidate.activated_height == 0) return false;
    record = std::move(candidate);
    return true;
}

inline bool DecodeKeyTransition(Span<const unsigned char> bytes, KeyTransition& transition)
{
    return DecodeExact(bytes, transition, KeyTransition::ROTATE_WIRE_SIZE);
}

inline bool DecodeMNAUTHMessage(Span<const unsigned char> bytes, MNAUTHMessage& message)
{
    return DecodeExact(bytes, message);
}

struct TransitionDigests {
    uint256 candidate;
    std::optional<uint256> current;
};

[[nodiscard]] std::optional<TransitionDigests> GetTransitionDigests(
    const uint256& genesis, const std::optional<OperatorRecord>& current,
    const KeyTransition& transition);

[[nodiscard]] bool VerifyTransition(const uint256& genesis,
    const std::optional<OperatorRecord>& current, const KeyTransition& transition);

[[nodiscard]] std::optional<uint256> GetProviderServiceAuthorizationHash(
    const uint256& genesis, const OperatorRecord& current,
    const ProviderServiceAuthorization& authorization);

[[nodiscard]] bool VerifyProviderServiceAuthorization(const uint256& genesis,
    const OperatorRecord& current, const ProviderServiceAuthorization& authorization,
    const Signature& signature);

[[nodiscard]] std::optional<uint256> GetProviderRevokeAuthorizationHash(
    const uint256& genesis, const OperatorRecord& current,
    const ProviderRevokeAuthorization& authorization);

[[nodiscard]] bool VerifyProviderRevokeAuthorization(const uint256& genesis,
    const OperatorRecord& current, const ProviderRevokeAuthorization& authorization,
    const Signature& signature);

[[nodiscard]] std::optional<uint256> GetMNAUTHAuthorizationHash(
    const uint256& genesis, const OperatorRecord& initiator, const OperatorRecord& responder,
    const MNAUTHTranscript& transcript, uint64_t required_service_flags);

[[nodiscard]] bool VerifyMNAUTH(const uint256& genesis,
    const OperatorRecord& initiator, const OperatorRecord& responder,
    const MNAUTHTranscript& transcript, uint64_t required_service_flags, const MNAUTHMessage& message);

} // namespace llmq::pq::operator_v2

#endif // SYSCOIN_LLMQ_PQ_OPERATOR_SHRINCS_H
