// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/pqkey.h>

#include <hash.h>
#include <evo/pq_owner_key.h>
#include <evo/pq_voting_key.h>
#include <streams.h>
#include <crypto/common.h>
#include <crypto/hmac_sha512.h>
#include <support/cleanse.h>
#include <span.h>
#include <util/strencodings.h>

#include <algorithm>
#include <array>

namespace wallet {
extern "C" size_t syscoin_shrincs_wallet_sign(const unsigned char*, const unsigned char*, uint8_t, unsigned char*, unsigned char*);

bool DeriveShrincsOwner(const CKeyingMaterial& master, const uint256* anchor, uint32_t version, const uint256& nonce,
                       shrincs_dev::PublicKey& public_key, ShrincsOwnerOperation operation, const uint256& digest,
                       std::vector<unsigned char>* signature)
{
    if (master.size() != PQ_MASTER_BYTES || (anchor == nullptr) != (version == 0) || (anchor == nullptr) != nonce.IsNull() ||
        (anchor && anchor->IsNull()) || (operation != ShrincsOwnerOperation::KEY && !signature)) return false;
    const std::string_view domain{version == 0 ? "SYS_OWNER_WALLET_INITIAL_SHRINCS_V1" :
                                  version == 1 ? "SYS_OWNER_WALLET_BOOTSTRAP_SHRINCS_V1" : "SYS_OWNER_WALLET_SUCCESSOR_SHRINCS_V1"};
    CHMAC_SHA512 hmac{master.data(), 32};
    hmac.Write(reinterpret_cast<const unsigned char*>(domain.data()), domain.size()).Write(master.data() + 32, 32);
    if (anchor) {
        unsigned char le[4];
        WriteLE32(le, version);
        hmac.Write(anchor->begin(), 32).Write(le, 4).Write(nonce.begin(), 32);
    }
    CKeyingMaterial seed(64);
    hmac.Finalize(seed.data());
    memory_cleanse(&hmac, sizeof(hmac));
    public_key.fill(0);
    PQStatelessSignature out{};
    const auto n{syscoin_shrincs_wallet_sign(seed.data(), digest.begin(), static_cast<uint8_t>(operation), public_key.data(), out.data())};
    if (operation == ShrincsOwnerOperation::KEY) return n == 1;
    if (!n || n > out.size()) return false;
    const bool spend{operation == ShrincsOwnerOperation::SPEND || operation == ShrincsOwnerOperation::SPEND_SHORT};
    const Span<const unsigned char> message{digest.begin(), digest.size()}, proof{out.data(), n};
    if (!(spend ? shrincs_dev::VerifyOwnerSpend(public_key, message, proof) : shrincs_dev::VerifyOwner(public_key, message, proof))) return false;
    signature->assign(out.begin(), out.begin() + n);
    return true;
}

bool MatchesOwnerDerivation(const CKeyingMaterial& master, const DerivedOwnerAddress& address)
{
    if (!address.path.IsValid() || address.path.nonce.IsNull()) return false;
    shrincs_dev::PublicKey opening;
    return DeriveShrincsOwner(master, &address.path.pro_tx_hash, address.path.version, address.path.nonce, opening) &&
           llmq::pq::OwnerAuthorityCommitment(uint256{Span{master}.last(32)}, opening) == address.root;
}

namespace {

bool DeriveRoleKey(PQKeyRole role, const CKeyingMaterial& master, shrincs_dev::PublicKey& opening,
                   const uint256* digest = nullptr, PQStatelessSignature* signature = nullptr, PQKeyUse use = PQKeyUse::SPEND)
{
    if (use == PQKeyUse::FUNDING_VOTE && role != PQKeyRole::VOTING) return false;
    if (master.size() != PQ_MASTER_BYTES || bool(digest) != bool(signature)) return false;
    std::string_view domain;
    uint8_t operation;
    switch (role) {
    case PQKeyRole::VOTING: domain = "SYS_WALLET_SHRINCS_VOTE_V1"; operation = use == PQKeyUse::FUNDING_VOTE ? 5 : 8; break;
    case PQKeyRole::COLLATERAL: domain = "SYS_WALLET_SHRINCS_COLD_V1"; operation = 6; break;
    case PQKeyRole::PAYMENT: domain = "SYS_WALLET_SHRINCS_PAYMENT_V1"; operation = 7; break;
    default: return false;
    }
    CKeyingMaterial seed(CHMAC_SHA512::OUTPUT_SIZE);
    CHMAC_SHA512 kdf{master.data(), 32};
    kdf.Write(reinterpret_cast<const unsigned char*>(domain.data()), domain.size())
       .Write(master.data() + 32, 32).Finalize(seed.data());
    memory_cleanse(&kdf, sizeof(kdf));
    opening.fill(0);
    if (signature) signature->fill(0);
    const auto size{syscoin_shrincs_wallet_sign(seed.data(), digest ? digest->begin() : nullptr,
        digest ? operation : 0, opening.data(), signature ? signature->data() : nullptr)};
    return signature ? size == signature->size() : size == 1;
}

constexpr std::string_view PREFIX{"syspqkey2:"};
constexpr std::string_view HEX_DIGITS{"0123456789abcdef"};
constexpr std::array<unsigned char, 6> HEADER{'S', 'P', 'Q', 'K', 2, 2};
constexpr size_t HEADER_SIZE{HEADER.size() + 1};
constexpr size_t PAYLOAD_SIZE{HEADER_SIZE + sizeof(shrincs_dev::PublicKey) + PQ_MASTER_BYTES};
constexpr size_t DERIVED_OWNER_SIZE{3 * uint256::size() + sizeof(uint32_t)};

bool IsValidRecord(const PQKeyExport& record, shrincs_dev::PublicKey& opening)
{
    const auto role{static_cast<PQKeyRole>(record.roles)};
    if (llmq::pq::IsNullOwnerPublicKey(record.public_key) ||
        (record.collateral_bootstrap_owner && (role != PQKeyRole::COLLATERAL || record.collateral_bootstrap_owner->IsNull())) ||
        (record.initial_owner_opened && role != PQKeyRole::OWNER) ||
        (record.derived_owner && (role != PQKeyRole::OWNER ||
         !MatchesOwnerDerivation(record.secret, *record.derived_owner)))) return false;
    return ShrincsKeyId(role, record.secret, opening) == record.public_key;
}

} // namespace

PQKeyId ShrincsKeyId(PQKeyRole role, const CKeyingMaterial& master, shrincs_dev::PublicKey& opening)
{
    if (master.size() != PQ_MASTER_BYTES) return {};
    const uint256 genesis{Span{master}.last(32)};
    if (genesis.IsNull()) return {};
    if (role == PQKeyRole::OWNER) {
        if (!DeriveShrincsOwner(master, nullptr, 0, {}, opening)) return {};
        return llmq::pq::OwnerAuthorityCommitment(genesis, opening);
    }
    if (!DeriveRoleKey(role, master, opening)) return {};
    if (role == PQKeyRole::VOTING) return llmq::pq::VotingAuthorityCommitment(genesis, opening);
    const uint256 commitment{role == PQKeyRole::PAYMENT ? p2mr::ShrincsPaymentRoot(genesis, opening) :
                                                        p2mr::ShrincsColdCollateralKeyCommitment(genesis, opening)};
    PQKeyId id;
    std::copy(commitment.begin(), commitment.end(), id.begin());
    return id;
}

bool SignShrincsRole(PQKeyRole role, PQKeyUse use, const CKeyingMaterial& master, const shrincs_dev::PublicKey& opening,
                     const uint256& digest, PQStatelessSignature& signature)
{
    shrincs_dev::PublicKey derived;
    if (!DeriveRoleKey(role, master, derived, &digest, &signature, use) || derived != opening) return false;
    const Span<const unsigned char> message{digest.begin(), digest.size()};
    switch (role) {
    case PQKeyRole::VOTING:
        return use == PQKeyUse::FUNDING_VOTE ? shrincs_dev::VerifyFundingVote(opening, message, signature)
                                             : shrincs_dev::VerifyVotingSpend(opening, message, signature);
    case PQKeyRole::COLLATERAL: return shrincs_dev::VerifyColdCollateralSpend(opening, message, signature);
    case PQKeyRole::PAYMENT: return shrincs_dev::VerifyPayment(opening, message, signature);
    default: return false;
    }
}

std::optional<std::string> EncodePQKey(const PQKeyExport& record, std::string& error)
{
    error = "Invalid PQ key record";
    shrincs_dev::PublicKey opening;
    if (!IsValidRecord(record, opening)) return std::nullopt;
    CKeyingMaterial payload;
    payload.reserve(PAYLOAD_SIZE + DERIVED_OWNER_SIZE + 4);
    payload.insert(payload.end(), HEADER.begin(), HEADER.end());
    payload.push_back(record.roles);
    payload.insert(payload.end(), opening.begin(), opening.end());
    payload.insert(payload.end(), record.secret.begin(), record.secret.end());
    if (record.collateral_bootstrap_owner) payload.insert(payload.end(), record.collateral_bootstrap_owner->begin(), record.collateral_bootstrap_owner->end());
    if (record.derived_owner) {
        CDataStream path{SER_NETWORK, 0};
        path << *record.derived_owner;
        const auto bytes{MakeUCharSpan(path)};
        payload.insert(payload.end(), bytes.begin(), bytes.end());
    }
    const uint256 checksum{Hash(Span{payload})};
    payload.insert(payload.end(), checksum.begin(), checksum.begin() + 4);
    std::string encoded;
    encoded.reserve(PREFIX.size() + payload.size() * 2);
    encoded.append(PREFIX);
    for (const unsigned char byte : payload) {
        encoded.push_back(HEX_DIGITS[byte >> 4]);
        encoded.push_back(HEX_DIGITS[byte & 15]);
    }
    error.clear();
    return encoded;
}

std::optional<PQKeyExport> DecodePQKey(std::string_view encoded, std::string& error)
{
    error = "Invalid PQ key encoding";
    if (!encoded.starts_with(PREFIX)) return std::nullopt;
    encoded.remove_prefix(PREFIX.size());
    constexpr size_t checked_size{PAYLOAD_SIZE + 4};
    const bool has_path{encoded.size() == 2 * (checked_size + DERIVED_OWNER_SIZE)};
    const bool bound{encoded.size() == 2 * (checked_size + uint256::size())};
    if (encoded.size() != 2 * checked_size && !has_path && !bound) return std::nullopt;
    // Decode into locked storage without a transient plaintext byte vector.
    CKeyingMaterial checked(encoded.size() / 2, 0);
    for (size_t i{0}; i < checked.size(); ++i) {
        const int high{HexDigit(encoded[2 * i])};
        const int low{HexDigit(encoded[2 * i + 1])};
        if (high < 0 || low < 0 || encoded[2 * i] != HEX_DIGITS[high] || encoded[2 * i + 1] != HEX_DIGITS[low]) return std::nullopt;
        checked[i] = (high << 4) | low;
    }
    const uint256 checksum{Hash(Span{checked}.first(checked.size() - 4))};
    if (!std::equal(checksum.begin(), checksum.begin() + 4, checked.end() - 4) ||
        !std::equal(HEADER.begin(), HEADER.end(), checked.begin())) return std::nullopt;
    PQKeyExport record;
    const auto role{checked[HEADER.size()]};
    if (role != 1 && role != 2 && role != 4 && role != 8) return std::nullopt;
    record.roles = role;
    record.initial_owner_opened = role == 2;
    record.secret.assign(checked.begin() + PAYLOAD_SIZE - PQ_MASTER_BYTES, checked.begin() + PAYLOAD_SIZE);
    if (has_path) {
        CDataStream path{Span{checked}.subspan(PAYLOAD_SIZE, DERIVED_OWNER_SIZE), SER_NETWORK, 0};
        path >> record.derived_owner.emplace();
    }
    if (bound) record.collateral_bootstrap_owner.emplace(Span{checked}.subspan(PAYLOAD_SIZE, uint256::size()));
    shrincs_dev::PublicKey opening;
    record.public_key = ShrincsKeyId(static_cast<PQKeyRole>(record.roles), record.secret, opening);
    if (llmq::pq::IsNullOwnerPublicKey(record.public_key) ||
        !std::equal(opening.begin(), opening.end(), checked.begin() + HEADER_SIZE) ||
        (has_path && (role != 2 || !MatchesOwnerDerivation(record.secret, *record.derived_owner))) ||
        (bound && (role != 4 || record.collateral_bootstrap_owner->IsNull()))) return std::nullopt;
    error.clear();
    return record;
}

} // namespace wallet
