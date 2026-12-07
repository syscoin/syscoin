// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/pqkey.h>
#ifdef HAVE_CONFIG_H
#include <config/syscoin-config.h>
#endif

#include <hash.h>
#include <evo/pq_owner_key.h>
#include <streams.h>
#include <crypto/common.h>
#include <crypto/hmac_sha512.h>
#include <support/cleanse.h>
#include <span.h>
#include <util/strencodings.h>

#include <algorithm>
#include <array>

namespace wallet {
#ifdef ENABLE_SHRINCS_OWNER_WALLET
extern "C" size_t syscoin_shrincs_owner_sign(const unsigned char*, const unsigned char*, uint8_t, unsigned char*, unsigned char*);
#endif
bool DeriveShrincsOwner(const CKeyingMaterial& master, const uint256* anchor, uint32_t version, const uint256& nonce,
                       shrincs_dev::PublicKey& public_key, ShrincsOwnerOperation operation, const uint256& digest,
                       std::vector<unsigned char>* signature)
{
#ifdef ENABLE_SHRINCS_OWNER_WALLET
    if (master.size() != 64 || (anchor == nullptr) != (version == 0) || (anchor == nullptr) != nonce.IsNull() ||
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
    std::array<unsigned char, 5777> out{};
    const auto n{syscoin_shrincs_owner_sign(seed.data(), digest.begin(), static_cast<uint8_t>(operation), public_key.data(), out.data())};
    if (operation == ShrincsOwnerOperation::KEY) return n == 1;
    if (!n || n > out.size()) return false;
    const bool spend{operation == ShrincsOwnerOperation::SPEND || operation == ShrincsOwnerOperation::SPEND_SHORT};
    const Span<const unsigned char> message{digest.begin(), digest.size()}, proof{out.data(), n};
    if (!(spend ? shrincs_dev::VerifyOwnerSpend(public_key, message, proof) : shrincs_dev::VerifyOwner(public_key, message, proof))) return false;
    signature->assign(out.begin(), out.begin() + n);
    return true;
#else
    return false;
#endif
}

slhdsa::PublicKey ShrincsOwnerIdentifier(const CKeyingMaterial& master)
{
    shrincs_dev::PublicKey key;
    if (!DeriveShrincsOwner(master, nullptr, 0, {}, key)) return {};
    return llmq::pq::OwnerOpeningCommitment(uint256{Span{master}.last(32)}, shrincs_dev::OWNER_SUITE, {}, key);
}
std::optional<slhdsa::SecretKey> DeriveOwnerSigningKey(
    const CKeyingMaterial& master, const uint256* pro_tx_hash, uint32_t version, const uint256& nonce)
{
    if (master.size() != 64 || (pro_tx_hash == nullptr) != (version == 0) ||
        (pro_tx_hash == nullptr) != nonce.IsNull()) return std::nullopt;
    constexpr std::string_view INITIAL{"SYS_OWNER_WALLET_INITIAL_SLH_V1"};
    constexpr std::string_view SUCCESSOR{"SYS_OWNER_WALLET_SUCCESSOR_SLH_V1"};
    constexpr std::string_view BOOTSTRAP{"SYS_OWNER_WALLET_BOOTSTRAP_SLH_V1"};
    const auto domain{version == 1 ? BOOTSTRAP : pro_tx_hash ? SUCCESSOR : INITIAL};
    CHMAC_SHA512 kdf(master.data(), 32);
    kdf.Write(reinterpret_cast<const unsigned char*>(domain.data()), domain.size());
    kdf.Write(master.data() + 32, 32);
    if (pro_tx_hash) {
        uint8_t counter[4];
        WriteLE32(counter, version);
        kdf.Write(pro_tx_hash->begin(), pro_tx_hash->size()).Write(counter, sizeof(counter)).Write(nonce.begin(), nonce.size());
    }
    CKeyingMaterial seed(CHMAC_SHA512::OUTPUT_SIZE);
    kdf.Finalize(seed.data());
    memory_cleanse(&kdf, sizeof(kdf));
    return slhdsa::GenerateSecretKey(std::span{seed.data(), slhdsa::KEY_GENERATION_SEED_SIZE});
}

bool MatchesOwnerDerivation(const CKeyingMaterial& master, const DerivedOwnerAddress& address, bool shrincs)
{
    if (master.size() != 64 || !address.path.IsValid() || address.path.nonce.IsNull()) return false;
    if (shrincs) {
        shrincs_dev::PublicKey opening{};
        return DeriveShrincsOwner(master, &address.path.pro_tx_hash, address.path.version, address.path.nonce, opening) &&
               llmq::pq::OwnerOpeningCommitment(uint256{Span{master}.last(32)}, shrincs_dev::OWNER_SUITE, {}, opening) == address.root;
    }
    const auto signer{DeriveOwnerSigningKey(master, &address.path.pro_tx_hash, address.path.version, address.path.nonce)};
    slhdsa::PublicKey opening{};
    const uint256 genesis{Span{master}.subspan(32)};
    return signer && signer->GetPublicKey(opening) && !genesis.IsNull() &&
           llmq::pq::OwnerAuthorityCommitment(genesis, opening) == address.root;
}

namespace {

constexpr std::string_view PREFIX{"syspqkey1:"};
constexpr std::string_view HEX_DIGITS{"0123456789abcdef"};
constexpr std::array<unsigned char, 4> MAGIC{'S', 'P', 'Q', 'K'};
constexpr unsigned char FORMAT_VERSION{1};
constexpr unsigned char ALGORITHM_SLH_DSA_SHAKE_128S{1};
constexpr uint8_t VALID_ROLES{static_cast<uint8_t>(PQKeyRole::VOTING) |
                              static_cast<uint8_t>(PQKeyRole::OWNER) |
                              static_cast<uint8_t>(PQKeyRole::COLLATERAL) |
                              static_cast<uint8_t>(PQKeyRole::PAYMENT)};
constexpr size_t HEADER_SIZE{MAGIC.size() + 3};
constexpr size_t PAYLOAD_SIZE{HEADER_SIZE + slhdsa::PUBLIC_KEY_SIZE + slhdsa::SECRET_KEY_SIZE};
constexpr size_t CHECKED_SIZE{PAYLOAD_SIZE + 4};
constexpr size_t DERIVED_OWNER_SIZE{slhdsa::PUBLIC_KEY_SIZE + 2 * uint256::size() + sizeof(uint32_t)};

bool IsValidRecord(const PQKeyExport& record)
{
    if (record.roles == 0 || (record.roles & ~VALID_ROLES) != 0 ||
        (record.roles & (record.roles - 1)) ||
        record.secret.size() != slhdsa::SECRET_KEY_SIZE ||
        (record.collateral_bootstrap_owner && (record.roles != static_cast<uint8_t>(PQKeyRole::COLLATERAL) || record.collateral_bootstrap_owner->IsNull())) ||
        (record.initial_owner_opened && record.roles != static_cast<uint8_t>(PQKeyRole::OWNER))) return false;
    const auto key{record.roles == static_cast<uint8_t>(PQKeyRole::OWNER) ? DeriveOwnerSigningKey(record.secret) : slhdsa::ImportSecretKey(record.secret)};
    slhdsa::PublicKey derived{};
    return key && key->GetPublicKey(derived) && derived == record.public_key &&
        (!record.derived_owner || (record.roles == static_cast<uint8_t>(PQKeyRole::OWNER) && MatchesOwnerDerivation(record.secret, *record.derived_owner)));
}

} // namespace

std::optional<std::string> EncodePQKey(const PQKeyExport& record, std::string& error)
{
    if (record.roles == static_cast<uint8_t>(PQKeyRole::SHRINCS_OWNER)) {
        shrincs_dev::PublicKey opening;
        if (!DeriveShrincsOwner(record.secret, nullptr, 0, {}, opening) ||
            llmq::pq::OwnerOpeningCommitment(uint256{Span{record.secret}.last(32)}, shrincs_dev::OWNER_SUITE, {}, opening) != record.public_key) return std::nullopt;
        CKeyingMaterial data{'S','P','Q','K',2,2,2};
        data.insert(data.end(), opening.begin(), opening.end());
        data.insert(data.end(), record.secret.begin(), record.secret.end());
        const auto check{Hash(Span{data})};
        data.insert(data.end(), check.begin(), check.begin()+4);
        std::string encoded{"syspqkey2:"};
        encoded.reserve(encoded.size()+data.size()*2);
        for (auto b : data) { encoded.push_back(HEX_DIGITS[b>>4]); encoded.push_back(HEX_DIGITS[b&15]); }
        error.clear();
        return encoded;
    }
    if (!IsValidRecord(record)) {
        error = "Invalid PQ key record";
        return std::nullopt;
    }
    CKeyingMaterial payload;
    payload.reserve(CHECKED_SIZE + (record.derived_owner ? DERIVED_OWNER_SIZE : 0) + record.initial_owner_opened);
    payload.insert(payload.end(), MAGIC.begin(), MAGIC.end());
    payload.push_back(FORMAT_VERSION);
    payload.push_back(ALGORITHM_SLH_DSA_SHAKE_128S);
    payload.push_back(record.roles);
    payload.insert(payload.end(), record.public_key.begin(), record.public_key.end());
    payload.insert(payload.end(), record.secret.begin(), record.secret.end());
    if (record.collateral_bootstrap_owner) payload.insert(payload.end(), record.collateral_bootstrap_owner->begin(), record.collateral_bootstrap_owner->end());
    if (record.derived_owner) {
        CDataStream path{SER_NETWORK, 0};
        path << *record.derived_owner;
        const auto bytes{MakeUCharSpan(path)};
        payload.insert(payload.end(), bytes.begin(), bytes.end());
    }
    if (record.initial_owner_opened) payload.push_back(1);
    const uint256 checksum{Hash(Span{payload})};
    // The secure buffer also owns the checksum suffix. No ordinary temporary
    // vector contains secret bytes; only the explicit export string is public
    // memory, as required for returning it over RPC.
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
    // Reject unbounded input and foreign formats before allocating. Decode
    // directly into locked, cleansing storage instead of a ParseHex vector.
    constexpr std::string_view shrincs_prefix{"syspqkey2:"};
    if (encoded.starts_with(shrincs_prefix)) {
        encoded.remove_prefix(shrincs_prefix.size());
        constexpr size_t n{7 + 48 + 64 + 4};
        if (encoded.size() != n * 2) return std::nullopt;
        CKeyingMaterial bytes(n);
        for (size_t i = 0; i < n; ++i) {
            const int a{HexDigit(encoded[2*i])}, b{HexDigit(encoded[2*i+1])};
            if (a < 0 || b < 0 || encoded[2*i] != HEX_DIGITS[a] || encoded[2*i+1] != HEX_DIGITS[b]) return std::nullopt;
            bytes[i] = (a << 4) | b;
        }
        const std::array<unsigned char, 7> header{'S','P','Q','K',2,2,2};
        const auto checksum{Hash(Span{bytes}.first(n-4))};
        if (!std::equal(header.begin(), header.end(), bytes.begin()) ||
            !std::equal(bytes.end()-4, bytes.end(), checksum.begin())) return std::nullopt;
        PQKeyExport result;
        result.secret.assign(bytes.begin()+55, bytes.end()-4);
        shrincs_dev::PublicKey opening;
        if (!DeriveShrincsOwner(result.secret, nullptr, 0, {}, opening) ||
            !std::equal(opening.begin(), opening.end(), bytes.begin()+7)) return std::nullopt;
        result.public_key = llmq::pq::OwnerOpeningCommitment(uint256{Span{result.secret}.last(32)}, shrincs_dev::OWNER_SUITE, {}, opening);
        result.roles = static_cast<uint8_t>(PQKeyRole::SHRINCS_OWNER);
        result.initial_owner_opened = true;
        error.clear();
        return result;
    }
    if (!encoded.starts_with(PREFIX)) return std::nullopt;
    encoded.remove_prefix(PREFIX.size());
    const bool opened{encoded.size() == 2 * (CHECKED_SIZE + 1) || encoded.size() == 2 * (CHECKED_SIZE + DERIVED_OWNER_SIZE + 1)};
    const bool has_path{encoded.size() == 2 * (CHECKED_SIZE + DERIVED_OWNER_SIZE) || encoded.size() == 2 * (CHECKED_SIZE + DERIVED_OWNER_SIZE + 1)};
    const bool bound{encoded.size() == 2 * (CHECKED_SIZE + uint256::size())};
    if (encoded.size() != 2 * CHECKED_SIZE && !opened && !has_path && !bound) return std::nullopt;
    CKeyingMaterial checked(encoded.size() / 2, 0);
    const size_t payload_size{checked.size() - 4};
    for (size_t i{0}; i < checked.size(); ++i) {
        const int high{HexDigit(encoded[2 * i])};
        const int low{HexDigit(encoded[2 * i + 1])};
        if (high < 0 || low < 0) return std::nullopt;
        checked[i] = (high << 4) | low;
    }
    const uint256 checksum{Hash(Span{checked}.first(payload_size))};
    if (!std::equal(checksum.begin(), checksum.begin() + 4, checked.begin() + payload_size) ||
        !std::equal(MAGIC.begin(), MAGIC.end(), checked.begin()) ||
        checked[MAGIC.size()] != FORMAT_VERSION ||
        checked[MAGIC.size() + 1] != ALGORITHM_SLH_DSA_SHAKE_128S) return std::nullopt;

    PQKeyExport record;
    record.roles = checked[MAGIC.size() + 2];
    std::copy_n(checked.begin() + HEADER_SIZE, record.public_key.size(), record.public_key.begin());
    record.secret.assign(checked.begin() + HEADER_SIZE + record.public_key.size(),
                         checked.begin() + PAYLOAD_SIZE);
    if (bound) record.collateral_bootstrap_owner.emplace(Span{checked}.subspan(PAYLOAD_SIZE, uint256::size()));
    if (opened) {
        if (checked[payload_size - 1] != 1) return std::nullopt;
        record.initial_owner_opened = true;
    }
    if (has_path) {
        if (record.roles != static_cast<uint8_t>(PQKeyRole::OWNER)) return std::nullopt;
        CDataStream path{Span{checked}.subspan(PAYLOAD_SIZE, DERIVED_OWNER_SIZE), SER_NETWORK, 0};
        path >> record.derived_owner.emplace();
    }
    if (!IsValidRecord(record)) return std::nullopt;
    error.clear();
    return record;
}

} // namespace wallet
