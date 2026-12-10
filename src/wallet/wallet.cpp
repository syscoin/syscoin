// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/wallet.h>

#if defined(HAVE_CONFIG_H)
#include <config/syscoin-config.h>
#endif
#include <addresstype.h>
#include <blockfilter.h>
#include <chain.h>
#include <coins.h>
#include <common/args.h>
#include <common/settings.h>
#include <common/system.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <crypto/common.h> // SYSCOIN: stable P2MR child index encoding.
#include <crypto/hmac_sha512.h>
#include <external_signer.h>
#include <hash.h>
#include <interfaces/chain.h>
#include <interfaces/handler.h>
#include <interfaces/wallet.h>
#include <kernel/chain.h>
#include <kernel/mempool_removal_reason.h>
#include <key.h>
#include <evo/pq_owner_key.h>
#include <evo/pq_providertx.h> // SYSCOIN
#include <evo/providertx.h> // SYSCOIN
#include <evo/specialtx_payload.h> // SYSCOIN
#include <evo/pq_voting_key.h>
#include <key_io.h>
#include <logging.h>
#include <llmq/pq_global_auth.h>
#include <outputtype.h>
#include <policy/feerate.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <psbt.h>
#include <pubkey.h>
#include <random.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/p2mr.h> // SYSCOIN: cold collateral policy
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <serialize.h>
#include <span.h>
#include <streams.h>
#include <support/allocators/secure.h>
#include <support/allocators/zeroafterfree.h>
#include <support/cleanse.h>
#include <sync.h>
#include <tinyformat.h>
#include <uint256.h>
#include <univalue.h>
#include <util/check.h>
#include <util/error.h>
#include <util/fs.h>
#include <util/fs_helpers.h>
#include <util/message.h>
#include <util/moneystr.h>
#include <util/result.h>
#include <util/string.h>
#include <util/time.h>
#include <util/translation.h>
#include <wallet/coincontrol.h>
#include <wallet/context.h>
#include <wallet/crypter.h>
#include <wallet/db.h>
#include <wallet/external_signer_scriptpubkeyman.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/transaction.h>
#include <wallet/types.h>
#include <wallet/walletdb.h>
#include <wallet/walletutil.h>
#ifdef USE_SQLITE
#include <wallet/shrincs_slot_journal.h>
#endif

#include <algorithm>
#include <array>
#include <cassert>
#include <condition_variable>
#include <exception>
#include <optional>
// SYSCOIN
#include <evo/deterministicmns.h>

#include <stdexcept>
#include <thread>
#include <tuple>
#include <variant>

struct KeyOriginInfo;

using interfaces::FoundBlock;

namespace wallet {

namespace {

constexpr std::array PQ_KEY_ROLES{PQKeyRole::VOTING, PQKeyRole::OWNER, PQKeyRole::COLLATERAL, PQKeyRole::PAYMENT, PQKeyRole::SHRINCS_OWNER};
constexpr uint8_t PQ_ALL_KEY_ROLES{static_cast<uint8_t>(PQKeyRole::VOTING) | static_cast<uint8_t>(PQKeyRole::OWNER) | static_cast<uint8_t>(PQKeyRole::COLLATERAL) | static_cast<uint8_t>(PQKeyRole::PAYMENT) | static_cast<uint8_t>(PQKeyRole::SHRINCS_OWNER)};

uint256 PQKeyEncryptionIV(PQKeyRole role, const slhdsa::PublicKey& public_key)
{
    if (role == PQKeyRole::SHRINCS_OWNER) return (CHashWriter{SER_GETHASH, 0} << std::string{"SYS_WALLET_SHRINCS_OWNER_KEY_V1"} << public_key).GetHash();
    if (role == PQKeyRole::COLLATERAL) {
        return (CHashWriter{SER_GETHASH, 0} << std::string{"SYS_WALLET_PQ_COLLATERAL_KEY_V1"} << public_key).GetHash();
    }
    if (role == PQKeyRole::PAYMENT) {
        return (CHashWriter{SER_GETHASH, 0} << std::string{"SYS_WALLET_PQ_PAYMENT_KEY_V1"} << public_key).GetHash();
    }
    assert(role == PQKeyRole::VOTING || role == PQKeyRole::OWNER);
    return (CHashWriter{SER_GETHASH, 0}
            << std::string{role == PQKeyRole::OWNER ? "SYS_WALLET_PQ_OWNER_KEY_V1" : "SYS_WALLET_PQ_VOTING_KEY_V1"}
            << public_key).GetHash();
}

uint64_t PQKeyWalletFlag(PQKeyRole role)
{
    if (role == PQKeyRole::SHRINCS_OWNER) return WALLET_FLAG_SHRINCS_OWNER;
    if (role == PQKeyRole::COLLATERAL) return WALLET_FLAG_PQ_COLLATERAL_KEYS;
    if (role == PQKeyRole::PAYMENT) return WALLET_FLAG_PQ_PAYMENT_KEYS;
    assert(role == PQKeyRole::VOTING || role == PQKeyRole::OWNER);
    return role == PQKeyRole::OWNER ? WALLET_FLAG_PQ_OWNER_KEYS : WALLET_FLAG_PQ_VOTING_KEYS;
}

p2mr::Role ScriptRole(PQKeyRole role)
{
    switch (role) {
    case PQKeyRole::SHRINCS_OWNER:
    case PQKeyRole::OWNER: return p2mr::Role::OWNER;
    case PQKeyRole::VOTING: return p2mr::Role::VOTING;
    case PQKeyRole::COLLATERAL: return p2mr::Role::COLLATERAL;
    case PQKeyRole::PAYMENT: return p2mr::Role::PAYMENT;
    }
    assert(false);
}

CScript PQScript(PQKeyRole role, const slhdsa::PublicKey& public_key)
{
    const uint256& genesis{Params().GetConsensus().hashGenesisBlock};
    if (role == PQKeyRole::SHRINCS_OWNER) return CScript{} << OP_2 << ToByteVector(public_key);
    return p2mr::AuthorityScript(genesis, p2mr::KeyCommitment(genesis, public_key, ScriptRole(role)), ScriptRole(role));
}

bool PQKeyMatchesPublic(PQKeyRole role, const CKeyingMaterial& secret, const slhdsa::PublicKey& public_key)
{
    if (role == PQKeyRole::SHRINCS_OWNER) return secret.size() == 64 && !llmq::pq::IsNullOwnerPublicKey(public_key) &&
        std::equal(secret.begin() + 32, secret.end(), Params().GetConsensus().hashGenesisBlock.begin()) && ShrincsOwnerIdentifier(secret) == public_key;
    if (role == PQKeyRole::OWNER && (secret.size() != 64 ||
        !std::equal(secret.begin() + 32, secret.end(), Params().GetConsensus().hashGenesisBlock.begin()))) return false;
    const auto key{role == PQKeyRole::OWNER ? DeriveOwnerSigningKey(secret) : slhdsa::ImportSecretKey(secret)};
    slhdsa::PublicKey derived;
    return key && key->GetPublicKey(derived) && derived == public_key;
}

// SYSCOIN BEGIN: Versioned P2MR payment seed and derivation.
uint256 PQPaymentSeedId(const CKeyingMaterial& seed)
{
    HashWriter writer;
    writer << std::string{"SYS_WALLET_PQ_PAYMENT_SEED_ID_V1"};
    writer.write(MakeByteSpan(seed));
    auto id{writer.GetHash()};
    memory_cleanse(&writer, sizeof(writer));
    return id;
}

uint256 PQPaymentSeedIV(const uint256& id)
{
    return (HashWriter{} << std::string{"SYS_WALLET_PQ_PAYMENT_SEED_ENCRYPTION_V1"} << id).GetHash();
}

// HMAC-SHA512(seed, domain || genesis || branch_u8 || index_le32)[0:48].
// Providing the SLH secret of one child cannot derive siblings or the other branch.
CKeyingMaterial PQPaymentChildSeed(const CKeyingMaterial& seed, bool internal, uint32_t index)
{
    static constexpr unsigned char domain[]{"SYS_WALLET_PQ_PAYMENT_CHILD_V1"};
    const auto& genesis{Params().GetConsensus().hashGenesisBlock};
    unsigned char path[5]{static_cast<unsigned char>(internal)};
    WriteLE32(path + 1, index);
    CKeyingMaterial digest(CHMAC_SHA512::OUTPUT_SIZE);
    CHMAC_SHA512 hmac{seed.data(), seed.size()};
    hmac.Write(domain, sizeof(domain) - 1).Write(genesis.begin(), genesis.size()).Write(path, sizeof(path)).Finalize(digest.data());
    memory_cleanse(&hmac, sizeof(hmac));
    memory_cleanse(digest.data() + slhdsa::KEY_GENERATION_SEED_SIZE, digest.size() - slhdsa::KEY_GENERATION_SEED_SIZE);
    digest.resize(slhdsa::KEY_GENERATION_SEED_SIZE);
    return digest;
}
// SYSCOIN END: Versioned P2MR payment seed and derivation.

} // namespace

CWallet::PQPlainKeyMap& CWallet::PQPlainKeys(PQKeyRole role)
{
    AssertLockHeld(cs_wallet);
    if (role == PQKeyRole::SHRINCS_OWNER) return m_shrincs_owners;
    if (role == PQKeyRole::COLLATERAL) return m_collateral_keys;
    if (role == PQKeyRole::PAYMENT) return m_payment_keys;
    assert(role == PQKeyRole::VOTING || role == PQKeyRole::OWNER);
    return role == PQKeyRole::OWNER ? m_owner_keys : m_voting_keys;
}

const CWallet::PQPlainKeyMap& CWallet::PQPlainKeys(PQKeyRole role) const
{
    AssertLockHeld(cs_wallet);
    if (role == PQKeyRole::SHRINCS_OWNER) return m_shrincs_owners;
    if (role == PQKeyRole::COLLATERAL) return m_collateral_keys;
    if (role == PQKeyRole::PAYMENT) return m_payment_keys;
    assert(role == PQKeyRole::VOTING || role == PQKeyRole::OWNER);
    return role == PQKeyRole::OWNER ? m_owner_keys : m_voting_keys;
}

CWallet::PQCryptedKeyMap& CWallet::PQCryptedKeys(PQKeyRole role)
{
    AssertLockHeld(cs_wallet);
    if (role == PQKeyRole::SHRINCS_OWNER) return m_crypted_shrincs_owners;
    if (role == PQKeyRole::COLLATERAL) return m_crypted_collateral_keys;
    if (role == PQKeyRole::PAYMENT) return m_crypted_payment_keys;
    assert(role == PQKeyRole::VOTING || role == PQKeyRole::OWNER);
    return role == PQKeyRole::OWNER ? m_crypted_owner_keys : m_crypted_voting_keys;
}

const CWallet::PQCryptedKeyMap& CWallet::PQCryptedKeys(PQKeyRole role) const
{
    AssertLockHeld(cs_wallet);
    if (role == PQKeyRole::SHRINCS_OWNER) return m_crypted_shrincs_owners;
    if (role == PQKeyRole::COLLATERAL) return m_crypted_collateral_keys;
    if (role == PQKeyRole::PAYMENT) return m_crypted_payment_keys;
    assert(role == PQKeyRole::VOTING || role == PQKeyRole::OWNER);
    return role == PQKeyRole::OWNER ? m_crypted_owner_keys : m_crypted_voting_keys;
}

bool CWallet::HasPQKey(PQKeyRole role, const slhdsa::PublicKey& public_key) const
{
    LOCK(cs_wallet);
    return PQPlainKeys(role).contains(public_key) || PQCryptedKeys(role).contains(public_key);
}

std::optional<slhdsa::PublicKey> CWallet::FindAuthorityOpening(PQKeyRole role, const slhdsa::PublicKey& commitment) const
{
    if (role != PQKeyRole::OWNER && role != PQKeyRole::VOTING) return std::nullopt;
    LOCK(cs_wallet);
    const auto& genesis{Params().GetConsensus().hashGenesisBlock};
    const auto matches = [&](const slhdsa::PublicKey& key) {
        return (role == PQKeyRole::OWNER ? llmq::pq::OwnerAuthorityCommitment(genesis, key)
                                         : llmq::pq::VotingAuthorityCommitment(genesis, key)) == commitment;
    };
    for (const auto& [key, secret] : PQPlainKeys(role)) if (matches(key)) return key;
    for (const auto& [key, secret] : PQCryptedKeys(role)) if (matches(key)) return key;
    return std::nullopt;
}

std::map<slhdsa::PublicKey, slhdsa::PublicKey> CWallet::KnownOwnerMasters() const
{
    LOCK(cs_wallet);
    std::map<slhdsa::PublicKey, slhdsa::PublicKey> result;
    for (const auto& [commitment, association] : m_owner_successors) result.emplace(commitment, association.master_public_key);
    const auto& genesis{Params().GetConsensus().hashGenesisBlock};
    for (const auto& [key, secret] : m_shrincs_owners) result.emplace(key, key);
    for (const auto& [key, secret] : m_crypted_shrincs_owners) result.emplace(key, key);
    for (const auto& [key, secret] : m_owner_keys) result.emplace(llmq::pq::OwnerAuthorityCommitment(genesis, key), key);
    for (const auto& [key, secret] : m_crypted_owner_keys) result.emplace(llmq::pq::OwnerAuthorityCommitment(genesis, key), key);
    return result;
}

std::optional<slhdsa::PublicKey> CWallet::KnownOwnerMaster(const slhdsa::PublicKey& commitment) const
{
    LOCK(cs_wallet);
    const auto it{m_owner_successors.find(commitment)};
    if (it != m_owner_successors.end()) return it->second.master_public_key;
    if (HasPQKey(PQKeyRole::SHRINCS_OWNER, commitment)) return commitment;
    return FindAuthorityOpening(PQKeyRole::OWNER, commitment);
}

bool CWallet::DiscoverOwnerAssociation(const slhdsa::PublicKey& master_public_key, const uint256& id,
                                      const llmq::pq::OwnerKeyRecord& active, std::string& error, const COutPoint& collateral, const uint256& bound_owner)
{
    error.clear();
    if (!active.HasActiveKey() || active.derivation_nonce.IsNull()) return true;
    if (active.key_version == 1 && collateral.IsNull()) return true;
    const auto anchor{active.key_version == 1 ? SerializeHash(collateral) : id};
    if (!RecoverOwnerDerivation(master_public_key, active.commitment, {anchor, active.key_version, active.derivation_nonce}, error)) return false;
    const bool shrincs{active.suite == shrincs_dev::OWNER_SUITE};
    const auto initial{shrincs ? master_public_key : llmq::pq::OwnerAuthorityCommitment(Params().GetConsensus().hashGenesisBlock, master_public_key)};
    if ((active.key_version == 1 || bound_owner == uint256{Span{initial}}) && KnownOwnerMaster(active.commitment) == master_public_key) {
        return MarkOwnerSpendOpening(PQScript(shrincs ? PQKeyRole::SHRINCS_OWNER : PQKeyRole::OWNER, master_public_key), error);
    }
    return true;
}

std::optional<OwnerKeyDerivation> CWallet::GetOwnerDerivation(const slhdsa::PublicKey& root) const
{
    LOCK(cs_wallet);
    const auto script{CScript{} << OP_2 << ToByteVector(root)};
    const auto key{m_pq_scripts.find(script)};
    if (key == m_pq_scripts.end() || (key->second.role != PQKeyRole::OWNER && key->second.role != PQKeyRole::SHRINCS_OWNER) || key->second.derivation.nonce.IsNull()) return std::nullopt;
    return key->second.derivation;
}

bool CWallet::RecoverOwnerDerivation(const slhdsa::PublicKey& master_public_key, const slhdsa::PublicKey& root,
                                     const OwnerKeyDerivation& derivation, std::string& error)
{
    error.clear();
    if (!derivation.IsValid() || derivation.nonce.IsNull()) {
        error = "Invalid owner derivation";
        return false;
    }
    CKeyingMaterial master;
    bool shrincs;
    {
        LOCK(cs_wallet);
        shrincs = HasPQKey(PQKeyRole::SHRINCS_OWNER, master_public_key);
        if (m_owner_successors.contains(root)) return true;
        if (!ReadPQKey(shrincs ? PQKeyRole::SHRINCS_OWNER : PQKeyRole::OWNER, master_public_key, master, error)) return false;
    }
    if (!MatchesOwnerDerivation(master, {root, derivation}, shrincs)) return true;
    LOCK(cs_wallet);
    if (m_owner_successors.contains(root)) return true;
    // Past disclosure history is unavailable in a portable backup.
    if (!WalletBatch(GetDatabase()).WriteOwnerSuccessor(root, master_public_key, true, derivation)) {
        error = "Unable to save the recovered owner key association";
        return false;
    }
    m_owner_successors.emplace(root, OwnerKeyAssociation{master_public_key, true});
    IndexOwnerScript(root, master_public_key, derivation);
    return true;
}

bool CWallet::DiscoverConfirmedOwner(const CTransaction& tx, std::string& error)
{
    AssertLockHeld(cs_wallet);
    if (!IsWalletFlagSet(WALLET_FLAG_PQ_OWNER_KEYS) && !IsWalletFlagSet(WALLET_FLAG_SHRINCS_OWNER)) return true;
    // An older backup may observe another copy of this wallet spend a locally
    // recorded output. A confirmed matching opening also retires that root locally.
    for (const auto& input : tx.vin) {
        const auto& stack{input.scriptWitness.stack};
        if (stack.size() != 4) continue;
        const auto* prev_tx{GetWalletTx(input.prevout.hash)};
        if (!prev_tx || input.prevout.n >= prev_tx->tx->vout.size()) continue;
        const auto& script{prev_tx->tx->vout[input.prevout.n].scriptPubKey};
        const auto key{m_pq_scripts.find(script)};
        if (key == m_pq_scripts.end()) continue;
        if (key->second.role == PQKeyRole::SHRINCS_OWNER) {
            if (p2mr::CheckShrincsOwnerLeaf(stack[2], stack[3], stack[1]) &&
                !MarkOwnerSpendOpening(script, error)) return false;
            continue;
        }
        if (key->second.role != PQKeyRole::OWNER || stack[1].size() != slhdsa::PUBLIC_KEY_SIZE) continue;
        slhdsa::PublicKey opening;
        std::copy(stack[1].begin(), stack[1].end(), opening.begin());
        if (script == PQScript(PQKeyRole::OWNER, opening) && !MarkOwnerSpendOpening(script, error)) return false;
    }
    uint8_t leaf_version;
    slhdsa::PublicKey previous_opening, next_root;
    shrincs_dev::PublicKey shrincs_opening{};
    OwnerKeyDerivation path;
    if (tx.nVersion == SYSCOIN_TX_VERSION_MN_REGISTER) {
        CProRegTx payload;
        if (!GetTxPayload(tx, payload) || !payload.IsOwnerBoundExternalCollateral()) return true;
        leaf_version = payload.OwnerSuite();
        shrincs_opening = payload.shrincsBootstrapOpening;
        previous_opening = payload.bootstrapOwnerOpening;
        next_root = payload.pqOwnerCommitment;
        path = {SerializeHash(payload.collateralOutpoint), 1, payload.bootstrapOwnerNonce};
    } else if (tx.nVersion == SYSCOIN_TX_VERSION_MN_UPDATE_REGISTRAR) {
        CProUpRegTx payload;
        if (!GetTxPayload(tx, payload) || payload.nVersion != CProUpRegTx::PQ_VERSION || payload.ownerKeyVersion == 0) return true;
        leaf_version = payload.pqOwnerLeafVersion;
        shrincs_opening = payload.shrincsOwnerOpening;
        previous_opening = payload.pqOwnerOpening;
        next_root = payload.pqOwnerCommitment;
        path = {payload.proTxHash, payload.ownerKeyVersion + 1, payload.pqOwnerDerivationNonce};
    } else if (tx.nVersion == SYSCOIN_TX_VERSION_PQ_GLOBAL_KEY) {
        llmq::pq::GlobalKeyTxPayload payload;
        if (!GetTxPayload(tx, payload) || payload.owner_key_version == 0) return true;
        leaf_version = payload.owner_leaf_version;
        shrincs_opening = payload.shrincs_owner_opening;
        previous_opening = payload.owner_opening;
        next_root = payload.next_owner_commitment;
        path = {payload.pro_tx_hash, payload.owner_key_version + 1, payload.next_owner_nonce};
    } else {
        return true;
    }
    // The signed opening identifies the previous script directly. Only try the
    // locally recognized master and confirm the new root before indexing money.
    const auto previous_root{llmq::pq::OwnerOpeningCommitment(Params().GetConsensus().hashGenesisBlock, leaf_version, previous_opening, shrincs_opening)};
    if (llmq::pq::IsNullOwnerPublicKey(previous_root)) return true;
    const auto script{CScript{} << OP_2 << ToByteVector(previous_root)};
    const auto key{m_pq_scripts.find(script)};
    if (key == m_pq_scripts.end() || (key->second.role != PQKeyRole::OWNER && key->second.role != PQKeyRole::SHRINCS_OWNER)) return true;
    if (!MarkOwnerSpendOpening(script, error)) return false;
    return path.nonce.IsNull() || m_owner_successors.contains(next_root) || IsLocked() ||
           RecoverOwnerDerivation(key->second.public_key, next_root, path, error);
}

void CWallet::IndexOwnerScript(const slhdsa::PublicKey& root, const slhdsa::PublicKey& master, const OwnerKeyDerivation& derivation)
{
    AssertLockHeld(cs_wallet);
    m_pq_scripts.insert_or_assign(CScript{} << OP_2 << ToByteVector(root), PQScriptKey{HasPQKey(PQKeyRole::SHRINCS_OWNER, master) ? PQKeyRole::SHRINCS_OWNER : PQKeyRole::OWNER, master, derivation});
}

bool CWallet::LoadOwnerSuccessor(const slhdsa::PublicKey& commitment, const slhdsa::PublicKey& master_public_key, bool opened, const OwnerKeyDerivation& derivation)
{
    AssertLockHeld(cs_wallet);
    if (llmq::pq::IsNullOwnerPublicKey(commitment) || (!HasOwnerKey(master_public_key) && !HasPQKey(PQKeyRole::SHRINCS_OWNER, master_public_key)) || !derivation.IsValid() ||
        !m_owner_successors.emplace(commitment, OwnerKeyAssociation{master_public_key, opened}).second) return false;
    IndexOwnerScript(commitment, master_public_key, derivation);
    return true;
}

bool CWallet::HasIssuedOwnerCommitment(const slhdsa::PublicKey& commitment) const
{
    LOCK(cs_wallet);
    return m_owner_successors.contains(commitment);
}

bool CWallet::MarkOwnerSpendOpening(const CScript& prevout_script, std::string& error) const
{
    LOCK(cs_wallet);
    const auto key{m_pq_scripts.find(prevout_script)};
    if (key == m_pq_scripts.end() || (key->second.role != PQKeyRole::OWNER && key->second.role != PQKeyRole::SHRINCS_OWNER) || !p2mr::IsOutput(prevout_script)) {
        error = "Unknown owner P2MR script";
        return false;
    }
    slhdsa::PublicKey root{};
    std::copy(prevout_script.begin() + 2, prevout_script.end(), root.begin());
    const auto existing{m_owner_successors.find(root)};
    if (existing != m_owner_successors.end() && existing->second.opened) return true;
    if (!WalletBatch(GetDatabase()).WriteOwnerSuccessor(root, key->second.public_key, true, key->second.derivation)) {
        error = "Unable to record the owner spend opening";
        return false;
    }
    m_owner_successors.insert_or_assign(root, OwnerKeyAssociation{key->second.public_key, true});
    return true;
}

bool CWallet::RecordOwnerAuthorization(const slhdsa::PublicKey& current, const slhdsa::PublicKey& next,
                                     const PreparedOwnerKey& signer, std::string& error)
{
    LOCK(cs_wallet);
    if ((!HasOwnerKey(signer.master_public_key) && !HasPQKey(PQKeyRole::SHRINCS_OWNER, signer.master_public_key)) || current == next) {
        error = "Invalid local owner key transition";
        return false;
    }
    const auto old_it{m_owner_successors.find(current)};
    if (old_it != m_owner_successors.end() && old_it->second.master_public_key != signer.master_public_key) {
        error = "Current owner commitment belongs to a different master";
        return false;
    }
    const auto new_it{m_owner_successors.find(next)};
    const bool automatic{next == signer.successor_commitment};
    if (new_it != m_owner_successors.end() &&
        (!automatic || new_it->second.opened || new_it->second.master_public_key != signer.master_public_key)) {
        error = "The successor was already used. Supply a fresh commitment from protx_generate_owner_key.";
        return false;
    }
    const bool mark_opened{old_it == m_owner_successors.end() || !old_it->second.opened};
    const bool add_successor{automatic && new_it == m_owner_successors.end()};
    if (!mark_opened && !add_successor) return true;
    WalletBatch batch(GetDatabase());
    error = "Unable to save owner key association";
    if (!batch.TxnBegin()) return false;
    if ((mark_opened && !batch.WriteOwnerSuccessor(current, signer.master_public_key, true, signer.current_derivation)) ||
        (add_successor && !batch.WriteOwnerSuccessor(next, signer.master_public_key, false, signer.next_derivation)) || !batch.TxnCommit()) {
        batch.TxnAbort();
        return false;
    }
    if (mark_opened) {
        m_owner_successors[current] = {signer.master_public_key, true};
        IndexOwnerScript(current, signer.master_public_key, signer.current_derivation);
    }
    if (add_successor) {
        if (signer.fresh_successor_nonce) EnrollShrincsSuccessor(signer);
        m_owner_successors[next] = {signer.master_public_key, false};
        IndexOwnerScript(next, signer.master_public_key, signer.next_derivation);
    }
    error.clear();
    return true;
}

bool CWallet::PrepareOwnerKey(const slhdsa::PublicKey& commitment, const uint256& id, uint32_t version,
                              const uint256& active_nonce, PreparedOwnerKey& result, std::string& error, const COutPoint& collateral, uint8_t suite) const
{
    result = {};
    if (version == 0 || version == std::numeric_limits<uint32_t>::max() || id.IsNull()) {
        error = "Invalid active owner key version or masternode";
        return false;
    }
    const auto& genesis{Params().GetConsensus().hashGenesisBlock};
    std::vector<slhdsa::PublicKey> candidates;
    const bool shrincs{suite == shrincs_dev::OWNER_SUITE};
    if (!llmq::pq::IsOwnerSuite(suite)) return false;
    const PQKeyRole role{shrincs ? PQKeyRole::SHRINCS_OWNER : PQKeyRole::OWNER};
    const auto initial{shrincs ? KnownOwnerMaster(commitment) : FindAuthorityOpening(PQKeyRole::OWNER, commitment)};
    if (active_nonce.IsNull() && initial) candidates.push_back(*initial);
    else if (const auto known{KnownOwnerMaster(commitment)}) candidates.push_back(*known);
    else if (!active_nonce.IsNull()) {
        LOCK(cs_wallet);
        for (const auto& [pub, secret] : PQPlainKeys(role)) candidates.push_back(pub);
        for (const auto& [pub, secret] : PQCryptedKeys(role)) candidates.push_back(pub);
    }
    uint256 current_anchor{id};
    if (version == 1 && !active_nonce.IsNull()) {
        if (const auto recorded{GetOwnerDerivation(commitment)}) current_anchor = recorded->pro_tx_hash;
        else if (!collateral.IsNull()) current_anchor = SerializeHash(collateral);
        else { error = "Missing bootstrap owner derivation outpoint"; return false; }
    }
    for (const auto& pub : candidates) {
        CKeyingMaterial master;
        {
            LOCK(cs_wallet);
            if (!ReadPQKey(role, pub, master, error)) return false;
        }
        if (shrincs) {
            const uint256* anchor{active_nonce.IsNull() ? nullptr : &current_anchor};
            if (!DeriveShrincsOwner(master, anchor, anchor ? version : 0, active_nonce, result.shrincs_opening) ||
                llmq::pq::OwnerOpeningCommitment(genesis, suite, {}, result.shrincs_opening) != commitment) continue;
            do { result.successor_nonce = GetRandHash(); } while (result.successor_nonce.IsNull());
            shrincs_dev::PublicKey next{};
            if (!DeriveShrincsOwner(master, &id, version+1, result.successor_nonce, next)) break;
            result.master_public_key = pub;
            result.successor_commitment = llmq::pq::OwnerOpeningCommitment(genesis, suite, {}, next);
            if (anchor) result.current_derivation = {current_anchor, version, active_nonce};
            result.next_derivation = {id, version+1, result.successor_nonce};
            result.fresh_successor_nonce = true;
            return true;
        }
        auto signer{active_nonce.IsNull() ? DeriveOwnerSigningKey(master) : DeriveOwnerSigningKey(master, &current_anchor, version, active_nonce)};
        slhdsa::PublicKey opening;
        if (!signer || !signer->GetPublicKey(opening) || llmq::pq::OwnerAuthorityCommitment(genesis, opening) != commitment) continue;
        // A stale backup can revisit this same owner and version after another branch opened its successor.
        uint256 nonce;
        do { nonce = GetRandHash(); } while (nonce.IsNull());
        auto next{DeriveOwnerSigningKey(master, &id, version + 1, nonce)};
        slhdsa::PublicKey next_pub;
        if (!next || !next->GetPublicKey(next_pub)) break;
        result.master_public_key = pub;
        result.opening = opening;
        result.successor_commitment = llmq::pq::OwnerAuthorityCommitment(genesis, next_pub);
        result.successor_nonce = nonce;
        if (!active_nonce.IsNull()) result.current_derivation = {current_anchor, version, active_nonce};
        result.next_derivation = {id, version + 1, nonce};
        result.signing_key = std::move(signer);
        error.clear();
        return true;
    }
    error = "The active owner private key is not in this wallet";
    return false;
}

bool CWallet::RecordBootstrapPolicy(const slhdsa::PublicKey& live_root, const uint256& digest, std::string& error)
{
    LOCK(cs_wallet);
    if (digest.IsNull() || !WalletBatch(GetDatabase()).RememberBootstrapPolicy(live_root, digest)) {
        error = "Unable to authorize a different registration for an already signed bootstrap owner";
        return false;
    }
    return true;
}

bool CWallet::CanFundColdCollateral(const CScript& source, const uint256& target_cold_commitment) const
{
    LOCK(cs_wallet);
    const auto it{m_pq_scripts.find(source)};
    return it != m_pq_scripts.end() && (it->second.role == PQKeyRole::PAYMENT ||
        (it->second.role == PQKeyRole::COLLATERAL && !m_collateral_bootstrap_owners.contains(it->second.public_key))) &&
        p2mr::KeyCommitment(Params().GetConsensus().hashGenesisBlock, it->second.public_key) != target_cold_commitment;
}

bool CWallet::PrepareBootstrapOwner(const slhdsa::PublicKey& root, const COutPoint& collateral, const uint256& nonce,
                                    PreparedOwnerKey& result, std::string& error) const
{
    LOCK(cs_wallet);
    result = {};
    if (HasPQKey(PQKeyRole::SHRINCS_OWNER, root)) {
        CKeyingMaterial master;
        shrincs_dev::PublicKey next{};
        const auto anchor{SerializeHash(collateral)};
        if (collateral.IsNull() || nonce.IsNull() || !ReadPQKey(PQKeyRole::SHRINCS_OWNER, root, master, error) ||
            !DeriveShrincsOwner(master, nullptr, 0, {}, result.shrincs_opening) ||
            !DeriveShrincsOwner(master, &anchor, 1, nonce, next)) {
            error = "Unable to derive SHRINCS bootstrap owner";
            return false;
        }
        result.master_public_key = root;
        result.successor_commitment = llmq::pq::OwnerOpeningCommitment(Params().GetConsensus().hashGenesisBlock, shrincs_dev::OWNER_SUITE, {}, next);
        result.successor_nonce = nonce;
        result.next_derivation = {anchor, 1, nonce};
        return true;
    }
    const auto master_key{FindAuthorityOpening(PQKeyRole::OWNER, root)};
    if (!master_key || collateral.IsNull() || nonce.IsNull()) {
        error = "Expected a locally owned initial bootstrap owner, collateral outpoint and fresh nonce";
        return false;
    }
    CKeyingMaterial master;
    if (!ReadPQKey(PQKeyRole::OWNER, *master_key, master, error)) return false;
    const auto anchor{SerializeHash(collateral)};
    const auto child{DeriveOwnerSigningKey(master, &anchor, 1, nonce)};
    slhdsa::PublicKey child_opening;
    if (!child || !child->GetPublicKey(child_opening)) { error = "Unable to derive bootstrap owner successor"; return false; }
    result.signing_key = DeriveOwnerSigningKey(master);
    if (!result.signing_key) { error = "Unable to derive bootstrap signing key"; return false; }
    result.opening = result.master_public_key = *master_key;
    result.successor_nonce = nonce;
    result.successor_commitment = llmq::pq::OwnerAuthorityCommitment(Params().GetConsensus().hashGenesisBlock, child_opening);
    result.next_derivation = {anchor, 1, nonce};
    return true;
}

bool CWallet::SignPreparedOwner(const PreparedOwnerKey& key, const uint256& digest, std::string_view context,
                                slhdsa::Signature& signature, std::string& error)
{
    const std::span<const uint8_t> bytes{reinterpret_cast<const uint8_t*>(context.data()), context.size()};
    if (!key.signing_key || digest.IsNull() ||
        (context != llmq::pq::PQ_OWNER_UPDATE_CONTEXT && context != llmq::pq::PQ_GLOBAL_OWNER_REGISTER_CONTEXT && context != PQ_BOUND_COLLATERAL_REGISTER_CONTEXT) ||
        !slhdsa::SignDeterministic(*key.signing_key, {digest.begin(), digest.size()}, bytes, signature) ||
        !p2mr::VerifySignature(p2mr::SLH_LEAF_VERSION, key.opening, digest, bytes, signature)) {
        signature = {};
        error = "Unable to sign owner authorization";
        return false;
    }
    return true;
}

bool CWallet::HasVotingKey(const slhdsa::PublicKey& public_key) const { return HasPQKey(PQKeyRole::VOTING, public_key); }
bool CWallet::HasOwnerKey(const slhdsa::PublicKey& public_key) const { return HasPQKey(PQKeyRole::OWNER, public_key); }

bool CWallet::ReadPQKey(PQKeyRole role, const slhdsa::PublicKey& public_key,
                        CKeyingMaterial& secret, std::string& error) const
{
    AssertLockHeld(cs_wallet);
    secret.clear();
    if (IsLocked()) {
        error = "Wallet is locked";
        return false;
    }
    if (const auto plain{PQPlainKeys(role).find(public_key)}; plain != PQPlainKeys(role).end()) {
        secret = plain->second;
    } else if (const auto encrypted{PQCryptedKeys(role).find(public_key)}; encrypted != PQCryptedKeys(role).end()) {
        if (!DecryptSecret(vMasterKey, encrypted->second, PQKeyEncryptionIV(role, public_key), secret)) {
            secret.clear();
            error = "Unable to decrypt PQ key";
            return false;
        }
    } else {
        switch (role) {
        case PQKeyRole::COLLATERAL: error = "Private collateral key is not in this wallet"; break;
        case PQKeyRole::SHRINCS_OWNER:
        case PQKeyRole::OWNER: error = "Private owner key is not in this wallet"; break;
        case PQKeyRole::VOTING: error = "Private voting key is not in this wallet"; break;
        case PQKeyRole::PAYMENT: error = "Private payment key is not in this wallet"; break;
        }
        return false;
    }
    return true;
}

bool CWallet::LoadPQKey(PQKeyRole role, const slhdsa::PublicKey& public_key, const CKeyingMaterial& secret)
{
    AssertLockHeld(cs_wallet);
    if (!IsWalletFlagSet(PQKeyWalletFlag(role)) || IsCrypted() ||
        IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_EXTERNAL_SIGNER) ||
        std::any_of(PQ_KEY_ROLES.begin(), PQ_KEY_ROLES.end(), [&](PQKeyRole candidate) { return HasPQKey(candidate, public_key); }) || !PQKeyMatchesPublic(role, secret, public_key)) return false;
    if (!m_pq_scripts.emplace(PQScript(role, public_key), PQScriptKey{role, public_key}).second) return false;
    return PQPlainKeys(role).emplace(public_key, secret).second;
}

bool CWallet::LoadCryptedPQKey(PQKeyRole role, const slhdsa::PublicKey& public_key,
                               const std::vector<unsigned char>& secret)
{
    AssertLockHeld(cs_wallet);
    if (!IsWalletFlagSet(PQKeyWalletFlag(role)) || !IsCrypted() ||
        IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_EXTERNAL_SIGNER) ||
        std::any_of(PQ_KEY_ROLES.begin(), PQ_KEY_ROLES.end(), [&](PQKeyRole candidate) { return HasPQKey(candidate, public_key); }) || secret.size() != slhdsa::SECRET_KEY_SIZE + WALLET_CRYPTO_IV_SIZE ||
        std::all_of(public_key.begin(), public_key.end(), [](uint8_t byte) { return byte == 0; })) return false;
    if (!m_pq_scripts.emplace(PQScript(role, public_key), PQScriptKey{role, public_key}).second) return false;
    return PQCryptedKeys(role).emplace(public_key, secret).second;
}

bool CWallet::CheckPQDecryptionKey(const CKeyingMaterial& master_key) const
{
    AssertLockHeld(cs_wallet);
    // SYSCOIN: authenticate the encrypted root and its stored child paths on unlock.
    std::array<CKeyingMaterial, 2> payment_seeds;
    if (!m_crypted_payment_seed.empty() && !ReadPQPaymentSeed(master_key, false, payment_seeds[0])) return false;
    if (!m_retired_payment_seed.empty() && !ReadPQPaymentSeed(master_key, true, payment_seeds[1])) return false;
    for (const auto role : PQ_KEY_ROLES) {
        for (const auto& [public_key, encrypted] : PQCryptedKeys(role)) {
            CKeyingMaterial secret;
            if (!DecryptSecret(master_key, encrypted, PQKeyEncryptionIV(role, public_key), secret) ||
                !PQKeyMatchesPublic(role, secret, public_key)) return false;
            if (role == PQKeyRole::PAYMENT) {
                if (auto path{m_payment_paths.find(public_key)}; path != m_payment_paths.end()) {
                    const auto [branch, index]{path->second};
                    const auto child{PQPaymentChildSeed(payment_seeds[branch / 2], branch % 2, index)};
                    if (!std::equal(child.begin(), child.end(), secret.begin())) return false;
                }
            }
        }
    }
    return true;
}

bool CWallet::GeneratePQKey(PQKeyRole role, slhdsa::PublicKey& public_key, std::string& error, const std::optional<uint256>& bootstrap_owner)
{
    AssertLockNotHeld(cs_main);
    public_key = {};
    {
        LOCK(cs_wallet);
        if (IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_EXTERNAL_SIGNER)) {
            error = "This wallet cannot store private PQ keys";
            return false;
        }
        if (IsLocked()) {
            error = "Wallet is locked";
            return false;
        }
    }
    // Independent randomness preserves separation from ordinary spending keys.
    PQKeyExport generated;
    generated.collateral_bootstrap_owner = bootstrap_owner;
    generated.roles = static_cast<uint8_t>(role);
    generated.secret.resize(slhdsa::SECRET_KEY_SIZE);
    std::optional<slhdsa::SecretKey> key;
    if (role == PQKeyRole::OWNER) {
        GetStrongRandBytes({generated.secret.data(), 32});
        const auto& genesis{Params().GetConsensus().hashGenesisBlock};
        std::copy(genesis.begin(), genesis.end(), generated.secret.begin() + 32);
        key = DeriveOwnerSigningKey(generated.secret);
    } else {
        CKeyingMaterial seed(slhdsa::KEY_GENERATION_SEED_SIZE);
        GetStrongRandBytesChunked(seed);
        key = slhdsa::GenerateSecretKey(std::span{seed.data(), seed.size()});
        if (key && !key->Export(generated.secret)) key.reset();
    }
    if (!key || !key->GetPublicKey(generated.public_key)) {
        error = "Unable to generate PQ key";
        return false;
    }
    key.reset();
    LOCK(cs_wallet);
    if (std::any_of(PQ_KEY_ROLES.begin(), PQ_KEY_ROLES.end(), [&](PQKeyRole candidate) { return HasPQKey(candidate, generated.public_key); })) {
        error = "PQ key already exists";
        return false;
    }
    if (bootstrap_owner && std::any_of(m_collateral_bootstrap_owners.begin(), m_collateral_bootstrap_owners.end(),
        [&](const auto& binding) { return binding.second == *bootstrap_owner; })) {
        error = "This bootstrap owner already has a cold collateral destination";
        return false;
    }
    // Import repeats the availability check after potentially expensive keygen.
    if (!ImportPQKey(generated, error)) return false;
    public_key = generated.public_key;
    return true;
}

bool CWallet::GenerateVotingKey(slhdsa::PublicKey& public_key, std::string& error)
{
    return GeneratePQKey(PQKeyRole::VOTING, public_key, error);
}

#ifdef USE_SQLITE
static fs::path ShrincsJournalPath()
{
    return gArgs.GetDataDirNet() / "shrincs-compact-slots-v1.sqlite";
}

static bool UseShrincsJournal(const CWallet& wallet)
{
    // SQLite wallet storage keeps SQLite's global runtime alive. Do not enable
    // durable grants while running with wallet database sync disabled.
    return wallet.GetDatabase().Format() == "sqlite" && !gArgs.GetBoolArg("-unsafesqlitesync", false);
}
#endif

bool CWallet::ResetShrincsCompactBinding()
{
    LOCK(cs_wallet);
    m_fresh_shrincs_owners.clear();
#ifdef USE_SQLITE
    if (GetDatabase().Format() == "sqlite") {
        WalletBatch batch(GetDatabase());
        uint256 previous;
        if (batch.ReadShrincsCompactBinding(previous)) {
            return batch.WriteShrincsCompactBinding(GetRandHash());
        }
    }
#endif
    return true;
}

bool CWallet::RetireShrincsCompact(const slhdsa::PublicKey& identifier) const
{
    AssertLockHeld(cs_wallet);
    m_fresh_shrincs_owners.erase(identifier);
#ifdef USE_SQLITE
    // Imports in another wallet using this data directory must also revoke the original grant.
    std::error_code ec;
    const auto path = ShrincsJournalPath();
    const bool exists = std::filesystem::exists(path, ec);
    if (ec) return false;
    if (exists) return UpdateShrincsSlot(fs::PathToString(path), identifier, {}, ShrincsSlotOp::Retire);
#endif
    return true;
}

// Charge the exact derivation used by the native signer, independently of the supplied opening.
static slhdsa::PublicKey ShrincsSlotId(const slhdsa::PublicKey& master, const OwnerKeyDerivation& path)
{
    if (path.nonce.IsNull()) return master;
    auto writer{TaggedHash("Syscoin/Wallet/SHRINCS/CompactSuccessor/v1")};
    writer << master << path;
    const auto hash{writer.GetSHA256()};
    slhdsa::PublicKey id{};
    std::copy(hash.begin(), hash.end(), id.begin());
    return id;
}

void CWallet::EnrollShrincsSuccessor(const PreparedOwnerKey& signer)
{
    AssertLockHeld(cs_wallet);
    const auto& master{signer.master_public_key};
    if (!HasPQKey(PQKeyRole::SHRINCS_OWNER, master) || signer.next_derivation.nonce.IsNull()) return;
    const auto id{ShrincsSlotId(master, signer.next_derivation)};
    if (auto it = m_fresh_shrincs_owners.find(master); it != m_fresh_shrincs_owners.end()) {
        it->second.insert(id);
    }
#ifdef USE_SQLITE
    if (UseShrincsJournal(*this)) {
        uint256 binding;
        if (WalletBatch(GetDatabase()).ReadShrincsCompactBinding(binding)) {
            UpdateShrincsSlot(fs::PathToString(ShrincsJournalPath()), id, {binding.begin(), binding.size()},
                              ShrincsSlotOp::Enroll, master);
        }
    }
#endif
}

bool CWallet::SignShrincsOwner(const PreparedOwnerKey& signer, const uint256& digest, bool spend,
                             std::vector<unsigned char>& signature, std::string& error) const
{
    LOCK(cs_wallet);
    CKeyingMaterial master;
    if (!ReadPQKey(PQKeyRole::SHRINCS_OWNER, signer.master_public_key, master, error)) return false;
    const auto& path{signer.current_derivation};
    const uint256* anchor{path.nonce.IsNull() ? nullptr : &path.pro_tx_hash};
    const auto id{ShrincsSlotId(signer.master_public_key, path)};
    const auto family{m_fresh_shrincs_owners.find(signer.master_public_key)};
    bool short_sig{family != m_fresh_shrincs_owners.end() && family->second.erase(id) != 0};
#ifdef USE_SQLITE
    if (!short_sig && UseShrincsJournal(*this)) {
        uint256 binding;
        WalletBatch batch(GetDatabase());
        if (batch.ReadShrincsCompactBinding(binding)) {
            short_sig = UpdateShrincsSlot(fs::PathToString(ShrincsJournalPath()), id,
                {binding.begin(), binding.size()}, ShrincsSlotOp::Consume,
                anchor ? std::span<const unsigned char>{signer.master_public_key} : std::span<const unsigned char>{});
        }
    }
#endif
    const auto op{spend ? (short_sig ? ShrincsOwnerOperation::SPEND_SHORT : ShrincsOwnerOperation::SPEND)
                        : (short_sig ? ShrincsOwnerOperation::DETACHED_SHORT : ShrincsOwnerOperation::DETACHED)};
    shrincs_dev::PublicKey key{};
    if (!DeriveShrincsOwner(master, anchor, anchor ? path.version : 0, path.nonce, key, op, digest, &signature) ||
        key != signer.shrincs_opening) {
        signature.clear();
        error = "SHRINCS owner signing or verification failed";
        return false;
    }
    return true;
}

bool CWallet::GenerateShrincsOwner(slhdsa::PublicKey& identifier, std::string& error)
{
    CKeyingMaterial master(64);
    GetStrongRandBytes(Span{master}.first(32));
    const auto& genesis{Params().GetConsensus().hashGenesisBlock};
    std::copy(genesis.begin(), genesis.end(), master.begin() + 32);
    identifier = ShrincsOwnerIdentifier(master);
    if (llmq::pq::IsNullOwnerPublicKey(identifier)) {
        error = "SHRINCS owner wallet signer unavailable";
        return false;
    }
    LOCK(cs_wallet);
    if (HasPQKey(PQKeyRole::SHRINCS_OWNER, identifier) ||
        !StorePQKeys({}, {}, error, {}, {}, {}, {}, {}, {}, {{identifier, master}}, /*locally_generated=*/true)) return false;
#ifdef USE_SQLITE
    if (UseShrincsJournal(*this)) {
        WalletBatch batch(GetDatabase());
        uint256 binding;
        if (!batch.ReadShrincsCompactBinding(binding)) {
            binding = GetRandHash();
            if (!batch.WriteShrincsCompactBinding(binding)) return true; // Safely usable stateless.
        }
        UpdateShrincsSlot(fs::PathToString(ShrincsJournalPath()), identifier,
            {binding.begin(), binding.size()}, ShrincsSlotOp::Enroll);
        return true;
    }
#endif
    m_fresh_shrincs_owners[identifier].insert(identifier);
    return true;
}

bool CWallet::GenerateOwnerKey(slhdsa::PublicKey& public_key, std::string& error)
{
    return GeneratePQKey(PQKeyRole::OWNER, public_key, error);
}

bool CWallet::GenerateCollateralKey(slhdsa::PublicKey& public_key, std::string& error, const std::optional<uint256>& bootstrap_owner)
{
    return GeneratePQKey(PQKeyRole::COLLATERAL, public_key, error, bootstrap_owner);
}

std::optional<uint256> CWallet::CollateralBootstrapOwner(const slhdsa::PublicKey& cold_key) const
{
    LOCK(cs_wallet);
    const auto it{m_collateral_bootstrap_owners.find(cold_key)};
    return it == m_collateral_bootstrap_owners.end() ? std::nullopt : std::optional{it->second};
}

bool CWallet::LoadBoundCollateral(const slhdsa::PublicKey& cold_key, const uint256& bootstrap_owner)
{
    AssertLockHeld(cs_wallet);
    if (bootstrap_owner.IsNull() || !HasPQKey(PQKeyRole::COLLATERAL, cold_key)) return false;
    if (auto existing{CollateralBootstrapOwner(cold_key)}) return *existing == bootstrap_owner;
    const auto& genesis{Params().GetConsensus().hashGenesisBlock};
    const auto script{p2mr::BoundCollateralScript(genesis, p2mr::KeyCommitment(genesis, cold_key), bootstrap_owner)};
    m_collateral_bootstrap_owners.emplace(cold_key, bootstrap_owner);
    m_pq_scripts.emplace(script, PQScriptKey{PQKeyRole::COLLATERAL, cold_key, {}, bootstrap_owner});
    return true;
}

// SYSCOIN BEGIN: Seed-backed PQ payment key reservation and discovery.
bool CWallet::LoadPQPaymentSeed(const uint256& id, const CKeyingMaterial& seed)
{
    AssertLockHeld(cs_wallet);
    if (!m_payment_seed_id.IsNull() || id.IsNull() || IsCrypted() || seed.size() != 32 ||
        id != PQPaymentSeedId(seed) || IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_EXTERNAL_SIGNER)) return false;
    m_payment_seed_id = id;
    m_payment_seed = seed;
    return true;
}

bool CWallet::LoadCryptedPQPaymentSeed(const uint256& id, const std::vector<unsigned char>& bytes)
{
    AssertLockHeld(cs_wallet);
    if (!m_payment_seed_id.IsNull() || id.IsNull() || !IsCrypted() || bytes.size() != 32 + WALLET_CRYPTO_IV_SIZE ||
        IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_EXTERNAL_SIGNER)) return false;
    m_payment_seed_id = id;
    m_crypted_payment_seed = bytes;
    return true;
}

bool CWallet::LoadRetiredPQPaymentSeed(const uint256& id, const std::vector<unsigned char>& bytes)
{
    AssertLockHeld(cs_wallet);
    if (!m_retired_payment_seed_id.IsNull() || id.IsNull() || !IsCrypted() || bytes.size() != 32 + WALLET_CRYPTO_IV_SIZE) return false;
    m_retired_payment_seed_id = id;
    m_retired_payment_seed = bytes;
    return true;
}

bool CWallet::LoadPQPaymentCursor(uint8_t branch, uint32_t next)
{
    AssertLockHeld(cs_wallet);
    if (branch >= m_payment_next.size() || m_payment_next[branch]) return false;
    m_payment_next[branch] = next;
    return true;
}

bool CWallet::LoadPQPaymentRescanHeight(int height)
{
    AssertLockHeld(cs_wallet);
    if (height < 0 || m_pq_payment_rescan_height) return false;
    m_pq_payment_rescan_height = height;
    return true;
}

bool CWallet::LoadPQPaymentChild(uint8_t branch, uint32_t index, const slhdsa::PublicKey& key)
{
    AssertLockHeld(cs_wallet);
    if (branch >= m_payment_children.size() || index == UINT32_MAX || !HasPQKey(PQKeyRole::PAYMENT, key) ||
        m_payment_paths.contains(key) || !m_payment_children[branch].emplace(index, key).second) return false;
    m_payment_paths.emplace(key, std::make_pair(branch, index));
    return true;
}

bool CWallet::ValidatePQPaymentChain() const
{
    AssertLockHeld(cs_wallet);
    if (IsWalletFlagSet(WALLET_FLAG_PQ_PAYMENT_HD_RETIRED) != !m_retired_payment_seed_id.IsNull()) return false;
    if (!IsWalletFlagSet(WALLET_FLAG_PQ_PAYMENT_HD)) {
        return m_payment_seed_id.IsNull() && m_retired_payment_seed_id.IsNull() &&
               std::none_of(m_payment_next.begin(), m_payment_next.end(), [](const auto& next) { return next.has_value(); }) &&
               m_payment_paths.empty() && !m_pq_payment_rescan_height;
    }
    if (m_payment_seed_id.IsNull() || m_payment_seed_id == m_retired_payment_seed_id) return false;
    for (size_t branch = 0; branch < m_payment_children.size(); ++branch) {
        const auto& children{m_payment_children[branch]};
        const bool required{branch < 2 || !m_retired_payment_seed_id.IsNull()};
        if (required != m_payment_next[branch].has_value()) return false;
        if (!required) {
            if (!children.empty()) return false;
            continue;
        }
        if (*m_payment_next[branch] > children.size() ||
            (!children.empty() && children.rbegin()->first != children.size() - 1)) return false;
        if (!m_payment_seed.empty()) {
            for (const auto& [index, public_key] : children) {
                const auto child_seed{PQPaymentChildSeed(m_payment_seed, branch, index)};
                const auto& secret{m_payment_keys.at(public_key)};
                if (!std::equal(child_seed.begin(), child_seed.end(), secret.begin())) return false;
            }
        }
    }
    return true;
}

bool CWallet::ReadPQPaymentSeed(const CKeyingMaterial& master_key, bool retired, CKeyingMaterial& seed) const
{
    AssertLockHeld(cs_wallet);
    const auto& id{retired ? m_retired_payment_seed_id : m_payment_seed_id};
    if (id.IsNull()) return false;
    if (!retired && !m_payment_seed.empty()) {
        seed = m_payment_seed;
        return true;
    }
    return DecryptSecret(master_key, retired ? m_retired_payment_seed : m_crypted_payment_seed, PQPaymentSeedIV(id), seed) &&
           seed.size() == 32 && PQPaymentSeedId(seed) == id;
}

bool CWallet::EncryptPQPaymentSeed(WalletBatch& batch, const CKeyingMaterial& master_key, PQPaymentSeedRotation& rotation) const
{
    AssertLockHeld(cs_wallet);
    if (m_payment_seed_id.IsNull()) return true;
    CKeyingMaterial new_seed(32);
    GetStrongRandBytes(new_seed);
    rotation.new_id = PQPaymentSeedId(new_seed);
    if (rotation.new_id.IsNull() || rotation.new_id == m_payment_seed_id ||
        !EncryptSecret(master_key, m_payment_seed, PQPaymentSeedIV(m_payment_seed_id), rotation.retired_seed) ||
        !EncryptSecret(master_key, new_seed, PQPaymentSeedIV(rotation.new_id), rotation.new_seed) ||
        !batch.WriteWalletFlags(m_wallet_flags.load() | WALLET_FLAG_PQ_PAYMENT_HD_RETIRED) ||
        !batch.WriteRetiredPQPaymentSeed(m_payment_seed_id, rotation.retired_seed) ||
        !batch.WriteCryptedPQPaymentSeed(rotation.new_id, rotation.new_seed, /*erase_plaintext=*/true)) return false;
    for (uint8_t branch = 0; branch < 2; ++branch) {
        if (!batch.WritePQPaymentCursor(branch + 2, *m_payment_next[branch]) ||
            !batch.WritePQPaymentCursor(branch, 0)) return false;
        for (const auto& [index, key] : m_payment_children[branch]) {
            if (!batch.WritePQPaymentChild(branch + 2, index, key) || !batch.ErasePQPaymentChild(branch, index)) return false;
        }
    }
    return true;
}

void CWallet::SetEncryptedPQPaymentSeed(PQPaymentSeedRotation rotation)
{
    AssertLockHeld(cs_wallet);
    if (rotation.new_id.IsNull()) return;
    CKeyingMaterial{}.swap(m_payment_seed);
    m_retired_payment_seed_id = m_payment_seed_id;
    m_wallet_flags |= WALLET_FLAG_PQ_PAYMENT_HD_RETIRED;
    m_retired_payment_seed = std::move(rotation.retired_seed);
    m_payment_seed_id = rotation.new_id;
    m_crypted_payment_seed = std::move(rotation.new_seed);
    for (uint8_t branch = 0; branch < 2; ++branch) {
        m_payment_children[branch + 2].swap(m_payment_children[branch]);
        m_payment_next[branch + 2] = std::exchange(m_payment_next[branch], 0);
    }
    for (auto& [key, path] : m_payment_paths) path.first += 2;
}

bool CWallet::EnsurePQPaymentSeed(std::string& error)
{
    LOCK(cs_wallet);
    if (!m_payment_seed_id.IsNull()) return true;
    if (IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_EXTERNAL_SIGNER)) {
        error = "This wallet cannot store private PQ keys";
        return false;
    }
    if (IsLocked()) {
        error = "Wallet is locked";
        return false;
    }
    CKeyingMaterial seed(32);
    GetStrongRandBytes(seed);
    const uint256 id{PQPaymentSeedId(seed)};
    std::vector<unsigned char> encrypted;
    if (IsCrypted() && !EncryptSecret(vMasterKey, seed, PQPaymentSeedIV(id), encrypted)) {
        error = "Unable to encrypt PQ payment seed";
        return false;
    }
    WalletBatch batch{GetDatabase()};
    const auto flags{m_wallet_flags.load() | WALLET_FLAG_PQ_PAYMENT_HD};
    if (!batch.TxnBegin()) {
        error = "Unable to begin PQ payment seed persistence";
        return false;
    }
    if (!batch.WriteWalletFlags(flags) ||
        !(IsCrypted() ? batch.WriteCryptedPQPaymentSeed(id, encrypted, /*erase_plaintext=*/false) : batch.WritePQPaymentSeed(id, seed)) ||
        !batch.WritePQPaymentCursor(false, 0) || !batch.WritePQPaymentCursor(true, 0) || !batch.TxnCommit()) {
        batch.TxnAbort();
        error = "Unable to persist PQ payment seed";
        return false;
    }
    m_wallet_flags = flags;
    m_payment_seed_id = id;
    if (IsCrypted()) m_crypted_payment_seed = std::move(encrypted);
    else m_payment_seed = std::move(seed);
    m_payment_next = {0, 0};
    return true;
}

bool CWallet::NeedsPQPaymentTopUp() const
{
    LOCK(cs_wallet);
    if (m_payment_seed_id.IsNull()) return false;
    for (size_t branch = 0; branch < m_payment_children.size(); ++branch) {
        if (m_payment_next[branch] && m_payment_children[branch].size() - *m_payment_next[branch] < PQ_PAYMENT_LOOKAHEAD) return true;
    }
    return false;
}

bool CWallet::TopUpPQPaymentKeys(std::string& error, unsigned int lookahead)
{
    LOCK(cs_wallet);
    if (!EnsurePQPaymentSeed(error)) return false;
    std::array<CKeyingMaterial, 2> seeds;
    for (size_t branch = 0; branch < m_payment_children.size(); ++branch) {
        if (!m_payment_next[branch]) continue;
        auto& children{m_payment_children[branch]};
        while (children.size() - *m_payment_next[branch] < lookahead) {
            const uint64_t target{uint64_t{*m_payment_next[branch]} + lookahead};
            if (target > UINT32_MAX) {
                error = "PQ payment child index exhausted";
                return false;
            }
            auto& seed{seeds[branch / 2]};
            if (seed.empty() && (IsLocked() || !ReadPQPaymentSeed(vMasterKey, branch >= 2, seed))) {
                error = "Unable to refill PQ payment keys while the seed is unavailable";
                return false;
            }
            // Keep recovery with large, explicit keypoolrefill ranges restartable.
            std::map<uint32_t, slhdsa::PublicKey> paths;
            PQPlainKeyMap plain;
            PQCryptedKeyMap crypted;
            uint32_t next{*m_payment_next[branch]};
            const uint64_t end{std::min<uint64_t>(target, children.size() + 32)};
            for (uint64_t index = children.size(); index < end; ++index) {
                const auto child_seed{PQPaymentChildSeed(seed, branch % 2, index)};
                const auto child{slhdsa::GenerateSecretKey({child_seed.data(), child_seed.size()})};
                slhdsa::PublicKey public_key;
                CKeyingMaterial secret(slhdsa::SECRET_KEY_SIZE);
                if (!child || !child->GetPublicKey(public_key) || !child->Export(secret)) {
                    error = "Unable to derive PQ payment key";
                    return false;
                }
                for (const auto role : PQ_KEY_ROLES) {
                    if (role != PQKeyRole::PAYMENT && HasPQKey(role, public_key)) {
                        error = "PQ payment child already has a different role";
                        return false;
                    }
                }
                if (m_payment_paths.contains(public_key) || plain.contains(public_key) || crypted.contains(public_key)) {
                    error = "Duplicate PQ payment child";
                    return false;
                }
                paths.emplace(index, public_key);
                if (HasPQKey(PQKeyRole::PAYMENT, public_key)) {
                    // The matching key may already have been imported as a loose payment key.
                    CKeyingMaterial existing;
                    if (!ReadPQKey(PQKeyRole::PAYMENT, public_key, existing, error) || existing != secret) {
                        error = "Conflicting private material for derived PQ payment key";
                        return false;
                    }
                    next = index + 1;
                } else if (IsCrypted()) {
                    if (!EncryptSecret(vMasterKey, secret, PQKeyEncryptionIV(PQKeyRole::PAYMENT, public_key), crypted[public_key])) {
                        error = "Unable to encrypt derived PQ payment key";
                        return false;
                    }
                } else {
                    plain.emplace(public_key, std::move(secret));
                }
            }
            WalletBatch batch{GetDatabase()};
            const uint64_t flags{m_wallet_flags.load() | WALLET_FLAG_PQ_PAYMENT_KEYS};
            if (!batch.TxnBegin()) {
                error = "Unable to begin PQ payment keypool persistence";
                return false;
            }
            bool ok{batch.WriteWalletFlags(flags)};
            for (const auto& [key, secret] : plain) ok = ok && batch.WritePQKey(PQKeyRole::PAYMENT, key, secret);
            for (const auto& [key, secret] : crypted) ok = ok && batch.WriteCryptedPQKey(PQKeyRole::PAYMENT, key, secret);
            for (const auto& [index, key] : paths) ok = ok && batch.WritePQPaymentChild(branch, index, key);
            std::vector<CTxDestination> changes;
            ok = ok && WritePQPaymentCursor(batch, branch, next, changes, &paths);
            if (!ok || !batch.TxnCommit()) {
                batch.TxnAbort();
                error = "Unable to persist PQ payment keypool";
                return false;
            }
            m_wallet_flags = flags;
            // Use the same conservative birthday as loading a wallet with P2MR keys.
            m_birth_time = 1;
            m_payment_keys.merge(plain);
            m_crypted_payment_keys.merge(crypted);
            m_payment_next[branch] = next;
            for (const auto& dest : changes) m_address_book[dest].purpose = AddressPurpose::CHANGE;
            for (const auto& [index, key] : paths) {
                m_payment_paths.emplace(key, std::make_pair(branch, index));
                m_pq_scripts.emplace(PQScript(PQKeyRole::PAYMENT, key), PQScriptKey{PQKeyRole::PAYMENT, key});
            }
            children.merge(paths);
        }
    }
    return true;
}

bool CWallet::IsPQPaymentReserve(const slhdsa::PublicKey& key) const
{
    AssertLockHeld(cs_wallet);
    const auto path{m_payment_paths.find(key)};
    return path != m_payment_paths.end() && path->second.second >= *m_payment_next[path->second.first];
}

bool CWallet::WritePQPaymentCursor(WalletBatch& batch, uint8_t branch, uint32_t next, std::vector<CTxDestination>& changes,
                                  const std::map<uint32_t, slhdsa::PublicKey>* staged) const
{
    AssertLockHeld(cs_wallet);
    const uint32_t previous{*m_payment_next[branch]};
    if (next <= previous) return true;
    if (!batch.WritePQPaymentCursor(branch, next)) return false;
    for (uint32_t index = previous; (branch % 2) && index < next; ++index) {
        CTxDestination dest;
        const auto& key{staged && staged->contains(index) ? staged->at(index) : m_payment_children[branch].at(index)};
        if (!ExtractDestination(PQScript(PQKeyRole::PAYMENT, key), dest)) return false;
        // A restored wallet may already have an explicit label for this internal child.
        if (FindAddressBookEntry(dest)) continue;
        if (!batch.WritePurpose(EncodeDestination(dest), PurposeToString(AddressPurpose::CHANGE))) return false;
        changes.push_back(std::move(dest));
    }
    return true;
}

bool CWallet::AdvancePQPaymentCursor(uint8_t branch, uint32_t next, std::optional<int> rescan_height, std::string& error)
{
    AssertLockHeld(cs_wallet);
    if (next <= *m_payment_next[branch]) return true;
    if (rescan_height && m_pq_payment_rescan_height) rescan_height = std::min(*rescan_height, *m_pq_payment_rescan_height);
    std::vector<CTxDestination> changes;
    WalletBatch batch{GetDatabase()};
    if (!batch.TxnBegin()) {
        error = "Unable to begin PQ payment reservation";
        return false;
    }
    if (!WritePQPaymentCursor(batch, branch, next, changes) ||
        (rescan_height && !batch.WritePQPaymentRescanHeight(*rescan_height)) || !batch.TxnCommit()) {
        batch.TxnAbort();
        error = "Unable to persist PQ payment reservation";
        return false;
    }
    m_payment_next[branch] = next;
    if (rescan_height) m_pq_payment_rescan_height = rescan_height;
    for (const auto& dest : changes) m_address_book[dest].purpose = AddressPurpose::CHANGE;
    return true;
}

bool CWallet::IssuePQPaymentKey(bool internal, slhdsa::PublicKey& public_key, std::string& error)
{
    AssertLockHeld(cs_wallet);
    if (IsLocked()) {
        error = "Wallet is locked";
        return false;
    }
    if (m_pq_payment_rescan_height) {
        error = strprintf("P2MR payment recovery is pending from height %d. Complete the rescan before requesting a new P2MR address.", *m_pq_payment_rescan_height);
        return false;
    }
    if (!TopUpPQPaymentKeys(error, PQ_PAYMENT_LOOKAHEAD + 1)) return false;
    const uint32_t index{*m_payment_next[internal]};
    if (!AdvancePQPaymentCursor(internal, index + 1, std::nullopt, error)) return false;
    public_key = m_payment_children[internal].at(index);
    return true;
}

bool CWallet::MarkPQPaymentKeysUsed(const CTransaction& tx, std::string& error)
{
    AssertLockHeld(cs_wallet);
    if (m_payment_paths.empty()) return true;
    for (;;) {
        auto next{m_payment_next};
        for (const auto& output : tx.vout) {
            if (!p2mr::IsOutput(output.scriptPubKey)) continue;
            const auto key{m_pq_scripts.find(output.scriptPubKey)};
            if (key == m_pq_scripts.end() || key->second.role != PQKeyRole::PAYMENT) continue;
            if (auto path{m_payment_paths.find(key->second.public_key)}; path != m_payment_paths.end()) {
                const auto [branch, index]{path->second};
                next[branch] = std::max(*next[branch], index + 1);
            }
        }
        if (next == m_payment_next) return true;
        // The newly visible keys may have been funded before the saved wallet locator.
        const int recovery_start_height{Params().GetConsensus().nPQPreparationHeight};
        for (size_t branch = 0; branch < next.size(); ++branch) {
            if (next[branch] && !AdvancePQPaymentCursor(branch, *next[branch], recovery_start_height, error)) return false;
        }
        if (IsLocked()) return true;
        if (!TopUpPQPaymentKeys(error)) return false;
        // A later-index output in this same transaction may now be recognizable.
    }
}

bool CWallet::GeneratePaymentKey(slhdsa::PublicKey& public_key, std::string& error)
{
    LOCK(cs_wallet);
    return IssuePQPaymentKey(/*internal=*/false, public_key, error);
}
// A backup can recognize an external payment child without having the original label.
bool CWallet::RecordPQPaymentReceipts(const CTransaction& tx)
{
    AssertLockHeld(cs_wallet);
    for (const auto& out : tx.vout) {
        if (!p2mr::IsOutput(out.scriptPubKey)) continue;
        const auto key{m_pq_scripts.find(out.scriptPubKey)};
        if (key == m_pq_scripts.end() || key->second.role != PQKeyRole::PAYMENT) continue;
        const auto path{m_payment_paths.find(key->second.public_key)};
        if (path == m_payment_paths.end() || path->second.first % 2) continue;

        CTxDestination dest;
        if (!ExtractDestination(out.scriptPubKey, dest)) return false;
        if (FindAddressBookEntry(dest)) continue;
        const auto address{EncodeDestination(dest)};
        WalletBatch batch{GetDatabase()};
        if (!batch.TxnBegin()) return false;
        if (!batch.WritePurpose(address, PurposeToString(AddressPurpose::RECEIVE)) ||
            !batch.WriteName(address, "") || !batch.TxnCommit()) {
            batch.TxnAbort();
            return false;
        }
        auto& entry{m_address_book[dest]};
        entry.purpose = AddressPurpose::RECEIVE;
        entry.SetLabel("");
        NotifyAddressBookChanged(dest, "", true, AddressPurpose::RECEIVE, CT_NEW);
    }
    return true;
}
// SYSCOIN END: Seed-backed PQ payment key reservation and discovery.

util::Result<CTxDestination> CWallet::GeneratePaymentDestination(bool internal)
{
    LOCK(cs_wallet);
    if (!p2mr::IsActive(Params().GetConsensus().nPQPreparationHeight, GetLastBlockHeight() + 1)) {
        return util::Error{_("P2MR payment addresses are not active yet")};
    }
    slhdsa::PublicKey key;
    std::string error;
    if (!IssuePQPaymentKey(internal, key, error)) return util::Error{Untranslated(error)};
    const auto& genesis{Params().GetConsensus().hashGenesisBlock};
    const uint256 root{p2mr::AuthorityRoot(genesis, p2mr::KeyCommitment(genesis, key, p2mr::Role::PAYMENT), p2mr::Role::PAYMENT)};
    const CTxDestination dest{WitnessUnknown{2, {root.begin(), root.end()}}};
    return dest;
}


std::vector<PQKeyInfo> CWallet::ListPQKeys() const
{
    LOCK(cs_wallet);
    std::map<slhdsa::PublicKey, uint8_t> roles;
    for (const auto role : PQ_KEY_ROLES) {
        for (const auto& [public_key, secret] : PQPlainKeys(role)) roles[public_key] |= static_cast<uint8_t>(role);
        for (const auto& [public_key, encrypted] : PQCryptedKeys(role)) roles[public_key] |= static_cast<uint8_t>(role);
    }
    std::vector<PQKeyInfo> result;
    result.reserve(roles.size());
    for (const auto& [public_key, mask] : roles) {
        if (!IsPQPaymentReserve(public_key)) result.push_back({public_key, mask});
    }
    return result;
}

bool CWallet::ExportPQKey(const slhdsa::PublicKey& public_key, PQKeyExport& key, std::string& error) const
{
    LOCK(cs_wallet);
    const auto requested_key{public_key}; // The caller may pass key.public_key.
    key = {};
    if (IsLocked()) {
        error = "Wallet is locked";
        return false;
    }
    PQKeyExport exported;
    exported.public_key = requested_key;
    for (const auto role : PQ_KEY_ROLES) {
        if (!HasPQKey(role, requested_key)) continue;
        if (role == PQKeyRole::SHRINCS_OWNER && !RetireShrincsCompact(requested_key)) {
            error = "Unable to retire local SHRINCS compact eligibility before key export";
            return false;
        }
        CKeyingMaterial secret;
        if (!ReadPQKey(role, requested_key, secret, error)) return false;
        if (!PQKeyMatchesPublic(role, secret, requested_key)) {
            error = "Invalid PQ key record";
            return false;
        }
        if (exported.roles != 0 && exported.secret != secret) {
            error = "Conflicting PQ key material for the same public key";
            return false;
        }
        exported.secret = std::move(secret);
        exported.roles |= static_cast<uint8_t>(role);
    }
    if (exported.roles == 0) {
        error = "PQ key is not in this wallet";
        return false;
    }
    exported.collateral_bootstrap_owner = CollateralBootstrapOwner(requested_key);
    key = std::move(exported);
    error.clear();
    return true;
}

bool CWallet::ExportPQKeys(PQPlainKeyMap& voting_keys, PQPlainKeyMap& owner_keys, std::string& error, PQPlainKeyMap* collateral_keys, PQPlainKeyMap* payment_keys) const
{
    LOCK(cs_wallet);
    voting_keys.clear();
    owner_keys.clear();
    if (collateral_keys) collateral_keys->clear();
    if (payment_keys) payment_keys->clear();
    if (&voting_keys == &owner_keys || collateral_keys == &voting_keys || collateral_keys == &owner_keys ||
        payment_keys == &voting_keys || payment_keys == &owner_keys || (payment_keys && payment_keys == collateral_keys)) {
        error = "PQ export requires separate output maps for each role";
        return false;
    }
    if (IsLocked()) {
        error = "Wallet is locked";
        return false;
    }
    // Preserve legacy role records independently, including valid SLH
    // secrets whose private PRF seed differs under the same public key.
    PQPlainKeyMap voters, owners, collateral, payments;
    for (const auto role : PQ_KEY_ROLES) {
        if (role == PQKeyRole::COLLATERAL && !collateral_keys) continue;
        if (role == PQKeyRole::SHRINCS_OWNER) continue; // Exported with its dedicated algorithm record.
        if (role == PQKeyRole::PAYMENT && !payment_keys) continue;
        auto& output{role == PQKeyRole::PAYMENT ? payments : role == PQKeyRole::COLLATERAL ? collateral : role == PQKeyRole::OWNER ? owners : voters};
        const auto add = [&](const slhdsa::PublicKey& public_key) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
            if (IsPQPaymentReserve(public_key)) return true;
            CKeyingMaterial secret;
            if (!ReadPQKey(role, public_key, secret, error)) return false;
            if (!PQKeyMatchesPublic(role, secret, public_key)) {
                error = "Invalid PQ key record";
                return false;
            }
            output.emplace(public_key, std::move(secret));
            return true;
        };
        for (const auto& [public_key, secret] : PQPlainKeys(role)) if (!add(public_key)) return false;
        for (const auto& [public_key, encrypted] : PQCryptedKeys(role)) if (!add(public_key)) return false;
    }
    voting_keys.swap(voters);
    owner_keys.swap(owners);
    if (collateral_keys) collateral_keys->swap(collateral);
    if (payment_keys) payment_keys->swap(payments);
    error.clear();
    return true;
}

bool CWallet::ExportVotingKeys(PQPlainKeyMap& keys, std::string& error) const
{
    PQPlainKeyMap owners;
    return ExportPQKeys(keys, owners, error);
}

bool CWallet::ExportOwnerKeys(PQPlainKeyMap& keys, std::string& error) const
{
    PQPlainKeyMap voters;
    return ExportPQKeys(voters, keys, error);
}

bool CWallet::ImportPQKey(const PQKeyExport& key, std::string& error)
{
    if (key.roles == 0 || (key.roles & ~PQ_ALL_KEY_ROLES) != 0 || (key.roles & (key.roles - 1))) {
        error = "Invalid PQ key roles";
        return false;
    }
    LOCK(cs_wallet);
    for (const auto role : PQ_KEY_ROLES) {
        if (!HasPQKey(role, key.public_key)) continue;
        CKeyingMaterial existing;
        if (!ReadPQKey(role, key.public_key, existing, error)) return false;
        if (existing != key.secret) {
            error = "Conflicting PQ key material for the same public key";
            return false;
        }
    }
    PQPlainKeyMap voters, owners, collateral, payments;
    if (key.roles & static_cast<uint8_t>(PQKeyRole::COLLATERAL)) collateral.emplace(key.public_key, key.secret);
    PQPlainKeyMap shrincs;
    if (key.roles == static_cast<uint8_t>(PQKeyRole::SHRINCS_OWNER)) {
        shrincs.emplace(key.public_key, key.secret);
    }
    if (key.roles & static_cast<uint8_t>(PQKeyRole::VOTING)) voters.emplace(key.public_key, key.secret);
    if (key.roles & static_cast<uint8_t>(PQKeyRole::OWNER)) owners.emplace(key.public_key, key.secret);
    if (key.roles & static_cast<uint8_t>(PQKeyRole::PAYMENT)) payments.emplace(key.public_key, key.secret);
    std::set<slhdsa::PublicKey> opened_owners;
    std::vector<OwnerDumpPath> owner_paths;
    if (key.initial_owner_opened) opened_owners.insert(key.public_key);
    if (key.derived_owner) owner_paths.push_back({key.public_key, *key.derived_owner});
    std::map<slhdsa::PublicKey, uint256> bindings;
    if (key.collateral_bootstrap_owner) bindings.emplace(key.public_key, *key.collateral_bootstrap_owner);
    return ImportPQKeys(voters, owners, error, collateral, opened_owners, owner_paths, payments, bindings, {}, shrincs);
}

bool CWallet::ImportVotingKeys(const PQPlainKeyMap& keys, std::string& error)
{
    return ImportPQKeys(keys, {}, error);
}

bool CWallet::ImportOwnerKeys(const PQPlainKeyMap& keys, std::string& error)
{
    return ImportPQKeys({}, keys, error);
}

bool CWallet::ImportPQKeys(const PQPlainKeyMap& voting_keys, const PQPlainKeyMap& owner_keys, std::string& error,
                           const PQPlainKeyMap& collateral_keys, const std::set<slhdsa::PublicKey>& opened_owners,
                           const std::vector<OwnerDumpPath>& owner_paths, const PQPlainKeyMap& payment_keys,
                           const std::map<slhdsa::PublicKey, uint256>& bound_collateral,
                           const PQPaymentDumpAddresses& payment_addresses, const PQPlainKeyMap& shrincs_keys)
{
    return StorePQKeys(voting_keys, owner_keys, error, collateral_keys, opened_owners, owner_paths, payment_keys,
                       bound_collateral, payment_addresses, shrincs_keys, /*locally_generated=*/false);
}

bool CWallet::StorePQKeys(const PQPlainKeyMap& voting_keys, const PQPlainKeyMap& owner_keys, std::string& error,
                          const PQPlainKeyMap& collateral_keys, const std::set<slhdsa::PublicKey>& opened_owners,
                          const std::vector<OwnerDumpPath>& owner_paths, const PQPlainKeyMap& payment_keys,
                          const std::map<slhdsa::PublicKey, uint256>& bound_collateral,
                          const PQPaymentDumpAddresses& payment_addresses, const PQPlainKeyMap& shrincs_keys,
                          bool locally_generated)
{
    LOCK(cs_wallet);
    if (voting_keys.empty() && owner_keys.empty() && collateral_keys.empty() && payment_keys.empty() && opened_owners.empty() && owner_paths.empty() && bound_collateral.empty() && payment_addresses.empty() && shrincs_keys.empty()) {
        error.clear();
        return true;
    }
    if (IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_EXTERNAL_SIGNER)) {
        error = "This wallet cannot store private PQ keys";
        return false;
    }
    if (IsLocked()) {
        error = "Wallet is locked";
        return false;
    }
    // A signing key belongs to one role only, including keys already in the wallet.
    std::array<const PQPlainKeyMap*, PQ_KEY_ROLES.size()> inputs{&voting_keys, &owner_keys, &collateral_keys, &payment_keys, &shrincs_keys};
    for (size_t i = 0; i < inputs.size(); ++i) {
        for (const auto& [pubkey, secret] : *inputs[i]) {
            for (size_t j = 0; j < inputs.size(); ++j) {
                if (i != j && (inputs[j]->contains(pubkey) || HasPQKey(PQ_KEY_ROLES[j], pubkey))) {
                    error = "PQ roles require independent private keys";
                    return false;
                }
            }
        }
    }
    std::array<PQPlainKeyMap, PQ_KEY_ROLES.size()> plain_keys;
    std::array<PQCryptedKeyMap, PQ_KEY_ROLES.size()> encrypted_keys;
    for (size_t i = 0; i < PQ_KEY_ROLES.size(); ++i) {
        const auto role{PQ_KEY_ROLES[i]};
        for (const auto& [public_key, secret] : *inputs[i]) {
            if (!PQKeyMatchesPublic(role, secret, public_key)) {
                error = "Invalid PQ key record";
                return false;
            }
            if (role == PQKeyRole::SHRINCS_OWNER && !locally_generated && !RetireShrincsCompact(public_key)) {
                error = "Unable to retire local SHRINCS compact eligibility before key import";
                return false;
            }
            if (HasPQKey(role, public_key)) {
                CKeyingMaterial existing;
                if (!ReadPQKey(role, public_key, existing, error)) return false;
                if (existing != secret) {
                    error = "Conflicting PQ key material for the existing role";
                    return false;
                }
            }
            if (HasPQKey(role, public_key)) continue;
            if (IsCrypted()) {
                std::vector<unsigned char> encrypted;
                if (!EncryptSecret(vMasterKey, secret, PQKeyEncryptionIV(role, public_key), encrypted)) {
                    error = "Unable to encrypt PQ key";
                    return false;
                }
                encrypted_keys[i].emplace(public_key, std::move(encrypted));
            } else {
                plain_keys[i].emplace(public_key, secret);
            }
        }
    }
    // An imported owner must never become available for a fresh enrollment
    // between restoring its master and recording its previous disclosures.
    std::map<slhdsa::PublicKey, PQScriptKey> openings;
    for (const auto& master : opened_owners) {
        if (shrincs_keys.contains(master)) {
            openings.emplace(master, PQScriptKey{PQKeyRole::SHRINCS_OWNER, master});
            continue;
        }
        if (!owner_keys.contains(master)) {
            error = "Opened owner record has no backed-up master";
            return false;
        }
        const auto root{llmq::pq::OwnerAuthorityCommitment(Params().GetConsensus().hashGenesisBlock, master)};
        openings.emplace(root, PQScriptKey{PQKeyRole::OWNER, master});
    }
    for (const auto& [master, derived] : owner_paths) {
        const bool shrincs{shrincs_keys.contains(master)};
        const auto& masters{shrincs ? shrincs_keys : owner_keys};
        const auto it{masters.find(master)};
        if (it == masters.end() || !MatchesOwnerDerivation(it->second, derived, shrincs)) {
            error = "Owner derivation does not match its backed-up master and address";
            return false;
        }
        openings.emplace(derived.root, PQScriptKey{shrincs ? PQKeyRole::SHRINCS_OWNER : PQKeyRole::OWNER, master, derived.path});
    }
    for (auto it = openings.begin(); it != openings.end();) {
        const auto existing{m_owner_successors.find(it->first)};
        if (existing != m_owner_successors.end() && existing->second.opened) {
            it = openings.erase(it);
        } else {
            ++it;
        }
    }
    for (const auto& [cold_key, bootstrap_owner] : bound_collateral) {
        const auto existing{CollateralBootstrapOwner(cold_key)};
        if (!collateral_keys.contains(cold_key) || bootstrap_owner.IsNull() || (existing && *existing != bootstrap_owner)) {
            error = "Invalid or conflicting collateral bootstrap owner binding";
            return false;
        }
    }
    // SYSCOIN: Associate dump metadata only with validated payment keys. A repeated
    // import must retain the receiving wallet's own labels and change markers.
    std::map<CTxDestination, std::pair<AddressPurpose, std::string>> new_addresses;
    for (const auto& [key, metadata] : payment_addresses) {
        CTxDestination dest;
        if (!payment_keys.contains(key) || !ExtractDestination(PQScript(PQKeyRole::PAYMENT, key), dest)) {
            error = "Payment address record has no backed-up payment key";
            return false;
        }
        const auto* entry{FindAddressBookEntry(dest, /*allow_change=*/true)};
        if (!entry || (!entry->label && !entry->purpose)) new_addresses.emplace(std::move(dest), metadata);
    }
    // A selective import can identify a payment child already in this backup's lookahead.
    // Consume its slot in the same transaction so it can never be handed out again.
    std::array<std::optional<uint32_t>, 4> imported_cursors;
    for (const auto& [key, secret] : payment_keys) {
        if (auto path{m_payment_paths.find(key)}; path != m_payment_paths.end() && IsPQPaymentReserve(key)) {
            const auto [branch, index]{path->second};
            imported_cursors[branch] = std::max(imported_cursors[branch].value_or(0), index + 1);
        }
    }
    if (openings.empty() && bound_collateral.empty() && new_addresses.empty() &&
        std::none_of(imported_cursors.begin(), imported_cursors.end(), [](const auto& cursor) { return cursor.has_value(); }) &&
        std::all_of(plain_keys.begin(), plain_keys.end(), [](const auto& keys) { return keys.empty(); }) &&
        std::all_of(encrypted_keys.begin(), encrypted_keys.end(), [](const auto& keys) { return keys.empty(); })) {
        error.clear();
        return true;
    }
    WalletBatch batch(GetDatabase());
    if (!batch.TxnBegin()) {
        error = "Unable to begin PQ key persistence";
        return false;
    }
    const auto abort = [&]() {
        batch.TxnAbort();
        error = "Unable to persist PQ keys";
        return false;
    };
    const uint64_t flags{m_wallet_flags.load() |
        (voting_keys.empty() ? 0 : WALLET_FLAG_PQ_VOTING_KEYS) |
        (owner_keys.empty() ? 0 : WALLET_FLAG_PQ_OWNER_KEYS) |
        (shrincs_keys.empty() ? 0 : WALLET_FLAG_SHRINCS_OWNER) |
        (collateral_keys.empty() ? 0 : WALLET_FLAG_PQ_COLLATERAL_KEYS) |
        (payment_keys.empty() ? 0 : WALLET_FLAG_PQ_PAYMENT_KEYS)};
    if (!batch.WriteWalletFlags(flags)) return abort();
    for (size_t i = 0; i < PQ_KEY_ROLES.size(); ++i) {
        const auto role{PQ_KEY_ROLES[i]};
        for (const auto& [public_key, secret] : plain_keys[i]) {
            if (!batch.WritePQKey(role, public_key, secret)) return abort();
        }
        for (const auto& [public_key, encrypted] : encrypted_keys[i]) {
            if (!batch.WriteCryptedPQKey(role, public_key, encrypted)) return abort();
        }
    }
    for (const auto& [root, key] : openings) {
        if (!batch.WriteOwnerSuccessor(root, key.public_key, true, key.derivation)) return abort();
    }
    for (const auto& [cold_key, bootstrap_owner] : bound_collateral) {
        if (!batch.WriteBoundCollateral(cold_key, bootstrap_owner)) return abort();
    }
    std::vector<CTxDestination> imported_changes;
    for (size_t branch = 0; branch < imported_cursors.size(); ++branch) {
        if (imported_cursors[branch] && !WritePQPaymentCursor(batch, branch, *imported_cursors[branch], imported_changes)) return abort();
    }
    for (const auto& [dest, metadata] : new_addresses) {
        const auto& [purpose, label]{metadata};
        const auto address{EncodeDestination(dest)};
        if (!batch.WritePurpose(address, PurposeToString(purpose)) ||
            (purpose != AddressPurpose::CHANGE && !batch.WriteName(address, label))) return abort();
    }
    if (!batch.TxnCommit()) return abort();
    for (size_t branch = 0; branch < imported_cursors.size(); ++branch) {
        if (imported_cursors[branch]) m_payment_next[branch] = imported_cursors[branch];
    }
    for (const auto& dest : imported_changes) m_address_book[dest].purpose = AddressPurpose::CHANGE;
    m_wallet_flags = flags;
    for (size_t i = 0; i < PQ_KEY_ROLES.size(); ++i) {
        PQPlainKeys(PQ_KEY_ROLES[i]).merge(plain_keys[i]);
        PQCryptedKeys(PQ_KEY_ROLES[i]).merge(encrypted_keys[i]);
    }
    m_birth_time = 1; // SYSCOIN: selective key backups have no birthday.
    for (size_t i = 0; i < inputs.size(); ++i) {
        const auto role{PQ_KEY_ROLES[i]};
        for (const auto& [public_key, secret] : *inputs[i]) {
            m_pq_scripts.emplace(PQScript(role, public_key), PQScriptKey{role, public_key});
        }
    }
    for (const auto& [cold_key, bootstrap_owner] : bound_collateral) LoadBoundCollateral(cold_key, bootstrap_owner);
    for (const auto& [root, key] : openings) {
        m_owner_successors.insert_or_assign(root, OwnerKeyAssociation{key.public_key, true});
        IndexOwnerScript(root, key.public_key, key.derivation);
    }
    for (const auto& [dest, metadata] : new_addresses) {
        const auto& [purpose, label]{metadata};
        auto& entry{m_address_book[dest]};
        entry.purpose = purpose;
        if (purpose != AddressPurpose::CHANGE) {
            entry.SetLabel(label);
            NotifyAddressBookChanged(dest, label, /*is_mine=*/true, purpose, CT_NEW);
        }
    }
    error.clear();
    return true;
}

bool CWallet::SignPQAuthorization(PQKeyRole role, const slhdsa::PublicKey& public_key,
                                  const uint256& authorization_hash, std::span<const uint8_t> context,
                                  slhdsa::Signature& signature, std::string& error) const
{
    AssertLockNotHeld(cs_main);
    signature = {};
    CKeyingMaterial secret;
    {
        LOCK(cs_wallet);
        if (!ReadPQKey(role, public_key, secret, error)) return false;
    }
    auto key{role == PQKeyRole::OWNER ? DeriveOwnerSigningKey(secret) : slhdsa::ImportSecretKey(secret)};
    slhdsa::PublicKey derived;
    if (!key || !key->GetPublicKey(derived) || derived != public_key || context.empty() ||
        !slhdsa::SignDeterministic(*key, std::span{authorization_hash.begin(), authorization_hash.size()}, context, signature) ||
        !p2mr::VerifySignature(p2mr::SLH_LEAF_VERSION, public_key, authorization_hash, context, signature)) {
        signature = {};
        error = "Unable to sign PQ authorization";
        return false;
    }
    error.clear();
    return true;
}

bool CWallet::SignVotingAuthorization(const slhdsa::PublicKey& public_key, const uint256& authorization_hash,
                                      slhdsa::Signature& signature, std::string& error) const
{
    signature = {};
    if (authorization_hash.IsNull()) {
        error = "Invalid voting authorization hash";
        return false;
    }
    return SignPQAuthorization(PQKeyRole::VOTING, public_key, authorization_hash,
        llmq::pq::GetGlobalAuthContext(llmq::pq::GlobalAuthPurpose::GOVERNANCE_PROPOSAL_FUNDING_VOTE), signature, error);
}

bool CWallet::SignOwnerAuthorization(const slhdsa::PublicKey& public_key, const uint256& authorization_hash,
                                     std::string_view context, slhdsa::Signature& signature, std::string& error) const
{
    signature = {};
    if (authorization_hash.IsNull() ||
        (context != "SYS_PQ_OWNER_UPDATE_V1" &&
         context != "SYS_PQ_GLOBAL_P2MR_OWNER_REGISTER_V1")) {
        error = "Invalid owner authorization hash or context";
        return false;
    }
    return SignPQAuthorization(PQKeyRole::OWNER, public_key, authorization_hash,
        std::span{reinterpret_cast<const uint8_t*>(context.data()), context.size()}, signature, error);
}

bool AddWalletSetting(interfaces::Chain& chain, const std::string& wallet_name)
{
    common::SettingsValue setting_value = chain.getRwSetting("wallet");
    if (!setting_value.isArray()) setting_value.setArray();
    for (const common::SettingsValue& value : setting_value.getValues()) {
        if (value.isStr() && value.get_str() == wallet_name) return true;
    }
    setting_value.push_back(wallet_name);
    return chain.updateRwSetting("wallet", setting_value);
}

bool RemoveWalletSetting(interfaces::Chain& chain, const std::string& wallet_name)
{
    common::SettingsValue setting_value = chain.getRwSetting("wallet");
    if (!setting_value.isArray()) return true;
    common::SettingsValue new_value(common::SettingsValue::VARR);
    for (const common::SettingsValue& value : setting_value.getValues()) {
        if (!value.isStr() || value.get_str() != wallet_name) new_value.push_back(value);
    }
    if (new_value.size() == setting_value.size()) return true;
    return chain.updateRwSetting("wallet", new_value);
}

static void UpdateWalletSetting(interfaces::Chain& chain,
                                const std::string& wallet_name,
                                std::optional<bool> load_on_startup,
                                std::vector<bilingual_str>& warnings)
{
    if (!load_on_startup) return;
    if (load_on_startup.value() && !AddWalletSetting(chain, wallet_name)) {
        warnings.emplace_back(Untranslated("Wallet load on startup setting could not be updated, so wallet may not be loaded next node startup."));
    } else if (!load_on_startup.value() && !RemoveWalletSetting(chain, wallet_name)) {
        warnings.emplace_back(Untranslated("Wallet load on startup setting could not be updated, so wallet may still be loaded next node startup."));
    }
}

/**
 * Refresh mempool status so the wallet is in an internally consistent state and
 * immediately knows the transaction's status: Whether it can be considered
 * trusted and is eligible to be abandoned ...
 */
static void RefreshMempoolStatus(CWalletTx& tx, interfaces::Chain& chain)
{
    if (chain.isInMempool(tx.GetHash())) {
        tx.m_state = TxStateInMempool();
    } else if (tx.state<TxStateInMempool>()) {
        tx.m_state = TxStateInactive();
    }
}

bool AddWallet(WalletContext& context, const std::shared_ptr<CWallet>& wallet)
{
    LOCK(context.wallets_mutex);
    assert(wallet);
    std::vector<std::shared_ptr<CWallet>>::const_iterator i = std::find(context.wallets.begin(), context.wallets.end(), wallet);
    if (i != context.wallets.end()) return false;
    context.wallets.push_back(wallet);
    wallet->ConnectScriptPubKeyManNotifiers();
    wallet->NotifyCanGetAddressesChanged();
    return true;
}

bool RemoveWallet(WalletContext& context, const std::shared_ptr<CWallet>& wallet, std::optional<bool> load_on_start, std::vector<bilingual_str>& warnings)
{
    assert(wallet);

    interfaces::Chain& chain = wallet->chain();
    std::string name = wallet->GetName();

    // Unregister with the validation interface which also drops shared pointers.
    wallet->m_chain_notifications_handler.reset();
    LOCK(context.wallets_mutex);
    std::vector<std::shared_ptr<CWallet>>::iterator i = std::find(context.wallets.begin(), context.wallets.end(), wallet);
    if (i == context.wallets.end()) return false;
    context.wallets.erase(i);

    // Write the wallet setting
    UpdateWalletSetting(chain, name, load_on_start, warnings);

    return true;
}

bool RemoveWallet(WalletContext& context, const std::shared_ptr<CWallet>& wallet, std::optional<bool> load_on_start)
{
    std::vector<bilingual_str> warnings;
    return RemoveWallet(context, wallet, load_on_start, warnings);
}

std::vector<std::shared_ptr<CWallet>> GetWallets(WalletContext& context)
{
    LOCK(context.wallets_mutex);
    return context.wallets;
}

std::shared_ptr<CWallet> GetDefaultWallet(WalletContext& context, size_t& count)
{
    LOCK(context.wallets_mutex);
    count = context.wallets.size();
    return count == 1 ? context.wallets[0] : nullptr;
}

std::shared_ptr<CWallet> GetWallet(WalletContext& context, const std::string& name)
{
    LOCK(context.wallets_mutex);
    for (const std::shared_ptr<CWallet>& wallet : context.wallets) {
        if (wallet->GetName() == name) return wallet;
    }
    return nullptr;
}

std::unique_ptr<interfaces::Handler> HandleLoadWallet(WalletContext& context, LoadWalletFn load_wallet)
{
    LOCK(context.wallets_mutex);
    auto it = context.wallet_load_fns.emplace(context.wallet_load_fns.end(), std::move(load_wallet));
    return interfaces::MakeCleanupHandler([&context, it] { LOCK(context.wallets_mutex); context.wallet_load_fns.erase(it); });
}

void NotifyWalletLoaded(WalletContext& context, const std::shared_ptr<CWallet>& wallet)
{
    LOCK(context.wallets_mutex);
    for (auto& load_wallet : context.wallet_load_fns) {
        load_wallet(interfaces::MakeWallet(context, wallet));
    }
}

static GlobalMutex g_loading_wallet_mutex;
static GlobalMutex g_wallet_release_mutex;
static std::condition_variable g_wallet_release_cv;
static std::set<std::string> g_loading_wallet_set GUARDED_BY(g_loading_wallet_mutex);
static std::set<std::string> g_unloading_wallet_set GUARDED_BY(g_wallet_release_mutex);

// Custom deleter for shared_ptr<CWallet>.
static void ReleaseWallet(CWallet* wallet)
{
    const std::string name = wallet->GetName();
    wallet->WalletLogPrintf("Releasing wallet\n");
    wallet->Flush();
    delete wallet;
    // Wallet is now released, notify UnloadWallet, if any.
    {
        LOCK(g_wallet_release_mutex);
        if (g_unloading_wallet_set.erase(name) == 0) {
            // UnloadWallet was not called for this wallet, all done.
            return;
        }
    }
    g_wallet_release_cv.notify_all();
}

void UnloadWallet(std::shared_ptr<CWallet>&& wallet)
{
    // Mark wallet for unloading.
    const std::string name = wallet->GetName();
    {
        LOCK(g_wallet_release_mutex);
        auto it = g_unloading_wallet_set.insert(name);
        assert(it.second);
    }
    // The wallet can be in use so it's not possible to explicitly unload here.
    // Notify the unload intent so that all remaining shared pointers are
    // released.
    wallet->NotifyUnload();

    // Time to ditch our shared_ptr and wait for ReleaseWallet call.
    wallet.reset();
    {
        WAIT_LOCK(g_wallet_release_mutex, lock);
        while (g_unloading_wallet_set.count(name) == 1) {
            g_wallet_release_cv.wait(lock);
        }
    }
}

namespace {
std::shared_ptr<CWallet> LoadWalletInternal(WalletContext& context, const std::string& name, std::optional<bool> load_on_start, const DatabaseOptions& options, DatabaseStatus& status, bilingual_str& error, std::vector<bilingual_str>& warnings)
{
    try {
        std::unique_ptr<WalletDatabase> database = MakeWalletDatabase(name, options, status, error);
        if (!database) {
            error = Untranslated("Wallet file verification failed.") + Untranslated(" ") + error;
            return nullptr;
        }

        context.chain->initMessage(_("Loading wallet…").translated);
        std::shared_ptr<CWallet> wallet = CWallet::Create(context, name, std::move(database), options.create_flags, error, warnings);
        if (!wallet) {
            error = Untranslated("Wallet loading failed.") + Untranslated(" ") + error;
            status = DatabaseStatus::FAILED_LOAD;
            return nullptr;
        }

        if (options.reset_shrincs_compact_binding && !wallet->ResetShrincsCompactBinding()) {
            error = Untranslated("Unable to reset local SHRINCS compact eligibility for the restored wallet.");
            status = DatabaseStatus::FAILED_LOAD;
            return nullptr;
        }

        // Legacy wallets are being deprecated, warn if the loaded wallet is legacy
        if (!wallet->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
            warnings.push_back(_("Wallet loaded successfully. The legacy wallet type is being deprecated and support for creating and opening legacy wallets will be removed in the future. Legacy wallets can be migrated to a descriptor wallet with migratewallet."));
        }

        NotifyWalletLoaded(context, wallet);
        AddWallet(context, wallet);
        wallet->postInitProcess();

        // Write the wallet setting
        UpdateWalletSetting(*context.chain, name, load_on_start, warnings);

        return wallet;
    } catch (const std::runtime_error& e) {
        error = Untranslated(e.what());
        status = DatabaseStatus::FAILED_LOAD;
        return nullptr;
    }
}

} // namespace

class FastWalletRescanFilter
{
public:
    FastWalletRescanFilter(const CWallet& wallet) : m_wallet(wallet)
    {
        // fast rescanning via block filters is only supported by descriptor wallets right now
        assert(!m_wallet.IsLegacy());

        AddPQScripts();
        // create initial filter with scripts from all ScriptPubKeyMans
        for (auto spkm : m_wallet.GetAllScriptPubKeyMans()) {
            auto desc_spkm{dynamic_cast<DescriptorScriptPubKeyMan*>(spkm)};
            assert(desc_spkm != nullptr);
            AddScriptPubKeys(desc_spkm);
            // save each range descriptor's end for possible future filter updates
            if (desc_spkm->IsHDEnabled()) {
                m_last_range_ends.emplace(desc_spkm->GetID(), desc_spkm->GetEndRange());
            }
        }
    }

    void UpdateIfNeeded()
    {
        AddPQScripts();
        // repopulate filter with new scripts if top-up has happened since last iteration
        for (const auto& [desc_spkm_id, last_range_end] : m_last_range_ends) {
            auto desc_spkm{dynamic_cast<DescriptorScriptPubKeyMan*>(m_wallet.GetScriptPubKeyMan(desc_spkm_id))};
            assert(desc_spkm != nullptr);
            int32_t current_range_end{desc_spkm->GetEndRange()};
            if (current_range_end > last_range_end) {
                AddScriptPubKeys(desc_spkm, last_range_end);
                m_last_range_ends.at(desc_spkm->GetID()) = current_range_end;
            }
        }
    }

    std::optional<bool> MatchesBlock(const uint256& block_hash) const
    {
        return m_wallet.chain().blockFilterMatchesAny(BlockFilterType::BASIC_FILTER, block_hash, m_filter_set);
    }

private:
    const CWallet& m_wallet;
    /** Map for keeping track of each range descriptor's last seen end range.
      * This information is used to detect whether new addresses were derived
      * (that is, if the current end range is larger than the saved end range)
      * after processing a block and hence a filter set update is needed to
      * take possible keypool top-ups into account.
      */
    std::map<uint256, int32_t> m_last_range_ends;
    GCSFilter::ElementSet m_filter_set;
    size_t m_pq_script_count{0};

    // SYSCOIN: imports and owner rotations append to the P2MR script index independently of descriptor top-ups.
    void AddPQScripts()
    {
        LOCK(m_wallet.cs_wallet);
        if (m_pq_script_count == m_wallet.m_pq_scripts.size()) return;
        for (const auto& [script, key] : m_wallet.m_pq_scripts) {
            m_filter_set.emplace(script.begin(), script.end());
        }
        m_pq_script_count = m_wallet.m_pq_scripts.size();
    }

    void AddScriptPubKeys(const DescriptorScriptPubKeyMan* desc_spkm, int32_t last_range_end = 0)
    {
        for (const auto& script_pub_key : desc_spkm->GetScriptPubKeys(last_range_end)) {
            m_filter_set.emplace(script_pub_key.begin(), script_pub_key.end());
        }
    }
};

std::shared_ptr<CWallet> LoadWallet(WalletContext& context, const std::string& name, std::optional<bool> load_on_start, const DatabaseOptions& options, DatabaseStatus& status, bilingual_str& error, std::vector<bilingual_str>& warnings)
{
    auto result = WITH_LOCK(g_loading_wallet_mutex, return g_loading_wallet_set.insert(name));
    if (!result.second) {
        error = Untranslated("Wallet already loading.");
        status = DatabaseStatus::FAILED_LOAD;
        return nullptr;
    }
    auto wallet = LoadWalletInternal(context, name, load_on_start, options, status, error, warnings);
    WITH_LOCK(g_loading_wallet_mutex, g_loading_wallet_set.erase(result.first));
    return wallet;
}

// SYSCOIN: Initialize the payment branches before a full backup can be taken.
static bool PreparePQPaymentBackup(CWallet& wallet, std::string& error)
{
    LOCK(wallet.cs_wallet);
    if (wallet.IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_EXTERNAL_SIGNER) ||
        (wallet.IsWalletFlagSet(WALLET_FLAG_BLANK_WALLET) && !wallet.IsWalletFlagSet(WALLET_FLAG_PQ_PAYMENT_HD)) ||
        wallet.IsLocked()) return true;
    if (!wallet.EnsurePQPaymentSeed(error)) return false;
    return Params().GetConsensus().nPQPreparationHeight == std::numeric_limits<int>::max() ||
           wallet.TopUpPQPaymentKeys(error);
}

std::shared_ptr<CWallet> CreateWallet(WalletContext& context, const std::string& name, std::optional<bool> load_on_start, DatabaseOptions& options, DatabaseStatus& status, bilingual_str& error, std::vector<bilingual_str>& warnings)
{
    uint64_t wallet_creation_flags = options.create_flags;
    const SecureString& passphrase = options.create_passphrase;

    if (wallet_creation_flags & WALLET_FLAG_DESCRIPTORS) options.require_format = DatabaseFormat::SQLITE;

    // Indicate that the wallet is actually supposed to be blank and not just blank to make it encrypted
    bool create_blank = (wallet_creation_flags & WALLET_FLAG_BLANK_WALLET);

    // Born encrypted wallets need to be created blank first.
    if (!passphrase.empty()) {
        wallet_creation_flags |= WALLET_FLAG_BLANK_WALLET;
    }

    // Private keys must be disabled for an external signer wallet
    if ((wallet_creation_flags & WALLET_FLAG_EXTERNAL_SIGNER) && !(wallet_creation_flags & WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        error = Untranslated("Private keys must be disabled when using an external signer");
        status = DatabaseStatus::FAILED_CREATE;
        return nullptr;
    }

    // Descriptor support must be enabled for an external signer wallet
    if ((wallet_creation_flags & WALLET_FLAG_EXTERNAL_SIGNER) && !(wallet_creation_flags & WALLET_FLAG_DESCRIPTORS)) {
        error = Untranslated("Descriptor support must be enabled when using an external signer");
        status = DatabaseStatus::FAILED_CREATE;
        return nullptr;
    }

    // Do not allow a passphrase when private keys are disabled
    if (!passphrase.empty() && (wallet_creation_flags & WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        error = Untranslated("Passphrase provided but private keys are disabled. A passphrase is only used to encrypt private keys, so cannot be used for wallets with private keys disabled.");
        status = DatabaseStatus::FAILED_CREATE;
        return nullptr;
    }

    // Wallet::Verify will check if we're trying to create a wallet with a duplicate name.
    std::unique_ptr<WalletDatabase> database = MakeWalletDatabase(name, options, status, error);
    if (!database) {
        error = Untranslated("Wallet file verification failed.") + Untranslated(" ") + error;
        status = DatabaseStatus::FAILED_VERIFY;
        return nullptr;
    }

    // Make the wallet
    context.chain->initMessage(_("Loading wallet…").translated);
    std::shared_ptr<CWallet> wallet = CWallet::Create(context, name, std::move(database), wallet_creation_flags, error, warnings);
    if (!wallet) {
        error = Untranslated("Wallet creation failed.") + Untranslated(" ") + error;
        status = DatabaseStatus::FAILED_CREATE;
        return nullptr;
    }

    // Encrypt the wallet
    if (!passphrase.empty() && !(wallet_creation_flags & WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        bilingual_str encryption_warning;
        if (!wallet->EncryptWallet(passphrase, &encryption_warning)) {
            error = Untranslated("Error: Wallet created but failed to encrypt.");
            status = DatabaseStatus::FAILED_ENCRYPT;
            return nullptr;
        }
        if (!encryption_warning.empty()) warnings.push_back(std::move(encryption_warning));
        if (!create_blank) {
            // Unlock the wallet
            if (!wallet->Unlock(passphrase)) {
                error = Untranslated("Error: Wallet was encrypted but could not be unlocked");
                status = DatabaseStatus::FAILED_ENCRYPT;
                return nullptr;
            }

            // Set a seed for the wallet
            {
                LOCK(wallet->cs_wallet);
                if (wallet->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
                    wallet->SetupDescriptorScriptPubKeyMans();
                } else {
                    for (auto spk_man : wallet->GetActiveScriptPubKeyMans()) {
                        if (!spk_man->SetupGeneration()) {
                            error = Untranslated("Unable to generate initial keys");
                            status = DatabaseStatus::FAILED_CREATE;
                            return nullptr;
                        }
                    }
                }
            }

            // SYSCOIN: Store the encrypted payment backup seed and public discovery window.
            std::string pq_error;
            if (!PreparePQPaymentBackup(*wallet, pq_error)) {
                error = Untranslated(pq_error);
                status = DatabaseStatus::FAILED_CREATE;
                return nullptr;
            }
            // Relock the wallet
            wallet->Lock();
        }
    }

    NotifyWalletLoaded(context, wallet);
    AddWallet(context, wallet);
    wallet->postInitProcess();

    // Write the wallet settings
    UpdateWalletSetting(*context.chain, name, load_on_start, warnings);

    // Legacy wallets are being deprecated, warn if a newly created wallet is legacy
    if (!(wallet_creation_flags & WALLET_FLAG_DESCRIPTORS)) {
        warnings.push_back(_("Wallet created successfully. The legacy wallet type is being deprecated and support for creating and opening legacy wallets will be removed in the future."));
    }

    status = DatabaseStatus::SUCCESS;
    return wallet;
}

std::shared_ptr<CWallet> RestoreWallet(WalletContext& context, const fs::path& backup_file, const std::string& wallet_name, std::optional<bool> load_on_start, DatabaseStatus& status, bilingual_str& error, std::vector<bilingual_str>& warnings)
{
    DatabaseOptions options;
    ReadDatabaseArgs(*context.args, options);
    options.require_existing = true;
    options.reset_shrincs_compact_binding = true;

    const fs::path wallet_path = fsbridge::AbsPathJoin(GetWalletDir(), fs::u8path(wallet_name));
    auto wallet_file = wallet_path / "wallet.dat";
    std::shared_ptr<CWallet> wallet;

    try {
        if (!fs::exists(backup_file)) {
            error = Untranslated("Backup file does not exist");
            status = DatabaseStatus::FAILED_INVALID_BACKUP_FILE;
            return nullptr;
        }

        if (fs::exists(wallet_path) || !TryCreateDirectories(wallet_path)) {
            error = Untranslated(strprintf("Failed to create database path '%s'. Database already exists.", fs::PathToString(wallet_path)));
            status = DatabaseStatus::FAILED_ALREADY_EXISTS;
            return nullptr;
        }

        fs::copy_file(backup_file, wallet_file, fs::copy_options::none);

        wallet = LoadWallet(context, wallet_name, load_on_start, options, status, error, warnings);
    } catch (const std::exception& e) {
        assert(!wallet);
        if (!error.empty()) error += Untranslated("\n");
        error += strprintf(Untranslated("Unexpected exception: %s"), e.what());
    }
    if (!wallet) {
        fs::remove(wallet_file);
        fs::remove(wallet_path);
    }

    return wallet;
}

/** @defgroup mapWallet
 *
 * @{
 */

const CWalletTx* CWallet::GetWalletTx(const uint256& hash) const
{
    AssertLockHeld(cs_wallet);
    const auto it = mapWallet.find(hash);
    if (it == mapWallet.end())
        return nullptr;
    return &(it->second);
}

void CWallet::UpgradeKeyMetadata()
{
    if (IsLocked() || IsWalletFlagSet(WALLET_FLAG_KEY_ORIGIN_METADATA)) {
        return;
    }

    auto spk_man = GetLegacyScriptPubKeyMan();
    if (!spk_man) {
        return;
    }

    spk_man->UpgradeKeyMetadata();
    SetWalletFlag(WALLET_FLAG_KEY_ORIGIN_METADATA);
}

void CWallet::UpgradeDescriptorCache()
{
    if (!IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS) || IsLocked() || IsWalletFlagSet(WALLET_FLAG_LAST_HARDENED_XPUB_CACHED)) {
        return;
    }

    for (ScriptPubKeyMan* spkm : GetAllScriptPubKeyMans()) {
        DescriptorScriptPubKeyMan* desc_spkm = dynamic_cast<DescriptorScriptPubKeyMan*>(spkm);
        desc_spkm->UpgradeDescriptorCache();
    }
    SetWalletFlag(WALLET_FLAG_LAST_HARDENED_XPUB_CACHED);
}

bool CWallet::Unlock(const SecureString& strWalletPassphrase, bool accept_no_keys)
{
    CCrypter crypter;
    CKeyingMaterial _vMasterKey;

    {
        LOCK(cs_wallet);
        for (const MasterKeyMap::value_type& pMasterKey : mapMasterKeys)
        {
            if(!crypter.SetKeyFromPassphrase(strWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod))
                return false;
            if (!crypter.Decrypt(pMasterKey.second.vchCryptedKey, _vMasterKey))
                continue; // try another master key
            if (Unlock(_vMasterKey, accept_no_keys)) {
                // Now that we've unlocked, upgrade the key metadata
                UpgradeKeyMetadata();
                // Now that we've unlocked, upgrade the descriptor cache
                UpgradeDescriptorCache();
                return true;
            }
        }
    }
    return false;
}

bool CWallet::ChangeWalletPassphrase(const SecureString& strOldWalletPassphrase, const SecureString& strNewWalletPassphrase)
{
    bool fWasLocked = IsLocked();

    {
        LOCK2(m_relock_mutex, cs_wallet);
        Lock();

        CCrypter crypter;
        CKeyingMaterial _vMasterKey;
        for (MasterKeyMap::value_type& pMasterKey : mapMasterKeys)
        {
            if(!crypter.SetKeyFromPassphrase(strOldWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod))
                return false;
            if (!crypter.Decrypt(pMasterKey.second.vchCryptedKey, _vMasterKey))
                return false;
            if (Unlock(_vMasterKey))
            {
                constexpr MillisecondsDouble target{100};
                auto start{SteadyClock::now()};
                crypter.SetKeyFromPassphrase(strNewWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod);
                pMasterKey.second.nDeriveIterations = static_cast<unsigned int>(pMasterKey.second.nDeriveIterations * target / (SteadyClock::now() - start));

                start = SteadyClock::now();
                crypter.SetKeyFromPassphrase(strNewWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod);
                pMasterKey.second.nDeriveIterations = (pMasterKey.second.nDeriveIterations + static_cast<unsigned int>(pMasterKey.second.nDeriveIterations * target / (SteadyClock::now() - start))) / 2;

                if (pMasterKey.second.nDeriveIterations < 25000)
                    pMasterKey.second.nDeriveIterations = 25000;

                WalletLogPrintf("Wallet passphrase changed to an nDeriveIterations of %i\n", pMasterKey.second.nDeriveIterations);

                if (!crypter.SetKeyFromPassphrase(strNewWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod))
                    return false;
                if (!crypter.Encrypt(_vMasterKey, pMasterKey.second.vchCryptedKey))
                    return false;
                WalletBatch(GetDatabase()).WriteMasterKey(pMasterKey.first, pMasterKey.second);
                if (fWasLocked)
                    Lock();
                return true;
            }
        }
    }

    return false;
}

void CWallet::chainStateFlushed(ChainstateRole role, const CBlockLocator& loc)
{
    // Don't update the best block until the chain is attached so that in case of a shutdown,
    // the rescan will be restarted at next startup.
    if (m_attaching_chain || role == ChainstateRole::BACKGROUND) {
        return;
    }
    WalletBatch batch(GetDatabase());
    batch.WriteBestBlock(loc);
}

void CWallet::SetMinVersion(enum WalletFeature nVersion, WalletBatch* batch_in)
{
    LOCK(cs_wallet);
    if (nWalletVersion >= nVersion)
        return;
    WalletLogPrintf("Setting minversion to %d\n", nVersion);
    nWalletVersion = nVersion;

    {
        WalletBatch* batch = batch_in ? batch_in : new WalletBatch(GetDatabase());
        if (nWalletVersion > 40000)
            batch->WriteMinVersion(nWalletVersion);
        if (!batch_in)
            delete batch;
    }
}

std::set<uint256> CWallet::GetConflicts(const uint256& txid) const
{
    std::set<uint256> result;
    AssertLockHeld(cs_wallet);

    const auto it = mapWallet.find(txid);
    if (it == mapWallet.end())
        return result;
    const CWalletTx& wtx = it->second;

    std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range;

    for (const CTxIn& txin : wtx.tx->vin)
    {
        if (mapTxSpends.count(txin.prevout) <= 1)
            continue;  // No conflict if zero or one spends
        range = mapTxSpends.equal_range(txin.prevout);
        for (TxSpends::const_iterator _it = range.first; _it != range.second; ++_it)
            result.insert(_it->second);
    }
    return result;
}

bool CWallet::HasWalletSpend(const CTransactionRef& tx) const
{
    AssertLockHeld(cs_wallet);
    const uint256& txid = tx->GetHash();
    for (unsigned int i = 0; i < tx->vout.size(); ++i) {
        if (IsSpent(COutPoint(txid, i))) {
            return true;
        }
    }
    return false;
}

void CWallet::Flush()
{
    GetDatabase().Flush();
}

void CWallet::Close()
{
    GetDatabase().Close();
}

void CWallet::SyncMetaData(std::pair<TxSpends::iterator, TxSpends::iterator> range)
{
    // We want all the wallet transactions in range to have the same metadata as
    // the oldest (smallest nOrderPos).
    // So: find smallest nOrderPos:

    int nMinOrderPos = std::numeric_limits<int>::max();
    const CWalletTx* copyFrom = nullptr;
    for (TxSpends::iterator it = range.first; it != range.second; ++it) {
        const CWalletTx* wtx = &mapWallet.at(it->second);
        if (wtx->nOrderPos < nMinOrderPos) {
            nMinOrderPos = wtx->nOrderPos;
            copyFrom = wtx;
        }
    }

    if (!copyFrom) {
        return;
    }

    // Now copy data from copyFrom to rest:
    for (TxSpends::iterator it = range.first; it != range.second; ++it)
    {
        const uint256& hash = it->second;
        CWalletTx* copyTo = &mapWallet.at(hash);
        if (copyFrom == copyTo) continue;
        assert(copyFrom && "Oldest wallet transaction in range assumed to have been found.");
        if (!copyFrom->IsEquivalentTo(*copyTo)) continue;
        copyTo->mapValue = copyFrom->mapValue;
        copyTo->vOrderForm = copyFrom->vOrderForm;
        if (copyFrom->m_p2mr_change_index && copyTo->m_p2mr_change_index != copyFrom->m_p2mr_change_index) {
            copyTo->m_p2mr_change_index = copyFrom->m_p2mr_change_index;
            copyTo->MarkDirty();
        }
        // fTimeReceivedIsTxTime not copied on purpose
        // nTimeReceived not copied on purpose
        copyTo->nTimeSmart = copyFrom->nTimeSmart;
        copyTo->fFromMe = copyFrom->fFromMe;
        // nOrderPos not copied on purpose
        // cached members not copied on purpose
    }
}

/**
 * Outpoint is spent if any non-conflicted transaction
 * spends it:
 */
bool CWallet::IsSpent(const COutPoint& outpoint) const
{
    std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range;
    range = mapTxSpends.equal_range(outpoint);

    for (TxSpends::const_iterator it = range.first; it != range.second; ++it) {
        const uint256& wtxid = it->second;
        const auto mit = mapWallet.find(wtxid);
        if (mit != mapWallet.end()) {
            int depth = GetTxDepthInMainChain(mit->second);
            if (depth > 0  || (depth == 0 && !mit->second.isAbandoned()))
                return true; // Spent
        }
    }
    return false;
}

void CWallet::AddToSpends(const COutPoint& outpoint, const uint256& wtxid, WalletBatch* batch)
{
    mapTxSpends.insert(std::make_pair(outpoint, wtxid));

    if (batch) {
        UnlockCoin(outpoint, batch);
    } else {
        WalletBatch temp_batch(GetDatabase());
        UnlockCoin(outpoint, &temp_batch);
    }

    std::pair<TxSpends::iterator, TxSpends::iterator> range;
    range = mapTxSpends.equal_range(outpoint);
    SyncMetaData(range);
}


void CWallet::AddToSpends(const CWalletTx& wtx, WalletBatch* batch)
{
    if (wtx.IsCoinBase()) // Coinbases don't spend anything!
        return;

    for (const CTxIn& txin : wtx.tx->vin)
        AddToSpends(txin.prevout, wtx.GetHash(), batch);
}

bool CWallet::EncryptWallet(const SecureString& strWalletPassphrase, bilingual_str* warning)
{
    if (warning) *warning = {};
    if (IsCrypted())
        return false;

    CKeyingMaterial _vMasterKey;

    _vMasterKey.resize(WALLET_CRYPTO_KEY_SIZE);
    GetStrongRandBytes(_vMasterKey);

    CMasterKey kMasterKey;

    kMasterKey.vchSalt.resize(WALLET_CRYPTO_SALT_SIZE);
    GetStrongRandBytes(kMasterKey.vchSalt);

    CCrypter crypter;
    constexpr MillisecondsDouble target{100};
    auto start{SteadyClock::now()};
    crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, 25000, kMasterKey.nDerivationMethod);
    kMasterKey.nDeriveIterations = static_cast<unsigned int>(25000 * target / (SteadyClock::now() - start));

    start = SteadyClock::now();
    crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, kMasterKey.nDeriveIterations, kMasterKey.nDerivationMethod);
    kMasterKey.nDeriveIterations = (kMasterKey.nDeriveIterations + static_cast<unsigned int>(kMasterKey.nDeriveIterations * target / (SteadyClock::now() - start))) / 2;

    if (kMasterKey.nDeriveIterations < 25000)
        kMasterKey.nDeriveIterations = 25000;

    WalletLogPrintf("Encrypting Wallet with an nDeriveIterations of %i\n", kMasterKey.nDeriveIterations);

    if (!crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, kMasterKey.nDeriveIterations, kMasterKey.nDerivationMethod))
        return false;
    if (!crypter.Encrypt(_vMasterKey, kMasterKey.vchCryptedKey))
        return false;

    {
        LOCK2(m_relock_mutex, cs_wallet);
        mapMasterKeys[++nMasterKeyMaxID] = kMasterKey;
        WalletBatch* encrypted_batch = new WalletBatch(GetDatabase());
        if (!encrypted_batch->TxnBegin()) {
            delete encrypted_batch;
            encrypted_batch = nullptr;
            mapMasterKeys.erase(nMasterKeyMaxID--);
            return false;
        }
        if (!encrypted_batch->WriteMasterKey(nMasterKeyMaxID, kMasterKey)) {
            encrypted_batch->TxnAbort();
            delete encrypted_batch;
            mapMasterKeys.erase(nMasterKeyMaxID--);
            return false;
        }

        // SYSCOIN: Encrypt both PQ roles atomically, retaining their existing
        // database records and distinct encryption domains.
        std::array<PQCryptedKeyMap, PQ_KEY_ROLES.size()> encrypted_pq_keys;
        for (size_t i = 0; i < PQ_KEY_ROLES.size(); ++i) {
            const auto role{PQ_KEY_ROLES[i]};
            for (const auto& [public_key, secret] : PQPlainKeys(role)) {
                std::vector<unsigned char> encrypted;
                if (!EncryptSecret(_vMasterKey, secret, PQKeyEncryptionIV(role, public_key), encrypted) ||
                    !encrypted_batch->WriteCryptedPQKey(role, public_key, encrypted, /*erase_plaintext=*/true)) {
                    encrypted_batch->TxnAbort();
                    delete encrypted_batch;
                    mapMasterKeys.erase(nMasterKeyMaxID--);
                    return false;
                }
                encrypted_pq_keys[i].emplace(public_key, std::move(encrypted));
            }
        }

        // SYSCOIN: Convert the payment master in the same database transaction as its child keys.
        PQPaymentSeedRotation encrypted_payment_seed;
        if (!EncryptPQPaymentSeed(*encrypted_batch, _vMasterKey, encrypted_payment_seed)) {
            encrypted_batch->TxnAbort();
            delete encrypted_batch;
            mapMasterKeys.erase(nMasterKeyMaxID--);
            return false;
        }
        for (const auto& spk_man_pair : m_spk_managers) {
            auto spk_man = spk_man_pair.second.get();
            if (!spk_man->Encrypt(_vMasterKey, encrypted_batch)) {
                encrypted_batch->TxnAbort();
                delete encrypted_batch;
                encrypted_batch = nullptr;
                // We now probably have half of our keys encrypted in memory, and half not...
                // die and let the user reload the unencrypted wallet.
                assert(false);
            }
        }

        // Encryption was introduced in version 0.4.0
        SetMinVersion(FEATURE_WALLETCRYPT, encrypted_batch);

        if (!encrypted_batch->TxnCommit()) {
            delete encrypted_batch;
            encrypted_batch = nullptr;
            // We now have keys encrypted in memory, but not on disk...
            // die to avoid confusion and let the user reload the unencrypted wallet.
            assert(false);
        }

        delete encrypted_batch;
        encrypted_batch = nullptr;

        // SYSCOIN: Publish the encrypted master only after the conversion commits.
        SetEncryptedPQPaymentSeed(std::move(encrypted_payment_seed));

        // SYSCOIN: Publish both encrypted role stores only after the commit.
        for (size_t i = 0; i < PQ_KEY_ROLES.size(); ++i) {
            PQCryptedKeys(PQ_KEY_ROLES[i]) = std::move(encrypted_pq_keys[i]);
            PQPlainKeys(PQ_KEY_ROLES[i]).clear();
        }

        Lock();
        // SYSCOIN: encryption is already durable. Relock after key setup even if refill fails.
        bilingual_str refill_warning;
        try {
            if (!Unlock(strWalletPassphrase)) {
                refill_warning = _("Could not unlock the encrypted wallet to prepare its keypools.");
            } else {
                if (IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS) && !IsWalletFlagSet(WALLET_FLAG_BLANK_WALLET)) {
                    SetupDescriptorScriptPubKeyMans();
                } else if (auto spk_man = GetLegacyScriptPubKeyMan(); spk_man && spk_man->IsHDEnabled() && !spk_man->SetupGeneration(true)) {
                    refill_warning = _("Could not finish setting up the encrypted wallet's HD keypool.");
                }
                std::string pq_error;
                if (!PreparePQPaymentBackup(*this, pq_error)) {
                    if (!refill_warning.empty()) refill_warning += Untranslated(" ");
                    refill_warning += _("P2MR keypool refill is pending. Unlock the wallet and retry with keypoolrefill 0 20. ") + Untranslated(pq_error);
                }
            }
        } catch (const std::exception& e) {
            if (!refill_warning.empty()) refill_warning += Untranslated(" ");
            refill_warning += _("Keypool setup for the encrypted wallet was interrupted. ") + Untranslated(e.what());
        }
        Lock();

        // Need to completely rewrite the wallet file; if we don't, bdb might keep
        // bits of the unencrypted private key in slack space in the database file.
        GetDatabase().Rewrite();

        // BDB seems to have a bad habit of writing old data into
        // slack space in .dat files; that is bad if the old data is
        // unencrypted private keys. So:
        GetDatabase().ReloadDbEnv();
        if (!refill_warning.empty()) {
            WalletLogPrintf("%s\n", refill_warning.original);
            if (warning) *warning = std::move(refill_warning);
        }

    }
    NotifyStatusChanged(this);

    return true;
}

DBErrors CWallet::ReorderTransactions()
{
    LOCK(cs_wallet);
    WalletBatch batch(GetDatabase());

    // Old wallets didn't have any defined order for transactions
    // Probably a bad idea to change the output of this

    // First: get all CWalletTx into a sorted-by-time multimap.
    typedef std::multimap<int64_t, CWalletTx*> TxItems;
    TxItems txByTime;

    for (auto& entry : mapWallet)
    {
        CWalletTx* wtx = &entry.second;
        txByTime.insert(std::make_pair(wtx->nTimeReceived, wtx));
    }

    nOrderPosNext = 0;
    std::vector<int64_t> nOrderPosOffsets;
    for (TxItems::iterator it = txByTime.begin(); it != txByTime.end(); ++it)
    {
        CWalletTx *const pwtx = (*it).second;
        int64_t& nOrderPos = pwtx->nOrderPos;

        if (nOrderPos == -1)
        {
            nOrderPos = nOrderPosNext++;
            nOrderPosOffsets.push_back(nOrderPos);

            if (!batch.WriteTx(*pwtx))
                return DBErrors::LOAD_FAIL;
        }
        else
        {
            int64_t nOrderPosOff = 0;
            for (const int64_t& nOffsetStart : nOrderPosOffsets)
            {
                if (nOrderPos >= nOffsetStart)
                    ++nOrderPosOff;
            }
            nOrderPos += nOrderPosOff;
            nOrderPosNext = std::max(nOrderPosNext, nOrderPos + 1);

            if (!nOrderPosOff)
                continue;

            // Since we're changing the order, write it back
            if (!batch.WriteTx(*pwtx))
                return DBErrors::LOAD_FAIL;
        }
    }
    batch.WriteOrderPosNext(nOrderPosNext);

    return DBErrors::LOAD_OK;
}

int64_t CWallet::IncOrderPosNext(WalletBatch* batch)
{
    AssertLockHeld(cs_wallet);
    int64_t nRet = nOrderPosNext++;
    if (batch) {
        batch->WriteOrderPosNext(nOrderPosNext);
    } else {
        WalletBatch(GetDatabase()).WriteOrderPosNext(nOrderPosNext);
    }
    return nRet;
}

void CWallet::MarkDirty()
{
    {
        LOCK(cs_wallet);
        for (std::pair<const uint256, CWalletTx>& item : mapWallet)
            item.second.MarkDirty();
    }
}

bool CWallet::MarkReplaced(const uint256& originalHash, const uint256& newHash)
{
    LOCK(cs_wallet);

    auto mi = mapWallet.find(originalHash);

    // There is a bug if MarkReplaced is not called on an existing wallet transaction.
    assert(mi != mapWallet.end());

    CWalletTx& wtx = (*mi).second;

    // Ensure for now that we're not overwriting data
    assert(wtx.mapValue.count("replaced_by_txid") == 0);

    wtx.mapValue["replaced_by_txid"] = newHash.ToString();

    // Refresh mempool status without waiting for transactionRemovedFromMempool or transactionAddedToMempool
    RefreshMempoolStatus(wtx, chain());

    WalletBatch batch(GetDatabase());

    bool success = true;
    if (!batch.WriteTx(wtx)) {
        WalletLogPrintf("%s: Updating batch tx %s failed\n", __func__, wtx.GetHash().ToString());
        success = false;
    }

    NotifyTransactionChanged(originalHash, CT_UPDATED);

    return success;
}

void CWallet::SetSpentKeyState(WalletBatch& batch, const uint256& hash, unsigned int n, bool used, std::set<CTxDestination>& tx_destinations)
{
    AssertLockHeld(cs_wallet);
    const CWalletTx* srctx = GetWalletTx(hash);
    if (!srctx) return;

    CTxDestination dst;
    if (ExtractDestination(srctx->tx->vout[n].scriptPubKey, dst)) {
        if (IsMine(dst)) {
            if (used != IsAddressPreviouslySpent(dst)) {
                if (used) {
                    tx_destinations.insert(dst);
                }
                SetAddressPreviouslySpent(batch, dst, used);
            }
        }
    }
}

bool CWallet::IsSpentKey(const CScript& scriptPubKey) const
{
    AssertLockHeld(cs_wallet);
    CTxDestination dest;
    if (!ExtractDestination(scriptPubKey, dest)) {
        return false;
    }
    if (IsAddressPreviouslySpent(dest)) {
        return true;
    }
    if (IsLegacy()) {
        LegacyScriptPubKeyMan* spk_man = GetLegacyScriptPubKeyMan();
        assert(spk_man != nullptr);
        for (const auto& keyid : GetAffectedKeys(scriptPubKey, *spk_man)) {
            WitnessV0KeyHash wpkh_dest(keyid);
            if (IsAddressPreviouslySpent(wpkh_dest)) {
                return true;
            }
            ScriptHash sh_wpkh_dest(GetScriptForDestination(wpkh_dest));
            if (IsAddressPreviouslySpent(sh_wpkh_dest)) {
                return true;
            }
            PKHash pkh_dest(keyid);
            if (IsAddressPreviouslySpent(pkh_dest)) {
                return true;
            }
        }
    }
    return false;
}

CWalletTx* CWallet::AddToWallet(CTransactionRef tx, const TxState& state, const UpdateWalletTxFn& update_wtx, bool fFlushOnClose, bool rescanning_old_block)
{
    LOCK(cs_wallet);

    WalletBatch batch(GetDatabase(), fFlushOnClose);

    uint256 hash = tx->GetHash();

    if (IsWalletFlagSet(WALLET_FLAG_AVOID_REUSE)) {
        // Mark used destinations
        std::set<CTxDestination> tx_destinations;

        for (const CTxIn& txin : tx->vin) {
            const COutPoint& op = txin.prevout;
            SetSpentKeyState(batch, op.hash, op.n, true, tx_destinations);
        }

        MarkDestinationsDirty(tx_destinations);
    }

    // Inserts only if not already there, returns tx inserted or tx found
    auto ret = mapWallet.emplace(std::piecewise_construct, std::forward_as_tuple(hash), std::forward_as_tuple(tx, state));
    CWalletTx& wtx = (*ret.first).second;
    bool fInsertedNew = ret.second;
    bool fUpdated = update_wtx && update_wtx(wtx, fInsertedNew);
    if (fInsertedNew) {
        wtx.nTimeReceived = GetTime();
        wtx.nOrderPos = IncOrderPosNext(&batch);
        wtx.m_it_wtxOrdered = wtxOrdered.insert(std::make_pair(wtx.nOrderPos, &wtx));
        wtx.nTimeSmart = ComputeTimeSmart(wtx, rescanning_old_block);
        AddToSpends(wtx, &batch);
        // SYSCOIN
        auto mnList = deterministicMNManager->GetListAtChainTip();
        for(unsigned int i = 0; i < wtx.tx->vout.size(); ++i) {
            if (IsMine(wtx.tx->vout[i]) && !IsSpent(COutPoint(hash, i))) {
                if (deterministicMNManager && (deterministicMNManager->IsProTxWithCollateral(wtx.tx, i) || mnList.HasMNByCollateral(COutPoint(hash, i)))) {
                    LockCoin(COutPoint(hash, i));
                }
            }
        }
    }

    if (!fInsertedNew)
    {
        if (state.index() != wtx.m_state.index()) {
            wtx.m_state = state;
            fUpdated = true;
        } else {
            assert(TxStateSerializedIndex(wtx.m_state) == TxStateSerializedIndex(state));
            assert(TxStateSerializedBlockHash(wtx.m_state) == TxStateSerializedBlockHash(state));
        }
        // If we have a witness-stripped version of this transaction, and we
        // see a new version with a witness, then we must be upgrading a pre-segwit
        // wallet.  Store the new version of the transaction with the witness,
        // as the stripped-version must be invalid.
        // TODO: Store all versions of the transaction, instead of just one.
        if (tx->HasWitness() && !wtx.tx->HasWitness()) {
            wtx.SetTx(tx);
            fUpdated = true;
        }
    }

    // Mark inactive coinbase transactions and their descendants as abandoned
    if (wtx.IsCoinBase() && wtx.isInactive()) {
        std::vector<CWalletTx*> txs{&wtx};

        TxStateInactive inactive_state = TxStateInactive{/*abandoned=*/true};

        while (!txs.empty()) {
            CWalletTx* desc_tx = txs.back();
            txs.pop_back();
            desc_tx->m_state = inactive_state;
            // Break caches since we have changed the state
            desc_tx->MarkDirty();
            batch.WriteTx(*desc_tx);
            MarkInputsDirty(desc_tx->tx);
            for (unsigned int i = 0; i < desc_tx->tx->vout.size(); ++i) {
                COutPoint outpoint(desc_tx->GetHash(), i);
                std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range = mapTxSpends.equal_range(outpoint);
                for (TxSpends::const_iterator it = range.first; it != range.second; ++it) {
                    const auto wit = mapWallet.find(it->second);
                    if (wit != mapWallet.end()) {
                        txs.push_back(&wit->second);
                    }
                }
            }
        }
    }

    //// debug print
    WalletLogPrintf("AddToWallet %s  %s%s %s\n", hash.ToString(), (fInsertedNew ? "new" : ""), (fUpdated ? "update" : ""), TxStateString(state));

    // Write to disk
    if (fInsertedNew || fUpdated)
        if (!batch.WriteTx(wtx))
            return nullptr;

    // Break debit/credit balance caches:
    wtx.MarkDirty();

    // Notify UI of new or updated transaction
    NotifyTransactionChanged(hash, fInsertedNew ? CT_NEW : CT_UPDATED);

#if HAVE_SYSTEM
    // notify an external script when a wallet transaction comes in or is updated
    std::string strCmd = m_notify_tx_changed_script;

    if (!strCmd.empty())
    {
        ReplaceAll(strCmd, "%s", hash.GetHex());
        if (auto* conf = wtx.state<TxStateConfirmed>())
        {
            ReplaceAll(strCmd, "%b", conf->confirmed_block_hash.GetHex());
            ReplaceAll(strCmd, "%h", ToString(conf->confirmed_block_height));
        } else {
            ReplaceAll(strCmd, "%b", "unconfirmed");
            ReplaceAll(strCmd, "%h", "-1");
        }
#ifndef WIN32
        // Substituting the wallet name isn't currently supported on windows
        // because windows shell escaping has not been implemented yet:
        // https://github.com/syscoin/syscoin/pull/13339#issuecomment-537384875
        // A few ways it could be implemented in the future are described in:
        // https://github.com/syscoin/syscoin/pull/13339#issuecomment-461288094
        ReplaceAll(strCmd, "%w", ShellEscape(GetName()));
#endif
        std::thread t(runCommand, strCmd);
        t.detach(); // thread runs free
    }
#endif

    return &wtx;
}

bool CWallet::LoadToWallet(const uint256& hash, const UpdateWalletTxFn& fill_wtx)
{
    const auto& ins = mapWallet.emplace(std::piecewise_construct, std::forward_as_tuple(hash), std::forward_as_tuple(nullptr, TxStateInactive{}));
    CWalletTx& wtx = ins.first->second;
    if (!fill_wtx(wtx, ins.second)) {
        return false;
    }
    // If wallet doesn't have a chain (e.g when using syscoin-wallet tool),
    // don't bother to update txn.
    if (HaveChain()) {
        bool active;
        auto lookup_block = [&](const uint256& hash, int& height, TxState& state) {
            // If tx block (or conflicting block) was reorged out of chain
            // while the wallet was shutdown, change tx status to UNCONFIRMED
            // and reset block height, hash, and index. ABANDONED tx don't have
            // associated blocks and don't need to be updated. The case where a
            // transaction was reorged out while online and then reconfirmed
            // while offline is covered by the rescan logic.
            if (!chain().findBlock(hash, FoundBlock().inActiveChain(active).height(height)) || !active) {
                state = TxStateInactive{};
            }
        };
        if (auto* conf = wtx.state<TxStateConfirmed>()) {
            lookup_block(conf->confirmed_block_hash, conf->confirmed_block_height, wtx.m_state);
        } else if (auto* conf = wtx.state<TxStateConflicted>()) {
            lookup_block(conf->conflicting_block_hash, conf->conflicting_block_height, wtx.m_state);
        }
    }
    if (/* insertion took place */ ins.second) {
        wtx.m_it_wtxOrdered = wtxOrdered.insert(std::make_pair(wtx.nOrderPos, &wtx));
    }
    AddToSpends(wtx);
    for (const CTxIn& txin : wtx.tx->vin) {
        auto it = mapWallet.find(txin.prevout.hash);
        if (it != mapWallet.end()) {
            CWalletTx& prevtx = it->second;
            if (auto* prev = prevtx.state<TxStateConflicted>()) {
                MarkConflicted(prev->conflicting_block_hash, prev->conflicting_block_height, wtx.GetHash());
            }
        }
    }
    return true;
}

bool CWallet::AddToWalletIfInvolvingMe(const CTransactionRef& ptx, const SyncTxState& state, bool fUpdate, bool rescanning_old_block)
{
    const CTransaction& tx = *ptx;
    {
        AssertLockHeld(cs_wallet);

        // SYSCOIN: Advance restored payment branches before testing transaction ownership.
        if (!m_payment_paths.empty()) {
            std::string error;
            if (!MarkPQPaymentKeysUsed(tx, error)) throw std::runtime_error(error);
        }

        if (auto* conf = std::get_if<TxStateConfirmed>(&state)) {
            // SYSCOIN: observe owner handoffs even when another wallet paid the fees.
            std::string error;
            if (!DiscoverConfirmedOwner(tx, error)) throw std::runtime_error(error);
            for (const CTxIn& txin : tx.vin) {
                std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range = mapTxSpends.equal_range(txin.prevout);
                while (range.first != range.second) {
                    if (range.first->second != tx.GetHash()) {
                        WalletLogPrintf("Transaction %s (in block %s) conflicts with wallet transaction %s (both spend %s:%i)\n", tx.GetHash().ToString(), conf->confirmed_block_hash.ToString(), range.first->second.ToString(), range.first->first.hash.ToString(), range.first->first.n);
                        MarkConflicted(conf->confirmed_block_hash, conf->confirmed_block_height, range.first->second);
                    }
                    range.first++;
                }
            }
        }

        bool fExisted = mapWallet.count(tx.GetHash()) != 0;
        if (fExisted && !fUpdate) return false;
        if (fExisted || IsMine(tx) || IsFromMe(tx))
        {
            // SYSCOIN: Include recovered external P2MR receipts in the address book.
            if (!m_payment_paths.empty() && !RecordPQPaymentReceipts(tx)) {
                throw std::runtime_error("Failed to record recovered P2MR receiving address");
            }
            /* Check if any keys in the wallet keypool that were supposed to be unused
             * have appeared in a new transaction. If so, remove those keys from the keypool.
             * This can happen when restoring an old wallet backup that does not contain
             * the mostly recently created transactions from newer versions of the wallet.
             */

            // loop though all outputs
            for (const CTxOut& txout: tx.vout) {
                for (const auto& spk_man : GetScriptPubKeyMans(txout.scriptPubKey)) {
                    for (auto &dest : spk_man->MarkUnusedAddresses(txout.scriptPubKey)) {
                        // If internal flag is not defined try to infer it from the ScriptPubKeyMan
                        if (!dest.internal.has_value()) {
                            dest.internal = IsInternalScriptPubKeyMan(spk_man);
                        }

                        // skip if can't determine whether it's a receiving address or not
                        if (!dest.internal.has_value()) continue;

                        // If this is a receiving address and it's not in the address book yet
                        // (e.g. it wasn't generated on this node or we're restoring from backup)
                        // add it to the address book for proper transaction accounting
                        if (!*dest.internal && !FindAddressBookEntry(dest.dest, /* allow_change= */ false)) {
                            SetAddressBook(dest.dest, "", AddressPurpose::RECEIVE);
                        }
                    }
                }
            }

            // Block disconnection override an abandoned tx as unconfirmed
            // which means user may have to call abandontransaction again
            TxState tx_state = std::visit([](auto&& s) -> TxState { return s; }, state);
            CWalletTx* wtx = AddToWallet(MakeTransactionRef(tx), tx_state, /*update_wtx=*/nullptr, /*fFlushOnClose=*/false, rescanning_old_block);
            if (!wtx) {
                // Can only be nullptr if there was a db write error (missing db, read-only db or a db engine internal writing error).
                // As we only store arriving transaction in this process, and we don't want an inconsistent state, let's throw an error.
                throw std::runtime_error("DB error adding transaction to wallet, write failed");
            }
            return true;
        }
    }
    return false;
}

bool CWallet::TransactionCanBeAbandoned(const uint256& hashTx) const
{
    LOCK(cs_wallet);
    const CWalletTx* wtx = GetWalletTx(hashTx);
    return wtx && !wtx->isAbandoned() && GetTxDepthInMainChain(*wtx) == 0 && !wtx->InMempool();
}

void CWallet::MarkInputsDirty(const CTransactionRef& tx)
{
    for (const CTxIn& txin : tx->vin) {
        auto it = mapWallet.find(txin.prevout.hash);
        if (it != mapWallet.end()) {
            it->second.MarkDirty();
        }
    }
}

bool CWallet::AbandonTransaction(const uint256& hashTx)
{
    LOCK(cs_wallet);

    // Can't mark abandoned if confirmed or in mempool
    auto it = mapWallet.find(hashTx);
    assert(it != mapWallet.end());
    const CWalletTx& origtx = it->second;
    if (GetTxDepthInMainChain(origtx) != 0 || origtx.InMempool()) {
        return false;
    }

    auto try_updating_state = [](CWalletTx& wtx) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
        // If the orig tx was not in block/mempool, none of its spends can be.
        assert(!wtx.isConfirmed());
        assert(!wtx.InMempool());
        // If already conflicted or abandoned, no need to set abandoned
        if (!wtx.isConflicted() && !wtx.isAbandoned()) {
            wtx.m_state = TxStateInactive{/*abandoned=*/true};
            return TxUpdate::NOTIFY_CHANGED;
        }
        return TxUpdate::UNCHANGED;
    };

    // Iterate over all its outputs, and mark transactions in the wallet that spend them abandoned too.
    // States are not permanent, so these transactions can become unabandoned if they are re-added to the
    // mempool, or confirmed in a block, or conflicted.
    // Note: If the reorged coinbase is re-added to the main chain, the descendants that have not had their
    // states change will remain abandoned and will require manual broadcast if the user wants them.

    RecursiveUpdateTxState(hashTx, try_updating_state);

    return true;
}

void CWallet::MarkConflicted(const uint256& hashBlock, int conflicting_height, const uint256& hashTx)
{
    LOCK(cs_wallet);

    // If number of conflict confirms cannot be determined, this means
    // that the block is still unknown or not yet part of the main chain,
    // for example when loading the wallet during a reindex. Do nothing in that
    // case.
    if (m_last_block_processed_height < 0 || conflicting_height < 0) {
        return;
    }
    int conflictconfirms = (m_last_block_processed_height - conflicting_height + 1) * -1;
    if (conflictconfirms >= 0)
        return;

    auto try_updating_state = [&](CWalletTx& wtx) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
        if (conflictconfirms < GetTxDepthInMainChain(wtx)) {
            // Block is 'more conflicted' than current confirm; update.
            // Mark transaction as conflicted with this block.
            wtx.m_state = TxStateConflicted{hashBlock, conflicting_height};
            return TxUpdate::CHANGED;
        }
        return TxUpdate::UNCHANGED;
    };

    // Iterate over all its outputs, and mark transactions in the wallet that spend them conflicted too.
    RecursiveUpdateTxState(hashTx, try_updating_state);

}

void CWallet::RecursiveUpdateTxState(const uint256& tx_hash, const TryUpdatingStateFn& try_updating_state) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
    // Do not flush the wallet here for performance reasons
    WalletBatch batch(GetDatabase(), false);

    std::set<uint256> todo;
    std::set<uint256> done;

    todo.insert(tx_hash);

    while (!todo.empty()) {
        uint256 now = *todo.begin();
        todo.erase(now);
        done.insert(now);
        auto it = mapWallet.find(now);
        assert(it != mapWallet.end());
        CWalletTx& wtx = it->second;

        TxUpdate update_state = try_updating_state(wtx);
        if (update_state != TxUpdate::UNCHANGED) {
            wtx.MarkDirty();
            batch.WriteTx(wtx);
            // Iterate over all its outputs, and update those tx states as well (if applicable)
            for (unsigned int i = 0; i < wtx.tx->vout.size(); ++i) {
                std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range = mapTxSpends.equal_range(COutPoint(now, i));
                for (TxSpends::const_iterator iter = range.first; iter != range.second; ++iter) {
                    if (!done.count(iter->second)) {
                        todo.insert(iter->second);
                    }
                }
            }

            if (update_state == TxUpdate::NOTIFY_CHANGED) {
                NotifyTransactionChanged(wtx.GetHash(), CT_UPDATED);
            }

            // If a transaction changes its tx state, that usually changes the balance
            // available of the outputs it spends. So force those to be recomputed
            MarkInputsDirty(wtx.tx);
        }
    }
}

void CWallet::SyncTransaction(const CTransactionRef& ptx, const SyncTxState& state, bool update_tx, bool rescanning_old_block)
{
    if (!AddToWalletIfInvolvingMe(ptx, state, update_tx, rescanning_old_block))
        return; // Not one of ours

    // If a transaction changes 'conflicted' state, that changes the balance
    // available of the outputs it spends. So force those to be
    // recomputed, also:
    MarkInputsDirty(ptx);
}

void CWallet::transactionAddedToMempool(const CTransactionRef& tx) {
    LOCK(cs_wallet);
    SyncTransaction(tx, TxStateInMempool{});

    auto it = mapWallet.find(tx->GetHash());
    if (it != mapWallet.end()) {
        RefreshMempoolStatus(it->second, chain());
    }
}

void CWallet::transactionRemovedFromMempool(const CTransactionRef& tx, MemPoolRemovalReason reason) {
    LOCK(cs_wallet);
    auto it = mapWallet.find(tx->GetHash());
    if (it != mapWallet.end()) {
        RefreshMempoolStatus(it->second, chain());
    }
    // Handle transactions that were removed from the mempool because they
    // conflict with transactions in a newly connected block.
    if (reason == MemPoolRemovalReason::CONFLICT) {
        // Trigger external -walletnotify notifications for these transactions.
        // Set Status::UNCONFIRMED instead of Status::CONFLICTED for a few reasons:
        //
        // 1. The transactionRemovedFromMempool callback does not currently
        //    provide the conflicting block's hash and height, and for backwards
        //    compatibility reasons it may not be not safe to store conflicted
        //    wallet transactions with a null block hash. See
        //    https://github.com/syscoin/syscoin/pull/18600#discussion_r420195993.
        // 2. For most of these transactions, the wallet's internal conflict
        //    detection in the blockConnected handler will subsequently call
        //    MarkConflicted and update them with CONFLICTED status anyway. This
        //    applies to any wallet transaction that has inputs spent in the
        //    block, or that has ancestors in the wallet with inputs spent by
        //    the block.
        // 3. Longstanding behavior since the sync implementation in
        //    https://github.com/syscoin/syscoin/pull/9371 and the prior sync
        //    implementation before that was to mark these transactions
        //    unconfirmed rather than conflicted.
        //
        // Nothing described above should be seen as an unchangeable requirement
        // when improving this code in the future. The wallet's heuristics for
        // distinguishing between conflicted and unconfirmed transactions are
        // imperfect, and could be improved in general, see
        // https://github.com/syscoin-core/syscoin-devwiki/wiki/Wallet-Transaction-Conflict-Tracking
        SyncTransaction(tx, TxStateInactive{});
    }
}

void CWallet::blockConnected(ChainstateRole role, const interfaces::BlockInfo& block)
{
    if (role == ChainstateRole::BACKGROUND) {
        return;
    }
    assert(block.data);
    LOCK(cs_wallet);

    m_last_block_processed_height = block.height;
    m_last_block_processed = block.hash;

    // No need to scan block if it was created before the wallet birthday.
    // Uses chain max time and twice the grace period to adjust time for block time variability.
    if (block.chain_time_max < m_birth_time.load() - (TIMESTAMP_WINDOW * 2)) return;

    // Scan block
    for (size_t index = 0; index < block.data->vtx.size(); index++) {
        SyncTransaction(block.data->vtx[index], TxStateConfirmed{block.hash, block.height, static_cast<int>(index)});
        transactionRemovedFromMempool(block.data->vtx[index], MemPoolRemovalReason::BLOCK);
    }
}

void CWallet::blockDisconnected(const interfaces::BlockInfo& block)
{
    assert(block.data);
    LOCK(cs_wallet);

    // At block disconnection, this will change an abandoned transaction to
    // be unconfirmed, whether or not the transaction is added back to the mempool.
    // User may have to call abandontransaction again. It may be addressed in the
    // future with a stickier abandoned state or even removing abandontransaction call.
    m_last_block_processed_height = block.height - 1;
    m_last_block_processed = *Assert(block.prev_hash);

    int disconnect_height = block.height;

    for (const CTransactionRef& ptx : Assert(block.data)->vtx) {
        SyncTransaction(ptx, TxStateInactive{});

        for (const CTxIn& tx_in : ptx->vin) {
            // No other wallet transactions conflicted with this transaction
            if (mapTxSpends.count(tx_in.prevout) < 1) continue;

            std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range = mapTxSpends.equal_range(tx_in.prevout);

            // For all of the spends that conflict with this transaction
            for (TxSpends::const_iterator _it = range.first; _it != range.second; ++_it) {
                CWalletTx& wtx = mapWallet.find(_it->second)->second;

                if (!wtx.isConflicted()) continue;

                auto try_updating_state = [&](CWalletTx& tx) {
                    if (!tx.isConflicted()) return TxUpdate::UNCHANGED;
                    if (tx.state<TxStateConflicted>()->conflicting_block_height >= disconnect_height) {
                        tx.m_state = TxStateInactive{};
                        return TxUpdate::CHANGED;
                    }
                    return TxUpdate::UNCHANGED;
                };

                RecursiveUpdateTxState(wtx.tx->GetHash(), try_updating_state);
            }
        }
    }
}

void CWallet::updatedBlockTip()
{
    m_best_block_time = GetTime();
}

void CWallet::BlockUntilSyncedToCurrentChain(bool recover_payments) {
    AssertLockNotHeld(cs_wallet);
    // Skip the queue-draining stuff if we know we're caught up with
    // chain().Tip(), otherwise put a callback in the validation interface queue and wait
    // for the queue to drain enough to execute it (indicating we are caught up
    // at least with the time we entered this function).
    uint256 last_block_hash = WITH_LOCK(cs_wallet, return m_last_block_processed);
    chain().waitForNotificationsIfTipChanged(last_block_hash);
    // SYSCOIN: A live receipt may reveal an address which received an earlier payment.
    if (recover_payments && PQPaymentRescanHeight()) {
        // An authenticated unlock owns recovery until it returns. A balance
        // request may observe the unlocked keys before that scan has started.
        TRY_LOCK(m_unlock_mutex, recovery_lock);
        if (!recovery_lock) throw std::runtime_error("Wallet unlock or P2MR payment recovery is in progress. Retry after it finishes.");
        if (!IsLocked()) {
            std::string error;
            if (RecoverPQPaymentHistory(error) != PQPaymentRecovery::COMPLETE) throw std::runtime_error(error);
        }
    }
}

// Note that this function doesn't distinguish between a 0-valued input,
// and a not-"is mine" (according to the filter) input.
CAmount CWallet::GetDebit(const CTxIn &txin, const isminefilter& filter) const
{
    {
        LOCK(cs_wallet);
        const auto mi = mapWallet.find(txin.prevout.hash);
        if (mi != mapWallet.end())
        {
            const CWalletTx& prev = (*mi).second;
            if (txin.prevout.n < prev.tx->vout.size())
                if (IsMine(prev.tx->vout[txin.prevout.n]) & filter)
                    return prev.tx->vout[txin.prevout.n].nValue;
        }
    }
    return 0;
}

isminetype CWallet::IsMine(const CTxOut& txout) const
{
    AssertLockHeld(cs_wallet);
    return IsMine(txout.scriptPubKey);
}

isminetype CWallet::IsMine(const CTxDestination& dest) const
{
    AssertLockHeld(cs_wallet);
    return IsMine(GetScriptForDestination(dest));
}

isminetype CWallet::IsMine(const CScript& script) const
{
    AssertLockHeld(cs_wallet);
    // SYSCOIN: P2MR authority scripts are owned independently of descriptor keys.
    if (p2mr::IsOutput(script) && m_pq_scripts.contains(script)) return ISMINE_SPENDABLE;
    isminetype result = ISMINE_NO;
    for (const auto& spk_man_pair : m_spk_managers) {
        result = std::max(result, spk_man_pair.second->IsMine(script));
    }
    return result;
}

std::optional<int64_t> CWallet::PQInputWeight(const CScript& script) const
{
    LOCK(cs_wallet);
    const auto key{m_pq_scripts.find(script)};
    if (key == m_pq_scripts.end()) return std::nullopt;
    if (!key->second.bootstrap_owner.IsNull()) return p2mr::BOUND_COLLATERAL_INPUT_WEIGHT;
    if (key->second.role == PQKeyRole::SHRINCS_OWNER)
        return p2mr::AUTHORITY_INPUT_WEIGHT - slhdsa::SIGNATURE_SIZE - slhdsa::PUBLIC_KEY_SIZE + 5777 + shrincs_dev::PublicKey{}.size();
    return key->second.role == PQKeyRole::COLLATERAL ? p2mr::COLLATERAL_INPUT_WEIGHT : p2mr::AUTHORITY_INPUT_WEIGHT;
}

bool CWallet::IsPaymentP2MRScript(const CScript& script) const
{
    AssertLockHeld(cs_wallet);
    const auto key{m_pq_scripts.find(script)};
    return key != m_pq_scripts.end() && key->second.role == PQKeyRole::PAYMENT;
}

bool CWallet::IsOwnerP2MRScript(const CScript& script) const
{
    AssertLockHeld(cs_wallet);
    if (!p2mr::IsOutput(script)) return false;
    const auto key{m_pq_scripts.find(script)};
    return key != m_pq_scripts.end() && (key->second.role == PQKeyRole::OWNER || key->second.role == PQKeyRole::SHRINCS_OWNER);
}

bool CWallet::IsMine(const CTransaction& tx) const
{
    AssertLockHeld(cs_wallet);
    for (const CTxOut& txout : tx.vout)
        if (IsMine(txout))
            return true;
    return false;
}

isminetype CWallet::IsMine(const COutPoint& outpoint) const
{
    AssertLockHeld(cs_wallet);
    auto wtx = GetWalletTx(outpoint.hash);
    if (!wtx) {
        return ISMINE_NO;
    }
    if (outpoint.n >= wtx->tx->vout.size()) {
        return ISMINE_NO;
    }
    return IsMine(wtx->tx->vout[outpoint.n]);
}

bool CWallet::IsFromMe(const CTransaction& tx) const
{
    return (GetDebit(tx, ISMINE_ALL) > 0);
}

CAmount CWallet::GetDebit(const CTransaction& tx, const isminefilter& filter) const
{
    CAmount nDebit = 0;
    for (const CTxIn& txin : tx.vin)
    {
        nDebit += GetDebit(txin, filter);
        if (!MoneyRange(nDebit))
            throw std::runtime_error(std::string(__func__) + ": value out of range");
    }
    return nDebit;
}

bool CWallet::IsHDEnabled() const
{
    // All Active ScriptPubKeyMans must be HD for this to be true
    bool result = false;
    for (const auto& spk_man : GetActiveScriptPubKeyMans()) {
        if (!spk_man->IsHDEnabled()) return false;
        result = true;
    }
    return result;
}

bool CWallet::CanGetAddresses(bool internal) const
{
    LOCK(cs_wallet);
    if (m_spk_managers.empty()) return false;
    for (OutputType t : OUTPUT_TYPES) {
        auto spk_man = GetScriptPubKeyMan(t, internal);
        if (spk_man && spk_man->CanGetAddresses(internal)) {
            return true;
        }
    }
    return false;
}

void CWallet::SetWalletFlag(uint64_t flags)
{
    LOCK(cs_wallet);
    m_wallet_flags |= flags;
    if (!WalletBatch(GetDatabase()).WriteWalletFlags(m_wallet_flags))
        throw std::runtime_error(std::string(__func__) + ": writing wallet flags failed");
}

void CWallet::UnsetWalletFlag(uint64_t flag)
{
    WalletBatch batch(GetDatabase());
    UnsetWalletFlagWithDB(batch, flag);
}

void CWallet::UnsetWalletFlagWithDB(WalletBatch& batch, uint64_t flag)
{
    LOCK(cs_wallet);
    m_wallet_flags &= ~flag;
    if (!batch.WriteWalletFlags(m_wallet_flags))
        throw std::runtime_error(std::string(__func__) + ": writing wallet flags failed");
}

void CWallet::UnsetBlankWalletFlag(WalletBatch& batch)
{
    UnsetWalletFlagWithDB(batch, WALLET_FLAG_BLANK_WALLET);
}

bool CWallet::IsWalletFlagSet(uint64_t flag) const
{
    return (m_wallet_flags & flag);
}

bool CWallet::LoadWalletFlags(uint64_t flags)
{
    LOCK(cs_wallet);
    if (((flags & KNOWN_WALLET_FLAGS) >> 32) ^ (flags >> 32)) {
        // contains unknown non-tolerable wallet flags
        return false;
    }
    m_wallet_flags = flags;

    return true;
}

void CWallet::InitWalletFlags(uint64_t flags)
{
    LOCK(cs_wallet);

    // We should never be writing unknown non-tolerable wallet flags
    assert(((flags & KNOWN_WALLET_FLAGS) >> 32) == (flags >> 32));
    // This should only be used once, when creating a new wallet - so current flags are expected to be blank
    assert(m_wallet_flags == 0);

    if (!WalletBatch(GetDatabase()).WriteWalletFlags(flags)) {
        throw std::runtime_error(std::string(__func__) + ": writing wallet flags failed");
    }

    if (!LoadWalletFlags(flags)) assert(false);
}

bool CWallet::ImportScripts(const std::set<CScript> scripts, int64_t timestamp)
{
    auto spk_man = GetLegacyScriptPubKeyMan();
    if (!spk_man) {
        return false;
    }
    LOCK(spk_man->cs_KeyStore);
    return spk_man->ImportScripts(scripts, timestamp);
}

bool CWallet::ImportPrivKeys(const std::map<CKeyID, CKey>& privkey_map, const int64_t timestamp)
{
    auto spk_man = GetLegacyScriptPubKeyMan();
    if (!spk_man) {
        return false;
    }
    LOCK(spk_man->cs_KeyStore);
    return spk_man->ImportPrivKeys(privkey_map, timestamp);
}

bool CWallet::ImportPubKeys(const std::vector<CKeyID>& ordered_pubkeys, const std::map<CKeyID, CPubKey>& pubkey_map, const std::map<CKeyID, std::pair<CPubKey, KeyOriginInfo>>& key_origins, const bool add_keypool, const bool internal, const int64_t timestamp)
{
    auto spk_man = GetLegacyScriptPubKeyMan();
    if (!spk_man) {
        return false;
    }
    LOCK(spk_man->cs_KeyStore);
    return spk_man->ImportPubKeys(ordered_pubkeys, pubkey_map, key_origins, add_keypool, internal, timestamp);
}

bool CWallet::ImportScriptPubKeys(const std::string& label, const std::set<CScript>& script_pub_keys, const bool have_solving_data, const bool apply_label, const int64_t timestamp)
{
    auto spk_man = GetLegacyScriptPubKeyMan();
    if (!spk_man) {
        return false;
    }
    LOCK(spk_man->cs_KeyStore);
    if (!spk_man->ImportScriptPubKeys(script_pub_keys, have_solving_data, timestamp)) {
        return false;
    }
    if (apply_label) {
        WalletBatch batch(GetDatabase());
        for (const CScript& script : script_pub_keys) {
            CTxDestination dest;
            ExtractDestination(script, dest);
            if (IsValidDestination(dest)) {
                SetAddressBookWithDB(batch, dest, label, AddressPurpose::RECEIVE);
            }
        }
    }
    return true;
}

void CWallet::FirstKeyTimeChanged(const ScriptPubKeyMan* spkm, int64_t new_birth_time)
{
    int64_t birthtime = m_birth_time.load();
    if (new_birth_time < birthtime) {
        m_birth_time = new_birth_time;
    }
}

/**
 * Scan active chain for relevant transactions after importing keys. This should
 * be called whenever new keys are added to the wallet, with the oldest key
 * creation time.
 *
 * @return Earliest timestamp that could be successfully scanned from. Timestamp
 * returned will be higher than startTime if relevant blocks could not be read.
 */
int64_t CWallet::RescanFromTime(int64_t startTime, const WalletRescanReserver& reserver, bool update)
{
    // Find starting block. May be null if nCreateTime is greater than the
    // highest blockchain timestamp, in which case there is nothing that needs
    // to be scanned.
    int start_height = 0;
    uint256 start_block;
    bool start = chain().findFirstBlockWithTimeAndHeight(startTime - TIMESTAMP_WINDOW, 0, FoundBlock().hash(start_block).height(start_height));
    WalletLogPrintf("%s: Rescanning last %i blocks\n", __func__, start ? WITH_LOCK(cs_wallet, return GetLastBlockHeight()) - start_height + 1 : 0);

    if (start) {
        // TODO: this should take into account failure by ScanResult::USER_ABORT
        ScanResult result = ScanForWalletTransactions(start_block, start_height, /*max_height=*/{}, reserver, /*fUpdate=*/update, /*save_progress=*/false);
        if (result.status == ScanResult::FAILURE) {
            int64_t time_max;
            CHECK_NONFATAL(chain().findBlock(result.last_failed_block, FoundBlock().maxTime(time_max)));
            return time_max + TIMESTAMP_WINDOW + 1;
        }
    }
    return startTime;
}

/**
 * Scan the block chain (starting in start_block) for transactions
 * from or to us. If fUpdate is true, found transactions that already
 * exist in the wallet will be updated. If max_height is not set, the
 * mempool will be scanned as well.
 *
 * @param[in] start_block Scan starting block. If block is not on the active
 *                        chain, the scan will return SUCCESS immediately.
 * @param[in] start_height Height of start_block
 * @param[in] max_height  Optional max scanning height. If unset there is
 *                        no maximum and scanning can continue to the tip
 *
 * @return ScanResult returning scan information and indicating success or
 *         failure. Return status will be set to SUCCESS if scan was
 *         successful. FAILURE if a complete rescan was not possible (due to
 *         pruning or corruption). USER_ABORT if the rescan was aborted before
 *         it could complete.
 *
 * @pre Caller needs to make sure start_block (and the optional stop_block) are on
 * the main chain after to the addition of any new keys you want to detect
 * transactions for.
 */
CWallet::ScanResult CWallet::ScanForWalletTransactions(const uint256& start_block, int start_height, std::optional<int> max_height, const WalletRescanReserver& reserver, bool fUpdate, const bool save_progress, bool discover_owner_history)
{
    // SYSCOIN: A later transaction can reveal a payment branch or owner address funded earlier.
    const bool hd_payments{IsWalletFlagSet(WALLET_FLAG_PQ_PAYMENT_HD)};
    if (hd_payments && !IsLocked() && p2mr::IsActive(Params().GetConsensus().nPQPreparationHeight, WITH_LOCK(cs_wallet, return GetLastBlockHeight()) + 1)) {
        std::string error;
        if (!TopUpPQPaymentKeys(error)) throw std::runtime_error(error);
    }
    bool scan_owner_records{discover_owner_history && IsWalletFlagSet(WALLET_FLAG_PQ_OWNER_KEYS | WALLET_FLAG_SHRINCS_OWNER) && !IsLocked()};
    for (;;) {
        const auto script_count{WITH_LOCK(cs_wallet, return m_pq_scripts.size())};
        auto result{ScanWalletRange(start_block, start_height, max_height, reserver, fUpdate, save_progress, scan_owner_records)};
        if (result.status != ScanResult::SUCCESS) return result;
        LOCK(cs_wallet);
        if ((!scan_owner_records && !hd_payments) || m_pq_scripts.size() == script_count) {
            if (!max_height && m_pq_payment_rescan_height && start_height <= *m_pq_payment_rescan_height &&
                !IsLocked() && !NeedsPQPaymentTopUp() && result.last_scanned_height && result.last_scanned_block == GetLastBlockHash()) {
                if (!WalletBatch(GetDatabase()).WritePQPaymentRescanHeight(-1)) throw std::runtime_error("Failed to record completed P2MR payment recovery");
                m_pq_payment_rescan_height.reset();
            }
            return result;
        }
        scan_owner_records = false;
        if (hd_payments) fUpdate = true;
    }
}

CWallet::ScanResult CWallet::ScanWalletRange(const uint256& start_block, int start_height, std::optional<int> max_height, const WalletRescanReserver& reserver, bool fUpdate, bool save_progress, bool scan_owner_records)
{
    constexpr auto INTERVAL_TIME{60s};
    auto current_time{reserver.now()};
    auto start_time{reserver.now()};

    assert(reserver.isReserved());

    uint256 block_hash = start_block;
    ScanResult result;
    // SYSCOIN: basic filters exclude registrar payloads. An unlocked owner
    // master can discover historical scripts even after the active owner changes.

    std::unique_ptr<FastWalletRescanFilter> fast_rescan_filter;
    if (!IsLegacy() && chain().hasBlockFilterIndex(BlockFilterType::BASIC_FILTER)) fast_rescan_filter = std::make_unique<FastWalletRescanFilter>(*this);

    WalletLogPrintf("Rescan started from block %s... (%s)\n", start_block.ToString(),
                    fast_rescan_filter ? "fast variant using block filters" : "slow variant inspecting all blocks");

    fAbortRescan = false;
    ShowProgress(strprintf("%s " + _("Rescanning…").translated, GetDisplayName()), 0); // show rescan progress in GUI as dialog or on splashscreen, if rescan required on startup (e.g. due to corruption)
    uint256 tip_hash = WITH_LOCK(cs_wallet, return GetLastBlockHash());
    uint256 end_hash = tip_hash;
    if (max_height) chain().findAncestorByHeight(tip_hash, *max_height, FoundBlock().hash(end_hash));
    double progress_begin = chain().guessVerificationProgress(block_hash);
    double progress_end = chain().guessVerificationProgress(end_hash);
    double progress_current = progress_begin;
    int block_height = start_height;
    const bool recovering_unlocked_payments{WITH_LOCK(cs_wallet, return m_pq_payment_rescan_height.has_value() && !IsLocked())};
    while (!reserver.isAborted() && !chain().shutdownRequested()) {
        if (recovering_unlocked_payments && IsLocked()) {
            result.status = ScanResult::USER_ABORT;
            break;
        }
        if (progress_end - progress_begin > 0.0) {
            m_scanning_progress = (progress_current - progress_begin) / (progress_end - progress_begin);
        } else { // avoid divide-by-zero for single block scan range (i.e. start and stop hashes are equal)
            m_scanning_progress = 0;
        }
        if (block_height % 100 == 0 && progress_end - progress_begin > 0.0) {
            ShowProgress(strprintf("%s " + _("Rescanning…").translated, GetDisplayName()), std::max(1, std::min(99, (int)(m_scanning_progress * 100))));
        }

        bool next_interval = reserver.now() >= current_time + INTERVAL_TIME;
        if (next_interval) {
            current_time = reserver.now();
            WalletLogPrintf("Still rescanning. At block %d. Progress=%f\n", block_height, progress_current);
        }

        bool fetch_block{true};
        const bool owner_block{scan_owner_records && p2mr::IsActive(Params().GetConsensus().nPQPreparationHeight, block_height)};
        if (owner_block && IsLocked()) {
            result.last_failed_block = block_hash;
            result.status = ScanResult::FAILURE;
            break;
        }
        if (fast_rescan_filter && !owner_block) {
            fast_rescan_filter->UpdateIfNeeded();
            auto matches_block{fast_rescan_filter->MatchesBlock(block_hash)};
            if (matches_block.has_value()) {
                if (*matches_block) {
                    LogPrint(BCLog::SCAN, "Fast rescan: inspect block %d [%s] (filter matched)\n", block_height, block_hash.ToString());
                } else {
                    result.last_scanned_block = block_hash;
                    result.last_scanned_height = block_height;
                    fetch_block = false;
                }
            } else {
                LogPrint(BCLog::SCAN, "Fast rescan: inspect block %d [%s] (WARNING: block filter not found!)\n", block_height, block_hash.ToString());
            }
        }

        // Find next block separately from reading data above, because reading
        // is slow and there might be a reorg while it is read.
        bool block_still_active = false;
        bool next_block = false;
        uint256 next_block_hash;
        chain().findBlock(block_hash, FoundBlock().inActiveChain(block_still_active).nextBlock(FoundBlock().inActiveChain(next_block).hash(next_block_hash)));

        if (fetch_block) {
            // Read block data
            CBlock block;
            chain().findBlock(block_hash, FoundBlock().data(block));

            if (!block.IsNull()) {
                LOCK(cs_wallet);
                if (!block_still_active) {
                    // Abort scan if current block is no longer active, to prevent
                    // marking transactions as coming from the wrong block.
                    result.last_failed_block = block_hash;
                    result.status = ScanResult::FAILURE;
                    break;
                }
                for (size_t posInBlock = 0; posInBlock < block.vtx.size(); ++posInBlock) {
                    SyncTransaction(block.vtx[posInBlock], TxStateConfirmed{block_hash, block_height, static_cast<int>(posInBlock)}, fUpdate, /*rescanning_old_block=*/true);
                }
                // scan succeeded, record block as most recent successfully scanned
                result.last_scanned_block = block_hash;
                result.last_scanned_height = block_height;

                if (save_progress && next_interval) {
                    CBlockLocator loc = m_chain->getActiveChainLocator(block_hash);

                    if (!loc.IsNull()) {
                        WalletLogPrintf("Saving scan progress %d.\n", block_height);
                        WalletBatch batch(GetDatabase());
                        batch.WriteBestBlock(loc);
                    }
                }
            } else {
                // could not scan block, keep scanning but record this block as the most recent failure
                result.last_failed_block = block_hash;
                result.status = ScanResult::FAILURE;
            }
        }
        if (max_height && block_height >= *max_height) {
            break;
        }
        {
            if (!next_block) {
                // break successfully when rescan has reached the tip, or
                // previous block is no longer on the chain due to a reorg
                break;
            }

            // increment block and verification progress
            block_hash = next_block_hash;
            ++block_height;
            progress_current = chain().guessVerificationProgress(block_hash);

            // handle updated tip hash
            const uint256 prev_tip_hash = tip_hash;
            tip_hash = WITH_LOCK(cs_wallet, return GetLastBlockHash());
            if (!max_height && prev_tip_hash != tip_hash) {
                // in case the tip has changed, update progress max
                progress_end = chain().guessVerificationProgress(tip_hash);
            }
        }
    }
    if (!max_height) {
        WalletLogPrintf("Scanning current mempool transactions.\n");
        WITH_LOCK(cs_wallet, chain().requestMempoolTransactions(*this));
    }
    ShowProgress(strprintf("%s " + _("Rescanning…").translated, GetDisplayName()), 100); // hide progress dialog in GUI
    if (block_height && reserver.isAborted()) {
        WalletLogPrintf("Rescan aborted at block %d. Progress=%f\n", block_height, progress_current);
        result.status = ScanResult::USER_ABORT;
    } else if (block_height && chain().shutdownRequested()) {
        WalletLogPrintf("Rescan interrupted by shutdown request at block %d. Progress=%f\n", block_height, progress_current);
        result.status = ScanResult::USER_ABORT;
    } else {
        WalletLogPrintf("Rescan completed in %15dms\n", Ticks<std::chrono::milliseconds>(reserver.now() - start_time));
    }
    return result;
}

bool CWallet::SubmitTxMemoryPoolAndRelay(CWalletTx& wtx, std::string& err_string, bool relay) const
{
    AssertLockHeld(cs_wallet);

    // Can't relay if wallet is not broadcasting
    if (!GetBroadcastTransactions()) return false;
    // Don't relay abandoned transactions
    if (wtx.isAbandoned()) return false;
    // Don't try to submit coinbase transactions. These would fail anyway but would
    // cause log spam.
    if (wtx.IsCoinBase()) return false;
    // Don't try to submit conflicted or confirmed transactions.
    if (GetTxDepthInMainChain(wtx) != 0) return false;

    // Submit transaction to mempool for relay
    WalletLogPrintf("Submitting wtx %s to mempool for relay\n", wtx.GetHash().ToString());
    // We must set TxStateInMempool here. Even though it will also be set later by the
    // entered-mempool callback, if we did not there would be a race where a
    // user could call sendmoney in a loop and hit spurious out of funds errors
    // because we think that this newly generated transaction's change is
    // unavailable as we're not yet aware that it is in the mempool.
    //
    // If broadcast fails for any reason, trying to set wtx.m_state here would be incorrect.
    // If transaction was previously in the mempool, it should be updated when
    // TransactionRemovedFromMempool fires.
    bool ret = chain().broadcastTransaction(wtx.tx, m_default_max_tx_fee, relay, err_string);
    if (ret) wtx.m_state = TxStateInMempool{};
    return ret;
}

std::set<uint256> CWallet::GetTxConflicts(const CWalletTx& wtx) const
{
    AssertLockHeld(cs_wallet);

    const uint256 myHash{wtx.GetHash()};
    std::set<uint256> result{GetConflicts(myHash)};
    result.erase(myHash);
    return result;
}

bool CWallet::ShouldResend() const
{
    // Don't attempt to resubmit if the wallet is configured to not broadcast
    if (!fBroadcastTransactions) return false;

    // During reindex, importing and IBD, old wallet transactions become
    // unconfirmed. Don't resend them as that would spam other nodes.
    // We only allow forcing mempool submission when not relaying to avoid this spam.
    if (!chain().isReadyToBroadcast()) return false;

    // Do this infrequently and randomly to avoid giving away
    // that these are our transactions.
    if (NodeClock::now() < m_next_resend) return false;

    return true;
}

NodeClock::time_point CWallet::GetDefaultNextResend() { return FastRandomContext{}.rand_uniform_delay(NodeClock::now() + 12h, 24h); }

// Resubmit transactions from the wallet to the mempool, optionally asking the
// mempool to relay them. On startup, we will do this for all unconfirmed
// transactions but will not ask the mempool to relay them. We do this on startup
// to ensure that our own mempool is aware of our transactions. There
// is a privacy side effect here as not broadcasting on startup also means that we won't
// inform the world of our wallet's state, particularly if the wallet (or node) is not
// yet synced.
//
// Otherwise this function is called periodically in order to relay our unconfirmed txs.
// We do this on a random timer to slightly obfuscate which transactions
// come from our wallet.
//
// TODO: Ideally, we'd only resend transactions that we think should have been
// mined in the most recent block. Any transaction that wasn't in the top
// blockweight of transactions in the mempool shouldn't have been mined,
// and so is probably just sitting in the mempool waiting to be confirmed.
// Rebroadcasting does nothing to speed up confirmation and only damages
// privacy.
//
// The `force` option results in all unconfirmed transactions being submitted to
// the mempool. This does not necessarily result in those transactions being relayed,
// that depends on the `relay` option. Periodic rebroadcast uses the pattern
// relay=true force=false, while loading into the mempool
// (on start, or after import) uses relay=false force=true.
void CWallet::ResubmitWalletTransactions(bool relay, bool force)
{
    // Don't attempt to resubmit if the wallet is configured to not broadcast,
    // even if forcing.
    if (!fBroadcastTransactions) return;

    int submitted_tx_count = 0;

    { // cs_wallet scope
        LOCK(cs_wallet);

        // First filter for the transactions we want to rebroadcast.
        // We use a set with WalletTxOrderComparator so that rebroadcasting occurs in insertion order
        std::set<CWalletTx*, WalletTxOrderComparator> to_submit;
        for (auto& [txid, wtx] : mapWallet) {
            // Only rebroadcast unconfirmed txs
            if (!wtx.isUnconfirmed()) continue;

            // Attempt to rebroadcast all txes more than 5 minutes older than
            // the last block, or all txs if forcing.
            if (!force && wtx.nTimeReceived > m_best_block_time - 5 * 60) continue;
            to_submit.insert(&wtx);
        }
        // Now try submitting the transactions to the memory pool and (optionally) relay them.
        for (auto wtx : to_submit) {
            std::string unused_err_string;
            if (SubmitTxMemoryPoolAndRelay(*wtx, unused_err_string, relay)) ++submitted_tx_count;
        }
    } // cs_wallet

    if (submitted_tx_count > 0) {
        WalletLogPrintf("%s: resubmit %u unconfirmed transactions\n", __func__, submitted_tx_count);
    }
}

/** @} */ // end of mapWallet

void MaybeResendWalletTxs(WalletContext& context)
{
    for (const std::shared_ptr<CWallet>& pwallet : GetWallets(context)) {
        if (!pwallet->ShouldResend()) continue;
        pwallet->ResubmitWalletTransactions(/*relay=*/true, /*force=*/false);
        pwallet->SetNextResend();
    }
}


/** @defgroup Actions
 *
 * @{
 */

bool CWallet::SignTransaction(CMutableTransaction& tx) const
{
    AssertLockHeld(cs_wallet);

    // Build coins map
    std::map<COutPoint, Coin> coins;
    for (auto& input : tx.vin) {
        const auto mi = mapWallet.find(input.prevout.hash);
        if(mi == mapWallet.end() || input.prevout.n >= mi->second.tx->vout.size()) {
            return false;
        }
        const CWalletTx& wtx = mi->second;
        int prev_height = wtx.state<TxStateConfirmed>() ? wtx.state<TxStateConfirmed>()->confirmed_block_height : 0;
        coins[input.prevout] = Coin(wtx.tx->vout[input.prevout.n], prev_height, wtx.IsCoinBase());
    }
    std::map<int, bilingual_str> input_errors;
    return SignTransaction(tx, coins, SIGHASH_DEFAULT, input_errors);
}

bool CWallet::SignP2MRInput(const CMutableTransaction& tx, uint32_t index, const PrecomputedTransactionData& txdata,
                            const PQScriptKey& key, CScriptWitness& witness, std::string& error) const
{
    AssertLockHeld(cs_wallet);
    const auto& genesis{Params().GetConsensus().hashGenesisBlock};
    // SYSCOIN: a PAYMENT witness opens its public key. Verify the declared funded policy before exposing it.
    if (key.role == PQKeyRole::PAYMENT && tx.nVersion == CProRegTx::SPECIALTX_TYPE) {
        CProRegTx registration;
        if (!GetTxPayload(tx, registration)) {
            error = "Cannot decode the registration before signing the P2MR payment input";
            return false;
        }
        const auto& collateral{registration.collateralOutpoint};
        if ((registration.IsFundedP2MRCollateral() && !collateral.hash.IsNull()) ||
            (registration.nVersion == CProRegTx::PQ_VERSION && collateral.hash.IsNull() &&
             (collateral.n >= tx.vout.size() || !registration.MatchesFundedCollateralPolicy(genesis, tx.vout[collateral.n].scriptPubKey)))) {
            error = "Cannot verify the funded collateral policy before signing the P2MR payment input";
            return false;
        }
        if ((registration.IsOwnerBoundExternalCollateral() || registration.IsFundedP2MRCollateral()) &&
            p2mr::KeyCommitment(genesis, key.public_key) == registration.collateralKeyCommitment) {
            error = "Signing this P2MR payment input would expose the collateral key";
            return false;
        }
    }
    CKeyingMaterial bytes;
    if (!ReadPQKey(key.role, key.public_key, bytes, error)) return false;
    const auto& path{key.derivation};
    if (key.role == PQKeyRole::SHRINCS_OWNER) {
        PreparedOwnerKey signer;
        signer.master_public_key = key.public_key;
        signer.current_derivation = path;
        uint256 digest;
        CScriptWitness result;
        if (!(ExtraPaymentVerificationFlags() & SCRIPT_VERIFY_SHRINCS_OWNER) ||
            !DeriveShrincsOwner(bytes, path.nonce.IsNull() ? nullptr : &path.pro_tx_hash, path.version, path.nonce, signer.shrincs_opening) ||
            !p2mr::PrepareShrincsOwnerSpend(genesis, signer.shrincs_opening, tx, index, txdata, result, digest) ||
            !MarkOwnerSpendOpening(txdata.m_spent_outputs[index].scriptPubKey, error) ||
            !SignShrincsOwner(signer, digest, true, result.stack.front(), error)) {
            if (error.empty()) error = "Cannot authorize SHRINCS owner input";
            return false;
        }
        witness = std::move(result);
        return true;
    }
    const auto secret{key.role == PQKeyRole::OWNER
        ? DeriveOwnerSigningKey(bytes, path.nonce.IsNull() ? nullptr : &path.pro_tx_hash, path.version, path.nonce)
        : slhdsa::ImportSecretKey(bytes)};
    CScriptWitness signed_witness;
    if (!secret || !p2mr::SignSpend(genesis, *secret, tx, index, txdata,
                                    signed_witness, ScriptRole(key.role), key.bootstrap_owner)) {
        error = "Could not sign the P2MR input";
        return false;
    }
    if (key.role == PQKeyRole::OWNER && !MarkOwnerSpendOpening(txdata.m_spent_outputs[index].scriptPubKey, error)) return false;
    witness = std::move(signed_witness);
    return true;
}

unsigned CWallet::ExtraPaymentVerificationFlags() const
{
    LOCK(cs_wallet);
    return p2mr::ExtraPaymentVerificationFlags(Params().GetConsensus(), m_last_block_processed_height);
}

bool CWallet::SignTransaction(CMutableTransaction& tx, const std::map<COutPoint, Coin>& coins, int sighash, std::map<int, bilingual_str>& input_errors) const
{
    // SYSCOIN: fill typed P2MR SLH witnesses before ordinary wallet signing and validation.
    {
        LOCK(cs_wallet);
        std::vector<CTxOut> spent_outputs;
        std::vector<std::pair<uint32_t, PQScriptKey>> pq_inputs;
        for (uint32_t i = 0; !m_pq_scripts.empty() && i < tx.vin.size(); ++i) {
            const auto it{coins.find(tx.vin[i].prevout)};
            if (it == coins.end() || it->second.IsSpent() || it->second.out.nValue == MAX_MONEY) break;
            spent_outputs.push_back(it->second.out);
            const auto key{m_pq_scripts.find(it->second.out.scriptPubKey)};
            if (key != m_pq_scripts.end() && tx.vin[i].scriptWitness.IsNull()) pq_inputs.emplace_back(i, key->second);
        }
        if (!pq_inputs.empty() && spent_outputs.size() == tx.vin.size() && sighash == SIGHASH_DEFAULT) {
            PrecomputedTransactionData txdata;
            txdata.Init(tx, std::move(spent_outputs), true);
            for (const auto& [i, key] : pq_inputs) {
                std::string error;
                if (!SignP2MRInput(tx, i, txdata, key, tx.vin[i].scriptWitness, error)) {
                    input_errors[i] = Untranslated(error);
                    return false;
                }
            }
        }
    }
    // Try to sign with all ScriptPubKeyMans
    const auto managers{GetAllScriptPubKeyMans()};
    const unsigned extra_flags{ExtraPaymentVerificationFlags()};
    if (managers.empty()) {
        // SYSCOIN: a blank descriptor wallet can own restored P2MR keys exclusively.
        return ::SignTransaction(tx, &DUMMY_SIGNING_PROVIDER, coins, sighash, input_errors, extra_flags);
    }
    for (ScriptPubKeyMan* spk_man : managers) {
        // spk_man->SignTransaction will return true if the transaction is complete,
        // so we can exit early and return true if that happens
        if (spk_man->SignTransaction(tx, coins, sighash, input_errors, extra_flags)) {
            return true;
        }
    }

    // At this point, one input was not fully signed otherwise we would have exited already
    return false;
}

TransactionError CWallet::FillPSBT(PartiallySignedTransaction& psbtx, bool& complete, int sighash_type, bool sign, bool bip32derivs, size_t * n_signed, bool finalize) const
{
    if (n_signed) {
        *n_signed = 0;
    }
    LOCK(cs_wallet);
    // Get all of the previous transactions
    for (unsigned int i = 0; i < psbtx.tx->vin.size(); ++i) {
        const CTxIn& txin = psbtx.tx->vin[i];
        PSBTInput& input = psbtx.inputs.at(i);

        if (PSBTInputSigned(input)) {
            continue;
        }

        // If we have no utxo, grab it from the wallet.
        if (!input.non_witness_utxo) {
            const uint256& txhash = txin.prevout.hash;
            const auto it = mapWallet.find(txhash);
            if (it != mapWallet.end()) {
                const CWalletTx& wtx = it->second;
                // We only need the non_witness_utxo, which is a superset of the witness_utxo.
                //   The signing code will switch to the smaller witness_utxo if this is ok.
                input.non_witness_utxo = wtx.tx;
            }
        }
    }

    const PrecomputedTransactionData txdata = PrecomputePSBTData(psbtx);

    // SYSCOIN: validate the prevout claims before producing any new P2MR opening.
    // Signing discloses a hidden owner key. For that role require the matching full
    // funding transaction from the wallet or the caller's offline signing package.
    std::vector<unsigned int> pq_inputs;
    for (unsigned int i = 0; i < psbtx.inputs.size(); ++i) {
        auto& input{psbtx.inputs[i]};
        if (m_pq_scripts.empty() && !input.HasP2MRPartialWitness()) continue;
        CTxOut utxo;
        const bool found{psbtx.GetInputUTXO(utxo, i)};
        const bool owned{found && m_pq_scripts.contains(utxo.scriptPubKey)};
        if (input.HasP2MRPartialWitness() && found && p2mr::IsOutput(utxo.scriptPubKey)) {
            if (!SignPSBTInput(DUMMY_SIGNING_PROVIDER, psbtx, i, &txdata, sighash_type, nullptr, finalize, ExtraPaymentVerificationFlags())) return TransactionError::INVALID_PSBT;
            continue;
        }
        if (!owned && (input.witness_utxo.IsNull() || !m_pq_scripts.contains(input.witness_utxo.scriptPubKey))) continue;
        if (!found || (!input.witness_utxo.IsNull() && input.witness_utxo != utxo)) return TransactionError::INVALID_PSBT;
        if (PSBTInputSigned(input)) {
            if (!PSBTInputSignedAndVerified(psbtx, i, &txdata, ExtraPaymentVerificationFlags())) return TransactionError::INVALID_PSBT;
            continue;
        }
        if (!sign) {
            if (n_signed) ++*n_signed;
            continue;
        }
        if (sighash_type != SIGHASH_DEFAULT || input.sighash_type.value_or(SIGHASH_DEFAULT) != SIGHASH_DEFAULT) {
            return TransactionError::SIGHASH_MISMATCH;
        }
        if (!txdata.m_spent_outputs_ready ||
            (IsOwnerP2MRScript(utxo.scriptPubKey) && !input.non_witness_utxo)) {
            return TransactionError::MISSING_INPUTS;
        }
        pq_inputs.push_back(i);
    }
    if (!pq_inputs.empty()) {
        for (unsigned int i = 0; i < psbtx.inputs.size(); ++i) {
            const auto& claimed{psbtx.inputs[i].witness_utxo};
            if (!claimed.IsNull() && claimed != txdata.m_spent_outputs[i]) return TransactionError::INVALID_PSBT;
        }
        for (const auto i : pq_inputs) {
            auto& input{psbtx.inputs[i]};
            const auto& coin{txdata.m_spent_outputs[i]};
            CScriptWitness witness;
            std::string error;
            if (!SignP2MRInput(*psbtx.tx, i, txdata, m_pq_scripts.at(coin.scriptPubKey), witness, error)) {
                WalletLogPrintf("P2MR PSBT signing failed: %s\n", error);
                return TransactionError::INVALID_PSBT;
            }
            input.witness_utxo = coin;
            if (finalize) input.final_script_witness = std::move(witness);
            else input.SetP2MRPartialWitness(witness);
            if (n_signed) ++*n_signed;
        }
    }

    // Fill in information from ScriptPubKeyMans
    for (ScriptPubKeyMan* spk_man : GetAllScriptPubKeyMans()) {
        int n_signed_this_spkm = 0;
        TransactionError res = spk_man->FillPSBT(psbtx, txdata, sighash_type, sign, bip32derivs, &n_signed_this_spkm, finalize);
        if (res != TransactionError::OK) {
            return res;
        }

        if (n_signed) {
            (*n_signed) += n_signed_this_spkm;
        }
    }

    // An external signer can replace the PSBT. Authenticate both prevout
    // representations before dropping the full transaction from its response.
    for (unsigned i = 0; i < psbtx.inputs.size(); ++i) {
        const auto& input{psbtx.inputs[i]};
        if (input.non_witness_utxo && !input.witness_utxo.IsNull()) {
            CTxOut previous;
            if (!psbtx.GetInputUTXO(previous, i) || previous.nValue != input.witness_utxo.nValue ||
                previous.scriptPubKey != input.witness_utxo.scriptPubKey) return TransactionError::INVALID_PSBT;
        }
    }
    RemoveUnnecessaryTransactions(psbtx, sighash_type);

    std::optional<PrecomputedTransactionData> final_txdata;
    complete = true;
    const unsigned extra_flags{ExtraPaymentVerificationFlags()};
    for (unsigned i = 0; i < psbtx.inputs.size(); ++i) {
        if (!PSBTInputSigned(psbtx.inputs[i])) {
            complete = false;
            break;
        }
        CTxOut coin;
        if (psbtx.GetInputUTXO(coin, i) && p2mr::IsOutput(coin.scriptPubKey)) {
            if (!final_txdata) final_txdata.emplace(PrecomputePSBTData(psbtx));
            if (!PSBTInputSignedAndVerified(psbtx, i, &*final_txdata, extra_flags)) {
                complete = false;
                break;
            }
        }
    }

    return TransactionError::OK;
}

SigningResult CWallet::SignMessage(const std::string& message, const PKHash& pkhash, std::string& str_sig) const
{
    SignatureData sigdata;
    CScript script_pub_key = GetScriptForDestination(pkhash);
    for (const auto& spk_man_pair : m_spk_managers) {
        if (spk_man_pair.second->CanProvide(script_pub_key, sigdata)) {
            LOCK(cs_wallet);  // DescriptorScriptPubKeyMan calls IsLocked which can lock cs_wallet in a deadlocking order
            return spk_man_pair.second->SignMessage(message, pkhash, str_sig);
        }
    }
    return SigningResult::PRIVATE_KEY_NOT_AVAILABLE;
}
// SYSCOIN
SigningResult CWallet::SignMessage(const std::string& message, const CTxDestination& dest, std::string& str_sig) const
{
    SignatureData sigdata;
    CScript script_pub_key = GetScriptForDestination(dest);
    for (const auto& spk_man_pair : m_spk_managers) {
        if (spk_man_pair.second->CanProvide(script_pub_key, sigdata)) {
            LOCK(cs_wallet);  // DescriptorScriptPubKeyMan calls IsLocked which can lock cs_wallet in a deadlocking order
            return spk_man_pair.second->SignMessage(message, dest, str_sig);
        }
    }
    return SigningResult::PRIVATE_KEY_NOT_AVAILABLE;
}

OutputType CWallet::TransactionChangeType(const std::optional<OutputType>& change_type, const std::vector<CRecipient>& vecSend) const
{
    // If -changetype is specified, always use that change type.
    if (change_type) {
        return *change_type;
    }

    // Legacy and PQ payment defaults use their own fresh change keys.
    if (m_default_address_type == OutputType::LEGACY || m_default_address_type == OutputType::P2MR) {
        return m_default_address_type;
    }

    bool any_tr{false};
    bool any_wpkh{false};
    bool any_sh{false};
    bool any_pkh{false};

    for (const auto& recipient : vecSend) {
        if (std::get_if<WitnessV1Taproot>(&recipient.dest)) {
            any_tr = true;
        } else if (std::get_if<WitnessV0KeyHash>(&recipient.dest)) {
            any_wpkh = true;
        } else if (std::get_if<ScriptHash>(&recipient.dest)) {
            any_sh = true;
        } else if (std::get_if<PKHash>(&recipient.dest)) {
            any_pkh = true;
        }
    }

    const bool has_bech32m_spkman(GetScriptPubKeyMan(OutputType::BECH32M, /*internal=*/true));
    if (has_bech32m_spkman && any_tr) {
        // Currently tr is the only type supported by the BECH32M spkman
        return OutputType::BECH32M;
    }
    const bool has_bech32_spkman(GetScriptPubKeyMan(OutputType::BECH32, /*internal=*/true));
    if (has_bech32_spkman && any_wpkh) {
        // Currently wpkh is the only type supported by the BECH32 spkman
        return OutputType::BECH32;
    }
    const bool has_p2sh_segwit_spkman(GetScriptPubKeyMan(OutputType::P2SH_SEGWIT, /*internal=*/true));
    if (has_p2sh_segwit_spkman && any_sh) {
        // Currently sh_wpkh is the only type supported by the P2SH_SEGWIT spkman
        // As of 2021 about 80% of all SH are wrapping WPKH, so use that
        return OutputType::P2SH_SEGWIT;
    }
    const bool has_legacy_spkman(GetScriptPubKeyMan(OutputType::LEGACY, /*internal=*/true));
    if (has_legacy_spkman && any_pkh) {
        // Currently pkh is the only type supported by the LEGACY spkman
        return OutputType::LEGACY;
    }

    if (has_bech32m_spkman) {
        return OutputType::BECH32M;
    }
    if (has_bech32_spkman) {
        return OutputType::BECH32;
    }
    // else use m_default_address_type for change
    return m_default_address_type;
}

void CWallet::CommitTransaction(CTransactionRef tx, mapValue_t mapValue, std::vector<std::pair<std::string, std::string>> orderForm, int change_pos)
{
    LOCK(cs_wallet);
    WalletLogPrintf("CommitTransaction:\n%s", tx->ToString()); // NOLINT(syscoin-unterminated-logprintf)
    // SYSCOIN: classify PAYMENT change under the wallet lock before the metadata callback.
    const bool has_p2mr_change = change_pos >= 0 && static_cast<size_t>(change_pos) < tx->vout.size() &&
                                 IsPaymentP2MRScript(tx->vout[change_pos].scriptPubKey);

    // Add tx to wallet, because if it has change it's also ours,
    // otherwise just for transaction history.
    CWalletTx* wtx = AddToWallet(tx, TxStateInactive{}, [&](CWalletTx& wtx, bool new_tx) {
        CHECK_NONFATAL(wtx.mapValue.empty());
        CHECK_NONFATAL(wtx.vOrderForm.empty());
        wtx.mapValue = std::move(mapValue);
        wtx.vOrderForm = std::move(orderForm);
        if (has_p2mr_change) {
            wtx.m_p2mr_change_index = change_pos;
        }
        wtx.fTimeReceivedIsTxTime = true;
        wtx.fFromMe = true;
        return true;
    });

    // wtx can only be null if the db write failed.
    if (!wtx) {
        throw std::runtime_error(std::string(__func__) + ": Wallet db error, transaction commit failed");
    }

    // Notify that old coins are spent
    for (const CTxIn& txin : tx->vin) {
        CWalletTx &coin = mapWallet.at(txin.prevout.hash);
        coin.MarkDirty();
        NotifyTransactionChanged(coin.GetHash(), CT_UPDATED);
    }

    if (!fBroadcastTransactions) {
        // Don't submit tx to the mempool
        return;
    }

    std::string err_string;
    if (!SubmitTxMemoryPoolAndRelay(*wtx, err_string, true)) {
        WalletLogPrintf("CommitTransaction(): Transaction cannot be broadcast immediately, %s\n", err_string);
        // TODO: if we expect the failure to be long term or permanent, instead delete wtx from the wallet and return failure.
    }
}

DBErrors CWallet::LoadWallet()
{
    LOCK(cs_wallet);

    DBErrors nLoadWalletRet = WalletBatch(GetDatabase()).LoadWallet(this);
    if (nLoadWalletRet == DBErrors::NEED_REWRITE)
    {
        if (GetDatabase().Rewrite("\x04pool"))
        {
            for (const auto& spk_man_pair : m_spk_managers) {
                spk_man_pair.second->RewriteDB();
            }
        }
    }

    if (m_spk_managers.empty()) {
        assert(m_external_spk_managers.empty());
        assert(m_internal_spk_managers.empty());
    }

    return nLoadWalletRet;
}
// SYSCOIN
// Goes through all wallet transactions and checks if they are masternode collaterals, in which case these are locked
// This avoids accidental spending of collaterals. They can still be unlocked manually if a spend is really intended.
void CWallet::AutoLockMasternodeCollaterals()
{
    auto mnList = deterministicMNManager->GetListAtChainTip();

    LOCK(cs_wallet);
    for (const auto& pair : mapWallet) {
        if(!pair.second.tx) {
            continue;
        }
        for (unsigned int i = 0; i < pair.second.tx->vout.size(); ++i) {
            if (IsMine(pair.second.tx->vout[i]) && !IsSpent(COutPoint(pair.first, i))) {
                if (deterministicMNManager && (deterministicMNManager->IsProTxWithCollateral(pair.second.tx, i) || mnList.HasMNByCollateral(COutPoint(pair.first, i)))) {
                    LockCoin(COutPoint(pair.first, i));
                }
            }
        }
    }
}
DBErrors CWallet::ZapSelectTx(std::vector<uint256>& vHashIn, std::vector<uint256>& vHashOut)
{
    AssertLockHeld(cs_wallet);
    DBErrors nZapSelectTxRet = WalletBatch(GetDatabase()).ZapSelectTx(vHashIn, vHashOut);
    for (const uint256& hash : vHashOut) {
        const auto& it = mapWallet.find(hash);
        wtxOrdered.erase(it->second.m_it_wtxOrdered);
        for (const auto& txin : it->second.tx->vin)
            mapTxSpends.erase(txin.prevout);
        mapWallet.erase(it);
        NotifyTransactionChanged(hash, CT_DELETED);
    }

    if (nZapSelectTxRet == DBErrors::NEED_REWRITE)
    {
        if (GetDatabase().Rewrite("\x04pool"))
        {
            for (const auto& spk_man_pair : m_spk_managers) {
                spk_man_pair.second->RewriteDB();
            }
        }
    }

    if (nZapSelectTxRet != DBErrors::LOAD_OK)
        return nZapSelectTxRet;

    MarkDirty();

    return DBErrors::LOAD_OK;
}

bool CWallet::SetAddressBookWithDB(WalletBatch& batch, const CTxDestination& address, const std::string& strName, const std::optional<AddressPurpose>& new_purpose)
{
    bool fUpdated = false;
    bool is_mine;
    std::optional<AddressPurpose> purpose;
    {
        LOCK(cs_wallet);
        std::map<CTxDestination, CAddressBookData>::iterator mi = m_address_book.find(address);
        fUpdated = (mi != m_address_book.end() && !mi->second.IsChange());
        m_address_book[address].SetLabel(strName);
        is_mine = IsMine(address) != ISMINE_NO;
        if (new_purpose) { /* update purpose only if requested */
            purpose = m_address_book[address].purpose = new_purpose;
        } else {
            purpose = m_address_book[address].purpose;
        }
    }
    // In very old wallets, address purpose may not be recorded so we derive it from IsMine
    NotifyAddressBookChanged(address, strName, is_mine,
                             purpose.value_or(is_mine ? AddressPurpose::RECEIVE : AddressPurpose::SEND),
                             (fUpdated ? CT_UPDATED : CT_NEW));
    if (new_purpose && !batch.WritePurpose(EncodeDestination(address), PurposeToString(*new_purpose)))
        return false;
    return batch.WriteName(EncodeDestination(address), strName);
}

bool CWallet::SetAddressBook(const CTxDestination& address, const std::string& strName, const std::optional<AddressPurpose>& purpose)
{
    WalletBatch batch(GetDatabase());
    return SetAddressBookWithDB(batch, address, strName, purpose);
}

bool CWallet::DelAddressBook(const CTxDestination& address)
{
    WalletBatch batch(GetDatabase());
    {
        LOCK(cs_wallet);
        // If we want to delete receiving addresses, we should avoid calling EraseAddressData because it will delete the previously_spent value. Could instead just erase the label so it becomes a change address, and keep the data.
        // NOTE: This isn't a problem for sending addresses because they don't have any data that needs to be kept.
        // When adding new address data, it should be considered here whether to retain or delete it.
        if (IsMine(address)) {
            WalletLogPrintf("%s called with IsMine address, NOT SUPPORTED. Please report this bug! %s\n", __func__, PACKAGE_BUGREPORT);
            return false;
        }
        // Delete data rows associated with this address
        batch.EraseAddressData(address);
        m_address_book.erase(address);
    }

    NotifyAddressBookChanged(address, "", /*is_mine=*/false, AddressPurpose::SEND, CT_DELETED);

    batch.ErasePurpose(EncodeDestination(address));
    return batch.EraseName(EncodeDestination(address));
}

size_t CWallet::KeypoolCountExternalKeys() const
{
    AssertLockHeld(cs_wallet);

    auto legacy_spk_man = GetLegacyScriptPubKeyMan();
    if (legacy_spk_man) {
        return legacy_spk_man->KeypoolCountExternalKeys();
    }

    unsigned int count = 0;
    for (auto spk_man : m_external_spk_managers) {
        count += spk_man.second->GetKeyPoolSize();
    }

    return count;
}

unsigned int CWallet::GetKeyPoolSize() const
{
    AssertLockHeld(cs_wallet);

    unsigned int count = 0;
    for (auto spk_man : GetActiveScriptPubKeyMans()) {
        count += spk_man->GetKeyPoolSize();
    }
    return count;
}

bool CWallet::TopUpKeyPool(unsigned int kpSize)
{
    LOCK(cs_wallet);
    bool res = true;
    for (auto spk_man : GetActiveScriptPubKeyMans()) {
        res &= spk_man->TopUp(kpSize);
    }
    return res;
}

util::Result<CTxDestination> CWallet::GetNewDestination(const OutputType type, const std::string label)
{
    LOCK(cs_wallet);
    if (type == OutputType::P2MR) {
        auto op_dest{GeneratePaymentDestination(/*internal=*/false)};
        if (op_dest) SetAddressBook(*op_dest, label, AddressPurpose::RECEIVE);
        return op_dest;
    }
    auto spk_man = GetScriptPubKeyMan(type, /*internal=*/false);
    if (!spk_man) {
        return util::Error{strprintf(_("Error: No %s addresses available."), FormatOutputType(type))};
    }

    auto op_dest = spk_man->GetNewDestination(type);
    if (op_dest) {
        SetAddressBook(*op_dest, label, AddressPurpose::RECEIVE);
    }

    return op_dest;
}

util::Result<CTxDestination> CWallet::GetNewChangeDestination(const OutputType type)
{
    LOCK(cs_wallet);

    ReserveDestination reservedest(this, type);
    auto op_dest = reservedest.GetReservedDestination(true);
    if (op_dest) reservedest.KeepDestination();

    return op_dest;
}

std::optional<int64_t> CWallet::GetOldestKeyPoolTime() const
{
    LOCK(cs_wallet);
    if (m_spk_managers.empty()) {
        return std::nullopt;
    }

    std::optional<int64_t> oldest_key{std::numeric_limits<int64_t>::max()};
    for (const auto& spk_man_pair : m_spk_managers) {
        oldest_key = std::min(oldest_key, spk_man_pair.second->GetOldestKeyPoolTime());
    }
    return oldest_key;
}

void CWallet::MarkDestinationsDirty(const std::set<CTxDestination>& destinations) {
    for (auto& entry : mapWallet) {
        CWalletTx& wtx = entry.second;
        if (wtx.m_is_cache_empty) continue;
        for (unsigned int i = 0; i < wtx.tx->vout.size(); i++) {
            CTxDestination dst;
            if (ExtractDestination(wtx.tx->vout[i].scriptPubKey, dst) && destinations.count(dst)) {
                wtx.MarkDirty();
                break;
            }
        }
    }
}

void CWallet::ForEachAddrBookEntry(const ListAddrBookFunc& func) const
{
    AssertLockHeld(cs_wallet);
    for (const std::pair<const CTxDestination, CAddressBookData>& item : m_address_book) {
        const auto& entry = item.second;
        func(item.first, entry.GetLabel(), entry.IsChange(), entry.purpose);
    }
}

std::vector<CTxDestination> CWallet::ListAddrBookAddresses(const std::optional<AddrBookFilter>& _filter) const
{
    AssertLockHeld(cs_wallet);
    std::vector<CTxDestination> result;
    AddrBookFilter filter = _filter ? *_filter : AddrBookFilter();
    ForEachAddrBookEntry([&result, &filter](const CTxDestination& dest, const std::string& label, bool is_change, const std::optional<AddressPurpose>& purpose) {
        // Filter by change
        if (filter.ignore_change && is_change) return;
        // Filter by label
        if (filter.m_op_label && *filter.m_op_label != label) return;
        // All good
        result.emplace_back(dest);
    });
    return result;
}

std::set<std::string> CWallet::ListAddrBookLabels(const std::optional<AddressPurpose> purpose) const
{
    AssertLockHeld(cs_wallet);
    std::set<std::string> label_set;
    ForEachAddrBookEntry([&](const CTxDestination& _dest, const std::string& _label,
                             bool _is_change, const std::optional<AddressPurpose>& _purpose) {
        if (_is_change) return;
        if (!purpose || purpose == _purpose) {
            label_set.insert(_label);
        }
    });
    return label_set;
}

util::Result<CTxDestination> ReserveDestination::GetReservedDestination(bool internal)
{
    if (type == OutputType::P2MR) {
        if (IsValidDestination(address)) return address;
        LOCK(pwallet->cs_wallet);
        auto op_dest{pwallet->GeneratePaymentDestination(internal)};
        if (!op_dest) return op_dest;
        address = *op_dest;
        fInternal = internal;
        // Generated SLH keys are persisted immediately. Abandoned reservations remain unused.
        return address;
    }
    m_spk_man = pwallet->GetScriptPubKeyMan(type, internal);
    if (!m_spk_man) {
        return util::Error{strprintf(_("Error: No %s addresses available."), FormatOutputType(type))};
    }

    if (nIndex == -1) {
        CKeyPool keypool;
        auto op_address = m_spk_man->GetReservedDestination(type, internal, nIndex, keypool);
        if (!op_address) return op_address;
        address = *op_address;
        fInternal = keypool.fInternal;
    }
    return address;
}

void ReserveDestination::KeepDestination()
{
    if (nIndex != -1) {
        m_spk_man->KeepDestination(nIndex, type);
    }
    nIndex = -1;
    address = CNoDestination();
}

void ReserveDestination::ReturnDestination()
{
    if (nIndex != -1) {
        m_spk_man->ReturnDestination(nIndex, fInternal, address);
    }
    nIndex = -1;
    address = CNoDestination();
}

bool CWallet::DisplayAddress(const CTxDestination& dest)
{
    CScript scriptPubKey = GetScriptForDestination(dest);
    for (const auto& spk_man : GetScriptPubKeyMans(scriptPubKey)) {
        auto signer_spk_man = dynamic_cast<ExternalSignerScriptPubKeyMan *>(spk_man);
        if (signer_spk_man == nullptr) {
            continue;
        }
        ExternalSigner signer = ExternalSignerScriptPubKeyMan::GetExternalSigner();
        return signer_spk_man->DisplayAddress(scriptPubKey, signer);
    }
    return false;
}

bool CWallet::LockCoin(const COutPoint& output, WalletBatch* batch)
{
    AssertLockHeld(cs_wallet);
    setLockedCoins.insert(output);
    if (batch) {
        return batch->WriteLockedUTXO(output);
    }
    return true;
}

bool CWallet::UnlockCoin(const COutPoint& output, WalletBatch* batch)
{
    AssertLockHeld(cs_wallet);
    bool was_locked = setLockedCoins.erase(output);
    if (batch && was_locked) {
        return batch->EraseLockedUTXO(output);
    }
    return true;
}

bool CWallet::UnlockAllCoins()
{
    AssertLockHeld(cs_wallet);
    bool success = true;
    WalletBatch batch(GetDatabase());
    for (auto it = setLockedCoins.begin(); it != setLockedCoins.end(); ++it) {
        success &= batch.EraseLockedUTXO(*it);
    }
    setLockedCoins.clear();
    return success;
}

bool CWallet::IsLockedCoin(const COutPoint& output) const
{
    AssertLockHeld(cs_wallet);
    return setLockedCoins.count(output) > 0;
}

void CWallet::ListLockedCoins(std::vector<COutPoint>& vOutpts) const
{
    AssertLockHeld(cs_wallet);
    for (std::set<COutPoint>::iterator it = setLockedCoins.begin();
         it != setLockedCoins.end(); it++) {
        COutPoint outpt = (*it);
        vOutpts.push_back(outpt);
    }
}
// SYSCOIN
void CWallet::ListProTxCoins(std::vector<COutPoint>& vOutpts) const
{
    auto mnList = deterministicMNManager->GetListAtChainTip();

    AssertLockHeld(cs_wallet);

    for (const auto& pair : mapWallet) {
        for (unsigned int i = 0; i < pair.second.tx->vout.size(); ++i) {
            if (IsMine(pair.second.tx->vout[i]) && !IsSpent(COutPoint(pair.first, i))) {
                if (deterministicMNManager && (deterministicMNManager->IsProTxWithCollateral(pair.second.tx, i) || mnList.HasMNByCollateral(COutPoint(pair.first, i)))) {
                    vOutpts.emplace_back(COutPoint(pair.first, i));
                }
            }
        }
    }
}
/** @} */ // end of Actions

void CWallet::GetKeyBirthTimes(std::map<CKeyID, int64_t>& mapKeyBirth) const {
    AssertLockHeld(cs_wallet);
    mapKeyBirth.clear();

    // map in which we'll infer heights of other keys
    std::map<CKeyID, const TxStateConfirmed*> mapKeyFirstBlock;
    TxStateConfirmed max_confirm{uint256{}, /*height=*/-1, /*index=*/-1};
    max_confirm.confirmed_block_height = GetLastBlockHeight() > 144 ? GetLastBlockHeight() - 144 : 0; // the tip can be reorganized; use a 144-block safety margin
    CHECK_NONFATAL(chain().findAncestorByHeight(GetLastBlockHash(), max_confirm.confirmed_block_height, FoundBlock().hash(max_confirm.confirmed_block_hash)));

    {
        LegacyScriptPubKeyMan* spk_man = GetLegacyScriptPubKeyMan();
        assert(spk_man != nullptr);
        LOCK(spk_man->cs_KeyStore);

        // get birth times for keys with metadata
        for (const auto& entry : spk_man->mapKeyMetadata) {
            if (entry.second.nCreateTime) {
                mapKeyBirth[entry.first] = entry.second.nCreateTime;
            }
        }

        // Prepare to infer birth heights for keys without metadata
        for (const CKeyID &keyid : spk_man->GetKeys()) {
            if (mapKeyBirth.count(keyid) == 0)
                mapKeyFirstBlock[keyid] = &max_confirm;
        }

        // if there are no such keys, we're done
        if (mapKeyFirstBlock.empty())
            return;

        // find first block that affects those keys, if there are any left
        for (const auto& entry : mapWallet) {
            // iterate over all wallet transactions...
            const CWalletTx &wtx = entry.second;
            if (auto* conf = wtx.state<TxStateConfirmed>()) {
                // ... which are already in a block
                for (const CTxOut &txout : wtx.tx->vout) {
                    // iterate over all their outputs
                    for (const auto &keyid : GetAffectedKeys(txout.scriptPubKey, *spk_man)) {
                        // ... and all their affected keys
                        auto rit = mapKeyFirstBlock.find(keyid);
                        if (rit != mapKeyFirstBlock.end() && conf->confirmed_block_height < rit->second->confirmed_block_height) {
                            rit->second = conf;
                        }
                    }
                }
            }
        }
    }

    // Extract block timestamps for those keys
    for (const auto& entry : mapKeyFirstBlock) {
        int64_t block_time;
        CHECK_NONFATAL(chain().findBlock(entry.second->confirmed_block_hash, FoundBlock().time(block_time)));
        mapKeyBirth[entry.first] = block_time - TIMESTAMP_WINDOW; // block times can be 2h off
    }
}

/**
 * Compute smart timestamp for a transaction being added to the wallet.
 *
 * Logic:
 * - If sending a transaction, assign its timestamp to the current time.
 * - If receiving a transaction outside a block, assign its timestamp to the
 *   current time.
 * - If receiving a transaction during a rescanning process, assign all its
 *   (not already known) transactions' timestamps to the block time.
 * - If receiving a block with a future timestamp, assign all its (not already
 *   known) transactions' timestamps to the current time.
 * - If receiving a block with a past timestamp, before the most recent known
 *   transaction (that we care about), assign all its (not already known)
 *   transactions' timestamps to the same timestamp as that most-recent-known
 *   transaction.
 * - If receiving a block with a past timestamp, but after the most recent known
 *   transaction, assign all its (not already known) transactions' timestamps to
 *   the block time.
 *
 * For more information see CWalletTx::nTimeSmart,
 * https://syscointalk.org/?topic=54527, or
 * https://github.com/syscoin/syscoin/pull/1393.
 */
unsigned int CWallet::ComputeTimeSmart(const CWalletTx& wtx, bool rescanning_old_block) const
{
    std::optional<uint256> block_hash;
    if (auto* conf = wtx.state<TxStateConfirmed>()) {
        block_hash = conf->confirmed_block_hash;
    } else if (auto* conf = wtx.state<TxStateConflicted>()) {
        block_hash = conf->conflicting_block_hash;
    }

    unsigned int nTimeSmart = wtx.nTimeReceived;
    if (block_hash) {
        int64_t blocktime;
        int64_t block_max_time;
        if (chain().findBlock(*block_hash, FoundBlock().time(blocktime).maxTime(block_max_time))) {
            if (rescanning_old_block) {
                nTimeSmart = block_max_time;
            } else {
                int64_t latestNow = wtx.nTimeReceived;
                int64_t latestEntry = 0;

                // Tolerate times up to the last timestamp in the wallet not more than 5 minutes into the future
                int64_t latestTolerated = latestNow + 300;
                const TxItems& txOrdered = wtxOrdered;
                for (auto it = txOrdered.rbegin(); it != txOrdered.rend(); ++it) {
                    CWalletTx* const pwtx = it->second;
                    if (pwtx == &wtx) {
                        continue;
                    }
                    int64_t nSmartTime;
                    nSmartTime = pwtx->nTimeSmart;
                    if (!nSmartTime) {
                        nSmartTime = pwtx->nTimeReceived;
                    }
                    if (nSmartTime <= latestTolerated) {
                        latestEntry = nSmartTime;
                        if (nSmartTime > latestNow) {
                            latestNow = nSmartTime;
                        }
                        break;
                    }
                }

                nTimeSmart = std::max(latestEntry, std::min(blocktime, latestNow));
            }
        } else {
            WalletLogPrintf("%s: found %s in block %s not in index\n", __func__, wtx.GetHash().ToString(), block_hash->ToString());
        }
    }
    return nTimeSmart;
}

bool CWallet::SetAddressPreviouslySpent(WalletBatch& batch, const CTxDestination& dest, bool used)
{
    if (std::get_if<CNoDestination>(&dest))
        return false;

    if (!used) {
        if (auto* data{common::FindKey(m_address_book, dest)}) data->previously_spent = false;
        return batch.WriteAddressPreviouslySpent(dest, false);
    }

    LoadAddressPreviouslySpent(dest);
    return batch.WriteAddressPreviouslySpent(dest, true);
}

void CWallet::LoadAddressPreviouslySpent(const CTxDestination& dest)
{
    m_address_book[dest].previously_spent = true;
}

void CWallet::LoadAddressReceiveRequest(const CTxDestination& dest, const std::string& id, const std::string& request)
{
    m_address_book[dest].receive_requests[id] = request;
}

bool CWallet::IsAddressPreviouslySpent(const CTxDestination& dest) const
{
    if (auto* data{common::FindKey(m_address_book, dest)}) return data->previously_spent;
    return false;
}

std::vector<std::string> CWallet::GetAddressReceiveRequests() const
{
    std::vector<std::string> values;
    for (const auto& [dest, entry] : m_address_book) {
        for (const auto& [id, request] : entry.receive_requests) {
            values.emplace_back(request);
        }
    }
    return values;
}

bool CWallet::SetAddressReceiveRequest(WalletBatch& batch, const CTxDestination& dest, const std::string& id, const std::string& value)
{
    if (!batch.WriteAddressReceiveRequest(dest, id, value)) return false;
    m_address_book[dest].receive_requests[id] = value;
    return true;
}

bool CWallet::EraseAddressReceiveRequest(WalletBatch& batch, const CTxDestination& dest, const std::string& id)
{
    if (!batch.EraseAddressReceiveRequest(dest, id)) return false;
    m_address_book[dest].receive_requests.erase(id);
    return true;
}

std::unique_ptr<WalletDatabase> MakeWalletDatabase(const std::string& name, const DatabaseOptions& options, DatabaseStatus& status, bilingual_str& error_string)
{
    // Do some checking on wallet path. It should be either a:
    //
    // 1. Path where a directory can be created.
    // 2. Path to an existing directory.
    // 3. Path to a symlink to a directory.
    // 4. For backwards compatibility, the name of a data file in -walletdir.
    const fs::path wallet_path = fsbridge::AbsPathJoin(GetWalletDir(), fs::PathFromString(name));
    fs::file_type path_type = fs::symlink_status(wallet_path).type();
    if (!(path_type == fs::file_type::not_found || path_type == fs::file_type::directory ||
          (path_type == fs::file_type::symlink && fs::is_directory(wallet_path)) ||
          (path_type == fs::file_type::regular && fs::PathFromString(name).filename() == fs::PathFromString(name)))) {
        error_string = Untranslated(strprintf(
              "Invalid -wallet path '%s'. -wallet path should point to a directory where wallet.dat and "
              "database/log.?????????? files can be stored, a location where such a directory could be created, "
              "or (for backwards compatibility) the name of an existing data file in -walletdir (%s)",
              name, fs::quoted(fs::PathToString(GetWalletDir()))));
        status = DatabaseStatus::FAILED_BAD_PATH;
        return nullptr;
    }
    return MakeDatabase(wallet_path, options, status, error_string);
}

std::shared_ptr<CWallet> CWallet::Create(WalletContext& context, const std::string& name, std::unique_ptr<WalletDatabase> database, uint64_t wallet_creation_flags, bilingual_str& error, std::vector<bilingual_str>& warnings)
{
    interfaces::Chain* chain = context.chain;
    ArgsManager& args = *Assert(context.args);
    const std::string& walletFile = database->Filename();

    const auto start{SteadyClock::now()};
    // TODO: Can't use std::make_shared because we need a custom deleter but
    // should be possible to use std::allocate_shared.
    std::shared_ptr<CWallet> walletInstance(new CWallet(chain, name, std::move(database)), ReleaseWallet);
    walletInstance->m_keypool_size = std::max(args.GetIntArg("-keypool", DEFAULT_KEYPOOL_SIZE), int64_t{1});
    walletInstance->m_notify_tx_changed_script = args.GetArg("-walletnotify", "");

    // Load wallet
    bool rescan_required = false;
    DBErrors nLoadWalletRet = walletInstance->LoadWallet();
    if (nLoadWalletRet != DBErrors::LOAD_OK) {
        if (nLoadWalletRet == DBErrors::CORRUPT) {
            error = strprintf(_("Error loading %s: Wallet corrupted"), walletFile);
            return nullptr;
        }
        else if (nLoadWalletRet == DBErrors::NONCRITICAL_ERROR)
        {
            warnings.push_back(strprintf(_("Error reading %s! All keys read correctly, but transaction data"
                                           " or address metadata may be missing or incorrect."),
                walletFile));
        }
        else if (nLoadWalletRet == DBErrors::TOO_NEW) {
            error = strprintf(_("Error loading %s: Wallet requires newer version of %s"), walletFile, PACKAGE_NAME);
            return nullptr;
        }
        else if (nLoadWalletRet == DBErrors::EXTERNAL_SIGNER_SUPPORT_REQUIRED) {
            error = strprintf(_("Error loading %s: External signer wallet being loaded without external signer support compiled"), walletFile);
            return nullptr;
        }
        else if (nLoadWalletRet == DBErrors::NEED_REWRITE)
        {
            error = strprintf(_("Wallet needed to be rewritten: restart %s to complete"), PACKAGE_NAME);
            return nullptr;
        } else if (nLoadWalletRet == DBErrors::NEED_RESCAN) {
            warnings.push_back(strprintf(_("Error reading %s! Transaction data may be missing or incorrect."
                                           " Rescanning wallet."), walletFile));
            rescan_required = true;
        } else if (nLoadWalletRet == DBErrors::UNKNOWN_DESCRIPTOR) {
            error = strprintf(_("Unrecognized descriptor found. Loading wallet %s\n\n"
                                "The wallet might had been created on a newer version.\n"
                                "Please try running the latest software version.\n"), walletFile);
            return nullptr;
        } else if (nLoadWalletRet == DBErrors::UNEXPECTED_LEGACY_ENTRY) {
            error = strprintf(_("Unexpected legacy entry in descriptor wallet found. Loading wallet %s\n\n"
                                "The wallet might have been tampered with or created with malicious intent.\n"), walletFile);
            return nullptr;
        } else {
            error = strprintf(_("Error loading %s"), walletFile);
            return nullptr;
        }
    }

    // This wallet is in its first run if there are no ScriptPubKeyMans and it isn't blank or no privkeys
    const bool fFirstRun = walletInstance->m_spk_managers.empty() &&
                     !walletInstance->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS) &&
                     !walletInstance->IsWalletFlagSet(WALLET_FLAG_BLANK_WALLET);
    if (fFirstRun)
    {
        // ensure this wallet.dat can only be opened by clients supporting HD with chain split and expects no default key
        walletInstance->SetMinVersion(FEATURE_LATEST);

        walletInstance->InitWalletFlags(wallet_creation_flags);

        // Only create LegacyScriptPubKeyMan when not descriptor wallet
        if (!walletInstance->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
            walletInstance->SetupLegacyScriptPubKeyMan();
        }

        if ((wallet_creation_flags & WALLET_FLAG_EXTERNAL_SIGNER) || !(wallet_creation_flags & (WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_BLANK_WALLET))) {
            LOCK(walletInstance->cs_wallet);
            if (walletInstance->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
                walletInstance->SetupDescriptorScriptPubKeyMans();
                // SetupDescriptorScriptPubKeyMans already calls SetupGeneration for us so we don't need to call SetupGeneration separately
            } else {
                // Legacy wallets need SetupGeneration here.
                for (auto spk_man : walletInstance->GetActiveScriptPubKeyMans()) {
                    if (!spk_man->SetupGeneration()) {
                        error = _("Unable to generate initial keys");
                        return nullptr;
                    }
                }
            }
        }

        if (chain) {
            // SYSCOIN: A backup taken before the first payment address includes its derivation seed.
            std::string pq_error;
            if (!PreparePQPaymentBackup(*walletInstance, pq_error)) {
                error = Untranslated(pq_error);
                return nullptr;
            }
            walletInstance->chainStateFlushed(ChainstateRole::NORMAL, chain->getTipLocator());
        }
    } else if (wallet_creation_flags & WALLET_FLAG_DISABLE_PRIVATE_KEYS) {
        // Make it impossible to disable private keys after creation
        error = strprintf(_("Error loading %s: Private keys can only be disabled during creation"), walletFile);
        return nullptr;
    } else if (walletInstance->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        for (auto spk_man : walletInstance->GetActiveScriptPubKeyMans()) {
            if (spk_man->HavePrivateKeys()) {
                warnings.push_back(strprintf(_("Warning: Private keys detected in wallet {%s} with disabled private keys"), walletFile));
                break;
            }
        }
    }

    if (!args.GetArg("-addresstype", "").empty()) {
        std::optional<OutputType> parsed = ParseOutputType(args.GetArg("-addresstype", ""));
        if (!parsed) {
            error = strprintf(_("Unknown address type '%s'"), args.GetArg("-addresstype", ""));
            return nullptr;
        }
        walletInstance->m_default_address_type = parsed.value();
    }

    if (!args.GetArg("-changetype", "").empty()) {
        std::optional<OutputType> parsed = ParseOutputType(args.GetArg("-changetype", ""));
        if (!parsed) {
            error = strprintf(_("Unknown change type '%s'"), args.GetArg("-changetype", ""));
            return nullptr;
        }
        walletInstance->m_default_change_type = parsed.value();
    }

    if (args.IsArgSet("-mintxfee")) {
        std::optional<CAmount> min_tx_fee = ParseMoney(args.GetArg("-mintxfee", ""));
        if (!min_tx_fee) {
            error = AmountErrMsg("mintxfee", args.GetArg("-mintxfee", ""));
            return nullptr;
        } else if (min_tx_fee.value() > HIGH_TX_FEE_PER_KB) {
            warnings.push_back(AmountHighWarn("-mintxfee") + Untranslated(" ") +
                               _("This is the minimum transaction fee you pay on every transaction."));
        }

        walletInstance->m_min_fee = CFeeRate{min_tx_fee.value()};
    }

    if (args.IsArgSet("-maxapsfee")) {
        const std::string max_aps_fee{args.GetArg("-maxapsfee", "")};
        if (max_aps_fee == "-1") {
            walletInstance->m_max_aps_fee = -1;
        } else if (std::optional<CAmount> max_fee = ParseMoney(max_aps_fee)) {
            if (max_fee.value() > HIGH_APS_FEE) {
                warnings.push_back(AmountHighWarn("-maxapsfee") + Untranslated(" ") +
                                  _("This is the maximum transaction fee you pay (in addition to the normal fee) to prioritize partial spend avoidance over regular coin selection."));
            }
            walletInstance->m_max_aps_fee = max_fee.value();
        } else {
            error = AmountErrMsg("maxapsfee", max_aps_fee);
            return nullptr;
        }
    }

    if (args.IsArgSet("-fallbackfee")) {
        std::optional<CAmount> fallback_fee = ParseMoney(args.GetArg("-fallbackfee", ""));
        if (!fallback_fee) {
            error = strprintf(_("Invalid amount for %s=<amount>: '%s'"), "-fallbackfee", args.GetArg("-fallbackfee", ""));
            return nullptr;
        } else if (fallback_fee.value() > HIGH_TX_FEE_PER_KB) {
            warnings.push_back(AmountHighWarn("-fallbackfee") + Untranslated(" ") +
                               _("This is the transaction fee you may pay when fee estimates are not available."));
        }
        walletInstance->m_fallback_fee = CFeeRate{fallback_fee.value()};
    }

    // Disable fallback fee in case value was set to 0, enable if non-null value
    walletInstance->m_allow_fallback_fee = walletInstance->m_fallback_fee.GetFeePerK() != 0;

    if (args.IsArgSet("-discardfee")) {
        std::optional<CAmount> discard_fee = ParseMoney(args.GetArg("-discardfee", ""));
        if (!discard_fee) {
            error = strprintf(_("Invalid amount for %s=<amount>: '%s'"), "-discardfee", args.GetArg("-discardfee", ""));
            return nullptr;
        } else if (discard_fee.value() > HIGH_TX_FEE_PER_KB) {
            warnings.push_back(AmountHighWarn("-discardfee") + Untranslated(" ") +
                               _("This is the transaction fee you may discard if change is smaller than dust at this level"));
        }
        walletInstance->m_discard_rate = CFeeRate{discard_fee.value()};
    }

    if (args.IsArgSet("-paytxfee")) {
        std::optional<CAmount> pay_tx_fee = ParseMoney(args.GetArg("-paytxfee", ""));
        if (!pay_tx_fee) {
            error = AmountErrMsg("paytxfee", args.GetArg("-paytxfee", ""));
            return nullptr;
        } else if (pay_tx_fee.value() > HIGH_TX_FEE_PER_KB) {
            warnings.push_back(AmountHighWarn("-paytxfee") + Untranslated(" ") +
                               _("This is the transaction fee you will pay if you send a transaction."));
        }

        walletInstance->m_pay_tx_fee = CFeeRate{pay_tx_fee.value(), 1000};

        if (chain && walletInstance->m_pay_tx_fee < chain->relayMinFee()) {
            error = strprintf(_("Invalid amount for %s=<amount>: '%s' (must be at least %s)"),
                "-paytxfee", args.GetArg("-paytxfee", ""), chain->relayMinFee().ToString());
            return nullptr;
        }
    }

    if (args.IsArgSet("-maxtxfee")) {
        std::optional<CAmount> max_fee = ParseMoney(args.GetArg("-maxtxfee", ""));
        if (!max_fee) {
            error = AmountErrMsg("maxtxfee", args.GetArg("-maxtxfee", ""));
            return nullptr;
        } else if (max_fee.value() > HIGH_MAX_TX_FEE) {
            warnings.push_back(strprintf(_("%s is set very high! Fees this large could be paid on a single transaction."), "-maxtxfee"));
        }

        if (chain && CFeeRate{max_fee.value(), 1000} < chain->relayMinFee()) {
            error = strprintf(_("Invalid amount for %s=<amount>: '%s' (must be at least the minrelay fee of %s to prevent stuck transactions)"),
                "-maxtxfee", args.GetArg("-maxtxfee", ""), chain->relayMinFee().ToString());
            return nullptr;
        }

        walletInstance->m_default_max_tx_fee = max_fee.value();
    }

    if (args.IsArgSet("-consolidatefeerate")) {
        if (std::optional<CAmount> consolidate_feerate = ParseMoney(args.GetArg("-consolidatefeerate", ""))) {
            walletInstance->m_consolidate_feerate = CFeeRate(*consolidate_feerate);
        } else {
            error = AmountErrMsg("consolidatefeerate", args.GetArg("-consolidatefeerate", ""));
            return nullptr;
        }
    }

    if (chain && chain->relayMinFee().GetFeePerK() > HIGH_TX_FEE_PER_KB) {
        warnings.push_back(AmountHighWarn("-minrelaytxfee") + Untranslated(" ") +
                           _("The wallet will avoid paying less than the minimum relay fee."));
    }

    walletInstance->m_confirm_target = args.GetIntArg("-txconfirmtarget", DEFAULT_TX_CONFIRM_TARGET);
    walletInstance->m_spend_zero_conf_change = args.GetBoolArg("-spendzeroconfchange", DEFAULT_SPEND_ZEROCONF_CHANGE);
    walletInstance->m_signal_rbf = args.GetBoolArg("-walletrbf", DEFAULT_WALLET_RBF);

    walletInstance->WalletLogPrintf("Wallet completed loading in %15dms\n", Ticks<std::chrono::milliseconds>(SteadyClock::now() - start));

    // Try to top up keypool. No-op if the wallet is locked.
    walletInstance->TopUpKeyPool();

    // Cache the first key time
    std::optional<int64_t> time_first_key;
    for (auto spk_man : walletInstance->GetAllScriptPubKeyMans()) {
        int64_t time = spk_man->GetTimeFirstKey();
        if (!time_first_key || time < *time_first_key) time_first_key = time;
    }
    // SYSCOIN: A seed-only backup can have later-issued PQ keys even before its first keypool was populated.
    if (walletInstance->IsWalletFlagSet(WALLET_FLAG_PQ_COLLATERAL_KEYS | WALLET_FLAG_SHRINCS_OWNER | WALLET_FLAG_PQ_OWNER_KEYS | WALLET_FLAG_PQ_VOTING_KEYS | WALLET_FLAG_PQ_PAYMENT_KEYS) ||
        (walletInstance->IsWalletFlagSet(WALLET_FLAG_PQ_PAYMENT_HD) && Params().GetConsensus().nPQPreparationHeight != std::numeric_limits<int>::max())) {
        time_first_key = 1;
    }
    if (time_first_key) walletInstance->m_birth_time = *time_first_key;

    if (chain && !AttachChain(walletInstance, *chain, rescan_required, error, warnings)) {
        return nullptr;
    }

    {
        LOCK(walletInstance->cs_wallet);
        walletInstance->SetBroadcastTransactions(args.GetBoolArg("-walletbroadcast", DEFAULT_WALLETBROADCAST));
        walletInstance->WalletLogPrintf("setKeyPool.size() = %u\n",      walletInstance->GetKeyPoolSize());
        walletInstance->WalletLogPrintf("mapWallet.size() = %u\n",       walletInstance->mapWallet.size());
        walletInstance->WalletLogPrintf("m_address_book.size() = %u\n",  walletInstance->m_address_book.size());
    }

    return walletInstance;
}

bool CWallet::AttachChain(const std::shared_ptr<CWallet>& walletInstance, interfaces::Chain& chain, const bool rescan_required, bilingual_str& error, std::vector<bilingual_str>& warnings)
{
    LOCK(walletInstance->cs_wallet);
    // allow setting the chain if it hasn't been set already but prevent changing it
    assert(!walletInstance->m_chain || walletInstance->m_chain == &chain);
    walletInstance->m_chain = &chain;

    // Unless allowed, ensure wallet files are not reused across chains:
    if (!gArgs.GetBoolArg("-walletcrosschain", DEFAULT_WALLETCROSSCHAIN)) {
        WalletBatch batch(walletInstance->GetDatabase());
        CBlockLocator locator;
        if (batch.ReadBestBlock(locator) && locator.vHave.size() > 0 && chain.getHeight()) {
            // Wallet is assumed to be from another chain, if genesis block in the active
            // chain differs from the genesis block known to the wallet.
            if (chain.getBlockHash(0) != locator.vHave.back()) {
                error = Untranslated("Wallet files should not be reused across chains. Restart syscoind with -walletcrosschain to override.");
                return false;
            }
        }
    }

    // Register wallet with validationinterface. It's done before rescan to avoid
    // missing block connections between end of rescan and validation subscribing.
    // Because of wallet lock being hold, block connection notifications are going to
    // be pending on the validation-side until lock release. It's likely to have
    // block processing duplicata (if rescan block range overlaps with notification one)
    // but we guarantee at least than wallet state is correct after notifications delivery.
    // However, chainStateFlushed notifications are ignored until the rescan is finished
    // so that in case of a shutdown event, the rescan will be repeated at the next start.
    // This is temporary until rescan and notifications delivery are unified under same
    // interface.
    walletInstance->m_attaching_chain = true; //ignores chainStateFlushed notifications
    // SYSCOIN: Release the subscription on startup errors, including missing ordinary wallet history.
    auto notifications{walletInstance->chain().handleNotifications(walletInstance)};

    // If rescan_required = true, rescan_height remains equal to 0
    int rescan_height = 0;
    if (!rescan_required)
    {
        WalletBatch batch(walletInstance->GetDatabase());
        CBlockLocator locator;
        if (batch.ReadBestBlock(locator)) {
            if (const std::optional<int> fork_height = chain.findLocatorFork(locator)) {
                rescan_height = *fork_height;
            }
        }
    }
    const std::optional<int> tip_height = chain.getHeight();
    if (tip_height) {
        walletInstance->m_last_block_processed = chain.getBlockHash(*tip_height);
        walletInstance->m_last_block_processed_height = *tip_height;
    } else {
        walletInstance->m_last_block_processed.SetNull();
        walletInstance->m_last_block_processed_height = -1;
    }

    // SYSCOIN: A backup made before the fork was scheduled can contain only the payment seed.
    const int preparation_height{Params().GetConsensus().nPQPreparationHeight};
    if (preparation_height != std::numeric_limits<int>::max() && walletInstance->IsWalletFlagSet(WALLET_FLAG_PQ_PAYMENT_HD) &&
        walletInstance->NeedsPQPaymentTopUp()) {
        if (walletInstance->IsLocked()) {
            const int from{std::max(preparation_height, rescan_height)};
            if (!walletInstance->m_pq_payment_rescan_height || from < *walletInstance->m_pq_payment_rescan_height) {
                if (!WalletBatch(walletInstance->GetDatabase()).WritePQPaymentRescanHeight(from)) {
                    error = _("Failed to save P2MR payment recovery height");
                    return false;
                }
                walletInstance->m_pq_payment_rescan_height = from;
            }
        } else {
            std::string pq_error;
            if (!walletInstance->TopUpPQPaymentKeys(pq_error)) {
                error = Untranslated(pq_error);
                return false;
            }
        }
    }

    const bool catch_up{tip_height && *tip_height != rescan_height};
    if (catch_up)
    {
        // No need to read and scan block if block was created before
        // our wallet birthday (as adjusted for block time variability)
        std::optional<int64_t> time_first_key = walletInstance->m_birth_time.load();
        if (time_first_key) {
            FoundBlock found = FoundBlock().height(rescan_height);
            chain.findFirstBlockWithTimeAndHeight(*time_first_key - TIMESTAMP_WINDOW, rescan_height, found);
            if (!found.found) {
                // We were unable to find a block that had a time more recent than our earliest timestamp
                // or a height higher than the wallet was synced to, indicating that the wallet is newer than the
                // current chain tip. Skip rescanning in this case.
                rescan_height = *tip_height;
            }
        }

        // Technically we could execute the code below in any case, but performing the
        // `while` loop below can make startup very slow, so only check blocks on disk
        // if necessary.
        if (chain.havePruned() || chain.hasAssumedValidChain()) {
            int block_height = *tip_height;
            while (block_height > 0 && chain.haveBlockOnDisk(block_height - 1) && rescan_height != block_height) {
                --block_height;
            }

            if (rescan_height != block_height) {
                // We can't rescan beyond blocks we don't have data for, stop and throw an error.
                // This might happen if a user uses an old wallet within a pruned node
                // or if they ran -disablewallet for a longer time, then decided to re-enable
                // Exit early and print an error.
                // It also may happen if an assumed-valid chain is in use and therefore not
                // all block data is available.
                // If a block is pruned after this check, we will load the wallet,
                // but fail the rescan with a generic error.

                error = chain.havePruned() ?
                     _("Prune: last wallet synchronisation goes beyond pruned data. You need to -reindex (download the whole blockchain again in case of pruned node)") :
                     strprintf(_(
                        "Error loading wallet. Wallet requires blocks to be downloaded, "
                        "and software does not currently support loading wallets while "
                        "blocks are being downloaded out of order when using assumeutxo "
                        "snapshots. Wallet should be able to load successfully after "
                        "node sync reaches height %s"), block_height);
                return false;
            }
        }

        chain.initMessage(_("Rescanning…").translated);
        walletInstance->WalletLogPrintf("Rescanning last %i blocks (from block %i)...\n", *tip_height - rescan_height, rescan_height);

        WalletRescanReserver reserver(*walletInstance);
        if (!reserver.reserve() || (ScanResult::SUCCESS != walletInstance->ScanForWalletTransactions(chain.getBlockHash(rescan_height), rescan_height, /*max_height=*/{}, reserver, /*fUpdate=*/true, /*save_progress=*/true).status)) {
            error = _("Failed to rescan the wallet during initialization");
            return false;
        }
    }
    // SYSCOIN: A synced wallet can still have a payment checkpoint older than
    // its locator. Missing only that history permits known-key access on a pruned node.
    if (tip_height && walletInstance->m_pq_payment_rescan_height && !walletInstance->IsLocked()) {
        std::string pq_error;
        const auto recovery{walletInstance->RecoverPQPaymentHistory(pq_error)};
        if (recovery != PQPaymentRecovery::COMPLETE && recovery != PQPaymentRecovery::PRUNED) {
            error = Untranslated(pq_error);
            return false;
        }
        if (recovery == PQPaymentRecovery::PRUNED) warnings.push_back(Untranslated(pq_error));
    }
    walletInstance->m_attaching_chain = false;
    if (catch_up) {
        walletInstance->chainStateFlushed(ChainstateRole::NORMAL, chain.getTipLocator());
        walletInstance->GetDatabase().IncrementUpdateCounter();
    }
    if (walletInstance->m_pq_payment_rescan_height && walletInstance->IsLocked()) {
        warnings.push_back(_("Unlock this wallet to finish discovering P2MR payments made after its backup."));
    }

    walletInstance->m_chain_notifications_handler = std::move(notifications);
    return true;
}

const CAddressBookData* CWallet::FindAddressBookEntry(const CTxDestination& dest, bool allow_change) const
{
    const auto& address_book_it = m_address_book.find(dest);
    if (address_book_it == m_address_book.end()) return nullptr;
    if ((!allow_change) && address_book_it->second.IsChange()) {
        return nullptr;
    }
    return &address_book_it->second;
}

bool CWallet::UpgradeWallet(int version, bilingual_str& error)
{
    int prev_version = GetVersion();
    if (version == 0) {
        WalletLogPrintf("Performing wallet upgrade to %i\n", FEATURE_LATEST);
        version = FEATURE_LATEST;
    } else {
        WalletLogPrintf("Allowing wallet upgrade up to %i\n", version);
    }
    if (version < prev_version) {
        error = strprintf(_("Cannot downgrade wallet from version %i to version %i. Wallet version unchanged."), prev_version, version);
        return false;
    }

    LOCK(cs_wallet);

    // Do not upgrade versions to any version between HD_SPLIT and FEATURE_PRE_SPLIT_KEYPOOL unless already supporting HD_SPLIT
    if (!CanSupportFeature(FEATURE_HD_SPLIT) && version >= FEATURE_HD_SPLIT && version < FEATURE_PRE_SPLIT_KEYPOOL) {
        error = strprintf(_("Cannot upgrade a non HD split wallet from version %i to version %i without upgrading to support pre-split keypool. Please use version %i or no version specified."), prev_version, version, FEATURE_PRE_SPLIT_KEYPOOL);
        return false;
    }

    // Permanently upgrade to the version
    SetMinVersion(GetClosestWalletFeature(version));

    for (auto spk_man : GetActiveScriptPubKeyMans()) {
        if (!spk_man->Upgrade(prev_version, version, error)) {
            return false;
        }
    }
    return true;
}

void CWallet::postInitProcess()
{
    // Add wallet transactions that aren't already in a block to mempool
    // Do this here as mempool requires genesis block to be loaded
    ResubmitWalletTransactions(/*relay=*/false, /*force=*/true);

    // Update wallet transactions with current mempool transactions.
    WITH_LOCK(cs_wallet, chain().requestMempoolTransactions(*this));
}

bool CWallet::BackupWallet(const std::string& strDest)
{
    // SYSCOIN: An existing unlocked wallet can make its first seed-bearing backup before issuing an address.
    std::string error;
    if (!PreparePQPaymentBackup(*this, error)) {
        WalletLogPrintf("Failed to prepare P2MR payment keys for backup: %s\n", error);
        return false;
    }
    return GetDatabase().Backup(strDest);
}

// SYSCOIN: Resume a locked backup's discovery from its saved checkpoint on unlock.
CWallet::PQPaymentRecovery CWallet::RecoverPQPaymentHistory(std::string& error, const std::atomic<bool>* cancelled)
{
    if (IsLocked()) {
        error = "Unlock the wallet to recover P2MR payment history";
        return PQPaymentRecovery::FAILED;
    }
    if (!PreparePQPaymentBackup(*this, error)) return PQPaymentRecovery::FAILED;
    if (!PQPaymentRescanHeight()) return PQPaymentRecovery::COMPLETE;
    WalletRescanReserver reserver(*this, cancelled);
    if (!reserver.reserve()) {
        error = "Wallet is already rescanning. Retry P2MR payment recovery after that scan.";
        return PQPaymentRecovery::BUSY;
    }
    while (const auto from = PQPaymentRescanHeight()) {
        int start_height;
        uint256 start_block;
        uint256 tip;
        {
            LOCK(cs_wallet);
            tip = GetLastBlockHash();
            start_height = std::min(*from, GetLastBlockHeight());
            if (start_height < 0 || !chain().findAncestorByHeight(tip, start_height, FoundBlock().hash(start_block))) {
                error = strprintf("P2MR payment recovery requires block data from height %d", start_height);
                return PQPaymentRecovery::FAILED;
            }
            if (chain().havePruned() && !chain().hasBlocks(tip, start_height)) {
                error = strprintf("P2MR payment recovery requires pruned block data from height %d", start_height);
                return PQPaymentRecovery::PRUNED;
            }
        }
        const auto result{ScanForWalletTransactions(start_block, start_height, /*max_height=*/{}, reserver, /*fUpdate=*/true, /*save_progress=*/false)};
        LOCK(cs_wallet);
        if (result.status == ScanResult::USER_ABORT) {
            error = "P2MR payment recovery was interrupted. Complete the rescan to recover payment history.";
            return PQPaymentRecovery::ABORTED;
        }
        // A prune can also remove a required block while the scan is reading it.
        int failed_height;
        if (result.status == ScanResult::FAILURE && !IsLocked() && chain().havePruned() &&
            chain().findBlock(result.last_failed_block, FoundBlock().height(failed_height)) &&
            !chain().hasBlocks(result.last_failed_block, failed_height)) {
            error = strprintf("P2MR payment recovery requires pruned block data at height %d", failed_height);
            return PQPaymentRecovery::PRUNED;
        }
        if (result.status != ScanResult::SUCCESS || IsLocked() ||
            (m_pq_payment_rescan_height == from && GetLastBlockHash() == tip)) {
            error = "P2MR payment history scan did not finish. Unlock the wallet and retry with the required blocks available.";
            return PQPaymentRecovery::FAILED;
        }
    }
    return PQPaymentRecovery::COMPLETE;
}

// SYSCOIN: A pruned history leaves its checkpoint pending, while known keys remain usable.
bool CWallet::RecoverPQPaymentsOnUnlock(std::string& error)
{
    AssertLockHeld(m_unlock_mutex);
    try {
        const auto recovery{RecoverPQPaymentHistory(error)};
        if (recovery == PQPaymentRecovery::COMPLETE) return true;
        if (recovery == PQPaymentRecovery::PRUNED) {
            WalletLogPrintf("%s. P2MR payment history remains incomplete.\n", error);
            return true;
        }
    } catch (const std::exception& e) {
        error = e.what();
    }
    return false;
}

WalletUnlockGuard::~WalletUnlockGuard()
{
    if (!m_wallet) return;
    LOCK2(m_wallet->m_relock_mutex, m_wallet->cs_wallet);
    m_wallet->nRelockTime = 0;
    m_wallet->Lock();
}
// SYSCOIN
bool CWallet::LoadGovernanceObject(const Governance::Object& obj)
{
    AssertLockHeld(cs_wallet);
    return m_gobjects.emplace(obj.GetHash(), obj).second;
}

bool CWallet::WriteGovernanceObject(const Governance::Object& obj)
{
    AssertLockHeld(cs_wallet);
    WalletBatch batch(GetDatabase());
    return batch.WriteGovernanceObject(obj) && LoadGovernanceObject(obj);
}

std::vector<const Governance::Object*> CWallet::GetGovernanceObjects()
{
    AssertLockHeld(cs_wallet);
    std::vector<const Governance::Object*> vecObjects;
    vecObjects.reserve(m_gobjects.size());
    for (auto& obj : m_gobjects) {
        vecObjects.push_back(&obj.second);
    }
    return vecObjects;
}
CKeyPool::CKeyPool()
{
    nTime = GetTime();
    fInternal = false;
    m_pre_split = false;
}

CKeyPool::CKeyPool(const CPubKey& vchPubKeyIn, bool internalIn)
{
    nTime = GetTime();
    vchPubKey = vchPubKeyIn;
    fInternal = internalIn;
    m_pre_split = false;
}

int CWallet::GetTxDepthInMainChain(const CWalletTx& wtx) const
{
    AssertLockHeld(cs_wallet);
    if (auto* conf = wtx.state<TxStateConfirmed>()) {
        return GetLastBlockHeight() - conf->confirmed_block_height + 1;
    } else if (auto* conf = wtx.state<TxStateConflicted>()) {
        return -1 * (GetLastBlockHeight() - conf->conflicting_block_height + 1);
    } else {
        return 0;
    }
}

int CWallet::GetTxBlocksToMaturity(const CWalletTx& wtx) const
{
    AssertLockHeld(cs_wallet);

    if (!wtx.IsCoinBase()) {
        return 0;
    }
    int chain_depth = GetTxDepthInMainChain(wtx);
    assert(chain_depth >= 0); // coinbase tx should not be conflicted
    return std::max(0, (COINBASE_MATURITY+1) - chain_depth);
}

bool CWallet::IsTxImmatureCoinBase(const CWalletTx& wtx) const
{
    AssertLockHeld(cs_wallet);

    // note GetBlocksToMaturity is 0 for non-coinbase tx
    return GetTxBlocksToMaturity(wtx) > 0;
}

bool CWallet::IsCrypted() const
{
    return HasEncryptionKeys();
}

bool CWallet::IsLocked() const
{
    if (!IsCrypted()) {
        return false;
    }
    LOCK(cs_wallet);
    return vMasterKey.empty();
}

bool CWallet::Lock()
{
    if (!IsCrypted())
        return false;

    {
        LOCK2(m_relock_mutex, cs_wallet);
        if (!vMasterKey.empty()) {
            memory_cleanse(vMasterKey.data(), vMasterKey.size() * sizeof(decltype(vMasterKey)::value_type));
            vMasterKey.clear();
        }
    }

    NotifyStatusChanged(this);
    return true;
}

bool CWallet::Unlock(const CKeyingMaterial& vMasterKeyIn, bool accept_no_keys)
{
    {
        LOCK(cs_wallet);
        if (!CheckPQDecryptionKey(vMasterKeyIn)) return false;
        for (const auto& spk_man_pair : m_spk_managers) {
            if (!spk_man_pair.second->CheckDecryptionKey(vMasterKeyIn, accept_no_keys)) {
                return false;
            }
        }
        vMasterKey = vMasterKeyIn;
    }
    NotifyStatusChanged(this);
    return true;
}

std::set<ScriptPubKeyMan*> CWallet::GetActiveScriptPubKeyMans() const
{
    std::set<ScriptPubKeyMan*> spk_mans;
    for (bool internal : {false, true}) {
        for (OutputType t : OUTPUT_TYPES) {
            auto spk_man = GetScriptPubKeyMan(t, internal);
            if (spk_man) {
                spk_mans.insert(spk_man);
            }
        }
    }
    return spk_mans;
}

std::set<ScriptPubKeyMan*> CWallet::GetAllScriptPubKeyMans() const
{
    std::set<ScriptPubKeyMan*> spk_mans;
    for (const auto& spk_man_pair : m_spk_managers) {
        spk_mans.insert(spk_man_pair.second.get());
    }
    return spk_mans;
}

ScriptPubKeyMan* CWallet::GetScriptPubKeyMan(const OutputType& type, bool internal) const
{
    const std::map<OutputType, ScriptPubKeyMan*>& spk_managers = internal ? m_internal_spk_managers : m_external_spk_managers;
    std::map<OutputType, ScriptPubKeyMan*>::const_iterator it = spk_managers.find(type);
    if (it == spk_managers.end()) {
        return nullptr;
    }
    return it->second;
}

std::set<ScriptPubKeyMan*> CWallet::GetScriptPubKeyMans(const CScript& script) const
{
    std::set<ScriptPubKeyMan*> spk_mans;
    SignatureData sigdata;
    for (const auto& spk_man_pair : m_spk_managers) {
        if (spk_man_pair.second->CanProvide(script, sigdata)) {
            spk_mans.insert(spk_man_pair.second.get());
        }
    }
    return spk_mans;
}

ScriptPubKeyMan* CWallet::GetScriptPubKeyMan(const uint256& id) const
{
    if (m_spk_managers.count(id) > 0) {
        return m_spk_managers.at(id).get();
    }
    return nullptr;
}

std::unique_ptr<SigningProvider> CWallet::GetSolvingProvider(const CScript& script) const
{
    SignatureData sigdata;
    return GetSolvingProvider(script, sigdata);
}

std::unique_ptr<SigningProvider> CWallet::GetSolvingProvider(const CScript& script, SignatureData& sigdata) const
{
    for (const auto& spk_man_pair : m_spk_managers) {
        if (spk_man_pair.second->CanProvide(script, sigdata)) {
            return spk_man_pair.second->GetSolvingProvider(script);
        }
    }
    return nullptr;
}
// SYSCOIN
bool CWallet::GetKey(const CKeyID& key_id, CKey& key_out) const
{
    LOCK(cs_wallet);
    for (const auto& spk_man_pair : m_spk_managers) {
        if (spk_man_pair.second->GetKey(key_id, key_out)) {
            return true;
        }
    }
    return false;
}

std::vector<WalletDescriptor> CWallet::GetWalletDescriptors(const CScript& script) const
{
    std::vector<WalletDescriptor> descs;
    for (const auto spk_man: GetScriptPubKeyMans(script)) {
        if (const auto desc_spk_man = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man)) {
            LOCK(desc_spk_man->cs_desc_man);
            descs.push_back(desc_spk_man->GetWalletDescriptor());
        }
    }
    return descs;
}

LegacyScriptPubKeyMan* CWallet::GetLegacyScriptPubKeyMan() const
{
    if (IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        return nullptr;
    }
    // Legacy wallets only have one ScriptPubKeyMan which is a LegacyScriptPubKeyMan.
    // Everything in m_internal_spk_managers and m_external_spk_managers point to the same legacyScriptPubKeyMan.
    auto it = m_internal_spk_managers.find(OutputType::LEGACY);
    if (it == m_internal_spk_managers.end()) return nullptr;
    return dynamic_cast<LegacyScriptPubKeyMan*>(it->second);
}

LegacyScriptPubKeyMan* CWallet::GetOrCreateLegacyScriptPubKeyMan()
{
    SetupLegacyScriptPubKeyMan();
    return GetLegacyScriptPubKeyMan();
}

void CWallet::AddScriptPubKeyMan(const uint256& id, std::unique_ptr<ScriptPubKeyMan> spkm_man)
{
    const auto& spkm = m_spk_managers[id] = std::move(spkm_man);

    // Update birth time if needed
    FirstKeyTimeChanged(spkm.get(), spkm->GetTimeFirstKey());
}

void CWallet::SetupLegacyScriptPubKeyMan()
{
    if (!m_internal_spk_managers.empty() || !m_external_spk_managers.empty() || !m_spk_managers.empty() || IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        return;
    }

    auto spk_manager = std::unique_ptr<ScriptPubKeyMan>(new LegacyScriptPubKeyMan(*this, m_keypool_size));
    for (const auto& type : LEGACY_OUTPUT_TYPES) {
        m_internal_spk_managers[type] = spk_manager.get();
        m_external_spk_managers[type] = spk_manager.get();
    }
    uint256 id = spk_manager->GetID();
    AddScriptPubKeyMan(id, std::move(spk_manager));
}

CKeyingMaterial CWallet::GetEncryptionKey() const
{
    LOCK(cs_wallet);
    return vMasterKey;
}

bool CWallet::HasEncryptionKeys() const
{
    return !mapMasterKeys.empty();
}

void CWallet::ConnectScriptPubKeyManNotifiers()
{
    for (const auto& spk_man : GetActiveScriptPubKeyMans()) {
        spk_man->NotifyWatchonlyChanged.connect(NotifyWatchonlyChanged);
        spk_man->NotifyCanGetAddressesChanged.connect(NotifyCanGetAddressesChanged);
        spk_man->NotifyFirstKeyTimeChanged.connect(std::bind(&CWallet::FirstKeyTimeChanged, this, std::placeholders::_1, std::placeholders::_2));
    }
}

void CWallet::LoadDescriptorScriptPubKeyMan(uint256 id, WalletDescriptor& desc)
{
    if (IsWalletFlagSet(WALLET_FLAG_EXTERNAL_SIGNER)) {
        auto spk_manager = std::unique_ptr<ScriptPubKeyMan>(new ExternalSignerScriptPubKeyMan(*this, desc, m_keypool_size));
        AddScriptPubKeyMan(id, std::move(spk_manager));
    } else {
        auto spk_manager = std::unique_ptr<ScriptPubKeyMan>(new DescriptorScriptPubKeyMan(*this, desc, m_keypool_size));
        AddScriptPubKeyMan(id, std::move(spk_manager));
    }
}

void CWallet::SetupDescriptorScriptPubKeyMans(const CExtKey& master_key)
{
    AssertLockHeld(cs_wallet);

    for (bool internal : {false, true}) {
        for (OutputType t : OUTPUT_TYPES) {
            auto spk_manager = std::unique_ptr<DescriptorScriptPubKeyMan>(new DescriptorScriptPubKeyMan(*this, m_keypool_size));
            if (IsCrypted()) {
                if (IsLocked()) {
                    throw std::runtime_error(std::string(__func__) + ": Wallet is locked, cannot setup new descriptors");
                }
                if (!spk_manager->CheckDecryptionKey(vMasterKey) && !spk_manager->Encrypt(vMasterKey, nullptr)) {
                    throw std::runtime_error(std::string(__func__) + ": Could not encrypt new descriptors");
                }
            }
            spk_manager->SetupDescriptorGeneration(master_key, t, internal);
            uint256 id = spk_manager->GetID();
            AddScriptPubKeyMan(id, std::move(spk_manager));
            AddActiveScriptPubKeyMan(id, t, internal);
        }
    }
}

void CWallet::SetupDescriptorScriptPubKeyMans()
{
    AssertLockHeld(cs_wallet);

    if (!IsWalletFlagSet(WALLET_FLAG_EXTERNAL_SIGNER)) {
        // Make a seed
        CKey seed_key;
        seed_key.MakeNewKey(true);
        CPubKey seed = seed_key.GetPubKey();
        assert(seed_key.VerifyPubKey(seed));

        // Get the extended key
        CExtKey master_key;
        master_key.SetSeed(seed_key);

        SetupDescriptorScriptPubKeyMans(master_key);
    } else {
        ExternalSigner signer = ExternalSignerScriptPubKeyMan::GetExternalSigner();

        // TODO: add account parameter
        int account = 0;
        UniValue signer_res = signer.GetDescriptors(account);

        if (!signer_res.isObject()) throw std::runtime_error(std::string(__func__) + ": Unexpected result");
        for (bool internal : {false, true}) {
            const UniValue& descriptor_vals = signer_res.find_value(internal ? "internal" : "receive");
            if (!descriptor_vals.isArray()) throw std::runtime_error(std::string(__func__) + ": Unexpected result");
            for (const UniValue& desc_val : descriptor_vals.get_array().getValues()) {
                const std::string& desc_str = desc_val.getValStr();
                FlatSigningProvider keys;
                std::string desc_error;
                std::unique_ptr<Descriptor> desc = Parse(desc_str, keys, desc_error, false);
                if (desc == nullptr) {
                    throw std::runtime_error(std::string(__func__) + ": Invalid descriptor \"" + desc_str + "\" (" + desc_error + ")");
                }
                if (!desc->GetOutputType()) {
                    continue;
                }
                OutputType t =  *desc->GetOutputType();
                auto spk_manager = std::unique_ptr<ExternalSignerScriptPubKeyMan>(new ExternalSignerScriptPubKeyMan(*this, m_keypool_size));
                spk_manager->SetupDescriptor(std::move(desc));
                uint256 id = spk_manager->GetID();
                AddScriptPubKeyMan(id, std::move(spk_manager));
                AddActiveScriptPubKeyMan(id, t, internal);
            }
        }
    }
}

void CWallet::AddActiveScriptPubKeyMan(uint256 id, OutputType type, bool internal)
{
    WalletBatch batch(GetDatabase());
    if (!batch.WriteActiveScriptPubKeyMan(static_cast<uint8_t>(type), id, internal)) {
        throw std::runtime_error(std::string(__func__) + ": writing active ScriptPubKeyMan id failed");
    }
    LoadActiveScriptPubKeyMan(id, type, internal);
}

void CWallet::LoadActiveScriptPubKeyMan(uint256 id, OutputType type, bool internal)
{
    // Activating ScriptPubKeyManager for a given output and change type is incompatible with legacy wallets.
    // Legacy wallets have only one ScriptPubKeyManager and it's active for all output and change types.
    Assert(IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS));

    WalletLogPrintf("Setting spkMan to active: id = %s, type = %s, internal = %s\n", id.ToString(), FormatOutputType(type), internal ? "true" : "false");
    auto& spk_mans = internal ? m_internal_spk_managers : m_external_spk_managers;
    auto& spk_mans_other = internal ? m_external_spk_managers : m_internal_spk_managers;
    auto spk_man = m_spk_managers.at(id).get();
    spk_mans[type] = spk_man;

    const auto it = spk_mans_other.find(type);
    if (it != spk_mans_other.end() && it->second == spk_man) {
        spk_mans_other.erase(type);
    }

    NotifyCanGetAddressesChanged();
}

void CWallet::DeactivateScriptPubKeyMan(uint256 id, OutputType type, bool internal)
{
    auto spk_man = GetScriptPubKeyMan(type, internal);
    if (spk_man != nullptr && spk_man->GetID() == id) {
        WalletLogPrintf("Deactivate spkMan: id = %s, type = %s, internal = %s\n", id.ToString(), FormatOutputType(type), internal ? "true" : "false");
        WalletBatch batch(GetDatabase());
        if (!batch.EraseActiveScriptPubKeyMan(static_cast<uint8_t>(type), internal)) {
            throw std::runtime_error(std::string(__func__) + ": erasing active ScriptPubKeyMan id failed");
        }

        auto& spk_mans = internal ? m_internal_spk_managers : m_external_spk_managers;
        spk_mans.erase(type);
    }

    NotifyCanGetAddressesChanged();
}

bool CWallet::IsLegacy() const
{
    if (m_internal_spk_managers.count(OutputType::LEGACY) == 0) {
        return false;
    }
    auto spk_man = dynamic_cast<LegacyScriptPubKeyMan*>(m_internal_spk_managers.at(OutputType::LEGACY));
    return spk_man != nullptr;
}

DescriptorScriptPubKeyMan* CWallet::GetDescriptorScriptPubKeyMan(const WalletDescriptor& desc) const
{
    for (auto& spk_man_pair : m_spk_managers) {
        // Try to downcast to DescriptorScriptPubKeyMan then check if the descriptors match
        DescriptorScriptPubKeyMan* spk_manager = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man_pair.second.get());
        if (spk_manager != nullptr && spk_manager->HasWalletDescriptor(desc)) {
            return spk_manager;
        }
    }

    return nullptr;
}

std::optional<bool> CWallet::IsInternalScriptPubKeyMan(ScriptPubKeyMan* spk_man) const
{
    // Legacy script pubkey man can't be either external or internal
    if (IsLegacy()) {
        return std::nullopt;
    }

    // only active ScriptPubKeyMan can be internal
    if (!GetActiveScriptPubKeyMans().count(spk_man)) {
        return std::nullopt;
    }

    const auto desc_spk_man = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man);
    if (!desc_spk_man) {
        throw std::runtime_error(std::string(__func__) + ": unexpected ScriptPubKeyMan type.");
    }

    LOCK(desc_spk_man->cs_desc_man);
    const auto& type = desc_spk_man->GetWalletDescriptor().descriptor->GetOutputType();
    assert(type.has_value());

    return GetScriptPubKeyMan(*type, /* internal= */ true) == desc_spk_man;
}

ScriptPubKeyMan* CWallet::AddWalletDescriptor(WalletDescriptor& desc, const FlatSigningProvider& signing_provider, const std::string& label, bool internal)
{
    AssertLockHeld(cs_wallet);

    if (!IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        WalletLogPrintf("Cannot add WalletDescriptor to a non-descriptor wallet\n");
        return nullptr;
    }

    auto spk_man = GetDescriptorScriptPubKeyMan(desc);
    if (spk_man) {
        WalletLogPrintf("Update existing descriptor: %s\n", desc.descriptor->ToString());
        spk_man->UpdateWalletDescriptor(desc);
    } else {
        auto new_spk_man = std::unique_ptr<DescriptorScriptPubKeyMan>(new DescriptorScriptPubKeyMan(*this, desc, m_keypool_size));
        spk_man = new_spk_man.get();

        // Save the descriptor to memory
        uint256 id = new_spk_man->GetID();
        AddScriptPubKeyMan(id, std::move(new_spk_man));
    }

    // Add the private keys to the descriptor
    for (const auto& entry : signing_provider.keys) {
        const CKey& key = entry.second;
        spk_man->AddDescriptorKey(key, key.GetPubKey());
    }

    // Top up key pool, the manager will generate new scriptPubKeys internally
    if (!spk_man->TopUp()) {
        WalletLogPrintf("Could not top up scriptPubKeys\n");
        return nullptr;
    }

    // Apply the label if necessary
    // Note: we disable labels for ranged descriptors
    if (!desc.descriptor->IsRange()) {
        auto script_pub_keys = spk_man->GetScriptPubKeys();
        if (script_pub_keys.empty()) {
            WalletLogPrintf("Could not generate scriptPubKeys (cache is empty)\n");
            return nullptr;
        }

        if (!internal) {
            for (const auto& script : script_pub_keys) {
                CTxDestination dest;
                if (ExtractDestination(script, dest)) {
                    SetAddressBook(dest, label, AddressPurpose::RECEIVE);
                }
            }
        }
    }

    // Save the descriptor to DB
    spk_man->WriteDescriptor();

    return spk_man;
}

bool CWallet::MigrateToSQLite(bilingual_str& error)
{
    AssertLockHeld(cs_wallet);

    WalletLogPrintf("Migrating wallet storage database from BerkeleyDB to SQLite.\n");

    if (m_database->Format() == "sqlite") {
        error = _("Error: This wallet already uses SQLite");
        return false;
    }

    // Get all of the records for DB type migration
    std::unique_ptr<DatabaseBatch> batch = m_database->MakeBatch();
    std::unique_ptr<DatabaseCursor> cursor = batch->GetNewCursor();
    std::vector<std::pair<SerializeData, SerializeData>> records;
    if (!cursor) {
        error = _("Error: Unable to begin reading all records in the database");
        return false;
    }
    DatabaseCursor::Status status = DatabaseCursor::Status::FAIL;
    while (true) {
        DataStream ss_key{};
        DataStream ss_value{};
        status = cursor->Next(ss_key, ss_value);
        if (status != DatabaseCursor::Status::MORE) {
            break;
        }
        SerializeData key(ss_key.begin(), ss_key.end());
        SerializeData value(ss_value.begin(), ss_value.end());
        records.emplace_back(key, value);
    }
    cursor.reset();
    batch.reset();
    if (status != DatabaseCursor::Status::DONE) {
        error = _("Error: Unable to read all records in the database");
        return false;
    }

    // Close this database and delete the file
    fs::path db_path = fs::PathFromString(m_database->Filename());
    m_database->Close();
    fs::remove(db_path);

    // Generate the path for the location of the migrated wallet
    // Wallets that are plain files rather than wallet directories will be migrated to be wallet directories.
    const fs::path wallet_path = fsbridge::AbsPathJoin(GetWalletDir(), fs::PathFromString(m_name));

    // Make new DB
    DatabaseOptions opts;
    opts.require_create = true;
    opts.require_format = DatabaseFormat::SQLITE;
    DatabaseStatus db_status;
    std::unique_ptr<WalletDatabase> new_db = MakeDatabase(wallet_path, opts, db_status, error);
    assert(new_db); // This is to prevent doing anything further with this wallet. The original file was deleted, but a backup exists.
    m_database.reset();
    m_database = std::move(new_db);

    // Write existing records into the new DB
    batch = m_database->MakeBatch();
    bool began = batch->TxnBegin();
    assert(began); // This is a critical error, the new db could not be written to. The original db exists as a backup, but we should not continue execution.
    for (const auto& [key, value] : records) {
        if (!batch->Write(Span{key}, Span{value})) {
            batch->TxnAbort();
            m_database->Close();
            fs::remove(m_database->Filename());
            assert(false); // This is a critical error, the new db could not be written to. The original db exists as a backup, but we should not continue execution.
        }
    }
    bool committed = batch->TxnCommit();
    assert(committed); // This is a critical error, the new db could not be written to. The original db exists as a backup, but we should not continue execution.
    return true;
}

std::optional<MigrationData> CWallet::GetDescriptorsForLegacy(bilingual_str& error) const
{
    AssertLockHeld(cs_wallet);

    LegacyScriptPubKeyMan* legacy_spkm = GetLegacyScriptPubKeyMan();
    assert(legacy_spkm);

    std::optional<MigrationData> res = legacy_spkm->MigrateToDescriptor();
    if (res == std::nullopt) {
        error = _("Error: Unable to produce descriptors for this legacy wallet. Make sure to provide the wallet's passphrase if it is encrypted.");
        return std::nullopt;
    }
    return res;
}

bool CWallet::ApplyMigrationData(MigrationData& data, bilingual_str& error)
{
    AssertLockHeld(cs_wallet);

    LegacyScriptPubKeyMan* legacy_spkm = GetLegacyScriptPubKeyMan();
    if (!legacy_spkm) {
        error = _("Error: This wallet is already a descriptor wallet");
        return false;
    }

    // Get all invalid or non-watched scripts that will not be migrated
    std::set<CTxDestination> not_migrated_dests;
    for (const auto& script : legacy_spkm->GetNotMineScriptPubKeys()) {
        CTxDestination dest;
        if (ExtractDestination(script, dest)) not_migrated_dests.emplace(dest);
    }

    for (auto& desc_spkm : data.desc_spkms) {
        if (m_spk_managers.count(desc_spkm->GetID()) > 0) {
            error = _("Error: Duplicate descriptors created during migration. Your wallet may be corrupted.");
            return false;
        }
        uint256 id = desc_spkm->GetID();
        AddScriptPubKeyMan(id, std::move(desc_spkm));
    }

    // Remove the LegacyScriptPubKeyMan from disk
    if (!legacy_spkm->DeleteRecords()) {
        return false;
    }

    // Remove the LegacyScriptPubKeyMan from memory
    m_spk_managers.erase(legacy_spkm->GetID());
    m_external_spk_managers.clear();
    m_internal_spk_managers.clear();

    // Setup new descriptors
    SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    if (!IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        // Use the existing master key if we have it
        if (data.master_key.key.IsValid()) {
            SetupDescriptorScriptPubKeyMans(data.master_key);
        } else {
            // Setup with a new seed if we don't.
            SetupDescriptorScriptPubKeyMans();
        }
    }

    // Check if the transactions in the wallet are still ours. Either they belong here, or they belong in the watchonly wallet.
    // We need to go through these in the tx insertion order so that lookups to spends works.
    std::vector<uint256> txids_to_delete;
    std::unique_ptr<WalletBatch> watchonly_batch;
    if (data.watchonly_wallet) {
        watchonly_batch = std::make_unique<WalletBatch>(data.watchonly_wallet->GetDatabase());
        // Copy the next tx order pos to the watchonly wallet
        LOCK(data.watchonly_wallet->cs_wallet);
        data.watchonly_wallet->nOrderPosNext = nOrderPosNext;
        watchonly_batch->WriteOrderPosNext(data.watchonly_wallet->nOrderPosNext);
    }
    for (const auto& [_pos, wtx] : wtxOrdered) {
        if (!IsMine(*wtx->tx) && !IsFromMe(*wtx->tx)) {
            // Check it is the watchonly wallet's
            // solvable_wallet doesn't need to be checked because transactions for those scripts weren't being watched for
            if (data.watchonly_wallet) {
                LOCK(data.watchonly_wallet->cs_wallet);
                if (data.watchonly_wallet->IsMine(*wtx->tx) || data.watchonly_wallet->IsFromMe(*wtx->tx)) {
                    // Add to watchonly wallet
                    const uint256& hash = wtx->GetHash();
                    const CWalletTx& to_copy_wtx = *wtx;
                    if (!data.watchonly_wallet->LoadToWallet(hash, [&](CWalletTx& ins_wtx, bool new_tx) EXCLUSIVE_LOCKS_REQUIRED(data.watchonly_wallet->cs_wallet) {
                        if (!new_tx) return false;
                        ins_wtx.SetTx(to_copy_wtx.tx);
                        ins_wtx.CopyFrom(to_copy_wtx);
                        return true;
                    })) {
                        error = strprintf(_("Error: Could not add watchonly tx %s to watchonly wallet"), wtx->GetHash().GetHex());
                        return false;
                    }
                    watchonly_batch->WriteTx(data.watchonly_wallet->mapWallet.at(hash));
                    // Mark as to remove from this wallet
                    txids_to_delete.push_back(hash);
                    continue;
                }
            }
            // Both not ours and not in the watchonly wallet
            error = strprintf(_("Error: Transaction %s in wallet cannot be identified to belong to migrated wallets"), wtx->GetHash().GetHex());
            return false;
        }
    }
    watchonly_batch.reset(); // Flush
    // Do the removes
    if (txids_to_delete.size() > 0) {
        std::vector<uint256> deleted_txids;
        if (ZapSelectTx(txids_to_delete, deleted_txids) != DBErrors::LOAD_OK) {
            error = _("Error: Could not delete watchonly transactions");
            return false;
        }
        if (deleted_txids != txids_to_delete) {
            error = _("Error: Not all watchonly txs could be deleted");
            return false;
        }
        // Tell the GUI of each tx
        for (const uint256& txid : deleted_txids) {
            NotifyTransactionChanged(txid, CT_UPDATED);
        }
    }

    // Check the address book data in the same way we did for transactions
    std::vector<CTxDestination> dests_to_delete;
    for (const auto& addr_pair : m_address_book) {
        // Labels applied to receiving addresses should go based on IsMine
        if (addr_pair.second.purpose == AddressPurpose::RECEIVE) {
            if (!IsMine(addr_pair.first)) {
                // Check the address book data is the watchonly wallet's
                if (data.watchonly_wallet) {
                    LOCK(data.watchonly_wallet->cs_wallet);
                    if (data.watchonly_wallet->IsMine(addr_pair.first)) {
                        // Add to the watchonly. Preserve the labels, purpose, and change-ness
                        std::string label = addr_pair.second.GetLabel();
                        data.watchonly_wallet->m_address_book[addr_pair.first].purpose = addr_pair.second.purpose;
                        if (!addr_pair.second.IsChange()) {
                            data.watchonly_wallet->m_address_book[addr_pair.first].SetLabel(label);
                        }
                        dests_to_delete.push_back(addr_pair.first);
                        continue;
                    }
                }
                if (data.solvable_wallet) {
                    LOCK(data.solvable_wallet->cs_wallet);
                    if (data.solvable_wallet->IsMine(addr_pair.first)) {
                        // Add to the solvable. Preserve the labels, purpose, and change-ness
                        std::string label = addr_pair.second.GetLabel();
                        data.solvable_wallet->m_address_book[addr_pair.first].purpose = addr_pair.second.purpose;
                        if (!addr_pair.second.IsChange()) {
                            data.solvable_wallet->m_address_book[addr_pair.first].SetLabel(label);
                        }
                        dests_to_delete.push_back(addr_pair.first);
                        continue;
                    }
                }

                // Skip invalid/non-watched scripts that will not be migrated
                if (not_migrated_dests.count(addr_pair.first) > 0) {
                    dests_to_delete.push_back(addr_pair.first);
                    continue;
                }

                // Not ours, not in watchonly wallet, and not in solvable
                error = _("Error: Address book data in wallet cannot be identified to belong to migrated wallets");
                return false;
            }
        } else {
            // Labels for everything else ("send") should be cloned to all
            if (data.watchonly_wallet) {
                LOCK(data.watchonly_wallet->cs_wallet);
                // Add to the watchonly. Preserve the labels, purpose, and change-ness
                std::string label = addr_pair.second.GetLabel();
                data.watchonly_wallet->m_address_book[addr_pair.first].purpose = addr_pair.second.purpose;
                if (!addr_pair.second.IsChange()) {
                    data.watchonly_wallet->m_address_book[addr_pair.first].SetLabel(label);
                }
            }
            if (data.solvable_wallet) {
                LOCK(data.solvable_wallet->cs_wallet);
                // Add to the solvable. Preserve the labels, purpose, and change-ness
                std::string label = addr_pair.second.GetLabel();
                data.solvable_wallet->m_address_book[addr_pair.first].purpose = addr_pair.second.purpose;
                if (!addr_pair.second.IsChange()) {
                    data.solvable_wallet->m_address_book[addr_pair.first].SetLabel(label);
                }
            }
        }
    }

    // Persist added address book entries (labels, purpose) for watchonly and solvable wallets
    auto persist_address_book = [](const CWallet& wallet) {
        LOCK(wallet.cs_wallet);
        WalletBatch batch{wallet.GetDatabase()};
        for (const auto& [destination, addr_book_data] : wallet.m_address_book) {
            auto address{EncodeDestination(destination)};
            std::optional<std::string> label = addr_book_data.IsChange() ? std::nullopt : std::make_optional(addr_book_data.GetLabel());
            // don't bother writing default values (unknown purpose)
            if (addr_book_data.purpose) batch.WritePurpose(address, PurposeToString(*addr_book_data.purpose));
            if (label) batch.WriteName(address, *label);
        }
    };
    if (data.watchonly_wallet) persist_address_book(*data.watchonly_wallet);
    if (data.solvable_wallet) persist_address_book(*data.solvable_wallet);

    // Remove the things to delete
    if (dests_to_delete.size() > 0) {
        for (const auto& dest : dests_to_delete) {
            if (!DelAddressBook(dest)) {
                error = _("Error: Unable to remove watchonly address book data");
                return false;
            }
        }
    }

    // Connect the SPKM signals
    ConnectScriptPubKeyManNotifiers();
    NotifyCanGetAddressesChanged();

    WalletLogPrintf("Wallet migration complete.\n");

    return true;
}

bool CWallet::CanGrindR() const
{
    return !IsWalletFlagSet(WALLET_FLAG_EXTERNAL_SIGNER);
}

bool DoMigration(CWallet& wallet, WalletContext& context, bilingual_str& error, MigrationResult& res) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    AssertLockHeld(wallet.cs_wallet);

    // Get all of the descriptors from the legacy wallet
    std::optional<MigrationData> data = wallet.GetDescriptorsForLegacy(error);
    if (data == std::nullopt) return false;

    // Create the watchonly and solvable wallets if necessary
    if (data->watch_descs.size() > 0 || data->solvable_descs.size() > 0) {
        DatabaseOptions options;
        options.require_existing = false;
        options.require_create = true;
        options.require_format = DatabaseFormat::SQLITE;

        WalletContext empty_context;
        empty_context.args = context.args;

        // Make the wallets
        options.create_flags = WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_BLANK_WALLET | WALLET_FLAG_DESCRIPTORS;
        if (wallet.IsWalletFlagSet(WALLET_FLAG_AVOID_REUSE)) {
            options.create_flags |= WALLET_FLAG_AVOID_REUSE;
        }
        if (wallet.IsWalletFlagSet(WALLET_FLAG_KEY_ORIGIN_METADATA)) {
            options.create_flags |= WALLET_FLAG_KEY_ORIGIN_METADATA;
        }
        if (data->watch_descs.size() > 0) {
            wallet.WalletLogPrintf("Making a new watchonly wallet containing the watched scripts\n");

            DatabaseStatus status;
            std::vector<bilingual_str> warnings;
            std::string wallet_name = wallet.GetName() + "_watchonly";
            std::unique_ptr<WalletDatabase> database = MakeWalletDatabase(wallet_name, options, status, error);
            if (!database) {
                error = strprintf(_("Wallet file creation failed: %s"), error);
                return false;
            }

            data->watchonly_wallet = CWallet::Create(empty_context, wallet_name, std::move(database), options.create_flags, error, warnings);
            if (!data->watchonly_wallet) {
                error = _("Error: Failed to create new watchonly wallet");
                return false;
            }
            res.watchonly_wallet = data->watchonly_wallet;
            LOCK(data->watchonly_wallet->cs_wallet);

            // Parse the descriptors and add them to the new wallet
            for (const auto& [desc_str, creation_time] : data->watch_descs) {
                // Parse the descriptor
                FlatSigningProvider keys;
                std::string parse_err;
                std::unique_ptr<Descriptor> desc = Parse(desc_str, keys, parse_err, /* require_checksum */ true);
                assert(desc); // It shouldn't be possible to have the LegacyScriptPubKeyMan make an invalid descriptor
                assert(!desc->IsRange()); // It shouldn't be possible to have LegacyScriptPubKeyMan make a ranged watchonly descriptor

                // Add to the wallet
                WalletDescriptor w_desc(std::move(desc), creation_time, 0, 0, 0);
                data->watchonly_wallet->AddWalletDescriptor(w_desc, keys, "", false);
            }

            // Add the wallet to settings
            UpdateWalletSetting(*context.chain, wallet_name, /*load_on_startup=*/true, warnings);
        }
        if (data->solvable_descs.size() > 0) {
            wallet.WalletLogPrintf("Making a new watchonly wallet containing the unwatched solvable scripts\n");

            DatabaseStatus status;
            std::vector<bilingual_str> warnings;
            std::string wallet_name = wallet.GetName() + "_solvables";
            std::unique_ptr<WalletDatabase> database = MakeWalletDatabase(wallet_name, options, status, error);
            if (!database) {
                error = strprintf(_("Wallet file creation failed: %s"), error);
                return false;
            }

            data->solvable_wallet = CWallet::Create(empty_context, wallet_name, std::move(database), options.create_flags, error, warnings);
            if (!data->solvable_wallet) {
                error = _("Error: Failed to create new watchonly wallet");
                return false;
            }
            res.solvables_wallet = data->solvable_wallet;
            LOCK(data->solvable_wallet->cs_wallet);

            // Parse the descriptors and add them to the new wallet
            for (const auto& [desc_str, creation_time] : data->solvable_descs) {
                // Parse the descriptor
                FlatSigningProvider keys;
                std::string parse_err;
                std::unique_ptr<Descriptor> desc = Parse(desc_str, keys, parse_err, /* require_checksum */ true);
                assert(desc); // It shouldn't be possible to have the LegacyScriptPubKeyMan make an invalid descriptor
                assert(!desc->IsRange()); // It shouldn't be possible to have LegacyScriptPubKeyMan make a ranged watchonly descriptor

                // Add to the wallet
                WalletDescriptor w_desc(std::move(desc), creation_time, 0, 0, 0);
                data->solvable_wallet->AddWalletDescriptor(w_desc, keys, "", false);
            }

            // Add the wallet to settings
            UpdateWalletSetting(*context.chain, wallet_name, /*load_on_startup=*/true, warnings);
        }
    }

    // Add the descriptors to wallet, remove LegacyScriptPubKeyMan, and cleanup txs and address book data
    if (!wallet.ApplyMigrationData(*data, error)) {
        return false;
    }
    return true;
}

util::Result<MigrationResult> MigrateLegacyToDescriptor(const std::string& wallet_name, const SecureString& passphrase, WalletContext& context)
{
    MigrationResult res;
    bilingual_str error;
    std::vector<bilingual_str> warnings;

    // If the wallet is still loaded, unload it so that nothing else tries to use it while we're changing it
    if (auto wallet = GetWallet(context, wallet_name)) {
        if (!RemoveWallet(context, wallet, /*load_on_start=*/std::nullopt, warnings)) {
            return util::Error{_("Unable to unload the wallet before migrating")};
        }
        UnloadWallet(std::move(wallet));
    }

    // Load the wallet but only in the context of this function.
    // No signals should be connected nor should anything else be aware of this wallet
    WalletContext empty_context;
    empty_context.args = context.args;
    DatabaseOptions options;
    options.require_existing = true;
    DatabaseStatus status;
    std::unique_ptr<WalletDatabase> database = MakeWalletDatabase(wallet_name, options, status, error);
    if (!database) {
        return util::Error{Untranslated("Wallet file verification failed.") + Untranslated(" ") + error};
    }

    // Make the local wallet
    std::shared_ptr<CWallet> local_wallet = CWallet::Create(empty_context, wallet_name, std::move(database), options.create_flags, error, warnings);
    if (!local_wallet) {
        return util::Error{Untranslated("Wallet loading failed.") + Untranslated(" ") + error};
    }

    // Before anything else, check if there is something to migrate.
    if (!local_wallet->GetLegacyScriptPubKeyMan()) {
        return util::Error{_("Error: This wallet is already a descriptor wallet")};
    }

    // Make a backup of the DB
    fs::path this_wallet_dir = fs::absolute(fs::PathFromString(local_wallet->GetDatabase().Filename())).parent_path();
    fs::path backup_filename = fs::PathFromString(strprintf("%s-%d.legacy.bak", wallet_name, GetTime()));
    fs::path backup_path = this_wallet_dir / backup_filename;
    if (!local_wallet->BackupWallet(fs::PathToString(backup_path))) {
        return util::Error{_("Error: Unable to make a backup of your wallet")};
    }
    res.backup_path = backup_path;

    bool success = false;
    {
        LOCK(local_wallet->cs_wallet);

        // Unlock the wallet if needed
        if (local_wallet->IsLocked() && !local_wallet->Unlock(passphrase)) {
            if (passphrase.find('\0') == std::string::npos) {
                return util::Error{Untranslated("Error: Wallet decryption failed, the wallet passphrase was not provided or was incorrect.")};
            } else {
                return util::Error{Untranslated("Error: Wallet decryption failed, the wallet passphrase entered was incorrect. "
                                                "The passphrase contains a null character (ie - a zero byte). "
                                                "If this passphrase was set with a version of this software prior to 25.0, "
                                                "please try again with only the characters up to — but not including — "
                                                "the first null character.")};
            }
        }

        // First change to using SQLite
        if (!local_wallet->MigrateToSQLite(error)) return util::Error{error};

        // Do the migration, and cleanup if it fails
        success = DoMigration(*local_wallet, context, error, res);
    }

    // In case of reloading failure, we need to remember the wallet dirs to remove
    // Set is used as it may be populated with the same wallet directory paths multiple times,
    // both before and after reloading. This ensures the set is complete even if one of the wallets
    // fails to reload.
    std::set<fs::path> wallet_dirs;
    if (success) {
        // Migration successful, unload all wallets locally, then reload them.
        const auto& reload_wallet = [&](std::shared_ptr<CWallet>& to_reload) {
            assert(to_reload.use_count() == 1);
            std::string name = to_reload->GetName();
            wallet_dirs.insert(fs::PathFromString(to_reload->GetDatabase().Filename()).parent_path());
            to_reload.reset();
            to_reload = LoadWallet(context, name, /*load_on_start=*/std::nullopt, options, status, error, warnings);
            return to_reload != nullptr;
        };
        // Reload the main wallet
        success = reload_wallet(local_wallet);
        res.wallet = local_wallet;
        res.wallet_name = wallet_name;
        if (success && res.watchonly_wallet) {
            // Reload watchonly
            success = reload_wallet(res.watchonly_wallet);
        }
        if (success && res.solvables_wallet) {
            // Reload solvables
            success = reload_wallet(res.solvables_wallet);
        }
    }
    if (!success) {
        // Migration failed, cleanup
        // Copy the backup to the actual wallet dir
        fs::path temp_backup_location = fsbridge::AbsPathJoin(GetWalletDir(), backup_filename);
        fs::copy_file(backup_path, temp_backup_location, fs::copy_options::none);

        // Make list of wallets to cleanup
        std::vector<std::shared_ptr<CWallet>> created_wallets;
        if (local_wallet) created_wallets.push_back(std::move(local_wallet));
        if (res.watchonly_wallet) created_wallets.push_back(std::move(res.watchonly_wallet));
        if (res.solvables_wallet) created_wallets.push_back(std::move(res.solvables_wallet));

        // Get the directories to remove after unloading
        for (std::shared_ptr<CWallet>& w : created_wallets) {
            wallet_dirs.emplace(fs::PathFromString(w->GetDatabase().Filename()).parent_path());
        }

        // Unload the wallets
        for (std::shared_ptr<CWallet>& w : created_wallets) {
            if (w->HaveChain()) {
                // Unloading for wallets that were loaded for normal use
                if (!RemoveWallet(context, w, /*load_on_start=*/false)) {
                    error += _("\nUnable to cleanup failed migration");
                    return util::Error{error};
                }
                UnloadWallet(std::move(w));
            } else {
                // Unloading for wallets in local context
                assert(w.use_count() == 1);
                w.reset();
            }
        }

        // Delete the wallet directories
        for (const fs::path& dir : wallet_dirs) {
            fs::remove_all(dir);
        }

        // Restore the backup
        DatabaseStatus status;
        std::vector<bilingual_str> warnings;
        if (!RestoreWallet(context, temp_backup_location, wallet_name, /*load_on_start=*/std::nullopt, status, error, warnings)) {
            error += _("\nUnable to restore backup of wallet.");
            return util::Error{error};
        }

        // Move the backup to the wallet dir
        fs::copy_file(temp_backup_location, backup_path, fs::copy_options::none);
        fs::remove(temp_backup_location);

        return util::Error{error};
    }
    return res;
}
} // namespace wallet
