// Copyright (c) 2018-2020 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/validation.h>
// SYSCOIN: post-quantum operator/root lifecycle dependencies.
#include <consensus/pq_migration_config.h>
#include <crypto/slhdsa/slhdsa.h>
#include <core_io.h>
#include <hash.h>
#include <init.h>
#include <messagesigner.h>
#include <rpc/server.h>
#include <rpc/server_util.h>
#include <util/moneystr.h>
#include <validation.h>

#include <random.h>
#include <wallet/coincontrol.h>
#include <script/descriptor.h>
#include <wallet/pq_key_schedule.h>
#include <wallet/spend.h>
#include <wallet/rpc/util.h>

#include <netbase.h>

#include <evo/specialtx.h>
#include <evo/providertx.h>
#include <evo/deterministicmns.h>
#include <evo/pq_providertx.h>
#include <evo/pq_owner_key.h>
#include <evo/pq_registry.h>
#include <governance/governancevote.h>

#include <llmq/pq_global_auth.h>
#include <llmq/pq_child_key_tree.h>

#include <masternode/masternodemeta.h>
#include <masternode/pq_operatorkeys.h>
#include <rpc/util.h>
#include <script/p2mr.h>
#include <rpc/blockchain.h>
#include <util/message.h>
#include <util/translation.h>
#include <node/context.h>
#include <node/transaction.h>
#include <wallet/rpc/spend.h>
#include <wallet/rpc/wallet.h>
#include <llmq/quorums_utils.h>
#include <common/args.h>
#include <index/txindex.h>
#include <support/cleanse.h>
#include <util/strencodings.h>
#include <util/string.h>

#include <algorithm>
#include <functional>
#include <limits>
#include <optional>
#include <span>
#include <utility>
#include <vector>
using namespace wallet;

// SYSCOIN: cleanse transient PQ operator and child-root secrets.
namespace {

class SensitiveBytesGuard final
{
public:
    explicit SensitiveBytesGuard(std::vector<unsigned char>& bytes) noexcept
        : m_bytes{bytes}
    {
    }

    ~SensitiveBytesGuard()
    {
        memory_cleanse(m_bytes.data(), m_bytes.size());
    }

    SensitiveBytesGuard(const SensitiveBytesGuard&) = delete;
    SensitiveBytesGuard& operator=(const SensitiveBytesGuard&) = delete;

private:
    std::vector<unsigned char>& m_bytes;
};

class SensitiveChainLockSeedGuard final
{
public:
    explicit SensitiveChainLockSeedGuard(
        llmq::pq::ChainLockMasterSeed& seed) noexcept
        : m_seed{seed}
    {
    }
    ~SensitiveChainLockSeedGuard()
    {
        memory_cleanse(m_seed.data(), m_seed.size());
    }

    SensitiveChainLockSeedGuard(const SensitiveChainLockSeedGuard&) = delete;
    SensitiveChainLockSeedGuard& operator=(
        const SensitiveChainLockSeedGuard&) = delete;

private:
    llmq::pq::ChainLockMasterSeed& m_seed;
};

// SYSCOIN: wallet RPCs carry WalletContext, so reach the owning node through
// the wallet chain interface instead of interpreting the RPC context as one.
static node::NodeContext& GetWalletNodeContext(const CWallet& wallet)
{
    node::NodeContext* const node{wallet.chain().context()};
    if (node == nullptr || node->chainman == nullptr) {
        throw JSONRPCError(RPC_INTERNAL_ERROR,
                           "Wallet node context is unavailable");
    }
    return *node;
}

} // namespace

static CKeyID ParsePubKeyIDFromAddress(const std::string& strAddress, const std::string& paramName)
{
    CTxDestination dest = DecodeDestination(strAddress);
    const WitnessV0KeyHash *keyID = std::get_if<WitnessV0KeyHash>(&dest);
    if (!keyID) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("%s must be a valid P2PWKH address, not %s", paramName, strAddress));
    }
    return ToKeyID(*keyID);
}

// SYSCOIN: PQ operator/root parsing and fixed-depth commitment construction.
static slhdsa::SecretKey ParseSLHSecretKey(const std::string& hex_key,
                                           const std::string& param_name)
{
    if (!IsHex(hex_key) || hex_key.size() != slhdsa::SECRET_KEY_SIZE * 2) {
        throw JSONRPCError(
            RPC_INVALID_PARAMETER,
            strprintf("%s must be an exactly %u-byte SLH-DSA-SHAKE-128s secret key",
                      param_name, slhdsa::SECRET_KEY_SIZE));
    }
    auto bytes = ParseHex(hex_key);
    const SensitiveBytesGuard cleanse_bytes{bytes};
    auto key = slhdsa::ImportSecretKey(bytes);
    if (!key) {
        throw JSONRPCError(RPC_INVALID_PARAMETER,
                           strprintf("%s is not a valid SLH-DSA secret key",
                                     param_name));
    }
    return std::move(*key);
}

static void ParseChainLockMasterSeed(
    const std::string& hex_seed,
    llmq::pq::ChainLockMasterSeed& output)
{
    if (!IsHex(hex_seed) ||
        hex_seed.size() != llmq::pq::CHAINLOCK_MASTER_SEED_SIZE * 2) {
        throw JSONRPCError(
            RPC_INVALID_PARAMETER,
            strprintf("chainlockSeed must be an exactly %u-byte independent ChainLock seed",
                      llmq::pq::CHAINLOCK_MASTER_SEED_SIZE));
    }
    auto bytes = ParseHex(hex_seed);
    const bool valid = llmq::pq::ImportChainLockMasterSeed(bytes, output);
    memory_cleanse(bytes.data(), bytes.size());
    if (!valid) {
        throw JSONRPCError(RPC_INVALID_PARAMETER,
                           "chainlockSeed must not be all zero");
    }
}

static llmq::pq::ChildKeyTreeCommitment BuildChildKeyTreeCommitment(
    const llmq::pq::ChainLockMasterSeed& chainlock_seed,
    const uint256& pro_tx_hash,
    uint32_t generation,
    uint32_t first_epoch)
{
    if (!llmq::pq::IsValidChildKeyTreeGeneration(generation)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER,
                           "Child-key tree generation is outside the consensus range");
    }
    const auto tree_id{llmq::pq::GetChildKeyTreeId(
        Params().GetConsensus().hashGenesisBlock, pro_tx_hash, generation,
        first_epoch)};
    if (!tree_id) {
        throw JSONRPCError(RPC_INVALID_PARAMETER,
                           "Unable to derive the child-key tree ID");
    }
    uint256 fixture_root;
    const bool use_test_stub{
        gArgs.GetBoolArg("-pqoperatorcommitmentteststub", false)};
    const std::string fixture{
        gArgs.GetArg("-pqoperatorcommitmenttestfixture", "")};
    const bool verify_fixture{
        gArgs.GetBoolArg("-pqoperatorcommitmenttestfixtureverify", false)};
    if (fixture.empty() && verify_fixture) {
        throw JSONRPCError(
            RPC_INVALID_PARAMETER,
            "-pqoperatorcommitmenttestfixtureverify requires a fixture");
    }
    if (use_test_stub && (!fixture.empty() || verify_fixture ||
                          Params().GetChainType() != ChainType::REGTEST ||
                          !Params().MineBlocksOnDemand() ||
                          !gArgs.GetBoolArg("-pqfinalitypreparation", false))) {
        throw JSONRPCError(
            RPC_INVALID_PARAMETER,
            "PQ operator commitment test stubs require preparation-only "
            "mine-on-demand regtest and no exact fixture");
    }
    if (!fixture.empty()) {
        // SYSCOIN: Low-core CI exercises the real registration signatures and
        // state transition with a production-generated commitment. Only the
        // 65,536-leaf expansion is substituted, and only on isolated regtest.
        if (Params().GetChainType() != ChainType::REGTEST ||
            !Params().MineBlocksOnDemand()) {
            throw JSONRPCError(
                RPC_INVALID_PARAMETER,
                "-pqoperatorcommitmenttestfixture is restricted to "
                "mine-on-demand regtest");
        }
        const auto fields{SplitString(fixture, ':')};
        if (fields.size() != 6 ||
            !IsHex(fields[0]) || fields[0].size() != 64 ||
            !IsHex(fields[1]) || fields[1].size() != 64 ||
            !IsHex(fields[2]) || fields[2].size() != 64 ||
            !IsHex(fields[5]) || fields[5].size() != 64) {
            throw JSONRPCError(
                RPC_INVALID_PARAMETER,
                "Malformed PQ operator commitment test fixture");
        }
        uint32_t fixture_generation;
        uint32_t fixture_first_epoch;
        if (!ParseUInt32(fields[3], &fixture_generation) ||
            !ParseUInt32(fields[4], &fixture_first_epoch)) {
            throw JSONRPCError(
                RPC_INVALID_PARAMETER,
                "Malformed PQ operator commitment test fixture schedule");
        }
        if (uint256S(fields[1]) != Hash(chainlock_seed) ||
            fixture_generation != generation ||
            fixture_first_epoch != first_epoch ||
            uint256S(fields[0]) != Params().GetConsensus().hashGenesisBlock) {
            throw JSONRPCError(
                RPC_INVALID_PARAMETER,
                "PQ operator commitment test fixture does not match the "
                "requested seed or schedule");
        }
        fixture_root = uint256S(fields[5]);
        if (uint256S(fields[2]) != *tree_id || fixture_root.IsNull()) {
            throw JSONRPCError(
                RPC_INVALID_PARAMETER,
                "PQ operator commitment test fixture has the wrong tree ID "
                "or a null root");
        }
    }

    const llmq::pq::ChildKeyTreeConfig config{
        Params().GetConsensus().hashGenesisBlock,
        *tree_id,
        generation,
        first_epoch,
        llmq::pq::CHILD_KEY_TREE_DEPTH,
    };
    if (use_test_stub) {
        // The broad governance/MN suite exercises global-key authorization and
        // registry transitions, not child signing. A domain-separated fake
        // root keeps those tests from multiplying the production 65,536-leaf
        // build across every parallel test process.
        CHashWriter writer{SER_GETHASH, 0};
        writer << std::string{"SYS_PQ_OPERATOR_TEST_STUB_V1"}
               << config.genesis_hash << config.tree_id << config.generation
               << config.first_epoch << config.depth;
        fixture_root = writer.GetHash();
        if (fixture_root.IsNull()) {
            throw JSONRPCError(RPC_INTERNAL_ERROR,
                               "Generated PQ operator test root is null");
        }
    }
    std::optional<llmq::pq::ChildKeyTree> tree;
    if (fixture_root.IsNull() || verify_fixture) {
        tree = llmq::pq::ChildKeyTree::Build(
            chainlock_seed, config,
            llmq::pq::DefaultChildKeyTreeWorkerCount());
        if (!tree) {
            throw JSONRPCError(
                RPC_INTERNAL_ERROR,
                "Failed to build the fixed-depth scheduled SHRINCS public-key tree");
        }
        if (verify_fixture && tree->GetRoot() != fixture_root) {
            throw JSONRPCError(
                RPC_INTERNAL_ERROR,
                strprintf("PQ operator commitment test fixture root %s does "
                          "not match production builder root %s",
                          fixture_root.ToString(),
                          tree->GetRoot().ToString()));
        }
    }

    llmq::pq::ChildKeyTreeCommitment commitment;
    commitment.generation = generation;
    commitment.first_epoch = first_epoch;
    commitment.tree_id = *tree_id;
    commitment.root = fixture_root.IsNull() ? tree->GetRoot() : fixture_root;
    if (!commitment.IsStructurallyValid()) {
        throw JSONRPCError(RPC_INTERNAL_ERROR,
                           "Generated scheduled SHRINCS child-key commitment is invalid");
    }
    if (tree) {
        // A co-located operator can open this exact public tree when its registration becomes active.
        const auto path{llmq::pq::ChildKeyTreeCachePath(
            gArgs.GetDataDirNet() / llmq::pq::CHILD_KEY_TREE_CACHE_DIRECTORY, commitment)};
        if (!tree->Save(path)) {
            LogPrintf("Unable to persist public PQ registration tree %s\n", fs::PathToString(path));
        }
    }
    return commitment;
}

// SYSCOIN: post-quantum operator/root lifecycle.
static UniValue protx_generate_operator_keys()
{
    slhdsa::KeyGenerationSeed global_seed{};
    llmq::pq::ChainLockMasterSeed chainlock_seed{};
    GetStrongRandBytesChunked(global_seed);
    GetStrongRandBytes(chainlock_seed);
    auto global_key = slhdsa::GenerateSecretKey(global_seed);
    memory_cleanse(global_seed.data(), global_seed.size());
    if (!global_key) {
        memory_cleanse(chainlock_seed.data(), chainlock_seed.size());
        throw JSONRPCError(RPC_INTERNAL_ERROR,
                           "Failed to generate SLH-DSA operator key");
    }
    std::array<uint8_t, slhdsa::SECRET_KEY_SIZE> encoded_global{};
    if (!global_key->Export(encoded_global)) {
        memory_cleanse(encoded_global.data(), encoded_global.size());
        memory_cleanse(chainlock_seed.data(), chainlock_seed.size());
        throw JSONRPCError(RPC_INTERNAL_ERROR,
                           "Failed to export SLH-DSA operator key");
    }
    UniValue result{UniValue::VOBJ};
    result.pushKV("operatorKey", HexStr(encoded_global));
    result.pushKV("chainlockSeed", HexStr(chainlock_seed));
    memory_cleanse(encoded_global.data(), encoded_global.size());
    memory_cleanse(chainlock_seed.data(), chainlock_seed.size());
    return result;
}

// SYSCOIN: gate PQ-only provider RPCs at their consensus boundaries.
static void EnsurePQProviderRPCActive(int current_height)
{
    const auto& consensus = Params().GetConsensus();
    if (Consensus::CheckPQActivationConfiguration(consensus) !=
            Consensus::PQActivationResult::VALID ||
        current_height + 1 < consensus.nPQActivationHeight) {
        throw JSONRPCError(
            RPC_MISC_ERROR,
            "Post-quantum provider RPCs require PQ activation at the next block height");
    }
}

// SYSCOIN: Provider registration follows the next block's consensus era.
// Public pre-activation callers must still supply their legacy operator key;
// preparation-only regtest may synthesize opaque bytes because no legacy BLS
// operation is performed and the key exists only to build migration history.
static void ConfigureProviderRegistrationForNextBlock(
    CProRegTx& payload,
    int current_height,
    const std::string& legacy_operator_public_key)
{
    const auto replay{Consensus::CheckPQLegacyReplay(
        Params().GetConsensus(), current_height + 1)};
    if (replay == Consensus::PQLegacyReplayResult::INVALID_CONFIGURATION) {
        throw JSONRPCError(RPC_MISC_ERROR,
                           "Invalid post-quantum activation configuration");
    }
    if (replay == Consensus::PQLegacyReplayResult::RETIRED) {
        EnsurePQProviderRPCActive(current_height);
        if (!legacy_operator_public_key.empty()) {
            throw JSONRPCError(
                RPC_INVALID_PARAMETER,
                "legacyOperatorPubKey must be empty after PQ activation");
        }
        payload.nVersion = CProRegTx::PQ_VERSION;
        return;
    }

    payload.nVersion = CProRegTx::GetVersion(
        llmq::CLLMQUtils::IsV19Active(current_height));
    std::vector<unsigned char> encoded;
    if (!legacy_operator_public_key.empty()) {
        if (!IsHex(legacy_operator_public_key)) {
            throw JSONRPCError(RPC_INVALID_PARAMETER,
                               "legacyOperatorPubKey must be hexadecimal");
        }
        encoded = ParseHex(legacy_operator_public_key);
    } else {
        if (Params().GetChainType() != ChainType::REGTEST ||
            !Params().MineBlocksOnDemand() ||
            !gArgs.GetBoolArg("-pqfinalitypreparation", false)) {
            throw JSONRPCError(
                RPC_INVALID_PARAMETER,
                "legacyOperatorPubKey is required before PQ activation");
        }
        encoded.resize(CLegacyBLSPublicKey::SERIALIZED_SIZE);
        GetStrongRandBytesChunked(encoded);
        encoded.front() |= 1U;
    }
    if (!payload.pubKeyOperator.SetBytes(encoded) ||
        !payload.pubKeyOperator.IsValid()) {
        throw JSONRPCError(
            RPC_INVALID_PARAMETER,
            strprintf("legacyOperatorPubKey must encode exactly %u nonzero bytes",
                      static_cast<unsigned>(
                          CLegacyBLSPublicKey::SERIALIZED_SIZE)));
    }
}

// SYSCOIN: the registration payout is stored in its payload, outside the wallet's recipient checks.
static void CheckProviderPayoutActivation(const CScript& payout, int next_height)
{
    if (p2mr::IsOutput(payout) && !p2mr::IsActive(Params().GetConsensus().nPQPreparationHeight, next_height)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "P2MR payout is not active at the next block height");
    }
}

static CTxDestination RegistrationFundingDestination(const CTxDestination& payout, const UniValue& fund_address)
{
    if (fund_address.isNull() || fund_address.get_str().empty()) return payout;
    const auto destination{DecodeDestination(fund_address.get_str())};
    if (!IsValidDestination(destination)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid Syscoin address: " + fund_address.get_str());
    }
    return destination;
}

static llmq::pq::RoleCommitment ParseAuthorityAddress(const std::string& address,
                                                       bool allow_voting_revocation = false)
{
    if (allow_voting_revocation && (address == "revoke" || address == std::string(64, '0'))) return {};
    const auto root{DecodeP2MRAddress(address)};
    if (!root || root->IsNull()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected a nonzero P2MR address for this network");
    }
    llmq::pq::RoleCommitment commitment{};
    std::copy(root->begin(), root->end(), commitment.begin());
    return commitment;
}

static std::optional<uint256> LocalCollateralCommitment(const CWallet& wallet, const uint256& root, bool include_bound = true)
{
    const auto& genesis{Params().GetConsensus().hashGenesisBlock};
    for (const auto& key : wallet.ListPQKeys()) {
        if (key.roles != static_cast<uint8_t>(PQKeyRole::COLLATERAL)) continue;
        const auto commitment{p2mr::KeyCommitment(genesis, key.public_key)};
        if (p2mr::CollateralRoot(genesis, commitment) == root) return commitment;
        if (include_bound) {
            const auto bootstrap{wallet.CollateralBootstrapOwner(key.public_key)};
            if (bootstrap && p2mr::BoundCollateralRoot(genesis, commitment, *bootstrap) == root) return commitment;
        }
    }
    return std::nullopt;
}

// SYSCOIN: a cold wallet can share its public policy opening while staying offline.
static uint256 ResolveCollateralCommitment(const CWallet& wallet, const uint256& root,
                                           const UniValue& supplied_commitment)
{
    const auto& genesis{Params().GetConsensus().hashGenesisBlock};
    if (!supplied_commitment.isNull() && !supplied_commitment.get_str().empty()) {
        const auto commitment{ParseHashV(supplied_commitment, "collateralKeyCommitment")};
        if (commitment.IsNull() || p2mr::CollateralRoot(genesis, commitment) != root) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Collateral key commitment does not match the collateral address");
        }
        return commitment;
    }
    if (auto commitment{LocalCollateralCommitment(wallet, root, /*include_bound=*/false)}) return *commitment;
    throw JSONRPCError(RPC_INVALID_PARAMETER, "Supply collateralKeyCommitment from the cold wallet for this collateral address");
}

static void ConfigureProviderVotingKey(CProRegTx& payload, const std::string& voting_key)
{
    payload.keyIDVoting = payload.keyIDOwner;
    if (payload.nVersion == CProRegTx::PQ_VERSION) {
        payload.pqVotingCommitment = ParseAuthorityAddress(voting_key);
    } else if (!voting_key.empty()) {
        payload.keyIDVoting = ParsePubKeyIDFromAddress(voting_key, "voting address");
    }
}

// SYSCOIN: new PQ registrations use an independent wallet-held SLH owner.
static void ConfigureProviderOwnerKey(CProRegTx& payload, const std::string& owner)
{
    if (payload.nVersion == CProRegTx::PQ_VERSION) {
        constexpr std::string_view prefix{"shrincs-sha256:"};
        if (owner.starts_with(prefix)) payload.nMode = CProRegTx::SHRINCS_FUNDED_COLLATERAL;
        payload.pqOwnerCommitment = ParseAuthorityAddress(owner.starts_with(prefix) ? owner.substr(prefix.size()) : owner);
        payload.keyIDOwner = {};
    } else {
        payload.keyIDOwner = ParsePubKeyIDFromAddress(owner, "owner address");
    }
}

// A valid payment address cannot be opened under the owner or voting domain.
static bool IsLocalPaymentAddress(const CWallet& wallet, const llmq::pq::RoleCommitment& commitment)
{
    LOCK(wallet.cs_wallet);
    return wallet.IsPaymentP2MRScript(CScript{} << OP_2 << ToByteVector(commitment));
}

static void CheckLocalOwnerCommitment(const CWallet& wallet, const slhdsa::PublicKey& commitment, std::optional<uint8_t> suite = {})
{
    if (llmq::pq::IsNullOwnerPublicKey(commitment)) return;
    if (suite) {
        const auto master{wallet.KnownOwnerMaster(commitment)};
        if (master && (wallet.HasOwnerKey(*master) != (*suite == p2mr::SLH_LEAF_VERSION)))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Owner address suite mismatch; prefix a SHRINCS owner address with shrincs-sha256:");
    }
    if (IsLocalPaymentAddress(wallet, commitment)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "A payment address cannot serve as the owner address");
    }
    if (wallet.HasIssuedOwnerCommitment(commitment)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "This owner commitment was already used. Supply a fresh P2MR address from protx_generate_owner_key.");
    }
    if (wallet.FindAuthorityOpening(PQKeyRole::VOTING, commitment)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "A voting commitment cannot serve as the owner address");
    }
    if (LocalCollateralCommitment(wallet, uint256{commitment})) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "A collateral address cannot serve as the owner address");
    }
}

static void CheckLocalVotingAddress(const CWallet& wallet, const slhdsa::PublicKey& commitment)
{
    if (llmq::pq::IsNullVotingPublicKey(commitment)) return;
    if (IsLocalPaymentAddress(wallet, commitment) || wallet.KnownOwnerMaster(commitment) || LocalCollateralCommitment(wallet, uint256{commitment})) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Use a separate P2MR voting address from protx_generate_voting_key");
    }
}

static void SelectOwnerSuccessor(const PreparedOwnerKey& signer, const slhdsa::PublicKey& current,
                                 slhdsa::PublicKey& next, uint256& nonce)
{
    if (llmq::pq::IsNullOwnerPublicKey(next)) {
        next = signer.successor_commitment;
        nonce = signer.successor_nonce;
    } else {
        nonce.SetNull();
    }
    if (next == current) throw JSONRPCError(RPC_INVALID_PARAMETER, "The next owner commitment must be fresh");
}

// Use the same contextual checks as mempool admission before exposing a signing key.
// The input signatures and final owner signature are verified on submission.
static void CheckUnsignedRegistrar(const CWallet& wallet, const CMutableTransaction& tx,
                                   const CProUpRegTx& payload)
{
    CMutableTransaction unsigned_tx{tx};
    SetTxPayload(unsigned_tx, payload);
    auto& chainman{*GetWalletNodeContext(wallet).chainman};
    TxValidationState state;
    LOCK(cs_main);
    if (!CheckProUpRegTx(CTransaction{unsigned_tx}, chainman.ActiveTip(), state, chainman.ActiveChainstate().CoinsTip(),
                         /*fJustCheck=*/true, /*check_sigs=*/false, SpecialTxValidationContext::MEMPOOL_PRECHECK)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, state.ToString());
    }
}

static void SignRegistrarOwner(CWallet& wallet, const CDeterministicMN& dmn,
                               const CMutableTransaction& tx, CProUpRegTx& payload)
{
    const auto& state{*dmn.pdmnState};
    payload.vchSig.clear();
    CheckLocalOwnerCommitment(wallet, payload.pqOwnerCommitment, payload.NextOwnerSuite());
    if (state.pqOwnerKey.HasActiveKey()) {
        PreparedOwnerKey signer;
        std::string error;
        if (!wallet.PrepareOwnerKey(state.pqOwnerKey.commitment, payload.proTxHash, state.pqOwnerKey.key_version, state.pqOwnerKey.derivation_nonce, signer, error, dmn.collateralOutpoint, state.pqOwnerKey.suite)) {
            throw JSONRPCError(RPC_WALLET_ERROR, error);
        }
        payload.pqOwnerLeafVersion = state.pqOwnerKey.suite;
        payload.pqOwnerOpening = signer.opening;
        payload.shrincsOwnerOpening = signer.shrincs_opening;
        const bool shrincs{payload.pqOwnerLeafVersion == shrincs_dev::OWNER_SUITE};
        if (shrincs && llmq::pq::IsNullOwnerPublicKey(payload.pqOwnerCommitment)) payload.nMode |= CProUpRegTx::SHRINCS_SUCCESSOR;
        SelectOwnerSuccessor(signer, state.pqOwnerKey.commitment, payload.pqOwnerCommitment, payload.pqOwnerDerivationNonce);
        if (state.pqOwnerKey.suite == p2mr::SLH_LEAF_VERSION && llmq::pq::VotingAuthorityCommitment(Params().GetConsensus().hashGenesisBlock, signer.opening) == state.pqVotingKey.commitment) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Owner update would reveal the registered voting key");
        }
        if (state.pqOwnerKey.suite == shrincs_dev::OWNER_SUITE) {
            payload.vchSig.assign(5777, 0);
            payload.vchSig.front() = 255;
        }
        CheckUnsignedRegistrar(wallet, tx, payload);
        slhdsa::Signature signature{};
        const auto digest{GetProUpRegOwnerAuthorizationHash(Params().GetConsensus().hashGenesisBlock, payload)};
        if (state.pqOwnerKey.suite == shrincs_dev::OWNER_SUITE ? !wallet.SignShrincsOwner(signer, digest, false, payload.vchSig, error) : !wallet.SignPreparedOwner(signer, digest, llmq::pq::PQ_OWNER_UPDATE_CONTEXT, signature, error)) {
            throw JSONRPCError(RPC_WALLET_ERROR, error);
        }
        if (!wallet.RecordOwnerAuthorization(state.pqOwnerKey.commitment, payload.pqOwnerCommitment, signer, error)) {
            throw JSONRPCError(RPC_WALLET_ERROR, error);
        }
        if (state.pqOwnerKey.suite == p2mr::SLH_LEAF_VERSION) payload.vchSig.assign(signature.begin(), signature.end());
    } else {
        CKey key;
        if (!wallet.GetKey(state.keyIDOwner, key)) {
            throw JSONRPCError(RPC_WALLET_ERROR, "The masternode owner key is not in this wallet");
        }
        CheckUnsignedRegistrar(wallet, tx, payload);
        // The legacy owner authorizes first enrollment with the same registrar digest.
        const auto digest{GetProUpRegOwnerAuthorizationHash(Params().GetConsensus().hashGenesisBlock, payload)};
        if (!CHashSigner::SignHash(digest, key, payload.vchSig)) {
            throw JSONRPCError(RPC_WALLET_ERROR, "Failed to sign owner authorization");
        }
    }
}

static void EnsurePQPreparationRPCActive(int current_height)
{
    llmq::pq::PQRegistryConfig config;
    if (llmq::pq::GetPQRegistryConfig(Params().GetConsensus(), config) !=
            llmq::pq::PQRegistryDeploymentResult::VALID ||
        current_height + 1 < config.preparation_height) {
        throw JSONRPCError(
            RPC_MISC_ERROR,
            "PQ operator-key registration is not active at the next block height");
    }
}

static void RequireEnrolledOwnerAfterActivation(const CDeterministicMN& dmn, int tip_height)
{
    if (!dmn.pdmnState->pqOwnerKey.HasActiveKey() &&
        Consensus::CheckPQLegacyReplay(Params().GetConsensus(), tip_height + 1) == Consensus::PQLegacyReplayResult::RETIRED) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Enroll the PQ owner with protx_update_owner and wait for confirmation first");
    }
}

static uint32_t NextPQFirstMutableEpoch(node::NodeContext& node)
{
    LOCK(cs_main);
    const CBlockIndex* tip{node.chainman->ActiveTip()};
    if (tip == nullptr) {
        throw JSONRPCError(RPC_INTERNAL_ERROR,
                           "Active chain tip is unavailable");
    }
    EnsurePQPreparationRPCActive(tip->nHeight);
    llmq::pq::PQRegistryConfig config;
    if (llmq::pq::GetPQRegistryConfig(Params().GetConsensus(), config) !=
        llmq::pq::PQRegistryDeploymentResult::VALID) {
        throw JSONRPCError(RPC_INTERNAL_ERROR,
                           "PQ registry configuration is invalid");
    }
    const auto view{llmq::pq::DeriveOperatorKeyScheduleView(
        config.schedule, tip->nHeight + 1,
        config.registration_cutoff_blocks, config.future_horizon_epochs)};
    if (!view) {
        throw JSONRPCError(RPC_INTERNAL_ERROR,
                           "Unable to derive the next-block PQ key schedule");
    }
    return view->first_mutable_epoch;
}

static llmq::pq::ChildKeyTreeCommitment BuildCurrentChildKeyTreeCommitment(
    node::NodeContext& node,
    const llmq::pq::ChainLockMasterSeed& chainlock_seed,
    const uint256& pro_tx_hash,
    uint32_t generation)
{
    const auto commitment{BuildCurrentPQChildKeyCommitment(
        [&]() { return NextPQFirstMutableEpoch(node); },
        [&](uint32_t first_epoch) {
            return BuildChildKeyTreeCommitment(
                chainlock_seed, pro_tx_hash, generation, first_epoch);
        })};
    if (!commitment) {
        throw JSONRPCError(
            RPC_MISC_ERROR,
            "PQ registration cutoff changed repeatedly during child-key tree "
            "construction; retry the RPC");
    }
    return *commitment;
}

static void EnsureCurrentChildKeyCommitmentSchedule(
    node::NodeContext& node,
    const llmq::pq::ChildKeyTreeCommitment& commitment)
{
    if (commitment.first_epoch != NextPQFirstMutableEpoch(node)) {
        throw JSONRPCError(
            RPC_MISC_ERROR,
            "PQ registration cutoff changed during transaction preparation; "
            "retry the RPC");
    }
}

struct RegistrationFunding {
    bool use_p2mr_address{false};
    uint256 target_cold_commitment;
    std::set<COutPoint> required;
    bool IsExplicit() const { return use_p2mr_address || !required.empty(); }
};

template<typename SpecialTxPayload>
static int FundSpecialTx(wallet::CWallet& pwallet, CMutableTransaction& tx, const SpecialTxPayload& payload, const CTxDestination& fundDest,
                          const std::optional<std::pair<COutPoint, CTxOut>>& collateral = std::nullopt,
                          const std::string& collateral_descriptor = {}, const RegistrationFunding& funding = {}, bool bound_rollover = false)
{

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet.BlockUntilSyncedToCurrentChain();
    // An internally funded registration has a principal output before SetTxPayload.
    // Preserve its explicit funding policy. Fee-only inputs may use a PAYMENT address.
    const bool payment_fee_source{(tx.nVersion != CProRegTx::SPECIALTX_TYPE || tx.vout.empty()) &&
                                  p2mr::IsOutput(GetScriptForDestination(fundDest))};
    const bool selected_funding{funding.IsExplicit() || payment_fee_source};
    const auto registered{selected_funding ? deterministicMNManager->GetListAtChainTip() : CDeterministicMNList{}};
    {
        LOCK(pwallet.cs_wallet);

        CTxDestination nodest = CNoDestination();
        if (fundDest == nodest) {
            throw JSONRPCError(RPC_INTERNAL_ERROR, "No source of funds specified");
        }

        if (payment_fee_source && !pwallet.IsPaymentP2MRScript(GetScriptForDestination(fundDest))) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Use a wallet P2MR payment address for fees");
        }
        SetTxPayload(tx, payload);
        std::vector<CRecipient> vecSend;
        for (const auto& txOut : tx.vout) {
            CTxDestination dest;
            ExtractDestination(txOut.scriptPubKey, dest);
            CRecipient recipient = {dest, txOut.nValue, false};
            vecSend.push_back(recipient);
        }

        CCoinControl coinControl;
        if (selected_funding) coinControl.m_allow_other_inputs = false;
        coinControl.destChange = fundDest;
        if (!collateral_descriptor.empty()) {
            if (!collateral) throw JSONRPCError(RPC_INVALID_PARAMETER, "A collateral input descriptor requires a rollover");
            FlatSigningProvider provider;
            std::string error;
            std::vector<CScript> scripts;
            auto descriptor{Parse(collateral_descriptor, provider, error, /*require_checksum=*/true)};
            if (!descriptor || descriptor->IsRange() || !descriptor->IsSolvable() || !provider.keys.empty() ||
                !descriptor->Expand(0, provider, scripts, coinControl.m_external_provider) ||
                scripts.size() != 1 || scripts.front() != collateral->second.scriptPubKey) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Supply a public, fully specified descriptor for the registered collateral input");
            }
        }

        std::vector<COutput> vecOutputs;
        vecOutputs = AvailableCoins(pwallet).All();

        std::set<COutPoint> remaining{funding.required};
        for (const auto& out : vecOutputs) {
            if (remaining.erase(out.outpoint)) {
                if (!out.spendable || out.depth < 1 || registered.HasMNByCollateral(out.outpoint) ||
                    !pwallet.CanFundColdCollateral(out.txout.scriptPubKey, funding.target_cold_commitment)) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Selected funding must be independent, confirmed, unregistered wallet PAYMENT or unbound collateral");
                }
                coinControl.Select(out.outpoint);
                continue;
            }
            if (collateral && out.outpoint == collateral->first) continue;
            if (p2mr::IsOutput(out.txout.scriptPubKey) &&
                ((!funding.use_p2mr_address && !payment_fee_source) || registered.HasMNByCollateral(out.outpoint) ||
                 (payment_fee_source && (!out.spendable || out.depth < 1)))) continue;
            CTxDestination txDest;
            if (ExtractDestination(out.txout.scriptPubKey, txDest) && txDest == fundDest) {
                coinControl.Select(COutPoint(out.outpoint.hash, out.outpoint.n));
            }
        }

        if (!remaining.empty()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Selected funding outpoint is unavailable, locked or not in the wallet");
        if (!coinControl.HasSelected()) {
            throw JSONRPCError(RPC_INTERNAL_ERROR, "No funds at specified address");
        }
        // A rollover must preserve the old principal. Fees come exclusively
        // from the selected fee address. Keep the replacement at vout 0.
        if (collateral) {
            const auto& [outpoint, output]{*collateral};
            coinControl.m_allow_other_inputs = false;
            coinControl.m_version = tx.nVersion;
            coinControl.SelectExternal(outpoint, output);
            CTxDestination old_destination;
            ExtractDestination(output.scriptPubKey, old_destination);
            if (std::holds_alternative<PKHash>(old_destination)) {
                // Largest P2PKH scriptSig with a DER signature and uncompressed public key.
                coinControl.SetInputWeight(outpoint, (41 + 1 + 73 + 1 + 65) * WITNESS_SCALE_FACTOR + 1);
            } else if (std::holds_alternative<WitnessV0KeyHash>(old_destination)) {
                coinControl.SetInputWeight(outpoint, 41 * WITNESS_SCALE_FACTOR + 1 + 1 + 73 + 1 + 33);
            } else if (p2mr::IsOutput(output.scriptPubKey)) {
                coinControl.SetInputWeight(outpoint, bound_rollover ? p2mr::BOUND_COLLATERAL_INPUT_WEIGHT : p2mr::COLLATERAL_INPUT_WEIGHT);
            }
        }
        constexpr int RANDOM_CHANGE_POSITION = -1;
        CTransactionRef wtx;
        auto res = CreateTransaction(pwallet, vecSend, collateral ? static_cast<int>(vecSend.size()) : RANDOM_CHANGE_POSITION, coinControl, /*sign=*/!collateral && !selected_funding);
        if (!res) {
            throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, util::ErrorString(res).original);
        }
        auto &txr = *res;
        wtx = txr.tx;
        tx.vin = wtx->vin;
        tx.vout = wtx->vout;
        return txr.change_pos;
    }

}

template<typename SpecialTxPayload>
static void UpdateSpecialTxInputsHash(const CMutableTransaction& tx, SpecialTxPayload& payload)
{
    payload.inputsHash = CalcTxInputsHash(CTransaction(tx));
}

template<typename SpecialTxPayload>
static void SignSpecialTxPayloadByHash(const CMutableTransaction& tx, SpecialTxPayload& payload, const CKey& key)
{
    UpdateSpecialTxInputsHash(tx, payload);
    payload.vchSig.clear();

    uint256 hash = ::SerializeHash(payload);
    if (!CHashSigner::SignHash(hash, key, payload.vchSig)) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "failed to sign special tx");
    }
}

// SYSCOIN: canonical global-operator lookup and authorization helpers.
static llmq::pq::OperatorKeyState GetActivePQOperator(
    const CBlockIndex* tip,
    const CDeterministicMN& dmn,
    const llmq::pq::GlobalPublicKey& public_key)
{
    llmq::pq::PQRegistryReadView snapshot;
    std::string error;
    if (tip == nullptr || !deterministicMNManager->GetPQRegistryReadView(
                              tip, snapshot, error)) {
        throw JSONRPCError(RPC_INTERNAL_ERROR,
                           "Unable to read active PQ operator registry: " + error);
    }
    RequireEnrolledOwnerAfterActivation(dmn, tip->nHeight);
    const auto* state = snapshot.FindOperator(dmn.proTxHash);
    if (state == nullptr || !state->HasActiveGlobalKey() ||
        public_key != state->global_key.public_key) {
        throw JSONRPCError(
            RPC_INVALID_PARAMETER,
            "The SLH-DSA operator key is not the active registered global key");
    }
    return *state;
}

static llmq::pq::OperatorKeyState GetActivePQOperator(
    const CBlockIndex* tip,
    const CDeterministicMN& dmn,
    const slhdsa::SecretKey& key)
{
    llmq::pq::GlobalPublicKey public_key{};
    if (!key.GetPublicKey(public_key)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER,
                           "Unable to derive the SLH-DSA public key");
    }
    return GetActivePQOperator(tip, dmn, public_key);
}

static llmq::pq::RoleCommitment OwnerRequestPlaceholder()
{
    llmq::pq::RoleCommitment placeholder{};
    placeholder.front() = 1;
    return placeholder;
}

static void CheckWalletGlobalCollateral(CWallet& wallet, const CDeterministicMN& dmn,
                                        const llmq::pq::GlobalKeyTxPayload& payload)
{
    std::map<COutPoint, Coin> coins;
    coins.try_emplace(dmn.collateralOutpoint);
    wallet.chain().findCoins(coins);
    const Coin& collateral{coins.at(dmn.collateralOutpoint)};
    if (collateral.IsSpent()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Masternode collateral is unavailable");
    if (llmq::pq::GlobalKeyExposesCollateral(Params().GetConsensus().hashGenesisBlock, payload, collateral.out.scriptPubKey, dmn.pdmnState->boundCollateralKeyCommitment)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Operator registration would reveal the cold collateral key");
    }
}

static void SignHiddenGlobalOwner(CWallet& wallet, const CDeterministicMN& dmn,
                                  llmq::pq::GlobalKeyTxPayload& payload, bool prepare_only,
                                  const llmq::pq::RoleCommitment& explicit_successor = {}, uint8_t explicit_suite = p2mr::SLH_LEAF_VERSION)
{
    const auto& state{*dmn.pdmnState};
    payload.owner_type = llmq::pq::GlobalKeyOwner::P2MR;
    payload.owner_key_version = state.pqOwnerKey.key_version;
    payload.owner_leaf_version = state.pqOwnerKey.suite;
    const bool shrincs{payload.owner_leaf_version == shrincs_dev::OWNER_SUITE};
    payload.next_owner_suite = llmq::pq::IsNullOwnerPublicKey(explicit_successor) ? state.pqOwnerKey.suite : explicit_suite;
    payload.version = shrincs || payload.next_owner_suite == shrincs_dev::OWNER_SUITE ? 2 : llmq::pq::PQ_GLOBAL_KEY_PAYLOAD_VERSION;
    payload.pq_owner_authorization = {};
    if (prepare_only) {
        if (shrincs) {
            payload.shrincs_owner_opening = {};
            payload.shrincs_owner_opening.front() = 1;
            payload.shrincs_owner_authorization.assign(5777, 0);
            payload.shrincs_owner_authorization.front() = 255;
        } else {
            payload.owner_opening = OwnerRequestPlaceholder();
            payload.pq_owner_authorization.front() = 1;
        }
        payload.next_owner_commitment = OwnerRequestPlaceholder();
        payload.next_owner_nonce.SetNull();
        CheckWalletGlobalCollateral(wallet, dmn, payload);
        return;
    }
    PreparedOwnerKey signer;
    std::string error;
    if (!wallet.PrepareOwnerKey(state.pqOwnerKey.commitment, payload.pro_tx_hash, payload.owner_key_version, state.pqOwnerKey.derivation_nonce, signer, error, dmn.collateralOutpoint, state.pqOwnerKey.suite)) {
        throw JSONRPCError(RPC_WALLET_ERROR, error);
    }
    CheckLocalOwnerCommitment(wallet, explicit_successor, explicit_suite);
    payload.owner_opening = signer.opening;
    payload.shrincs_owner_opening = signer.shrincs_opening;
    payload.next_owner_commitment = explicit_successor;
    SelectOwnerSuccessor(signer, state.pqOwnerKey.commitment, payload.next_owner_commitment, payload.next_owner_nonce);
    CheckWalletGlobalCollateral(wallet, dmn, payload);
    const auto& genesis{Params().GetConsensus().hashGenesisBlock};
    if (const char* error{llmq::pq::GlobalAuthorityError(genesis, payload, state)}) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, error);
    }
    if (!shrincs && llmq::pq::VotingAuthorityCommitment(genesis, signer.opening) == state.pqVotingKey.commitment) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Operator registration would reveal the registered voting key");
    }
    {
        auto& node{GetWalletNodeContext(wallet)};
        LOCK(cs_main);
        llmq::pq::PQRegistryReadView snapshot;
        std::string registry_error;
        const auto* tip{node.chainman->ActiveTip()};
        if (!tip || !deterministicMNManager->GetPQRegistryReadView(tip, snapshot, registry_error)) {
            throw JSONRPCError(RPC_INTERNAL_ERROR, "Unable to read active PQ operator registry: " + registry_error);
        }
        if (const auto* op{snapshot.FindOperator(payload.pro_tx_hash)};
            op && op->has_global_key && llmq::pq::OwnerAuthorityCommitment(genesis, op->global_key.public_key) == payload.next_owner_commitment) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "The successor owner address uses the previous operator key");
        }
    }
    const auto digest{llmq::pq::GetGlobalOwnerRegistrationAuthorizationHash(Params().GetConsensus().hashGenesisBlock, payload)};
    if (!digest || (shrincs ? !wallet.SignShrincsOwner(signer, *digest, false, payload.shrincs_owner_authorization, error) :
                    !wallet.SignPreparedOwner(signer, *digest, llmq::pq::PQ_GLOBAL_OWNER_REGISTER_CONTEXT, payload.pq_owner_authorization, error))) {
        throw JSONRPCError(RPC_WALLET_ERROR, error.empty() ? "Invalid owner commitment transition" : error);
    }
    if (!wallet.RecordOwnerAuthorization(state.pqOwnerKey.commitment, payload.next_owner_commitment, signer, error)) {
        throw JSONRPCError(RPC_WALLET_ERROR, error);
    }
}

static void SignInitialGlobalKeyPayload(
    llmq::pq::GlobalKeyTxPayload& payload,
    CWallet& wallet,
    const CDeterministicMN& dmn,
    const slhdsa::SecretKey& operator_key,
    const llmq::pq::GlobalKeyRecord* previous_key = nullptr,
    bool prepare_only = false)
{
    const auto& owner_state{*dmn.pdmnState};
    const uint256 genesis_hash = Params().GetConsensus().hashGenesisBlock;
    if (!owner_state.pqOwnerKey.HasActiveKey()) CheckWalletGlobalCollateral(wallet, dmn, payload);
    const auto operator_hash = previous_key == nullptr
        ? llmq::pq::GetGlobalRegistrationAuthorizationHash(
              genesis_hash, payload.pro_tx_hash, payload.candidate,
              payload.transaction_inputs_hash)
        : llmq::pq::GetGlobalRecoveryAuthorizationHash(
              genesis_hash, payload.pro_tx_hash, *previous_key,
              payload.candidate, payload.transaction_inputs_hash);
    if (!operator_hash) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid operator registration transcript");
    }
    payload.owner_authorization.fill(0);
    payload.pq_owner_authorization.fill(0);
    if (owner_state.pqOwnerKey.HasActiveKey()) {
        SignHiddenGlobalOwner(wallet, dmn, payload, prepare_only);
    } else if (prepare_only) {
        payload.owner_authorization[0] = 27;
        payload.owner_authorization[32] = 1;
        payload.owner_authorization[64] = 1;
    } else {
        const auto owner_hash{llmq::pq::GetGlobalOwnerRegistrationAuthorizationHash(genesis_hash, payload)};
        if (!owner_hash) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid owner authorization transcript");
        CKey key;
        std::vector<unsigned char> signature;
        if (!wallet.GetKey(owner_state.keyIDOwner, key)) {
            throw JSONRPCError(RPC_WALLET_ERROR, "The masternode owner key is not in this wallet");
        }
        if (!CHashSigner::SignHash(*owner_hash, key, signature) ||
            signature.size() != payload.owner_authorization.size()) {
            throw JSONRPCError(RPC_WALLET_ERROR, "Failed to sign operator owner authorization");
        }
        std::copy(signature.begin(), signature.end(), payload.owner_authorization.begin());
    }
    if (!slhdsa::SignDeterministic(
            operator_key,
            std::span<const uint8_t>{operator_hash->begin(), operator_hash->size()},
            llmq::pq::GetGlobalAuthContext(
                llmq::pq::GlobalAuthPurpose::GLOBAL_REGISTRATION),
            payload.authorization)) {
        throw JSONRPCError(RPC_INTERNAL_ERROR,
                           "Failed to sign PQ global-key proof of possession");
    }
}

static void SignGlobalKeyRotationPayload(
    llmq::pq::GlobalKeyTxPayload& payload,
    const llmq::pq::GlobalKeyRecord& current,
    const slhdsa::SecretKey& current_key)
{
    const auto authorization_hash = llmq::pq::GetGlobalRotationAuthorizationHash(
        Params().GetConsensus().hashGenesisBlock, payload.pro_tx_hash,
        current, payload.candidate, payload.transaction_inputs_hash);
    if (!authorization_hash ||
        !slhdsa::SignDeterministic(
            current_key,
            std::span<const uint8_t>{authorization_hash->begin(),
                                     authorization_hash->size()},
            llmq::pq::GetGlobalAuthContext(
                llmq::pq::GlobalAuthPurpose::GLOBAL_ROTATION),
            payload.authorization)) {
        throw JSONRPCError(RPC_INTERNAL_ERROR,
                           "Failed to sign PQ global-key rotation");
    }
}
static void CheckSpecialTxFeeInputs(const CWallet& wallet, const CTransaction& tx, CAmount max_raw_tx_fee)
{
    std::map<COutPoint, Coin> coins;
    for (const auto& input : tx.vin) {
        if (!coins.emplace(input.prevout, Coin{}).second) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Operator registration contains duplicate fee inputs");
        }
    }
    wallet.chain().findCoins(coins);
    CAmount input_value{0};
    for (const auto& [outpoint, coin] : coins) {
        if (coin.IsSpent() || !MoneyRange(coin.out.nValue) || coin.out.nValue > MAX_MONEY - input_value) {
            throw JSONRPCError(RPC_WALLET_ERROR, "Operator registration fee inputs are unavailable or invalid");
        }
        input_value += coin.out.nValue;
    }
    CAmount output_value{0};
    for (const auto& output : tx.vout) {
        if (!MoneyRange(output.nValue) || output.nValue > MAX_MONEY - output_value) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Operator registration output amounts are invalid");
        }
        output_value += output.nValue;
    }
    if (input_value < output_value || input_value - output_value > max_raw_tx_fee) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Operator registration fee is invalid or exceeds the maximum fee rate");
    }
}

static UniValue SignAndSendSpecialTx(const node::JSONRPCRequest& request, const wallet::CWallet& pwallet, const CMutableTransaction& tx, bool fSubmit = true,
                                    const std::function<void()>& check_prepared = {}, bool check_fee_cap = false,
                                    std::optional<COutPoint> external_collateral = std::nullopt)
{
    CDataStream ds(SER_NETWORK, PROTOCOL_VERSION);
    ds << tx;

    node::JSONRPCRequest signRequest;
    signRequest.context = request.context;
    signRequest.URI = request.URI;
    signRequest.params.setArray();
    signRequest.params.push_back(HexStr(ds));
    UniValue signResult = signrawtransactionwithwallet().HandleRequest(signRequest);
    if (!signResult["complete"].get_bool()) {
        const UniValue& errors{signResult["errors"]};
        if (!external_collateral || fSubmit || !errors.isArray() || errors.size() != 1 ||
            errors[0]["txid"].get_str() != external_collateral->hash.GetHex() ||
            errors[0]["vout"].getInt<uint32_t>() != external_collateral->n) {
            throw JSONRPCError(RPC_WALLET_ERROR, "Unable to sign all transaction inputs");
        }
    }
    CTransactionRef txRef;
    if (fSubmit || check_fee_cap) {
        CMutableTransaction mtx;
        if (!DecodeHexTx(mtx, signResult["hex"].get_str())) {
            throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "TX decode failed. Make sure the tx has at least one input.");
        }
        txRef = MakeTransactionRef(std::move(mtx));
    }
    CAmount max_raw_tx_fee{0};
    if (txRef) {
        max_raw_tx_fee = node::DEFAULT_MAX_RAW_TX_FEE_RATE.GetFee(GetVirtualTransactionSize(*txRef));
    }
    if (check_fee_cap) CheckSpecialTxFeeInputs(pwallet, *txRef, max_raw_tx_fee);
    // Funding, wallet signing and fee checks can cross a cutoff. Check even
    // the offline result immediately before exposing the signed transaction.
    if (check_prepared) check_prepared();
    if (!fSubmit) {
        return signResult["hex"].get_str();
    }
    std::string err_string;
    if (!pwallet.chain().broadcastTransaction(txRef, max_raw_tx_fee, true, err_string)) {
        throw JSONRPCError(RPC_WALLET_ERROR, err_string);
    }
    return txRef->GetHash().GetHex();
}


static Coin ExternalRegistrationCoin(CWallet& wallet, const COutPoint& outpoint)
{
    std::map<COutPoint, Coin> coins{{outpoint, Coin{}}};
    wallet.chain().findCoins(coins);
    const Coin& coin{coins.at(outpoint)};
    if (coin.IsSpent() || coin.out.nValue != nMNCollateralRequired) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("collateral not found or incorrect amount: %s", outpoint.ToStringShort()));
    }
    return coin;
}

static uint256 BoundColdCommitment(const CWallet& wallet, const CScript& script, const slhdsa::PublicKey& owner,
                                   const UniValue& supplied)
{
    const auto& genesis{Params().GetConsensus().hashGenesisBlock};
    const uint256 bootstrap{Span{owner}};
    if (!supplied.isNull() && !supplied.get_str().empty()) {
        const auto cold{ParseHashV(supplied, "collateralKeyCommitment")};
        if (!cold.IsNull() && script == p2mr::BoundCollateralScript(genesis, cold, bootstrap)) return cold;
    } else {
        for (const auto& key : wallet.ListPQKeys()) {
            if (wallet.CollateralBootstrapOwner(key.public_key) != bootstrap) continue;
            const auto cold{p2mr::KeyCommitment(genesis, key.public_key)};
            if (script == p2mr::BoundCollateralScript(genesis, cold, bootstrap)) return cold;
        }
    }
    throw JSONRPCError(RPC_INVALID_PARAMETER, "Supply the cold key commitment and bootstrap owner bound to this collateral outpoint");
}

static uint256 BootstrapNonce(const CWallet& wallet, const slhdsa::PublicKey& root, const COutPoint& outpoint)
{
    const auto master{wallet.KnownOwnerMaster(root)};
    if (master && wallet.HasIssuedOwnerCommitment(root)) {
        const auto anchor{SerializeHash(outpoint)};
        for (const auto& [live, parent] : wallet.KnownOwnerMasters()) {
            const auto path{wallet.GetOwnerDerivation(live)};
            if (parent == *master && path && path->version == 1 && path->pro_tx_hash == anchor) return path->nonce;
        }
        throw JSONRPCError(RPC_INVALID_PARAMETER, "This bootstrap owner was already used");
    }
    uint256 nonce;
    do { nonce = GetRandHash(); } while (nonce.IsNull());
    return nonce;
}

static PreparedOwnerKey PrepareBoundOwner(CWallet& wallet, const slhdsa::PublicKey& root, const COutPoint& outpoint, const uint256& nonce)
{
    PreparedOwnerKey signer;
    std::string error;
    if (!wallet.PrepareBootstrapOwner(root, outpoint, nonce, signer, error)) throw JSONRPCError(RPC_WALLET_ERROR, error);
    return signer;
}

static void ReserveBoundOwner(CWallet& wallet, const PreparedOwnerKey& signer)
{
    const auto bootstrap{signer.signing_key ? llmq::pq::OwnerAuthorityCommitment(Params().GetConsensus().hashGenesisBlock, signer.opening) : signer.master_public_key};
    const auto& genesis{Params().GetConsensus().hashGenesisBlock};
    const auto voting{llmq::pq::VotingAuthorityCommitment(genesis, signer.opening)};
    const auto cold{p2mr::KeyCommitment(genesis, signer.opening)};
    const auto members{deterministicMNManager->GetListAtChainTip()};
    members.ForEachMN(false, [&](const CDeterministicMN& member) {
        const auto& state{*member.pdmnState};
        if (state.pqOwnerKey.commitment == bootstrap || (signer.signing_key && (state.pqVotingKey.commitment == voting || state.boundCollateralKeyCommitment == cold)) || state.boundCollateralOwnerRoot == uint256{Span{bootstrap}}) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "The bootstrap key is already assigned to a registered sentry");
        }
    });
    LOCK(wallet.cs_wallet);
    if (wallet.HasIssuedOwnerCommitment(bootstrap) && !wallet.HasIssuedOwnerCommitment(signer.successor_commitment)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "This bootstrap owner was already used");
    }
    std::string error;
    if (!wallet.RecordOwnerAuthorization(bootstrap, signer.successor_commitment, signer, error)) throw JSONRPCError(RPC_WALLET_ERROR, error);
}

static void CheckBoundRegistration(const CWallet& wallet, const CMutableTransaction& tx, const CProRegTx& ptx, bool signed_payload)
{
    auto checked_tx{tx};
    auto checked_payload{ptx};
    if (!signed_payload) {
        checked_payload.vchSig.resize(ptx.HasShrincsOwner() ? 5777 : slhdsa::SIGNATURE_SIZE);
        if (ptx.HasShrincsOwner()) checked_payload.vchSig.front() = 255;
    }
    SetTxPayload(checked_tx, checked_payload);
    const CTransaction registration{checked_tx};
    CheckSpecialTxFeeInputs(wallet, registration, node::DEFAULT_MAX_RAW_TX_FEE_RATE.GetFee(GetVirtualTransactionSize(registration)));
    auto& chainman{*GetWalletNodeContext(wallet).chainman};
    TxValidationState state;
    LOCK(cs_main);
    if (!CheckProRegTx(registration, chainman.ActiveTip(), state, chainman.ActiveChainstate().CoinsTip(),
                       true, signed_payload, SpecialTxValidationContext::MEMPOOL_PRECHECK)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, state.ToString());
    }
}

static std::vector<unsigned char> SignBoundRegistration(CWallet& wallet, const CMutableTransaction& tx, const CProRegTx& ptx)
{
    if (!ptx.IsOwnerBoundExternalCollateral() || !ptx.vchSig.empty()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected an unsigned bound collateral registration");
    CheckBoundRegistration(wallet, tx, ptx, false);
    const auto& genesis{Params().GetConsensus().hashGenesisBlock};
    const auto bootstrap{llmq::pq::OwnerOpeningCommitment(genesis, ptx.OwnerSuite(), ptx.bootstrapOwnerOpening, ptx.shrincsBootstrapOpening)};
    const auto signer{PrepareBoundOwner(wallet, bootstrap, ptx.collateralOutpoint, ptx.bootstrapOwnerNonce)};
    if (signer.successor_commitment != ptx.pqOwnerCommitment) throw JSONRPCError(RPC_INVALID_PARAMETER, "Live owner does not match the authorized bootstrap derivation");
    const auto digest{GetProRegCollateralOwnerAuthorizationHash(genesis, tx, ptx)};
    if (!digest) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid bound registration transaction");
    ReserveBoundOwner(wallet, signer);
    std::string error;
    // Fee replacement is an explicitly authorized new full transaction. Keep the bound registration
    // fields fixed across retries, including recipients and authorities, even when funding outpoints change.
    auto policy{ptx};
    policy.inputsHash.SetNull();
    policy.vchSig.clear();
    if (!wallet.RecordBootstrapPolicy(signer.successor_commitment, SerializeHash(policy), error)) throw JSONRPCError(RPC_WALLET_ERROR, error);
    if (ptx.HasShrincsOwner()) {
        std::vector<unsigned char> signature;
        if (!wallet.SignShrincsOwner(signer, *digest, false, signature, error)) throw JSONRPCError(RPC_WALLET_ERROR, error);
        return signature;
    }
    slhdsa::Signature sig;
    if (!wallet.SignPreparedOwner(signer, *digest, PQ_BOUND_COLLATERAL_REGISTER_CONTEXT, sig, error)) throw JSONRPCError(RPC_WALLET_ERROR, error);
    return {sig.begin(), sig.end()};
}

static void CheckRegistrationCollateralSuite(const CProRegTx& ptx, const CScript& collateral)
{
    // Both SHRINCS registration modes commit to the cold P2MR policy.
    if (ptx.HasShrincsOwner() && !p2mr::IsOutput(collateral)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "SHRINCS owner registration requires P2MR collateral");
    }
}

static CTxDestination ConfigureExternalCollateral(CWallet& wallet, CProRegTx& ptx, const UniValue& cold,
                                                 const UniValue& opening, const UniValue& nonce)
{
    const auto coin{ExternalRegistrationCoin(wallet, ptx.collateralOutpoint)};
    CheckRegistrationCollateralSuite(ptx, coin.out.scriptPubKey);
    CTxDestination dest;
    if (!ExtractDestination(coin.out.scriptPubKey, dest)) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unsupported collateral destination");
    if (p2mr::IsOutput(coin.out.scriptPubKey)) {
        if (ptx.nVersion != CProRegTx::PQ_VERSION) throw JSONRPCError(RPC_INVALID_PARAMETER, "Owner-bound registration requires PQ activation");
        const auto& genesis{Params().GetConsensus().hashGenesisBlock};
        const bool explicit_opening{!opening.isNull() && !opening.get_str().empty()};
        if (explicit_opening != (!nonce.isNull() && !nonce.get_str().empty())) throw JSONRPCError(RPC_INVALID_PARAMETER, "Supply both bootstrapOwnerOpening and bootstrapOwnerNonce");
        auto root{ptx.pqOwnerCommitment};
        if (explicit_opening) {
            const auto bytes{ParseHexV(opening, "bootstrapOwnerOpening")};
            if (ptx.HasShrincsOwner() && bytes.size() == ptx.shrincsBootstrapOpening.size())
                std::copy(bytes.begin(), bytes.end(), ptx.shrincsBootstrapOpening.begin());
            else if (!ptx.HasShrincsOwner() && bytes.size() == ptx.bootstrapOwnerOpening.size())
                std::copy(bytes.begin(), bytes.end(), ptx.bootstrapOwnerOpening.begin());
            else throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid bootstrap owner opening");
            root = llmq::pq::OwnerOpeningCommitment(genesis, ptx.OwnerSuite(), ptx.bootstrapOwnerOpening, ptx.shrincsBootstrapOpening);
            ptx.bootstrapOwnerNonce = ParseHashV(nonce, "bootstrapOwnerNonce");
        }
        ptx.collateralKeyCommitment = BoundColdCommitment(wallet, coin.out.scriptPubKey, root, cold);
        if (!explicit_opening) {
            ptx.bootstrapOwnerNonce = BootstrapNonce(wallet, root, ptx.collateralOutpoint);
            const auto signer{PrepareBoundOwner(wallet, root, ptx.collateralOutpoint, ptx.bootstrapOwnerNonce)};
            ptx.pqOwnerCommitment = signer.successor_commitment;
            if (ptx.HasShrincsOwner() == bool(signer.signing_key)) throw JSONRPCError(RPC_INVALID_PARAMETER, "Bootstrap owner address suite mismatch");
            ptx.bootstrapOwnerOpening = signer.opening;
            ptx.shrincsBootstrapOpening = signer.shrincs_opening;
        }
        ptx.nMode = ptx.HasShrincsOwner() ? CProRegTx::SHRINCS_BOUND_EXTERNAL_COLLATERAL : CProRegTx::OWNER_BOUND_EXTERNAL_COLLATERAL;
        ptx.vchSig.resize(ptx.HasShrincsOwner() ? 5777 : slhdsa::SIGNATURE_SIZE);
        if (ptx.HasShrincsOwner()) ptx.vchSig.front() = 255;
    } else {
        if ((!cold.isNull() && !cold.get_str().empty()) || (!opening.isNull() && !opening.get_str().empty()) || (!nonce.isNull() && !nonce.get_str().empty())) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Bootstrap registration requires an owner-bound P2MR outpoint");
        }
        if (!std::holds_alternative<WitnessV0KeyHash>(dest) && !std::holds_alternative<PKHash>(dest)) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "collateral type not supported");
        }
        CheckLocalOwnerCommitment(wallet, ptx.pqOwnerCommitment, ptx.OwnerSuite());
    }
    LOCK(wallet.cs_wallet);
    wallet.LockCoin(ptx.collateralOutpoint);
    return dest;
}

// handles register, register_prepare and register_fund
// SYSCOIN: provider registration is serialized for the next block's era.
static RPCHelpMan protx_register()
{
    return RPCHelpMan{"protx_register",
                "\nSame as \"protx_register_fund\", but with an externally referenced collateral.\n"
                "The collateral is specified through \"collateralHash\" and \"collateralIndex\" and must be an unspent\n"
                "P2PKH or P2WPKH output spendable by this wallet. It must also not be used by any other masternode.\n"
                "To register a funded P2MR outpoint, supply the bound bootstrap owner and cold commitment.\n",
                {
                    {"collateralHash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The collateral transaction hash."},
                    {"collateralIndex", RPCArg::Type::NUM, RPCArg::Optional::NO, "The collateral transaction output index."},
                    {"ipAndPort", RPCArg::Type::STR, RPCArg::Optional::NO, "IP and port in the form \"IP:PORT\".\n"
                                        "Must be unique on the network. Can be set to 0, which will require a ProUpServTx afterwards."},
                    {"ownerAddress", RPCArg::Type::STR, RPCArg::Optional::NO, "Before activation, an unused ECDSA owner address distinct from collateral. After activation, the P2MR owner address from protx_generate_owner_key in the owner's wallet."},
                    {"legacyOperatorPubKey", RPCArg::Type::STR, RPCArg::Optional::NO, "Legacy 48-byte operator public key before PQ activation; must be empty after activation. The global SLH-DSA key is registered separately."},
                    {"votingAddress", RPCArg::Type::STR, RPCArg::Optional::NO, "After PQ activation, the P2MR voting address from protx_generate_voting_key.\n"
                                        "Before activation, a legacy voting address; an empty string uses ownerAddress.\n"},
                    {"operatorReward", RPCArg::Type::NUM, RPCArg::Optional::NO, "The fraction in %% to share with the operator. The value must be\n"
                                        "between 0.00 and 100.00."},
                    {"payoutAddress", RPCArg::Type::STR, RPCArg::Optional::NO, "The Syscoin address to use for masternode reward payments."},
                    {"fundAddress", RPCArg::Type::STR, RPCArg::Default{""}, "If specified wallet will only use coins from this address to fund ProTx.\n"
                                        "If not specified, payoutAddress is the one that is going to be used.\n"
                                        "The private key belonging to this address must be known in your wallet."},
                    {"submit", RPCArg::Type::BOOL, RPCArg::Optional::OMITTED, "If true, the resulting transaction is sent to the network."},
                    {"collateralKeyCommitment", RPCArg::Type::STR, RPCArg::Default{""}, "Public commitment of the owner-bound cold collateral key."},
                },
                RPCResult{RPCResult::Type::STR_HEX, "", "The transaction hash in hex"},
                RPCExamples{
                    HelpExampleCli("protx_register", "<collateral-hash> 0 173.249.49.9:18369 <owner-address> \"\" <voting-address> 5 <payout-address>")
                + HelpExampleRpc("protx_register", "\"<collateral-hash>\", 0, \"173.249.49.9:18369\", \"<owner-address>\", \"\", \"<voting-address>\", 5, \"<payout-address>\"")
                },
        [&](const RPCHelpMan& self, const node::JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<wallet::CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return NullUniValue;

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();
    EnsureWalletIsUnlocked(*pwallet);
    
    size_t paramIdx = 0;

    CMutableTransaction tx;
    tx.nVersion = SYSCOIN_TX_VERSION_MN_REGISTER;

    CProRegTx ptx;
    int current_height;
    {
        LOCK(cs_main);
        current_height = *pwallet->chain().getHeight();
    }

    uint256 collateralHash = ParseHashV(request.params[paramIdx], "collateralHash");
    int32_t collateralIndex = request.params[paramIdx + 1].getInt<int>();
    if (collateralHash.IsNull() || collateralIndex < 0) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("invalid hash or index: %s-%d", collateralHash.ToString(), collateralIndex));
    }
   
    ptx.collateralOutpoint = COutPoint(collateralHash, (uint32_t)collateralIndex);
    paramIdx += 2;
    CTxDestination fundDest;
    { 
        LOCK(pwallet->cs_wallet);


        if (request.params[paramIdx].get_str() != "") {
            std::optional<CService> addr = Lookup(request.params[paramIdx].get_str().c_str(), Params().GetDefaultPort(), false);
            if (!addr.has_value()) {
                throw std::runtime_error(strprintf("invalid network address %s", request.params[paramIdx].get_str()));
            }
            ptx.addr = addr.value();
        }

        ConfigureProviderRegistrationForNextBlock(
            ptx, current_height,
            request.params[paramIdx + 2].get_str());
        ConfigureProviderOwnerKey(ptx, request.params[paramIdx + 1].get_str());
        ConfigureProviderVotingKey(ptx, request.params[paramIdx + 3].get_str());
        CheckLocalVotingAddress(*pwallet, ptx.pqVotingCommitment);


        int64_t operatorReward;
        if (!ParseFixedPoint(request.params[paramIdx + 4].getValStr(), 2, &operatorReward)) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "operatorReward must be a number");
        }
        if (operatorReward < 0 || operatorReward > 10000) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "operatorReward must be between 0.00 and 100.00");
        }
        ptx.nOperatorReward = operatorReward;

        CTxDestination payoutDest = DecodeDestination(request.params[paramIdx + 5].get_str());
        if (!IsValidDestination(payoutDest)) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("invalid payout address: %s", request.params[paramIdx + 5].get_str()));
        }

        ptx.scriptPayout = GetScriptForDestination(payoutDest);
        CheckProviderPayoutActivation(ptx.scriptPayout, current_height + 1);

        // make sure fee calculation works
        ptx.vchSig.resize(65);


        fundDest = RegistrationFundingDestination(payoutDest, request.params[paramIdx + 6]);
    }
    bool fSubmit{true};
    if (!request.params[paramIdx + 7].isNull()) {
        fSubmit = request.params[paramIdx + 7].get_bool();
    }
    const CTxDestination txDest{ConfigureExternalCollateral(*pwallet, ptx, request.params[10], NullUniValue, NullUniValue)};
    FundSpecialTx(*pwallet, tx, ptx, fundDest);
    UpdateSpecialTxInputsHash(tx, ptx);

    // Prove ownership of the already-funded collateral.
    ptx.vchSig.clear();
    if (ptx.IsOwnerBoundExternalCollateral()) {
        SetTxPayload(tx, ptx);
        ptx.vchSig = SignBoundRegistration(*pwallet, tx, ptx);
        SetTxPayload(tx, ptx);
        return SignAndSendSpecialTx(request, *pwallet, tx, fSubmit, [&] { CheckBoundRegistration(*pwallet, tx, ptx, true); }, true);
    }
    std::string signature_b64;
    const SigningResult collateral_sign_result = pwallet->SignMessage(ptx.MakeSignString(), txDest, signature_b64);
    if (collateral_sign_result == SigningResult::PRIVATE_KEY_NOT_AVAILABLE) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("collateral key not in wallet: %s", EncodeDestination(txDest)));
    }
    if (collateral_sign_result != SigningResult::OK) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, strprintf("failed to sign collateral proof: %s", SigningResultString(collateral_sign_result)));
    }
    auto signature_raw = DecodeBase64(signature_b64);
    if (!signature_raw) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "failed to decode collateral signature");
    }
    ptx.vchSig = *signature_raw;
    SetTxPayload(tx, ptx);
    return SignAndSendSpecialTx(request, *pwallet, tx, fSubmit);
},
    };
}
    
// SYSCOIN: funded provider registration is serialized for the next block's era.
static RPCHelpMan protx_register_fund()
{
        return RPCHelpMan{"protx_register_fund",
                "\nCreates, funds and sends a ProTx to the network. The resulting transaction will move 100000 Syscoin\n"
                "to the address specified by collateralAddress and will then function as the collateral of your\n"
                "masternode.\n",
                {
                    {"collateralAddress", RPCArg::Type::STR, RPCArg::Optional::NO, "The collateral address. Use protx_generate_collateral_key for a cold P2MR address."},
                    {"ipAndPort", RPCArg::Type::STR, RPCArg::Optional::NO, "IP and port in the form \"IP:PORT\".\n"
                                        "Must be unique on the network. Can be set to 0, which will require a ProUpServTx afterwards."},
                    {"ownerAddress", RPCArg::Type::STR, RPCArg::Optional::NO, "Before activation, an unused ECDSA owner address distinct from collateral. After activation, the P2MR owner address from protx_generate_owner_key in the owner's wallet."},
                    {"legacyOperatorPubKey", RPCArg::Type::STR, RPCArg::Optional::NO, "Legacy 48-byte operator public key before PQ activation; must be empty after activation. Register the global SLH-DSA key separately."},
                    {"votingAddress", RPCArg::Type::STR, RPCArg::Optional::NO, "After PQ activation, the P2MR voting address from protx_generate_voting_key.\n"
                                        "Before activation, a legacy voting address; an empty string uses ownerAddress.\n"},
                    {"operatorReward", RPCArg::Type::NUM, RPCArg::Optional::NO, "The fraction in %% to share with the operator. The value must be\n"
                                        "between 0.00 and 100.00."},
                    {"payoutAddress", RPCArg::Type::STR, RPCArg::Optional::NO, "The Syscoin address to use for masternode reward payments."},
                    {"fundAddress", RPCArg::Type::STR, RPCArg::Default{""}, "If specified wallet will only use coins from this address to fund ProTx.\n"
                                        "If not specified, payoutAddress is the one that is going to be used.\n"
                                        "The private key belonging to this address must be known in your wallet."},
                    {"submit", RPCArg::Type::BOOL, RPCArg::Optional::OMITTED, "If true, the resulting transaction is sent to the network."},
                    {"collateralKeyCommitment", RPCArg::Type::STR, RPCArg::Default{""}, "Public key_commitment from protx_generate_collateral_key for an unbound cold P2MR destination. Required for a remote wallet. This wallet resolves its own cold destinations."},
                    {"fundingOutpoints", RPCArg::Type::ARR, RPCArg::Optional::OMITTED, "Confirmed wallet PAYMENT or unbound collateral inputs to spend into a fresh cold collateral output. fundAddress supplies additional fees.", {
                        {"", RPCArg::Type::OBJ, RPCArg::Optional::NO, "Mandatory funding input", {
                            {"txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Transaction ID"},
                            {"vout", RPCArg::Type::NUM, RPCArg::Optional::NO, "Output index"},
                        }},
                    }},
                },
                RPCResult{RPCResult::Type::STR_HEX, "", "The transaction hash in hex"},
                RPCExamples{
                    HelpExampleCli("protx_register_fund", "<collateral-address> 173.249.49.9:18369 <owner-address> \"\" <voting-address> 5 <payout-address>")
            + HelpExampleRpc("protx_register_fund", "\"<collateral-address>\", \"173.249.49.9:18369\", \"<owner-address>\", \"\", \"<voting-address>\", 5, \"<payout-address>\"")
                },
        [&](const RPCHelpMan& self, const node::JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<wallet::CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return NullUniValue;

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();
    EnsureWalletIsUnlocked(*pwallet);
    
    size_t paramIdx = 0;


    CMutableTransaction tx;
    tx.nVersion = SYSCOIN_TX_VERSION_MN_REGISTER;
    int current_height;
    {
        LOCK(cs_main);
        current_height = *pwallet->chain().getHeight();
    }
    CProRegTx ptx;


    CTxDestination collateralDest = DecodeDestination(request.params[paramIdx].get_str());
    if (!IsValidDestination(collateralDest)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("invalid collateral address: %s", request.params[paramIdx].get_str()));
    }
    CScript collateralScript = GetScriptForDestination(collateralDest);

    CTxOut collateralTxOut(nMNCollateralRequired, collateralScript);
    tx.vout.emplace_back(collateralTxOut);

    paramIdx++;


    if (request.params[paramIdx].get_str() != "") {
        std::optional<CService> addr = Lookup(request.params[paramIdx].get_str().c_str(), Params().GetDefaultPort(), false);
        if (!addr.has_value()) {
            throw std::runtime_error(strprintf("invalid network address %s", request.params[paramIdx].get_str()));
        }
        ptx.addr = addr.value();
    }

    ConfigureProviderRegistrationForNextBlock(
        ptx, current_height,
        request.params[paramIdx + 2].get_str());
    ConfigureProviderOwnerKey(ptx, request.params[paramIdx + 1].get_str());
    ConfigureProviderVotingKey(ptx, request.params[paramIdx + 3].get_str());
    CheckLocalVotingAddress(*pwallet, ptx.pqVotingCommitment);
    CheckLocalOwnerCommitment(*pwallet, ptx.pqOwnerCommitment, ptx.OwnerSuite());
    CheckRegistrationCollateralSuite(ptx, collateralScript);

    int64_t operatorReward;
    if (!ParseFixedPoint(request.params[paramIdx + 4].getValStr(), 2, &operatorReward)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "operatorReward must be a number");
    }
    if (operatorReward < 0 || operatorReward > 10000) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "operatorReward must be between 0.00 and 100.00");
    }
    ptx.nOperatorReward = operatorReward;

    CTxDestination payoutDest = DecodeDestination(request.params[paramIdx + 5].get_str());
    if (!IsValidDestination(payoutDest)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("invalid payout address: %s", request.params[paramIdx + 5].get_str()));
    }

    ptx.scriptPayout = GetScriptForDestination(payoutDest);
    CheckProviderPayoutActivation(ptx.scriptPayout, current_height + 1);


    const auto fundDest{RegistrationFundingDestination(payoutDest, request.params[paramIdx + 6])};

    RegistrationFunding funding;
    const auto collateral_root{DecodeP2MRAddress(request.params[0].get_str())};
    const bool supplied_commitment{!request.params[9].isNull() && !request.params[9].get_str().empty()};
    if (supplied_commitment && (!collateral_root || collateral_root->IsNull())) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "collateralKeyCommitment requires a P2MR collateral address");
    }
    if (collateral_root && (supplied_commitment || p2mr::IsActive(Params().GetConsensus().nPQPreparationHeight, current_height + 1))) {
        funding.target_cold_commitment = ResolveCollateralCommitment(*pwallet, *collateral_root, request.params[9]);
        if (ptx.nVersion == CProRegTx::PQ_VERSION) {
            ptx.nMode = ptx.HasShrincsOwner() ? CProRegTx::SHRINCS_FUNDED_COLLATERAL : CProRegTx::FUNDED_P2MR_COLLATERAL;
            ptx.collateralKeyCommitment = funding.target_cold_commitment;
        }
    }
    funding.use_p2mr_address = !request.params[paramIdx + 6].isNull() && !request.params[paramIdx + 6].get_str().empty() &&
                               p2mr::IsOutput(GetScriptForDestination(fundDest));
    if (!request.params[10].isNull()) {
        for (const auto& input : request.params[10].get_array().getValues()) {
            RPCTypeCheckObj(input, {{"txid", UniValue::VSTR}, {"vout", UniValue::VNUM}}, false, true);
            COutPoint outpoint{ParseHashV(input["txid"], "txid"), input["vout"].getInt<uint32_t>()};
            if (outpoint.hash.IsNull() || !funding.required.insert(outpoint).second) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid or duplicate selected funding outpoint");
        }
    }
    if (funding.IsExplicit()) {
        if (funding.target_cold_commitment.IsNull()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Selected P2MR funding requires dedicated cold P2MR collateral");
        if (funding.use_p2mr_address && !pwallet->CanFundColdCollateral(GetScriptForDestination(fundDest), funding.target_cold_commitment)) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Use a separate wallet PAYMENT or unbound collateral funding address");
        }
    }
    const int change_position{FundSpecialTx(*pwallet, tx, ptx, fundDest, std::nullopt, {}, funding)};
    UpdateSpecialTxInputsHash(tx, ptx);

    bool fSubmit{true};
    if (!request.params[paramIdx + 7].isNull()) {
        fSubmit = request.params[paramIdx + 7].get_bool();
    }

    // SYSCOIN: collateral was the first recipient. Only change inserted before it shifts its index.
    ptx.collateralOutpoint.n = change_position == 0 ? 1 : 0;
    CHECK_NONFATAL(ptx.collateralOutpoint.n < tx.vout.size() && tx.vout[ptx.collateralOutpoint.n] == collateralTxOut);

    SetTxPayload(tx, ptx);
    UniValue res = SignAndSendSpecialTx(request, *pwallet, tx, fSubmit, [&] {
        if (!funding.IsExplicit()) return;
        const auto registered{deterministicMNManager->GetListAtChainTip()};
        LOCK(pwallet->cs_wallet);
        for (const auto& input : tx.vin) {
            if (pwallet->IsLockedCoin(input.prevout) || registered.HasMNByCollateral(input.prevout)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Selected funding became locked or registered");
            }
        }
    }, funding.IsExplicit());
    if(fSubmit) {
        uint256 txid = ParseHashV(res,"txhash");
        LOCK(pwallet->cs_wallet);
        pwallet->LockCoin(COutPoint(txid, ptx.collateralOutpoint.n));
    }
    return res;
},
    };
}
// SYSCOIN: prepared provider registration is serialized for the next block's era.
static RPCHelpMan protx_register_prepare()
{
    return RPCHelpMan{"protx_register_prepare",
            "\nCreates an unsigned ProTx and returns it. The ProTx must be signed externally with the collateral\n"
            "key and then passed to \"protx_register_submit\". The prepared transaction will also contain inputs\n"
            "and outputs to cover fees. An owner-bound P2MR outpoint uses protx_register_sign. Legacy collateral uses signmessage.\n",
            {
                {"collateralHash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The collateral transaction hash."},
                {"collateralIndex", RPCArg::Type::NUM, RPCArg::Optional::NO, "The collateral transaction output index."},
                {"ipAndPort", RPCArg::Type::STR, RPCArg::Optional::NO, "IP and port in the form \"IP:PORT\".\n"
                                    "Must be unique on the network. Can be set to 0, which will require a ProUpServTx afterwards."},
                {"ownerAddress", RPCArg::Type::STR, RPCArg::Optional::NO, "Before activation, an unused ECDSA owner address distinct from collateral. After activation, the P2MR owner address from protx_generate_owner_key in the owner's wallet."},
                {"legacyOperatorPubKey", RPCArg::Type::STR, RPCArg::Optional::NO, "Legacy 48-byte operator public key before PQ activation; must be empty after activation. Register the global SLH-DSA key separately."},
                {"votingAddress", RPCArg::Type::STR, RPCArg::Optional::NO, "After PQ activation, the P2MR voting address from protx_generate_voting_key.\n"
                                    "Before activation, a legacy voting address; an empty string uses ownerAddress.\n"},
                {"operatorReward", RPCArg::Type::NUM, RPCArg::Optional::NO, "The fraction in %% to share with the operator. The value must be\n"
                                    "between 0.00 and 100.00."},
                {"payoutAddress", RPCArg::Type::STR, RPCArg::Optional::NO, "The Syscoin address to use for masternode reward payments."},
                {"fundAddress", RPCArg::Type::STR, RPCArg::Default{""}, "If specified wallet will only use coins from this address to fund ProTx.\n"
                                    "If not specified, payoutAddress is the one that is going to be used.\n"
                                    "The private key belonging to this address must be known in your wallet."},
                {"collateralKeyCommitment", RPCArg::Type::STR, RPCArg::Default{""}, "Public commitment of the owner-bound cold collateral key."},
                {"bootstrapOwnerOpening", RPCArg::Type::STR, RPCArg::Default{""}, "Public bootstrap opening for independent owner custody. Supply the derived live owner in ownerAddress, prefixed with shrincs-sha256: for SHRINCS."},
                {"bootstrapOwnerNonce", RPCArg::Type::STR, RPCArg::Default{""}, "Public recovery nonce from protx_prepare_bootstrap_owner."},
            },
            RPCResult{RPCResult::Type::ANY, "", "Unsigned ProTX transaction object"},
            RPCExamples{
                HelpExampleCli("protx_register_prepare", "<collateral-hash> 0 173.249.49.9:18369 <owner-address> \"\" <voting-address> 5 <payout-address>")
            + HelpExampleRpc("protx_register_prepare", "\"<collateral-hash>\", 0, \"173.249.49.9:18369\", \"<owner-address>\", \"\", \"<voting-address>\", 5, \"<payout-address>\"")
            },
    [&](const RPCHelpMan& self, const node::JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<wallet::CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return NullUniValue;
    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    size_t paramIdx = 0;

    CMutableTransaction tx;
    tx.nVersion = SYSCOIN_TX_VERSION_MN_REGISTER;
    int current_height;
    {
        LOCK(cs_main);
        current_height = *pwallet->chain().getHeight();
    }
    CProRegTx ptx;

    uint256 collateralHash = ParseHashV(request.params[paramIdx], "collateralHash");
    int32_t collateralIndex = request.params[paramIdx + 1].getInt<int>();
    if (collateralHash.IsNull() || collateralIndex < 0) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("invalid hash or index: %s-%d", collateralHash.ToString(), collateralIndex));
    }

    ptx.collateralOutpoint = COutPoint(collateralHash, (uint32_t)collateralIndex);
    paramIdx += 2;
    CTxDestination fundDest;
    {
        LOCK(pwallet->cs_wallet);
        

        if (request.params[paramIdx].get_str() != "") {
            std::optional<CService> addr = Lookup(request.params[paramIdx].get_str().c_str(), Params().GetDefaultPort(), false);
            if (!addr.has_value()) {
                throw std::runtime_error(strprintf("invalid network address %s", request.params[paramIdx].get_str()));
            }
            ptx.addr = addr.value();
        }

        ConfigureProviderRegistrationForNextBlock(
            ptx, current_height,
            request.params[paramIdx + 2].get_str());
        ConfigureProviderOwnerKey(ptx, request.params[paramIdx + 1].get_str());
        ConfigureProviderVotingKey(ptx, request.params[paramIdx + 3].get_str());
        CheckLocalVotingAddress(*pwallet, ptx.pqVotingCommitment);


        int64_t operatorReward;
        if (!ParseFixedPoint(request.params[paramIdx + 4].getValStr(), 2, &operatorReward)) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "operatorReward must be a number");
        }
        if (operatorReward < 0 || operatorReward > 10000) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "operatorReward must be between 0.00 and 100.00");
        }
        ptx.nOperatorReward = operatorReward;

        CTxDestination payoutDest = DecodeDestination(request.params[paramIdx + 5].get_str());
        if (!IsValidDestination(payoutDest)) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("invalid payout address: %s", request.params[paramIdx + 5].get_str()));
        }

        ptx.scriptPayout = GetScriptForDestination(payoutDest);
        CheckProviderPayoutActivation(ptx.scriptPayout, current_height + 1);


        // make sure fee calculation works
        ptx.vchSig.resize(65);
        

        fundDest = RegistrationFundingDestination(payoutDest, request.params[paramIdx + 6]);
    }
    const CTxDestination txDest{ConfigureExternalCollateral(*pwallet, ptx, request.params[9], request.params[10], request.params[11])};
    FundSpecialTx(*pwallet, tx, ptx, fundDest);
    UpdateSpecialTxInputsHash(tx, ptx);

    // external signing with collateral key
    ptx.vchSig.clear();
    SetTxPayload(tx, ptx);
    

    UniValue ret(UniValue::VOBJ);
    ret.pushKV("tx", EncodeHexTx(CTransaction(tx)));
    ret.pushKV("collateralAddress", EncodeDestination(txDest));
    if (ptx.IsOwnerBoundExternalCollateral()) {
        CheckBoundRegistration(*pwallet, tx, ptx, false);
        if (request.params[10].isNull() || request.params[10].get_str().empty()) {
            const auto root{llmq::pq::OwnerOpeningCommitment(Params().GetConsensus().hashGenesisBlock, ptx.OwnerSuite(), ptx.bootstrapOwnerOpening, ptx.shrincsBootstrapOpening)};
            ReserveBoundOwner(*pwallet, PrepareBoundOwner(*pwallet, root, ptx.collateralOutpoint, ptx.bootstrapOwnerNonce));
        }
        const auto digest{GetProRegCollateralOwnerAuthorizationHash(Params().GetConsensus().hashGenesisBlock, tx, ptx)};
        CHECK_NONFATAL(digest.has_value());
        ret.pushKV("authorizationHash", digest->GetHex());
        ret.pushKV("ownerAddress", EncodeP2MRAddress(ptx.pqOwnerCommitment));
    } else {
        ret.pushKV("signMessage", ptx.MakeSignString());
    }
    return ret;
},
    };
}

// SYSCOIN: submit only canonical PQ provider registrations.
static RPCHelpMan protx_register_sign()
{
    return RPCHelpMan{"protx_register_sign", "Authorizes a funded owner-bound collateral registration using the bootstrap owner wallet.",
        {{"tx", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Unsigned transaction from protx_register_prepare"}},
        RPCResult{RPCResult::Type::STR, "", "Base64 authorization for protx_register_submit"},
        RPCExamples{HelpExampleCli("protx_register_sign", "<tx>")},
        [](const RPCHelpMan&, const node::JSONRPCRequest& request) -> UniValue {
            const auto wallet{GetWalletForJSONRPCRequest(request)};
            if (!wallet) return NullUniValue;
            wallet->BlockUntilSyncedToCurrentChain();
            EnsureWalletIsUnlocked(*wallet);
            CMutableTransaction tx;
            CProRegTx ptx;
            if (!DecodeHexTx(tx, request.params[0].get_str()) || tx.nVersion != CProRegTx::SPECIALTX_TYPE || !GetTxPayload(tx, ptx)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected a canonical ProRegTx");
            }
            return EncodeBase64(SignBoundRegistration(*wallet, tx, ptx));
        }};
}

static RPCHelpMan protx_prepare_bootstrap_owner()
{
    return RPCHelpMan{"protx_prepare_bootstrap_owner", "Reserves the recoverable live owner for an already funded owner-bound collateral registration.",
        {{"collateralHash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Collateral transaction ID"},
         {"collateralIndex", RPCArg::Type::NUM, RPCArg::Optional::NO, "Collateral output index"},
         {"bootstrapOwnerAddress", RPCArg::Type::STR, RPCArg::Optional::NO, "Initial owner bound to this collateral"},
         {"collateralKeyCommitment", RPCArg::Type::STR, RPCArg::Default{""}, "Cold wallet's public commitment"}},
        RPCResult{RPCResult::Type::OBJ, "", "Public fields for protx_register_prepare", {
            {RPCResult::Type::STR_HEX, "bootstrapOwnerOpening", "Public bootstrap opening"},
            {RPCResult::Type::STR_HEX, "bootstrapOwnerNonce", "Recovery nonce"},
            {RPCResult::Type::STR, "ownerAddress", "Fresh live owner address"}}},
        RPCExamples{HelpExampleCli("protx_prepare_bootstrap_owner", "<txid> 0 <bootstrap-address> <cold-commitment>")},
        [](const RPCHelpMan&, const node::JSONRPCRequest& request) -> UniValue {
            const auto wallet{GetWalletForJSONRPCRequest(request)};
            if (!wallet) return NullUniValue;
            wallet->BlockUntilSyncedToCurrentChain();
            EnsureWalletIsUnlocked(*wallet);
            const COutPoint outpoint{ParseHashV(request.params[0], "collateralHash"), request.params[1].getInt<uint32_t>()};
            const auto root{ParseAuthorityAddress(request.params[2].get_str())};
            const auto coin{ExternalRegistrationCoin(*wallet, outpoint)};
            BoundColdCommitment(*wallet, coin.out.scriptPubKey, root, request.params[3]);
            {
                LOCK(cs_main);
                const auto* tip{GetWalletNodeContext(*wallet).chainman->ActiveTip()};
                if (!tip || Consensus::CheckPQLegacyReplay(Params().GetConsensus(), tip->nHeight + 1) != Consensus::PQLegacyReplayResult::RETIRED ||
                    deterministicMNManager->GetListForBlock(tip).HasMNByCollateral(outpoint))
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Bound registration requires PQ activation and unused collateral");
            }
            const auto signer{PrepareBoundOwner(*wallet, root, outpoint, BootstrapNonce(*wallet, root, outpoint))};
            ReserveBoundOwner(*wallet, signer);
            UniValue result{UniValue::VOBJ};
            result.pushKV("bootstrapOwnerOpening", signer.signing_key ? HexStr(signer.opening) : HexStr(signer.shrincs_opening));
            result.pushKV("bootstrapOwnerNonce", signer.successor_nonce.GetHex());
            result.pushKV("ownerAddress", EncodeP2MRAddress(signer.successor_commitment));
            return result;
        }};
}

static RPCHelpMan protx_register_submit()
{
   return RPCHelpMan{"protx_register_submit",
            "\nSubmits the specified ProTx to the network. This command will also sign the inputs of the transaction\n"
            "which were previously added by \"protx_register_prepare\" to cover transaction fees\n"
            "and outputs to cover fees.\n",
            {
                {"tx", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The serialized transaction previously returned by \"protx_register_prepare\"."},
                {"sig", RPCArg::Type::STR, RPCArg::Optional::NO, "The signature signed with the collateral key. Must be in base64 format."},
            },
            RPCResult{RPCResult::Type::STR_HEX, "", "The transaction hash in hex"},
            RPCExamples{
                HelpExampleCli("protx_register_submit", "")
            + HelpExampleRpc("protx_register_submit", "")
            },
    [&](const RPCHelpMan& self, const node::JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<wallet::CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return NullUniValue;

    EnsureWalletIsUnlocked(*pwallet);
    CMutableTransaction tx;
    if (!DecodeHexTx(tx, request.params[0].get_str())) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "transaction not deserializable");
    }
    if (tx.nVersion != SYSCOIN_TX_VERSION_MN_REGISTER) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "transaction not a ProRegTx");
    }
    CProRegTx ptx;
    if (!GetTxPayload(tx, ptx)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "transaction payload not deserializable");
    }
    if (!ptx.vchSig.empty()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "payload signature not empty");
    }
    {
        LOCK(cs_main);
        CheckProviderPayoutActivation(ptx.scriptPayout, *pwallet->chain().getHeight() + 1);
    }

    const auto signature{DecodeBase64(request.params[1].get_str())};
    if (!signature) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid base64 collateral signature");
    }
    ptx.vchSig = *signature;

    SetTxPayload(tx, ptx);
    if (ptx.IsOwnerBoundExternalCollateral()) CheckBoundRegistration(*pwallet, tx, ptx, true);
    UniValue result{SignAndSendSpecialTx(request, *pwallet, tx, true, {}, ptx.IsOwnerBoundExternalCollateral())};
    // SYSCOIN: lock the authorized external coin, or the final txid for an internally funded output.
    const auto collateral{ptx.collateralOutpoint.hash.IsNull()
        ? COutPoint{ParseHashV(result, "txhash"), ptx.collateralOutpoint.n}
        : ptx.collateralOutpoint};
    {
        LOCK(pwallet->cs_wallet);
        pwallet->LockCoin(collateral);
    }
    return result;
},
    };
}

// SYSCOIN: public, network-bound registration requests keep provider secrets
// and owner secrets in their respective wallets. A request is never broadcast.
struct CheckedOperatorRegistration {
    CMutableTransaction tx;
    llmq::pq::GlobalKeyTxPayload payload;
    CDeterministicMNCPtr dmn;
};

static constexpr std::string_view OPERATOR_REQUEST_CONTEXT{"SYS_PQ_OPERATOR_REQUEST_V1"};

static uint256 GetOperatorRegistrationRequestHash(const CMutableTransaction& tx)
{
    return (CHashWriter{SER_GETHASH, PROTOCOL_VERSION}
            << std::string{OPERATOR_REQUEST_CONTEXT}
            << Params().GetConsensus().hashGenesisBlock << tx).GetHash();
}

static std::string MakeOperatorRegistrationRequest(
    const CMutableTransaction& tx, const slhdsa::SecretKey& operator_key)
{
    // Fee funding may have left signatures for an earlier payload. The handoff
    // authenticates an exact unsigned template, including change and fees.
    CMutableTransaction unsigned_tx{tx};
    for (auto& input : unsigned_tx.vin) {
        input.scriptSig.clear();
        input.scriptWitness.SetNull();
    }
    const uint256 digest{GetOperatorRegistrationRequestHash(unsigned_tx)};
    const std::span<const uint8_t> context{
        reinterpret_cast<const uint8_t*>(OPERATOR_REQUEST_CONTEXT.data()), OPERATOR_REQUEST_CONTEXT.size()};
    slhdsa::Signature seal{};
    if (!slhdsa::SignDeterministic(operator_key, std::span{digest.begin(), digest.size()}, context, seal)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Unable to authenticate operator registration request");
    }
    CDataStream stream{SER_NETWORK, PROTOCOL_VERSION};
    stream << std::string{OPERATOR_REQUEST_CONTEXT}
           << Params().GetConsensus().hashGenesisBlock << unsigned_tx << seal;
    return HexStr(stream);
}

static CheckedOperatorRegistration CheckOperatorRegistrationRequest(
    node::NodeContext& node, const std::string& request_hex)
{
    CheckedOperatorRegistration result;
    // Bound allocation before decoding externally supplied data.
    if (request_hex.size() > 262144 || !IsHex(request_hex)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid operator registration request encoding");
    }
    try {
        CDataStream stream{ParseHex(request_hex), SER_NETWORK, PROTOCOL_VERSION};
        std::string domain;
        uint256 genesis;
        slhdsa::Signature seal{};
        stream >> domain >> genesis >> result.tx >> seal;
        if (!stream.empty() || domain != OPERATOR_REQUEST_CONTEXT ||
            genesis != Params().GetConsensus().hashGenesisBlock ||
            result.tx.nVersion != llmq::pq::PQ_GLOBAL_KEY_TX_VERSION || result.tx.vin.empty()) {
            throw std::runtime_error("wrong network, version, or transaction");
        }
        std::vector<unsigned char> data;
        int output_index;
        if (!GetSyscoinData(CTransaction{result.tx}, data, output_index) ||
            !llmq::pq::DecodeGlobalKeyTxPayload(data, result.payload) ||
            (result.payload.operation != llmq::pq::GlobalKeyOperation::INITIAL && result.payload.operation != llmq::pq::GlobalKeyOperation::ROTATE) ||
            result.payload.transaction_inputs_hash != CalcTxInputsHash(CTransaction{result.tx})) {
            throw std::runtime_error("invalid registration payload or funding inputs");
        }
        CScript canonical_payload;
        canonical_payload << OP_RETURN << data;
        for (size_t i = 0; i < result.tx.vout.size(); ++i) {
            const auto& output{result.tx.vout[i]};
            if (i == static_cast<size_t>(output_index)) {
                if (output.nValue != 0 || output.scriptPubKey != canonical_payload) {
                    throw std::runtime_error("noncanonical registration output");
                }
            } else if (output.scriptPubKey.IsUnspendable()) {
                throw std::runtime_error("unexpected additional data output");
            }
        }
        for (const auto& input : result.tx.vin) {
            if (!input.scriptSig.empty() || !input.scriptWitness.IsNull()) {
                throw std::runtime_error("operator request fee inputs must be unsigned");
            }
        }
        const uint256 digest{GetOperatorRegistrationRequestHash(result.tx)};
        const std::span<const uint8_t> context{
            reinterpret_cast<const uint8_t*>(OPERATOR_REQUEST_CONTEXT.data()), OPERATOR_REQUEST_CONTEXT.size()};
        if (!slhdsa::Verify(result.payload.candidate.public_key,
                std::span{digest.begin(), digest.size()}, context, seal)) {
            throw std::runtime_error("invalid operator request authentication");
        }
    } catch (const std::exception& error) {
        throw JSONRPCError(RPC_INVALID_PARAMETER,
                           std::string{"Invalid operator registration request: "} + error.what());
    }
    auto& payload{result.payload};
    llmq::pq::OperatorKeyState operator_state;
    std::optional<llmq::pq::OperatorKeyScheduleView> schedule;
    {
        LOCK(cs_main);
        const CBlockIndex* tip{node.chainman->ActiveTip()};
        if (!tip) throw JSONRPCError(RPC_INTERNAL_ERROR, "Active chain tip is unavailable");
        EnsurePQPreparationRPCActive(tip->nHeight);
        result.dmn = deterministicMNManager->GetListForBlock(tip).GetMN(payload.pro_tx_hash);
        if (!result.dmn) throw JSONRPCError(RPC_INVALID_PARAMETER, "Masternode not found at active tip");
        RequireEnrolledOwnerAfterActivation(*result.dmn, tip->nHeight);
        const auto& collateral{node.chainman->ActiveChainstate().CoinsTip().AccessCoin(result.dmn->collateralOutpoint)};
        if (collateral.IsSpent() ||
            llmq::pq::GlobalKeyExposesCollateral(Params().GetConsensus().hashGenesisBlock, payload, collateral.out.scriptPubKey, result.dmn->pdmnState->boundCollateralKeyCommitment)) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Operator request has unavailable or reused cold collateral");
        }
        const auto& owner{result.dmn->pdmnState->pqOwnerKey};
        if (owner.HasActiveKey()) {
            if (payload.owner_type != llmq::pq::GlobalKeyOwner::P2MR ||
                payload.owner_key_version != owner.key_version || payload.owner_leaf_version != owner.suite) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Operator request has stale owner authority");
            }
        } else if (payload.owner_type != llmq::pq::GlobalKeyOwner::ECDSA) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Operator request has stale owner authority");
        }
        llmq::pq::PQRegistryReadView snapshot;
        std::string error;
        if (!deterministicMNManager->GetPQRegistryReadView(tip, snapshot, error)) {
            throw JSONRPCError(RPC_INTERNAL_ERROR, "Unable to read PQ registry snapshot: " + error);
        }
        const auto key_owner{snapshot.FindRetainedGlobalKeyOwner(payload.candidate.public_key)};
        if (key_owner && *key_owner != payload.pro_tx_hash) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Operator key belongs to another masternode");
        }
        if (const auto* current{snapshot.FindOperator(payload.pro_tx_hash)}) {
            operator_state = *current;
        } else {
            operator_state.pro_tx_hash = payload.pro_tx_hash;
        }
        llmq::pq::PQRegistryConfig config;
        if (llmq::pq::GetPQRegistryConfig(Params().GetConsensus(), config) !=
            llmq::pq::PQRegistryDeploymentResult::VALID) {
            throw JSONRPCError(RPC_INTERNAL_ERROR, "PQ registry configuration is invalid");
        }
        schedule = llmq::pq::DeriveOperatorKeyScheduleView(config.schedule,
            tip->nHeight + 1, config.registration_cutoff_blocks, config.future_horizon_epochs);
    }
    // Reuse the consensus state machine, including recovery delay and cutoff,
    // on a copy. The owner's signature is deliberately checked separately.
    if (!schedule || operator_state.Advance(*schedule) != llmq::pq::OperatorKeyStateResult::OK ||
        (payload.operation == llmq::pq::GlobalKeyOperation::INITIAL
            ? operator_state.ApplyInitialGlobalKey(*schedule, Params().GetConsensus().hashGenesisBlock, payload.candidate,
                                                  payload.transaction_inputs_hash, payload.authorization, true)
            : operator_state.ApplyGlobalKeyRotation(*schedule, Params().GetConsensus().hashGenesisBlock, payload.candidate,
                                                   payload.transaction_inputs_hash, payload.authorization)) != llmq::pq::OperatorKeyStateResult::OK) {
        throw JSONRPCError(RPC_INVALID_PARAMETER,
            "Operator registration proof or schedule is invalid; prepare a new request");
    }
    // Only unsigned requests belong in this handoff. Reject signatures carried
    // inside the envelope so each owner signs the same canonical template.
    llmq::pq::CompactECDSAOwnerSignature compact{};
    llmq::pq::GlobalSignature pq{};
    const bool shrincs{payload.owner_leaf_version == shrincs_dev::OWNER_SUITE};
    if (result.dmn->pdmnState->pqOwnerKey.HasActiveKey()) {
        if (!shrincs) pq.front() = 1;
    } else {
        compact[0] = 27;
        compact[32] = 1;
        compact[64] = 1;
    }
    if (shrincs) {
        shrincs_dev::PublicKey opening{};
        opening.front() = 1;
        std::vector<unsigned char> signature(5777);
        signature.front() = 255;
        if (payload.shrincs_owner_opening != opening || payload.shrincs_owner_authorization != signature ||
            payload.next_owner_suite != payload.owner_leaf_version)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Operator request contains a noncanonical SHRINCS placeholder");
    }
    if (payload.owner_authorization != compact || payload.pq_owner_authorization != pq ||
        (result.dmn->pdmnState->pqOwnerKey.HasActiveKey() &&
         ((!shrincs && payload.owner_opening != OwnerRequestPlaceholder()) || payload.next_owner_commitment != OwnerRequestPlaceholder() || !payload.next_owner_nonce.IsNull()))) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Operator request contains a noncanonical owner placeholder");
    }
    return result;
}

static UniValue DescribeOperatorRegistration(const CheckedOperatorRegistration& registration)
{
    const auto& payload{registration.payload};
    const auto& state{*registration.dmn->pdmnState};
    const bool pq{state.pqOwnerKey.HasActiveKey()};
    UniValue result{UniValue::VOBJ};
    result.pushKV("proTxHash", payload.pro_tx_hash.ToString());
    result.pushKV("genesisHash", Params().GetConsensus().hashGenesisBlock.ToString());
    result.pushKV("ownerType", pq ? (state.pqOwnerKey.suite == shrincs_dev::OWNER_SUITE ? "shrincs-sha256" : "slh-dsa") : "ecdsa");
    result.pushKV("ownerKeyVersion", state.pqOwnerKey.key_version);
    result.pushKV("ownerAddress", state.GetOwnerAddress());
    result.pushKV("operation", payload.operation == llmq::pq::GlobalKeyOperation::ROTATE ? "rotate" : "register");
    result.pushKV("operatorPublicKey", HexStr(payload.candidate.public_key));
    result.pushKV("operatorKeyVersion", payload.candidate.key_version);
    result.pushKV("chainlockRoot", payload.candidate.child_key_commitment.root.ToString());
    result.pushKV("treeGeneration", payload.candidate.child_key_commitment.generation);
    result.pushKV("firstEpoch", payload.candidate.child_key_commitment.first_epoch);
    result.pushKV("inputsHash", payload.transaction_inputs_hash.ToString());
    return result;
}

static RPCHelpMan protx_decode_operator_request()
{
    return RPCHelpMan{"protx_decode_operator_request",
        "\nValidates a provider request and displays its public registration details without signing.\n",
        {{"request", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Request hex from protx_register_operator_prepare."}},
        RPCResult{RPCResult::Type::ANY, "", "Validated public registration details"},
        RPCExamples{HelpExampleCli("protx_decode_operator_request", "<request>")},
        [](const RPCHelpMan&, const node::JSONRPCRequest& request) -> UniValue {
            auto wallet{GetWalletForJSONRPCRequest(request)};
            if (!wallet) return NullUniValue;
            wallet->BlockUntilSyncedToCurrentChain();
            return DescribeOperatorRegistration(CheckOperatorRegistrationRequest(
                GetWalletNodeContext(*wallet), request.params[0].get_str()));
        }};
}

static RPCHelpMan protx_register_operator_sign()
{
    return RPCHelpMan{"protx_register_operator_sign",
        "\nAuthorizes a provider request with this wallet's current owner key. Does not sign fee inputs or broadcast. Inspect it first with protx_decode_operator_request.\n",
        {{"request", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Request hex from the provider."},
         {"nextOwnerAddress", RPCArg::Type::STR, RPCArg::Default{""}, "Optional owner-selected P2MR successor address. Empty retains control using a new derived signing key."}},
        RPCResult{RPCResult::Type::STR_HEX, "", "Owner authorization hex to return to the provider"},
        RPCExamples{HelpExampleCli("protx_register_operator_sign", "<request>")},
        [](const RPCHelpMan&, const node::JSONRPCRequest& request) -> UniValue {
            auto wallet{GetWalletForJSONRPCRequest(request)};
            if (!wallet) return NullUniValue;
            EnsureWalletIsUnlocked(*wallet);
            wallet->BlockUntilSyncedToCurrentChain();
            auto registration{CheckOperatorRegistrationRequest(GetWalletNodeContext(*wallet), request.params[0].get_str())};
            const auto& state{*registration.dmn->pdmnState};
            if (state.pqOwnerKey.HasActiveKey()) {
                llmq::pq::RoleCommitment successor{};
                uint8_t next_suite{p2mr::SLH_LEAF_VERSION};
                if (!request.params[1].isNull() && !request.params[1].get_str().empty()) {
                    std::string address{request.params[1].get_str()};
                    if (address.starts_with("shrincs-sha256:")) {
                        address.erase(0, std::string_view{"shrincs-sha256:"}.size());
                        next_suite = shrincs_dev::OWNER_SUITE;
                    }
                    successor = ParseAuthorityAddress(address);
                }
                auto& payload{registration.payload};
                SignHiddenGlobalOwner(*wallet, *registration.dmn, payload, false, successor, next_suite);
                CDataStream response{SER_NETWORK, PROTOCOL_VERSION};
                response << payload.owner_leaf_version;
                if (payload.version == 2) response << payload.next_owner_suite;
                if (payload.owner_leaf_version == shrincs_dev::OWNER_SUITE) {
                    response << payload.shrincs_owner_opening << payload.next_owner_commitment << payload.next_owner_nonce;
                    response.write(AsBytes(Span{payload.shrincs_owner_authorization}));
                } else {
                    response << payload.owner_opening << payload.next_owner_commitment << payload.next_owner_nonce << payload.pq_owner_authorization;
                }
                return HexStr(response);
            }
            if (!request.params[1].isNull() && !request.params[1].get_str().empty()) throw JSONRPCError(RPC_INVALID_PARAMETER, "A successor owner address requires an enrolled PQ owner");
            const auto digest{llmq::pq::GetGlobalOwnerRegistrationAuthorizationHash(Params().GetConsensus().hashGenesisBlock, registration.payload)};
            if (!digest) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid owner authorization transcript");
            CKey key;
            std::vector<unsigned char> signature;
            if (!wallet->GetKey(state.keyIDOwner, key)) {
                throw JSONRPCError(RPC_WALLET_ERROR, "The masternode owner key is not in this wallet");
            }
            if (!CHashSigner::SignHash(*digest, key, signature)) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Failed to sign operator owner authorization");
            }
            return HexStr(signature);
        }};
}

static RPCHelpMan protx_register_operator_submit()
{
    return RPCHelpMan{"protx_register_operator_submit",
        "\nChecks the customer's owner authorization, signs provider fee inputs, and submits the prepared operator registration.\n",
        {{"request", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Original prepared request hex."},
         {"signature", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Authorization returned by protx_register_operator_sign."},
         {"submit", RPCArg::Type::BOOL, RPCArg::Default{true}, "Broadcast, or return the completed transaction hex."}},
        RPCResult{RPCResult::Type::STR_HEX, "", "Transaction hash or signed transaction hex"},
        RPCExamples{HelpExampleCli("protx_register_operator_submit", "<request> <signature>")},
        [](const RPCHelpMan&, const node::JSONRPCRequest& request) -> UniValue {
            auto wallet{GetWalletForJSONRPCRequest(request)};
            if (!wallet) return NullUniValue;
            EnsureWalletIsUnlocked(*wallet);
            wallet->BlockUntilSyncedToCurrentChain();
            auto& node{GetWalletNodeContext(*wallet)};
            const auto request_hex{request.params[0].get_str()};
            auto registration{CheckOperatorRegistrationRequest(node, request_hex)};
            {
                LOCK(wallet->cs_wallet);
                for (const auto& output : registration.tx.vout) {
                    if (!output.scriptPubKey.IsUnspendable() &&
                        !(wallet->IsMine(output.scriptPubKey) & ISMINE_SPENDABLE)) {
                        throw JSONRPCError(RPC_WALLET_ERROR,
                            "Operator registration change must belong to the submitting wallet");
                    }
                }
            }
            const auto& encoded{request.params[1].get_str()};
            const bool pq{registration.dmn->pdmnState->pqOwnerKey.HasActiveKey()};
            const size_t expected{pq ? sizeof(uint8_t) + slhdsa::SIGNATURE_SIZE + 2 * slhdsa::PUBLIC_KEY_SIZE + uint256::size() : llmq::pq::COMPACT_ECDSA_SIGNATURE_SIZE};
            const bool shrincs_incumbent{pq && registration.dmn->pdmnState->pqOwnerKey.suite == shrincs_dev::OWNER_SUITE};
            const size_t header{2 + shrincs_dev::PublicKey{}.size() + llmq::pq::ROLE_COMMITMENT_SIZE + uint256::size()};
            const bool valid_size{shrincs_incumbent ? (encoded.size() > 2 * header && encoded.size() <= 2 * (header + 5777)) :
                (encoded.size() == expected * 2 || (pq && encoded.size() == (expected + 1) * 2))};
            if (!valid_size || !IsHex(encoded)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Wrong owner authorization size or encoding");
            }
            const auto signature{ParseHex(encoded)};
            if (pq) {
                CDataStream response{signature, SER_NETWORK, PROTOCOL_VERSION};
                auto& payload{registration.payload};
                response >> payload.owner_leaf_version;
                if (payload.owner_leaf_version != registration.dmn->pdmnState->pqOwnerKey.suite)
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid owner authorization: suite mismatch");
                const bool shrincs{payload.owner_leaf_version == shrincs_dev::OWNER_SUITE};
                payload.version = shrincs || signature.size() == expected + 1 ? 2 : llmq::pq::PQ_GLOBAL_KEY_PAYLOAD_VERSION;
                if (payload.version == 2) response >> payload.next_owner_suite;
                if (shrincs) {
                    response >> payload.shrincs_owner_opening >> payload.next_owner_commitment >> payload.next_owner_nonce;
                    payload.shrincs_owner_authorization.resize(response.size());
                    response.read(AsWritableBytes(Span{payload.shrincs_owner_authorization}));
                } else {
                    response >> payload.owner_opening >> payload.next_owner_commitment >> payload.next_owner_nonce >> payload.pq_owner_authorization;
                    if (!response.empty()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Trailing owner authorization bytes");
                }
            } else {
                std::copy(signature.begin(), signature.end(), registration.payload.owner_authorization.begin());
            }
            const auto& state{*registration.dmn->pdmnState};
            const bool valid{pq
                ? llmq::pq::VerifyGlobalOwnerRegistrationAuthorization(Params().GetConsensus().hashGenesisBlock,
                    registration.payload, state.keyIDOwner, state.pqOwnerKey)
                : llmq::pq::VerifyGlobalOwnerRegistrationAuthorization(Params().GetConsensus().hashGenesisBlock,
                    registration.payload, state.keyIDOwner)};
            if (!valid) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid owner authorization");
            SetTxPayload(registration.tx, registration.payload);
            const bool submit{request.params[2].isNull() || request.params[2].get_bool()};
            return SignAndSendSpecialTx(request, *wallet, registration.tx, submit, [&]() {
                // Wallet input signing may span an owner rotation or epoch cutoff.
                const auto current{CheckOperatorRegistrationRequest(node, request_hex)};
                if (current.dmn->pdmnState->pqOwnerKey != state.pqOwnerKey ||
                    current.dmn->pdmnState->keyIDOwner != state.keyIDOwner) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Operator request has stale owner authority");
                }
            }, /*check_fee_cap=*/true);
        }};
}

// SYSCOIN: one-time bootstrap/recovery of the global operator key and child root.
static RPCHelpMan MakeRegisterOperatorRPC(bool prepare_only)
{
    std::vector<RPCArg> args{
        {"proTxHash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO,
         "The deterministic masternode ProRegTx hash."},
        {"operatorKey", RPCArg::Type::STR_HEX, RPCArg::Optional::NO,
         "The exactly 64-byte SLH-DSA-SHAKE-128s secret key. Avoid exposing this argument through shell history."},
        {"chainlockSeed", RPCArg::Type::STR_HEX, RPCArg::Optional::NO,
         "The independent nonzero 32-byte ChainLock seed. It deterministically commits 65,536 epoch keys and is never placed on-chain."},
        {"feeSourceAddress", RPCArg::Type::STR, RPCArg::Default{""},
         "Funded address in this wallet; defaults to the masternode payout address. A separate provider wallet normally needs its own fee address here."},
    };
    if (!prepare_only) {
        args.emplace_back("submit", RPCArg::Type::BOOL, RPCArg::Default{true},
                          "Broadcast when true; otherwise return the signed transaction hex.");
    }
    return RPCHelpMan{
        prepare_only ? "protx_register_operator_prepare" : "protx_register_operator_key",
        prepare_only
            ? "\nPrepares and funds a PQ operator registration using only provider secrets. Send the returned request to the owner for protx_register_operator_sign, then use protx_register_operator_submit. No owner private key is needed here.\n"
            : "\nRegisters or recovers the SLH operator key using the current owner's authorization. ECDSA owners can register during preparation. From activation onward, enroll the PQ owner with protx_update_owner first. For separate provider/owner wallets use protx_register_operator_prepare/sign/submit.\n",
        std::move(args),
        RPCResult{RPCResult::Type::ANY, "", "Transaction hash, signed transaction hex, or prepared request with public details"},
        RPCExamples{HelpExampleCli(
            prepare_only ? "protx_register_operator_prepare" : "protx_register_operator_key",
            "<proTxHash> <64-byte-secret-key> <32-byte-chainlock-seed> <provider-fee-address>")},
        [prepare_only](const RPCHelpMan&, const node::JSONRPCRequest& request) -> UniValue {
            auto pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return NullUniValue;
            EnsureWalletIsUnlocked(*pwallet);
            pwallet->BlockUntilSyncedToCurrentChain();

            node::NodeContext& node = GetWalletNodeContext(*pwallet);
            const uint256 pro_tx_hash = ParseHashV(request.params[0], "proTxHash");
            auto operator_key = ParseSLHSecretKey(request.params[1].get_str(),
                                                  "operatorKey");
            llmq::pq::ChainLockMasterSeed chainlock_seed{};
            ParseChainLockMasterSeed(request.params[2].get_str(),
                                     chainlock_seed);
            const SensitiveChainLockSeedGuard chainlock_seed_guard{
                chainlock_seed};

            CDeterministicMNCPtr dmn;
            uint32_t key_version{1};
            uint32_t tree_generation{1};
            std::optional<llmq::pq::GlobalKeyRecord> previous_key;
            {
                LOCK(cs_main);
                const CBlockIndex* tip = node.chainman->ActiveTip();
                if (tip == nullptr) {
                    throw JSONRPCError(RPC_INTERNAL_ERROR,
                                       "Active chain tip is unavailable");
                }
                EnsurePQPreparationRPCActive(tip->nHeight);
                dmn = deterministicMNManager->GetListForBlock(tip).GetMN(pro_tx_hash);
                if (!dmn) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER,
                                       "Masternode not found at active tip");
                }

                RequireEnrolledOwnerAfterActivation(*dmn, tip->nHeight);
                llmq::pq::PQRegistryReadView snapshot;
                std::string registry_error;
                if (!deterministicMNManager->GetPQRegistryReadView(
                        tip, snapshot, registry_error)) {
                    throw JSONRPCError(
                        RPC_INTERNAL_ERROR,
                        "Unable to read PQ registry snapshot: " + registry_error);
                }
                if (const auto* state = snapshot.FindOperator(pro_tx_hash)) {
                    if (state->HasActiveGlobalKey()) {
                        throw JSONRPCError(
                            RPC_INVALID_PARAMETER,
                            "An active global key already exists; use the rotation transaction path");
                    }
                    if (state->has_global_key != 0) {
                        if (state->global_key.key_version ==
                            std::numeric_limits<uint32_t>::max()) {
                            throw JSONRPCError(RPC_INVALID_PARAMETER,
                                               "Global key version is exhausted");
                        }
                        key_version = state->global_key.key_version + 1;
                        previous_key = state->global_key;
                        // SYSCOIN: recovery advances to a fresh tree generation.
                        if (!llmq::pq::CanAdvanceChildKeyTreeGeneration(
                                state->global_key.child_key_commitment.generation)) {
                            throw JSONRPCError(
                                RPC_INVALID_PARAMETER,
                                "Child-key tree generation is exhausted");
                        }
                        tree_generation =
                            state->global_key.child_key_commitment.generation + 1;
                    }
                }
            }

            const auto child_commitment = BuildCurrentChildKeyTreeCommitment(
                node, chainlock_seed, pro_tx_hash, tree_generation);

            llmq::pq::GlobalKeyTxPayload payload;
            if (dmn->pdmnState->pqOwnerKey.HasActiveKey()) {
                payload.owner_type = llmq::pq::GlobalKeyOwner::P2MR;
                payload.owner_key_version = dmn->pdmnState->pqOwnerKey.key_version;
            }
            payload.operation = llmq::pq::GlobalKeyOperation::INITIAL;
            payload.pro_tx_hash = pro_tx_hash;
            payload.candidate.key_version = key_version;
            if (!operator_key.GetPublicKey(payload.candidate.public_key)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   "Unable to derive the SLH-DSA public key");
            }
            payload.candidate.child_key_commitment = child_commitment;
            payload.transaction_inputs_hash = uint256::ONEV;
            SignInitialGlobalKeyPayload(
                payload, *pwallet, *dmn, operator_key,
                previous_key ? &*previous_key : nullptr, true);

            CMutableTransaction tx;
            tx.nVersion = llmq::pq::PQ_GLOBAL_KEY_TX_VERSION;
            CTxDestination fee_source;
            if (!request.params[3].isNull() &&
                !request.params[3].get_str().empty()) {
                fee_source = DecodeDestination(request.params[3].get_str());
                if (!IsValidDestination(fee_source)) {
                    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY,
                                       "Invalid fee source address");
                }
            } else if (!ExtractDestination(dmn->pdmnState->scriptPayout,
                                           fee_source)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   "Masternode payout script has no usable fee address");
            }
            FundSpecialTx(*pwallet, tx, payload, fee_source);
            payload.transaction_inputs_hash = CalcTxInputsHash(CTransaction(tx));
            SignInitialGlobalKeyPayload(
                payload, *pwallet, *dmn, operator_key,
                previous_key ? &*previous_key : nullptr, prepare_only);
            SetTxPayload(tx, payload);

            if (prepare_only) {
                const auto prepared{MakeOperatorRegistrationRequest(tx, operator_key)};
                auto checked{CheckOperatorRegistrationRequest(node, prepared)};
                UniValue result{DescribeOperatorRegistration(checked)};
                result.pushKV("request", prepared);
                return result;
            }

            const bool submit = request.params[4].isNull() ||
                                request.params[4].get_bool();
            return SignAndSendSpecialTx(request, *pwallet, tx, submit, [&]() {
                EnsureCurrentChildKeyCommitmentSchedule(node, child_commitment);
            });
        },
    };
}

static RPCHelpMan protx_register_operator_key() { return MakeRegisterOperatorRPC(false); }
static RPCHelpMan protx_register_operator_prepare() { return MakeRegisterOperatorRPC(true); }

static RPCHelpMan protx_generate_owner_key()
{
    return RPCHelpMan{"protx_generate_owner_key",
        "\nGenerates an independent owner key in this wallet and returns its initial P2MR owner address. Back up the wallet after generation.\n",
        {{"scheme", RPCArg::Type::STR, RPCArg::Default{"slh-shake-128s"}, "slh-shake-128s or active shrincs-sha256"}}, RPCResult{RPCResult::Type::STR, "", "P2MR owner address"},
        RPCExamples{HelpExampleCli("protx_generate_owner_key", "")},
        [](const RPCHelpMan&, const node::JSONRPCRequest& request) -> UniValue {
            auto wallet{GetWalletForJSONRPCRequest(request)};
            if (!wallet) return NullUniValue;
            EnsureWalletIsUnlocked(*wallet);
            slhdsa::PublicKey public_key{};
            std::string error;
            if (!request.params[0].isNull() && request.params[0].get_str() != "slh-shake-128s") {
                auto& cm{*GetWalletNodeContext(*wallet).chainman};
                const bool active{WITH_LOCK(cs_main, return (p2mr::ExtraPaymentVerificationFlags(Params().GetConsensus(), cm.ActiveHeight()) & SCRIPT_VERIFY_SHRINCS_OWNER) != 0)};
                if (request.params[0].get_str() != "shrincs-sha256" || !active) throw JSONRPCError(RPC_INVALID_PARAMETER, "Unsupported or inactive owner scheme");
                if (!wallet->GenerateShrincsOwner(public_key, error)) throw JSONRPCError(RPC_WALLET_ERROR, error);
                return EncodeP2MRAddress(public_key);
            }
            if (!wallet->GenerateOwnerKey(public_key, error)) {
                throw JSONRPCError(RPC_WALLET_ERROR, error);
            }
            return EncodeP2MRAddress(llmq::pq::OwnerAuthorityCommitment(Params().GetConsensus().hashGenesisBlock, public_key));
        }};
}

static RPCHelpMan protx_generate_collateral_key()
{
    return RPCHelpMan{"protx_generate_collateral_key",
        "Creates an independent SLH cold key in this wallet. Back up this wallet after generation. Only the commitment and its P2MR address are needed to roll collateral.\n",
        {{"bootstrapOwnerAddress", RPCArg::Type::STR, RPCArg::Default{""}, "Initial P2MR owner for an independently funded, owner-bound collateral outpoint. Omit for atomic registration or collateral rollover."}}, RPCResult{RPCResult::Type::OBJ, "", "Cold collateral destination", {
            {RPCResult::Type::STR_HEX, "key_commitment", "Public policy opening for a separate wallet to verify this collateral address"},
            {RPCResult::Type::STR_HEX, "bootstrap_owner_root", true, "Raw 32-byte bootstrap owner witness program"},
            {RPCResult::Type::STR, "bootstrap_owner_address", true, "Initial owner bound to this cold collateral"},
            {RPCResult::Type::STR, "address", "Verify that the replacement collateral pays this address"},
        }},
        RPCExamples{HelpExampleCli("protx_generate_collateral_key", "")},
        [](const RPCHelpMan&, const node::JSONRPCRequest& request) -> UniValue {
            auto wallet{GetWalletForJSONRPCRequest(request)};
            if (!wallet) return NullUniValue;
            EnsureWalletIsUnlocked(*wallet);
            slhdsa::PublicKey public_key{};
            std::string error;
            std::optional<uint256> bootstrap;
            if (!request.params[0].isNull() && !request.params[0].get_str().empty()) {
                const auto root{ParseAuthorityAddress(request.params[0].get_str())};
                CheckLocalOwnerCommitment(*wallet, root);
                bootstrap.emplace(Span{root});
            }
            if (!wallet->GenerateCollateralKey(public_key, error, bootstrap)) throw JSONRPCError(RPC_WALLET_ERROR, error);
            const auto& genesis{Params().GetConsensus().hashGenesisBlock};
            const auto commitment{p2mr::KeyCommitment(genesis, public_key)};
            CTxDestination destination;
            if (!ExtractDestination(bootstrap ? p2mr::BoundCollateralScript(genesis, commitment, *bootstrap) : p2mr::CollateralScript(genesis, commitment), destination)) {
                throw JSONRPCError(RPC_INTERNAL_ERROR, "Unable to encode collateral destination");
            }
            UniValue result{UniValue::VOBJ};
            if (bootstrap) {
                result.pushKV("bootstrap_owner_address", EncodeP2MRAddress(*bootstrap));
                result.pushKV("bootstrap_owner_root", HexStr(*bootstrap));
            }
            result.pushKV("key_commitment", commitment.GetHex());
            result.pushKV("address", EncodeDestination(destination));
            return result;
        }};
}

static RPCHelpMan protx_update_owner()
{
    return RPCHelpMan{"protx_update_owner",
        "\nMigrates an existing ECDSA owner to SLH, or rotates its SLH owner key. Requires the current owner key. Prefix an explicit SHRINCS successor address with shrincs-sha256:. An explicit successor transfers control to the holder of that P2MR owner address. An empty successor derives a fresh signing key from the existing owner backup. Optionally enrolls the separate PQ voting key in the same transaction. Preserves payout and operator keys. Available from PQ preparation; active PQ owner and voting keys, plus the operator commitment, are required for rewards at activation. An optional P2MR collateral address rolls the whole registered principal into a separate P2MR output and preserves seniority.\n",
        {{"proTxHash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Masternode registration hash."},
         {"ownerAddress", RPCArg::Type::STR, RPCArg::Default{""}, "New P2MR owner address from protx_generate_owner_key. Empty automatically rotates an enrolled owner and preserves wallet control."},
         {"feeSourceAddress", RPCArg::Type::STR, RPCArg::Default{""}, "Fee source, or empty to use the existing payout address."},
         {"votingAddress", RPCArg::Type::STR, RPCArg::Default{""}, "P2MR address from protx_generate_voting_key. Empty preserves the current key. After activation, revoke (or 64 zeroes) revokes it. Before activation only initial voting enrollment is allowed."},
         {"collateralAddress", RPCArg::Type::STR, RPCArg::Default{""}, "Cold P2MR address from protx_generate_collateral_key. Empty leaves collateral in place."},
         {"submit", RPCArg::Type::BOOL, RPCArg::Default{true}, "Broadcast the signed transaction. False returns transaction hex so a separate collateral wallet can verify the destination and sign."},
         {"collateralInputDescriptor", RPCArg::Type::STR, RPCArg::Default{""}, "Public input descriptor with checksum from the collateral custodian, for estimating fees on script-hash collateral."},
         {"collateralKeyCommitment", RPCArg::Type::STR, RPCArg::Default{""}, "Public key_commitment from protx_generate_collateral_key. Required when the new collateral address belongs to another wallet."}},
        RPCResult{RPCResult::Type::STR_HEX, "", "Transaction hash, or signed transaction hex when submit is false"},
        RPCExamples{HelpExampleCli("protx_update_owner", "<proTxHash> <ownerAddress> <feeSourceAddress> <votingAddress>")},
        [](const RPCHelpMan&, const node::JSONRPCRequest& request) -> UniValue {
            auto wallet{GetWalletForJSONRPCRequest(request)};
            if (!wallet) return NullUniValue;
            EnsureWalletIsUnlocked(*wallet);
            wallet->BlockUntilSyncedToCurrentChain();
            auto& node{GetWalletNodeContext(*wallet)};
            CProUpRegTx payload;
            payload.nVersion = CProUpRegTx::PQ_VERSION;
            payload.proTxHash = ParseHashV(request.params[0], "proTxHash");
            if (!request.params[1].isNull() && !request.params[1].get_str().empty()) {
                std::string address{request.params[1].get_str()};
                if (address.starts_with("shrincs-sha256:")) { payload.nMode |= CProUpRegTx::SHRINCS_SUCCESSOR; address.erase(0, std::string_view{"shrincs-sha256:"}.size()); }
                payload.pqOwnerCommitment = ParseAuthorityAddress(address);
            }
            CDeterministicMNCPtr dmn;
            bool preparation{false};
            {
                LOCK(cs_main);
                const CBlockIndex* tip{node.chainman->ActiveTip()};
                if (!tip) throw JSONRPCError(RPC_INTERNAL_ERROR, "Active chain tip is unavailable");
                EnsurePQPreparationRPCActive(tip->nHeight);
                preparation = Consensus::CheckPQLegacyReplay(
                    Params().GetConsensus(), tip->nHeight + 1) != Consensus::PQLegacyReplayResult::RETIRED;
                dmn = deterministicMNManager->GetListForBlock(tip).GetMN(payload.proTxHash);
            }
            if (!dmn) throw JSONRPCError(RPC_INVALID_PARAMETER, "Masternode not found at active tip");
            const auto& state{*dmn->pdmnState};
            if (!state.pqOwnerKey.HasActiveKey() && llmq::pq::IsNullOwnerPublicKey(payload.pqOwnerCommitment)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Initial owner enrollment needs a P2MR address from protx_generate_owner_key");
            }
            payload.ownerKeyVersion = state.pqOwnerKey.key_version;
            payload.keyIDVoting = state.keyIDVoting;
            payload.pqVotingCommitment = state.pqVotingKey.commitment;
            if (!request.params[3].isNull() && !request.params[3].get_str().empty()) {
                const bool can_change_voter{!preparation && state.pqOwnerKey.HasActiveKey()};
                payload.pqVotingCommitment = ParseAuthorityAddress(request.params[3].get_str(), /*allow_voting_revocation=*/can_change_voter);
                CheckLocalVotingAddress(*wallet, payload.pqVotingCommitment);
                if (!can_change_voter && state.pqVotingKey.key_version != 0 &&
                    payload.pqVotingCommitment != state.pqVotingKey.commitment) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Only initial PQ voting enrollment is allowed during preparation or first owner enrollment");
                }
            }
            const bool rollover{!request.params[4].isNull() && !request.params[4].get_str().empty()};
            const bool submit{request.params[5].isNull() || request.params[5].get_bool()};
            if (rollover) {
                payload.nMode |= CProUpRegTx::COLLATERAL_ROLLOVER;
                const auto root{DecodeP2MRAddress(request.params[4].get_str())};
                if (!root || root->IsNull()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected a P2MR collateral address for this network");
                payload.collateralKeyCommitment = ResolveCollateralCommitment(*wallet, *root, request.params[7]);
            } else if (!request.params[7].isNull() && !request.params[7].get_str().empty()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "collateralKeyCommitment requires a collateral address");
            }
            payload.scriptPayout = state.scriptPayout;
            payload.pqOwnerLeafVersion = state.pqOwnerKey.HasActiveKey() ? state.pqOwnerKey.suite : 0;
            payload.vchSig.resize(payload.pqOwnerLeafVersion == shrincs_dev::OWNER_SUITE ? 5777 : state.pqOwnerKey.HasActiveKey() ? slhdsa::SIGNATURE_SIZE : 65);
            CTxDestination fee_source;
            if (!request.params[2].isNull() && !request.params[2].get_str().empty()) {
                fee_source = DecodeDestination(request.params[2].get_str());
                if (!IsValidDestination(fee_source)) {
                    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid fee source address");
                }
            } else if (!ExtractDestination(state.scriptPayout, fee_source)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Masternode payout script has no usable fee address");
            }
            CMutableTransaction tx;
            tx.nVersion = SYSCOIN_TX_VERSION_MN_UPDATE_REGISTRAR;
            std::optional<std::pair<COutPoint, CTxOut>> collateral;
            if (rollover) {
                const auto& genesis{Params().GetConsensus().hashGenesisBlock};
                const CScript replacement{p2mr::CollateralScript(genesis, payload.collateralKeyCommitment)};
                const CScript fee_script{GetScriptForDestination(fee_source)};
                if (replacement == state.scriptPayout ||
                    (p2mr::IsOutput(fee_script) && !wallet->CanFundColdCollateral(fee_script, payload.collateralKeyCommitment))) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Use separate payout and fee addresses for cold collateral");
                }
                std::map<COutPoint, Coin> coins{{dmn->collateralOutpoint, Coin{}}};
                wallet->chain().findCoins(coins);
                const Coin& old{coins.at(dmn->collateralOutpoint)};
                if (old.IsSpent()) throw JSONRPCError(RPC_INVALID_PARAMETER, "The registered collateral is already spent");
                collateral.emplace(dmn->collateralOutpoint, old.out);
                payload.collateralOutputIndex = 0;
                tx.vout.emplace_back(old.out.nValue, replacement);
            }
            FundSpecialTx(*wallet, tx, payload, fee_source, collateral,
                          request.params[6].isNull() ? "" : request.params[6].get_str(), {}, !state.boundCollateralKeyCommitment.IsNull());
            UpdateSpecialTxInputsHash(tx, payload);
            SignRegistrarOwner(*wallet, *dmn, tx, payload);
            SetTxPayload(tx, payload);
            return SignAndSendSpecialTx(request, *wallet, tx, submit, [&]() {
                LOCK(cs_main);
                const auto* tip{node.chainman->ActiveTip()};
                const auto current{tip ? deterministicMNManager->GetListForBlock(tip).GetMN(payload.proTxHash) : nullptr};
                if (!current || current->collateralOutpoint != dmn->collateralOutpoint || current->pdmnState->pqOwnerKey != state.pqOwnerKey ||
                    current->pdmnState->keyIDOwner != state.keyIDOwner ||
                    current->pdmnState->keyIDVoting != state.keyIDVoting ||
                    current->pdmnState->pqVotingKey != state.pqVotingKey ||
                    current->pdmnState->scriptPayout != state.scriptPayout) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Owner or registrar state changed while signing; retry the update");
                }
            }, false, rollover && !submit ? std::optional<COutPoint>{dmn->collateralOutpoint} : std::nullopt);
        }};
}

static RPCHelpMan protx_generate_voting_key()
{
    return RPCHelpMan{
        "protx_generate_voting_key",
        "\nGenerates an independent reusable SLH-DSA proposal-funding voting key in this wallet.\n"
        "Give the returned P2MR voting address to the masternode owner for registration. The voting key stays in this wallet.\n"
        "Back up the full wallet with backupwallet after generation. Descriptor exports and earlier backups cannot recover this independent key.\n",
        {},
        RPCResult{RPCResult::Type::STR, "", "P2MR voting address"},
        RPCExamples{HelpExampleCli("protx_generate_voting_key", "")},
        [&](const RPCHelpMan&, const node::JSONRPCRequest& request) -> UniValue {
            auto wallet{GetWalletForJSONRPCRequest(request)};
            if (!wallet) return NullUniValue;
            EnsureWalletIsUnlocked(*wallet);
            slhdsa::PublicKey public_key;
            std::string error;
            if (!wallet->GenerateVotingKey(public_key, error)) {
                throw JSONRPCError(RPC_WALLET_ERROR, error);
            }
            return EncodeP2MRAddress(llmq::pq::VotingAuthorityCommitment(Params().GetConsensus().hashGenesisBlock, public_key));
        }};
}

static RPCHelpMan protx_generate_operator_keypair()
{
    return RPCHelpMan{
        "protx_generate_operator_keypair",
        "\nGenerates independent local secrets for PQ masternode operation. Store both securely; this RPC does not persist them.\n",
        {},
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "operatorKey",
             "Canonical 64-byte global SLH-DSA secret key"},
            {RPCResult::Type::STR_HEX, "chainlockSeed",
             "Independent 32-byte ChainLock child-key master seed"},
        }},
        RPCExamples{HelpExampleCli("protx_generate_operator_keypair", "")},
        [&](const RPCHelpMan&, const node::JSONRPCRequest&) -> UniValue {
            return protx_generate_operator_keys();
        },
    };
}

// SYSCOIN: current-PQ-authorized global operator rotation.
static RPCHelpMan MakeRotateOperatorRPC(bool prepare_only)
{
    std::vector<RPCArg> args{
        {"proTxHash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO,
         "The deterministic masternode ProRegTx hash."},
        {"currentOperatorKey", RPCArg::Type::STR_HEX, RPCArg::Optional::NO,
         "The current 64-byte SLH-DSA secret key."},
        {"newOperatorKey", RPCArg::Type::STR_HEX, RPCArg::Optional::NO,
         "The replacement 64-byte SLH-DSA secret key."},
        {"feeSourceAddress", RPCArg::Type::STR, RPCArg::Default{""},
         "Wallet address used to fund the transaction; defaults to the masternode payout address."}
    };
    if (!prepare_only) args.emplace_back("submit", RPCArg::Type::BOOL, RPCArg::Default{true},
        "Broadcast when true, otherwise return the signed transaction hex.");
    args.emplace_back("newChainlockSeed", RPCArg::Type::STR, RPCArg::Default{""},
        "Optional independent 32-byte ChainLock seed for an exceptional child-root rotation. Empty preserves the current root.");
    return RPCHelpMan{
        prepare_only ? "protx_rotate_operator_prepare" : "protx_rotate_operator_key",
        prepare_only ? "\nPrepares a provider-funded operator rotation for the current PQ owner to sign with protx_register_operator_sign. Submit the signed response with protx_register_operator_submit.\n"
                     : "\nRotates an active global SLH-DSA operator key. The incumbent operator signs the replacement. An enrolled PQ owner opens its current key and authorizes the successor.\n",
        std::move(args),
        RPCResult{RPCResult::Type::ANY, "", "Transaction hash, signed transaction hex, or prepared request with public details"},
        RPCExamples{HelpExampleCli(
            "protx_rotate_operator_key", "<proTxHash> <current-key> <new-key>")},
        [prepare_only](const RPCHelpMan&, const node::JSONRPCRequest& request) -> UniValue {
            auto pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return NullUniValue;
            EnsureWalletIsUnlocked(*pwallet);
            pwallet->BlockUntilSyncedToCurrentChain();

            node::NodeContext& node = GetWalletNodeContext(*pwallet);
            const uint256 pro_tx_hash = ParseHashV(request.params[0], "proTxHash");
            auto current_key = ParseSLHSecretKey(
                request.params[1].get_str(), "currentOperatorKey");
            auto new_key = ParseSLHSecretKey(
                request.params[2].get_str(), "newOperatorKey");
            llmq::pq::ChainLockMasterSeed replacement_chainlock_seed{};
            const SensitiveChainLockSeedGuard replacement_seed_guard{
                replacement_chainlock_seed};
            const bool rotate_child_root{
                !request.params[prepare_only ? 4 : 5].isNull() &&
                !request.params[prepare_only ? 4 : 5].get_str().empty()};
            if (rotate_child_root) {
                ParseChainLockMasterSeed(request.params[prepare_only ? 4 : 5].get_str(),
                                         replacement_chainlock_seed);
            }

            CDeterministicMNCPtr dmn;
            llmq::pq::OperatorKeyState operator_state;
            uint32_t replacement_tree_generation{0};
            {
                LOCK(cs_main);
                const CBlockIndex* tip = node.chainman->ActiveTip();
                if (tip == nullptr) {
                    throw JSONRPCError(RPC_INTERNAL_ERROR,
                                       "Active chain tip is unavailable");
                }
                EnsurePQPreparationRPCActive(tip->nHeight);
                dmn = deterministicMNManager->GetListForBlock(tip).GetMN(pro_tx_hash);
                if (!dmn) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER,
                                       "Masternode not found at active tip");
                }
                operator_state = GetActivePQOperator(
                    tip, *dmn, current_key);
                if (rotate_child_root) {
                    const auto& current_commitment{
                        operator_state.global_key.child_key_commitment};
                    if (!llmq::pq::CanAdvanceChildKeyTreeGeneration(
                            current_commitment.generation)) {
                        throw JSONRPCError(
                            RPC_INVALID_PARAMETER,
                            "Child-key tree generation is exhausted");
                    }
                    replacement_tree_generation =
                        current_commitment.generation + 1;
                }
            }
            if (operator_state.global_key.key_version ==
                std::numeric_limits<uint32_t>::max()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   "Global key version is exhausted");
            }

            llmq::pq::GlobalKeyTxPayload payload;
            if (prepare_only && !dmn->pdmnState->pqOwnerKey.HasActiveKey()) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Rotation handoff requires an enrolled PQ owner");
            }
            payload.operation = llmq::pq::GlobalKeyOperation::ROTATE;
            payload.pro_tx_hash = pro_tx_hash;
            payload.candidate.key_version =
                operator_state.global_key.key_version + 1;
            if (!new_key.GetPublicKey(payload.candidate.public_key) ||
                payload.candidate.public_key ==
                    operator_state.global_key.public_key) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   "Replacement global key must be different");
            }
            payload.candidate.child_key_commitment =
                operator_state.global_key.child_key_commitment;
            if (rotate_child_root) {
                payload.candidate.child_key_commitment =
                    BuildCurrentChildKeyTreeCommitment(
                        node,
                        replacement_chainlock_seed,
                        pro_tx_hash,
                        replacement_tree_generation);
                if (payload.candidate.child_key_commitment.root ==
                    operator_state.global_key.child_key_commitment.root) {
                    throw JSONRPCError(
                        RPC_INTERNAL_ERROR,
                        "Replacement child-key root unexpectedly matches the current root");
                }
            }
            payload.transaction_inputs_hash = uint256::ONEV;
            if (dmn->pdmnState->pqOwnerKey.HasActiveKey()) SignHiddenGlobalOwner(*pwallet, *dmn, payload, true);
            else CheckWalletGlobalCollateral(*pwallet, *dmn, payload);
            SignGlobalKeyRotationPayload(payload, operator_state.global_key,
                                         current_key);

            CMutableTransaction tx;
            tx.nVersion = llmq::pq::PQ_GLOBAL_KEY_TX_VERSION;
            CTxDestination fee_source;
            if (!request.params[3].isNull() &&
                !request.params[3].get_str().empty()) {
                fee_source = DecodeDestination(request.params[3].get_str());
                if (!IsValidDestination(fee_source)) {
                    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY,
                                       "Invalid fee source address");
                }
            } else if (!ExtractDestination(dmn->pdmnState->scriptPayout,
                                           fee_source)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   "Masternode payout script has no usable fee address");
            }
            FundSpecialTx(*pwallet, tx, payload, fee_source);
            payload.transaction_inputs_hash = CalcTxInputsHash(CTransaction(tx));
            if (dmn->pdmnState->pqOwnerKey.HasActiveKey()) SignHiddenGlobalOwner(*pwallet, *dmn, payload, prepare_only);
            SignGlobalKeyRotationPayload(payload, operator_state.global_key,
                                         current_key);
            SetTxPayload(tx, payload);

            if (prepare_only) {
                const auto prepared{MakeOperatorRegistrationRequest(tx, new_key)};
                auto result{DescribeOperatorRegistration(CheckOperatorRegistrationRequest(node, prepared))};
                result.pushKV("request", prepared);
                return result;
            }
            const bool submit = request.params[4].isNull() ||
                                request.params[4].get_bool();
            return SignAndSendSpecialTx(request, *pwallet, tx, submit, [&]() {
                if (rotate_child_root) {
                    EnsureCurrentChildKeyCommitmentSchedule(
                        node, payload.candidate.child_key_commitment);
                }
            });
        },
    };
}

static RPCHelpMan protx_rotate_operator_key() { return MakeRotateOperatorRPC(false); }
static RPCHelpMan protx_rotate_operator_prepare() { return MakeRotateOperatorRPC(true); }

static RPCHelpMan protx_recovery_ready()
{
    return RPCHelpMan{
        "protx_recovery_ready",
        "\nDeclares PQ recovery readiness for one four-epoch recovery group. The current operator key signs the fixed branch reference and transaction inputs; this does not rotate keys, revive PoSe, or change payments.\n",
        {
            {"proTxHash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO,
             "The deterministic masternode ProRegTx hash."},
            {"operatorKey", RPCArg::Type::STR_HEX, RPCArg::Optional::NO,
             "The current 64-byte SLH-DSA operator secret key."},
            {"group", RPCArg::Type::NUM, RPCArg::Optional::NO,
             "Recovery group index q, covering epochs 4q through 4q+3."},
            {"feeSourceAddress", RPCArg::Type::STR, RPCArg::Default{""},
             "Wallet fee address; defaults to the masternode payout address."},
            {"submit", RPCArg::Type::BOOL, RPCArg::Default{true},
             "Broadcast when true; otherwise return signed transaction hex."},
        },
        RPCResult{RPCResult::Type::STR_HEX, "", "Transaction hash or signed transaction hex"},
        RPCExamples{HelpExampleCli("protx_recovery_ready", "<proTxHash> <operator-key> <group>")},
        [&](const RPCHelpMan&, const node::JSONRPCRequest& request) -> UniValue {
            auto pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return NullUniValue;
            EnsureWalletIsUnlocked(*pwallet);
            pwallet->BlockUntilSyncedToCurrentChain();
            node::NodeContext& node = GetWalletNodeContext(*pwallet);
            const uint256 pro_tx_hash{ParseHashV(request.params[0], "proTxHash")};
            auto operator_key{ParseSLHSecretKey(request.params[1].get_str(), "operatorKey")};
            const int64_t group{request.params[2].getInt<int64_t>()};
            if (group < 0 || group > std::numeric_limits<uint32_t>::max() / 4) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Recovery group is out of range");
            }

            CDeterministicMNCPtr dmn;
            llmq::pq::OperatorKeyState operator_state;
            llmq::pq::RecoveryReadinessTxPayload payload;
            {
                LOCK(cs_main);
                const CBlockIndex* tip{node.chainman->ActiveTip()};
                if (tip == nullptr) {
                    throw JSONRPCError(RPC_INTERNAL_ERROR, "Active chain tip is unavailable");
                }
                EnsurePQProviderRPCActive(tip->nHeight);
                llmq::pq::PQRegistryConfig config;
                if (llmq::pq::GetPQRegistryConfig(Params().GetConsensus(), config) !=
                    llmq::pq::PQRegistryDeploymentResult::VALID) {
                    throw JSONRPCError(RPC_MISC_ERROR, "PQ registry is not configured");
                }
                const auto coordinates{llmq::pq::DeriveRecoveryRefreshCoordinates(
                    config.schedule, config.btcc_schedule, config.recovery_refresh,
                    static_cast<uint32_t>(group))};
                if (!coordinates || tip->nHeight + 1 < config.recovery_refresh.activation_height ||
                    tip->nHeight < coordinates->readiness_reference_height ||
                    tip->nHeight >= coordinates->snapshot_height) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER,
                                       "The next block is outside this group's readiness window");
                }
                const CBlockIndex* reference{tip->GetAncestor(coordinates->readiness_reference_height)};
                if (reference == nullptr) {
                    throw JSONRPCError(RPC_INTERNAL_ERROR, "Readiness reference block is unavailable");
                }
                dmn = deterministicMNManager->GetListForBlock(tip).GetMN(pro_tx_hash);
                if (!dmn) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Masternode not found at active tip");
                }
                operator_state = GetActivePQOperator(tip, *dmn, operator_key);
                payload.readiness.pro_tx_hash = pro_tx_hash;
                payload.readiness.global_key_version = operator_state.global_key.key_version;
                payload.readiness.group = static_cast<uint32_t>(group);
                payload.readiness.reference_height = coordinates->readiness_reference_height;
                payload.readiness.reference_hash = reference->GetBlockHash();
            }
            payload.readiness.transaction_inputs_hash = uint256::ONEV;
            payload.signature[0] = 1;
            CMutableTransaction tx;
            tx.nVersion = llmq::pq::PQ_RECOVERY_READINESS_TX_VERSION;
            CTxDestination fee_source;
            if (!request.params[3].isNull() && !request.params[3].get_str().empty()) {
                fee_source = DecodeDestination(request.params[3].get_str());
                if (!IsValidDestination(fee_source)) {
                    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid fee source address");
                }
            } else if (!ExtractDestination(dmn->pdmnState->scriptPayout, fee_source)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                                   "Masternode payout script has no usable fee address");
            }
            FundSpecialTx(*pwallet, tx, payload, fee_source);
            payload.readiness.transaction_inputs_hash = CalcTxInputsHash(CTransaction(tx));
            const auto digest{llmq::pq::GetRecoveryReadinessAuthorizationHash(
                Params().GetConsensus().hashGenesisBlock, operator_state.global_key,
                payload.readiness)};
            if (!digest || !slhdsa::SignDeterministic(
                    operator_key, std::span<const uint8_t>{digest->begin(), digest->size()},
                    llmq::pq::GetGlobalAuthContext(llmq::pq::GlobalAuthPurpose::RECOVERY_READINESS),
                    payload.signature)) {
                throw JSONRPCError(RPC_INTERNAL_ERROR, "Failed to sign PQ recovery readiness");
            }
            SetTxPayload(tx, payload);
            const bool submit{request.params[4].isNull() || request.params[4].get_bool()};
            return SignAndSendSpecialTx(request, *pwallet, tx, submit, [&]() {
                LOCK(cs_main);
                TxValidationState state;
                if (!deterministicMNManager->CheckPQTransaction(
                        CTransaction(tx), node.chainman->ActiveTip(), state, node.chainman->ActiveChainstate().CoinsTip(),
                        /*fJustCheck=*/false, /*check_sigs=*/true)) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER,
                                       "Readiness declaration is no longer valid: " + state.ToString());
                }
            });
        },
    };
}

// SYSCOIN: provider service updates use the registered global SLH key.
static RPCHelpMan protx_update_service()
{
    return RPCHelpMan{"protx_update_service",
        "\nCreates and sends a ProUpServTx to the network. This will update the IP address\n"
        "of a masternode.\n"
        "If this is done for a masternode that got PoSe-banned, the ProUpServTx will also revive this masternode.\n",
        {
            {"proTxHash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The hash of the initial ProRegTx."},
            {"ipAndPort", RPCArg::Type::STR, RPCArg::Optional::NO, "IP and port in the form \"IP:PORT\".\n"
                "Must be unique on the network. Can be set to 0, which will require a ProUpServTx afterwards."},
            {"operatorKey", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The 64-byte SLH-DSA-SHAKE-128s global operator secret key."},
            {"nevmAddress", RPCArg::Type::STR, RPCArg::Optional::NO, "The NEVM address to associate with NEVM registry.\n"
                    "If set to an empty string, any existing NEVM registry entry will be removed."},
            {"operatorPayoutAddress", RPCArg::Type::STR, RPCArg::Default{""}, "The address used for operator reward payments.\n"
                "Only allowed when the ProRegTx had a non-zero operatorReward value.\n"
                "If set to an empty string, the currently active payout address is reused."},
            {"feeSourceAddress", RPCArg::Type::STR, RPCArg::Default{""}, "If specified, the wallet will only use coins from this address to fund ProTx.\n"
                "If not specified, payoutAddress is the one that is going to be used.\n"
                "The private key belonging to this address must be known in your wallet."},
        },
        RPCResult{RPCResult::Type::STR_HEX, "", "The transaction hash in hex"},
        RPCExamples{
            HelpExampleCli("protx_update_service", "<proTxHash> 173.249.49.9:18369 <64-byte-slh-secret-hex> <nevm-address> <operator-payout-address>")
            + HelpExampleRpc("protx_update_service", "\"<proTxHash>\", \"173.249.49.9:18369\", \"<64-byte-slh-secret-hex>\", \"<nevm-address>\", \"<operator-payout-address>\"")
        },
    [&](const RPCHelpMan& self, const node::JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<wallet::CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return NullUniValue;

    EnsureWalletIsUnlocked(*pwallet);

    pwallet->BlockUntilSyncedToCurrentChain();

    node::NodeContext& node = GetWalletNodeContext(*pwallet);
    CProUpServTx ptx;
    int current_height;
    {
        LOCK(cs_main);
        current_height = *pwallet->chain().getHeight();
    }
    EnsurePQProviderRPCActive(current_height);
    ptx.nVersion = CProUpServTx::PQ_VERSION;
    ptx.proTxHash = ParseHashV(request.params[0], "proTxHash");
    std::optional<CService> addr = Lookup(request.params[1].get_str().c_str(), Params().GetDefaultPort(), false);
    if (!addr.has_value()) {
        throw std::runtime_error(strprintf("Invalid network address %s", request.params[1].get_str()));
    }
    ptx.addr = addr.value();

    auto keyOperator = ParseSLHSecretKey(request.params[2].get_str(), "operatorKey");
    auto mnList = deterministicMNManager->GetListAtChainTip();
    auto dmn = mnList.GetMN(ptx.proTxHash);
    if (!dmn) {
        throw std::runtime_error(strprintf("Masternode with proTxHash %s not found", ptx.proTxHash.ToString()));
    }
    llmq::pq::OperatorKeyState operator_state;
    {
        LOCK(cs_main);
        operator_state = GetActivePQOperator(
            node.chainman->ActiveTip(), *dmn, keyOperator);
    }
    ptx.globalKeyVersion = operator_state.global_key.key_version;

    CMutableTransaction tx;
    tx.nVersion = SYSCOIN_TX_VERSION_MN_UPDATE_SERVICE;

    if (!request.params[3].isNull()) {
        std::string nevmAddressStr = request.params[3].get_str();
        if(nevmAddressStr.size() > 0) {
            // Check if the string starts with "0x" and remove it
            if (nevmAddressStr.rfind("0x", 0) == 0) {
                nevmAddressStr = nevmAddressStr.substr(2);
            } else {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid NEVM address (should start with 0x): ") + request.params[3].get_str());
            }
        
            // Ethereum address must be exactly 20 bytes (40 hex characters)
            if (nevmAddressStr.length() != 40 || !IsHex(nevmAddressStr)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid NEVM address (must be 20 bytes / 40 hex chars): ") + request.params[3].get_str());
            }
        
            // Parse the hex address into bytes
            ptx.vchNEVMAddress = ParseHex(nevmAddressStr);
        }
    }
    // param operatorPayoutAddress
    if (!request.params[4].isNull()) {
        if (request.params[4].get_str().empty()) {
            ptx.scriptOperatorPayout = dmn->pdmnState->scriptOperatorPayout;
        } else {
            CTxDestination payoutDest = DecodeDestination(request.params[4].get_str());
            if (!IsValidDestination(payoutDest)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("Invalid operator payout address: %s", request.params[4].get_str()));
            }
            ptx.scriptOperatorPayout = GetScriptForDestination(payoutDest);
        }
    } else {
        ptx.scriptOperatorPayout = dmn->pdmnState->scriptOperatorPayout;
    }

    CTxDestination feeSource;

    // param feeSourceAddress
    if (!request.params[5].isNull()) {
        feeSource = DecodeDestination(request.params[5].get_str());
        if (!IsValidDestination(feeSource))
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid Syscoin address: ") + request.params[5].get_str());
    } else {
        if (ptx.scriptOperatorPayout != CScript()) {
            // use operator reward address as default source for fees
            ExtractDestination(ptx.scriptOperatorPayout, feeSource);
        } else {
            // use payout address as default source for fees
            ExtractDestination(dmn->pdmnState->scriptPayout, feeSource);
        }
    }

    FundSpecialTx(*pwallet, tx, ptx, feeSource);
    UpdateSpecialTxInputsHash(tx, ptx);
    const auto endpoint = llmq::pq::MakeNetworkEndpoint(ptx.addr);
    if (!endpoint) {
        throw JSONRPCError(RPC_INVALID_PARAMETER,
                           "Service address cannot be encoded in the PQ authorization transcript");
    }
    llmq::pq::ProviderServiceAuthorization authorization;
    authorization.payload_version = ptx.nVersion;
    authorization.pro_tx_hash = ptx.proTxHash;
    authorization.global_key_version = ptx.globalKeyVersion;
    authorization.service = *endpoint;
    authorization.operator_payout_script.assign(
        ptx.scriptOperatorPayout.begin(), ptx.scriptOperatorPayout.end());
    if (!ptx.vchNEVMAddress.empty()) {
        authorization.nevm_address.emplace();
        std::copy(ptx.vchNEVMAddress.begin(), ptx.vchNEVMAddress.end(),
                  authorization.nevm_address->begin());
    }
    authorization.transaction_inputs_hash = ptx.inputsHash;
    const auto authorization_hash = llmq::pq::GetProviderServiceAuthorizationHash(
        Params().GetConsensus().hashGenesisBlock,
        operator_state.global_key, authorization);
    if (!authorization_hash ||
        !slhdsa::SignDeterministic(
            keyOperator,
            std::span<const uint8_t>{authorization_hash->begin(),
                                     authorization_hash->size()},
            llmq::pq::GetGlobalAuthContext(
                llmq::pq::GlobalAuthPurpose::PROVIDER_SERVICE),
            ptx.pqSig)) {
        throw JSONRPCError(RPC_INTERNAL_ERROR,
                           "Failed to sign PQ provider service authorization");
    }
    SetTxPayload(tx, ptx);

    return SignAndSendSpecialTx(request, *pwallet, tx);
},
    };
}

    // SYSCOIN: owner updates cannot replace the active PQ operator root.
    static RPCHelpMan protx_update_registrar()
    {
            return RPCHelpMan{"protx_update_registrar",
                "\nCreates and sends a ProUpRegTx to the network. This will update the operator key, voting key, payout\n"
                "address of the masternode specified by \"proTxHash\".\n"
                "The owner key of the masternode must be known to your wallet.\n",
                {
                    {"proTxHash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The hash of the initial ProRegTx."},
                    {"deprecatedOperatorPubKey", RPCArg::Type::STR, RPCArg::Optional::NO, "Must be empty. Global SLH-DSA key rotation uses the separate PQ global-key transaction."},
                    {"votingAddress", RPCArg::Type::STR, RPCArg::Optional::NO, "A P2MR voting address for this network. Empty preserves the current key. Use revoke (or 64 zeroes) to revoke it. This RPC requires PQ activation at the next block height."},
                    {"payoutAddress", RPCArg::Type::STR, RPCArg::Optional::NO, "The Syscoin address to use for masternode reward payments.\n"
                                    "If set to an empty string, the currently active payout address is reused."}, 
                    {"feeSourceAddress", RPCArg::Type::STR, RPCArg::Default{""}, "If specified wallet will only use coins from this address to fund ProTx.\n"
                                        "If not specified, payoutAddress is the one that is going to be used.\n"
                                        "The private key belonging to this address must be known in your wallet."},
                },
                RPCResult{RPCResult::Type::STR_HEX, "", "The transaction hash in hex"},
                RPCExamples{
                        HelpExampleCli("protx_update_registrar", "<proTxHash> \"\" <voting-address> <payout-address>")
                    + HelpExampleRpc("protx_update_registrar", "\"<proTxHash>\", \"\", \"<voting-address>\", \"<payout-address>\"")
                },
        [&](const RPCHelpMan& self, const node::JSONRPCRequest& request) -> UniValue
    {
        std::shared_ptr<wallet::CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
        if (!pwallet) return NullUniValue;

        // Make sure the results are valid at least up to the most recent block
        // the user could have gotten from another RPC command prior to now
        pwallet->BlockUntilSyncedToCurrentChain();
        EnsureWalletIsUnlocked(*pwallet);
        CProUpRegTx ptx;
        int current_height;
        {
            LOCK(cs_main);
            current_height = *pwallet->chain().getHeight();
        }
        EnsurePQProviderRPCActive(current_height);
        ptx.nVersion = CProUpRegTx::PQ_VERSION;
        ptx.proTxHash = ParseHashV(request.params[0], "proTxHash");
        auto mnList = deterministicMNManager->GetListAtChainTip();
        auto dmn = mnList.GetMN(ptx.proTxHash);
        if (!dmn) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("masternode %s not found", ptx.proTxHash.ToString()));
        }
        RequireEnrolledOwnerAfterActivation(*dmn, current_height);
        ptx.keyIDVoting = dmn->pdmnState->keyIDVoting;
        ptx.pqVotingCommitment = dmn->pdmnState->pqVotingKey.commitment;
        ptx.scriptPayout = dmn->pdmnState->scriptPayout;

        if (!request.params[1].get_str().empty()) {
            throw JSONRPCError(
                RPC_INVALID_PARAMETER,
                "deprecatedOperatorPubKey must be empty; use a PQ global-key transaction for key rotation");
        }
        if (request.params[2].get_str() != "") {
            ptx.pqVotingCommitment = ParseAuthorityAddress(request.params[2].get_str(), /*allow_voting_revocation=*/true);
            CheckLocalVotingAddress(*pwallet, ptx.pqVotingCommitment);
        }

        CTxDestination payoutDest;
        ExtractDestination(ptx.scriptPayout, payoutDest);
        if (request.params[3].get_str() != "") {
            payoutDest = DecodeDestination(request.params[3].get_str());
            if (!IsValidDestination(payoutDest)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("invalid payout address: %s", request.params[3].get_str()));
            }
            ptx.scriptPayout = GetScriptForDestination(payoutDest);
        }
        
        
        CMutableTransaction tx;
        tx.nVersion = SYSCOIN_TX_VERSION_MN_UPDATE_REGISTRAR;

        // SYSCOIN: migrated ownership carries a full SLH signature.
        ptx.ownerKeyVersion = dmn->pdmnState->pqOwnerKey.key_version;
        ptx.pqOwnerLeafVersion = dmn->pdmnState->pqOwnerKey.HasActiveKey() ? dmn->pdmnState->pqOwnerKey.suite : 0;
        ptx.vchSig.resize(ptx.pqOwnerLeafVersion == shrincs_dev::OWNER_SUITE ? 5777 : dmn->pdmnState->pqOwnerKey.HasActiveKey() ? slhdsa::SIGNATURE_SIZE : 65);

        CTxDestination feeSourceDest = payoutDest;
        if (!request.params[4].isNull()) {
            feeSourceDest = DecodeDestination(request.params[4].get_str());
            if (!IsValidDestination(feeSourceDest))
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid Syscoin address: ") + request.params[4].get_str());
        }
        FundSpecialTx(*pwallet, tx, ptx, feeSourceDest);
        UpdateSpecialTxInputsHash(tx, ptx);
        SignRegistrarOwner(*pwallet, *dmn, tx, ptx);
        SetTxPayload(tx, ptx);

        return SignAndSendSpecialTx(request, *pwallet, tx);
    },
        };
    }  


// SYSCOIN: revocation is authorized by the registered global SLH key.
static RPCHelpMan protx_revoke()
{
        return RPCHelpMan{"protx_revoke",
            "\nCreates and sends a ProUpRevTx to the network. This will revoke the operator key of the masternode and\n"
            "put it into the PoSe-banned state. It will also set the service field of the masternode\n"
            "to zero. Use this in case your operator key got compromised or you want to stop providing your service\n"
            "to the masternode owner.\n",
            {
                {"proTxHash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The hash of the initial ProRegTx."},
                {"operatorKey", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The 64-byte SLH-DSA-SHAKE-128s global operator secret key."},
                {"reason", RPCArg::Type::NUM, RPCArg::Default{0}, "The reason for masternode service revocation."},   
                {"feeSourceAddress", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "If specified wallet will only use coins from this address to fund ProTx.\n"
                                    "If not specified, payoutAddress is the one that is going to be used.\n"
                                    "The private key belonging to this address must be known in your wallet."},
            },
            RPCResult{RPCResult::Type::STR_HEX, "", "The transaction hash in hex"},
            RPCExamples{
                    HelpExampleCli("protx_revoke", "<proTxHash> <64-byte-slh-secret-hex> 0 <fee-source-address>")
                + HelpExampleRpc("protx_revoke", "\"<proTxHash>\", \"<64-byte-slh-secret-hex>\", 0, \"<fee-source-address>\"")
            },
    [&](const RPCHelpMan& self, const node::JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<wallet::CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return NullUniValue;

    EnsureWalletIsUnlocked(*pwallet);

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();
    node::NodeContext& node = GetWalletNodeContext(*pwallet);
    CProUpRevTx ptx;
    int current_height;
    {
        LOCK(cs_main);
        current_height = *pwallet->chain().getHeight();
    }
    EnsurePQProviderRPCActive(current_height);
    ptx.nVersion = CProUpRevTx::PQ_VERSION;
    ptx.proTxHash = ParseHashV(request.params[0], "proTxHash");

    auto keyOperator = ParseSLHSecretKey(request.params[1].get_str(), "operatorKey");

    if (!request.params[2].isNull()) {
        int32_t nReason = request.params[2].getInt<int>();
        if (nReason < 0 || nReason > CProUpRevTx::REASON_LAST) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("invalid reason %d, must be between 0 and %d", nReason, CProUpRevTx::REASON_LAST));
        }
        ptx.nReason = (uint16_t)nReason;
    }
    auto mnList = deterministicMNManager->GetListAtChainTip();
    auto dmn = mnList.GetMN(ptx.proTxHash);
    if (!dmn) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("masternode %s not found", ptx.proTxHash.ToString()));
    }

    llmq::pq::OperatorKeyState operator_state;
    {
        LOCK(cs_main);
        operator_state = GetActivePQOperator(
            node.chainman->ActiveTip(), *dmn, keyOperator);
    }
    ptx.globalKeyVersion = operator_state.global_key.key_version;

    CMutableTransaction tx;
    tx.nVersion = SYSCOIN_TX_VERSION_MN_UPDATE_REVOKE;

    if (!request.params[3].isNull()) {
        CTxDestination feeSourceDest = DecodeDestination(request.params[3].get_str());
        if (!IsValidDestination(feeSourceDest))
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, std::string("Invalid Syscoin address: ") + request.params[3].get_str());
        FundSpecialTx(*pwallet, tx, ptx, feeSourceDest);
    } else if (dmn->pdmnState->scriptOperatorPayout != CScript()) {
        // Using funds from previousely specified operator payout address
        CTxDestination txDest;
        ExtractDestination(dmn->pdmnState->scriptOperatorPayout, txDest);
        FundSpecialTx(*pwallet, tx, ptx, txDest);
    } else if (dmn->pdmnState->scriptPayout != CScript()) {
        // Using funds from previousely specified masternode payout address
        CTxDestination txDest;
        ExtractDestination(dmn->pdmnState->scriptPayout, txDest);
        FundSpecialTx(*pwallet, tx, ptx, txDest);
    } else {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "No payout or fee source addresses found, can't revoke");
    }

    UpdateSpecialTxInputsHash(tx, ptx);
    llmq::pq::ProviderRevokeAuthorization authorization;
    authorization.payload_version = ptx.nVersion;
    authorization.pro_tx_hash = ptx.proTxHash;
    authorization.global_key_version = ptx.globalKeyVersion;
    authorization.reason = ptx.nReason;
    authorization.transaction_inputs_hash = ptx.inputsHash;
    const auto authorization_hash = llmq::pq::GetProviderRevokeAuthorizationHash(
        Params().GetConsensus().hashGenesisBlock,
        operator_state.global_key, authorization);
    if (!authorization_hash ||
        !slhdsa::SignDeterministic(
            keyOperator,
            std::span<const uint8_t>{authorization_hash->begin(),
                                     authorization_hash->size()},
            llmq::pq::GetGlobalAuthContext(
                llmq::pq::GlobalAuthPurpose::PROVIDER_REVOKE),
            ptx.pqSig)) {
        throw JSONRPCError(RPC_INTERNAL_ERROR,
                           "Failed to sign PQ provider revocation authorization");
    }
    SetTxPayload(tx, ptx);

    return SignAndSendSpecialTx(request, *pwallet, tx);
},
    };
} 


static bool CheckWalletOwnsKey(CWallet* pwallet, const CKeyID& keyID) {
    if (!pwallet) {
        return false;
    }
    LOCK(pwallet->cs_wallet);
    return pwallet->IsMine(GetScriptForDestination(CTxDestination(WitnessV0KeyHash(keyID)))) != ISMINE_NO;
}

static bool CheckWalletOwnsScript(CWallet* pwallet, const CScript& script) {
    if (!pwallet) {
        return false;
    }
    LOCK(pwallet->cs_wallet);
    return pwallet->IsMine(script) != ISMINE_NO;
}
static bool WalletHasMasternodeOwnerKey(CWallet* wallet, const CDeterministicMN& dmn)
{
    if (!wallet) return false;
    return dmn.pdmnState->pqOwnerKey.HasActiveKey()
        ? wallet->KnownOwnerMaster(dmn.pdmnState->pqOwnerKey.commitment).has_value()
        : CheckWalletOwnsKey(wallet, dmn.pdmnState->keyIDOwner);
}

static bool WalletHasMasternodeVotingKey(CWallet* wallet, const CDeterministicMN& dmn, int height)
{
    if (!wallet) return false;
    return IsPQGovernanceEnabledAtHeight(height)
        ? dmn.pdmnState->pqVotingKey.HasActiveKey() && wallet->FindAuthorityOpening(PQKeyRole::VOTING, dmn.pdmnState->pqVotingKey.commitment).has_value()
        : CheckWalletOwnsKey(wallet, dmn.pdmnState->keyIDVoting);
}

UniValue BuildDMNListEntry(CWallet* pwallet, const CDeterministicMN& dmn, int detailed, int height)
{
    if (!detailed) {
        return dmn.proTxHash.ToString();
    }
    UniValue o(UniValue::VOBJ);
    if(detailed == 1) {
        const auto& state{*dmn.pdmnState};
        const auto voting_address{state.GetVotingAddress()};
        o.pushKV("collateralHash", dmn.collateralOutpoint.hash.ToString());
        o.pushKV("collateralIndex", (int)dmn.collateralOutpoint.n);
        o.pushKV("collateralHeight", dmn.pdmnState->nCollateralHeight);
        o.pushKV("votingAddress", voting_address);
        o.pushKV("ownerAddress", state.GetOwnerAddress());
        o.pushKV("pqVotingCommitment", HexStr(dmn.pdmnState->pqVotingKey.commitment));
        o.pushKV("pqVotingKeyVersion", dmn.pdmnState->pqVotingKey.key_version);
        o.pushKV("hasVotingKey", WalletHasMasternodeVotingKey(pwallet, dmn, height));
        o.pushKV("pqOwnerCommitment", HexStr(dmn.pdmnState->pqOwnerKey.commitment));
        o.pushKV("pqOwnerKeyVersion", dmn.pdmnState->pqOwnerKey.key_version);
        o.pushKV("pqOwnerSuite", dmn.pdmnState->pqOwnerKey.suite == shrincs_dev::OWNER_SUITE ? "shrincs-sha256" : "slh-shake-128s");
        o.pushKV("pqOwnerDerivationNonce", dmn.pdmnState->pqOwnerKey.derivation_nonce.GetHex());
        o.pushKV("hasOwnerKey", WalletHasMasternodeOwnerKey(pwallet, dmn));
        if (pwallet && !voting_address.empty()) {
            LOCK(pwallet->cs_wallet);
            const auto* address_book_entry = pwallet->FindAddressBookEntry(DecodeDestination(voting_address));
            if (address_book_entry) {
                o.pushKV("label", address_book_entry->GetLabel());
            }
        }
        return o;
    } else if(detailed >= 2 && pwallet) {
        dmn.ToJson(pwallet->chain(), o);
        std::map<COutPoint, Coin> coins;
        coins[dmn.collateralOutpoint]; 
        pwallet->chain().findCoins(coins);
        int confirmations = 0;
        const Coin &coin = coins.at(dmn.collateralOutpoint);
        if(!coin.IsSpent()) {
            confirmations = *pwallet->chain().getHeight() - coin.nHeight;
        }
        o.pushKV("confirmations", confirmations);
        if (pwallet) {
            LOCK2(pwallet->cs_wallet, cs_main);
            bool hasOwnerKey = WalletHasMasternodeOwnerKey(pwallet, dmn);
            bool hasVotingKey = WalletHasMasternodeVotingKey(pwallet, dmn, height);

            UniValue walletObj(UniValue::VOBJ);
            walletObj.pushKV("hasOwnerKey", hasOwnerKey);
            walletObj.pushKV("hasOperatorKey", false);
            walletObj.pushKV("hasVotingKey", hasVotingKey);
            walletObj.pushKV("ownsPayeeScript", CheckWalletOwnsScript(pwallet, dmn.pdmnState->scriptPayout));
            walletObj.pushKV("ownsOperatorRewardScript", CheckWalletOwnsScript(pwallet, dmn.pdmnState->scriptOperatorPayout));
            o.pushKV("wallet", walletObj);
        }

        auto metaInfo = mmetaman->GetMetaInfo(dmn.proTxHash);
        o.pushKV("metaInfo", metaInfo->ToJson());
    }

    return o;
}

static RPCHelpMan protx_list_wallet()
{
    return RPCHelpMan{"protx_list_wallet",
        "\nList only ProTx which are found in your wallet at the given chain height.\n"
        "This will also include ProTx which failed PoSe verification.\n",
        {
            {"detailed", RPCArg::Type::NUM, RPCArg::Default{0}, "If 0, only the hashes of the ProTx are returned. If 1, returns public voting details and wallet key availability; if 2, returns full DMN details. No voting secrets are returned."},
            {"height", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "Height to look for ProTx transactions, if not specified defaults to current chain-tip"},                   
        },
        RPCResult{RPCResult::Type::ANY, "", ""},
        RPCExamples{
                HelpExampleCli("protx_list_wallet", "true")
            + HelpExampleRpc("protx_list_wallet", "true")
        },
    [&](const RPCHelpMan& self, const node::JSONRPCRequest& request) -> UniValue
{
    CWallet* pwallet = nullptr;
    std::shared_ptr<wallet::CWallet> const wallet = GetWalletForJSONRPCRequest(request);
    if (wallet)
        pwallet = wallet.get();

    if (g_txindex) {
        g_txindex->BlockUntilSyncedToCurrentChain();
    }
    UniValue ret(UniValue::VARR);

    if (!pwallet) {
        throw std::runtime_error("\"protx_list_wallet\" not supported when wallet is disabled");
    }
    LOCK2(pwallet->cs_wallet, cs_main);

    int detailed = !request.params[0].isNull() ? request.params[0].getInt<int>() : 0;

    int height = !request.params[1].isNull() ? request.params[1].getInt<int>() : *pwallet->chain().getHeight();
    if (height < 1 || height > pwallet->chain().getHeight()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "invalid height specified");
    }

    std::vector<COutPoint> vOutpts;
    pwallet->ListProTxCoins(vOutpts);
    std::set<COutPoint> setOutpts;
    for (const auto& outpt : vOutpts) {
        setOutpts.emplace(outpt);
    }
    CDeterministicMNList mnList = pwallet->chain().getMNList(height);
    mnList.ForEachMN(false, [&](const auto& dmn) {
        if (setOutpts.count(dmn.collateralOutpoint) ||
            WalletHasMasternodeOwnerKey(pwallet, dmn) ||
            WalletHasMasternodeVotingKey(pwallet, dmn, mnList.GetHeight()) ||
            CheckWalletOwnsScript(pwallet, dmn.pdmnState->scriptPayout) ||
            CheckWalletOwnsScript(pwallet, dmn.pdmnState->scriptOperatorPayout)) {
            ret.push_back(BuildDMNListEntry(pwallet, dmn, detailed, mnList.GetHeight()));
        }
    });
    return ret;
},
    };
} 

static RPCHelpMan protx_info_wallet()
{
    return RPCHelpMan{"protx_info_wallet",
        "\nReturns detailed information about a deterministic masternode in current wallet.\n",
        {
            {"proTxHash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The hash of the initial ProRegTx."},                 
        },
        RPCResult{RPCResult::Type::ANY, "", ""},
        RPCExamples{
                HelpExampleCli("protx_info_wallet", "1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d")
            + HelpExampleRpc("protx_info_wallet", "\"1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\"")
        },
    [&](const RPCHelpMan& self, const node::JSONRPCRequest& request) -> UniValue
{
    CWallet* pwallet = nullptr;
    std::shared_ptr<wallet::CWallet> const wallet = GetWalletForJSONRPCRequest(request);
    if (wallet)
        pwallet = wallet.get();
    uint256 proTxHash = ParseHashV(request.params[0], "proTxHash");
    auto mnList = deterministicMNManager->GetListAtChainTip();
    auto dmn = mnList.GetMN(proTxHash);
    if (!dmn) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("%s not found", proTxHash.ToString()));
    }
    return BuildDMNListEntry(pwallet, *dmn, 2, mnList.GetHeight());
},
    };
} 

Span<const CRPCCommand> wallet::GetEvoWalletRPCCommands()
{
    static const CRPCCommand commands[]{
        {"evowallet", &protx_list_wallet},
        {"evowallet", &protx_info_wallet},
        {"evowallet", &protx_register},
        {"evowallet", &protx_register_fund},
        {"evowallet", &protx_register_prepare},
        {"evowallet", &protx_register_submit},
        {"evowallet", &protx_register_sign},
        {"evowallet", &protx_prepare_bootstrap_owner},
        {"evowallet", &protx_generate_voting_key},
        {"evowallet", &protx_generate_owner_key},
        {"evowallet", &protx_update_owner},
        {"evowallet", &protx_generate_collateral_key},
        {"evowallet", &protx_register_operator_prepare},
        {"evowallet", &protx_decode_operator_request},
        {"evowallet", &protx_register_operator_sign},
        {"evowallet", &protx_register_operator_submit},
        {"evowallet", &protx_generate_operator_keypair},
        {"evowallet", &protx_register_operator_key},
        {"evowallet", &protx_rotate_operator_key},
        {"evowallet", &protx_rotate_operator_prepare},
        {"evowallet", &protx_recovery_ready},
        {"evowallet", &protx_update_service},
        {"evowallet", &protx_update_registrar},
        {"evowallet", &protx_revoke},
    };
    return commands;
}
