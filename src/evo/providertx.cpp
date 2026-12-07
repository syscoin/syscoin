// Copyright (c) 2018-2019 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <evo/deterministicmns.h>
#include <evo/pq_registry.h>
#include <evo/providertx.h>
#include <evo/specialtx.h>
#include <consensus/pq_migration_config.h>
#include <llmq/pq_global_auth.h>
#include <llmq/quorums_utils.h>

#include <base58.h>
#include <chainparams.h>
#include <clientversion.h>
#include <core_io.h>
#include <coins.h>
#include <hash.h>
#include <messagesigner.h>
#include <script/p2mr.h>
#include <script/script.h>
#include <validation.h>
#include <common/args.h>

#include <exception>

namespace {

enum class ProviderAuthEra {
    LEGACY_REPLAY,
    POST_QUANTUM,
    INVALID,
};

ProviderAuthEra GetProviderAuthEra(const CBlockIndex* pindex_prev)
{
    if (pindex_prev == nullptr) return ProviderAuthEra::INVALID;
    const auto& consensus = Params().GetConsensus();
    const auto replay{Consensus::CheckPQLegacyReplay(
        consensus, pindex_prev->nHeight + 1)};
    if (replay == Consensus::PQLegacyReplayResult::INVALID_CONFIGURATION) {
        return ProviderAuthEra::INVALID;
    }
    return replay == Consensus::PQLegacyReplayResult::ALLOWED
        ? ProviderAuthEra::LEGACY_REPLAY
        : ProviderAuthEra::POST_QUANTUM;
}

template <typename Range>
bool HasNonZeroByte(const Range& range)
{
    return std::any_of(range.begin(), range.end(), [](uint8_t byte) {
        return byte != 0;
    });
}

bool GetParentMNList(const CBlockIndex& parent,
                     CDeterministicMNList& mn_list,
                     TxValidationState& state)
{
    if (deterministicMNManager == nullptr) {
        return state.Error("failed-protx-parent-state");
    }
    try {
        mn_list = deterministicMNManager->GetListForBlock(&parent);
    } catch (const std::exception& exception) {
        // Missing, inconsistent, or unreadable local snapshots must not
        // become consensus invalidity in CheckSpecialTx's general handler.
        LogPrintf("%s -- DMN parent lookup exception: %s\n",
                  __func__, exception.what());
        return state.Error("failed-protx-parent-state");
    }
    return true;
}

bool GetParentOperatorKey(const CBlockIndex* pindex_prev,
                          const uint256& pro_tx_hash,
                          const llmq::pq::OperatorKeyState*& operator_state,
                          llmq::pq::PQRegistryReadView& snapshot,
                          TxValidationState& state,
                          bool fJustCheck, bool require_active = true)
{
    if (pindex_prev == nullptr || deterministicMNManager == nullptr) {
        return state.Error("failed-protx-pq-registry");
    }
    try {
        std::string error;
        if (!deterministicMNManager->GetPQRegistryReadView(
                pindex_prev, snapshot, error)) {
            LogPrintf("%s -- %s\n", __func__, error);
            return state.Error("failed-protx-pq-registry");
        }
        operator_state = snapshot.FindOperator(pro_tx_hash);
    } catch (const std::exception& exception) {
        // Local registry reconstruction failures must not become consensus
        // invalidity in CheckSpecialTx's general exception handler.
        LogPrintf("%s -- PQ registry lookup exception: %s\n",
                  __func__, exception.what());
        return state.Error("failed-protx-pq-registry");
    }
    if (operator_state == nullptr || !operator_state->has_global_key) {
        operator_state = nullptr;
        return !require_active || FormatSyscoinErrorMessage(state, "bad-protx-pq-key", fJustCheck);
    }
    if ((require_active && !operator_state->HasActiveGlobalKey()) || !operator_state->global_key.IsStructurallyValid()) {
        return FormatSyscoinErrorMessage(state, "bad-protx-pq-key", fJustCheck);
    }
    return true;
}

bool CheckProviderVersion(uint16_t actual,
                          uint16_t legacy_max,
                          uint16_t pq_version,
                          ProviderAuthEra era,
                          TxValidationState& state)
{
    const bool valid = era == ProviderAuthEra::POST_QUANTUM
        ? actual == pq_version
        : era == ProviderAuthEra::LEGACY_REPLAY
            ? actual != 0 && actual <= legacy_max
            : false;
    return valid || state.Invalid(TxValidationResult::TX_CONSENSUS,
                                  "bad-protx-version");
}

bool ShouldCheckProviderAuthorization(
    ProviderAuthEra era,
    bool check_sigs,
    SpecialTxValidationContext validation_context) noexcept
{
    // assumevalid may omit Bitcoin/ECDSA script checks, but post-quantum
    // operator authorization is independent consensus state. The mempool
    // precheck is followed by NORMAL authentication; crash roll-forward reuses
    // the result of the block's earlier full validation.
    const bool explicitly_deferred =
        validation_context == SpecialTxValidationContext::MEMPOOL_PRECHECK ||
        validation_context ==
            SpecialTxValidationContext::ALREADY_VALIDATED_ROLLFORWARD;
    return check_sigs ||
           (era == ProviderAuthEra::POST_QUANTUM && !explicitly_deferred);
}

template <typename Payload>
bool GetProviderPayload(const CTransaction& tx,
                        ProviderAuthEra era,
                        Payload& payload)
{
    std::vector<unsigned char> encoded;
    int output_index{-1};
    if (!GetSyscoinData(tx, encoded, output_index)) return false;
    if (era != ProviderAuthEra::POST_QUANTUM) {
        return GetTxPayload(encoded, payload);
    }
    try {
        CDataStream stream(encoded, SER_NETWORK, PROTOCOL_VERSION);
        stream >> payload;
        return stream.empty();
    } catch (const std::exception&) {
        return false;
    }
}

} // namespace

std::optional<uint256> GetProRegCollateralOwnerAuthorizationHash(
    const uint256& genesis, const CMutableTransaction& tx, const CProRegTx& payload)
{
    if (genesis.IsNull() || tx.nVersion != CProRegTx::SPECIALTX_TYPE || !payload.IsOwnerBoundExternalCollateral()) return std::nullopt;
    int index{-1};
    std::vector<unsigned char> data;
    if (!GetSyscoinData(tx, data, index) || tx.vout[index].scriptPubKey != (CScript{} << OP_RETURN << data)) return std::nullopt;
    CDataStream encoded{SER_NETWORK, PROTOCOL_VERSION};
    encoded << payload;
    const auto bytes{MakeUCharSpan(encoded)};
    if (!std::equal(data.begin(), data.end(), bytes.begin(), bytes.end())) return std::nullopt;
    // SYSCOIN: fee inputs sign the finalized transaction separately. Bind their outpoints and
    // sequences and every output, including the position and amount of the registration payload.
    CMutableTransaction unsigned_tx{tx};
    for (auto& input : unsigned_tx.vin) {
        input.scriptSig.clear();
        input.scriptWitness.SetNull();
    }
    auto unsigned_payload{payload};
    unsigned_payload.vchSig.clear();
    SetTxPayload(unsigned_tx, unsigned_payload);
    return (CHashWriter{SER_GETHASH, PROTOCOL_VERSION} << std::string{PQ_BOUND_COLLATERAL_REGISTER_CONTEXT}
            << genesis << unsigned_tx).GetHash();
}

uint256 GetProUpRegOwnerAuthorizationHash(const uint256& genesis_hash, const CProUpRegTx& payload)
{
    CHashWriter writer{SER_GETHASH, 0};
    writer << std::string{"SYS_PQ_OWNER_REGISTRAR_V1"} << genesis_hash
           << CProUpRegTx::SPECIALTX_TYPE << ::SerializeHash(payload);
    return writer.GetHash();
}

std::optional<ProviderMutationIdentity>
DecodeProviderMutationIdentity(const CTransaction& tx) noexcept
{
    try {
        std::vector<unsigned char> encoded;
        int output_index{-1};
        if (!GetSyscoinData(tx, encoded, output_index)) return std::nullopt;

        CDataStream stream(encoded, SER_NETWORK, PROTOCOL_VERSION);
        switch (tx.nVersion) {
        case SYSCOIN_TX_VERSION_MN_UPDATE_SERVICE: {
            CProUpServTx payload;
            stream >> payload;
            if (!stream.empty() || payload.nVersion == 0 ||
                payload.nVersion > CProUpServTx::PQ_VERSION ||
                payload.proTxHash.IsNull()) {
                return std::nullopt;
            }
            return ProviderMutationIdentity{payload.proTxHash, false};
        }
        case SYSCOIN_TX_VERSION_MN_UPDATE_REGISTRAR: {
            CProUpRegTx payload;
            stream >> payload;
            if (!stream.empty() || payload.nVersion == 0 ||
                payload.nVersion > CProUpRegTx::PQ_VERSION ||
                payload.proTxHash.IsNull()) {
                return std::nullopt;
            }
            return ProviderMutationIdentity{payload.proTxHash, false, payload.IsCollateralRollover()};
        }
        case SYSCOIN_TX_VERSION_MN_UPDATE_REVOKE: {
            CProUpRevTx payload;
            stream >> payload;
            if (!stream.empty() || payload.nVersion == 0 ||
                payload.nVersion > CProUpRevTx::PQ_VERSION ||
                payload.proTxHash.IsNull()) {
                return std::nullopt;
            }
            return ProviderMutationIdentity{
                payload.proTxHash,
                payload.nVersion == CProUpRevTx::PQ_VERSION};
        }
        default:
            return std::nullopt;
        }
    } catch (const std::exception&) {
        return std::nullopt;
    } catch (...) {
        return std::nullopt;
    }
}

bool CProRegTx::MatchesFundedCollateralPolicy(const uint256& genesis, const CScript& output) const
{
    if (!IsFundedP2MRCollateral()) return nMode == 0 && !p2mr::IsOutput(output);
    return !collateralKeyCommitment.IsNull() && output == p2mr::CollateralScript(genesis, collateralKeyCommitment);
}

bool CProRegTx::IsTriviallyValid(TxValidationState& state, bool) const
{
    if (nVersion == 0 || nVersion > PQ_VERSION) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-version");
    }
    if (nType != 0) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-type");
    }
    if (nMode != 0 && !IsOwnerBoundExternalCollateral() && !IsFundedP2MRCollateral()) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-mode");
    }
    if (IsFundedP2MRCollateral() && (!collateralOutpoint.hash.IsNull() || collateralKeyCommitment.IsNull())) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-funded-collateral");
    }
    if (IsOwnerBoundExternalCollateral() && (collateralOutpoint.hash.IsNull() || collateralKeyCommitment.IsNull() ||
        !keyIDOwner.IsNull() || !keyIDVoting.IsNull() || (HasShrincsOwner() ? shrincsBootstrapOpening == shrincs_dev::PublicKey{} : llmq::pq::IsNullOwnerPublicKey(bootstrapOwnerOpening)) || bootstrapOwnerNonce.IsNull() ||
        (HasShrincsOwner() ? !shrincs_dev::HasValidSignatureSize(vchSig) : vchSig.size() != slhdsa::SIGNATURE_SIZE))) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-bound-collateral");
    }

    if ((nVersion <= BASIC_BLS_VERSION &&
         (keyIDOwner.IsNull() || keyIDVoting.IsNull() || !pubKeyOperator.IsValid())) ||
        (nVersion == PQ_VERSION && !pubKeyOperator.IsNull())) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-key-null");
    }
    if (nVersion == PQ_VERSION && llmq::pq::IsNullVotingPublicKey(pqVotingCommitment)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-pq-voting-key");
    }
    if (nVersion == PQ_VERSION &&
        llmq::pq::IsNullOwnerPublicKey(pqOwnerCommitment)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-pq-owner-key");
    }
    if (nVersion == PQ_VERSION && pqOwnerCommitment == pqVotingCommitment) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-pq-authority-reuse");
    }
    if (nVersion == PQ_VERSION && p2mr::MatchesAuthority(scriptPayout, pqOwnerCommitment, pqVotingCommitment)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-payee-reuse");
    }
    CTxDestination payoutDest;
    if (!ExtractDestination(scriptPayout, payoutDest)) {
        // should not happen as we checked script types before
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-payee-dest");
    }
    // don't allow reuse of payout key for other keys (don't allow people to put the payee key onto an online server)
    if (payoutDest == CTxDestination(WitnessV0KeyHash(keyIDOwner)) || payoutDest == CTxDestination(WitnessV0KeyHash(keyIDVoting))) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-payee-reuse");
    }

    if (nOperatorReward > 10000) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-operator-reward");
    }
    return true;
}
template <typename ProTx>
static bool CheckService(const ProTx& proTx, TxValidationState& state, bool fJustCheck)
{
    if (!proTx.addr.IsValid()) {
        return FormatSyscoinErrorMessage(state, "bad-protx-ipaddr", fJustCheck);
    }
    if (Params().RequireRoutableExternalIP() && !proTx.addr.IsRoutable()) {
        return FormatSyscoinErrorMessage(state, "bad-protx-ipaddr", fJustCheck);
    }
    ArgsManager args;
    static int mainnetDefaultPort = CreateChainParams(args, ChainType::MAIN)->GetDefaultPort();
    if (Params().GetChainType() == ChainType::MAIN) {
        if (proTx.addr.GetPort() != mainnetDefaultPort) {
            return FormatSyscoinErrorMessage(state, "bad-protx-ipaddr-port", fJustCheck);
        }
    } else if (proTx.addr.GetPort() == mainnetDefaultPort) {
        return FormatSyscoinErrorMessage(state, "bad-protx-ipaddr-port", fJustCheck);
    }

    if (!proTx.addr.IsIPv4()) {
        return FormatSyscoinErrorMessage(state, "bad-protx-ipaddr", fJustCheck);
    }

    return true;
}

template <typename ProTx>
static bool CheckHashSig(const ProTx& proTx, const CKeyID& keyID, TxValidationState& state, bool fJustCheck)
{
    if (!CHashSigner::VerifyHash(::SerializeHash(proTx), keyID, proTx.vchSig)) {
        return FormatSyscoinErrorMessage(state, "bad-protx-hash-sig", fJustCheck);
    }
    return true;
}

template <typename ProTx>
static bool CheckStringSig(const ProTx& proTx, const CKeyID& keyID, TxValidationState& state, bool fJustCheck)
{
    if (!CMessageSigner::VerifyMessage(keyID, proTx.vchSig, proTx.MakeSignString())) {
        return FormatSyscoinErrorMessage(state, "bad-protx-message-sig", fJustCheck);
    }
    return true;
}

template <typename ProTx>
static bool CheckInputsHash(const CTransaction& tx, const ProTx& proTx, TxValidationState& state, bool fJustCheck)
{
    uint256 inputsHash = CalcTxInputsHash(tx);
    if (inputsHash != proTx.inputsHash) {
        return FormatSyscoinErrorMessage(state, "bad-protx-inputs-hash", fJustCheck);
    }

    return true;
}

bool CheckProRegTx(const CTransaction& tx, const CBlockIndex* pindexPrev, TxValidationState& state, CCoinsViewCache& view, bool fJustCheck, bool check_sigs)
{
    return CheckProRegTx(tx, pindexPrev, state, view, fJustCheck, check_sigs,
                            SpecialTxValidationContext::NORMAL);
}

bool CheckProRegTx(const CTransaction& tx, const CBlockIndex* pindexPrev, TxValidationState& state, CCoinsViewCache& view, bool fJustCheck, bool check_sigs, SpecialTxValidationContext validation_context)
{
    AssertLockHeld(cs_main);
    if (tx.nVersion != SYSCOIN_TX_VERSION_MN_REGISTER) {
        return FormatSyscoinErrorMessage(state, "bad-protx-type", fJustCheck);
    }

    const ProviderAuthEra auth_era = GetProviderAuthEra(pindexPrev);
    CProRegTx ptx;
    if (!GetProviderPayload(tx, auth_era, ptx)) {
        return FormatSyscoinErrorMessage(state, "bad-protx-payload", fJustCheck);
    }
    if (ptx.HasShrincsOwner() && (!pindexPrev || !(p2mr::ExtraPaymentVerificationFlags(Params().GetConsensus(), pindexPrev->nHeight) & SCRIPT_VERIFY_REGTEST_SHRINCS_OWNER))) {
        return FormatSyscoinErrorMessage(state, "bad-protx-shrincs-owner-inactive", fJustCheck);
    }
    const bool basic_scheme = pindexPrev != nullptr &&
        llmq::CLLMQUtils::IsV19Active(pindexPrev->nHeight);
    if (!CheckProviderVersion(ptx.nVersion,
                              CProRegTx::GetVersion(basic_scheme),
                              CProRegTx::PQ_VERSION, auth_era, state) ||
        !ptx.IsTriviallyValid(state, basic_scheme)) {
        return FormatSyscoinErrorMessage(state, state.GetRejectReason(), fJustCheck);
    }

    // It's allowed to set addr to 0, which will put the MN into PoSe-banned state and require a ProUpServTx to be issues later
    // If any of both is set, it must be valid however
    if (ptx.addr != CService() && !CheckService(ptx, state, fJustCheck)) {
        // pass the state returned by the function above
        return false;
    }

    CTxDestination collateralTxDest;
    CKeyID keyForPayloadSig;
    COutPoint collateralOutpoint;

    if (!ptx.collateralOutpoint.hash.IsNull()) {
        Coin coin;
        if (!view.GetCoin(ptx.collateralOutpoint, coin) || coin.IsSpent() || coin.out.nValue != nMNCollateralRequired) {
            return FormatSyscoinErrorMessage(state, "bad-protx-collateral", fJustCheck);
        }

        if (!ExtractDestination(coin.out.scriptPubKey, collateralTxDest)) {
            return FormatSyscoinErrorMessage(state, "bad-protx-collateral-dest", fJustCheck);
        }

        if (ptx.IsOwnerBoundExternalCollateral()) {
            const uint256& genesis{Params().GetConsensus().hashGenesisBlock};
            const auto& opening{ptx.bootstrapOwnerOpening};
            const auto bootstrap{llmq::pq::OwnerOpeningCommitment(genesis, ptx.OwnerSuite(), opening, ptx.shrincsBootstrapOpening)};
            const auto cold_script{p2mr::BoundCollateralScript(genesis, ptx.collateralKeyCommitment, uint256{Span{bootstrap}})};
            if (cold_script != coin.out.scriptPubKey ||
                std::any_of(tx.vin.begin(), tx.vin.end(), [&](const CTxIn& in) { return in.prevout == ptx.collateralOutpoint; })) {
                return FormatSyscoinErrorMessage(state, "bad-protx-bound-collateral", fJustCheck);
            }
            if (bootstrap == ptx.pqOwnerCommitment || bootstrap == ptx.pqVotingCommitment ||
                (!ptx.HasShrincsOwner() && (llmq::pq::VotingAuthorityCommitment(genesis, opening) == ptx.pqVotingCommitment ||
                p2mr::KeyCommitment(genesis, opening) == ptx.collateralKeyCommitment)) ||
                p2mr::MatchesRoot(ptx.scriptPayout, bootstrap) || ptx.scriptPayout == cold_script ||
                ptx.scriptPayout == llmq::pq::OwnerOpeningPaymentScript(genesis, ptx.OwnerSuite(), opening, ptx.shrincsBootstrapOpening)) {
                return FormatSyscoinErrorMessage(state, "bad-protx-bound-key-reuse", fJustCheck);
            }
            const auto digest{GetProRegCollateralOwnerAuthorizationHash(genesis, CMutableTransaction{tx}, ptx)};
            if (!digest || (ShouldCheckProviderAuthorization(auth_era, check_sigs, validation_context) &&
                !llmq::pq::VerifyOwnerOpening(ptx.OwnerSuite(), opening, ptx.shrincsBootstrapOpening, *digest, PQ_BOUND_COLLATERAL_REGISTER_CONTEXT, ptx.vchSig))) {
                return FormatSyscoinErrorMessage(state, "bad-protx-bootstrap-owner-sig", fJustCheck);
            }
        } else {
            // Independent legacy collateral is authorized by its ECDSA message signature.
            if (const auto* witness_id = std::get_if<WitnessV0KeyHash>(&collateralTxDest)) {
                keyForPayloadSig = ToKeyID(*witness_id);
            } else if (const auto* key_id = std::get_if<PKHash>(&collateralTxDest)) {
                keyForPayloadSig = ToKeyID(*key_id);
            }
            if (keyForPayloadSig.IsNull()) {
                return FormatSyscoinErrorMessage(state, "bad-protx-collateral-pkh", fJustCheck);
            }
        }

        collateralOutpoint = ptx.collateralOutpoint;
    } else {
        if (ptx.collateralOutpoint.n >= tx.vout.size()) {
            return FormatSyscoinErrorMessage(state, "bad-protx-collateral-index", fJustCheck);
        }
        if (tx.vout[ptx.collateralOutpoint.n].nValue != nMNCollateralRequired) {
            return FormatSyscoinErrorMessage(state, "bad-protx-collateral", fJustCheck);
        }

        if (!ExtractDestination(tx.vout[ptx.collateralOutpoint.n].scriptPubKey, collateralTxDest)) {
            return FormatSyscoinErrorMessage(state, "bad-protx-collateral-dest", fJustCheck);
        }

        collateralOutpoint = COutPoint(tx.GetHash(), ptx.collateralOutpoint.n);
    }

    // don't allow reuse of collateral key for other keys (don't allow people to put the collateral key onto an online server)
    // this check applies to internal and external collateral, but internal collaterals are not necessarily a P2PKH
    if (ptx.nVersion == CProRegTx::PQ_VERSION && ptx.collateralOutpoint.hash.IsNull() &&
        p2mr::IsOutput(ptx.scriptPayout) && tx.vout[ptx.collateralOutpoint.n].scriptPubKey == ptx.scriptPayout) {
        return FormatSyscoinErrorMessage(state, "bad-protx-collateral-reuse", fJustCheck);
    }
    if ((ptx.nVersion == CProRegTx::PQ_VERSION &&
         p2mr::MatchesAuthority(GetScriptForDestination(collateralTxDest), ptx.pqOwnerCommitment, ptx.pqVotingCommitment)) ||
        collateralTxDest == CTxDestination(WitnessV0KeyHash(ptx.keyIDOwner)) || collateralTxDest == CTxDestination(WitnessV0KeyHash(ptx.keyIDVoting))) {
        return FormatSyscoinErrorMessage(state, "bad-protx-collateral-reuse", fJustCheck);
    }

    if (ptx.nVersion == CProRegTx::PQ_VERSION && ptx.collateralOutpoint.hash.IsNull() &&
        !ptx.MatchesFundedCollateralPolicy(Params().GetConsensus().hashGenesisBlock, tx.vout[ptx.collateralOutpoint.n].scriptPubKey)) {
        return FormatSyscoinErrorMessage(state, "bad-protx-funded-collateral", fJustCheck);
    }

    if (pindexPrev) {
        CDeterministicMNList mnList;
        if (!GetParentMNList(*pindexPrev, mnList, state)) return false;
        const auto incumbent{mnList.GetMNByCollateral(collateralOutpoint)};
        if (incumbent && (ptx.IsOwnerBoundExternalCollateral() || !incumbent->pdmnState->boundCollateralKeyCommitment.IsNull())) {
            return FormatSyscoinErrorMessage(state, "bad-protx-collateral-already-registered", fJustCheck);
        }

        // only allow reusing of addresses when it's for the same collateral (which replaces the old MN)
        if (mnList.HasUniqueProperty(ptx.addr) && mnList.GetUniquePropertyMN(ptx.addr)->collateralOutpoint != collateralOutpoint) {
            return FormatSyscoinErrorMessage(state, "bad-protx-dup-addr", fJustCheck);
        }

        // never allow duplicate keys, even if this ProTx would replace an existing MN
        if ((!ptx.keyIDOwner.IsNull() && mnList.HasUniqueProperty(ptx.keyIDOwner)) ||
            (ptx.nVersion <= CProRegTx::BASIC_BLS_VERSION &&
             mnList.HasUniqueProperty(ptx.pubKeyOperator))) {
            return FormatSyscoinErrorMessage(state, "bad-protx-dup-key", fJustCheck);
        }

    }

    if (!CheckInputsHash(tx, ptx, state, fJustCheck)) {
        return false;
    }

    if (!keyForPayloadSig.IsNull()) {
        // collateral is not part of this ProRegTx, so we must verify ownership of the collateral
        if (ShouldCheckProviderAuthorization(auth_era, check_sigs, validation_context) &&
            !CheckStringSig(ptx, keyForPayloadSig, state, fJustCheck)) {
            // pass the state returned by the function above
            return false;
        }
    } else if (!ptx.IsOwnerBoundExternalCollateral()) {
        // collateral is part of this ProRegTx, so we know the collateral is owned by the issuer
        if (!ptx.vchSig.empty()) {
            return FormatSyscoinErrorMessage(state, "bad-protx-sig", fJustCheck);
        }
    }

    return true;
}

bool CheckProUpServTx(const CTransaction& tx, const CBlockIndex* pindexPrev, TxValidationState& state, const CCoinsViewCache& view, bool fJustCheck, bool check_sigs, SpecialTxValidationContext validation_context)
{
    if (tx.nVersion != SYSCOIN_TX_VERSION_MN_UPDATE_SERVICE) {
        return FormatSyscoinErrorMessage(state, "bad-protx-type", fJustCheck);
    }

    const ProviderAuthEra auth_era = GetProviderAuthEra(pindexPrev);
    CProUpServTx ptx;
    if (!GetProviderPayload(tx, auth_era, ptx)) {
        return FormatSyscoinErrorMessage(state, "bad-protx-payload", fJustCheck);
    }
    const bool basic_scheme = pindexPrev != nullptr &&
        llmq::CLLMQUtils::IsV19Active(pindexPrev->nHeight);
    if (!CheckProviderVersion(ptx.nVersion,
                              CProUpServTx::GetVersion(basic_scheme),
                              CProUpServTx::PQ_VERSION, auth_era, state) ||
        !ptx.IsTriviallyValid(state, basic_scheme)) {
        return FormatSyscoinErrorMessage(state, state.GetRejectReason(), fJustCheck);
    }

    if (!CheckService(ptx, state, fJustCheck)) {
        // pass the state returned by the function above
        return false;
    }

    if (pindexPrev) {
        CDeterministicMNList mnList;
        if (!GetParentMNList(*pindexPrev, mnList, state)) return false;
        auto mn = mnList.GetMN(ptx.proTxHash);
        if (!mn) {
            return FormatSyscoinErrorMessage(state, "bad-protx-hash", fJustCheck);
        }
        if (auth_era == ProviderAuthEra::POST_QUANTUM && !mn->pdmnState->pqOwnerKey.HasActiveKey()) {
            return FormatSyscoinErrorMessage(state, "bad-protx-pq-owner-enrollment-required", fJustCheck);
        }

        // don't allow updating to addresses already used by other MNs
        if (mnList.HasUniqueProperty(ptx.addr) && mnList.GetUniquePropertyMN(ptx.addr)->proTxHash != ptx.proTxHash) {
            return FormatSyscoinErrorMessage(state, "bad-protx-dup-addr", fJustCheck);
        }
        
        if(ptx.vchNEVMAddress != mn->pdmnState->vchNEVMAddress) {
            if (mn->pdmnState->confirmedHash.IsNull()) {
                return FormatSyscoinErrorMessage(state, "bad-protx-unconfirmed-nevm-address", fJustCheck);
            }
            if(mn->pdmnState->IsBanned()) {
                return FormatSyscoinErrorMessage(state, "bad-protx-banned-nevm-address", fJustCheck);
            }
        }
        if(!ptx.vchNEVMAddress.empty()) {
            if (ptx.vchNEVMAddress.size() != 20) {
                return FormatSyscoinErrorMessage(state, "bad-protx-invalid-nevmaddress-size", fJustCheck);
            }
            if (mnList.HasUniqueProperty(ptx.vchNEVMAddress)) {
                auto otherDmn = mnList.GetUniquePropertyMN(ptx.vchNEVMAddress);
                if (ptx.proTxHash != otherDmn->proTxHash) {
                    return FormatSyscoinErrorMessage(state, "bad-protx-dup-nevm-address", fJustCheck);
                }
            }
        }
        
        if (ptx.scriptOperatorPayout != CScript()) {
            if (p2mr::MatchesAuthority(ptx.scriptOperatorPayout, mn->pdmnState->pqOwnerKey.commitment,
                                       mn->pdmnState->pqVotingKey.commitment)) {
                return FormatSyscoinErrorMessage(state, "bad-protx-payee-reuse", fJustCheck);
            }
            if (p2mr::IsActive(Params().GetConsensus().nPQPreparationHeight, pindexPrev->nHeight + 1) &&
                p2mr::IsOutput(ptx.scriptOperatorPayout)) {
                const auto& collateral{view.AccessCoin(mn->collateralOutpoint)};
                if ((collateral.IsSpent() && validation_context != SpecialTxValidationContext::ALREADY_VALIDATED_ROLLFORWARD) ||
                    collateral.out.scriptPubKey == ptx.scriptOperatorPayout) {
                    return FormatSyscoinErrorMessage(state, "bad-protx-collateral-reuse", fJustCheck);
                }
            }
            if (mn->nOperatorReward == 0) {
                // don't allow to set operator reward payee in case no operatorReward was set
                return FormatSyscoinErrorMessage(state, "bad-protx-operator-payee", fJustCheck);
            }
            CTxDestination payoutDest;
            if (!ExtractDestination(ptx.scriptOperatorPayout, payoutDest)) {
                // should not happen as we checked script types before
                return FormatSyscoinErrorMessage(state, "bad-protx-operator-payee", fJustCheck);
            }
        }

        // we can only check the signature if pindexPrev != nullptr and the MN is known
        if (!CheckInputsHash(tx, ptx, state, fJustCheck)) {
            // pass the state returned by the function above
            return false;
        }
        if (ShouldCheckProviderAuthorization(
                auth_era, check_sigs, validation_context)) {
            if (auth_era == ProviderAuthEra::POST_QUANTUM) {
                llmq::pq::PQRegistryReadView registry_snapshot;
                const llmq::pq::OperatorKeyState* operator_state{nullptr};
                if (!GetParentOperatorKey(pindexPrev, ptx.proTxHash,
                                          operator_state, registry_snapshot,
                                          state, fJustCheck)) {
                    return false;
                }
                const auto& genesis{Params().GetConsensus().hashGenesisBlock};
                if (ptx.scriptOperatorPayout == p2mr::AuthorityScript(genesis,
                        p2mr::KeyCommitment(genesis, operator_state->global_key.public_key, p2mr::Role::PAYMENT),
                        p2mr::Role::PAYMENT)) {
                    return FormatSyscoinErrorMessage(state, "bad-protx-payee-reuse", fJustCheck);
                }
                if (ptx.globalKeyVersion != operator_state->global_key.key_version) {
                    return FormatSyscoinErrorMessage(
                        state, "bad-protx-pq-key", fJustCheck);
                }
                const auto endpoint = llmq::pq::MakeNetworkEndpoint(ptx.addr);
                if (!endpoint) {
                    return FormatSyscoinErrorMessage(
                        state, "bad-protx-pq-service", fJustCheck);
                }
                llmq::pq::ProviderServiceAuthorization authorization;
                authorization.payload_version = ptx.nVersion;
                authorization.pro_tx_hash = ptx.proTxHash;
                authorization.global_key_version = ptx.globalKeyVersion;
                authorization.service = *endpoint;
                authorization.operator_payout_script.assign(
                    ptx.scriptOperatorPayout.begin(), ptx.scriptOperatorPayout.end());
                if (!ptx.vchNEVMAddress.empty()) {
                    if (ptx.vchNEVMAddress.size() != llmq::pq::NEVM_ADDRESS_SIZE) {
                        return FormatSyscoinErrorMessage(
                            state, "bad-protx-invalid-nevmaddress-size", fJustCheck);
                    }
                    authorization.nevm_address.emplace();
                    std::copy(ptx.vchNEVMAddress.begin(), ptx.vchNEVMAddress.end(),
                              authorization.nevm_address->begin());
                }
                authorization.transaction_inputs_hash = ptx.inputsHash;
                if (!llmq::pq::VerifyProviderServiceAuthorization(
                        Params().GetConsensus().hashGenesisBlock,
                        operator_state->global_key, authorization, ptx.pqSig)) {
                    return FormatSyscoinErrorMessage(
                        state, "bad-protx-pq-sig", fJustCheck);
                }
            }
        }
    }

    return true;
}

bool CheckProUpRegTx(const CTransaction& tx, const CBlockIndex* pindexPrev, TxValidationState& state, CCoinsViewCache& view, bool fJustCheck, bool check_sigs)
{
    return CheckProUpRegTx(tx, pindexPrev, state, view, fJustCheck, check_sigs,
                            SpecialTxValidationContext::NORMAL);
}

bool CheckProUpRegTx(const CTransaction& tx, const CBlockIndex* pindexPrev, TxValidationState& state, CCoinsViewCache& view, bool fJustCheck, bool check_sigs, SpecialTxValidationContext validation_context)
{
    if (tx.nVersion != SYSCOIN_TX_VERSION_MN_UPDATE_REGISTRAR) {
        return FormatSyscoinErrorMessage(state, "bad-protx-type", fJustCheck);
    }

    const ProviderAuthEra auth_era = GetProviderAuthEra(pindexPrev);
    CProUpRegTx ptx;
    if (!GetProviderPayload(tx, auth_era, ptx)) {
        return FormatSyscoinErrorMessage(state, "bad-protx-payload", fJustCheck);
    }
    if ((ptx.pqOwnerLeafVersion == shrincs_dev::OWNER_SUITE || ptx.NextOwnerSuite() == shrincs_dev::OWNER_SUITE) &&
        (!pindexPrev || !(p2mr::ExtraPaymentVerificationFlags(Params().GetConsensus(), pindexPrev->nHeight) & SCRIPT_VERIFY_REGTEST_SHRINCS_OWNER))) {
        return FormatSyscoinErrorMessage(state, "bad-protx-shrincs-owner-inactive", fJustCheck);
    }
    // SYSCOIN: Preparation permits owner enrollment/rotation and initial
    // PQ voting enrollment in the same owner-authorized transaction.
    // General provider metadata keeps its existing activation boundary.
    llmq::pq::PQRegistryConfig preparation_config;
    const bool owner_preparation_update{
        auth_era == ProviderAuthEra::LEGACY_REPLAY &&
        ptx.nVersion == CProUpRegTx::PQ_VERSION && pindexPrev != nullptr &&
        llmq::pq::GetPQRegistryConfig(Params().GetConsensus(), preparation_config) ==
            llmq::pq::PQRegistryDeploymentResult::VALID &&
        pindexPrev->nHeight + 1 >= preparation_config.preparation_height};
    const auto registrar_era{owner_preparation_update ? ProviderAuthEra::POST_QUANTUM : auth_era};
    if (owner_preparation_update && !GetProviderPayload(tx, registrar_era, ptx)) {
        return FormatSyscoinErrorMessage(state, "bad-protx-payload", fJustCheck);
    }
    const bool basic_scheme = pindexPrev != nullptr &&
        llmq::CLLMQUtils::IsV19Active(pindexPrev->nHeight);
    if (!CheckProviderVersion(ptx.nVersion,
                              CProUpRegTx::GetVersion(basic_scheme),
                              CProUpRegTx::PQ_VERSION, registrar_era, state) ||
        !ptx.IsTriviallyValid(state, basic_scheme)) {
        return FormatSyscoinErrorMessage(state, state.GetRejectReason(), fJustCheck);
    }
    

    CTxDestination payoutDest;
    if (!ExtractDestination(ptx.scriptPayout, payoutDest)) {
        // should not happen as we checked script types before
        return FormatSyscoinErrorMessage(state, "bad-protx-payee-dest", fJustCheck);
    }

    if (pindexPrev) {
        CDeterministicMNList mnList;
        if (!GetParentMNList(*pindexPrev, mnList, state)) return false;
        auto dmn = mnList.GetMN(ptx.proTxHash);
        if (!dmn) {
            return FormatSyscoinErrorMessage(state, "bad-protx-hash", fJustCheck);
        }

        const bool enrolls_owner = !llmq::pq::IsNullOwnerPublicKey(ptx.pqOwnerCommitment);
        const bool has_pq_owner = dmn->pdmnState->pqOwnerKey.HasActiveKey();
        const bool initial_owner_migration{auth_era == ProviderAuthEra::POST_QUANTUM && !has_pq_owner};
        if ((owner_preparation_update || initial_owner_migration) &&
            (!enrolls_owner ||
             ptx.keyIDVoting != dmn->pdmnState->keyIDVoting ||
             (dmn->pdmnState->pqVotingKey.key_version != 0 &&
              ptx.pqVotingCommitment != dmn->pdmnState->pqVotingKey.commitment) ||
             ptx.scriptPayout != dmn->pdmnState->scriptPayout)) {
            return FormatSyscoinErrorMessage(state, owner_preparation_update ?
                "bad-protx-owner-preparation-fields" : "bad-protx-owner-migration-fields", fJustCheck);
        }
        if (dmn->pdmnState->pqOwnerKey.HasActiveKey() && ptx.nVersion != CProUpRegTx::PQ_VERSION) {
            return FormatSyscoinErrorMessage(state, "bad-protx-owner-downgrade", fJustCheck);
        }

        if (ptx.nVersion == CProUpRegTx::PQ_VERSION) {
            if (!dmn->pdmnState->boundCollateralOwnerRoot.IsNull() &&
                dmn->pdmnState->boundCollateralOwnerRoot == uint256{Span{ptx.pqOwnerCommitment}}) {
                return FormatSyscoinErrorMessage(state, "bad-protx-bootstrap-owner-reuse", fJustCheck);
            }
            if (p2mr::MatchesAuthority(dmn->pdmnState->scriptOperatorPayout, ptx.pqOwnerCommitment, ptx.pqVotingCommitment)) {
                return FormatSyscoinErrorMessage(state, "bad-protx-payee-reuse", fJustCheck);
            }
            auto voting_key = dmn->pdmnState->pqVotingKey;
            if (!voting_key.UpdateCommitment(ptx.pqVotingCommitment, pindexPrev->nHeight + 1)) {
                return FormatSyscoinErrorMessage(state, "bad-protx-pq-voting-key", fJustCheck);
            }
        }

        // don't allow reuse of payee key for other keys (don't allow people to put the payee key onto an online server)
        if (payoutDest == CTxDestination(WitnessV0KeyHash(dmn->pdmnState->keyIDOwner)) || payoutDest == CTxDestination(WitnessV0KeyHash(ptx.keyIDVoting))) {
            return FormatSyscoinErrorMessage(state, "bad-protx-payee-reuse", fJustCheck);
        }

        const auto& coin{view.AccessCoin(dmn->collateralOutpoint)};
        // An interrupted flush can already contain the rollover spend or
        // a later block's ordinary spend. The original connection checked
        // this coin before any UTXO changes from that block were applied.
        if (coin.IsSpent() && validation_context != SpecialTxValidationContext::ALREADY_VALIDATED_ROLLFORWARD) {
            return FormatSyscoinErrorMessage(state, "bad-protx-collateral", fJustCheck);
        }

        // SYSCOIN: The collateral input is authenticated by ordinary script
        // consensus. The registrar signature independently binds the complete
        // input set, replacement key commitment and exact output index.
        if (ptx.IsCollateralRollover()) {
            const auto& consensus = Params().GetConsensus();
            if (!p2mr::IsActive(consensus.nPQPreparationHeight, pindexPrev->nHeight + 1) ||
                (!has_pq_owner && !enrolls_owner)) {
                return FormatSyscoinErrorMessage(state, "bad-protx-collateral-upgrade", fJustCheck);
            }
            if ((!coin.IsSpent() && coin.out.nValue != nMNCollateralRequired) ||
                std::none_of(tx.vin.begin(), tx.vin.end(), [&](const CTxIn& in) {
                    return in.prevout == dmn->collateralOutpoint;
                })) {
                return FormatSyscoinErrorMessage(state, "bad-protx-collateral-input", fJustCheck);
            }
            if (ptx.collateralOutputIndex >= tx.vout.size()) {
                return FormatSyscoinErrorMessage(state, "bad-protx-collateral-index", fJustCheck);
            }
            const auto& replacement = tx.vout[ptx.collateralOutputIndex];
            if (replacement.nValue != nMNCollateralRequired ||
                replacement.scriptPubKey != p2mr::CollateralScript(consensus.hashGenesisBlock, ptx.collateralKeyCommitment)) {
                return FormatSyscoinErrorMessage(state, "bad-protx-collateral-output", fJustCheck);
            }
            const auto reuses_key = [&](const llmq::pq::GlobalPublicKey& key) {
                return !llmq::pq::IsNullOwnerPublicKey(key) &&
                    p2mr::KeyCommitment(consensus.hashGenesisBlock, key) == ptx.collateralKeyCommitment;
            };
            if (p2mr::MatchesAuthority(replacement.scriptPubKey, ptx.pqOwnerCommitment, ptx.pqVotingCommitment) ||
                ptx.collateralKeyCommitment == dmn->pdmnState->boundCollateralKeyCommitment ||
                replacement.scriptPubKey == coin.out.scriptPubKey ||
                replacement.scriptPubKey == ptx.scriptPayout ||
                replacement.scriptPubKey == dmn->pdmnState->scriptOperatorPayout ||
                reuses_key(ptx.pqOwnerOpening)) {
                return FormatSyscoinErrorMessage(state, "bad-protx-collateral-reuse", fJustCheck);
            }
        }

        if (p2mr::IsActive(Params().GetConsensus().nPQPreparationHeight, pindexPrev->nHeight + 1) &&
            p2mr::IsOutput(coin.out.scriptPubKey)) {
            const auto& genesis = Params().GetConsensus().hashGenesisBlock;
            const auto names_cold_key = [&](const llmq::pq::GlobalPublicKey& key) {
                return llmq::pq::OpensCollateral(genesis, coin.out.scriptPubKey, dmn->pdmnState->boundCollateralKeyCommitment, key);
            };
            if (p2mr::MatchesAuthority(coin.out.scriptPubKey, ptx.pqOwnerCommitment, ptx.pqVotingCommitment) ||
                ptx.scriptPayout == coin.out.scriptPubKey || names_cold_key(ptx.pqOwnerOpening)) {
                return FormatSyscoinErrorMessage(state, "bad-protx-collateral-reuse", fJustCheck);
            }
        }

        if (!coin.IsSpent()) {
            CTxDestination collateralTxDest;
            if (!ExtractDestination(coin.out.scriptPubKey, collateralTxDest)) {
                return FormatSyscoinErrorMessage(state, "bad-protx-collateral-dest", fJustCheck);
            }
            if (collateralTxDest == CTxDestination(WitnessV0KeyHash(dmn->pdmnState->keyIDOwner)) || collateralTxDest == CTxDestination(WitnessV0KeyHash(ptx.keyIDVoting))) {
                return FormatSyscoinErrorMessage(state, "bad-protx-collateral-reuse", fJustCheck);
            }
        }

        if (ptx.nVersion <= CProUpRegTx::BASIC_BLS_VERSION &&
            mnList.HasUniqueProperty(ptx.pubKeyOperator)) {
            auto otherDmn = mnList.GetUniquePropertyMN(ptx.pubKeyOperator);
            if (ptx.proTxHash != otherDmn->proTxHash) {
                return FormatSyscoinErrorMessage(state, "bad-protx-dup-key", fJustCheck);
            }
        }
 

        if (!CheckInputsHash(tx, ptx, state, fJustCheck)) {
            // pass the state returned by the function above
            return false;
        }
        // SYSCOIN: The legacy owner signs the first enrollment. All later
        // registrar updates are authorized by the incumbent P2MR owner.
        if (registrar_era == ProviderAuthEra::POST_QUANTUM) {
            const auto& owner = dmn->pdmnState->pqOwnerKey;
            if (!owner.IsStructurallyValid() || ptx.ownerKeyVersion != owner.key_version) {
                return FormatSyscoinErrorMessage(state, "bad-protx-pq-owner-version", fJustCheck);
            }
            const auto& genesis = Params().GetConsensus().hashGenesisBlock;
            if (owner.HasActiveKey()) {
                if (ptx.pqOwnerLeafVersion != owner.suite ||
                    llmq::pq::OwnerOpeningCommitment(genesis, owner.suite, ptx.pqOwnerOpening, ptx.shrincsOwnerOpening) != owner.commitment) {
                    return FormatSyscoinErrorMessage(state, "bad-protx-pq-owner-opening", fJustCheck);
                }
                const auto opened_voter = llmq::pq::VotingAuthorityCommitment(genesis, ptx.pqOwnerOpening, ptx.pqOwnerLeafVersion);
                if (owner.suite == p2mr::SLH_LEAF_VERSION && opened_voter == ptx.pqVotingCommitment) {
                    return FormatSyscoinErrorMessage(state, "bad-protx-pq-voting-reuse", fJustCheck);
                }
                const auto opened_payment{llmq::pq::OwnerOpeningPaymentScript(genesis, owner.suite, ptx.pqOwnerOpening, ptx.shrincsOwnerOpening)};
                if (ptx.scriptPayout == opened_payment || dmn->pdmnState->scriptOperatorPayout == opened_payment) {
                    return FormatSyscoinErrorMessage(state, "bad-protx-payee-reuse", fJustCheck);
                }
                if (!enrolls_owner || ptx.pqOwnerCommitment == owner.commitment) {
                    return FormatSyscoinErrorMessage(state, "bad-protx-pq-owner-key", fJustCheck);
                }
            } else if (!llmq::pq::IsNullOwnerPublicKey(ptx.pqOwnerOpening)) {
                return FormatSyscoinErrorMessage(state, "bad-protx-pq-owner-opening", fJustCheck);
            }
            if (enrolls_owner) {
                auto successor = owner;
                if (!successor.UpdateCommitment(ptx.pqOwnerCommitment, pindexPrev->nHeight + 1, ptx.pqOwnerDerivationNonce, ptx.NextOwnerSuite())) {
                    return FormatSyscoinErrorMessage(state, "bad-protx-pq-owner-key", fJustCheck);
                }
            }
            if ((enrolls_owner || !llmq::pq::IsNullVotingPublicKey(ptx.pqVotingCommitment)) &&
                p2mr::IsActive(Params().GetConsensus().nPQPreparationHeight, pindexPrev->nHeight)) {
                llmq::pq::PQRegistryReadView registry;
                const llmq::pq::OperatorKeyState* op{nullptr};
                if (!GetParentOperatorKey(pindexPrev, ptx.proTxHash, op, registry, state, fJustCheck, /*require_active=*/false)) return false;
                if (op && (llmq::pq::OperatorOpensAuthority(genesis, op->global_key.public_key, ptx.pqOwnerCommitment, ptx.pqVotingCommitment) ||
                           (ptx.IsCollateralRollover() && p2mr::KeyCommitment(genesis, op->global_key.public_key) == ptx.collateralKeyCommitment))) {
                    return FormatSyscoinErrorMessage(state, "bad-protx-pq-operator-reuse", fJustCheck);
                }
                if (op && ptx.scriptPayout == p2mr::AuthorityScript(genesis,
                        p2mr::KeyCommitment(genesis, op->global_key.public_key, p2mr::Role::PAYMENT),
                        p2mr::Role::PAYMENT)) {
                    return FormatSyscoinErrorMessage(state, "bad-protx-payee-reuse", fJustCheck);
                }
            }
            const auto digest = GetProUpRegOwnerAuthorizationHash(genesis, ptx);
            if (ShouldCheckProviderAuthorization(registrar_era, check_sigs, validation_context)) {
                if (owner.HasActiveKey()) {
                    constexpr auto context{llmq::pq::PQ_OWNER_UPDATE_CONTEXT};
                    if (!llmq::pq::VerifyOwnerOpening(ptx.pqOwnerLeafVersion, ptx.pqOwnerOpening, ptx.shrincsOwnerOpening, digest, context, ptx.vchSig)) {
                        return FormatSyscoinErrorMessage(state, "bad-protx-pq-owner-sig", fJustCheck);
                    }
                } else if (dmn->pdmnState->keyIDOwner.IsNull() ||
                           !CHashSigner::VerifyHash(digest, dmn->pdmnState->keyIDOwner, ptx.vchSig)) {
                    return FormatSyscoinErrorMessage(state, "bad-protx-hash-sig", fJustCheck);
                }
            }
        } else if (check_sigs && !CheckHashSig(ptx, dmn->pdmnState->keyIDOwner, state, fJustCheck)) {
            return false;
        }
    }

    return true;
}

bool CheckProUpRevTx(const CTransaction& tx, const CBlockIndex* pindexPrev, TxValidationState& state, bool fJustCheck, bool check_sigs, SpecialTxValidationContext validation_context)
{
    if (tx.nVersion != SYSCOIN_TX_VERSION_MN_UPDATE_REVOKE) {
        return FormatSyscoinErrorMessage(state, "bad-protx-type", fJustCheck);
    }

    const ProviderAuthEra auth_era = GetProviderAuthEra(pindexPrev);
    CProUpRevTx ptx;
    if (!GetProviderPayload(tx, auth_era, ptx)) {
        return FormatSyscoinErrorMessage(state, "bad-protx-payload", fJustCheck);
    }
    const bool basic_scheme = pindexPrev != nullptr &&
        llmq::CLLMQUtils::IsV19Active(pindexPrev->nHeight);
    if (!CheckProviderVersion(ptx.nVersion,
                              CProUpRevTx::GetVersion(basic_scheme),
                              CProUpRevTx::PQ_VERSION, auth_era, state) ||
        !ptx.IsTriviallyValid(state, basic_scheme)) {
        return FormatSyscoinErrorMessage(state, state.GetRejectReason(), fJustCheck);
    }

    if (pindexPrev) {
        CDeterministicMNList mnList;
        if (!GetParentMNList(*pindexPrev, mnList, state)) return false;
        auto dmn = mnList.GetMN(ptx.proTxHash);
        if (!dmn)
            return FormatSyscoinErrorMessage(state, "bad-protx-hash", fJustCheck);
        if (auth_era == ProviderAuthEra::POST_QUANTUM && !dmn->pdmnState->pqOwnerKey.HasActiveKey()) {
            return FormatSyscoinErrorMessage(state, "bad-protx-pq-owner-enrollment-required", fJustCheck);
        }

        if (!CheckInputsHash(tx, ptx, state, fJustCheck)) {
            // pass the state returned by the function above
            return false;
        }
        const bool registry_owns_authorization{
            auth_era == ProviderAuthEra::POST_QUANTUM &&
            validation_context ==
                SpecialTxValidationContext::PQ_REGISTRY_PRECHECK};
        if (!registry_owns_authorization &&
            ShouldCheckProviderAuthorization(
                auth_era, check_sigs, validation_context)) {
            if (auth_era == ProviderAuthEra::POST_QUANTUM) {
                llmq::pq::PQRegistryReadView registry_snapshot;
                const llmq::pq::OperatorKeyState* operator_state{nullptr};
                if (!GetParentOperatorKey(pindexPrev, ptx.proTxHash,
                                          operator_state, registry_snapshot,
                                          state, fJustCheck)) {
                    return false;
                }
                if (ptx.globalKeyVersion != operator_state->global_key.key_version) {
                    return FormatSyscoinErrorMessage(
                        state, "bad-protx-pq-key", fJustCheck);
                }
                llmq::pq::ProviderRevokeAuthorization authorization;
                authorization.payload_version = ptx.nVersion;
                authorization.pro_tx_hash = ptx.proTxHash;
                authorization.global_key_version = ptx.globalKeyVersion;
                authorization.reason = ptx.nReason;
                authorization.transaction_inputs_hash = ptx.inputsHash;
                if (!llmq::pq::VerifyProviderRevokeAuthorization(
                        Params().GetConsensus().hashGenesisBlock,
                        operator_state->global_key, authorization, ptx.pqSig)) {
                    return FormatSyscoinErrorMessage(
                        state, "bad-protx-pq-sig", fJustCheck);
                }
            }
        }
    }

    return true;
}

std::string CProRegTx::MakeSignString() const
{
    std::string s;

    // We only include the important stuff in the string form...

    CTxDestination destPayout;
    std::string strPayout;
    if (ExtractDestination(scriptPayout, destPayout)) {
        strPayout = EncodeDestination(destPayout);
    } else {
        strPayout = HexStr(scriptPayout);
    }

    s += strPayout + "|";
    s += strprintf("%d", nOperatorReward) + "|";
    s += (nVersion == PQ_VERSION ? EncodeP2MRAddress(pqOwnerCommitment) : EncodeDestination(WitnessV0KeyHash(keyIDOwner))) + "|";
    s += (nVersion == PQ_VERSION ? EncodeP2MRAddress(pqVotingCommitment) : EncodeDestination(WitnessV0KeyHash(keyIDVoting))) + "|";

    // ... and also the full hash of the payload as a protection against malleability and replays
    s += ::SerializeHash(*this).ToString();

    return s;
}

std::string CProRegTx::ToString() const
{
    CTxDestination dest;
    std::string payee = "unknown";
    if (ExtractDestination(scriptPayout, dest)) {
        payee = EncodeDestination(dest);
    }

    return strprintf("CProRegTx(nVersion=%d, collateralOutpoint=%s, addr=%s, nOperatorReward=%f, ownerAddress=%s, pubKeyOperator=%s, votingAddress=%s, scriptPayout=%s)",
        nVersion, collateralOutpoint.ToStringShort(), addr.ToStringAddr(), (double)nOperatorReward / 100,
        nVersion == PQ_VERSION ? EncodeP2MRAddress(pqOwnerCommitment) : EncodeDestination(WitnessV0KeyHash(keyIDOwner)),
        pubKeyOperator.ToString(), nVersion == PQ_VERSION ? EncodeP2MRAddress(pqVotingCommitment) : EncodeDestination(WitnessV0KeyHash(keyIDVoting)), payee);
}

bool CProUpServTx::IsTriviallyValid(TxValidationState& state, bool) const
{
    if (nVersion == 0 || nVersion > PQ_VERSION) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-version");
    }
    if (nVersion == PQ_VERSION &&
        (globalKeyVersion == 0 || !HasNonZeroByte(pqSig))) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             "bad-protx-pq-auth");
    }
    return true;
}

std::string CProUpServTx::ToString() const
{
    CTxDestination dest;
    std::string payee = "unknown";
    if (ExtractDestination(scriptOperatorPayout, dest)) {
        payee = EncodeDestination(dest);
    }

    return strprintf("CProUpServTx(nVersion=%d, proTxHash=%s, addr=%s, operatorPayoutAddress=%s, nevmAddress=%s)",
        nVersion, proTxHash.ToString(), addr.ToStringAddr(), payee, vchNEVMAddress.empty()? "" : "0x"+HexStr(vchNEVMAddress));
}

bool CProUpRegTx::IsTriviallyValid(TxValidationState& state, bool) const
{
    if (nVersion == 0 || nVersion > PQ_VERSION) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-version");
    }
    if ((nMode != 0 && nMode != SHRINCS_SUCCESSOR && !IsCollateralRollover()) ||
        ((nMode & SHRINCS_SUCCESSOR) && (nVersion != PQ_VERSION || llmq::pq::IsNullOwnerPublicKey(pqOwnerCommitment))) ||
        (IsCollateralRollover() && collateralKeyCommitment.IsNull())) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-mode");
    }

    if ((nVersion <= BASIC_BLS_VERSION && (keyIDVoting.IsNull() || !pubKeyOperator.IsValid())) ||
        (nVersion == PQ_VERSION && !pubKeyOperator.IsNull())) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-key-null");
    }
    if ((nVersion != PQ_VERSION || ownerKeyVersion == 0) && !pqOwnerDerivationNonce.IsNull()) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-pq-owner-nonce");
    }
    if (nVersion == PQ_VERSION && !llmq::pq::IsNullOwnerPublicKey(pqOwnerCommitment) && pqOwnerCommitment == pqVotingCommitment) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-pq-authority-reuse");
    }
    if (nVersion == PQ_VERSION && p2mr::MatchesAuthority(scriptPayout, pqOwnerCommitment, pqVotingCommitment)) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-payee-reuse");
    }
    if (nVersion == PQ_VERSION && ((ownerKeyVersion == 0) != (pqOwnerLeafVersion == shrincs_dev::OWNER_SUITE ? shrincsOwnerOpening == shrincs_dev::PublicKey{} : llmq::pq::IsNullOwnerPublicKey(pqOwnerOpening)) ||
        (ownerKeyVersion == 0 ? pqOwnerLeafVersion != 0 : !llmq::pq::IsOwnerSuite(pqOwnerLeafVersion)) ||
        (pqOwnerLeafVersion == shrincs_dev::OWNER_SUITE && !shrincs_dev::HasValidSignatureSize(vchSig)))) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-pq-owner-opening");
    }
    return true;
}

std::string CProUpRegTx::ToString() const
{
    CTxDestination dest;
    std::string payee = "unknown";
    if (ExtractDestination(scriptPayout, dest)) {
        payee = EncodeDestination(dest);
    }

    if (nVersion == PQ_VERSION) {
        return strprintf("CProUpRegTx(nVersion=%d, proTxHash=%s, nextOwnerAddress=%s, votingAddress=%s, payoutAddress=%s)",
            nVersion, proTxHash.ToString(), llmq::pq::IsNullOwnerPublicKey(pqOwnerCommitment) ? "none" : EncodeP2MRAddress(pqOwnerCommitment),
            llmq::pq::IsNullVotingPublicKey(pqVotingCommitment) ? "none" : EncodeP2MRAddress(pqVotingCommitment), payee);
    }
    return strprintf("CProUpRegTx(nVersion=%d, proTxHash=%s, pubKeyOperator=%s, votingAddress=%s, payoutAddress=%s)",
        nVersion, proTxHash.ToString(), pubKeyOperator.ToString(), EncodeDestination(WitnessV0KeyHash(keyIDVoting)), payee);
}

bool CProUpRevTx::IsTriviallyValid(TxValidationState& state, bool) const
{
    if (nVersion == 0 || nVersion > PQ_VERSION) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-version");
    }

    // nReason < CProUpRevTx::REASON_NOT_SPECIFIED is always `false` since
    // nReason is unsigned and CProUpRevTx::REASON_NOT_SPECIFIED == 0
    if (nReason > CProUpRevTx::REASON_LAST) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-protx-reason");
    }
    if (nVersion == PQ_VERSION &&
        (globalKeyVersion == 0 || !HasNonZeroByte(pqSig))) {
        return state.Invalid(TxValidationResult::TX_CONSENSUS,
                             "bad-protx-pq-auth");
    }
    return true;
}

std::string CProUpRevTx::ToString() const
{
    return strprintf("CProUpRevTx(nVersion=%d, proTxHash=%s, nReason=%d)",
        nVersion, proTxHash.ToString(), nReason);
}
