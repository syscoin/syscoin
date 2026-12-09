// Copyright (c) 2018-2020 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_EVO_PROVIDERTX_H
#define SYSCOIN_EVO_PROVIDERTX_H

#include <crypto/legacy_bls.h>
#include <consensus/validation.h>
#include <evo/provider_revoke_payload.h>
#include <evo/pq_role_types.h>
#include <evo/pq_owner_key.h>
#include <evo/pq_voting_key.h>
#include <llmq/pq_chainlock_types.h>
#include <primitives/transaction.h>

#include <base58.h>
#include <netaddress.h>
#include <pubkey.h>
#include <univalue.h>
#include <script/script.h>
#include <key_io.h>
#include <kernel/cs_main.h>

#include <cstdint>
#include <optional>
#include <string_view>

class CBlockIndex;
class CCoinsViewCache;
enum class SpecialTxValidationContext : uint8_t;

struct ProviderMutationIdentity {
    uint256 pro_tx_hash;
    bool is_pq_revocation{false};
    bool is_collateral_rollover{false};
    bool RequiresExclusiveBlockUpdate() const { return is_pq_revocation || is_collateral_rollover; }
};

/** Strict, non-throwing decoding for provider-update conflict detection. */
[[nodiscard]] std::optional<ProviderMutationIdentity>
DecodeProviderMutationIdentity(const CTransaction& tx) noexcept;

class CProRegTx
{
public:
    static constexpr auto SPECIALTX_TYPE = SYSCOIN_TX_VERSION_MN_REGISTER;
    static constexpr uint16_t LEGACY_BLS_VERSION = 1;
    static constexpr uint16_t BASIC_BLS_VERSION = 2;
    static constexpr uint16_t PQ_VERSION = 3;
    static constexpr uint16_t OWNER_BOUND_EXTERNAL_COLLATERAL = 1;
    static constexpr uint16_t FUNDED_P2MR_COLLATERAL = 2;
    static constexpr uint16_t SHRINCS_BOUND_EXTERNAL_COLLATERAL = 3;
    static constexpr uint16_t SHRINCS_FUNDED_COLLATERAL = 4;
    bool HasShrincsOwner() const { return nVersion == PQ_VERSION && (nMode == SHRINCS_BOUND_EXTERNAL_COLLATERAL || nMode == SHRINCS_FUNDED_COLLATERAL); }
    uint8_t OwnerSuite() const { return HasShrincsOwner() ? shrincs_dev::OWNER_SUITE : p2mr::SLH_LEAF_VERSION; }

    [[nodiscard]] static constexpr auto GetVersion(const bool is_basic_scheme_active) -> uint16_t
    {
        return is_basic_scheme_active ? BASIC_BLS_VERSION : LEGACY_BLS_VERSION;
    }
    uint16_t nVersion{LEGACY_BLS_VERSION};                 // message version
    uint16_t nType{0};                                     // only 0 supported for now
    uint16_t nMode{0};
    COutPoint collateralOutpoint{uint256(), (uint32_t)-1}; // if hash is null, we refer to a ProRegTx output
    CService addr;
    CKeyID keyIDOwner;
    CLegacyBLSPublicKey pubKeyOperator;
    CKeyID keyIDVoting;
    llmq::pq::RoleCommitment pqVotingCommitment{};
    llmq::pq::RoleCommitment pqOwnerCommitment{};
    // SYSCOIN: both P2MR modes disclose the cold policy commitment. External bound collateral also opens its bootstrap owner.
    uint256 collateralKeyCommitment;
    llmq::pq::LegacyRoleOpening bootstrapOwnerOpening{};
    shrincs_dev::PublicKey shrincsBootstrapOpening{};
    uint256 bootstrapOwnerNonce;
    uint16_t nOperatorReward{0};
    CScript scriptPayout;
    uint256 inputsHash; // replay protection
    std::vector<unsigned char> vchSig;

    bool IsOwnerBoundExternalCollateral() const { return nVersion == PQ_VERSION && (nMode == OWNER_BOUND_EXTERNAL_COLLATERAL || nMode == SHRINCS_BOUND_EXTERNAL_COLLATERAL); }
    bool IsFundedP2MRCollateral() const { return nVersion == PQ_VERSION && (nMode == FUNDED_P2MR_COLLATERAL || nMode == SHRINCS_FUNDED_COLLATERAL); }
    bool MatchesFundedCollateralPolicy(const uint256& genesis, const CScript& output) const;

    SERIALIZE_METHODS(CProRegTx, obj)
    {
        READWRITE(
                obj.nVersion
        );
        if (obj.nVersion == 0 || obj.nVersion > PQ_VERSION) {
            // unknown version, bail out early
            return;
        }
        READWRITE(
                obj.nType,
                obj.nMode,
                obj.collateralOutpoint,
                obj.addr,
                obj.keyIDOwner);
        if (obj.nVersion <= BASIC_BLS_VERSION) {
            READWRITE(obj.pubKeyOperator);
        }
        READWRITE(
                obj.keyIDVoting,
                obj.nOperatorReward,
                obj.scriptPayout,
                obj.inputsHash
        );
        if (obj.nVersion == PQ_VERSION) {
            READWRITE(obj.pqVotingCommitment, obj.pqOwnerCommitment);
        } else {
            SER_READ(obj, obj.pqVotingCommitment = {}; obj.pqOwnerCommitment = {});
        }
        if (obj.IsOwnerBoundExternalCollateral() || obj.IsFundedP2MRCollateral()) {
            READWRITE(obj.collateralKeyCommitment);
        } else {
            SER_READ(obj, obj.collateralKeyCommitment.SetNull());
        }
        if (obj.IsOwnerBoundExternalCollateral()) {
            if (obj.HasShrincsOwner()) {
                READWRITE(obj.shrincsBootstrapOpening);
                SER_READ(obj, obj.bootstrapOwnerOpening = {});
            } else {
                READWRITE(obj.bootstrapOwnerOpening);
                SER_READ(obj, obj.shrincsBootstrapOpening = {});
            }
            READWRITE(obj.bootstrapOwnerNonce);
        } else {
            SER_READ(obj, obj.bootstrapOwnerOpening = {}; obj.shrincsBootstrapOpening = {}; obj.bootstrapOwnerNonce.SetNull());
        }
        if (!(s.GetType() & SER_GETHASH)) {
            READWRITE(obj.vchSig);
        }
    }

    // When signing with the collateral key, we don't sign the hash but a generated message instead
    // This is needed for HW wallet support which can only sign text messages as of now
    std::string MakeSignString() const;

    std::string ToString() const;

    void ToJson(UniValue& obj) const
    {
        obj.clear();
        obj.setObject();
        obj.pushKV("version", nVersion);
        obj.pushKV("collateralHash", collateralOutpoint.hash.ToString());
        obj.pushKV("collateralIndex", (int)collateralOutpoint.n);
        obj.pushKV("service", addr.ToStringAddr());
        if (nVersion == PQ_VERSION) {
            obj.pushKV("ownerAddress", EncodeP2MRAddress(pqOwnerCommitment));
            obj.pushKV("votingAddress", EncodeP2MRAddress(pqVotingCommitment));
            obj.pushKV("pqVotingCommitment", HexStr(pqVotingCommitment));
            obj.pushKV("pqOwnerCommitment", HexStr(pqOwnerCommitment));
            if (IsOwnerBoundExternalCollateral() || IsFundedP2MRCollateral()) {
                obj.pushKV("collateralMode", IsOwnerBoundExternalCollateral() ? "owner-bound-external" : "funded-p2mr");
                obj.pushKV("collateralKeyCommitment", collateralKeyCommitment.GetHex());
            }
            if (IsOwnerBoundExternalCollateral()) {
                obj.pushKV("bootstrapOwnerOpening", HasShrincsOwner() ? HexStr(shrincsBootstrapOpening) : HexStr(bootstrapOwnerOpening));
                obj.pushKV("bootstrapOwnerNonce", bootstrapOwnerNonce.GetHex());
            }
        } else {
            if (!keyIDOwner.IsNull()) obj.pushKV("ownerAddress", EncodeDestination(WitnessV0KeyHash(keyIDOwner)));
            obj.pushKV("votingAddress", EncodeDestination(WitnessV0KeyHash(keyIDVoting)));
        }

        CTxDestination dest;
        if (ExtractDestination(scriptPayout, dest)) {
            obj.pushKV("payoutAddress", EncodeDestination(dest));
        }
        if (nVersion <= BASIC_BLS_VERSION) {
            obj.pushKV("legacyPubKeyOperator", pubKeyOperator.ToString());
        }
        obj.pushKV("operatorReward", (double)nOperatorReward / 100);

        obj.pushKV("inputsHash", inputsHash.ToString());
    }
    bool IsTriviallyValid(TxValidationState& state, bool is_basic_scheme_active) const;
};

inline constexpr std::string_view PQ_BOUND_COLLATERAL_REGISTER_CONTEXT{"SYS_PQ_BOUND_COLLATERAL_REGISTER_V1"};
[[nodiscard]] std::optional<uint256> GetProRegCollateralOwnerAuthorizationHash(
    const uint256& genesis, const CMutableTransaction& tx, const CProRegTx& payload);
class CProUpServTx
{
public:
    static constexpr auto SPECIALTX_TYPE = SYSCOIN_TX_VERSION_MN_UPDATE_SERVICE;
    static constexpr uint16_t LEGACY_BLS_VERSION = 1;
    static constexpr uint16_t BASIC_BLS_VERSION = 2;
    static constexpr uint16_t UPDATE_NEVM_VERSION = 3;
    static constexpr uint16_t PQ_VERSION = 4;

    [[nodiscard]] static constexpr auto GetVersion(const bool is_basic_scheme_active) -> uint16_t
    {
        return is_basic_scheme_active ? UPDATE_NEVM_VERSION : LEGACY_BLS_VERSION;
    }
    uint16_t nVersion{LEGACY_BLS_VERSION}; // message version
    uint256 proTxHash;
    CService addr;
    CScript scriptOperatorPayout;
    uint256 inputsHash; // replay protection
    CLegacyBLSSignature legacySig;
    uint32_t globalKeyVersion{0};
    llmq::pq::GlobalSignature pqSig{};
    std::vector<unsigned char> vchNEVMAddress;

    SERIALIZE_METHODS(CProUpServTx, obj)
    {
        READWRITE(
                obj.nVersion
        );
        if (obj.nVersion == 0 || obj.nVersion > PQ_VERSION) {
            // unknown version, bail out early
            return;
        }
        READWRITE(
                obj.proTxHash,
                obj.addr,
                obj.scriptOperatorPayout,
                obj.inputsHash
        );
        if (obj.nVersion <= UPDATE_NEVM_VERSION) {
            if (!(s.GetType() & SER_GETHASH)) READWRITE(obj.legacySig);
        } else {
            READWRITE(obj.globalKeyVersion);
            if (!(s.GetType() & SER_GETHASH)) READWRITE(obj.pqSig);
        }
        if (obj.nVersion >= UPDATE_NEVM_VERSION) {
            READWRITE(obj.vchNEVMAddress);
       }
    }

public:
    std::string ToString() const;

    void ToJson(UniValue& obj) const
    {
        obj.clear();
        obj.setObject();
        obj.pushKV("version", nVersion);
        obj.pushKV("proTxHash", proTxHash.ToString());
        obj.pushKV("service", addr.ToStringAddr());
        CTxDestination dest;
        if (ExtractDestination(scriptOperatorPayout, dest)) {
            obj.pushKV("operatorPayoutAddress", EncodeDestination(dest));
        }
        obj.pushKV("inputsHash", inputsHash.ToString());
        obj.pushKV("nevmAddress", vchNEVMAddress.empty()? "" :"0x"+HexStr(vchNEVMAddress));
    }

    bool IsTriviallyValid(TxValidationState& state, bool is_basic_scheme_active) const;
};

class CProUpRegTx
{
public:
    static constexpr auto SPECIALTX_TYPE = SYSCOIN_TX_VERSION_MN_UPDATE_REGISTRAR;
    static constexpr uint16_t LEGACY_BLS_VERSION = 1;
    static constexpr uint16_t BASIC_BLS_VERSION = 2;
    static constexpr uint16_t PQ_VERSION = 3;

    [[nodiscard]] static constexpr auto GetVersion(const bool is_basic_scheme_active) -> uint16_t
    {
        return is_basic_scheme_active ? BASIC_BLS_VERSION : LEGACY_BLS_VERSION;
    }
    uint16_t nVersion{LEGACY_BLS_VERSION}; // message version
    uint256 proTxHash;
    static constexpr uint16_t COLLATERAL_ROLLOVER = 1;
    static constexpr uint16_t SHRINCS_SUCCESSOR = 2;
    uint8_t NextOwnerSuite() const { return nVersion == PQ_VERSION && (nMode & SHRINCS_SUCCESSOR) ? shrincs_dev::OWNER_SUITE : p2mr::SLH_LEAF_VERSION; }
    uint16_t nMode{0};
    uint32_t collateralOutputIndex{0};
    uint256 collateralKeyCommitment;
    [[nodiscard]] bool IsCollateralRollover() const
    {
        return nVersion == PQ_VERSION && (nMode == COLLATERAL_ROLLOVER || nMode == (COLLATERAL_ROLLOVER | SHRINCS_SUCCESSOR));
    }
    CLegacyBLSPublicKey pubKeyOperator;
    CKeyID keyIDVoting;
    llmq::pq::RoleCommitment pqVotingCommitment{};
    /** Opens the incumbent owner only when authorizing an update. */
    uint8_t pqOwnerLeafVersion{0};
    llmq::pq::LegacyRoleOpening pqOwnerOpening{};
    shrincs_dev::PublicKey shrincsOwnerOpening{};
    /** An enrolled owner authorizes a fresh successor commitment. */
    llmq::pq::RoleCommitment pqOwnerCommitment{};
    uint32_t ownerKeyVersion{0};
    uint256 pqOwnerDerivationNonce;
    CScript scriptPayout;
    uint256 inputsHash; // replay protection
    std::vector<unsigned char> vchSig;

    SERIALIZE_METHODS(CProUpRegTx, obj)
    {
        READWRITE(
                obj.nVersion
        );
        if (obj.nVersion == 0 || obj.nVersion > PQ_VERSION) {
            // unknown version, bail out early
            return;
        }
        READWRITE(
                obj.proTxHash,
                obj.nMode);
        if (obj.IsCollateralRollover()) {
            READWRITE(obj.collateralOutputIndex, obj.collateralKeyCommitment);
        } else {
            SER_READ(obj, obj.collateralOutputIndex = 0; obj.collateralKeyCommitment.SetNull());
        }
        if (obj.nVersion <= BASIC_BLS_VERSION) {
            READWRITE(obj.pubKeyOperator);
        }
        READWRITE(
                obj.keyIDVoting,
                obj.scriptPayout,
                obj.inputsHash
        );
        if (obj.nVersion == PQ_VERSION) {
            READWRITE(obj.pqVotingCommitment, obj.ownerKeyVersion);
            if (obj.ownerKeyVersion != 0) {
                READWRITE(obj.pqOwnerLeafVersion);
                if (obj.pqOwnerLeafVersion == shrincs_dev::OWNER_SUITE) {
                    READWRITE(obj.shrincsOwnerOpening);
                    SER_READ(obj, obj.pqOwnerOpening = {});
                } else {
                    READWRITE(obj.pqOwnerOpening);
                    SER_READ(obj, obj.shrincsOwnerOpening = {});
                }
            } else {
                SER_READ(obj, obj.pqOwnerLeafVersion = 0; obj.pqOwnerOpening = {});
            }
            READWRITE(obj.pqOwnerCommitment);
            if (obj.ownerKeyVersion != 0) {
                READWRITE(obj.pqOwnerDerivationNonce);
            } else {
                SER_READ(obj, obj.pqOwnerDerivationNonce.SetNull());
            }
        } else {
            SER_READ(obj, obj.pqVotingCommitment = {}; obj.pqOwnerCommitment = {}; obj.pqOwnerLeafVersion = 0; obj.pqOwnerOpening = {}; obj.shrincsOwnerOpening = {}; obj.ownerKeyVersion = 0; obj.pqOwnerDerivationNonce.SetNull());
        }
        if (!(s.GetType() & SER_GETHASH)) {
            READWRITE(
                    obj.vchSig
            );
        }
    }

public:
    std::string ToString() const;

    void ToJson(UniValue& obj) const
    {
        obj.clear();
        obj.setObject();
        obj.pushKV("version", nVersion);
        obj.pushKV("proTxHash", proTxHash.ToString());
        if (IsCollateralRollover()) {
            obj.pushKV("collateralOutputIndex", collateralOutputIndex);
            obj.pushKV("collateralKeyCommitment", collateralKeyCommitment.ToString());
        }
        if (nVersion == PQ_VERSION) {
            if (!llmq::pq::IsNullOwnerPublicKey(pqOwnerCommitment)) obj.pushKV("ownerAddress", EncodeP2MRAddress(pqOwnerCommitment));
            obj.pushKV("votingAddress", llmq::pq::IsNullVotingPublicKey(pqVotingCommitment) ? std::string{} : EncodeP2MRAddress(pqVotingCommitment));
            obj.pushKV("pqVotingCommitment", HexStr(pqVotingCommitment));
            obj.pushKV("pqOwnerCommitment", HexStr(pqOwnerCommitment));
            if (ownerKeyVersion != 0) {
                obj.pushKV("pqOwnerLeafVersion", pqOwnerLeafVersion);
                obj.pushKV("pqOwnerOpening", pqOwnerLeafVersion == shrincs_dev::OWNER_SUITE ? HexStr(shrincsOwnerOpening) : HexStr(pqOwnerOpening));
            }
            obj.pushKV("ownerKeyVersion", ownerKeyVersion);
            if (ownerKeyVersion != 0) obj.pushKV("pqOwnerDerivationNonce", pqOwnerDerivationNonce.GetHex());
        } else {
            obj.pushKV("votingAddress", EncodeDestination(WitnessV0KeyHash(keyIDVoting)));
        }
        CTxDestination dest;
        if (ExtractDestination(scriptPayout, dest)) {
            obj.pushKV("payoutAddress", EncodeDestination(dest));
        }
        if (nVersion <= BASIC_BLS_VERSION) {
            obj.pushKV("legacyPubKeyOperator", pubKeyOperator.ToString());
        }
        obj.pushKV("inputsHash", inputsHash.ToString());
    }

    bool IsTriviallyValid(TxValidationState& state, bool is_basic_scheme_active) const;
};

/** Domain-separated owner transcripts exclude all signatures and bind every payload field. */
[[nodiscard]] uint256 GetProUpRegOwnerAuthorizationHash(const uint256& genesis_hash, const CProUpRegTx& payload);

bool CheckProRegTx(const CTransaction& tx, const CBlockIndex* pindexPrev, TxValidationState& state, CCoinsViewCache& view, bool fJustCheck, bool check_sigs) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
bool CheckProRegTx(const CTransaction& tx, const CBlockIndex* pindexPrev, TxValidationState& state, CCoinsViewCache& view, bool fJustCheck, bool check_sigs, SpecialTxValidationContext validation_context) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
bool CheckProUpServTx(const CTransaction& tx, const CBlockIndex* pindexPrev, TxValidationState& state, const CCoinsViewCache& view, bool fJustCheck, bool check_sigs, SpecialTxValidationContext validation_context) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
bool CheckProUpRegTx(const CTransaction& tx, const CBlockIndex* pindexPrev, TxValidationState& state, CCoinsViewCache& view, bool fJustCheck, bool check_sigs) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
bool CheckProUpRegTx(const CTransaction& tx, const CBlockIndex* pindexPrev, TxValidationState& state, CCoinsViewCache& view, bool fJustCheck, bool check_sigs, SpecialTxValidationContext validation_context) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
bool CheckProUpRevTx(const CTransaction& tx, const CBlockIndex* pindexPrev, TxValidationState& state, bool fJustCheck, bool check_sigs, SpecialTxValidationContext validation_context) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

#endif // SYSCOIN_EVO_PROVIDERTX_H
