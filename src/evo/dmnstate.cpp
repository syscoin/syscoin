// Copyright (c) 2018-2023 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <evo/dmnstate.h>
#include <evo/providertx.h>

#include <chainparams.h>
#include <consensus/validation.h>
#include <validationinterface.h>

#include <univalue.h>
#include <messagesigner.h>

std::string CDeterministicMNState::GetOwnerAddress() const
{
    if (pqOwnerKey.HasActiveKey()) return EncodeP2MRAddress(pqOwnerKey.commitment);
    return keyIDOwner.IsNull() ? std::string{} : EncodeDestination(WitnessV0KeyHash(keyIDOwner));
}

std::string CDeterministicMNState::GetVotingAddress() const
{
    if (pqVotingKey.HasActiveKey()) return EncodeP2MRAddress(pqVotingKey.commitment);
    if (pqVotingKey.key_version != 0 || keyIDVoting.IsNull()) return {};
    return EncodeDestination(WitnessV0KeyHash(keyIDVoting));
}

std::string CDeterministicMNState::ToString() const
{
    CTxDestination dest;
    std::string payoutAddress = "unknown";
    std::string operatorPayoutAddress = "none";
    if (ExtractDestination(scriptPayout, dest)) {
        payoutAddress = EncodeDestination(dest);
    }
    if (ExtractDestination(scriptOperatorPayout, dest)) {
        operatorPayoutAddress = EncodeDestination(dest);
    }

    return strprintf("CDeterministicMNState(nVersion=%d, nRegisteredHeight=%d, nLastPaidHeight=%d, nPoSePenalty=%d, nPoSeRevivedHeight=%d, nPoSeBanHeight=%d, nRevocationReason=%d, "
                     "ownerAddress=%s, pubKeyOperator=%s, votingAddress=%s, addr=%s, payoutAddress=%s, operatorPayoutAddress=%s, nevmAddress=%s)",
                     nVersion, nRegisteredHeight, nLastPaidHeight, nPoSePenalty, nPoSeRevivedHeight, nPoSeBanHeight, nRevocationReason,
                     GetOwnerAddress(), pubKeyOperator.ToString(), GetVotingAddress(), addr.ToStringAddrPort(), payoutAddress, operatorPayoutAddress, vchNEVMAddress.empty()? "" : "0x"+HexStr(vchNEVMAddress));
}

void CDeterministicMNState::ToJson(UniValue& obj) const
{
    obj.clear();
    obj.setObject();
    obj.pushKV("version", nVersion);
    obj.pushKV("service", addr.ToStringAddrPort());
    obj.pushKV("registeredHeight", nRegisteredHeight);
    obj.pushKV("confirmedHash", confirmedHash.GetHex());
    obj.pushKV("lastPaidHeight", nLastPaidHeight);
    obj.pushKV("collateralHeight", nCollateralHeight);
    obj.pushKV("PoSePenalty", nPoSePenalty);
    obj.pushKV("PoSeRevivedHeight", nPoSeRevivedHeight);
    obj.pushKV("PoSeBanHeight", nPoSeBanHeight);
    obj.pushKV("revocationReason", nRevocationReason);
    obj.pushKV("ownerAddress", GetOwnerAddress());
    if (!boundCollateralKeyCommitment.IsNull()) {
        obj.pushKV("boundCollateralKeyCommitment", boundCollateralKeyCommitment.GetHex());
        obj.pushKV("boundCollateralOwnerRoot", HexStr(boundCollateralOwnerRoot));
    }
    obj.pushKV("votingAddress", GetVotingAddress());
    obj.pushKV("ownerKeyType", pqOwnerKey.HasActiveKey() ? (pqOwnerKey.suite == shrincs_dev::OWNER_SUITE ? "shrincs-sha256" : "slh-dsa") : "ecdsa");
    if (pqOwnerKey.HasActiveKey()) {
        obj.pushKV("pqOwnerCommitment", HexStr(pqOwnerKey.commitment));
        obj.pushKV("pqOwnerKeyVersion", pqOwnerKey.key_version);
        obj.pushKV("pqOwnerSuite", pqOwnerKey.suite == shrincs_dev::OWNER_SUITE ? "shrincs-sha256" : "slh-shake-128s");
        obj.pushKV("pqOwnerDerivationNonce", pqOwnerKey.derivation_nonce.GetHex());
        obj.pushKV("pqOwnerKeyActivationHeight", pqOwnerKey.activated_height);
        obj.pushKV("pqOwnerKeyEnrollmentHeight", pqOwnerKey.enrolled_height);
    }
    if (pqVotingKey.key_version != 0) {
        if (!keyIDVoting.IsNull()) obj.pushKV("legacyVotingAddress", EncodeDestination(WitnessV0KeyHash(keyIDVoting)));
        obj.pushKV("pqVotingCommitment", HexStr(pqVotingKey.commitment));
        obj.pushKV("pqVotingKeyVersion", pqVotingKey.key_version);
        obj.pushKV("pqVotingKeyActivationHeight", pqVotingKey.activated_height);
    }

    CTxDestination dest;
    if (ExtractDestination(scriptPayout, dest)) {
        obj.pushKV("payoutAddress", EncodeDestination(dest));
    }
    obj.pushKV("pubKeyOperator", pubKeyOperator.ToString());
    if (ExtractDestination(scriptOperatorPayout, dest)) {
        obj.pushKV("operatorPayoutAddress", EncodeDestination(dest));
    }
    obj.pushKV("nevmAddress", vchNEVMAddress.empty()? "" : "0x"+HexStr(vchNEVMAddress));
}

UniValue CDeterministicMNStateDiff::ToJson() const
{
    UniValue obj(UniValue::VOBJ);
    if (fields & Field_nVersion) {
        obj.pushKV("version", state.nVersion);
    }
    if (fields & Field_addr) {
        obj.pushKV("service", state.addr.ToStringAddrPort());
    }
    if (fields & Field_nRegisteredHeight) {
        obj.pushKV("registeredHeight", state.nRegisteredHeight);
    }
    if (fields & Field_nLastPaidHeight) {
        obj.pushKV("lastPaidHeight", state.nLastPaidHeight);
    }
    if (fields & Field_collateralOutpoint) {
        obj.pushKV("collateralHash", collateralOutpoint.hash.ToString());
        obj.pushKV("collateralIndex", collateralOutpoint.n);
    }
    if (fields & Field_boundCollateralKeyCommitment) {
        obj.pushKV("boundCollateralKeyCommitment", state.boundCollateralKeyCommitment.GetHex());
    }
    if (fields & Field_boundCollateralOwnerRoot) {
        obj.pushKV("boundCollateralOwnerRoot", HexStr(state.boundCollateralOwnerRoot));
    }
    if (fields & Field_nCollateralHeight) {
        obj.pushKV("collateralHight", state.nCollateralHeight);
    }
    if (fields & Field_nPoSePenalty) {
        obj.pushKV("PoSePenalty", state.nPoSePenalty);
    }
    if (fields & Field_nPoSeRevivedHeight) {
        obj.pushKV("PoSeRevivedHeight", state.nPoSeRevivedHeight);
    }
    if (fields & Field_nPoSeBanHeight) {
        obj.pushKV("PoSeBanHeight", state.nPoSeBanHeight);
    }
    if (fields & Field_nRevocationReason) {
        obj.pushKV("revocationReason", state.nRevocationReason);
    }
    if (fields & (Field_keyIDOwner | Field_pqOwnerKey)) {
        obj.pushKV("ownerAddress", state.GetOwnerAddress());
    }
    if (fields & (Field_keyIDVoting | Field_pqVotingKey)) {
        obj.pushKV("votingAddress", state.GetVotingAddress());
        // A diff must also clear the retained address when the legacy identifier disappears.
        obj.pushKV("legacyVotingAddress", state.pqVotingKey.key_version != 0 && !state.keyIDVoting.IsNull()
            ? EncodeDestination(WitnessV0KeyHash(state.keyIDVoting)) : std::string{});
    }
    if (fields & Field_pqOwnerKey) {
        obj.pushKV("pqOwnerCommitment", HexStr(state.pqOwnerKey.commitment));
        obj.pushKV("pqOwnerKeyVersion", state.pqOwnerKey.key_version);
        obj.pushKV("pqOwnerSuite", state.pqOwnerKey.suite == shrincs_dev::OWNER_SUITE ? "shrincs-sha256" : "slh-shake-128s");
        obj.pushKV("pqOwnerDerivationNonce", state.pqOwnerKey.derivation_nonce.GetHex());
        obj.pushKV("pqOwnerKeyActivationHeight", state.pqOwnerKey.activated_height);
        obj.pushKV("pqOwnerKeyEnrollmentHeight", state.pqOwnerKey.enrolled_height);
    }
    if (fields & Field_pqVotingKey) {
        obj.pushKV("pqVotingCommitment", HexStr(state.pqVotingKey.commitment));
        obj.pushKV("pqVotingKeyVersion", state.pqVotingKey.key_version);
        obj.pushKV("pqVotingKeyActivationHeight", state.pqVotingKey.activated_height);
    }
    if (fields & Field_scriptPayout) {
        CTxDestination dest;
        if (ExtractDestination(state.scriptPayout, dest)) {
            obj.pushKV("payoutAddress", EncodeDestination(dest));
        }
    }
    if (fields & Field_scriptOperatorPayout) {
        CTxDestination dest;
        if (ExtractDestination(state.scriptOperatorPayout, dest)) {
            obj.pushKV("operatorPayoutAddress", EncodeDestination(dest));
        }
    }
    if (fields & Field_pubKeyOperator) {
        obj.pushKV("pubKeyOperator", state.pubKeyOperator.ToString());
    }
    if (fields & Field_vchNEVMAddress) {
        obj.pushKV("nevmAddress", HexStr(state.vchNEVMAddress));
    }
    return obj;
}
