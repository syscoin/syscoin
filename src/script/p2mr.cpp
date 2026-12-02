// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <script/p2mr.h>

#include <hash.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>

#include <algorithm>
#include <limits>

namespace p2mr {
namespace {

CScript SpendLeaf(const uint256& genesis, const uint256& key_commitment)
{
    CScript script;
    script << ToByteVector(genesis) << ToByteVector(key_commitment) << OP_CHECKSIG;
    return script;
}

const uint256& Sibling()
{
    static const uint256 sibling{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, CScript{} << OP_RETURN)};
    return sibling;
}

} // namespace

bool IsOutput(const CScript& script)
{
    return script.size() == 34 && script[0] == OP_2 && script[1] == 32;
}

uint256 KeyCommitment(const uint256& genesis, const slhdsa::PublicKey& key)
{
    static const HashWriter hasher{TaggedHash("Syscoin/P2MR/SLH128s/CollateralKey/v1")};
    return (HashWriter{hasher} << genesis << Span{key}).GetSHA256();
}

uint256 CollateralRoot(const uint256& genesis, const uint256& key_commitment)
{
    return ComputeTapbranchHash(ComputeTapleafHash(SLH_LEAF_VERSION, SpendLeaf(genesis, key_commitment)), Sibling());
}

CScript CollateralScript(const uint256& genesis, const uint256& key_commitment)
{
    CScript script;
    script << OP_2 << ToByteVector(CollateralRoot(genesis, key_commitment));
    return script;
}

bool CheckSpendLeaf(Span<const unsigned char> script, Span<const unsigned char> control,
                    Span<const unsigned char> public_key)
{
    if (public_key.size() != slhdsa::PUBLIC_KEY_SIZE || control.size() != CONTROL_BASE_SIZE + uint256::size() ||
        control[0] != (SLH_LEAF_VERSION | 1) || !std::equal(Sibling().begin(), Sibling().end(), control.begin() + 1) ||
        script.size() != 67 || script[0] != 32 || script[33] != 32 || script[66] != OP_CHECKSIG) return false;

    slhdsa::PublicKey key;
    std::copy(public_key.begin(), public_key.end(), key.begin());
    const uint256 genesis{script.subspan(1, 32)};
    return uint256{script.subspan(34, 32)} == KeyCommitment(genesis, key);
}

bool SignSpend(const uint256& genesis, const slhdsa::SecretKey& secret,
               const CMutableTransaction& tx, uint32_t input_index,
               const PrecomputedTransactionData& txdata, CScriptWitness& witness)
{
    if (input_index >= tx.vin.size() || !txdata.m_bip341_taproot_ready ||
        !txdata.m_spent_outputs_ready || txdata.m_spent_outputs.size() != tx.vin.size()) return false;

    slhdsa::PublicKey key;
    if (!secret.GetPublicKey(key)) return false;
    const uint256 commitment{KeyCommitment(genesis, key)};
    if (txdata.m_spent_outputs[input_index].scriptPubKey != CollateralScript(genesis, commitment)) return false;

    const CScript leaf{SpendLeaf(genesis, commitment)};
    ScriptExecutionData execdata;
    execdata.m_tapleaf_hash = ComputeTapleafHash(SLH_LEAF_VERSION, leaf);
    execdata.m_tapleaf_hash_init = true;
    execdata.m_annex_present = false;
    execdata.m_annex_init = true;
    execdata.m_codeseparator_pos = std::numeric_limits<uint32_t>::max();
    execdata.m_codeseparator_pos_init = true;

    uint256 digest;
    if (!SignatureHashSchnorr(digest, execdata, tx, input_index, SIGHASH_DEFAULT, SigVersion::TAPSCRIPT,
                              txdata, MissingDataBehavior::FAIL)) return false;
    std::vector<unsigned char> signature(slhdsa::SIGNATURE_SIZE);
    if (!slhdsa::SignDeterministic(secret, {digest.begin(), digest.size()},
                                   {SPEND_CONTEXT, sizeof(SPEND_CONTEXT) - 1}, signature)) return false;
    std::vector<unsigned char> control{SLH_LEAF_VERSION | 1};
    control.insert(control.end(), Sibling().begin(), Sibling().end());
    witness.stack = {std::move(signature), {key.begin(), key.end()}, {leaf.begin(), leaf.end()}, std::move(control)};
    return true;
}

} // namespace p2mr
