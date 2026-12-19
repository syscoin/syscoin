// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <script/p2mr.h>

#include <consensus/params.h>
#include <hash.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>

#include <algorithm>
#include <array>
#include <limits>
#include <optional>
#include <utility>

namespace p2mr {
namespace {

bool IsShrincsSentryOpeningKey(const uint256& genesis, Span<const unsigned char> key)
{
    return !genesis.IsNull() && key.size() == sizeof(shrincs_dev::PublicKey) &&
           std::any_of(key.begin(), key.end(), [](unsigned char byte) { return byte != 0; });
}

uint256 ShrincsKeyCommitment(const HashWriter& tag, const uint256& genesis, Span<const unsigned char> key)
{
    auto writer{tag};
    writer << genesis; // Raw serialized uint256, not RPC display order.
    writer.write(AsBytes(key));
    return writer.GetSHA256();
}

CScript SpendLeaf(const uint256& genesis, const uint256& key_commitment, Role role)
{
    CScript script;
    if (role == Role::OWNER) script << OP_1;
    if (role == Role::VOTING) script << OP_2;
    if (role == Role::PAYMENT) script << OP_3;
    script << ToByteVector(genesis) << ToByteVector(key_commitment) << OP_CHECKSIG;
    return script;
}

const uint256& Sibling()
{
    static const uint256 sibling{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, CScript{} << OP_RETURN)};
    return sibling;
}

std::array<unsigned char, CONTROL_BASE_SIZE + uint256::size()> ShrincsControlBlock()
{
    std::array<unsigned char, CONTROL_BASE_SIZE + uint256::size()> control{SHRINCS_PAYMENT_LEAF | 1};
    std::copy(Sibling().begin(), Sibling().end(), control.begin() + CONTROL_BASE_SIZE);
    return control;
}

CScript BoundCollateralLeaf(const uint256& genesis, const uint256& cold_commitment,
                            const uint256& bootstrap_owner_root)
{
    if (genesis.IsNull() || cold_commitment.IsNull() || bootstrap_owner_root.IsNull()) return {};
    return CScript{} << OP_4 << ToByteVector(genesis) << ToByteVector(cold_commitment)
                     << ToByteVector(bootstrap_owner_root) << OP_CHECKSIG;
}

uint256 SpendRoot(Span<const unsigned char> leaf)
{
    return ComputeTapbranchHash(ComputeTapleafHash(SHRINCS_PAYMENT_LEAF, leaf), Sibling());
}

} // namespace

int ShrincsPreparationStart(const Consensus::Params& params)
{
    if (params.nPQPreparationHeight <= 0) return std::numeric_limits<int>::max();
    // P is the only SHRINCS phase input. A regtest can deliberately start
    // preparing before SegWit; neither witness suite can be used until SegWit.
    return std::max({params.nPQPreparationHeight, params.SegwitHeight, params.DIP0003Height});
}

unsigned PaymentVerificationFlagsAtHeight(const Consensus::Params& params, int block_height)
{
    return IsActive(ShrincsPreparationStart(params), block_height)
        ? SCRIPT_VERIFY_SHRINCS_PAYMENT | SCRIPT_VERIFY_SHRINCS_OWNER | SCRIPT_VERIFY_P2MR_TYPED_SENTRY : 0U;
}

unsigned ExtraPaymentVerificationFlags(const Consensus::Params& params, int tip_height)
{
    if (tip_height < 0 || tip_height == std::numeric_limits<int>::max()) return 0;
    return PaymentVerificationFlagsAtHeight(params, tip_height + 1);
}

bool IsOutput(const CScript& script)
{
    return script.size() == 34 && script[0] == OP_2 && script[1] == 32;
}

uint256 CollateralRoot(const uint256& genesis, const uint256& key_commitment)
{
    return SpendRoot(SpendLeaf(genesis, key_commitment, Role::COLLATERAL));
}

CScript CollateralScript(const uint256& genesis, const uint256& key_commitment)
{
    return CScript{} << OP_2 << ToByteVector(CollateralRoot(genesis, key_commitment));
}

uint256 BoundCollateralRoot(const uint256& genesis, const uint256& cold_commitment,
                            const uint256& bootstrap_owner_root)
{
    const CScript leaf{BoundCollateralLeaf(genesis, cold_commitment, bootstrap_owner_root)};
    return leaf.empty() ? uint256{} : SpendRoot(leaf);
}

CScript BoundCollateralScript(const uint256& genesis, const uint256& cold_commitment,
                              const uint256& bootstrap_owner_root)
{
    const uint256 root{BoundCollateralRoot(genesis, cold_commitment, bootstrap_owner_root)};
    if (root.IsNull()) return {};
    return CScript{} << OP_2 << ToByteVector(root);
}

bool MatchesRoot(const CScript& output, const llmq::pq::RoleCommitment& root)
{
    return IsOutput(output) && std::equal(root.begin(), root.end(), output.begin() + 2) &&
           std::any_of(root.begin(), root.end(), [](unsigned char b) { return b != 0; });
}

bool MatchesAuthority(const CScript& output, const llmq::pq::RoleCommitment& owner_root,
                      const llmq::pq::RoleCommitment& voting_root)
{
    return MatchesRoot(output, owner_root) || MatchesRoot(output, voting_root);
}

static uint256 ShrincsOwnerKeyCommitment(const uint256& genesis, Span<const unsigned char> key)
{
    static const HashWriter tag{TaggedHash("Syscoin/SHRINCS/OwnerAuthority/v1")};
    return ShrincsKeyCommitment(tag, genesis, key);
}

uint256 ShrincsOwnerRoot(const uint256& genesis, Span<const unsigned char> key)
{
    if (!IsShrincsSentryOpeningKey(genesis, key)) return {};
    return SpendRoot(SpendLeaf(genesis, ShrincsOwnerKeyCommitment(genesis, key), Role::OWNER));
}

bool CheckShrincsOwnerLeaf(Span<const unsigned char> script, Span<const unsigned char> control,
                                 Span<const unsigned char> key)
{
    if (key.size() != sizeof(shrincs_dev::PublicKey) || script.size() != 68 || script[0] != OP_1 ||
        control != ShrincsControlBlock()) return false;
    const uint256 genesis{script.subspan(2,32)};
    const auto expected{SpendLeaf(genesis, ShrincsOwnerKeyCommitment(genesis, key), Role::OWNER)};
    return std::equal(script.begin(), script.end(), expected.begin(), expected.end());
}

static uint256 ShrincsPaymentCommitment(const uint256& genesis, Span<const unsigned char> key)
{
    // This domain is fixed by the existing SDK and payment vectors.
    static const HashWriter tag{TaggedHash("Syscoin/P2MR/SHRINCS/PaymentKey/dev")};
    return ShrincsKeyCommitment(tag, genesis, key);
}

uint256 ShrincsPaymentRootFromCommitment(const uint256& genesis, const uint256& commitment)
{
    if (genesis.IsNull() || commitment.IsNull()) return {};
    return SpendRoot(SpendLeaf(genesis, commitment, Role::PAYMENT));
}

uint256 ShrincsPaymentRoot(const uint256& genesis, Span<const unsigned char> key)
{
    if (genesis.IsNull() || key.size() != sizeof(shrincs_dev::PublicKey)) return {};
    return ShrincsPaymentRootFromCommitment(genesis, ShrincsPaymentCommitment(genesis, key));
}

bool CheckShrincsPaymentLeaf(Span<const unsigned char> script, Span<const unsigned char> control,
                              Span<const unsigned char> key)
{
    if (key.size() != sizeof(shrincs_dev::PublicKey) || script.size() != 68 || script[0] != OP_3 ||
        control != ShrincsControlBlock()) return false;
    const uint256 genesis{script.subspan(2, 32)};
    const auto expected{SpendLeaf(genesis, ShrincsPaymentCommitment(genesis, key), Role::PAYMENT)};
    return std::equal(script.begin(), script.end(), expected.begin(), expected.end());
}

namespace {
ShrincsSentryOpening MakeShrincsSentryOpening(CScript leaf)
{
    const uint256 root{SpendRoot(leaf)};
    const auto control{ShrincsControlBlock()};
    return {root, std::move(leaf), {control.begin(), control.end()}};
}

bool MatchesShrincsSentryOpening(const std::optional<ShrincsSentryOpening>& expected, const uint256& root,
                                 Span<const unsigned char> script, Span<const unsigned char> control)
{
    return expected && !root.IsNull() && expected->root == root &&
           std::equal(script.begin(), script.end(), expected->leaf.begin(), expected->leaf.end()) &&
           std::equal(control.begin(), control.end(), expected->control.begin(), expected->control.end());
}
} // namespace

uint256 ShrincsColdCollateralKeyCommitment(const uint256& genesis, Span<const unsigned char> key)
{
    if (!IsShrincsSentryOpeningKey(genesis, key)) return {};
    static const HashWriter tag{TaggedHash("Syscoin/P2MR/SHRINCS/ColdCollateralKey/v1")};
    return ShrincsKeyCommitment(tag, genesis, key);
}

std::optional<ShrincsSentryOpening> MakeShrincsVotingOpening(const uint256& genesis, Span<const unsigned char> public_key)
{
    if (!IsShrincsSentryOpeningKey(genesis, public_key)) return std::nullopt;
    static const HashWriter tag{TaggedHash("Syscoin/SHRINCS/VotingAuthority/v1")};
    const uint256 commitment{ShrincsKeyCommitment(tag, genesis, public_key)};
    return MakeShrincsSentryOpening(SpendLeaf(genesis, commitment, Role::VOTING));
}

std::optional<ShrincsSentryOpening> MakeShrincsBoundCollateralOpening(const uint256& genesis,
                                                                     const uint256& bootstrap_owner_root,
                                                                     Span<const unsigned char> cold_public_key)
{
    const uint256 cold_commitment{ShrincsColdCollateralKeyCommitment(genesis, cold_public_key)};
    if (cold_commitment.IsNull() || bootstrap_owner_root.IsNull() ||
        ShrincsOwnerRoot(genesis, cold_public_key) == bootstrap_owner_root) return std::nullopt;
    return MakeShrincsSentryOpening(BoundCollateralLeaf(genesis, cold_commitment, bootstrap_owner_root));
}

bool CheckShrincsVotingOpening(const uint256& genesis, const uint256& voting_root,
                               Span<const unsigned char> script, Span<const unsigned char> control,
                               Span<const unsigned char> public_key)
{
    if (script.size() != 68 || control.size() != CONTROL_BASE_SIZE + uint256::size()) return false;
    return MatchesShrincsSentryOpening(MakeShrincsVotingOpening(genesis, public_key), voting_root, script, control);
}

bool CheckShrincsBoundCollateralOpening(const uint256& genesis, const CScript& collateral_output,
                                        const uint256& bootstrap_owner_root,
                                        Span<const unsigned char> script, Span<const unsigned char> control,
                                        Span<const unsigned char> cold_public_key)
{
    if (!IsOutput(collateral_output) || script.size() != BOUND_COLLATERAL_LEAF_SIZE ||
        control.size() != CONTROL_BASE_SIZE + uint256::size()) return false;
    const uint256 root{Span{collateral_output}.subspan(2)};
    return MatchesShrincsSentryOpening(MakeShrincsBoundCollateralOpening(genesis, bootstrap_owner_root, cold_public_key),
                                      root, script, control);
}

std::optional<ShrincsFundedCollateral> PrepareShrincsFundedCollateral(
    const uint256& genesis, Span<const unsigned char> cold_key, Span<const unsigned char> bootstrap_owner_key,
    Span<const unsigned char> enrolled_owner_key, Span<const unsigned char> voting_key)
{
    const std::array keys{cold_key, bootstrap_owner_key, enrolled_owner_key, voting_key};
    for (size_t i = 0; i < keys.size(); ++i) {
        if (!IsShrincsSentryOpeningKey(genesis, keys[i])) return std::nullopt;
        for (size_t j = 0; j < i; ++j) {
            // Refuse a shared 16-byte public seed even if the stateful tree
            // was built with a different shape. Fresh role seeds are required.
            if (std::equal(keys[i].begin(), keys[i].begin() + 16, keys[j].begin())) return std::nullopt;
        }
    }
    const uint256 bootstrap_root{ShrincsOwnerRoot(genesis, bootstrap_owner_key)};
    const auto opening{MakeShrincsBoundCollateralOpening(genesis, bootstrap_root, cold_key)};
    if (!opening) return std::nullopt;
    return ShrincsFundedCollateral{ShrincsColdCollateralKeyCommitment(genesis, cold_key), bootstrap_root,
                                  CScript{} << OP_2 << ToByteVector(opening->root)};
}

bool CheckShrincsFundedCollateralOutput(const uint256& genesis, CAmount required_amount,
                                       const std::vector<CTxOut>& outputs, uint32_t output_index,
                                       const uint256& cold_commitment, const uint256& bootstrap_owner_root)
{
    if (!MoneyRange(required_amount) || required_amount == 0 || output_index >= outputs.size()) return false;
    const uint256 root{BoundCollateralRoot(genesis, cold_commitment, bootstrap_owner_root)};
    if (root.IsNull()) return false;
    const auto& selected{outputs[output_index]};
    return selected.nValue == required_amount && selected.scriptPubKey == (CScript{} << OP_2 << ToByteVector(root));
}

bool IsValidNEVMBurnInput(const uint256& genesis, const CTxOut& prevout, const CTxIn& input)
{
    if (prevout.assetInfo.IsNull()) return true;
    const CScript& script{prevout.scriptPubKey};
    const auto& stack{input.scriptWitness.stack};
    if (!IsOutput(script) || !input.scriptSig.empty() || stack.size() != 4 ||
        !shrincs_dev::HasValidSignatureSize(stack[0]) || !CheckShrincsPaymentLeaf(stack[2], stack[3], stack[1])) return false;
    // A bridge burn additionally binds the payment opening to this chain.
    const Span<const unsigned char> leaf{stack[2]};
    if (uint256{leaf.subspan(2, 32)} != genesis) return false;
    const uint256 root{SpendRoot(leaf)};
    return std::equal(root.begin(), root.end(), script.begin() + 2);
}

static bool SpendDigest(const CScript& leaf, const CMutableTransaction& tx,
                        uint32_t input_index, const PrecomputedTransactionData& txdata, uint256& digest)
{
    if (input_index >= tx.vin.size() || !txdata.m_bip341_taproot_ready ||
        !txdata.m_spent_outputs_ready || txdata.m_spent_outputs.size() != tx.vin.size()) return false;
    const CScript output{CScript{} << OP_2 << ToByteVector(SpendRoot(leaf))};
    if (txdata.m_spent_outputs[input_index].scriptPubKey != output) return false;
    ScriptExecutionData execdata;
    execdata.m_tapleaf_hash = ComputeTapleafHash(SHRINCS_PAYMENT_LEAF, leaf);
    execdata.m_tapleaf_hash_init = true;
    execdata.m_annex_present = false;
    execdata.m_annex_init = true;
    execdata.m_codeseparator_pos = std::numeric_limits<uint32_t>::max();
    execdata.m_codeseparator_pos_init = true;

    if (!SignatureHashSchnorr(digest, execdata, tx, input_index, SIGHASH_DEFAULT, SigVersion::TAPSCRIPT,
                              txdata, MissingDataBehavior::FAIL)) return false;
    return true;
}

static CScript ShrincsSpendLeaf(const uint256& genesis, Span<const unsigned char> key, Role role, const uint256& bootstrap)
{
    if (!IsShrincsSentryOpeningKey(genesis, key) || (!bootstrap.IsNull() && role != Role::COLLATERAL)) return {};
    switch (role) {
    case Role::OWNER: return SpendLeaf(genesis, ShrincsOwnerKeyCommitment(genesis, key), role);
    case Role::PAYMENT: return SpendLeaf(genesis, ShrincsPaymentCommitment(genesis, key), role);
    case Role::COLLATERAL:
        if (bootstrap.IsNull()) return SpendLeaf(genesis, ShrincsColdCollateralKeyCommitment(genesis, key), role);
        if (ShrincsOwnerRoot(genesis, key) == bootstrap) return {};
        return BoundCollateralLeaf(genesis, ShrincsColdCollateralKeyCommitment(genesis, key), bootstrap);
    case Role::VOTING: {
        auto opening{MakeShrincsVotingOpening(genesis, key)};
        return opening ? std::move(opening->leaf) : CScript{};
    }
    }
    return {};
}

bool CheckShrincsCollateralLeaf(const uint256& genesis, Span<const unsigned char> script,
                                Span<const unsigned char> control, Span<const unsigned char> key)
{
    if (control != ShrincsControlBlock()) return false;
    uint256 bootstrap;
    if (script.size() == BOUND_COLLATERAL_LEAF_SIZE) bootstrap = uint256{script.subspan(68, 32)};
    else if (script.size() != 67) return false;
    const auto leaf{ShrincsSpendLeaf(genesis, key, Role::COLLATERAL, bootstrap)};
    return std::equal(script.begin(), script.end(), leaf.begin(), leaf.end());
}

bool PrepareShrincsSpend(const uint256& genesis, Span<const unsigned char> key, const CMutableTransaction& tx,
                         uint32_t input_index, const PrecomputedTransactionData& txdata, CScriptWitness& witness,
                         uint256& digest, Role role, const uint256& bootstrap)
{
    const auto leaf{ShrincsSpendLeaf(genesis, key, role, bootstrap)};
    if (leaf.empty() || !SpendDigest(leaf, tx, input_index, txdata, digest)) return false;
    const auto control{ShrincsControlBlock()};
    witness.stack = {{}, {key.begin(), key.end()}, {leaf.begin(), leaf.end()}, {control.begin(), control.end()}};
    return true;
}

} // namespace p2mr
