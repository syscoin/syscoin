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

CScript BoundCollateralLeaf(const uint256& genesis, const uint256& cold_commitment,
                            const uint256& bootstrap_owner_root)
{
    if (genesis.IsNull() || cold_commitment.IsNull() || bootstrap_owner_root.IsNull()) return {};
    return CScript{} << OP_4 << ToByteVector(genesis) << ToByteVector(cold_commitment)
                     << ToByteVector(bootstrap_owner_root) << OP_CHECKSIG;
}

bool IsSpendControl(Span<const unsigned char> control)
{
    return control.size() == CONTROL_BASE_SIZE + uint256::size() &&
           control[0] == (SLH_LEAF_VERSION | 1) &&
           std::equal(Sibling().begin(), Sibling().end(), control.begin() + 1);
}

uint256 SpendRoot(uint8_t leaf_version, Span<const unsigned char> leaf)
{
    return ComputeTapbranchHash(ComputeTapleafHash(leaf_version, leaf), Sibling());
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
        ? SCRIPT_VERIFY_SHRINCS_PAYMENT | SCRIPT_VERIFY_SHRINCS_OWNER : 0U;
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

uint256 KeyCommitment(const uint256& genesis, const slhdsa::PublicKey& key, Role role)
{
    static const HashWriter owner{TaggedHash("Syscoin/P2MR/SLH128s/OwnerKey/v1")};
    static const HashWriter voter{TaggedHash("Syscoin/P2MR/SLH128s/VotingKey/v1")};
    static const HashWriter collateral{TaggedHash("Syscoin/P2MR/SLH128s/CollateralKey/v1")};
    static const HashWriter payment{TaggedHash("Syscoin/P2MR/SLH128s/PaymentKey/v1")};
    return (HashWriter{role == Role::OWNER ? owner : role == Role::VOTING ? voter : role == Role::PAYMENT ? payment : collateral} << genesis << Span{key}).GetSHA256();
}

uint256 AuthorityRoot(const uint256& genesis, const uint256& key_commitment, Role role, uint8_t leaf_version)
{
    if (!IsSupportedSignatureLeaf(leaf_version)) return {};
    return SpendRoot(leaf_version, SpendLeaf(genesis, key_commitment, role));
}

slhdsa::PublicKey OpenAuthority(const uint256& genesis, const slhdsa::PublicKey& key, Role role, uint8_t leaf_version)
{
    if (genesis.IsNull() || std::all_of(key.begin(), key.end(), [](uint8_t byte) { return byte == 0; })) return {};
    const uint256 root{AuthorityRoot(genesis, KeyCommitment(genesis, key, role), role, leaf_version)};
    slhdsa::PublicKey bytes;
    std::copy(root.begin(), root.end(), bytes.begin());
    return bytes;
}

CScript AuthorityScript(const uint256& genesis, const uint256& key_commitment, Role role)
{
    CScript script;
    script << OP_2 << ToByteVector(AuthorityRoot(genesis, key_commitment, role));
    return script;
}

uint256 CollateralRoot(const uint256& genesis, const uint256& key_commitment)
{
    return AuthorityRoot(genesis, key_commitment, Role::COLLATERAL);
}

CScript CollateralScript(const uint256& genesis, const uint256& key_commitment)
{
    return AuthorityScript(genesis, key_commitment, Role::COLLATERAL);
}

uint256 BoundCollateralRoot(const uint256& genesis, const uint256& cold_commitment,
                            const uint256& bootstrap_owner_root)
{
    const CScript leaf{BoundCollateralLeaf(genesis, cold_commitment, bootstrap_owner_root)};
    return leaf.empty() ? uint256{} : SpendRoot(SLH_LEAF_VERSION, leaf);
}

CScript BoundCollateralScript(const uint256& genesis, const uint256& cold_commitment,
                              const uint256& bootstrap_owner_root)
{
    const uint256 root{BoundCollateralRoot(genesis, cold_commitment, bootstrap_owner_root)};
    if (root.IsNull()) return {};
    return CScript{} << OP_2 << ToByteVector(root);
}

bool MatchesRoot(const CScript& output, const slhdsa::PublicKey& root)
{
    return IsOutput(output) && std::equal(root.begin(), root.end(), output.begin() + 2) &&
           std::any_of(root.begin(), root.end(), [](unsigned char b) { return b != 0; });
}

bool MatchesAuthority(const CScript& output, const slhdsa::PublicKey& owner_root,
                      const slhdsa::PublicKey& voting_root)
{
    return MatchesRoot(output, owner_root) || MatchesRoot(output, voting_root);
}

namespace {
struct SpendOpening {
    Role role;
    uint256 genesis;
};

std::optional<SpendOpening> AuthenticateSpendOpening(Span<const unsigned char> script, Span<const unsigned char> control,
                                                     Span<const unsigned char> public_key)
{
    if (public_key.size() != slhdsa::PUBLIC_KEY_SIZE || !IsSpendControl(control)) return std::nullopt;
    slhdsa::PublicKey key;
    std::copy(public_key.begin(), public_key.end(), key.begin());
    if (script.size() == BOUND_COLLATERAL_LEAF_SIZE) {
        const uint256 genesis{script.subspan(2, 32)};
        const CScript expected{BoundCollateralLeaf(genesis, KeyCommitment(genesis, key),
                                                  uint256{script.subspan(68, 32)})};
        if (!std::equal(script.begin(), script.end(), expected.begin(), expected.end())) return std::nullopt;
        return SpendOpening{Role::COLLATERAL, genesis};
    }
    Role role{Role::COLLATERAL};
    if (script.size() == 68) {
        if (script.front() == OP_1) role = Role::OWNER;
        else if (script.front() == OP_2) role = Role::VOTING;
        else if (script.front() == OP_3) role = Role::PAYMENT;
        else return std::nullopt;
        script = script.subspan(1);
    }
    if (script.size() != 67 || script[0] != 32 || script[33] != 32 || script[66] != OP_CHECKSIG) return std::nullopt;

    const uint256 genesis{script.subspan(1, 32)};
    if (uint256{script.subspan(34, 32)} != KeyCommitment(genesis, key, role)) return std::nullopt;
    return SpendOpening{role, genesis};
}
} // namespace

static uint256 ShrincsOwnerKeyCommitment(const uint256& genesis, Span<const unsigned char> key)
{
    static const HashWriter tag{TaggedHash("Syscoin/SHRINCS/OwnerAuthority/v1")};
    auto writer{tag};
    writer << genesis;
    writer.write(AsBytes(key));
    return writer.GetSHA256();
}

uint256 ShrincsOwnerRoot(const uint256& genesis, Span<const unsigned char> key)
{
    if (genesis.IsNull() || key.size() != 48 || std::all_of(key.begin(), key.end(), [](auto b) { return b == 0; })) return {};
    return SpendRoot(SHRINCS_PAYMENT_LEAF, SpendLeaf(genesis, ShrincsOwnerKeyCommitment(genesis, key), Role::OWNER));
}

bool CheckShrincsOwnerLeaf(Span<const unsigned char> script, Span<const unsigned char> control,
                                 Span<const unsigned char> key)
{
    if (key.size() != 48 || script.size() != 68 || script[0] != OP_1 ||
        control.size() != 33 || control[0] != (SHRINCS_PAYMENT_LEAF | 1) ||
        !std::equal(Sibling().begin(), Sibling().end(), control.begin() + 1)) return false;
    const uint256 genesis{script.subspan(2,32)};
    const auto expected{SpendLeaf(genesis, ShrincsOwnerKeyCommitment(genesis, key), Role::OWNER)};
    return std::equal(script.begin(), script.end(), expected.begin(), expected.end());
}

uint256 ShrincsPaymentRoot(const uint256& genesis, Span<const unsigned char> key)
{
    if (genesis.IsNull() || key.size() != 48) return {};
    static const HashWriter tag{TaggedHash("Syscoin/P2MR/SHRINCS/PaymentKey/dev")};
    auto writer{tag};
    writer << genesis;
    writer.write(AsBytes(key));
    return SpendRoot(SHRINCS_PAYMENT_LEAF, SpendLeaf(genesis, writer.GetSHA256(), Role::PAYMENT));
}

bool CheckShrincsPaymentLeaf(Span<const unsigned char> script, Span<const unsigned char> control,
                                  Span<const unsigned char> public_key)
{
    if (public_key.size() != 48 || script.size() != 68 || script[0] != OP_3 ||
        control.size() != 33 || control.front() != (SHRINCS_PAYMENT_LEAF | 1) ||
        !std::equal(Sibling().begin(), Sibling().end(), control.begin() + 1)) return false;
    const uint256 genesis{script.subspan(2,32)};
    static const HashWriter tag{TaggedHash("Syscoin/P2MR/SHRINCS/PaymentKey/dev")};
    auto hasher{tag};
    hasher << genesis;
    hasher.write(AsBytes(public_key));
    const auto expected{SpendLeaf(genesis, hasher.GetSHA256(), Role::PAYMENT)};
    return std::equal(script.begin(), script.end(), expected.begin(), expected.end());
}

namespace {
bool IsShrincsSentryOpeningKey(const uint256& genesis, Span<const unsigned char> key)
{
    return !genesis.IsNull() && key.size() == 48 &&
           std::any_of(key.begin(), key.end(), [](unsigned char byte) { return byte != 0; });
}

uint256 ShrincsSentryKeyCommitment(const HashWriter& tag, const uint256& genesis, Span<const unsigned char> key)
{
    auto writer{tag};
    writer << genesis; // Raw serialized uint256, not RPC display order.
    writer.write(AsBytes(key));
    return writer.GetSHA256();
}

ShrincsSentryOpening MakeShrincsSentryOpening(CScript leaf)
{
    const uint256 root{SpendRoot(SHRINCS_PAYMENT_LEAF, leaf)};
    std::vector<unsigned char> control{SHRINCS_PAYMENT_LEAF | 1};
    control.insert(control.end(), Sibling().begin(), Sibling().end());
    return {root, std::move(leaf), std::move(control)};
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
    return ShrincsSentryKeyCommitment(tag, genesis, key);
}

uint256 ShrincsBoundCollateralRoot(const uint256& genesis, const uint256& cold_commitment,
                                  const uint256& bootstrap_owner_root)
{
    const CScript leaf{BoundCollateralLeaf(genesis, cold_commitment, bootstrap_owner_root)};
    return leaf.empty() ? uint256{} : SpendRoot(SHRINCS_PAYMENT_LEAF, leaf);
}

std::optional<ShrincsSentryOpening> MakeShrincsVotingOpening(const uint256& genesis, Span<const unsigned char> public_key)
{
    if (!IsShrincsSentryOpeningKey(genesis, public_key)) return std::nullopt;
    static const HashWriter tag{TaggedHash("Syscoin/SHRINCS/VotingAuthority/v1")};
    const uint256 commitment{ShrincsSentryKeyCommitment(tag, genesis, public_key)};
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
    const uint256 root{ShrincsBoundCollateralRoot(genesis, cold_commitment, bootstrap_owner_root)};
    if (root.IsNull()) return false;
    const auto& selected{outputs[output_index]};
    return selected.nValue == required_amount && selected.scriptPubKey == (CScript{} << OP_2 << ToByteVector(root));
}

bool CheckSpendLeaf(Span<const unsigned char> script, Span<const unsigned char> control,
                    Span<const unsigned char> public_key)
{
    return AuthenticateSpendOpening(script, control, public_key).has_value();
}

bool IsValidNEVMBurnInput(const uint256& genesis, const CTxOut& prevout, const CTxIn& input)
{
    if (prevout.assetInfo.IsNull()) return true;
    const CScript& script{prevout.scriptPubKey};
    const auto& stack{input.scriptWitness.stack};
    if (!IsOutput(script) || !input.scriptSig.empty() || stack.size() != 4 ||
        stack[0].size() != slhdsa::SIGNATURE_SIZE) return false;

    const Span<const unsigned char> leaf{stack[2]};
    const auto opening{AuthenticateSpendOpening(leaf, stack[3], stack[1])};
    // A normal spend authenticates the genesis embedded in its own leaf. Bridge
    // burns additionally require that the payment commitment belongs to this chain.
    if (!opening || opening->role != Role::PAYMENT || opening->genesis != genesis) return false;
    const uint256 root{SpendRoot(SLH_LEAF_VERSION, leaf)};
    return std::equal(root.begin(), root.end(), script.begin() + 2);
}

bool VerifySignature(uint8_t leaf_version, std::span<const uint8_t> public_key,
                     const uint256& digest, std::span<const uint8_t> context,
                     std::span<const uint8_t> signature) noexcept
{
    return IsSupportedSignatureLeaf(leaf_version) &&
           slhdsa::Verify(public_key, {digest.begin(), digest.size()}, context, signature);
}

static bool SpendDigest(uint8_t version, const CScript& leaf, const CMutableTransaction& tx,
                        uint32_t input_index, const PrecomputedTransactionData& txdata, uint256& digest)
{
    if (input_index >= tx.vin.size() || !txdata.m_bip341_taproot_ready ||
        !txdata.m_spent_outputs_ready || txdata.m_spent_outputs.size() != tx.vin.size()) return false;
    const CScript output{CScript{} << OP_2 << ToByteVector(SpendRoot(version, leaf))};
    if (txdata.m_spent_outputs[input_index].scriptPubKey != output) return false;
    ScriptExecutionData execdata;
    execdata.m_tapleaf_hash = ComputeTapleafHash(version, leaf);
    execdata.m_tapleaf_hash_init = true;
    execdata.m_annex_present = false;
    execdata.m_annex_init = true;
    execdata.m_codeseparator_pos = std::numeric_limits<uint32_t>::max();
    execdata.m_codeseparator_pos_init = true;

    if (!SignatureHashSchnorr(digest, execdata, tx, input_index, SIGHASH_DEFAULT, SigVersion::TAPSCRIPT,
                              txdata, MissingDataBehavior::FAIL)) return false;
    return true;
}

bool PrepareShrincsOwnerSpend(const uint256& genesis, Span<const unsigned char> key, const CMutableTransaction& tx,
                             uint32_t input_index, const PrecomputedTransactionData& txdata, CScriptWitness& witness,
                             uint256& digest)
{
    if (key.size() != 48) return false;
    const auto leaf{SpendLeaf(genesis, ShrincsOwnerKeyCommitment(genesis, key), Role::OWNER)};
    if (!SpendDigest(SHRINCS_PAYMENT_LEAF, leaf, tx, input_index, txdata, digest)) return false;
    std::vector<unsigned char> control{SHRINCS_PAYMENT_LEAF | 1};
    control.insert(control.end(), Sibling().begin(), Sibling().end());
    witness.stack = {{}, {key.begin(), key.end()}, {leaf.begin(), leaf.end()}, std::move(control)};
    return true;
}

bool SignSpend(const uint256& genesis, const slhdsa::SecretKey& secret,
               const CMutableTransaction& tx, uint32_t input_index,
               const PrecomputedTransactionData& txdata, CScriptWitness& witness, Role role,
               const uint256& bootstrap_owner_root)
{
    if (input_index >= tx.vin.size() || !txdata.m_bip341_taproot_ready ||
        !txdata.m_spent_outputs_ready || txdata.m_spent_outputs.size() != tx.vin.size()) return false;

    slhdsa::PublicKey key;
    if (!secret.GetPublicKey(key)) return false;
    const uint256 commitment{KeyCommitment(genesis, key, role)};
    if (!bootstrap_owner_root.IsNull() && role != Role::COLLATERAL) return false;
    const CScript leaf{bootstrap_owner_root.IsNull() ? SpendLeaf(genesis, commitment, role)
                                                     : BoundCollateralLeaf(genesis, commitment, bootstrap_owner_root)};
    if (leaf.empty()) return false;
    uint256 digest;
    if (!SpendDigest(SLH_LEAF_VERSION, leaf, tx, input_index, txdata, digest)) return false;
    std::vector<unsigned char> signature(slhdsa::SIGNATURE_SIZE);
    if (!slhdsa::SignDeterministic(secret, {digest.begin(), digest.size()},
                                   {SPEND_CONTEXT, sizeof(SPEND_CONTEXT) - 1}, signature)) return false;
    std::vector<unsigned char> control{SLH_LEAF_VERSION | 1};
    control.insert(control.end(), Sibling().begin(), Sibling().end());
    witness.stack = {std::move(signature), {key.begin(), key.end()}, {leaf.begin(), leaf.end()}, std::move(control)};
    return true;
}

} // namespace p2mr
