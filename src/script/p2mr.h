// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_SCRIPT_P2MR_H
#define SYSCOIN_SCRIPT_P2MR_H

#include <consensus/amount.h>
#include <crypto/slhdsa/slhdsa.h>
#include <script/script.h>
#include <uint256.h>

#include <limits>
#include <optional>
#include <span>
#include <vector>

namespace Consensus { struct Params; }
struct CMutableTransaction;
class CTxIn;
class CTxOut;
struct PrecomputedTransactionData;

namespace p2mr {

// BIP 360 native witness v2, with a Syscoin-specific SLH-DSA leaf version.
// A cache discriminator for the owner-spend signature context. The wire leaf remains 0xc4.
inline constexpr uint8_t SHRINCS_OWNER_SPEND_SIGNATURE{0x01};
// This is a cache/signature discriminator, not a wire leaf version.
inline constexpr uint8_t SHRINCS_COLD_SPEND_SIGNATURE{0x02};
uint256 ShrincsPaymentRoot(const uint256& genesis, Span<const unsigned char> public_key);
uint256 ShrincsOwnerRoot(const uint256& genesis, Span<const unsigned char> public_key);
bool CheckShrincsOwnerLeaf(Span<const unsigned char> script, Span<const unsigned char> control,
                                 Span<const unsigned char> public_key);
// Keep the audited prototype wire leaf and commitment domain unchanged.
inline constexpr uint8_t SHRINCS_PAYMENT_LEAF{0xc4};
bool CheckShrincsPaymentLeaf(Span<const unsigned char> script, Span<const unsigned char> control,
                             Span<const unsigned char> public_key);

// Candidate 0xc4 Sentry openings. Not admitted by any interpreter or
// registration path until the corresponding consensus rollout is wired.
struct ShrincsSentryOpening {
    uint256 root;
    CScript leaf;
    std::vector<unsigned char> control;
};

uint256 ShrincsColdCollateralKeyCommitment(const uint256& genesis, Span<const unsigned char> public_key);
/** Build the public commitment without disclosing the cold public key. This
 * cannot prove key separation; the opening check enforces it. */
uint256 ShrincsBoundCollateralRoot(const uint256& genesis, const uint256& cold_commitment,
                                  const uint256& bootstrap_owner_root);
std::optional<ShrincsSentryOpening> MakeShrincsVotingOpening(const uint256& genesis, Span<const unsigned char> public_key);
std::optional<ShrincsSentryOpening> MakeShrincsBoundCollateralOpening(const uint256& genesis,
                                                                     const uint256& bootstrap_owner_root,
                                                                     Span<const unsigned char> cold_public_key);

/** Authenticate a depth-one opening against caller-supplied chain and trusted
 * root/registration; these helpers do not verify signatures. */
bool CheckShrincsVotingOpening(const uint256& genesis, const uint256& voting_root,
                               Span<const unsigned char> script, Span<const unsigned char> control,
                               Span<const unsigned char> public_key);
bool CheckShrincsBoundCollateralOpening(const uint256& genesis, const CScript& collateral_output,
                                        const uint256& bootstrap_owner_root,
                                        Span<const unsigned char> script, Span<const unsigned char> control,
                                        Span<const unsigned char> cold_public_key);

/** Candidate funded-collateral output; still unavailable from any RPC or
 * provider admission path. The chain and collateral amount are selected by
 * the trusted caller, not read from the witness or a provider request. */
struct ShrincsFundedCollateral {
    uint256 cold_commitment;
    uint256 bootstrap_owner_root;
    CScript output;
};

/** Local-only builder with actual public openings so it can reject key reuse.
 * Never put the cold opening in the funded provider transaction. Commitments
 * under different role tags alone cannot prove that their keys are distinct. */
std::optional<ShrincsFundedCollateral> PrepareShrincsFundedCollateral(
    const uint256& genesis, Span<const unsigned char> cold_key, Span<const unsigned char> bootstrap_owner_key,
    Span<const unsigned char> enrolled_owner_key, Span<const unsigned char> voting_key);

/** Check exactly the designated output, without searching for an equal-value
 * change payment. This authenticates the output, not provider authorization
 * or key separation; registration must establish the trusted bootstrap root. */
bool CheckShrincsFundedCollateralOutput(const uint256& genesis, CAmount required_amount,
                                       const std::vector<CTxOut>& outputs, uint32_t output_index,
                                       const uint256& cold_commitment, const uint256& bootstrap_owner_root);

inline constexpr uint8_t SLH_LEAF_VERSION{0xc2};
[[nodiscard]] constexpr bool IsSupportedSignatureLeaf(uint8_t leaf_version) noexcept
{
    return leaf_version == SLH_LEAF_VERSION;
}
inline constexpr size_t CONTROL_BASE_SIZE{1};
// 41 non-witness bytes plus count, CompactSizes and the four witness items.
inline constexpr int64_t COLLATERAL_INPUT_WEIGHT{41 * 4 + 1 + 3 + slhdsa::SIGNATURE_SIZE +
                                                  1 + slhdsa::PUBLIC_KEY_SIZE + 1 + 67 + 1 + 33};
inline constexpr int64_t AUTHORITY_INPUT_WEIGHT{COLLATERAL_INPUT_WEIGHT + 1};
inline constexpr size_t BOUND_COLLATERAL_LEAF_SIZE{101};
inline constexpr int64_t BOUND_COLLATERAL_INPUT_WEIGHT{COLLATERAL_INPUT_WEIGHT + BOUND_COLLATERAL_LEAF_SIZE - 67};
enum class Role { COLLATERAL, OWNER, VOTING, PAYMENT };

inline constexpr unsigned char SPEND_CONTEXT[]{"SYS_P2MR_SLH128S_SPEND_V1"};

inline bool IsActive(int activation_height, int height)
{
    return activation_height != std::numeric_limits<int>::max() && height >= activation_height;
}


/** First eligible block derived from P and existing prerequisites; INT_MAX means disabled. */
int ShrincsPreparationStart(const Consensus::Params& params);
/** Exact block-height rules. Never select a payment profile from user input. */
unsigned PaymentVerificationFlagsAtHeight(const Consensus::Params& params, int block_height);
/** Policy, wallet and RPC verification for the candidate block after the tip. */
unsigned ExtraPaymentVerificationFlags(const Consensus::Params& params, int tip_height);
bool IsOutput(const CScript& script);
uint256 KeyCommitment(const uint256& genesis, const slhdsa::PublicKey& key, Role role = Role::COLLATERAL);
uint256 AuthorityRoot(const uint256& genesis, const uint256& key_commitment, Role role, uint8_t leaf_version = SLH_LEAF_VERSION);
slhdsa::PublicKey OpenAuthority(const uint256& genesis, const slhdsa::PublicKey& key, Role role, uint8_t leaf_version);
CScript AuthorityScript(const uint256& genesis, const uint256& key_commitment, Role role);
bool MatchesRoot(const CScript& output, const slhdsa::PublicKey& root);
bool MatchesAuthority(const CScript& output, const slhdsa::PublicKey& owner_root,
                      const slhdsa::PublicKey& voting_root);
uint256 CollateralRoot(const uint256& genesis, const uint256& key_commitment);
CScript CollateralScript(const uint256& genesis, const uint256& key_commitment);
uint256 BoundCollateralRoot(const uint256& genesis, const uint256& cold_commitment,
                            const uint256& bootstrap_owner_root);
CScript BoundCollateralScript(const uint256& genesis, const uint256& cold_commitment,
                              const uint256& bootstrap_owner_root);

/** Check the unique depth-one SLH policy opening. The interpreter separately
 *  verifies that the Merkle root matches the prevout and checks the signature. */
bool CheckSpendLeaf(Span<const unsigned char> script, Span<const unsigned char> control,
                    Span<const unsigned char> public_key);

/** For a v141 burn at activation, require the canonical payment opening for each
 *  asset-bearing prevout. Every input also undergoes ordinary script validation. */
bool IsValidNEVMBurnInput(const uint256& genesis, const CTxOut& prevout, const CTxIn& input);

/** Verify a signature after the caller has authenticated the leaf and key against the root.
 *  Both spend witnesses and sentry message openings supply the leaf version. */
[[nodiscard]] bool VerifySignature(uint8_t leaf_version, std::span<const uint8_t> public_key,
                                   const uint256& digest, std::span<const uint8_t> context,
                                   std::span<const uint8_t> signature) noexcept;

/** Sign SIGHASH_DEFAULT using all input prevouts in txdata.Init(..., true). */
bool PrepareShrincsOwnerSpend(const uint256& genesis, Span<const unsigned char> key, const CMutableTransaction& tx,
                             uint32_t input_index, const PrecomputedTransactionData& txdata, CScriptWitness& witness,
                             uint256& digest);
bool SignSpend(const uint256& genesis, const slhdsa::SecretKey& secret,
               const CMutableTransaction& tx, uint32_t input_index,
               const PrecomputedTransactionData& txdata, CScriptWitness& witness, Role role = Role::COLLATERAL,
               const uint256& bootstrap_owner_root = {});

} // namespace p2mr

#endif // SYSCOIN_SCRIPT_P2MR_H
