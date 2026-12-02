// Copyright (c) 2014-2023 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_GOVERNANCE_GOVERNANCEVOTE_H
#define SYSCOIN_GOVERNANCE_GOVERNANCEVOTE_H

#include <governance/governancecommon.h>
#include <primitives/transaction.h>
#include <uint256.h>

#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>

class CActiveMasternodeManager;
class CBlockIndex;
class CDeterministicMNList;
class CGovernanceManager;
class CGovernanceVote;
class CKey;
class CKeyID;
class PeerManager;

namespace llmq::pq {
enum class GovernanceAuthPurpose : uint8_t;
enum class GovernanceAuthResult : uint8_t;
struct PQRegistrySnapshot;
class PQRegistryReadView;
}

// INTENTION OF MASTERNODES REGARDING ITEM
enum vote_outcome_enum_t {
    VOTE_OUTCOME_NONE      = 0,
    VOTE_OUTCOME_YES       = 1,
    VOTE_OUTCOME_NO        = 2,
    VOTE_OUTCOME_ABSTAIN   = 3
};


// SIGNAL VARIOUS THINGS TO HAPPEN:
enum vote_signal_enum_t {
    VOTE_SIGNAL_NONE       = 0,
    VOTE_SIGNAL_FUNDING    = 1, //   -- fund this object for it's stated amount
    VOTE_SIGNAL_VALID      = 2, //   -- this object checks out in sentinel engine
    VOTE_SIGNAL_DELETE     = 3, //   -- this object should be deleted from memory entirely
    VOTE_SIGNAL_ENDORSED   = 4, //   -- officially endorsed by the network somehow (delegation)
};

static constexpr int MAX_SUPPORTED_VOTE_SIGNAL = VOTE_SIGNAL_ENDORSED;

[[nodiscard]] bool IsPQGovernanceEnabledAtHeight(int32_t height) noexcept;
[[nodiscard]] std::size_t GetGovernanceMNCount(const CDeterministicMNList& list);

/** Resolve from the parent and height; omitted height selects the PQ-era role. */
[[nodiscard]] std::optional<llmq::pq::GovernanceAuthPurpose>
GetGovernanceVoteAuthPurpose(
    int governance_object_type, vote_signal_enum_t signal,
    int32_t validation_height = std::numeric_limits<int32_t>::max()) noexcept;

/** Whether an authorization encoding can match any supported parent type. */
[[nodiscard]] bool IsPotentialOrphanGovernanceVoteAuthorization(
    vote_signal_enum_t signal, std::size_t signature_size,
    int32_t validation_height = std::numeric_limits<int32_t>::max()) noexcept;

/**
* Governance Voting
*
*   Static class for accessing governance data
*/

class CGovernanceVoting
{
public:
    static vote_outcome_enum_t ConvertVoteOutcome(const std::string& strVoteOutcome);
    static vote_signal_enum_t ConvertVoteSignal(const std::string& strVoteSignal);
    static std::string ConvertOutcomeToString(vote_outcome_enum_t nOutcome);
    static std::string ConvertSignalToString(vote_signal_enum_t nSignal);
};

//
// CGovernanceVote - Allow a masternode to vote and broadcast throughout the network
//

class CGovernanceVote
{
    // SYSCOIN: orphan admission performs the same cheap field/MN checks before
    // retaining a vote whose parent type is not known yet.
    friend class CGovernanceManager;
    friend bool operator==(const CGovernanceVote& vote1, const CGovernanceVote& vote2);

    friend bool operator<(const CGovernanceVote& vote1, const CGovernanceVote& vote2);

private:
    bool fValid;     //if the vote is currently valid / counted
    bool fSynced;    //if we've sent this to our peers
    int nVoteSignal; // see VOTE_ACTIONS above
    COutPoint masternodeOutpoint;
    uint256 nParentHash;
    int nVoteOutcome; // see VOTE_OUTCOMES above
    int64_t nTime;
    std::vector<unsigned char> vchSig;

    /** Memory only. */
    const uint256 hash;
    void UpdateHash() const;
    bool IsValidBasic(const CDeterministicMNList& validation_mn_list) const;

public:
    CGovernanceVote();
    CGovernanceVote(const COutPoint& outpointMasternodeIn, const uint256& nParentHashIn, vote_signal_enum_t eVoteSignalIn, vote_outcome_enum_t eVoteOutcomeIn);

    bool IsValid() const { return fValid; }

    bool IsSynced() const { return fSynced; }

    int64_t GetTimestamp() const { return nTime; }

    vote_signal_enum_t GetSignal() const { return vote_signal_enum_t(nVoteSignal); }

    vote_outcome_enum_t GetOutcome() const { return vote_outcome_enum_t(nVoteOutcome); }

    const uint256& GetParentHash() const { return nParentHash; }

    std::size_t GetSignatureSize() const noexcept { return vchSig.size(); }

    /** Signing height of a canonical PQ envelope, for retained-vote recovery. */
    [[nodiscard]] std::optional<int32_t> GetPQSigningHeight() const;

    void SetTime(int64_t nTimeIn)
    {
        nTime = nTimeIn;
        UpdateHash();
    }

    void SetSignature(const std::vector<unsigned char>& vchSigIn) { vchSig = vchSigIn; }

    bool Sign(const CKey& key, const CKeyID& keyID);
    bool CheckSignature(const CKeyID& keyID) const;
    bool SignPQ(const CBlockIndex& signing_block,
                const uint256& pro_tx_hash,
                uint32_t global_key_version,
                llmq::pq::GovernanceAuthPurpose purpose);
    llmq::pq::GovernanceAuthResult CheckPQSignature(
        const CBlockIndex& validation_branch,
        const CDeterministicMNList& validation_mn_list,
        llmq::pq::GovernanceAuthPurpose purpose,
        std::string& error) const;
    llmq::pq::GovernanceAuthResult CheckPQAuthorizationContext(
        const CBlockIndex& validation_branch,
        const CDeterministicMNList& validation_mn_list,
        std::string& error,
        llmq::pq::GovernanceAuthPurpose purpose) const;
    bool CheckPQAuthorizationContext(
        const CBlockIndex& validation_branch,
        const CDeterministicMNList& validation_mn_list,
        const llmq::pq::PQRegistrySnapshot& current_snapshot,
        std::string& error,
        llmq::pq::GovernanceAuthPurpose purpose) const;
    bool CheckPQAuthorizationContext(
        const CBlockIndex& validation_branch,
        const CDeterministicMNList& validation_mn_list,
        const llmq::pq::PQRegistryReadView& current_snapshot,
        std::string& error,
        llmq::pq::GovernanceAuthPurpose purpose) const;
    bool IsValid(const CDeterministicMNList& tip_mn_list) const;
    llmq::pq::GovernanceAuthResult IsValidPQ(
        const CBlockIndex& validation_branch,
        const CDeterministicMNList& validation_mn_list,
        llmq::pq::GovernanceAuthPurpose purpose,
        std::string& error) const;
    llmq::pq::GovernanceAuthResult IsValidPQContext(
        const CBlockIndex& validation_branch,
        const CDeterministicMNList& validation_mn_list,
        std::string& error,
        llmq::pq::GovernanceAuthPurpose purpose) const;
    void Relay(PeerManager& peerman, const CDeterministicMNList& tip_mn_list) const;

    const COutPoint& GetMasternodeOutpoint() const { return masternodeOutpoint; }

    /**
    *   GetHash()
    *
    *   GET UNIQUE HASH WITH DETERMINISTIC VALUE OF THIS SPECIFIC VOTE
    */

    uint256 GetHash() const;
    uint256 GetSignatureHash() const;
    /** Logical vote hashes omit the signature; compare the full wire form. */
    [[nodiscard]] bool HasSameWireEncoding(
        const CGovernanceVote& other) const;

    std::string ToString() const;

    SERIALIZE_METHODS(CGovernanceVote, obj)
    {
        READWRITE(obj.masternodeOutpoint, obj.nParentHash, obj.nVoteOutcome, obj.nVoteSignal, obj.nTime);
        if (!(s.GetType() & SER_GETHASH)) {
            READWRITE(Using<LimitedByteVectorFormatter<
                          MAX_GOVERNANCE_SIGNATURE_SIZE>>(obj.vchSig));
        }
        SER_READ(obj, obj.UpdateHash());
    }
};

#endif // SYSCOIN_GOVERNANCE_GOVERNANCEVOTE_H
