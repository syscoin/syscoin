// Copyright (c) 2015-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_ZMQ_ZMQNOTIFICATIONINTERFACE_H
#define SYSCOIN_ZMQ_ZMQNOTIFICATIONINTERFACE_H

#include <primitives/transaction.h>
#include <validationinterface.h>

#include <cstdint>
#include <functional>
#include <list>
#include <memory>

class CBlock;
class CBlockIndex;
class CZMQAbstractNotifier;
// SYSCOIN
class CNEVMBlock;
class CNEVMHeader;
class CBlock;
class uint256;
class ChainstateManager;
class CDeterministicMNListNEVMAddressDiff;
class CZMQNotificationInterface final : public CValidationInterface
{
public:
    ~CZMQNotificationInterface(); // SYSCOIN: Final notifier owned by its concrete type.

    std::list<const CZMQAbstractNotifier*> GetActiveNotifiers() const;
    bool ResetNEVMConnection();

    static std::unique_ptr<CZMQNotificationInterface> Create(
        std::function<bool(CBlock&, const CBlockIndex&)> get_block_by_index);

protected:
    bool Initialize();
    void Shutdown();

    // CValidationInterface
    void TransactionAddedToMempool(const CTransactionRef& tx, uint64_t mempool_sequence) override;
    void TransactionRemovedFromMempool(const CTransactionRef& tx, MemPoolRemovalReason reason, uint64_t mempool_sequence) override;
    void BlockConnected(ChainstateRole role, const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindexConnected) override;
    void BlockDisconnected(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindexDisconnected) override;
    void UpdatedBlockTip(const CBlockIndex *pindexNew, const CBlockIndex *pindexFork, ChainstateManager& chainman, bool fInitialDownload) override;
    // SYSCOIN
    void NotifyGovernanceVoteAsync(const uint256& vote) override;
    void NotifyGovernanceObjectAsync(const uint256& object) override;
    void NotifyNEVMBlockConnect(const CNEVMHeader &evmBlock, const CBlock& block, std::string &state, const uint256& nBlockHash, NEVMDataVec &NEVMDataVecOut, const uint32_t& nHeight, bool bSkipValidation, const uint256& btcPrevHashForNEVM, const CDeterministicMNListNEVMAddressDiff &diff, std::optional<NEVMBlockReject>* rejection = nullptr) override;
    void NotifyNEVMPayloadCheck(const CNEVMHeader& evmBlock, const CBlock& block, const uint256& syscoin_hash, bool& valid, std::string& error, std::optional<NEVMBlockReject>* rejection = nullptr) override;
    void NotifyNEVMBlockDisconnect(std::string &state, const uint256& nBlockHash, const CDeterministicMNListNEVMAddressDiff &diff) override;
    // SYSCOIN: Count and paired hash are one branch-authentication response.
    void NotifyGetNEVMBlockInfo(uint64_t &nHeight,
                                uint256& nSYSBlockHash,
                                std::string& state) override;
    void NotifyGetNEVMBlock(CNEVMBlock &evmBlock, std::string &state, uint64_t parent_number, const uint256& parent_hash, std::optional<NEVMBlockReject>* rejection = nullptr) override;
    void NotifyNEVMComms(const std::string& commMessage, bool &bResponse, std::optional<NEVMBlockReject>* rejection = nullptr, bool* invalid_reply = nullptr) override;
private:
    friend class CZMQNotificationInterfaceTestAccess;
    CZMQNotificationInterface();

    void* pcontext{nullptr};
       // SYSCOIN
    void *pcontextsub{nullptr};
    // Ownership is immutable after Initialize. Only the validation queue
    // publishes/retires PUB notifiers; NEVM requests stay synchronous.
    std::list<std::unique_ptr<CZMQAbstractNotifier>> notifiers;
};
// SYSCOIN
extern std::string fNEVMSub;
extern std::unique_ptr<CZMQNotificationInterface> g_zmq_notification_interface;

#endif // SYSCOIN_ZMQ_ZMQNOTIFICATIONINTERFACE_H
