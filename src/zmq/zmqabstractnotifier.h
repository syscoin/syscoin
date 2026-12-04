// Copyright (c) 2015-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_ZMQ_ZMQABSTRACTNOTIFIER_H
#define SYSCOIN_ZMQ_ZMQABSTRACTNOTIFIER_H

#include <nevm/response.h>

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>
class CBlockIndex;
class CTransaction;
class CZMQAbstractNotifier;
// SYSCOIN
class CNEVMBlock;
class CNEVMHeader;
class CBlock;
class uint256;
class CNEVMData;
class CDeterministicMNListNEVMAddressDiff;
typedef std::vector<std::vector<uint8_t> > NEVMDataVec;
using CZMQNotifierFactory = std::function<std::unique_ptr<CZMQAbstractNotifier>()>;

class CZMQAbstractNotifier
{
private:
    std::atomic<bool> m_active{true};

public:
    static const int DEFAULT_ZMQ_SNDHWM {1000};

    CZMQAbstractNotifier() : outbound_message_high_water_mark(DEFAULT_ZMQ_SNDHWM) {}
    virtual ~CZMQAbstractNotifier();

    bool IsActive() const { return m_active.load(std::memory_order_relaxed); }
    // Retire on the publication queue, retaining the object for synchronous
    // request traversal and metadata readers until interface destruction.
    void Deactivate() { m_active.store(false, std::memory_order_relaxed); }

    template <typename T>
    static std::unique_ptr<CZMQAbstractNotifier> Create()
    {
        return std::make_unique<T>();
    }

    std::string GetType() const { return type; }
    void SetType(const std::string &t) { type = t; }
    std::string GetAddress() const { return address; }
    std::string GetAddressSub() const { return addresssub; } // SYSCOIN: NEVM request endpoint.
    void SetAddress(const std::string &a) { address = a; }
    void SetAddressSub(const std::string &a) { addresssub = a; } // SYSCOIN: NEVM request endpoint.
    int GetOutboundMessageHighWaterMark() const { return outbound_message_high_water_mark; }
    void SetOutboundMessageHighWaterMark(const int sndhwm) {
        if (sndhwm >= 0) {
            outbound_message_high_water_mark = sndhwm;
        }
    }
    // SYSCOIN
    virtual bool Initialize(void *pcontext, void *pcontextsub) = 0;
    virtual void Shutdown() = 0;

    // Notifies of ConnectTip result, i.e., new active tip only
    virtual bool NotifyBlock(const CBlockIndex *pindex);
    // Notifies of every block connection
    virtual bool NotifyBlockConnect(const CBlockIndex *pindex);
    // Notifies of every block disconnection
    virtual bool NotifyBlockDisconnect(const CBlockIndex *pindex);
    // Notifies of every mempool acceptance
    virtual bool NotifyTransactionAcceptance(const CTransaction &transaction, uint64_t mempool_sequence);
    // Notifies of every mempool removal, except inclusion in blocks
    virtual bool NotifyTransactionRemoval(const CTransaction &transaction, uint64_t mempool_sequence);
    // Notifies of transactions added to mempool or appearing in blocks
    virtual bool NotifyTransaction(const CTransaction &transaction);
    // SYSCOIN
    virtual bool NotifyTransactionMempool(const CTransaction &transaction);
    virtual bool NotifyGovernanceVote(const uint256& vote);
    virtual bool NotifyGovernanceObject(const uint256& object);
    virtual bool NotifyNEVMBlockConnect(const CNEVMHeader &evmBlock, const CBlock& block, std::string &state, const uint256& nBlockHash, NEVMDataVec &NEVMDataVecOut, const uint32_t& nHeight, bool bSkipValidation, const uint256& btcPrevHashForNEVM, const CDeterministicMNListNEVMAddressDiff &diff, std::optional<NEVMBlockReject>* rejection = nullptr);
    virtual bool NotifyNEVMPayloadCheck(const CNEVMHeader& evmBlock, const CBlock& block, const uint256& syscoin_hash, bool& valid, std::string& error, std::optional<NEVMBlockReject>* rejection = nullptr);
    virtual bool NotifyNEVMBlockDisconnect(std::string &state, const uint256& nBlockHash, const CDeterministicMNListNEVMAddressDiff &diff);
    // SYSCOIN: Return count plus the exact paired Syscoin tip hash.
    virtual bool NotifyGetNEVMBlockInfo(uint64_t &nHeight,
                                        uint256& nSYSBlockHash,
                                        std::string &state);
    virtual bool NotifyGetNEVMBlock(CNEVMBlock &evmBlock, std::string &state, std::optional<NEVMBlockReject>* rejection = nullptr);
    virtual bool NotifyNEVMComms(const std::string& commMessage, bool &bResponse, std::optional<NEVMBlockReject>* rejection = nullptr, bool* invalid_reply = nullptr);

protected:
    void* psocket{nullptr};
    // SYSCOIN
    void *psocketsub{nullptr};
    std::string type;
    std::string address;
    std::string addresssub;
    int outbound_message_high_water_mark; // aka SNDHWM
};

#endif // SYSCOIN_ZMQ_ZMQABSTRACTNOTIFIER_H
