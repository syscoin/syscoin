// Copyright (c) 2015-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <zmq/zmqpublishnotifier.h>

#include <chain.h>
#include <chainparams.h>
#include <crypto/common.h>
#include <kernel/cs_main.h>
#include <logging.h>
#include <netaddress.h>
#include <netbase.h>
#include <node/blockstorage.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <rpc/server.h>
#include <serialize.h>
#include <streams.h>
#include <sync.h>
#include <uint256.h>
#include <validation.h>
#include <version.h>
#include <zmq/zmqutil.h>

#include <zmq.h>

#include <cassert>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <optional>
#include <string>
#include <tuple> // SYSCOIN
#include <utility>
#include <vector>
#include <algorithm>
#include <deque>
#include <llmq/quorums_chainlocks.h>
#include <evo/specialtx.h>
#include <evo/deterministicmns.h>
namespace Consensus {
struct Params;
}
// SYSCOIN
extern int RPCSerializationFlags();
static std::multimap<std::string, CZMQAbstractPublishNotifier*> mapPublishNotifiers;
static bool bFirstTime = true;
static const char *MSG_HASHBLOCK = "hashblock";
static const char *MSG_HASHTX    = "hashtx";
static const char *MSG_RAWBLOCK  = "rawblock";
static const char *MSG_RAWTX     = "rawtx";
// SYSCOIN
static const char *MSG_NEVMBLOCKCONNECT  = "nevmconnectpair";
static const char *MSG_NEVMPAYLOADCHECK  = "nevmvalidate";
static const char *MSG_NEVMCOMMS  = "nevmcomms";
static const char *MSG_NEVMBLOCKDISCONNECT  = "nevmdisconnect";
static const char *MSG_NEVMBLOCK  = "nevmblock";
static const char *MSG_NEVMBLOCKINFO  = "nevmblockinfo";
static const char *MSG_RAWMEMPOOLTX  = "rawmempooltx";
static const char *MSG_HASHGVOTE     = "hashgovernancevote";
static const char *MSG_HASHGOBJ      = "hashgovernanceobject";
static const char *MSG_SEQUENCE  = "sequence";
// SYSCOIN BEGIN: NEVM request timeouts and socket serialization.
static constexpr int NEVM_STATUS_TIMEOUT_MS{2000};
static constexpr int NEVM_COMMS_TIMEOUT_MS{150000};
static constexpr int NEVM_DISCONNECT_TIMEOUT_MS{30000};
static constexpr int NEVM_PAYLOAD_CHECK_TIMEOUT_MS{5000};
RecursiveMutex cs_nevm;
// SYSCOIN END: NEVM request timeouts and socket serialization.

// Internal function to send multipart message
static int zmq_send_multipart(void *sock, const void* data, size_t size, ...)
{
    va_list args;
    va_start(args, size);

    while (1)
    {
        zmq_msg_t msg;

        int rc = zmq_msg_init_size(&msg, size);
        if (rc != 0)
        {
            zmqError("Unable to initialize ZMQ msg");
            va_end(args);
            return -1;
        }

        void *buf = zmq_msg_data(&msg);
        memcpy(buf, data, size);

        data = va_arg(args, const void*);

        rc = zmq_msg_send(&msg, sock, data ? ZMQ_SNDMORE : 0);
        if (rc == -1)
        {
            zmqError("Unable to send ZMQ msg");
            zmq_msg_close(&msg);
            va_end(args);
            return -1;
        }

        zmq_msg_close(&msg);

        if (!data)
            break;

        size = va_arg(args, size_t);
    }
    va_end(args);
    return 0;
}

// SYSCOIN BEGIN: Configure NEVM receive timeouts.
static bool SetNEVMReceiveTimeout(void* socket, int timeout_ms)
{
    if (!socket) {
        return false;
    }
    const int rc = zmq_setsockopt(socket, ZMQ_RCVTIMEO, &timeout_ms, sizeof(timeout_ms));
    if (rc != 0) {
        zmqError("Failed to set ZMQ_RCVTIMEO");
        return false;
    }
    return true;
}
// SYSCOIN END: Configure NEVM receive timeouts.
static bool IsZMQAddressIPV6(const std::string &zmq_address)
{
    const std::string tcp_prefix = "tcp://";
    const size_t tcp_index = zmq_address.rfind(tcp_prefix);
    const size_t colon_index = zmq_address.rfind(':');
    if (tcp_index == 0 && colon_index != std::string::npos) {
        const std::string ip = zmq_address.substr(tcp_prefix.length(), colon_index - tcp_prefix.length());
        const std::optional<CNetAddr> addr{LookupHost(ip, false)};
        if (addr.has_value() && addr.value().IsIPv6()) return true;
    }
    return false;
}
// SYSCOIN BEGIN: Receive multipart NEVM request responses.
// Internal function to receive multipart message
static int zmq_receive_multipart(void *socket, std::vector<std::string>& parts)
{
    int64_t more;
    size_t more_size = sizeof (more);
    do {
    /* Create an empty ØMQ message to hold the message part */
    zmq_msg_t part;
    int rc = zmq_msg_init (&part);
    assert (rc == 0);
    /* Block until a message is available to be received from socket */
    rc = zmq_msg_recv (&part, socket, 0);
    // timed out
    if (rc == -1) {
        zmq_msg_close (&part);
        return -1;
    }
    int size = zmq_msg_size (&part);
    char* buf = static_cast<char*>(zmq_msg_data(&part));
    parts.emplace_back(std::string(buf, size));
    /* Determine if more message parts are to follow */
    rc = zmq_getsockopt (socket, ZMQ_RCVMORE, &more, &more_size);
    assert (rc == 0);
    zmq_msg_close (&part); } while (more);
    return 0;
}
// SYSCOIN END: Receive multipart NEVM request responses.

static void* CreateNEVMRequestSocket(void* context, const std::string& address)
{
    if (!context) return nullptr;
    void* socket = zmq_socket(context, ZMQ_REQ);
    if (!socket) {
        zmqError("Failed to create NEVM request socket");
        return nullptr;
    }
    const auto set_option = [socket](int option, int value, const char* error) {
        if (zmq_setsockopt(socket, option, &value, sizeof(value)) == 0) return true;
        zmqError(error);
        return false;
    };
#ifdef ZMQ_REQ_RELAXED
    if (!set_option(ZMQ_REQ_RELAXED, 1, "Failed to set ZMQ_REQ_RELAXED")) {
        zmq_close(socket);
        return nullptr;
    }
#endif
#ifdef ZMQ_REQ_CORRELATE
    if (!set_option(ZMQ_REQ_CORRELATE, 1, "Failed to set ZMQ_REQ_CORRELATE")) {
        zmq_close(socket);
        return nullptr;
    }
#endif
    if (!set_option(ZMQ_SNDTIMEO, 60000, "Failed to set ZMQ_SNDTIMEO")) {
        zmq_close(socket);
        return nullptr;
    }
    if (zmq_connect(socket, address.c_str()) != 0) {
        zmqError("Failed to connect NEVM request socket");
        zmq_close(socket);
        return nullptr;
    }
    LogPrint(BCLog::ZMQ, "REQ subscribed on address %s\n", address);
    return socket;
}

bool CZMQAbstractPublishNotifier::ResetNEVMConnection(
    void* context, const std::vector<CZMQAbstractPublishNotifier*>& notifiers)
{
    LOCK(cs_nevm);
    if (notifiers.empty()) return false;
    const auto* first = notifiers.front();
    void* old_socket = first->psocketsub;
    for (const auto* notifier : notifiers) {
        if (notifier->addresssub != first->addresssub || notifier->psocketsub != old_socket) return false;
    }
    // Discard queued commands, including an unanswered shutdown request, before
    // the new engine connects. Keep the notifier registry and PUB state intact.
    if (old_socket) {
        const int linger{0};
        zmq_setsockopt(old_socket, ZMQ_LINGER, &linger, sizeof(linger));
        zmq_close(old_socket);
    }
    for (auto* notifier : notifiers) notifier->psocketsub = nullptr;
    bFirstTime = true;
    void* socket = CreateNEVMRequestSocket(context, first->addresssub);
    if (!socket) return false;
    for (auto* notifier : notifiers) notifier->psocketsub = socket;
    return true;
}

// SYSCOIN: Extend Bitcoin notifier initialization with an NEVM request context.
bool CZMQAbstractPublishNotifier::Initialize(void *pcontext, void *pcontextsub)
{
    // SYSCOIN: Neither the publisher nor NEVM request socket may be initialized.
    assert(!psocket && !psocketsub);

    // check if address is being used by other publish notifier
    std::multimap<std::string, CZMQAbstractPublishNotifier*>::iterator i = mapPublishNotifiers.find(address);
    if (i==mapPublishNotifiers.end())
    {
        // SYSCOIN BEGIN: Select NEVM request setup or the retained Bitcoin publisher setup.
        if(!addresssub.empty()) {
            psocketsub = CreateNEVMRequestSocket(pcontextsub, addresssub);
            if (!psocketsub) return false;
            {
                LOCK(cs_nevm);
                bFirstTime = true;
            }
        } else {
        // SYSCOIN END: Select NEVM request setup or the retained Bitcoin publisher setup.
            psocket = zmq_socket(pcontext, ZMQ_PUB);
            if (!psocket)
            {
                zmqError("Failed to create socket");
                return false;
            }

            LogPrint(BCLog::ZMQ, "Outbound message high water mark for %s at %s is %d\n", type, address, outbound_message_high_water_mark);

            int rc = zmq_setsockopt(psocket, ZMQ_SNDHWM, &outbound_message_high_water_mark, sizeof(outbound_message_high_water_mark));
            if (rc != 0)
            {
                zmqError("Failed to set outbound message high water mark");
                zmq_close(psocket);
                return false;
            }

            const int so_keepalive_option {1};
            rc = zmq_setsockopt(psocket, ZMQ_TCP_KEEPALIVE, &so_keepalive_option, sizeof(so_keepalive_option));
            if (rc != 0) {
                zmqError("Failed to set SO_KEEPALIVE");
                zmq_close(psocket);
                return false;
            }
            // On some systems (e.g. OpenBSD) the ZMQ_IPV6 must not be enabled, if the address to bind isn't IPv6
            const int enable_ipv6 { IsZMQAddressIPV6(address) ? 1 : 0};
            rc = zmq_setsockopt(psocket, ZMQ_IPV6, &enable_ipv6, sizeof(enable_ipv6));
            if (rc != 0) {
                zmqError("Failed to set ZMQ_IPV6");
                zmq_close(psocket);
                return false;
            }
            rc = zmq_bind(psocket, address.c_str());
            if (rc != 0)
            {
                // SYSCOIN: Distinguish publisher failures from NEVM request-socket failures.
                zmqError("Failed to bind address for publisher");
                zmq_close(psocket);
                return false;
            }
        // SYSCOIN: Close the socket-selection wrapper around Bitcoin publisher setup.
        }
        // register this notifier for the address, so it can be reused for other publish notifier
        mapPublishNotifiers.insert(std::make_pair(address, this));
        return true;
    }
    else
    {
        if (addresssub != i->second->addresssub) {
            LogPrintf("Cannot share ZMQ address %s between PUB and NEVM request sockets\n", address);
            return false;
        }
        // SYSCOIN: Include the NEVM request endpoint when reusing a notifier socket.
        LogPrint(BCLog::ZMQ, "Reusing socket for address %s, subscriber %s\n", address, addresssub);
        LogPrint(BCLog::ZMQ, "Outbound message high water mark for %s at %s is %d\n", type, address, outbound_message_high_water_mark);

        psocket = i->second->psocket;
        // SYSCOIN: Share the NEVM request socket with other notifiers at this address.
        psocketsub = i->second->psocketsub;
        mapPublishNotifiers.insert(std::make_pair(address, this));

        return true;
    }
}

void CZMQAbstractPublishNotifier::Shutdown()
{
    // A failed NEVM reset leaves null sockets but still owns registry entries.
    int count = mapPublishNotifiers.count(address);

    // remove this notifier from the list of publishers using this address
    typedef std::multimap<std::string, CZMQAbstractPublishNotifier*>::iterator iterator;
    std::pair<iterator, iterator> iterpair = mapPublishNotifiers.equal_range(address);

    for (iterator it = iterpair.first; it != iterpair.second; ++it)
    {
        if (it->second==this)
        {
            mapPublishNotifiers.erase(it);
            break;
        }
    }

    if (count == 1)
    {
        LogPrint(BCLog::ZMQ, "Close socket at address %s\n", address);
        // SYSCOIN BEGIN: Guard retained Bitcoin publisher cleanup when using NEVM-only sockets.
        if(psocket) {
            int linger = 0;
            zmq_setsockopt(psocket, ZMQ_LINGER, &linger, sizeof(linger));
            zmq_close(psocket);
        }
        // SYSCOIN END: Guard retained Bitcoin publisher cleanup when using NEVM-only sockets.
        // SYSCOIN BEGIN: Close the NEVM request socket on its final reference.
        if(psocketsub) {
            int linger = 0;
            zmq_setsockopt(psocketsub, ZMQ_LINGER, &linger, sizeof(linger));
            zmq_close(psocketsub);
        }
        // SYSCOIN END: Close the NEVM request socket on its final reference.
    }
    psocket = nullptr;
    // SYSCOIN: Clear the released NEVM request-socket handle.
    psocketsub = nullptr;
}

bool CZMQAbstractPublishNotifier::SendZmqMessage(const char *command, const void* data, size_t size)
{
    assert(psocket);

    /* send three parts, command & data & a LE 4byte sequence number */
    unsigned char msgseq[sizeof(uint32_t)];
    WriteLE32(msgseq, nSequence);
    int rc = zmq_send_multipart(psocket, command, strlen(command), data, size, msgseq, (size_t)sizeof(uint32_t), nullptr);
    if (rc == -1)
        return false;

    /* increment memory only sequence number after sending */
    nSequence++;

    return true;
}
// SYSCOIN BEGIN: Send NEVM requests without Bitcoin publication sequence numbers.
bool CZMQAbstractPublishNotifier::SendZmqMessageNEVM(const char *command, const void* data, size_t size)
{
    assert(psocketsub);

    int rc = zmq_send_multipart(psocketsub, command, strlen(command), data, size, nullptr);
    if (rc == -1) {
        zmqError(strprintf("Failed to send NEVM ZMQ message %s", command));
        return false;
    }

    return true;
}
// SYSCOIN END: Send NEVM requests without Bitcoin publication sequence numbers.

// SYSCOIN
bool CZMQAbstractPublishNotifier::ReceiveZmqMessage(std::vector<std::string>& parts)
{
    if(!psocketsub) {
        return false;
    }
    int rc = zmq_receive_multipart(psocketsub, parts);
    if (rc == -1)
        return false;
    return true;
}
bool CZMQPublishNEVMCommsNotifier::NotifyNEVMComms(const std::string &commMessage, bool &bResponse, std::optional<NEVMBlockReject>* rejection, bool* invalid_reply) {
    return NotifyNEVMCommsCommon(commMessage, bResponse, rejection, invalid_reply);

}
bool CZMQAbstractPublishNotifier::NotifyNEVMCommsCommon(const std::string &commMessage, bool &bResponse, std::optional<NEVMBlockReject>* rejection, bool* invalid_reply)
{
    LOCK(cs_nevm);
    if (rejection) rejection->reset();
    bResponse = false;
    if (invalid_reply) *invalid_reply = false;
    // SYSCOIN: Finality delivery is a retryable status-sized exchange.
    const bool finality_command{commMessage.rfind("finality-v1:", 0) == 0};
    // SYSCOIN: The final IBD batch uses the normal drain timeout.
    const bool start_network_command{commMessage.rfind("startnetwork-v1:", 0) == 0};
    // SYSCOIN: Require the responding instance to echo the datadir challenge exactly.
    const bool managed_command{commMessage.rfind("managed-status-v1:", 0) == 0 || commMessage.rfind("managed-stop-v1:", 0) == 0};
    const int timeout = (managed_command || commMessage == "status" || commMessage == "connect-pair-v1" || commMessage == "payload-v1" || finality_command)
        ? NEVM_STATUS_TIMEOUT_MS : NEVM_COMMS_TIMEOUT_MS;
    if(!SetNEVMReceiveTimeout(psocketsub, timeout)) {
        return false;
    }
    std::vector<std::string> parts;
    LogPrint(BCLog::ZMQ, "zmq: Publish nevm communication %s, subscriber %s\n", commMessage, this->addresssub);
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << commMessage;
    if(!SendZmqMessageNEVM(MSG_NEVMCOMMS, &(*ss.begin()), ss.size())) {
        LogPrint(BCLog::SYS, "NotifyNEVMComms: nevm-connect-not-sent: %s\n", commMessage);
        return false;
    }
    if(commMessage != "disconnect") {
        if(ReceiveZmqMessage(parts)) {
            if(parts.size() != 2) {
                if (invalid_reply) *invalid_reply = true;
                LogPrint(BCLog::SYS, "NotifyNEVMComms: nevm-response-invalid-parts\n");
                return false;  
            }
            if(parts[0] != MSG_NEVMCOMMS) {
                if (invalid_reply) *invalid_reply = true;
                LogPrint(BCLog::SYS, "NotifyNEVMComms: nevm-response-wrong-command\n");
                return false;
            }
            // Older Geth versions acknowledge unknown commands. Require an
            // explicit response for each capability before relying on it.
            const std::string expected_response{
                commMessage == "flush" ? "flushed" :
                commMessage == "connect-pair-v1" ? "connect-pair-v1" :
                commMessage == "payload-v1" ? "payload-v1" :
                // SYSCOIN: Recovery and finality must acknowledge the exact
                // expected pair; an older engine's generic ack is insufficient.
                (commMessage.rfind("durable-pair-v1:", 0) == 0 || finality_command || start_network_command || managed_command) ? commMessage : "ack"};
            if(parts[1] != expected_response) {
                if (invalid_reply) *invalid_reply = true;
                // SYSCOIN: Both drains may return a verdict for a buffered block.
                if ((commMessage == "flush" || start_network_command) && rejection) {
                    *rejection = ParseNEVMBlockReject(parts[1]);
                }
                LogPrint(BCLog::SYS, "NotifyNEVMComms: nevm-comms-response-invalid-data\n");
                return false;
            }
            bResponse = true;
        } else {
            if (invalid_reply) *invalid_reply = !parts.empty();
            LogPrint(BCLog::SYS, "NotifyNEVMComms: nevm-response-not-found: %s\n", commMessage);
            return false;
        }
    } else {
        bResponse = true;
    }
    return true;
}
bool CZMQPublishNEVMBlockConnectNotifier::NotifyNEVMBlockConnect(const CNEVMHeader &evmBlock, const CBlock& block, std::string &state, const uint256& nSYSBlockHash, NEVMDataVec &NEVMDataVecOut, const uint32_t& nHeight, bool bSkipValidation, const uint256& btcPrevHashForNEVM, const CDeterministicMNListNEVMAddressDiff &diff, std::optional<NEVMBlockReject>* rejection)
{
    LOCK(cs_nevm);
    if (rejection) rejection->reset();
    state = "";
    // Negotiate on every connect: the engine may have restarted or been
    // replaced since any previous request. A generic ack is insufficient.
    bool paired_connect{false};
    if (!NotifyNEVMCommsCommon("connect-pair-v1", paired_connect) ||
        !paired_connect) {
        // Preserve managed restart when the engine is unavailable. A live
        // legacy engine instead needs an upgrade, not a restart loop.
        bool connected{false};
        NotifyNEVMCommsCommon("status", connected);
        state = connected ? "nevm-connect-protocol-unsupported"
                          : "nevm-connect-not-sent";
        return false;
    }
    if(bFirstTime) {
        bool bResponse = false;
        NotifyNEVMCommsCommon("status", bResponse);
        if(!bResponse) {
            state = "nevm-not-connected";
            return false;
        }
        bFirstTime = false;
    }
    if(!SetNEVMReceiveTimeout(psocketsub, NEVM_COMMS_TIMEOUT_MS)) {
        state = "ZMQ_RCVTIMEO";
        return false;
    }
    std::vector<std::string> parts;
    uint256 hash = evmBlock.nBlockHash;
    LogPrint(BCLog::ZMQ, "zmq: Publish nevm block connect %s to %s, subscriber %s\n", hash.GetHex(), this->address, this->addresssub);
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);

    // SYSCOIN: Bind delivery to the Core predecessor before Geth can queue or
    // apply it. Execution block one extends Geth genesis, whose Syscoin hash is zero.
    const int64_t start{Params().GetConsensus().nNEVMStartBlock};
    if (start < 0 || static_cast<int64_t>(nHeight) < start) {
        state = "nevm-connect-height-out-of-range";
        return false;
    }
    const uint64_t number{static_cast<uint64_t>(int64_t{nHeight} - start + 1)};
    // SYSCOIN: Reserve up front so appending the metadata never copies the entire NEVM payload again.
    const uint256 previous{number == 1 ? uint256{} : block.hashPrevBlock};
    const auto pair = std::tie(number, previous, evmBlock, block.vchNEVMBlockData, nSYSBlockHash,
                               NEVMDataVecOut, diff, btcPrevHashForNEVM);
    ss.reserve(GetSerializeSize(pair, ss.GetVersion(), ss.GetType()));
    ss << pair;
    if(!SendZmqMessageNEVM(MSG_NEVMBLOCKCONNECT, &(*ss.begin()), ss.size())) {
        state = "nevm-connect-not-sent";
        return false;
    }
    if(ReceiveZmqMessage(parts)) {
        if(parts.size() != 2) {
            state = "nevm-response-invalid-parts";
            return false;
        }
        if(parts[0] != MSG_NEVMBLOCKCONNECT) {
            state = "nevm-response-wrong-command";
            return false;
        }
        if(parts[1] != "connected") {
            LogPrint(BCLog::SYS, "NotifyNEVMBlockConnect: %s\n", parts[1]);
            // Preserve an earlier pair's rejection for chain validation while
            // retaining the current candidate's operational-error state.
            const auto parsed = ParseNEVMBlockReject(parts[1]);
            if (rejection) *rejection = parsed;
            state = parsed && parsed->nevm_hash == evmBlock.nBlockHash &&
                    parsed->syscoin_hash == nSYSBlockHash
                ? (parsed->IsPayload() ? "nevm-connect-payload-invalid" : "nevm-connect-consensus-invalid")
                : "nevm-connect-response-invalid-data";
            return false;
        }
    } else if (!bSkipValidation) {
        state = "nevm-response-not-found";
        return false;
    }

    return true;
}
bool CZMQPublishNEVMBlockConnectNotifier::NotifyNEVMPayloadCheck(const CNEVMHeader& evmBlock, const CBlock& block, const uint256& syscoin_hash, bool& valid, std::string& error, std::optional<NEVMBlockReject>* rejection)
{
    LOCK(cs_nevm);
    valid = false;
    error = "nevm-payload-check-unavailable";
    if (rejection) rejection->reset();
    if (!psocketsub) return false;

    int send_timeout{0}, receive_timeout{0};
    size_t option_size{sizeof(int)};
    if (zmq_getsockopt(psocketsub, ZMQ_SNDTIMEO, &send_timeout, &option_size) != 0 ||
        zmq_getsockopt(psocketsub, ZMQ_RCVTIMEO, &receive_timeout, &option_size) != 0) {
        error = "nevm-payload-check-timeout-unavailable";
        return false;
    }
    struct RestoreTimeouts {
        void* socket;
        int send_timeout;
        int receive_timeout;
        ~RestoreTimeouts()
        {
            zmq_setsockopt(socket, ZMQ_SNDTIMEO, &send_timeout, sizeof(send_timeout));
            zmq_setsockopt(socket, ZMQ_RCVTIMEO, &receive_timeout, sizeof(receive_timeout));
        }
    } restore{psocketsub, send_timeout, receive_timeout};
    if (zmq_setsockopt(psocketsub, ZMQ_SNDTIMEO, &NEVM_PAYLOAD_CHECK_TIMEOUT_MS,
                       sizeof(NEVM_PAYLOAD_CHECK_TIMEOUT_MS)) != 0) {
        error = "nevm-payload-check-send-timeout-failed";
        return false;
    }
    bool supported{false};
    if (!NotifyNEVMCommsCommon("payload-v1", supported) || !supported) {
        error = "nevm-payload-check-protocol-unavailable";
        return false;
    }
    if (!SetNEVMReceiveTimeout(psocketsub, NEVM_PAYLOAD_CHECK_TIMEOUT_MS)) {
        error = "nevm-payload-check-receive-timeout-failed";
        return false;
    }
    try {
        CDataStream ss{SER_NETWORK, PROTOCOL_VERSION};
        // Preserve the complete connect envelope. The pure validator does not
        // consume version hashes, the MN diff or the authenticated BTC cursor.
        ss << evmBlock << block.vchNEVMBlockData << syscoin_hash
           << NEVMDataVec{} << CDeterministicMNListNEVMAddressDiff{} << uint256{};
        if (!SendZmqMessageNEVM(MSG_NEVMPAYLOADCHECK, ss.data(), ss.size())) {
            error = "nevm-payload-check-not-sent";
            return false;
        }
        std::vector<std::string> parts;
        if (!ReceiveZmqMessage(parts)) {
            error = "nevm-payload-check-response-not-found";
            return false;
        }
        if (parts.size() != 2 || parts[0] != MSG_NEVMPAYLOADCHECK) {
            error = "nevm-payload-check-response-invalid";
            return false;
        }
        if (parts[1] != "payload-valid") {
            error = parts[1].empty() ? "nevm-payload-check-response-empty" : parts[1];
            const auto parsed{ParseNEVMBlockReject(parts[1])};
            // SYSCOIN: Preserve exact immutable verdicts for recovery replay.
            if (rejection && parsed &&
                parsed->nevm_hash == evmBlock.nBlockHash &&
                parsed->syscoin_hash == syscoin_hash) {
                *rejection = parsed;
            }
            return false;
        }
    } catch (const std::exception& e) {
        error = strprintf("nevm-payload-check-error:%s", e.what());
        return false;
    }
    valid = true;
    error.clear();
    return true;
}
bool CZMQPublishNEVMBlockDisconnectNotifier::NotifyNEVMBlockDisconnect(std::string &state, const uint256& nSYSBlockHash, const CDeterministicMNListNEVMAddressDiff &diff)
{
    LOCK(cs_nevm);
    if(bFirstTime) {
        bFirstTime = false;
        bool bResponse = false;
        NotifyNEVMCommsCommon("status", bResponse);
        if(!bResponse) {
            state = "nevm-not-connected";
            return false;
        }
    }
    if(!SetNEVMReceiveTimeout(psocketsub, NEVM_DISCONNECT_TIMEOUT_MS)) {
        state = "ZMQ_RCVTIMEO";
        return false;
    }
    std::vector<std::string> parts;
    LogPrint(BCLog::ZMQ, "zmq: Publish nevm block disconnect %s to %s, subscriber %s\n", nSYSBlockHash.GetHex(), this->address, this->addresssub);

    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << nSYSBlockHash << diff;
    if(!SendZmqMessageNEVM(MSG_NEVMBLOCKDISCONNECT, &(*ss.begin()), ss.size())) {
        state = "nevm-disconnect-not-sent";
        return false;
    }
    if(ReceiveZmqMessage(parts)) {
        if(parts.size() != 2) {
            state = "nevm-response-invalid-parts";
            return false;   
        }
        if(parts[0] != MSG_NEVMBLOCKDISCONNECT) {
            state = "nevm-response-wrong-command";
            return false;
        }
        if(parts[1] != "disconnected") {
            state = "nevm-disconnect-response-invalid-data";
            return false;
        }
        return true;
    } else {
        state = "nevm-response-not-found";
        return false;
    }
    return true;
}
// SYSCOIN: NEVM reports the paired Syscoin hash so equal-height reorgs cannot
// authorize replay by count alone.
bool CZMQPublishNEVMBlockInfoNotifier::NotifyGetNEVMBlockInfo(uint64_t &nHeight, uint256& nSYSBlockHash, std::string &state)
{
    LOCK(cs_nevm);
    if(bFirstTime) {
        bFirstTime = false;
        bool bResponse = false;
        bool invalid_reply{false};
        NotifyNEVMCommsCommon("status", bResponse, nullptr, &invalid_reply);
        if(!bResponse) {
            state = invalid_reply ? "nevm-status-invalid-reply" : "nevm-not-connected";
            return false;
        }
    }
    LogPrint(BCLog::ZMQ, "zmq: Publish nevm block info to %s, subscriber %s\n", this->address, this->addresssub);
    if(!SetNEVMReceiveTimeout(psocketsub, NEVM_STATUS_TIMEOUT_MS)) {
        state = "ZMQ_RCVTIMEO";
        return false;
    }
    if(!SendZmqMessageNEVM(MSG_NEVMBLOCKINFO, MSG_NEVMBLOCKINFO, strlen(MSG_NEVMBLOCKINFO))) {
        state = "nevm-header-not-sent";
        return false;
    }
    std::vector<std::string> parts;
    if(ReceiveZmqMessage(parts)) {
        // SYSCOIN: A count without its paired Syscoin hash is ambiguous after
        // an equal-height reorg and cannot authorize deferred BTCC replay.
        if(parts.size() != 3) {
            state = "nevm-response-invalid-parts";
            return false;
        }
        if(parts[0] != MSG_NEVMBLOCKINFO) {
            state = "nevm-response-wrong-command";
            return false;
        }
        if(!ParseUInt64(parts[1], &nHeight)) {
            state = "nevm-response-unserialize";
            return false;
        }
        if (parts[2].size() != 64 || !IsHex(parts[2])) {
            state = "nevm-response-invalid-sysblockhash";
            return false;
        }
        nSYSBlockHash.SetHex(parts[2]);
        if (nHeight > 0 && nSYSBlockHash.IsNull()) {
            state = "nevm-response-null-sysblockhash";
            return false;
        }
            
    } else {
        state = parts.empty() ? "nevm-response-not-found" : "nevm-response-invalid-parts";
        return false;
    }
    state.clear();
    return true;
}

bool CZMQPublishNEVMBlockNotifier::NotifyGetNEVMBlock(CNEVMBlock &evmBlock, std::string &state, std::optional<NEVMBlockReject>* rejection)
{
    LOCK(cs_nevm);
    state.clear();
    if (rejection) rejection->reset();
    if(bFirstTime) {
        bFirstTime = false;
        bool bResponse = false;
        NotifyNEVMCommsCommon("status", bResponse);
        if(!bResponse) {
            state = "nevm-not-connected";
            return false;
        }
    }
    LogPrint(BCLog::ZMQ, "zmq: Publish nevm block to %s, subscriber %s\n", this->address, this->addresssub);
    if(!SetNEVMReceiveTimeout(psocketsub, NEVM_COMMS_TIMEOUT_MS)) {
        state = "ZMQ_RCVTIMEO";
        return false;
    }
    if(!SendZmqMessageNEVM(MSG_NEVMBLOCK, MSG_NEVMBLOCK, strlen(MSG_NEVMBLOCK))) {
        state = "nevm-header-not-sent";
        return false;
    }
    std::vector<std::string> parts;
    if(ReceiveZmqMessage(parts)) {
        if(parts.size() != 2 && parts.size() != 3) {
            state = "nevm-response-invalid-parts";
            return false;
        }
        if(parts[0] != MSG_NEVMBLOCK) {
            state = "nevm-response-wrong-command";
            return false;
        }
        // Template creation flushes deferred imports. Preserve an earlier
        // rejected pair for Core reconciliation without parsing error text as
        // a serialized template or discarding this request socket.
        if (parts.size() == 3) {
            if (parts[1] != "error") {
                state = "nevm-response-invalid-parts";
                return false;
            }
            const auto parsed{ParseNEVMBlockReject(parts[2])};
            if (rejection) *rejection = parsed;
            if (parsed) {
                state = parsed->IsPayload() ? "nevm-template-payload-invalid"
                                            : "nevm-template-consensus-invalid";
            } else {
                state = parts[2].starts_with("template-failed:")
                    ? "nevm-template-failed" : "nevm-template-response-invalid-data";
            }
            LogPrint(BCLog::SYS, "NotifyGetNEVMBlock: %s\n", parts[2]);
            return false;
        }
        if (parts[1] == "error") {
            state = "nevm-response-invalid-parts";
            return false;
        }
        const std::vector<unsigned char> evmData{parts[1].begin(), parts[1].end()};
        // SYSCOIN
        CDataStream ss(evmData, SER_NETWORK, PROTOCOL_VERSION);
        CNEVMBlock candidate;
        try {
            // Geth includes NEVMBlockConnect metadata after this prefix.
            // Retain compatibility with that existing template response.
            ss >> candidate;
        } catch (const std::exception&) {
            state = "nevm-response-unserialize";
            return false;
        }
        if(candidate.nBlockHash.IsNull()) {
            state = "nevm-response-parse-hash";
            return false;
        }
        if(candidate.nTxRoot.IsNull()) {
            state = "nevm-response-invalid-txroot";
            return false;
        }
        if(candidate.nReceiptRoot.IsNull()) {
            state = "nevm-response-invalid-receiptroot";
            return false;
        }
        if(candidate.vchNEVMBlockData.empty()) {
            state = "nevm-response-empty-data";
            return false;
        }
        evmBlock.nBlockHash = candidate.nBlockHash;
        evmBlock.nTxRoot = candidate.nTxRoot;
        evmBlock.nReceiptRoot = candidate.nReceiptRoot;
        evmBlock.vchNEVMBlockData = std::move(candidate.vchNEVMBlockData);
    } else {
        state = "nevm-response-not-found";
        return false;
    }
    return true;
}
bool CZMQPublishHashBlockNotifier::NotifyBlock(const CBlockIndex *pindex)
{
    uint256 hash = pindex->GetBlockHash();
    LogPrint(BCLog::ZMQ, "Publish hashblock %s to %s\n", hash.GetHex(), this->address);
    uint8_t data[32];
    for (unsigned int i = 0; i < 32; i++) {
        data[31 - i] = hash.begin()[i];
    }
    return SendZmqMessage(MSG_HASHBLOCK, data, 32);
}

bool CZMQPublishHashTransactionNotifier::NotifyTransaction(const CTransaction &transaction)
{
    uint256 hash = transaction.GetHash();
    LogPrint(BCLog::ZMQ, "Publish hashtx %s to %s\n", hash.GetHex(), this->address);
    uint8_t data[32];
    for (unsigned int i = 0; i < 32; i++) {
        data[31 - i] = hash.begin()[i];
    }
    return SendZmqMessage(MSG_HASHTX, data, 32);
}

bool CZMQPublishRawBlockNotifier::NotifyBlock(const CBlockIndex *pindex)
{
    LogPrint(BCLog::ZMQ, "Publish rawblock %s to %s\n", pindex->GetBlockHash().GetHex(), this->address);
    // SYSCOIN
    CDataStream ss(SER_NETWORK | SER_NO_PODA, PROTOCOL_VERSION | RPCSerializationFlags());
    CBlock block;
    if (!m_get_block_by_index(block, *pindex)) {
        zmqError("Can't read block from disk");
        return false;
    }

    ss << block;

    return SendZmqMessage(MSG_RAWBLOCK, &(*ss.begin()), ss.size());
}
bool CZMQPublishRawTransactionNotifier::NotifyTransaction(const CTransaction &transaction)
{
    uint256 hash = transaction.GetHash();
    LogPrint(BCLog::ZMQ, "Publish rawtx %s to %s\n", hash.GetHex(), this->address);
    // SYSCOIN
    CDataStream ss(SER_NETWORK | SER_NO_PODA, PROTOCOL_VERSION | RPCSerializationFlags());
    ss << transaction;
    return SendZmqMessage(MSG_RAWTX, &(*ss.begin()), ss.size());
}
// SYSCOIN
bool CZMQPublishHashGovernanceVoteNotifier::NotifyGovernanceVote(const uint256& hash)
{
    LogPrint(BCLog::ZMQ, "zmq: Publish hashgovernancevote %s\n", hash.GetHex());
    uint8_t data[32];
    for (unsigned int i = 0; i < 32; i++)
        data[31 - i] = hash.begin()[i];
    return SendZmqMessage(MSG_HASHGVOTE, data, 32);
}

bool CZMQPublishHashGovernanceObjectNotifier::NotifyGovernanceObject(const uint256& hash)
{
    LogPrint(BCLog::ZMQ, "zmq: Publish hashgovernanceobject %s\n", hash.GetHex());
    uint8_t data[32];
    for (unsigned int i = 0; i < 32; i++)
        data[31 - i] = hash.begin()[i];
    return SendZmqMessage(MSG_HASHGOBJ, data, 32);
}

bool CZMQPublishRawMempoolTransactionNotifier::NotifyTransactionMempool(const CTransaction &transaction)
{
    uint256 hash = transaction.GetHash();
    LogPrint(BCLog::ZMQ, "zmq: Publish rawmempooltx %s\n", hash.GetHex());
    // SYSCOIN
    CDataStream ss(SER_NETWORK | SER_NO_PODA, PROTOCOL_VERSION | RPCSerializationFlags());
    ss << transaction;
    return SendZmqMessage(MSG_RAWMEMPOOLTX, &(*ss.begin()), ss.size());
}

// Helper function to send a 'sequence' topic message with the following structure:
//    <32-byte hash> | <1-byte label> | <8-byte LE sequence> (optional)
static bool SendSequenceMsg(CZMQAbstractPublishNotifier& notifier, uint256 hash, char label, std::optional<uint64_t> sequence = {})
{
    unsigned char data[sizeof(hash) + sizeof(label) + sizeof(uint64_t)];
    for (unsigned int i = 0; i < sizeof(hash); ++i) {
        data[sizeof(hash) - 1 - i] = hash.begin()[i];
    }
    data[sizeof(hash)] = label;
    if (sequence) WriteLE64(data + sizeof(hash) + sizeof(label), *sequence);
    return notifier.SendZmqMessage(MSG_SEQUENCE, data, sequence ? sizeof(data) : sizeof(hash) + sizeof(label));
}

bool CZMQPublishSequenceNotifier::NotifyBlockConnect(const CBlockIndex *pindex)
{
    uint256 hash = pindex->GetBlockHash();
    LogPrint(BCLog::ZMQ, "Publish sequence block connect %s to %s\n", hash.GetHex(), this->address);
    return SendSequenceMsg(*this, hash, /* Block (C)onnect */ 'C');
}

bool CZMQPublishSequenceNotifier::NotifyBlockDisconnect(const CBlockIndex *pindex)
{
    uint256 hash = pindex->GetBlockHash();
    LogPrint(BCLog::ZMQ, "Publish sequence block disconnect %s to %s\n", hash.GetHex(), this->address);
    return SendSequenceMsg(*this, hash, /* Block (D)isconnect */ 'D');
}

bool CZMQPublishSequenceNotifier::NotifyTransactionAcceptance(const CTransaction &transaction, uint64_t mempool_sequence)
{
    uint256 hash = transaction.GetHash();
    LogPrint(BCLog::ZMQ, "Publish hashtx mempool acceptance %s to %s\n", hash.GetHex(), this->address);
    return SendSequenceMsg(*this, hash, /* Mempool (A)cceptance */ 'A', mempool_sequence);
}

bool CZMQPublishSequenceNotifier::NotifyTransactionRemoval(const CTransaction &transaction, uint64_t mempool_sequence)
{
    uint256 hash = transaction.GetHash();
    LogPrint(BCLog::ZMQ, "Publish hashtx mempool removal %s to %s\n", hash.GetHex(), this->address);
    return SendSequenceMsg(*this, hash, /* Mempool (R)emoval */ 'R', mempool_sequence);
}
