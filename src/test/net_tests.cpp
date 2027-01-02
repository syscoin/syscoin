// Copyright (c) 2012-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blockencodings.h> // SYSCOIN: Exercise real compact block requests.
#include <chainparams.h>
#include <clientversion.h>
#include <common/args.h>
#include <compat/compat.h>
#include <consensus/consensus.h> // SYSCOIN: Transaction decode allowance.
#include <consensus/merkle.h> // SYSCOIN: Complete historical decode fixture.
#include <consensus/validation.h>
#include <cstdint>
#include <crypto/common.h>
#include <test/util/pq_role_key.h>
#include <evo/deterministicmns.h>
#include <evo/pq_registry.h>
#include <governance/governance.h>
#include <governance/governanceexceptions.h>
#include <governance/pq_governance_auth.h>
#include <governance/governancepages.h> // SYSCOIN: fork relay tests.
#include <init.h>
#include <interfaces/chain.h>
#include <llmq/pq_chainlock_relay.h>
#include <llmq/pq_quorum_overlay.h>
#include <llmq/quorums_init.h>
#include <masternode/activemasternode.h>
#include <masternode/masternodesync.h>
#include <net.h>
#include <net_processing.h>
#include <netaddress.h>
#include <netbase.h>
#include <netmessagemaker.h>
#include <node/tx_decode.h> // SYSCOIN: Verify complete historical body decoding.
#include <protocol.h>
#include <scheduler.h>
#include <serialize.h>
#include <span.h>
#include <streams.h>
#include <test/pq_test_util.h>
#include <test/util/logging.h>
#include <test/util/mining.h>
#include <test/util/net.h> // SYSCOIN: fork connection-role test hooks.
#include <test/util/pq_registry_read_error.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <test/util/validation.h>
#include <timedata.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/time.h>
#include <validation.h>
#include <validationinterface.h>
#include <version.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <future>
#include <ios>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector> // SYSCOIN: bounded fork inventory tests.

using namespace std::literals;

namespace {

enum class ShutdownOverlayMode { NONE, EMPTY, DELAYED_REINSTALL };

struct ShutdownSnapshotState {
    std::mutex mutex;
    std::condition_variable changed;
    bool entered{false};
    bool released{false};
    bool finished{false};
    bool client_flush_started{false};
    std::size_t snapshot_size{0};
    std::atomic<bool> callback_timed_out{false};
    std::atomic<bool> early_finalization{false};
    std::atomic<unsigned> finalized{0};
    std::atomic<unsigned> connected_finalized{0};
    std::atomic<unsigned> disconnected_finalized{0};
    std::atomic<unsigned> late_tip_calls{0};
    std::atomic<unsigned> late_disconnect_calls{0};
    std::atomic<unsigned> final_flush_calls{0};
    std::atomic<bool> client_stopped_after_flush{false};
    ShutdownOverlayMode overlay_mode{ShutdownOverlayMode::NONE};
    const uint256 overlay_group{uint256S("9103")};
    const uint256 overlay_member{uint256S("9104")};
    std::atomic<bool> overlay_reinstalled{false};
    std::atomic<bool> overlay_relay_restored{false};
    std::atomic<bool> overlay_alive_at_finalization{false};
    std::atomic<bool> overlay_member_at_finalization{false};

    bool WaitFor(bool ShutdownSnapshotState::* flag, std::chrono::seconds timeout = 10s)
    {
        std::unique_lock lock{mutex};
        return changed.wait_for(lock, timeout, [&] { return this->*flag; });
    }

    void Release()
    {
        std::lock_guard lock{mutex};
        released = true;
        changed.notify_all();
    }

    void HoldSnapshot(CConnman& connman)
    {
        auto* const overlay{llmq::pqQuorumConnectionOverlay};
        {
            const CConnman::NodesSnapshot snapshot{connman};
            std::unique_lock lock{mutex};
            snapshot_size = snapshot.Nodes().size();
            entered = true;
            changed.notify_all();
            callback_timed_out = !changed.wait_for(lock, 30s, [&] { return released; });
        }
        // Resume a prepared-plan installer after the early stop-time Clear.
        // The real overlay owns reconciliation and the connection callbacks.
        if (overlay_mode == ShutdownOverlayMode::DELAYED_REINSTALL &&
            overlay && overlay == llmq::pqQuorumConnectionOverlay) {
            overlay_reinstalled = overlay->ApplyPreparedContext(
                overlay_group, {overlay_member}, std::nullopt);
            overlay_relay_restored = connman.IsMasternodeQuorumRelayMember(overlay_member);
        }
        // Publish completion after releasing snapshot refs and finishing any
        // delayed overlay update.
        std::lock_guard lock{mutex};
        finished = true;
        changed.notify_all();
    }
};

class ShutdownNetEvents final : public NetEventsInterface {
    CConnman& m_connman;
    PeerManager& m_peerman;
    ShutdownSnapshotState& m_state;

public:
    ShutdownNetEvents(CConnman& connman, PeerManager& peerman, ShutdownSnapshotState& state)
        : m_connman{connman}, m_peerman{peerman}, m_state{state} {}

    void InitializeNode(CNode& node, ServiceFlags services) override { m_peerman.InitializeNode(node, services); }
    void ProcessAsyncCompletions() override { m_peerman.ProcessAsyncCompletions(); }
    bool ProcessMessages(CNode* node, std::atomic<bool>& interrupt) override
        EXCLUSIVE_LOCKS_REQUIRED(g_msgproc_mutex) { return m_peerman.ProcessMessages(node, interrupt); }
    bool SendMessages(CNode* node) override
        EXCLUSIVE_LOCKS_REQUIRED(g_msgproc_mutex) { return m_peerman.SendMessages(node); }

    void FinalizeNode(const CNode& node) override
    {
        {
            std::unique_lock lock{m_state.mutex};
            if (m_state.entered && !m_state.finished) {
                m_state.early_finalization = true;
                // Fail safely if teardown order regresses: let the snapshot
                // release its references before DeleteNode can reclaim it.
                m_state.released = true;
                m_state.changed.notify_all();
                if (!m_state.changed.wait_for(lock, 30s, [&] { return m_state.finished; })) {
                    std::terminate();
                }
            }
        }
        if (m_state.overlay_mode != ShutdownOverlayMode::NONE) {
            // StopNodes calls this while connman is still alive. Observe the
            // destructor's removal before any defensive failure cleanup.
            if (m_connman.IsMasternodeQuorumRelayMember(m_state.overlay_member)) {
                m_state.overlay_member_at_finalization = true;
            }
            if (llmq::pqQuorumConnectionOverlay) {
                m_state.overlay_alive_at_finalization = true;
                // Keep an ordering regression from later invoking a removal
                // callback after connman has been destroyed.
                llmq::pqQuorumConnectionOverlay->Clear();
            }
        }
        m_peerman.FinalizeNode(node);
        ++m_state.finalized;
        if (node.GetId() == 9101) ++m_state.connected_finalized;
        if (node.GetId() == 9102) ++m_state.disconnected_finalized;
    }
};

class ShutdownValidationSnapshot final : public CValidationInterface {
    CConnman& m_connman;
    ShutdownSnapshotState& m_state;

public:
    ShutdownValidationSnapshot(CConnman& connman, ShutdownSnapshotState& state)
        : m_connman{connman}, m_state{state} {}
    void BlockChecked(const CBlock&, const BlockValidationState&) override { m_state.HoldSnapshot(m_connman); }
};

// Model a wallet/index subscriber that must receive the real final flush
// before its owning chain client is stopped.
class ShutdownFlushClient final : public interfaces::ChainClient, public CValidationInterface {
    ShutdownSnapshotState& m_state;

public:
    explicit ShutdownFlushClient(ShutdownSnapshotState& state) : m_state{state} { RegisterValidationInterface(this); }
    ~ShutdownFlushClient() override { UnregisterValidationInterface(this); }
    void registerRpcs() override {}
    bool verify() override { return true; }
    bool load() override { return true; }
    void start(CScheduler&) override {}
    void setMockTime(int64_t) override {}
    void flush() override
    {
        std::lock_guard lock{m_state.mutex};
        m_state.client_flush_started = true;
        m_state.changed.notify_all();
    }
    void stop() override { m_state.client_stopped_after_flush = m_state.final_flush_calls > 0; }
    void ChainStateFlushed(ChainstateRole, const CBlockLocator&) override
    {
        if (m_state.finalized == 2) ++m_state.final_flush_calls;
    }
};

class ShutdownTipObserver final : public CActiveMasternodeManager {
    ShutdownSnapshotState& m_state;

public:
    ShutdownTipObserver(CConnman& connman, ChainstateManager& chainman, ShutdownSnapshotState& state)
        : CActiveMasternodeManager{connman, chainman}, m_state{state} {}
    void UpdatedBlockTip(const CBlockIndex*, const CBlockIndex*, ChainstateManager&, bool) override
    {
        ++m_state.late_tip_calls;
    }
    void BlockDisconnected(const std::shared_ptr<const CBlock>&, const CBlockIndex*) override
    {
        ++m_state.late_disconnect_calls;
    }
};

void CheckShutdownWaitsForSnapshots(node::NodeContext& node, bool validation_callback,
                                   ShutdownOverlayMode overlay_mode = ShutdownOverlayMode::NONE)
{
    BOOST_REQUIRE(!activeMasternodeManager);
    node.args->ForceSetArg("-btcheadermanaged", "0");
    SyncWithValidationInterfaceQueue();
    auto& connman{static_cast<ConnmanTestMsg&>(*node.connman)};
    ShutdownSnapshotState state;
    state.overlay_mode = overlay_mode;
    ShutdownNetEvents events{connman, *node.peerman, state};
    ShutdownValidationSnapshot subscriber{connman, state};
    std::future<void> shutdown;
    struct Cleanup {
        node::NodeContext& node;
        ShutdownSnapshotState& state;
        std::future<void>& shutdown;
        ~Cleanup()
        {
            state.Release();
            if (shutdown.valid()) {
                // Bound failure cleanup instead of leaving a detached thread
                // holding references to this fixture or its observers.
                if (shutdown.wait_for(60s) != std::future_status::ready) std::terminate();
                shutdown.get();
            } else if (node.scheduler || node.connman) {
                ::Interrupt(node);
                ::Shutdown(node);
            }
        }
    } cleanup{node, state, shutdown};

    CConnman::Options options;
    options.m_msgproc = &events;
    connman.Init(options);
    node.chain_clients.push_back(std::make_unique<ShutdownFlushClient>(state));
    activeMasternodeManager = std::make_unique<ShutdownTipObserver>(connman, *node.chainman, state);
    RegisterValidationInterface(activeMasternodeManager.get());
    // Chainstate loading creates the real overlay. Select the absent-owner
    // control after draining the initial validation queue above.
    if (overlay_mode == ShutdownOverlayMode::NONE) {
        llmq::DestroyPQQuorumConnectionOverlay();
    } else {
        BOOST_REQUIRE(llmq::pqQuorumConnectionOverlay);
        if (overlay_mode == ShutdownOverlayMode::DELAYED_REINSTALL) {
            BOOST_REQUIRE(llmq::pqQuorumConnectionOverlay->ApplyPreparedContext(
                state.overlay_group, {state.overlay_member}, std::nullopt));
            BOOST_CHECK(connman.IsMasternodeQuorumRelayMember(state.overlay_member));
        }
    }

    in_addr ipv4_addr;
    ipv4_addr.s_addr = 0xa0b0c001;
    const CAddress address{CService{ipv4_addr, 7799}, NODE_NETWORK};
    std::array<CNode*, 2> peers;
    for (std::size_t i = 0; i < peers.size(); ++i) {
        peers[i] = new CNode{9101 + static_cast<NodeId>(i), nullptr, address,
                            1, i + 1, CAddress{}, std::string{},
                            ConnectionType::INBOUND, false};
        events.InitializeNode(*peers[i], NODE_NETWORK);
        peers[i]->fSuccessfullyConnected = true;
        peers[i]->AddRef(); // The connection reference normally acquired by net.cpp.
        connman.AddTestNode(*peers[i]);
    }

    if (validation_callback) RegisterValidationInterface(&subscriber);
    node.scheduler->scheduleFromNow([&] {
        if (validation_callback) {
            const CBlock block;
            const BlockValidationState block_state;
            GetMainSignals().BlockChecked(block, block_state);
        } else {
            state.HoldSnapshot(connman);
        }
    }, 0ms);
    BOOST_REQUIRE(state.WaitFor(&ShutdownSnapshotState::entered));
    BOOST_CHECK_EQUAL(state.snapshot_size, 2U);
    BOOST_CHECK_EQUAL(peers[0]->GetRefCount(), 2);
    BOOST_CHECK_EQUAL(peers[1]->GetRefCount(), 2);

    peers[1]->fDisconnect = true;
    connman.DisconnectTestNodes();
    BOOST_CHECK_EQUAL(connman.GetNodeCount(ConnectionDirection::Both), 1U);
    BOOST_CHECK_EQUAL(peers[1]->GetRefCount(), 1);
    BOOST_CHECK_EQUAL(state.finalized.load(), 0U);

    if (validation_callback) {
        UnregisterValidationInterface(&subscriber);
        std::lock_guard lock{state.mutex};
        BOOST_CHECK(!state.finished); // Unregister is not a callback join.
    }

    // This peer-dependent subscriber must be removed before the remaining
    // queue is drained, while the chain client must retain its final flush.
    const CBlockIndex* tip;
    {
        LOCK(cs_main);
        tip = node.chainman->ActiveTip();
    }
    BOOST_REQUIRE(tip);
    GetMainSignals().UpdatedBlockTip(tip, tip, *node.chainman, true);
    GetMainSignals().BlockDisconnected(std::make_shared<CBlock>(), tip);
    shutdown = std::async(std::launch::async, [&] {
        ::Interrupt(node);
        ::Shutdown(node);
    });
    BOOST_REQUIRE(state.WaitFor(&ShutdownSnapshotState::client_flush_started));
    if (overlay_mode == ShutdownOverlayMode::DELAYED_REINSTALL) {
        // Client flush follows StopLLMQSystem, while the installer is held.
        BOOST_CHECK(!connman.IsMasternodeQuorumRelayMember(state.overlay_member));
    }
    BOOST_CHECK(shutdown.wait_for(1s) == std::future_status::timeout);
    BOOST_CHECK_EQUAL(state.finalized.load(), 0U);
    state.Release();
    BOOST_REQUIRE(shutdown.wait_for(30s) == std::future_status::ready);
    shutdown.get();

    BOOST_CHECK(!state.callback_timed_out.load());
    BOOST_CHECK(!state.early_finalization.load());
    BOOST_CHECK_EQUAL(state.connected_finalized.load(), 1U);
    BOOST_CHECK_EQUAL(state.disconnected_finalized.load(), 1U);
    BOOST_CHECK_EQUAL(state.late_tip_calls.load(), 0U);
    BOOST_CHECK_EQUAL(state.late_disconnect_calls.load(), 0U);
    BOOST_CHECK_GT(state.final_flush_calls.load(), 0U);
    BOOST_CHECK(state.client_stopped_after_flush.load());
    if (overlay_mode == ShutdownOverlayMode::DELAYED_REINSTALL) {
        BOOST_CHECK(state.overlay_reinstalled.load());
        BOOST_CHECK(state.overlay_relay_restored.load());
    }
    BOOST_CHECK(!state.overlay_alive_at_finalization.load());
    BOOST_CHECK(!state.overlay_member_at_finalization.load());
    BOOST_CHECK(!llmq::pqQuorumConnectionOverlay);
    BOOST_CHECK(!node.connman);
    BOOST_CHECK(!node.peerman);
    BOOST_CHECK(!node.scheduler);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(net_tests, RegTestingSetup)

BOOST_AUTO_TEST_CASE(blocknopoda_admission_precedes_variable_decode)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    auto& chainman{*m_node.chainman};
    const auto saved_time{GetMockTime()};
    SetMockTime(1'700'000'000);
    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    struct Restore {
        Consensus::Params& params;
        Consensus::Params saved;
        std::chrono::seconds time;
        ~Restore() { params = saved; SetMockTime(time); }
    } restore{consensus, consensus, saved_time};
    CNode node{810, nullptr, CAddress{LookupNumeric("192.0.2.81", 8369), NODE_NETWORK},
               81, 810, CAddress{}, "", ConnectionType::OUTBOUND_FULL_RELAY, false};
    CNode other{811, nullptr, CAddress{LookupNumeric("192.0.2.82", 8369), NODE_NETWORK},
                82, 811, CAddress{}, "", ConnectionType::OUTBOUND_FULL_RELAY, false};
    for (auto* peer : {&node, &other}) {
        connman.Handshake(*peer, true, ServiceFlags(NODE_NETWORK | NODE_WITNESS),
                          ServiceFlags(NODE_NETWORK | NODE_WITNESS), PROTOCOL_VERSION, true);
    }
    TestOnlyResetTimeData();
    struct Finalize {
        PeerManager& peerman;
        CNode& node;
        CNode& other;
        ~Finalize() { peerman.FinalizeNode(other); peerman.FinalizeNode(node); }
    } finalize{*m_node.peerman, node, other};
    std::atomic<bool> interrupt{false};
    const auto process = [&](CNode& from, const std::string& type, CDataStream& payload)
        EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        m_node.peerman->ProcessMessage(from, type, payload,
                                       GetTime<std::chrono::microseconds>(), interrupt);
    };
    // An empty payload is enough to observe whether unsolicited decoding runs.
    CDataStream empty{SER_NETWORK, PROTOCOL_VERSION};
    BOOST_CHECK_NO_THROW(process(node, NetMsgType::BLOCKNOPODA, empty));

    const auto blocks{CreateBlockChain(24, Params())};
    {
        LOCK(cs_main);
        // Header-index fixtures model the already validated headers required by
        // the scheduler; no large body or socket traffic is needed.
        auto* previous{chainman.ActiveTip()};
        for (size_t i{0}; i < blocks.size(); ++i) {
            auto header{blocks[i]->GetBlockHeader()};
            header.hashPrevBlock = previous->GetBlockHash();
            if (i > 17) header.nTime += 24 * 60 * 60;
            previous = chainman.m_blockman.AddToBlockIndex(header, chainman.m_best_header);
        }
        consensus.nPODAStartBlock = consensus.nPQActivationHeight = 1;
        BOOST_REQUIRE(chainman.IsHistoricalPoDA(*chainman.m_best_header->GetAncestor(1)));
    }
    const auto best_header{WITH_LOCK(cs_main, return chainman.m_best_header->GetBlockHeader())};
    const auto schedule = [&](CNode& from) EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        CDataStream inv{SER_NETWORK, PROTOCOL_VERSION};
        inv << std::vector<CInv>{CInv{MSG_BLOCK, best_header.GetHash()}};
        process(from, NetMsgType::INV, inv);
        BOOST_REQUIRE(m_node.peerman->SendMessages(&from));
        std::vector<CInv> requests;
        {
            LOCK(from.cs_vSend);
            for (const auto& message : from.vSendMsg) {
                if (message.m_type != NetMsgType::GETDATA) continue;
                CDataStream payload{message.data, SER_NETWORK, PROTOCOL_VERSION};
                payload >> requests;
            }
        }
        return requests;
    };
    const auto requests{schedule(node)};
    const auto other_requests{schedule(other)};
    BOOST_REQUIRE(std::find(requests.begin(), requests.end(),
        CInv{MSG_WITNESS_BLOCK_NO_PODA, blocks.front()->GetHash()}) != requests.end());
    BOOST_REQUIRE(std::any_of(other_requests.begin(), other_requests.end(),
        [](const CInv& request) { return request.type == MSG_WITNESS_BLOCK_NO_PODA; }));
    BOOST_REQUIRE(std::find(other_requests.begin(), other_requests.end(),
        CInv{MSG_BLOCK | MSG_WITNESS_FLAG, best_header.GetHash()}) != other_requests.end());
    CNodeStateStats before;
    BOOST_REQUIRE(m_node.peerman->GetNodeStateStats(node.GetId(), before));
    BOOST_REQUIRE_EQUAL(before.vHeightInFlight.size(), requests.size());
    BOOST_REQUIRE_EQUAL(requests.size() + other_requests.size(), blocks.size());

    const auto ignored = [&](CNode& from, const CPureBlockHeader& header)
        EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        CDataStream payload{SER_NETWORK, PROTOCOL_VERSION};
        payload << header;
        const auto size{payload.size()};
        BOOST_CHECK_NO_THROW(process(from, NetMsgType::BLOCKNOPODA, payload));
        BOOST_CHECK_EQUAL(payload.size(), size);
    };
    const CPureBlockHeader requested{*blocks.front()};
    ignored(other, requested);
    auto wrong{requested};
    ++wrong.nNonce;
    ignored(node, wrong);
    // A CBlockHeader peek would start decoding the missing AuxPoW transaction.
    wrong.SetAuxpowVersion(true);
    ignored(node, wrong);
    // The second peer also has a recent full-block request, which is not a grant for
    // a differently tagged response with the same hash.
    ignored(other, best_header);
    CNodeStateStats after;
    BOOST_REQUIRE(m_node.peerman->GetNodeStateStats(node.GetId(), after));
    BOOST_CHECK(before.vHeightInFlight == after.vHeightInFlight);

    CDataStream truncated{SER_NETWORK, PROTOCOL_VERSION};
    truncated << requested;
    BOOST_CHECK_THROW(process(node, NetMsgType::BLOCKNOPODA, truncated), std::ios_base::failure);
    CDataStream legacy{SER_NETWORK, PROTOCOL_VERSION};
    legacy << wrong;
    BOOST_CHECK_THROW(process(other, NetMsgType::BLOCK, legacy), std::ios_base::failure);

    // Restore activation policy after scheduling so this small pre-upgrade
    // block can exercise the real accepted-response path.
    consensus = restore.saved;
    CDataStream valid{SER_NETWORK, PROTOCOL_VERSION};
    valid << *blocks.front();
    BOOST_CHECK_NO_THROW(process(node, NetMsgType::BLOCKNOPODA, valid));
    BOOST_CHECK(valid.empty());
    BOOST_CHECK(WITH_LOCK(cs_main, return chainman.ActiveTip()->GetBlockHash()) == requested.GetHash());
    after = {};
    BOOST_REQUIRE(m_node.peerman->GetNodeStateStats(node.GetId(), after));
    BOOST_CHECK_EQUAL(after.vHeightInFlight.size(), before.vHeightInFlight.size() - 1);
    ignored(node, requested);
}

// SYSCOIN BEGIN: Compact responses must match an actual request before body decoding.
BOOST_AUTO_TEST_CASE(blocktxn_admission_precedes_variable_decode)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    auto& chainman{*m_node.chainman};
    const auto blocks{CreateBlockChain(4, Params())};
    SetMockTime(blocks.back()->nTime);
    CNode node{812, nullptr, CAddress{LookupNumeric("192.0.2.83", 8369), NODE_NETWORK},
               83, 812, CAddress{}, "", ConnectionType::OUTBOUND_FULL_RELAY, false};
    CNode other{813, nullptr, CAddress{LookupNumeric("192.0.2.84", 8369), NODE_NETWORK},
                84, 813, CAddress{}, "", ConnectionType::OUTBOUND_FULL_RELAY, false};
    for (auto* peer : {&node, &other}) {
        connman.Handshake(*peer, true, ServiceFlags(NODE_NETWORK | NODE_WITNESS),
                          ServiceFlags(NODE_NETWORK | NODE_WITNESS), PROTOCOL_VERSION, true);
    }
    TestOnlyResetTimeData();
    struct Finalize {
        PeerManager& peerman;
        CNode& node;
        CNode& other;
        ~Finalize() { peerman.FinalizeNode(other); peerman.FinalizeNode(node); }
    } finalize{*m_node.peerman, node, other};
    std::atomic<bool> interrupt{false};
    const auto process = [&](CNode& from, const std::string& type, CDataStream& payload)
        EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        m_node.peerman->ProcessMessage(from, type, payload,
                                       GetTime<std::chrono::microseconds>(), interrupt);
    };
    // A missing transaction body would throw if the vector decoder ran.
    const auto rejected = [&](CNode& from, const CBlock& block, uint64_t count)
        EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        CDataStream payload{SER_NETWORK, PROTOCOL_VERSION};
        payload << block.GetHash();
        WriteCompactSize(payload, count);
        const auto size{payload.size()};
        BOOST_CHECK_NO_THROW(process(from, NetMsgType::BLOCKTXN, payload));
        BOOST_CHECK_EQUAL(payload.size(), size);
    };
    rejected(node, *blocks[0], 1);

    struct MissingCoinbase : CBlockHeaderAndShortTxIDs {
        explicit MissingCoinbase(const CBlock& block) : CBlockHeaderAndShortTxIDs(block)
        {
            prefilledtxn.clear();
            shorttxids = {GetShortID(block.vtx.front()->GetWitnessHash())};
        }
        void DuplicateID() { shorttxids.push_back(shorttxids.front()); }
    };
    const auto request = [&](CNode& from, const CBlock& block)
        EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        CDataStream payload{SER_NETWORK, PROTOCOL_VERSION};
        payload << MissingCoinbase{block};
        process(from, NetMsgType::CMPCTBLOCK, payload);
        LOCK(from.cs_vSend);
        const auto it{std::find_if(from.vSendMsg.rbegin(), from.vSendMsg.rend(),
            [](const auto& msg) { return msg.m_type == NetMsgType::GETBLOCKTXN; })};
        BOOST_REQUIRE(it != from.vSendMsg.rend());
        CDataStream sent{it->data, SER_NETWORK, PROTOCOL_VERSION};
        BlockTransactionsRequest req;
        sent >> req;
        BOOST_REQUIRE(req.blockhash == block.GetHash());
        BOOST_REQUIRE(req.indexes == std::vector<uint16_t>{0});
    };
    request(node, *blocks[0]);
    request(other, *blocks[1]);
    rejected(other, *blocks[0], 1);
    rejected(node, *blocks[2], 1);
    // A complete but excessive reply must retire only its own request
    // without constructing either transaction.
    BlockTransactions excess;
    excess.blockhash = blocks[1]->GetHash();
    excess.txn = {blocks[1]->vtx.front(), blocks[1]->vtx.front()};
    CDataStream oversized{SER_NETWORK, PROTOCOL_VERSION};
    oversized << excess;
    const auto size{oversized.size()};
    BOOST_CHECK_NO_THROW(process(other, NetMsgType::BLOCKTXN, oversized));
    BOOST_CHECK_EQUAL(oversized.size(), size);
    CNodeStateStats stats;
    BOOST_REQUIRE(m_node.peerman->GetNodeStateStats(other.GetId(), stats));
    BOOST_CHECK(stats.vHeightInFlight.empty());

    CDataStream truncated{SER_NETWORK, PROTOCOL_VERSION};
    truncated << blocks[0]->GetHash();
    WriteCompactSize(truncated, 1);
    BOOST_CHECK_THROW(process(node, NetMsgType::BLOCKTXN, truncated), std::ios_base::failure);

    // SYSCOIN: The prefix already consumes part of the allowance. Declaring a
    // full allowance for scriptSig must fail before reading any script bytes.
    const auto check_tx_budget = [&](const std::string& type, CDataStream& payload)
        EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        payload << int32_t{CTransaction::CURRENT_VERSION};
        WriteCompactSize(payload, 1);
        payload << COutPoint{};
        WriteCompactSize(payload, MAX_BLOCK_WEIGHT);
        BOOST_CHECK_EXCEPTION(process(node, type, payload), std::ios_base::failure,
                              HasReason("transaction decode budget exceeded"));
    };
    CDataStream limited_reply{SER_NETWORK, PROTOCOL_VERSION};
    limited_reply << blocks[0]->GetHash();
    WriteCompactSize(limited_reply, 1);
    check_tx_budget(NetMsgType::BLOCKTXN, limited_reply);

    // An admitted historical response may carry more wire bytes while retaining
    // the normal allocation allowance; a single witness byte array fits it.
    {
        auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
        struct Restore {
            Consensus::Params& params;
            const int nevm_height{params.nNEVMStartBlock};
            const bool regtest{fRegTest};
            ~Restore() { params.nNEVMStartBlock = nevm_height; fRegTest = regtest; }
        } restore{consensus};
        consensus.nNEVMStartBlock = 100;
        fRegTest = false;
        CMutableTransaction tx{*blocks[0]->vtx.front()};
        tx.vin.front().scriptWitness.stack = {std::vector<unsigned char>(MAX_BLOCK_WEIGHT + 1)};
        CDataStream historical{SER_NETWORK, PROTOCOL_VERSION};
        historical << blocks[0]->GetHash();
        WriteCompactSize(historical, 1);
        historical << tx;
        historical.resize(historical.size() - sizeof(tx.nLockTime));
        BOOST_CHECK_EXCEPTION(process(node, NetMsgType::BLOCKTXN, historical), std::ios_base::failure,
                              HasReason("end of data"));
    }

    BlockTransactions response;
    response.blockhash = blocks[0]->GetHash();
    response.txn = blocks[0]->vtx;
    CDataStream valid{SER_NETWORK, PROTOCOL_VERSION};
    valid << response;
    BOOST_CHECK_NO_THROW(process(node, NetMsgType::BLOCKTXN, valid));
    BOOST_CHECK(valid.empty());
    BOOST_CHECK(WITH_LOCK(cs_main, return chainman.ActiveTip()->GetBlockHash()) == response.blockhash);
    rejected(node, *blocks[0], 1);

    // A short-ID collision leaves a partial block but requests a full block only.
    MissingCoinbase collision{*blocks[1]};
    collision.DuplicateID();
    CDataStream compact{SER_NETWORK, PROTOCOL_VERSION};
    compact << collision;
    process(node, NetMsgType::CMPCTBLOCK, compact);
    {
        LOCK(node.cs_vSend);
        BOOST_REQUIRE(!node.vSendMsg.empty());
        BOOST_REQUIRE(node.vSendMsg.back().m_type == NetMsgType::GETDATA);
    }
    rejected(node, *blocks[1], 1);
    CDataStream limited_block{SER_NETWORK, PROTOCOL_VERSION};
    limited_block << blocks[1]->GetBlockHeader();
    WriteCompactSize(limited_block, 1);
    check_tx_budget(NetMsgType::BLOCK, limited_block);
    CDataStream full{SER_NETWORK, PROTOCOL_VERSION};
    full << *blocks[1];
    process(node, NetMsgType::BLOCK, full);
    BOOST_CHECK(WITH_LOCK(cs_main, return chainman.ActiveTip()->GetBlockHash()) == blocks[1]->GetHash());

    // A local reconstruction with no missing transactions still needs no round trip.
    CDataStream prefilled{SER_NETWORK, PROTOCOL_VERSION};
    prefilled << CBlockHeaderAndShortTxIDs{*blocks[2]};
    process(node, NetMsgType::CMPCTBLOCK, prefilled);
    BOOST_CHECK(WITH_LOCK(cs_main, return chainman.ActiveTip()->GetBlockHash()) == blocks[2]->GetHash());

    // A full block from another peer can retire the pending response.
    request(node, *blocks[3]);
    CDataStream competing{SER_NETWORK, PROTOCOL_VERSION};
    competing << *blocks[3];
    process(other, NetMsgType::BLOCK, competing);
    BOOST_CHECK(WITH_LOCK(cs_main, return chainman.ActiveTip()->GetBlockHash()) == blocks[3]->GetHash());
    rejected(node, *blocks[3], 1);

    // SYSCOIN: Standalone transaction messages are ignored during initial sync.
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());
    CDataStream limited_tx{SER_NETWORK, PROTOCOL_VERSION};
    check_tx_budget(NetMsgType::TX, limited_tx);
}
// SYSCOIN END: Compact responses must match an actual request before body decoding.

// SYSCOIN: AuxPoW headers carry a parent transaction even without child transactions.
BOOST_AUTO_TEST_CASE(headers_parent_transaction_read_budget)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    auto& chainman{*m_node.chainman};
    const auto blocks{CreateBlockChain(3, Params())};
    SetMockTime(blocks.back()->nTime);
    CNode node{814, nullptr, CAddress{LookupNumeric("192.0.2.85", 8369), NODE_NETWORK},
               85, 814, CAddress{}, "", ConnectionType::OUTBOUND_FULL_RELAY, false};
    connman.Handshake(node, true, ServiceFlags(NODE_NETWORK | NODE_WITNESS),
                      ServiceFlags(NODE_NETWORK | NODE_WITNESS), PROTOCOL_VERSION, true);
    TestOnlyResetTimeData();
    struct Finalize {
        PeerManager& peerman;
        CNode& node;
        ~Finalize() { peerman.FinalizeNode(node); }
    } finalize{*m_node.peerman, node};
    std::atomic<bool> interrupt{false};
    const auto process = [&](CDataStream& payload)
        EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        m_node.peerman->ProcessMessage(node, NetMsgType::HEADERS, payload,
                                       GetTime<std::chrono::microseconds>(), interrupt);
    };
    CPureBlockHeader header{blocks.front()->GetBlockHeader()};
    header.SetAuxpowVersion(true);
    for (const bool witness : {false, true}) {
        CDataStream limited{SER_NETWORK, PROTOCOL_VERSION};
        WriteCompactSize(limited, 1);
        limited << header << int32_t{CTransaction::CURRENT_VERSION};
        if (witness) {
            limited << uint8_t{0} << uint8_t{1};
            limited << std::vector<CTxIn>{CTxIn{}} << std::vector<CTxOut>{CTxOut{1, CScript{}}};
        } else {
            WriteCompactSize(limited, 1);
            limited << COutPoint{};
        }
        // A small incomplete declaration distinguishes the early budget
        // rejection from ordinary end-of-stream failure without a large payload.
        WriteCompactSize(limited, 6U << 20);
        BOOST_CHECK_EXCEPTION(process(limited), std::ios_base::failure,
                              HasReason("transaction decode budget exceeded"));
    }

    // A rejected parent declaration must leave a valid subsequent bundle usable.
    CDataStream valid{SER_NETWORK, PROTOCOL_VERSION};
    WriteCompactSize(valid, blocks.size());
    for (const auto& block : blocks) {
        valid << block->GetBlockHeader();
        if (block->IsNEVM()) WriteCompactSize(valid, 0);
        WriteCompactSize(valid, 0);
    }
    BOOST_CHECK_NO_THROW(process(valid));
    BOOST_CHECK(valid.empty());
    const auto* best{WITH_LOCK(cs_main, return chainman.m_best_header)};
    BOOST_REQUIRE(best != nullptr);
    BOOST_CHECK(best->GetBlockHash() == blocks.back()->GetHash());
    BOOST_CHECK_EQUAL(best->nHeight, 3);
}

// SYSCOIN: The count limit must apply before either address encoding grows a vector.
BOOST_AUTO_TEST_CASE(address_count_precedes_variable_decode)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    CNode node{815, nullptr, CAddress{LookupNumeric("192.0.2.86", 8369), NODE_NETWORK},
               86, 815, CAddress{}, "", ConnectionType::OUTBOUND_FULL_RELAY, false};
    connman.Handshake(node, true, ServiceFlags(NODE_NETWORK | NODE_WITNESS),
                      ServiceFlags(NODE_NETWORK | NODE_WITNESS), PROTOCOL_VERSION, true);
    TestOnlyResetTimeData();
    struct Finalize {
        PeerManager& peerman;
        CNode& node;
        ~Finalize() { peerman.FinalizeNode(node); }
    } finalize{*m_node.peerman, node};
    std::atomic<bool> interrupt{false};
    const auto process = [&](const std::string& type, CDataStream& payload)
        EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        m_node.peerman->ProcessMessage(node, type, payload,
                                       GetTime<std::chrono::microseconds>(), interrupt);
    };
    std::vector<CAddress> addresses;
    for (unsigned i = 0; i < 1000; ++i) {
        addresses.emplace_back(LookupNumeric(strprintf("8.8.%u.%u", i / 250, i % 250 + 1), 8369),
                               NODE_NETWORK);
        addresses.back().nTime = Now<NodeSeconds>();
    }
    for (const bool v2 : {false, true}) {
        const auto& type = v2 ? NetMsgType::ADDRV2 : NetMsgType::ADDR;
        CNodeStateStats before;
        BOOST_REQUIRE(m_node.peerman->GetNodeStateStats(node.GetId(), before));
        CDataStream oversized{SER_NETWORK, PROTOCOL_VERSION};
        WriteCompactSize(oversized, 1001);
        const size_t unread = oversized.size();
        BOOST_CHECK_NO_THROW(process(type, oversized));
        BOOST_CHECK_EQUAL(oversized.size(), unread);
        CNodeStateStats rejected;
        BOOST_REQUIRE(m_node.peerman->GetNodeStateStats(node.GetId(), rejected));
        BOOST_CHECK_EQUAL(rejected.m_addr_processed, before.m_addr_processed);
        BOOST_CHECK_EQUAL(rejected.m_addr_rate_limited, before.m_addr_rate_limited);

        CDataStream valid{SER_NETWORK, PROTOCOL_VERSION};
        valid << WithParams(v2 ? CAddress::V2_NETWORK : CAddress::V1_NETWORK, addresses);
        BOOST_CHECK_NO_THROW(process(type, valid));
        BOOST_CHECK(valid.empty());
        CNodeStateStats after;
        BOOST_REQUIRE(m_node.peerman->GetNodeStateStats(node.GetId(), after));
        BOOST_CHECK_EQUAL(after.m_addr_processed + after.m_addr_rate_limited -
                         before.m_addr_processed - before.m_addr_rate_limited, addresses.size());

        CDataStream truncated{SER_NETWORK, PROTOCOL_VERSION};
        WriteCompactSize(truncated, 1);
        BOOST_CHECK_THROW(process(type, truncated), std::ios_base::failure);
    }

    // Unknown future networks must still be consumed so the next address can decode.
    CDataStream future{SER_NETWORK, PROTOCOL_VERSION};
    WriteCompactSize(future, 2);
    future << uint32_t{1};
    WriteCompactSize(future, NODE_NETWORK);
    future << uint8_t{0xfe};
    WriteCompactSize(future, 0);
    future << uint16_t{0};
    future << WithParams(CAddress::V2_NETWORK, addresses.front());
    BOOST_CHECK_NO_THROW(process(NetMsgType::ADDRV2, future));
    BOOST_CHECK(future.empty());
}

// SYSCOIN: Historical wire and weight allowances retain the normal allocation cap.
BOOST_AUTO_TEST_CASE(historical_blocks_keep_normal_allocation_budget)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    auto& chainman{*m_node.chainman};
    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    struct Restore {
        Consensus::Params& params;
        const int nevm_height{params.nNEVMStartBlock};
        const int64_t nevm_time{params.nNEVMStartTime};
        const bool regtest{fRegTest};
        ~Restore()
        {
            params.nNEVMStartBlock = nevm_height;
            params.nNEVMStartTime = nevm_time;
            fRegTest = regtest;
        }
    } restore{consensus};
    const auto blocks{CreateBlockChain(1, Params())};
    SetMockTime(blocks.front()->nTime);
    CNode& node{*new CNode{816, nullptr, CAddress{LookupNumeric("192.0.2.87", 8369), NODE_NETWORK},
                          87, 816, CAddress{}, "", ConnectionType::OUTBOUND_FULL_RELAY, false}};
    CNode other{817, nullptr, CAddress{LookupNumeric("192.0.2.88", 8369), NODE_NETWORK},
                88, 817, CAddress{}, "", ConnectionType::OUTBOUND_FULL_RELAY, false};
    connman.AddTestNode(node);
    struct Finalize {
        PeerManager& peerman;
        ConnmanTestMsg& connman;
        CNode& node;
        CNode& other;
        ~Finalize()
        {
            peerman.FinalizeNode(other);
            peerman.FinalizeNode(node);
            connman.ClearTestNodes();
        }
    } finalize{*m_node.peerman, connman, node, other};
    for (auto* from : {&node, &other}) {
        connman.Handshake(*from, true, ServiceFlags(NODE_NETWORK | NODE_WITNESS),
                          ServiceFlags(NODE_NETWORK | NODE_WITNESS), PROTOCOL_VERSION, true);
    }
    TestOnlyResetTimeData();
    consensus.nNEVMStartBlock = 100;
    consensus.nNEVMStartTime = blocks.front()->GetBlockTime() + 1;
    fRegTest = false;
    const auto header{blocks.front()->GetBlockHeader()};
    CBlockIndex* index{nullptr};
    {
        LOCK(cs_main);
        // Model a previously validated historical header without replaying its body.
        index = chainman.m_blockman.AddToBlockIndex(header, chainman.m_best_header);
        index->RaiseValidity(BLOCK_VALID_TREE);
        BOOST_REQUIRE(index->IsValid(BLOCK_VALID_TREE));
        BOOST_REQUIRE_LT(index->nHeight, consensus.nNEVMStartBlock);
    }

    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vout.emplace_back(1, CScript{});
    // One byte array exercises the historical boundary without many witness objects.
    tx.vin.front().scriptWitness.stack.emplace_back(MAX_BLOCK_WEIGHT + 1, 0);
    CMutableTransaction base;
    base.vin.emplace_back(COutPoint{uint256::ONEV, 0});
    base.vout.emplace_back(1, CScript{});
    base.vout.front().scriptPubKey.resize(550'000);
    std::fill(base.vout.front().scriptPubKey.begin(), base.vout.front().scriptPubKey.end(), OP_TRUE);
    CMutableTransaction next{base};
    next.vin.front().prevout.n = 1;
    next.nLockTime = 1;
    // Two bounded base transactions cross ordinary weight while fitting normal
    // bytes and allocations. Their last locktime stays absent.
    const auto base_bytes{GetSerializeSize(base, PROTOCOL_VERSION) + GetSerializeSize(next, PROTOCOL_VERSION)};
    BOOST_REQUIRE_GT(base_bytes * WITNESS_SCALE_FACTOR, MAX_BLOCK_WEIGHT);
    BOOST_REQUIRE_LT(base_bytes, MAX_BLOCK_WEIGHT);
    std::atomic<bool> interrupt{false};
    const auto check = [&](CNode& from, const CBlockHeader& candidate, bool historical)
        EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
        for (const bool compact : {false, true}) {
            for (const bool witness : {false, true}) {
                CDataStream payload{SER_NETWORK, PROTOCOL_VERSION};
                payload << candidate;
                if (compact) {
                    payload << uint64_t{0};
                    WriteCompactSize(payload, 0); // No short transaction IDs.
                }
                WriteCompactSize(payload, witness ? 1 : 2);
                if (compact) WriteCompactSize(payload, 0); // First prefilled transaction.
                if (witness) {
                    payload << tx;
                } else {
                    payload << base;
                    if (compact) WriteCompactSize(payload, 0); // Next consecutive transaction.
                    payload << next;
                }
                payload.resize(payload.size() - sizeof(tx.nLockTime));
                // Only an admitted historical response reaches EOF for either
                // excess: both bodies fit the unchanged allocation allowance.
                BOOST_CHECK_EXCEPTION(m_node.peerman->ProcessMessage(
                    from, compact ? NetMsgType::CMPCTBLOCK : NetMsgType::BLOCK, payload,
                    GetTime<std::chrono::microseconds>(), interrupt), std::ios_base::failure,
                    HasReason(historical ? "end of data" : "transaction decode budget exceeded"));
            }
        }
    };
    auto unknown{header};
    ++unknown.nNonce;
    check(node, unknown, false);
    check(node, header, false);
    BOOST_REQUIRE(!m_node.peerman->FetchBlock(node.GetId(), *index).has_value());
    check(other, header, false);
    check(node, header, true);
    {
        LOCK(cs_main);
        index->nStatus = (index->nStatus & ~BLOCK_VALID_MASK) | BLOCK_VALID_UNKNOWN;
    }
    check(node, header, false);
    {
        LOCK(cs_main);
        index->RaiseValidity(BLOCK_VALID_TREE);
    }

    // An admitted compact response uses the same historical weight allowance,
    // with its requested transaction count checked before the body is decoded.
    CBlock advertised{*blocks.front()};
    advertised.vtx = {MakeTransactionRef(base), MakeTransactionRef(next)};
    struct MissingTransactions : CBlockHeaderAndShortTxIDs {
        explicit MissingTransactions(const CBlock& block) : CBlockHeaderAndShortTxIDs(block)
        {
            prefilledtxn.clear();
            shorttxids.clear();
            for (const auto& transaction : block.vtx) {
                shorttxids.push_back(GetShortID(transaction->GetWitnessHash()));
            }
        }
    };
    CDataStream compact{SER_NETWORK, PROTOCOL_VERSION};
    compact << MissingTransactions{advertised};
    BOOST_CHECK_NO_THROW(m_node.peerman->ProcessMessage(
        node, NetMsgType::CMPCTBLOCK, compact, GetTime<std::chrono::microseconds>(), interrupt));
    {
        LOCK(node.cs_vSend);
        const auto it{std::find_if(node.vSendMsg.rbegin(), node.vSendMsg.rend(),
            [](const auto& message) { return message.m_type == NetMsgType::GETBLOCKTXN; })};
        BOOST_REQUIRE(it != node.vSendMsg.rend());
        CDataStream sent{it->data, SER_NETWORK, PROTOCOL_VERSION};
        BlockTransactionsRequest request;
        sent >> request;
        BOOST_REQUIRE(request.blockhash == header.GetHash());
        const std::vector<uint16_t> missing{0, 1};
        BOOST_REQUIRE(request.indexes == missing);
    }
    const auto reply = [&] {
        CDataStream payload{SER_NETWORK, PROTOCOL_VERSION};
        payload << header.GetHash();
        WriteCompactSize(payload, 2);
        payload << base << next;
        payload.resize(payload.size() - sizeof(next.nLockTime));
        return payload;
    };
    CDataStream wrong_peer{reply()};
    const auto unread{wrong_peer.size()};
    BOOST_CHECK_NO_THROW(m_node.peerman->ProcessMessage(
        other, NetMsgType::BLOCKTXN, wrong_peer, GetTime<std::chrono::microseconds>(), interrupt));
    BOOST_CHECK_EQUAL(wrong_peer.size(), unread);
    consensus.nNEVMStartBlock = index->nHeight;
    CDataStream current{reply()};
    BOOST_CHECK_EXCEPTION(m_node.peerman->ProcessMessage(
        node, NetMsgType::BLOCKTXN, current, GetTime<std::chrono::microseconds>(), interrupt),
        std::ios_base::failure, HasReason("transaction decode budget exceeded"));
    consensus.nNEVMStartBlock = 100;
    CDataStream historical{reply()};
    BOOST_CHECK_EXCEPTION(m_node.peerman->ProcessMessage(
        node, NetMsgType::BLOCKTXN, historical, GetTime<std::chrono::microseconds>(), interrupt),
        std::ios_base::failure, HasReason("end of data"));

    // This complete fixture exercises decoding plus context-free block checks;
    // it does not assert UTXO connection or tip advancement for synthetic spends.
    CBlock complete{*blocks.front()};
    for (uint32_t i = 0; i < 10; ++i) {
        CMutableTransaction transaction{base};
        transaction.vin.front().prevout.n = i;
        complete.vtx.push_back(MakeTransactionRef(std::move(transaction)));
    }
    complete.hashMerkleRoot = BlockMerkleRoot(complete);
    const auto complete_bytes{GetSerializeSize(complete, PROTOCOL_VERSION)};
    BOOST_REQUIRE_GT(complete_bytes, MAX_BLOCK_WEIGHT);
    BOOST_REQUIRE_LT(complete_bytes, MAX_BLOCK_SERIALIZED_SIZE);
    BOOST_REQUIRE_LT(complete.GetBlockTime(), consensus.nNEVMStartTime);
    CDataStream normal{SER_NETWORK, PROTOCOL_VERSION};
    normal << complete;
    CBlock rejected;
    BOOST_CHECK_EXCEPTION(node::TxMessageReader{normal} >> rejected, std::ios_base::failure,
                          HasReason("transaction decode budget exceeded"));
    CDataStream full{SER_NETWORK, PROTOCOL_VERSION};
    full << complete;
    CBlock decoded;
    node::TxReadLimits limits;
    limits.committed = MAX_BLOCK_SERIALIZED_SIZE;
    limits.weight = size_t{MAX_BLOCK_SERIALIZED_SIZE} * WITNESS_SCALE_FACTOR;
    BOOST_CHECK_EQUAL(limits.allocation, node::TxReadLimits{}.allocation);
    node::TxMessageReader reader{full, limits};
    BOOST_CHECK_NO_THROW(reader >> decoded);
    BOOST_CHECK(full.empty());
    BOOST_REQUIRE_EQUAL(decoded.vtx.size(), complete.vtx.size());
    BOOST_CHECK(decoded.GetHash() == complete.GetHash());
    BlockValidationState state;
    BOOST_CHECK(CheckBlock(decoded, state, consensus, false, true));
}

BOOST_AUTO_TEST_CASE(shutdown_waits_for_scheduler_peer_snapshots)
{
    CheckShutdownWaitsForSnapshots(m_node, false);
}

BOOST_AUTO_TEST_CASE(shutdown_waits_for_unregistered_validation_peer_snapshots)
{
    CheckShutdownWaitsForSnapshots(m_node, true);
}

BOOST_AUTO_TEST_CASE(shutdown_destroys_reinstalled_overlay_before_peer_finalization)
{
    CheckShutdownWaitsForSnapshots(m_node, true, ShutdownOverlayMode::DELAYED_REINSTALL);
}

BOOST_AUTO_TEST_CASE(shutdown_destroys_empty_overlay_before_peer_finalization)
{
    CheckShutdownWaitsForSnapshots(m_node, false, ShutdownOverlayMode::EMPTY);
}

// SYSCOIN: BEGIN fork-only bounded admission and failover tests for PQ
// certificates, paged governance relay, and masternode connection roles.
BOOST_AUTO_TEST_CASE(masternode_connection_status_is_role_exact)
{
    in_addr ipv4_addr;
    ipv4_addr.s_addr = 0xa0b0c0ff;
    const CAddress address{CService{ipv4_addr, 7799}, NODE_NETWORK};
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    BOOST_REQUIRE(connman.ReserveTestOutboundAddress(address));
    BOOST_CHECK(!connman.ReserveTestOutboundAddress(address));
    connman.ReleaseTestOutboundAddress(address);

    auto* node = new CNode{
        /*id=*/1000, /*sock=*/nullptr, address,
        /*nKeyedNetGroupIn=*/1, /*nLocalHostNonceIn=*/1, CAddress{},
        /*addrNameIn=*/std::string{},
        ConnectionType::OUTBOUND_FULL_RELAY,
        /*inbound_onion=*/false};
    connman.AddTestNode(*node);
    BOOST_CHECK(!connman.ReserveTestOutboundAddress(address));

    BOOST_CHECK(connman.GetMasternodeConnectionStatus(address) ==
                CConnman::MasternodeConnectionStatus::ORDINARY);
    node->m_masternode_connection = true;
    BOOST_CHECK(connman.GetMasternodeConnectionStatus(address) ==
                CConnman::MasternodeConnectionStatus::DEDICATED);
    node->fDisconnect = true;
    BOOST_CHECK(connman.GetMasternodeConnectionStatus(address) ==
                CConnman::MasternodeConnectionStatus::DISCONNECTING);
    node->fDisconnect = false;

    // Exact-address uniqueness is a security invariant. If another caller
    // violates it, fail closed instead of selecting an arbitrary role.
    auto* duplicate = new CNode{
        /*id=*/1001, /*sock=*/nullptr, address,
        /*nKeyedNetGroupIn=*/1, /*nLocalHostNonceIn=*/2, CAddress{},
        /*addrNameIn=*/std::string{},
        ConnectionType::MANUAL,
        /*inbound_onion=*/false};
    connman.AddTestNode(*duplicate);
    BOOST_CHECK(connman.GetMasternodeConnectionStatus(address) ==
                CConnman::MasternodeConnectionStatus::DISCONNECTING);

    connman.ClearTestNodes();
    BOOST_CHECK(connman.GetMasternodeConnectionStatus(address) ==
                CConnman::MasternodeConnectionStatus::NONE);
}

BOOST_AUTO_TEST_CASE(fallback_connection_retirement_preserves_shared_and_preexisting_peers)
{
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const uint256 group{uint256S("a1")}, other_group{uint256S("a2")};
    const uint256 first{uint256S("b1")}, second{uint256S("b2")}, next{uint256S("b3")};
    connman.SetMasternodeQuorumNodes(group, {first, second}, {first});
    BOOST_CHECK(connman.IsTestMasternodeFallbackOnly(first));
    BOOST_CHECK(!connman.IsTestMasternodeFallbackOnly(second));
    std::vector<CNode*> peers;
    const auto add = [&](ConnectionType type, const uint256& owner, bool probe = false) {
        in_addr ipv4_addr;
        ipv4_addr.s_addr = 0xa0b0c000 + peers.size();
        auto* peer = new CNode{1100 + static_cast<NodeId>(peers.size()), nullptr,
            CAddress{CService{ipv4_addr, 7799}, NODE_NETWORK},
            1, peers.size() + 1, CAddress{}, std::string{}, type, false};
        peer->m_masternode_connection = true;
        peer->m_masternode_probe_connection = probe;
        peer->m_masternode_fallback_identity = owner;
        connman.AddTestNode(*peer);
        peers.push_back(peer);
        return peer;
    };
    // The first is still authenticating; retirement must not wait for proof.
    auto* pending = add(ConnectionType::OUTBOUND_FULL_RELAY, first);
    auto* shared = add(ConnectionType::OUTBOUND_FULL_RELAY, second);
    shared->fSuccessfullyConnected = true;
    auto* existing = add(ConnectionType::OUTBOUND_FULL_RELAY, uint256{});
    auto* downgraded = add(ConnectionType::OUTBOUND_FULL_RELAY, first);
    downgraded->m_masternode_connection = false;
    auto* inbound = add(ConnectionType::INBOUND, first);
    auto* probe = add(ConnectionType::OUTBOUND_FULL_RELAY, first, true);
    auto* manual = add(ConnectionType::MANUAL, first);
    connman.SetMasternodeQuorumNodes(other_group, {first});
    BOOST_CHECK(!connman.IsTestMasternodeFallbackOnly(first));
    connman.SetMasternodeQuorumNodes(group, {next}, {next});
    BOOST_CHECK(!pending->fDisconnect);
    BOOST_CHECK(shared->fDisconnect);
    connman.RemoveMasternodeQuorumNodes(other_group);
    BOOST_CHECK(pending->fDisconnect);
    BOOST_CHECK(downgraded->fDisconnect);
    BOOST_CHECK(!existing->fDisconnect);
    BOOST_CHECK(!inbound->fDisconnect);
    BOOST_CHECK(!probe->fDisconnect);
    BOOST_CHECK(!manual->fDisconnect);
    connman.RemoveMasternodeQuorumNodes(group);
    connman.ClearTestNodes();
}

BOOST_AUTO_TEST_CASE(fallback_connection_authenticated_as_a_current_normal_peer_is_preserved)
{
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const uint256 fallback_group{uint256S("c5")}, normal_group{uint256S("c6")};
    const uint256 dialed_identity{uint256S("d5")}, authenticated_identity{uint256S("d6")};
    connman.SetMasternodeQuorumNodes(fallback_group, {dialed_identity}, {dialed_identity});
    in_addr ipv4_addr;
    ipv4_addr.s_addr = 0xa0b0c0ed;
    auto* peer = new CNode{1199, nullptr,
        CAddress{CService{ipv4_addr, 7799}, NODE_NETWORK},
        1, 1, CAddress{}, std::string{}, ConnectionType::OUTBOUND_FULL_RELAY, false};
    peer->m_masternode_connection = true;
    peer->m_masternode_fallback_identity = dialed_identity;
    peer->fSuccessfullyConnected = true;
    // A service reassignment while the dial was in flight can authenticate a
    // different current owner. MNAUTH publishes that identity through here.
    peer->SetVerifiedMasternode(authenticated_identity, uint256S("e5"), 1);
    connman.AddTestNode(*peer);
    connman.SetMasternodeQuorumNodes(normal_group, {authenticated_identity});
    connman.RemoveMasternodeQuorumNodes(fallback_group);
    BOOST_CHECK(!peer->fDisconnect);
    connman.RemoveMasternodeQuorumNodes(normal_group);
    BOOST_CHECK(peer->fDisconnect);
    connman.ClearTestNodes();
}

BOOST_AUTO_TEST_CASE(fallback_connection_finishing_after_context_expiry_is_retired)
{
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const uint256 group{uint256S("c1")}, identity{uint256S("d1")};
    connman.SetMasternodeQuorumNodes(group, {identity}, {identity});
    BOOST_REQUIRE(connman.IsTestMasternodeFallbackOnly(identity));
    // The connector captured this intent, then blocked opening its socket.
    connman.RemoveMasternodeQuorumNodes(group);
    in_addr ipv4_addr;
    ipv4_addr.s_addr = 0xa0b0c0ee;
    auto* peer = new CNode{1200, nullptr,
        CAddress{CService{ipv4_addr, 7799}, NODE_NETWORK},
        1, 1, CAddress{}, std::string{}, ConnectionType::OUTBOUND_FULL_RELAY, false};
    peer->m_masternode_connection = true;
    peer->m_masternode_fallback_identity = identity;
    connman.AddTestNode(*peer);
    // This is the same post-publication guard used by the real connector.
    connman.RetireTestMasternodeFallbackConnections();
    BOOST_CHECK(peer->fDisconnect);
    connman.ClearTestNodes();
}

BOOST_AUTO_TEST_CASE(cinv_pq_chainlock_command)
{
    const CInv inv(MSG_CLSIG, uint256::ONEV);
    BOOST_CHECK_EQUAL(inv.GetCommand(), NetMsgType::CLSIG);
    BOOST_CHECK_EQUAL(
        inv.ToString(),
        strprintf("%s %s", NetMsgType::CLSIG, uint256::ONEV.ToString()));
    const CInv audit_inv(MSG_PQPOSECERT, uint256::ONEV);
    BOOST_CHECK_EQUAL(audit_inv.GetCommand(), NetMsgType::PQPOSECERT);
    BOOST_CHECK_EQUAL(
        audit_inv.ToString(),
        strprintf("%s %s", NetMsgType::PQPOSECERT,
                  uint256::ONEV.ToString()));
    BOOST_CHECK(audit_inv.IsGenTxMsg());
    BOOST_CHECK(!IsActualTransactionInv(inv));
    BOOST_CHECK(IsActualTransactionInv(CInv{MSG_TX, uint256::ONEV}));
    BOOST_CHECK(IsActualTransactionInv(CInv{MSG_WTX, uint256::ONEV}));
    BOOST_CHECK(IsActualTransactionInv(CInv{MSG_WITNESS_TX, uint256::ONEV}));
    BOOST_CHECK(!SupportsPQChainLocks(PQ_MNAUTH_PROTO_VERSION - 1));
    BOOST_CHECK(SupportsPQChainLocks(PQ_MNAUTH_PROTO_VERSION));
}

BOOST_AUTO_TEST_CASE(pq_certificate_inv_batch_is_bounded)
{
    std::vector<CInv> inventory{
        {MSG_CLSIG, uint256{1}},
        {MSG_CLSIG, uint256{2}},
        {MSG_PQPOSECERT, uint256{3}},
        {MSG_PQPOSECERT, uint256{4}},
        {MSG_TX, uint256{5}},
    };
    BOOST_CHECK(!HasTooManyPQCertificateInvs(inventory));

    // The two certificate families use independent request trackers, but no
    // peer may turn either one into a MAX_INV_SZ batch of database probes.
    inventory.emplace_back(MSG_CLSIG, uint256{6});
    BOOST_CHECK(HasTooManyPQCertificateInvs(inventory));
    inventory.back() = CInv{MSG_PQPOSECERT, uint256{6}};
    BOOST_CHECK(HasTooManyPQCertificateInvs(inventory));

    std::vector<CInv> duplicate_flood(
        GetMaxInv(), CInv{MSG_PQPOSECERT, uint256{7}});
    BOOST_CHECK(HasTooManyPQCertificateInvs(duplicate_flood));
}

BOOST_AUTO_TEST_CASE(payment_audit_kill_switch_allows_only_required_fetch)
{
    BOOST_CHECK(ShouldRequestPaymentAuditCertificate(
        /*operational=*/true, /*required_dependency=*/false,
        /*initial_block_download=*/false));
    BOOST_CHECK(ShouldRequestPaymentAuditCertificate(
        /*operational=*/false, /*required_dependency=*/true,
        /*initial_block_download=*/true));
    BOOST_CHECK(!ShouldRequestPaymentAuditCertificate(
        /*operational=*/false, /*required_dependency=*/false,
        /*initial_block_download=*/false));
    BOOST_CHECK(!ShouldRequestPaymentAuditCertificate(
        /*operational=*/true, /*required_dependency=*/false,
        /*initial_block_download=*/true));
    BOOST_CHECK(!ShouldProcessPQCertificateAnnouncement(
        /*peer_already_knows=*/true, /*required_dependency=*/false));
    BOOST_CHECK(ShouldProcessPQCertificateAnnouncement(
        /*peer_already_knows=*/true, /*required_dependency=*/true));
}

BOOST_AUTO_TEST_CASE(pq_descriptor_downloads_assign_one_source_and_repair)
{
    using namespace std::chrono_literals;
    using Response = ChainLockDescriptorDownloads::Response;
    ChainLockDescriptorDownloads downloads;
    std::map<NodeId, size_t> cursors;
    llmq::pq::ChainLockRelayAvailability local, remote;
    const uint256 roster{9};
    local.roster_ids[2] = roster;
    remote.roster_ids[0] = roster; // Different slots across a rotation.
    llmq::pq::SetQuorumMember(local.members[2], 0);
    for (uint16_t member{0}; member <= 18; ++member) llmq::pq::SetQuorumMember(remote.members[0], member);
    const auto first{downloads.Assign(1, local, remote, 0s, cursors[1])};
    const auto second{downloads.Assign(2, local, remote, 0s, cursors[2])};
    BOOST_REQUIRE(first && second);
    BOOST_CHECK(first->IsValid());
    BOOST_CHECK(second->IsValid());
    BOOST_CHECK_EQUAL(GetSerializeSize(*first, PROTOCOL_VERSION), 82U);
    for (uint16_t i{0}; i <= 18; ++i) {
        BOOST_CHECK_EQUAL(llmq::pq::IsQuorumMemberSet(first->members, i), i >= 1 && i <= 16);
        BOOST_CHECK_EQUAL(llmq::pq::IsQuorumMemberSet(second->members, i), i == 17 || i == 18);
    }
    BOOST_CHECK(!downloads.Assign(3, local, remote, 0s, cursors[3]));
    BOOST_CHECK(downloads.Received(2, roster, 1, 1s) == Response::UNREQUESTED);
    BOOST_CHECK(downloads.Received(2, uint256{4}, 17, 1s) == Response::UNREQUESTED);
    BOOST_CHECK(downloads.Received(2, roster, 17, 1s) == Response::PARTIAL);
    BOOST_CHECK(downloads.Received(2, roster, 17, 1s) == Response::UNREQUESTED);
    BOOST_CHECK(downloads.Received(2, roster, 18, 1s) == Response::COMPLETE);
    llmq::pq::SetQuorumMember(local.members[2], 17);
    llmq::pq::SetQuorumMember(local.members[2], 18);
    const auto replacement{downloads.Assign(3, local, remote, downloads.TIMEOUT, cursors[3])};
    BOOST_REQUIRE(replacement);
    BOOST_CHECK(replacement->members == first->members);
    BOOST_CHECK(downloads.Received(1, roster, 1, downloads.TIMEOUT) == Response::UNREQUESTED);
    downloads.Release(3);
    BOOST_CHECK(downloads.Assign(4, local, remote, downloads.TIMEOUT, cursors[4]));
}

BOOST_AUTO_TEST_CASE(pq_descriptor_downloads_progress_past_an_unserved_batch)
{
    using namespace std::chrono_literals;
    ChainLockDescriptorDownloads downloads;
    size_t cursor{0};
    llmq::pq::ChainLockRelayAvailability local, remote;
    local.roster_ids[0] = remote.roster_ids[0] = uint256{7};
    local.roster_ids[1] = remote.roster_ids[1] = uint256{8};
    for (unsigned i{0}; i < ChainLockDescriptorRequest::MAX_MEMBERS + 1; ++i) llmq::pq::SetQuorumMember(remote.members[0], i);
    llmq::pq::SetQuorumMember(remote.members[1], 399);
    const auto stalled{downloads.Assign(1, local, remote, 0s, cursor)};
    BOOST_REQUIRE(stalled && stalled->roster_id == local.roster_ids[0]);
    BOOST_CHECK(!llmq::pq::IsQuorumMemberSet(stalled->members, 16));
    const auto retry_time{downloads.TIMEOUT + downloads.RETRY_DELAY};
    const auto next_member{downloads.Assign(1, local, remote, retry_time, cursor)};
    BOOST_REQUIRE(next_member && next_member->roster_id == local.roster_ids[0]);
    BOOST_CHECK(llmq::pq::IsQuorumMemberSet(next_member->members, 16));
    BOOST_CHECK(downloads.Received(1, local.roster_ids[0], 16, retry_time) == ChainLockDescriptorDownloads::Response::COMPLETE);
    llmq::pq::SetQuorumMember(local.members[0], 16);
    const auto next_roster{downloads.Assign(1, local, remote, retry_time, cursor)};
    BOOST_REQUIRE(next_roster && next_roster->roster_id == local.roster_ids[1]);
    BOOST_CHECK(llmq::pq::IsQuorumMemberSet(next_roster->members, 399));
    BOOST_CHECK(downloads.Received(1, local.roster_ids[1], 399, retry_time) == ChainLockDescriptorDownloads::Response::COMPLETE);
    llmq::pq::SetQuorumMember(local.members[1], 399);
    const auto repair{downloads.Assign(1, local, remote, retry_time, cursor)};
    BOOST_REQUIRE(repair && repair->roster_id == stalled->roster_id);
    BOOST_CHECK(repair->members == stalled->members);
}

BOOST_AUTO_TEST_CASE(pq_descriptor_downloads_bound_source_count_and_request_size)
{
    using namespace std::chrono_literals;
    ChainLockDescriptorDownloads downloads;
    std::map<NodeId, size_t> cursors;
    llmq::pq::ChainLockRelayAvailability local, remote;
    local.roster_ids[0] = remote.roster_ids[0] = uint256{1};
    remote.members[0].fill(0xff);
    for (size_t i{0}; i < downloads.MAX_SOURCES; ++i) {
        BOOST_REQUIRE(downloads.Assign(i, local, remote, 0s, cursors[i]));
    }
    BOOST_CHECK(!downloads.Assign(100, local, remote, 1s, cursors[100]));
    BOOST_CHECK(downloads.Assign(100, local, remote, downloads.TIMEOUT, cursors[100]));
    ChainLockDescriptorRequest request{uint256{1}, {}};
    BOOST_CHECK(!request.IsValid());
    for (unsigned i{0}; i < request.MAX_MEMBERS; ++i) llmq::pq::SetQuorumMember(request.members, i);
    BOOST_CHECK(request.IsValid());
    llmq::pq::SetQuorumMember(request.members, request.MAX_MEMBERS);
    BOOST_CHECK(!request.IsValid());
    request.roster_id.SetNull();
    llmq::pq::ClearQuorumMember(request.members, request.MAX_MEMBERS);
    BOOST_CHECK(!request.IsValid());
}

BOOST_AUTO_TEST_CASE(pq_chainlock_request_admission_is_bounded)
{
    ChainLockRequestTracker tracker;
    const NodeId first_peer{10};
    const NodeId second_peer{11};
    const uint256 first{1};
    const uint256 second{2};
    const uint256 excess{3};
    const auto now{std::chrono::microseconds{100}};
    const auto expiry{std::chrono::microseconds{200}};

    BOOST_CHECK(tracker.Announce(first_peer, first));
    BOOST_CHECK(tracker.Announce(first_peer, first));
    BOOST_CHECK(tracker.Announce(first_peer, second));
    BOOST_CHECK(!tracker.Announce(first_peer, excess));
    BOOST_CHECK_EQUAL(tracker.Count(first_peer), 2U);
    BOOST_CHECK(tracker.Announce(second_peer, first));

    const auto requested{tracker.Request(first_peer, now, expiry)};
    BOOST_REQUIRE(requested);
    BOOST_CHECK(*requested == first);
    BOOST_CHECK(tracker.IsRequested(first_peer, first));
    BOOST_CHECK(!tracker.Request(second_peer, now, expiry));

    tracker.ReceivedResponse(first_peer, first);
    BOOST_CHECK(!tracker.IsRequested(first_peer, first));

    // A response rotates this logical ID behind other unattempted IDs at the
    // same trust level. This prevents one Sybil-corroborated fake ID from
    // retaining the public lane forever.
    const auto next{tracker.Request(first_peer, now, expiry)};
    BOOST_REQUIRE(next);
    BOOST_CHECK(*next == second);
    tracker.ReceivedResponse(first_peer, second);

    const auto alternate{tracker.Request(second_peer, now, expiry)};
    BOOST_REQUIRE(alternate);
    BOOST_CHECK(*alternate == first);
    tracker.Forget(first);
    BOOST_CHECK_EQUAL(tracker.Count(second_peer), 0U);
    BOOST_CHECK(!tracker.RequestedBy(second_peer));
}

BOOST_AUTO_TEST_CASE(
    payment_audit_local_dependency_does_not_cooldown_exact_provider)
{
    const NodeId peer{12};
    const uint256 audit_id{uint256S("12")};
    const auto now{std::chrono::microseconds{100}};
    const auto expiry{std::chrono::microseconds{200}};

    ChainLockRequestTracker deferred;
    BOOST_REQUIRE(deferred.Announce(
        peer, audit_id,
        ChainLockRequestTracker::SourcePriority::AUTHENTICATED_OUTBOUND,
        /*required=*/true));
    BOOST_REQUIRE(deferred.Request(peer, now, expiry));
    deferred.ReceivedResponse(peer, audit_id);
    BOOST_REQUIRE(deferred.Announce(
        peer, audit_id,
        ChainLockRequestTracker::SourcePriority::AUTHENTICATED_OUTBOUND,
        /*required=*/true));
    BOOST_CHECK(deferred.Request(peer, now, expiry));

    ChainLockRequestTracker failed;
    BOOST_REQUIRE(failed.Announce(
        peer, audit_id,
        ChainLockRequestTracker::SourcePriority::AUTHENTICATED_OUTBOUND,
        /*required=*/true));
    BOOST_REQUIRE(failed.Request(peer, now, expiry));
    BOOST_REQUIRE(failed.ReceivedFailure(peer, audit_id, now));
    BOOST_REQUIRE(failed.Announce(
        peer, audit_id,
        ChainLockRequestTracker::SourcePriority::AUTHENTICATED_OUTBOUND,
        /*required=*/true));
    BOOST_CHECK(!failed.Request(peer, now, expiry));
}

BOOST_AUTO_TEST_CASE(pq_chainlock_request_timeout_and_disconnect_cleanup)
{
    ChainLockRequestTracker tracker;
    const NodeId stale_peer{20};
    const NodeId fallback_peer{21};
    const uint256 logical_id{9};
    const auto now{std::chrono::microseconds{100}};
    const auto expiry{std::chrono::microseconds{200}};

    BOOST_REQUIRE(tracker.Announce(stale_peer, logical_id));
    BOOST_REQUIRE(tracker.Announce(fallback_peer, logical_id));
    BOOST_REQUIRE(tracker.Request(stale_peer, now, expiry));

    std::vector<ChainLockRequestTracker::InFlight> expired;
    const auto fallback{tracker.Request(
        fallback_peer, expiry, std::chrono::microseconds{300}, &expired)};
    BOOST_REQUIRE_EQUAL(expired.size(), 1U);
    BOOST_CHECK_EQUAL(expired.front().peer, stale_peer);
    BOOST_CHECK(expired.front().logical_id == logical_id);
    BOOST_REQUIRE(fallback);
    BOOST_CHECK(*fallback == logical_id);
    BOOST_CHECK_EQUAL(tracker.Count(stale_peer), 0U);

    BOOST_REQUIRE(tracker.Announce(stale_peer, logical_id));
    BOOST_CHECK(!tracker.Request(
        stale_peer, expiry, std::chrono::microseconds{400}));

    tracker.DisconnectedPeer(fallback_peer, expiry);
    tracker.DisconnectedPeer(stale_peer, expiry);
    BOOST_CHECK_EQUAL(tracker.Size(), 0U);
}

BOOST_AUTO_TEST_CASE(pq_chainlock_disconnect_forgets_last_queued_attempt)
{
    ChainLockRequestTracker tracker;
    const uint256 first{1}, second{2};
    BOOST_REQUIRE(tracker.Announce(1, first));
    BOOST_REQUIRE(tracker.Announce(2, first));
    BOOST_REQUIRE(tracker.Request(1, 100us, 200us) == first);
    BOOST_REQUIRE(tracker.ReceivedFailure(1, first, 110us));
    tracker.DisconnectedPeer(2, 120us);

    // Once the last queued supplier disconnects, a fresh offer competes
    // normally. A stranded retry marker would incorrectly prefer the later ID.
    BOOST_REQUIRE(tracker.Announce(3, first));
    BOOST_REQUIRE(tracker.Announce(4, second));
    BOOST_CHECK(tracker.Request(3, 130us, 230us) == first);
}

BOOST_AUTO_TEST_CASE(pq_chainlock_requests_keep_each_peers_witness_and_coverage)
{
    using namespace llmq::pq;
    const auto context{ChainLockStoreTestContextFactory::CreateDurable(uint256{1}, {}, {})};
    BOOST_REQUIRE(context);
    ChainLockRelayCache cache;
    cache.SetRosters(context->RosterSetPtr());
    const auto cold{cache.Snapshot()};
    BOOST_REQUIRE(cold);

    ChainLockAnnouncement first;
    first.logical_id = uint256{9};
    first.witness_id = uint256{10};
    first.height = 2315;
    first.block_hash = uint256{11};
    first.quorum_context_hash = uint256{12};
    first.selected_quorum_mask = 7;
    for (size_t slot{0}; slot < REQUIRED_QUORUMS; ++slot) {
        for (size_t member{0}; member < QUORUM_THRESHOLD; ++member) {
            SetQuorumMember(first.signer_bitmaps[slot], member);
        }
    }
    BOOST_REQUIRE(first.IsStructurallyValid());
    auto second{first};
    second.witness_id = uint256{20};
    const NodeId peer{20}, replacement{21};
    const auto priority{ChainLockRequestTracker::SourcePriority::OUTBOUND};
    // SYSCOIN: Merely reaching the offered height does not make a tip
    // certificate usable while the chain is still authenticating its history.
    ChainLockRequestTracker replay;
    BOOST_REQUIRE(replay.Announce(peer, first.logical_id, priority, false, {}, 0, &first));
    const std::chrono::steady_clock::time_point start{};
    BOOST_CHECK(replay.PrioritizeRequiredDuringSync(uint256{1}, start));
    BOOST_CHECK(replay.PrioritizeRequiredDuringSync(uint256{2}, start + 9s));
    BOOST_CHECK(replay.PrioritizeRequiredDuringSync(uint256{2}, start + 10s));
    BOOST_CHECK(!replay.Request(peer, 1us, 10us, nullptr, /*required_only=*/true));
    BOOST_CHECK(!replay.PrioritizeRequiredDuringSync(uint256{2}, start + 19s));
    BOOST_CHECK(replay.Request(peer, 2us, 10us) == first.logical_id);

    ChainLockRequestTracker needed;
    BOOST_REQUIRE(needed.Announce(peer, first.logical_id, priority, false, {}, 0, &first));
    BOOST_CHECK(!needed.Request(peer, 1us, 10us, nullptr, /*required_only=*/true));
    BOOST_REQUIRE(needed.Announce(peer, first.logical_id, priority, true, {}, 0, &first));
    BOOST_CHECK(needed.Request(peer, 2us, 10us, nullptr, /*required_only=*/true) == first.logical_id);

    ChainLockRequestTracker tracker;
    BOOST_REQUIRE(tracker.Announce(peer, first.logical_id, priority, false, {}, 0, &first));
    BOOST_REQUIRE(tracker.Announce(replacement, second.logical_id, priority, false, {}, 0, &second));
    BOOST_REQUIRE(tracker.Request(peer, 100us, 200us));
    const auto request{tracker.GetRequest(peer)};
    BOOST_REQUIRE(request && request->offer);
    BOOST_CHECK(*request->offer == first);
    const auto cold_request{tracker.PrepareDataRequest(peer, first.logical_id, cold)};
    BOOST_REQUIRE(cold_request && cold_request->encoding == ChainLockDataRequest::FULL);

    // The second source can legitimately have a different witness for the
    // same ChainLock. A timed-out first request must not dictate its format.
    BOOST_REQUIRE(tracker.Request(replacement, 201us, 300us));
    BOOST_REQUIRE(tracker.PrepareDataRequest(replacement, second.logical_id, {}));
    const auto retry{tracker.GetRequest(replacement)};
    BOOST_REQUIRE(retry && retry->offer);
    BOOST_CHECK(*retry->offer == second);
    BOOST_CHECK(!retry->relay_snapshot);
    // The expired supplier can still deliver its one outstanding whole body.
    // Discarding that response must leave the replacement supplier's lease intact.
    BOOST_CHECK(!tracker.TakeCancelled(replacement, first.logical_id, 202us, false));
    BOOST_CHECK(!tracker.TakeCancelled(peer, uint256{99}, 202us, false));
    BOOST_CHECK(!tracker.TakeCancelled(peer, first.logical_id, 202us));
    BOOST_CHECK(!tracker.TakeCancelled(peer, first.logical_id, 202us, true));
    BOOST_CHECK(!tracker.TakeCancelled(peer, first.logical_id, 202us, false, &second.witness_id));
    BOOST_CHECK(tracker.TakeCancelled(peer, first.logical_id, 202us, false));
    BOOST_CHECK(!tracker.TakeCancelled(peer, first.logical_id, 202us, false));
    BOOST_CHECK(tracker.GetRequest(replacement) == retry);

    // A serving peer may replace W1 with W2 while the W1 request is in flight.
    // Its new offer cannot rewrite W1, and an exact miss permits one prompt retry.
    ChainLockRequestTracker updated;
    const auto advertise = [&](const ChainLockAnnouncement& offer) {
        return updated.Announce(peer, offer.logical_id, priority, false, {}, 0, &offer);
    };
    BOOST_REQUIRE(advertise(first));
    BOOST_REQUIRE(updated.Request(peer, 100us, 200us));
    BOOST_REQUIRE(advertise(second));
    BOOST_REQUIRE(updated.GetRequest(peer)->offer);
    BOOST_CHECK(*updated.GetRequest(peer)->offer == first);
    const auto first_request{updated.PrepareDataRequest(peer, first.logical_id, {})};
    BOOST_REQUIRE(first_request);
    BOOST_REQUIRE(updated.ReceivedUnavailable(peer, *first_request, 120us));
    BOOST_REQUIRE(updated.Request(peer, 121us, 221us));
    BOOST_CHECK(*updated.GetRequest(peer)->offer == second);
    auto third{first};
    third.witness_id = uint256{30};
    BOOST_REQUIRE(advertise(third));
    const auto second_request{updated.PrepareDataRequest(peer, second.logical_id, {})};
    BOOST_REQUIRE(second_request);
    BOOST_REQUIRE(updated.ReceivedUnavailable(peer, *second_request, 122us));
    BOOST_CHECK(!updated.Request(peer, 123us, 223us));

    ChainLockRequestTracker timed_out;
    BOOST_REQUIRE(timed_out.Announce(peer, first.logical_id, priority, false, {}, 0, &first));
    BOOST_REQUIRE(timed_out.Request(peer, 100us, 200us));
    BOOST_REQUIRE(timed_out.Announce(peer, second.logical_id, priority, false, {}, 0, &second));
    BOOST_CHECK(!timed_out.Request(peer, 200us, 300us));
    const auto retry_at{200us + ChainLockRequestTracker::SOURCE_FAILURE_COOLDOWN};
    BOOST_REQUIRE(timed_out.Request(peer, retry_at, retry_at + 100us));
    BOOST_REQUIRE(timed_out.GetRequest(peer)->offer);
    BOOST_CHECK(*timed_out.GetRequest(peer)->offer == second);

    ChainLockUploadTracker uploads;
    using Admission = ChainLockUploadTracker::WitnessAdmission;
    BOOST_REQUIRE(uploads.Announce(first.logical_id, first.witness_id));
    BOOST_REQUIRE(uploads.Announce(second.logical_id, second.witness_id));
    // An unsolicited witness receives one control reply, without a lookup or
    // use of either grant. A retired but previously offered W1 is looked up.
    BOOST_CHECK(uploads.ClaimWitness(first.logical_id, third.witness_id) == Admission::UNAVAILABLE);
    BOOST_CHECK(uploads.ChargeWitnessMiss(first.logical_id));
    BOOST_CHECK(uploads.ClaimWitness(first.logical_id, third.witness_id) == Admission::UNAUTHORIZED);
    BOOST_CHECK(uploads.ClaimWitness(first.logical_id, first.witness_id) == Admission::ACCEPTED);
    BOOST_CHECK(uploads.ChargeWitnessMiss(first.logical_id));
    BOOST_CHECK(!uploads.ChargeWitnessMiss(first.logical_id));
    // Both large payload credits remain after those small misses. Full and
    // compact share the same two credits, regardless of later witness changes.
    BOOST_CHECK(uploads.ClaimWitness(second.logical_id, second.witness_id) == Admission::ACCEPTED);
    BOOST_CHECK(uploads.ChargeWitnessUpload(second.logical_id));
    BOOST_REQUIRE(uploads.Announce(third.logical_id, third.witness_id));
    BOOST_CHECK(uploads.ClaimWitness(third.logical_id, third.witness_id) == Admission::ACCEPTED);
    BOOST_CHECK(uploads.ChargeWitnessUpload(third.logical_id));
    BOOST_CHECK(!uploads.Announce(first.logical_id, first.witness_id));
    BOOST_CHECK(!uploads.Reauthorize(first.logical_id));

    // Cheap misses on other announced IDs cannot retire payload history, even
    // when they evict the original authorization and fill the whole miss FIFO.
    for (size_t i{0}; i < ChainLockUploadTracker::MAX_UPLOAD_HISTORY; ++i) {
        const uint256 logical_id{static_cast<uint8_t>(100 + i)};
        BOOST_REQUIRE(uploads.Announce(logical_id, first.witness_id));
        BOOST_REQUIRE(uploads.ClaimWitness(logical_id, first.witness_id) == Admission::ACCEPTED);
        BOOST_REQUIRE(uploads.ChargeWitnessMiss(logical_id));
    }
    const uint256 pending_a{200}, pending_b{201};
    BOOST_REQUIRE(uploads.Announce(pending_a, first.witness_id));
    BOOST_REQUIRE(uploads.Announce(pending_b, second.witness_id));
    BOOST_CHECK(!uploads.Announce(first.logical_id, first.witness_id));
    BOOST_CHECK(!uploads.Reauthorize(first.logical_id));
    BOOST_CHECK(!uploads.ChargeWitnessUpload(first.logical_id));
    // Reannouncing the exhausted ID must leave both independent grants intact.
    BOOST_CHECK(uploads.ClaimWitness(pending_a, first.witness_id) == Admission::ACCEPTED);
    BOOST_CHECK(uploads.ClaimWitness(pending_b, second.witness_id) == Admission::ACCEPTED);

    ChainLockUploadTracker retained;
    BOOST_REQUIRE(retained.Announce(first.logical_id, first.witness_id));
    BOOST_REQUIRE(retained.Announce(second.logical_id, second.witness_id));
    BOOST_CHECK(retained.ClaimWitness(first.logical_id, first.witness_id) == Admission::ACCEPTED);
    BOOST_CHECK(retained.ChargeWitnessUpload(first.logical_id));
    BOOST_CHECK(retained.ClaimWitness(first.logical_id, first.witness_id) == Admission::UNAVAILABLE);
    BOOST_CHECK(retained.ChargeWitnessMiss(first.logical_id));
    BOOST_CHECK(retained.ClaimWitness(second.logical_id, second.witness_id) == Admission::ACCEPTED);
    BOOST_CHECK(retained.ChargeWitnessUpload(second.logical_id));

    ChainLockUploadTracker once_served;
    BOOST_REQUIRE(once_served.Announce(first.logical_id, first.witness_id));
    BOOST_REQUIRE(once_served.ClaimWitness(first.logical_id, first.witness_id) == Admission::ACCEPTED);
    BOOST_REQUIRE(once_served.ChargeWitnessUpload(first.logical_id));
    BOOST_REQUIRE(once_served.Announce(pending_a, first.witness_id));
    BOOST_REQUIRE(once_served.Announce(pending_b, second.witness_id));
    BOOST_CHECK(!once_served.Announce(first.logical_id, second.witness_id));
    BOOST_CHECK(once_served.ClaimWitness(pending_a, first.witness_id) == Admission::ACCEPTED);
    BOOST_CHECK(once_served.ClaimWitness(pending_b, second.witness_id) == Admission::ACCEPTED);
    // A subsequent exact poll can still spend the one remaining payload credit.
    BOOST_REQUIRE(once_served.Reauthorize(first.logical_id));
    BOOST_REQUIRE(once_served.Announce(first.logical_id, second.witness_id));
    BOOST_CHECK(once_served.ClaimWitness(first.logical_id, second.witness_id) == Admission::ACCEPTED);
    BOOST_CHECK(once_served.ChargeWitnessUpload(first.logical_id));
    BOOST_CHECK(!once_served.Reauthorize(first.logical_id));
}

BOOST_AUTO_TEST_CASE(pq_chainlock_socket_batches_only_adjacent_forwarded_shares)
{
    using namespace llmq::pq;
    class RecordingSocket final : public StaticContentsSock {
    public:
        RecordingSocket() : StaticContentsSock("") {}
        size_t max_write{0};
        mutable std::vector<uint8_t> sent;
        ssize_t Send(const void* buf, size_t len, int) const override
        {
            const size_t count{std::min(len, max_write)};
            const auto* begin{static_cast<const uint8_t*>(buf)};
            sent.insert(sent.end(), begin, begin + count);
            return count;
        }
    };
    auto socket{std::make_shared<RecordingSocket>()};
    CNode node{712, socket, CAddress{LookupNumeric("192.0.2.11", 8369), NODE_NETWORK}, 7, 12,
               CAddress{}, "", ConnectionType::OUTBOUND_FULL_RELAY, false};
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    const auto send = [&](const char* type, std::vector<uint8_t> bytes, bool forwarded) {
        CSerializedNetMsg message;
        message.m_type = type;
        message.data = std::move(bytes);
        message.m_forwarded_chainlock_share = forwarded;
        connman.PushMessage(&node, std::move(message));
    };
    const auto share = [](uint8_t id, uint16_t position, size_t size) {
        std::vector<uint8_t> bytes(size);
        bytes.front() = id;
        WriteLE16(bytes.data() + 32, position);
        return bytes;
    };
    send(NetMsgType::PING, std::vector<uint8_t>(8), false);
    const auto a{share(7, 1, DescriptorChainLockShare::WIRE_SIZE)};
    const auto b{share(7, 2, DescriptorChainLockShare::WIRE_SIZE)};
    const auto own{share(7, 3, CompactChainLockShare::WIRE_SIZE)};
    const auto repair{share(7, 4, CompactChainLockShare::WIRE_SIZE)};
    const auto next{share(8, 5, DescriptorChainLockShare::WIRE_SIZE)};
    send(NetMsgType::PQCLSHARE, a, true);
    send(NetMsgType::PQCLSHARE, b, true);
    send(NetMsgType::PQCLSHARE, own, false);
    send(NetMsgType::PQCLSHARE, repair, false);
    send(NetMsgType::PQCLSHARE, b, true);
    send(NetMsgType::PQCLSHARE, next, true);
    socket->max_write = 79;
    {
        LOCK(node.cs_vSend);
        size_t total{0};
        while (!node.vSendMsg.empty() || !std::get<0>(node.m_transport->GetBytesToSend(false)).empty()) {
            const size_t sent{connman.SocketSendData(node).first};
            BOOST_REQUIRE(sent > 0);
            total += sent;
            size_t queued{0};
            for (const auto& item : node.vSendMsg) queued += item.GetMemoryUsage();
            BOOST_CHECK_EQUAL(node.m_send_memusage, queued);
        }
        BOOST_CHECK_EQUAL(total, socket->sent.size());
        BOOST_CHECK_EQUAL(node.nSendBytes, total);
    }
    V1Transport receiver{node.GetId(), SER_NETWORK, PROTOCOL_VERSION};
    Span<const uint8_t> input{socket->sent};
    std::vector<CNetMessage> messages;
    while (!input.empty()) {
        BOOST_REQUIRE(receiver.ReceivedBytes(input));
        if (!receiver.ReceivedMessageComplete()) continue;
        bool rejected{false};
        messages.push_back(receiver.GetReceivedMessage({}, rejected));
        BOOST_REQUIRE(!rejected);
    }
    BOOST_REQUIRE_EQUAL(messages.size(), 6U);
    BOOST_CHECK_EQUAL(messages[0].m_type, NetMsgType::PING);
    BOOST_CHECK_EQUAL(messages[1].m_type, NetMsgType::PQCLBATCH);
    const auto unpacked{DecodeLiveShareBatch(MakeUCharSpan(messages[1].m_recv))};
    BOOST_REQUIRE(unpacked && unpacked->size() == 2);
    BOOST_CHECK(unpacked->at(0) == a && unpacked->at(1) == b);
    size_t index{2};
    for (const auto* expected : {&own, &repair, &b, &next}) {
        const auto& message{messages[index++]};
        BOOST_CHECK_EQUAL(message.m_type, NetMsgType::PQCLSHARE);
        const auto bytes{MakeUCharSpan(message.m_recv)};
        BOOST_CHECK_EQUAL_COLLECTIONS(bytes.begin(), bytes.end(), expected->begin(), expected->end());
    }
}

BOOST_AUTO_TEST_CASE(pq_chainlock_deferred_rows_survive_competing_statements)
{
    using namespace llmq::pq;
    CNode peer{713, nullptr, CAddress{LookupNumeric("192.0.2.13", 8369), NODE_NETWORK}, 7, 13,
               CAddress{}, "", ConnectionType::OUTBOUND_FULL_RELAY, false};
    const uint256 identity{77}, first{11}, other{12}, replacement{13};
    const SteadyClock::time_point now{std::chrono::seconds{100}};
    constexpr uint16_t positions{ACTIVE_QUORUMS * QUORUM_SIZE};
    peer.SetVerifiedMasternode(identity, uint256{1}, 1);
    ChainLockShareRef ref;
    peer.DeferForwardedShare(uint256{78}, other, {first, 0}, now);
    peer.DeferForwardedShare(identity, other, {first, positions}, now);
    BOOST_CHECK(!peer.HasDeferredShares(now));

    // Both statements can carry all four rosters, including identical signer positions.
    for (uint16_t pos{0}; pos < positions; ++pos) {
        peer.DeferForwardedShare(identity, other, {first, pos}, now);
        peer.DeferForwardedShare(identity, first, {other, pos}, now);
        peer.DeferForwardedShare(identity, other, {first, pos}, now);
    }
    BOOST_CHECK(!peer.TakeDeferredShare(uint256{78}, now, ref));
    for (uint16_t pos{0}; pos < positions; ++pos) {
        for (const auto& expected : {first, other}) {
            BOOST_REQUIRE(peer.TakeDeferredShare(identity, now, ref));
            BOOST_REQUIRE(ref.statement_logical_id == expected);
            BOOST_REQUIRE_EQUAL(ref.signer_position, pos);
        }
    }
    BOOST_CHECK(!peer.HasDeferredShares(now));
    BOOST_CHECK(!peer.TakeDeferredShare(identity, now, ref));

    // Keep the surviving statement even when its position in the pair changes.
    peer.DeferForwardedShare(identity, other, {first, 3}, now);
    peer.DeferForwardedShare(identity, first, {other, 4}, now);
    peer.DeferForwardedShare(identity, other, {replacement, 5}, now);
    std::set<uint256> remaining;
    while (peer.TakeDeferredShare(identity, now, ref)) remaining.insert(ref.statement_logical_id);
    const std::set<uint256> expected{other, replacement};
    BOOST_CHECK(remaining == expected);

    peer.DeferForwardedShare(identity, other, {replacement, 17}, now);
    const auto expiry{now + std::chrono::minutes{15}};
    BOOST_CHECK(peer.HasDeferredShares(expiry - std::chrono::seconds{1}));
    BOOST_CHECK(!peer.HasDeferredShares(expiry));
    BOOST_CHECK(!peer.TakeDeferredShare(identity, expiry, ref));
    peer.DeferForwardedShare(identity, other, {replacement, 18}, expiry);
    BOOST_REQUIRE(peer.TakeDeferredShare(identity, expiry, ref));
    BOOST_CHECK_EQUAL(ref.signer_position, 18U);
    BOOST_CHECK(!peer.TakeDeferredShare(identity, expiry, ref));

    peer.DeferForwardedShare(identity, first, {other, 19}, expiry);
    peer.SetVerifiedMasternode(identity, uint256{2}, 2);
    BOOST_CHECK(!peer.HasDeferredShares(expiry));
    peer.DeferForwardedShare(identity, first, {other, 20}, expiry);
    peer.SetVerifiedMasternode(uint256{78}, uint256{2}, 2);
    BOOST_CHECK(!peer.HasDeferredShares(expiry));
}

BOOST_AUTO_TEST_CASE(pq_chainlock_partial_request_formats_and_repair_credit)
{
    using namespace llmq::pq;
    using Admission = ChainLockUploadTracker::WitnessAdmission;
    const uint256 id{17}, witness{18};
    const ChainLockDataRequest whole{id, witness, ChainLockDataRequest::FULL, 11};
    BOOST_REQUIRE(whole.IsValid());
    BOOST_CHECK_EQUAL(GetSerializeSize(whole, PROTOCOL_VERSION), 73U);
    for (const auto encoding : {ChainLockDataRequest::PARTIAL_FULL, ChainLockDataRequest::PARTIAL_COMPACT}) {
        auto request{whole};
        request.encoding = encoding;
        BOOST_CHECK(!request.IsValid());
        SetQuorumMember(request.missing[1], 13);
        SetQuorumMember(request.missing[2], 9);
        BOOST_CHECK(request.IsValid());
        BOOST_CHECK_EQUAL(request.IsCompact(), encoding == ChainLockDataRequest::PARTIAL_COMPACT);
        CDataStream stream{SER_NETWORK, PROTOCOL_VERSION};
        stream << request;
        BOOST_CHECK_EQUAL(stream.size(), 273U);
        BOOST_CHECK_EQUAL(std::to_integer<unsigned>(stream[73 + BITMAP_SIZE + 1]), 1U << 5);
        BOOST_CHECK_EQUAL(std::to_integer<unsigned>(stream[73 + 2 * BITMAP_SIZE + 1]), 1U << 1);
        ChainLockDataRequest decoded;
        stream >> decoded;
        BOOST_REQUIRE(stream.empty());
        BOOST_CHECK(decoded.missing == request.missing);
        BOOST_CHECK(decoded.logical_id == id && decoded.witness_id == witness && decoded.attempt_id == 11);
        decoded.missing = {};
        BOOST_CHECK(!decoded.IsValid());
        BOOST_CHECK_EQUAL(decoded.encoding, encoding);
        for (std::size_t slot{0}; slot < REQUIRED_QUORUMS; ++slot) {
            for (std::size_t member{0}; member < QUORUM_THRESHOLD; ++member) SetQuorumMember(request.missing[slot], member);
        }
        BOOST_CHECK(!request.IsValid());
    }
    for (const bool partial_used_last_credit : {false, true}) {
        ChainLockUploadTracker uploads;
        if (partial_used_last_credit) {
            const uint256 previous{19};
            BOOST_REQUIRE(uploads.Announce(id, previous));
            BOOST_REQUIRE(uploads.ClaimWitness(id, previous) == Admission::ACCEPTED);
            BOOST_REQUIRE(uploads.ChargeWitnessUpload(id));
        }
        BOOST_REQUIRE(uploads.Announce(id, witness));
        BOOST_REQUIRE(uploads.ClaimWitness(id, witness) == Admission::ACCEPTED);
        BOOST_REQUIRE(uploads.ChargeWitnessUpload(id, &witness));
        // A later announcement can evict the original offer before the repair arrives.
        BOOST_REQUIRE(uploads.Announce(uint256{20}, uint256{21}));
        BOOST_REQUIRE(uploads.Announce(uint256{22}, uint256{23}));
        BOOST_CHECK(uploads.ClaimWitness(id, witness) == Admission::UNAUTHORIZED);
        BOOST_CHECK(uploads.ClaimWitness(id, uint256{24}, true) == Admission::UNAUTHORIZED);
        BOOST_CHECK(uploads.ClaimWitness(id, witness, true) ==
                    (partial_used_last_credit ? Admission::UNAVAILABLE : Admission::ACCEPTED));
        if (!partial_used_last_credit) BOOST_REQUIRE(uploads.ChargeWitnessUpload(id));
        BOOST_CHECK(uploads.ClaimWitness(id, witness, true) == Admission::UNAUTHORIZED);
        BOOST_CHECK(!uploads.ChargeWitnessUpload(id));
    }
}

BOOST_AUTO_TEST_CASE(pq_chainlock_partial_reserves_exact_full_repair)
{
    using Budget = ChainLockUploadRateLimiter::PartialAdmission;
    using Admission = ChainLockUploadTracker::WitnessAdmission;
    ChainLockUploadRateLimiter limiter;
    ChainLockUploadTracker uploads;
    const uint256 id{11}, witness{12}, other{13};
    constexpr NodeId peer{1}, neighbor{2};
    constexpr uint64_t group{3};
    BOOST_REQUIRE(limiter.Consume({}, group, 100us));
    BOOST_REQUIRE(uploads.Announce(id, witness));
    BOOST_REQUIRE(uploads.ClaimWitness(id, witness) == Admission::ACCEPTED);
    BOOST_REQUIRE(uploads.HasTwoPayloadCredits(id));
    BOOST_CHECK(limiter.AdmitPartial({}, group, 110us, peer, witness, uploads.HasTwoPayloadCredits(id), true) == Budget::FULL_ONLY);
    uploads.AllowFullRepair(id, witness);
    BOOST_CHECK(!limiter.Consume({}, group, 120us));
    bool held_for_repair{false};
    BOOST_CHECK(!limiter.Consume({}, group, 120us, neighbor, witness, &held_for_repair));
    BOOST_CHECK(held_for_repair);
    BOOST_CHECK(!limiter.Consume({}, group, 120us, peer, other));
    BOOST_CHECK(limiter.AdmitPartial({}, group, 120us, neighbor, witness, true, true) == Budget::DEFERRED);
    BOOST_REQUIRE(uploads.ClaimWitness(id, witness, true) == Admission::ACCEPTED);
    BOOST_REQUIRE(limiter.Consume({}, group, 130us, peer, witness));
    BOOST_REQUIRE(uploads.ChargeWitnessUpload(id));
    BOOST_CHECK(!uploads.HasTwoPayloadCredits(id));
    BOOST_CHECK(!limiter.Consume({}, group, 140us, peer, witness, &held_for_repair));
    BOOST_CHECK(!held_for_repair);

    const uint256 identity{14};
    // A partial served from a fresh bucket protects its remaining token,
    // even across links for one authenticated identity.
    BOOST_REQUIRE(limiter.AdmitPartial(identity, group, 110us, peer, witness, true, true) == Budget::PARTIAL);
    BOOST_CHECK(!limiter.Consume(identity, group + 1, 120us, neighbor, witness));
    BOOST_REQUIRE(limiter.Consume(identity, group + 1, 130us, peer, witness));
    BOOST_CHECK(!limiter.Consume(identity, group, 140us));

    // The per-witness limit independently requires FULL with one payload left.
    // Other traffic can consume only the spare token; an unused hold expires.
    BOOST_REQUIRE(limiter.AdmitPartial({}, group + 1, 110us, peer, witness, uploads.HasTwoPayloadCredits(id), true) == Budget::FULL_ONLY);
    BOOST_CHECK(limiter.Consume({}, group + 1, 120us));
    BOOST_CHECK(!limiter.Consume({}, group + 1, 130us));
    BOOST_CHECK(limiter.Consume({}, group + 1, 110us + ChainLockUploadRateLimiter::REPAIR_HOLD));
    BOOST_CHECK(!limiter.Consume({}, group + 1, 110us + ChainLockUploadRateLimiter::REPAIR_HOLD));

    // MNAUTH may finish between the two requests, with no tokens left in
    // the authenticated identity's bucket. Debit only the original hold.
    BOOST_REQUIRE(limiter.AdmitPartial({}, group + 2, 150us, peer, witness, true, true) == Budget::PARTIAL);
    BOOST_CHECK(limiter.Consume(identity, group + 2, 160us, peer, witness));
    BOOST_CHECK(!limiter.Consume({}, group + 2, 170us));
    BOOST_CHECK(!limiter.Consume(identity, group + 2, 170us));

    BOOST_REQUIRE(uploads.ChargeWitnessUpload(id));
    for (unsigned i{0}; i <= ChainLockUploadTracker::MAX_UPLOAD_HISTORY; ++i) {
        const uint256 declined{static_cast<uint8_t>(100 + i)};
        BOOST_REQUIRE(uploads.ChargeWitnessMiss(declined));
        uploads.AllowFullRepair(declined, witness);
    }
    BOOST_CHECK(!uploads.ChargeWitnessUpload(id));
}

BOOST_AUTO_TEST_CASE(pq_chainlock_unused_repairs_release_on_disconnect)
{
    using Budget = ChainLockUploadRateLimiter::PartialAdmission;
    ChainLockUploadRateLimiter limiter;
    const uint256 identity{20}, first{21}, second{22};
    constexpr NodeId owner{1}, neighbor{2};
    constexpr uint64_t group{3};
    // One connection can hold an ordinary group fallback and later one in
    // its authenticated bucket. A different connection owns the other group hold.
    BOOST_REQUIRE(limiter.AdmitPartial({}, group, 100us, owner, first, false, true) == Budget::FULL_ONLY);
    BOOST_REQUIRE(limiter.AdmitPartial({}, group, 110us, neighbor, second, false, true) == Budget::FULL_ONLY);
    BOOST_REQUIRE(limiter.AdmitPartial(identity, group, 120us, owner, first, true, true) == Budget::PARTIAL);
    limiter.ReleasePeerHolds(identity, group, owner);
    BOOST_CHECK(limiter.Consume({}, group, 130us));
    BOOST_CHECK(!limiter.Consume({}, group, 130us));
    BOOST_CHECK(limiter.Consume({}, group, 130us, neighbor, second));
    BOOST_CHECK(limiter.Consume(identity, group, 130us));
    BOOST_CHECK(!limiter.Consume(identity, group, 130us));

    ChainLockUploadTracker uploads;
    BOOST_REQUIRE(uploads.Announce(first));
    bool prepaid{false};
    BOOST_REQUIRE(uploads.ClaimInventoryUpload(first, &prepaid));
    BOOST_CHECK(!prepaid);
    BOOST_CHECK(uploads.HasTwoPayloadCredits(first));
    BOOST_REQUIRE(uploads.ChargeWitnessMiss(first));
    BOOST_REQUIRE(uploads.ChargeWitnessMiss(first));
    BOOST_CHECK(!uploads.HasWitnessMissCredit(first));
    BOOST_REQUIRE(limiter.Consume({}, group + 1, 140us));
    BOOST_CHECK(limiter.AdmitPartial({}, group + 1, 140us, owner, first, true, uploads.HasWitnessMissCredit(first)) == Budget::DEFERRED);
    BOOST_CHECK(limiter.Consume({}, group + 1, 140us));
    BOOST_REQUIRE(limiter.AdmitPartial({}, group + 2, 140us, owner, first, true, false) == Budget::PARTIAL);
    BOOST_CHECK(limiter.AdmitPartial({}, group + 2, 140us, owner, first, true, false) == Budget::DEFERRED);
    BOOST_CHECK(limiter.Consume({}, group + 2, 150us, owner, first));
}

BOOST_AUTO_TEST_CASE(pq_chainlock_higher_trust_source_gets_reserved_lane)
{
    ChainLockRequestTracker tracker;
    const NodeId inbound_attacker{30};
    const NodeId second_inbound{31};
    const NodeId honest_outbound{32};
    const uint256 fake_first{10};
    const uint256 fake_second{11};
    const uint256 real_chainlock{12};
    const auto now{std::chrono::microseconds{100}};
    const auto expiry{std::chrono::microseconds{200}};

    BOOST_REQUIRE(tracker.Announce(inbound_attacker, fake_first));
    BOOST_REQUIRE(tracker.Request(inbound_attacker, now, expiry));

    BOOST_REQUIRE(tracker.Announce(second_inbound, fake_second));
    BOOST_CHECK(!tracker.Request(second_inbound, now, expiry));

    BOOST_REQUIRE(tracker.Announce(
        honest_outbound, real_chainlock,
        ChainLockRequestTracker::SourcePriority::OUTBOUND));
    const auto preferred{
        tracker.Request(honest_outbound, now, expiry)};
    BOOST_REQUIRE(preferred);
    BOOST_CHECK(*preferred == real_chainlock);
    BOOST_CHECK(tracker.IsRequested(inbound_attacker, fake_first));
    BOOST_CHECK(tracker.IsRequested(honest_outbound, real_chainlock));
    BOOST_CHECK(!tracker.RequestedBy(second_inbound));
}

BOOST_AUTO_TEST_CASE(pq_chainlock_untrusted_sybil_cannot_consume_reserved_lane)
{
    ChainLockRequestTracker tracker;
    const NodeId first_attacker{33};
    const NodeId second_attacker{34};
    const NodeId corroborating_attacker{35};
    const NodeId honest_outbound{36};
    const uint256 first_fake{13};
    const uint256 corroborated_fake{14};
    const uint256 real_chainlock{15};
    const auto now{std::chrono::microseconds{100}};
    const auto expiry{std::chrono::microseconds{200}};

    BOOST_REQUIRE(tracker.Announce(first_attacker, first_fake));
    BOOST_REQUIRE(tracker.Request(first_attacker, now, expiry));

    // Independent inbound identities are not independent trust. A Sybil must
    // not consume the lane reserved for a node-selected or authenticated peer.
    BOOST_REQUIRE(tracker.Announce(second_attacker, corroborated_fake));
    BOOST_REQUIRE(tracker.Announce(corroborating_attacker,
                                   corroborated_fake));
    BOOST_CHECK(!tracker.Request(second_attacker, now, expiry));
    BOOST_CHECK(!tracker.Request(corroborating_attacker, now, expiry));

    BOOST_REQUIRE(tracker.Announce(
        honest_outbound, real_chainlock,
        ChainLockRequestTracker::SourcePriority::OUTBOUND));
    const auto requested{tracker.Request(honest_outbound, now, expiry)};
    BOOST_REQUIRE(requested);
    BOOST_CHECK(*requested == real_chainlock);
}

BOOST_AUTO_TEST_CASE(pq_chainlock_withholding_rotates_logical_ids_fairly)
{
    ChainLockRequestTracker tracker;
    const NodeId first_attacker{37};
    const NodeId honest_inbound{100};
    const uint256 fake{18};
    const uint256 real_chainlock{19};
    const auto now{std::chrono::microseconds{100}};
    const auto expiry{std::chrono::microseconds{200}};

    for (std::size_t i{0};
         i < ChainLockRequestTracker::MAX_ANNOUNCERS_PER_LOGICAL_ID;
         ++i) {
        BOOST_REQUIRE(tracker.Announce(
            first_attacker + static_cast<NodeId>(i), fake));
    }
    BOOST_CHECK(!tracker.Announce(honest_inbound - 1, fake));
    BOOST_REQUIRE(tracker.Announce(honest_inbound, real_chainlock));

    const auto first_request{tracker.Request(first_attacker, now, expiry)};
    BOOST_REQUIRE(first_request);
    BOOST_CHECK(*first_request == fake);

    std::vector<ChainLockRequestTracker::InFlight> expired;
    const auto rotated{tracker.Request(
        honest_inbound, expiry, std::chrono::microseconds{300}, &expired)};
    BOOST_REQUIRE_EQUAL(expired.size(), 1U);
    BOOST_REQUIRE(rotated);
    BOOST_CHECK(*rotated == real_chainlock);

    // The fake remains eligible later through a different advertiser; fair
    // rotation does not break honest multi-peer retry.
    tracker.ReceivedResponse(honest_inbound, real_chainlock);
    const auto fake_retry{tracker.Request(
        first_attacker + 1, expiry, std::chrono::microseconds{300})};
    BOOST_REQUIRE(fake_retry);
    BOOST_CHECK(*fake_retry == fake);
}

BOOST_AUTO_TEST_CASE(pq_chainlock_same_id_cap_preserves_trusted_source)
{
    ChainLockRequestTracker tracker;
    const NodeId first_attacker{110};
    const NodeId honest_outbound{120};
    const uint256 logical_id{22};
    const auto now{std::chrono::microseconds{100}};
    const auto expiry{std::chrono::microseconds{200}};

    for (std::size_t i{0};
         i < ChainLockRequestTracker::MAX_ANNOUNCERS_PER_LOGICAL_ID;
         ++i) {
        BOOST_REQUIRE(tracker.Announce(
            first_attacker + static_cast<NodeId>(i), logical_id));
    }
    BOOST_REQUIRE(tracker.Announce(
        honest_outbound, logical_id,
        ChainLockRequestTracker::SourcePriority::OUTBOUND));
    BOOST_CHECK_EQUAL(tracker.Size(),
                      ChainLockRequestTracker::MAX_ANNOUNCERS_PER_LOGICAL_ID);

    const auto requested{tracker.Request(honest_outbound, now, expiry)};
    BOOST_REQUIRE(requested);
    BOOST_CHECK(*requested == logical_id);
}

BOOST_AUTO_TEST_CASE(pq_chainlock_unsolicited_notfound_cannot_reorder)
{
    ChainLockRequestTracker tracker;
    const NodeId honest_inbound{41};
    const NodeId attacker{42};
    const uint256 real_chainlock{20};
    const uint256 fake{21};
    const auto now{std::chrono::microseconds{100}};
    const auto expiry{std::chrono::microseconds{200}};

    BOOST_REQUIRE(tracker.Announce(honest_inbound, real_chainlock));
    BOOST_REQUIRE(tracker.Announce(attacker, fake));

    // A peer may only complete the exact request assigned to it. Otherwise an
    // unsolicited NOTFOUND could rotate an honest peer's ID behind fake IDs.
    tracker.ReceivedResponse(attacker, real_chainlock);
    const auto requested{tracker.Request(honest_inbound, now, expiry)};
    BOOST_REQUIRE(requested);
    BOOST_CHECK(*requested == real_chainlock);
}

BOOST_AUTO_TEST_CASE(pq_chainlock_untrusted_inventory_cannot_block_trusted_admission)
{
    ChainLockRequestTracker tracker;
    uint64_t next_id{1000};
    for (NodeId peer{100};
         tracker.Size() + 1 < ChainLockRequestTracker::MAX_ANNOUNCEMENTS;
         ++peer) {
        BOOST_REQUIRE(tracker.Announce(
            peer, uint256S(strprintf("%x", next_id++))));
        if (tracker.Size() + 1 <
            ChainLockRequestTracker::MAX_ANNOUNCEMENTS) {
            BOOST_REQUIRE(tracker.Announce(
                peer, uint256S(strprintf("%x", next_id++))));
        }
    }

    const NodeId honest_outbound{1000};
    const uint256 stale_inbound{uint256S("07cf")};
    const uint256 real_chainlock{uint256S("07d0")};
    BOOST_REQUIRE(tracker.Announce(honest_outbound, stale_inbound));
    BOOST_CHECK_EQUAL(tracker.Size(),
                      ChainLockRequestTracker::MAX_ANNOUNCEMENTS);

    // A connection may authenticate after its first announcement. Admission
    // must remain safe even when eviction removes that peer's old entry.
    BOOST_REQUIRE(tracker.Announce(
        honest_outbound, real_chainlock,
        ChainLockRequestTracker::SourcePriority::OUTBOUND));
    BOOST_CHECK_EQUAL(tracker.Size(),
                      ChainLockRequestTracker::MAX_ANNOUNCEMENTS);
    BOOST_CHECK_EQUAL(tracker.Count(honest_outbound), 1U);
    const auto requested{tracker.Request(
        honest_outbound, std::chrono::microseconds{100},
        std::chrono::microseconds{200})};
    BOOST_REQUIRE(requested);
    BOOST_CHECK(*requested == real_chainlock);
}

BOOST_AUTO_TEST_CASE(pq_chainlock_required_dependency_displaces_full_table)
{
    ChainLockRequestTracker tracker;
    uint64_t next_id{3000};
    NodeId peer{200};
    while (tracker.Size() < ChainLockRequestTracker::MAX_ANNOUNCEMENTS) {
        BOOST_REQUIRE(tracker.Announce(
            peer, uint256S(strprintf("%x", next_id++)),
            ChainLockRequestTracker::SourcePriority::AUTHENTICATED));
        if (tracker.Size() < ChainLockRequestTracker::MAX_ANNOUNCEMENTS) {
            BOOST_REQUIRE(tracker.Announce(
                peer, uint256S(strprintf("%x", next_id++)),
                ChainLockRequestTracker::SourcePriority::AUTHENTICATED));
        }
        ++peer;
    }

    const NodeId receipt_source{999};
    const uint256 required_receipt{uint256S("0badc0de")};
    BOOST_REQUIRE(tracker.Announce(
        receipt_source, required_receipt,
        ChainLockRequestTracker::SourcePriority::INBOUND,
        /*required=*/true));
    BOOST_CHECK_EQUAL(tracker.Size(),
                      ChainLockRequestTracker::MAX_ANNOUNCEMENTS + 1);

    // Local validation chose this exact logical ID. Its source trust still
    // matters among alternate providers, but generic authenticated traffic
    // cannot keep it out of the bounded table or ahead of it in scheduling.
    const auto requested{tracker.Request(
        receipt_source, std::chrono::microseconds{100},
        std::chrono::microseconds{200})};
    BOOST_REQUIRE(requested);
    BOOST_CHECK(*requested == required_receipt);
    BOOST_REQUIRE(tracker.RequestedBy(receipt_source));
}

BOOST_AUTO_TEST_CASE(pq_chainlock_required_dependency_replaces_peer_entry)
{
    ChainLockRequestTracker tracker;
    const NodeId peer{1001};
    const uint256 generic_one{31};
    const uint256 generic_two{32};
    const uint256 required_receipt{33};

    BOOST_REQUIRE(tracker.Announce(
        peer, generic_one,
        ChainLockRequestTracker::SourcePriority::AUTHENTICATED));
    BOOST_REQUIRE(tracker.Announce(
        peer, generic_two,
        ChainLockRequestTracker::SourcePriority::AUTHENTICATED));
    BOOST_REQUIRE(tracker.Announce(
        peer, required_receipt,
        ChainLockRequestTracker::SourcePriority::INBOUND,
        /*required=*/true));
    BOOST_CHECK_EQUAL(tracker.Count(peer), 2U);

    const auto requested{tracker.Request(
        peer, std::chrono::microseconds{100},
        std::chrono::microseconds{200})};
    BOOST_REQUIRE(requested);
    BOOST_CHECK(*requested == required_receipt);
}

BOOST_AUTO_TEST_CASE(pq_chainlock_required_dependency_keeps_all_providers)
{
    ChainLockRequestTracker tracker;
    const uint256 required_receipt{34};
    const NodeId first_withholder{1100};
    for (std::size_t i{0};
         i < ChainLockRequestTracker::MAX_ANNOUNCERS_PER_LOGICAL_ID;
         ++i) {
        BOOST_REQUIRE(tracker.Announce(
            first_withholder + static_cast<NodeId>(i), required_receipt,
            ChainLockRequestTracker::SourcePriority::AUTHENTICATED,
            /*required=*/true));
    }

    // The ordinary eight-advertiser cap protects arbitrary IDs. It must not
    // exclude an honest ninth provider for the one ID selected by validation.
    const NodeId honest_provider{1200};
    BOOST_REQUIRE(tracker.Announce(
        honest_provider, required_receipt,
        ChainLockRequestTracker::SourcePriority::AUTHENTICATED,
        /*required=*/true));
    BOOST_CHECK_EQUAL(
        tracker.Size(),
        ChainLockRequestTracker::MAX_ANNOUNCERS_PER_LOGICAL_ID + 1);
}

BOOST_AUTO_TEST_CASE(pq_chainlock_required_notfound_rotates_source)
{
    ChainLockRequestTracker tracker;
    const uint256 required_receipt{uint256S("24")};
    const NodeId authenticated_withholder{1250};
    const NodeId reconnected_withholder{1252};
    const NodeId honest_outbound{1251};
    const uint256 authenticated_identity{uint256S("a11ce")};
    const auto now{std::chrono::microseconds{100}};
    const auto expiry{std::chrono::microseconds{200}};

    BOOST_REQUIRE(tracker.Announce(
        authenticated_withholder, required_receipt,
        ChainLockRequestTracker::SourcePriority::AUTHENTICATED_OUTBOUND,
        /*required=*/true, authenticated_identity));
    BOOST_REQUIRE(tracker.Announce(
        honest_outbound, required_receipt,
        ChainLockRequestTracker::SourcePriority::OUTBOUND,
        /*required=*/true));
    BOOST_REQUIRE(tracker.Request(authenticated_withholder, now, expiry));

    // An authenticated advertiser that denies the object it offered must not
    // immediately outrank an honest lower-priority provider again.
    BOOST_REQUIRE(tracker.ReceivedFailure(
        authenticated_withholder, required_receipt, now));
    tracker.DisconnectedPeer(authenticated_withholder, now);
    BOOST_REQUIRE(tracker.Announce(
        reconnected_withholder, required_receipt,
        ChainLockRequestTracker::SourcePriority::AUTHENTICATED_OUTBOUND,
        /*required=*/true, authenticated_identity));
    BOOST_CHECK(!tracker.Request(reconnected_withholder, now, expiry));

    const auto fallback{tracker.Request(honest_outbound, now, expiry)};
    BOOST_REQUIRE(fallback);
    BOOST_CHECK(*fallback == required_receipt);
}

BOOST_AUTO_TEST_CASE(pq_chainlock_required_disconnect_preserves_identity_cooldown)
{
    ChainLockRequestTracker tracker;
    const uint256 required_receipt{uint256S("25")};
    const uint256 authenticated_identity{uint256S("b0b")};
    const NodeId initial_peer{1260};
    const NodeId reconnected_peer{1261};
    const NodeId honest_outbound{1262};
    constexpr uint64_t keyed_net_group{77};
    const auto now{std::chrono::microseconds{100}};
    const auto expiry{std::chrono::microseconds{200}};

    // The request begins before MNAUTH and is then migrated to the stable
    // operator identity. Disconnecting before a response must cool that
    // identity, not merely the obsolete connection or netgroup.
    BOOST_REQUIRE(tracker.Announce(
        initial_peer, required_receipt,
        ChainLockRequestTracker::SourcePriority::INBOUND,
        /*required=*/true, /*authenticated_pro_tx=*/{}, keyed_net_group));
    BOOST_REQUIRE(tracker.Request(initial_peer, now, expiry));
    tracker.UpdateSourceIdentity(
        initial_peer, authenticated_identity, keyed_net_group,
        ChainLockRequestTracker::SourcePriority::AUTHENTICATED);
    tracker.DisconnectedPeer(initial_peer, now);

    BOOST_REQUIRE(tracker.Announce(
        honest_outbound, required_receipt,
        ChainLockRequestTracker::SourcePriority::OUTBOUND,
        /*required=*/true));

    BOOST_REQUIRE(tracker.Announce(
        reconnected_peer, required_receipt,
        ChainLockRequestTracker::SourcePriority::AUTHENTICATED,
        /*required=*/true, authenticated_identity, keyed_net_group));
    BOOST_CHECK(!tracker.Request(reconnected_peer, now, expiry));
    const auto fallback{tracker.Request(honest_outbound, now, expiry)};
    BOOST_REQUIRE(fallback);
    BOOST_CHECK(*fallback == required_receipt);
}

BOOST_AUTO_TEST_CASE(pq_chainlock_required_hedge_uses_distinct_sources)
{
    ChainLockRequestTracker tracker;
    const uint256 required_receipt{uint256S("26")};
    const uint256 first_identity{uint256S("cafe")};
    const NodeId first_peer{1270};
    const NodeId duplicate_identity_peer{1271};
    const NodeId second_peer{1272};
    const auto now{std::chrono::microseconds{100}};
    const auto expiry{std::chrono::microseconds{200}};

    BOOST_REQUIRE(tracker.Announce(
        first_peer, required_receipt,
        ChainLockRequestTracker::SourcePriority::AUTHENTICATED_OUTBOUND,
        /*required=*/true, first_identity));
    BOOST_REQUIRE(tracker.Announce(
        duplicate_identity_peer, required_receipt,
        ChainLockRequestTracker::SourcePriority::AUTHENTICATED_OUTBOUND,
        /*required=*/true, first_identity));
    BOOST_REQUIRE(tracker.Announce(
        second_peer, required_receipt,
        ChainLockRequestTracker::SourcePriority::OUTBOUND,
        /*required=*/true, /*authenticated_pro_tx=*/{},
        /*keyed_net_group=*/88));

    BOOST_REQUIRE(tracker.Request(first_peer, now, expiry));
    BOOST_CHECK(!tracker.Request(duplicate_identity_peer, now, expiry));
    BOOST_REQUIRE(tracker.Request(second_peer, now, expiry));

    // Durable acceptance completes the winner first. Forget then cancels only
    // the losing hedge, whose one late exact payload is recognizable once.
    tracker.ReceivedResponse(first_peer, required_receipt);
    tracker.Forget(required_receipt);
    BOOST_CHECK(!tracker.HasCancelled(first_peer, now));
    BOOST_CHECK(tracker.HasCancelled(second_peer, now));
    BOOST_CHECK(!tracker.TakeCancelled(first_peer, required_receipt, now));
    BOOST_CHECK(tracker.TakeCancelled(second_peer, required_receipt, now));
    BOOST_CHECK(!tracker.HasCancelled(second_peer, now));
    BOOST_CHECK(!tracker.TakeCancelled(second_peer, required_receipt, now));
}

BOOST_AUTO_TEST_CASE(pq_chainlock_required_dependency_preempts_generic_lanes)
{
    ChainLockRequestTracker tracker;
    const uint256 generic_one{uint256S("27")};
    const uint256 generic_two{uint256S("28")};
    const uint256 required_receipt{uint256S("29")};
    const NodeId generic_peer_one{1280};
    const NodeId generic_peer_two{1281};
    const NodeId required_peer_one{1282};
    const NodeId required_peer_two{1283};
    const auto now{std::chrono::microseconds{100}};
    const auto expiry{std::chrono::microseconds{200}};

    BOOST_REQUIRE(tracker.Announce(
        generic_peer_one, generic_one,
        ChainLockRequestTracker::SourcePriority::AUTHENTICATED_OUTBOUND,
        /*required=*/false, uint256S("d001")));
    BOOST_REQUIRE(tracker.Request(generic_peer_one, now, expiry));
    BOOST_REQUIRE(tracker.Announce(
        generic_peer_two, generic_two,
        ChainLockRequestTracker::SourcePriority::OUTBOUND));
    BOOST_REQUIRE(tracker.Request(generic_peer_two, now, expiry));

    BOOST_REQUIRE(tracker.Announce(
        required_peer_one, required_receipt,
        ChainLockRequestTracker::SourcePriority::AUTHENTICATED_OUTBOUND,
        /*required=*/true, uint256S("d002")));
    BOOST_REQUIRE(tracker.Request(required_peer_one, now, expiry));

    // Once an exact block dependency exists, a newly advertised generic ID
    // cannot refill the second lane ahead of an honest hedge.
    const NodeId late_generic_peer{1284};
    BOOST_REQUIRE(tracker.Announce(
        late_generic_peer, uint256S("2a"),
        ChainLockRequestTracker::SourcePriority::AUTHENTICATED_OUTBOUND,
        /*required=*/false, uint256S("d003")));
    BOOST_CHECK(!tracker.Request(late_generic_peer, now, expiry));

    BOOST_REQUIRE(tracker.Announce(
        required_peer_two, required_receipt,
        ChainLockRequestTracker::SourcePriority::OUTBOUND,
        /*required=*/true, /*authenticated_pro_tx=*/{},
        /*keyed_net_group=*/99));
    BOOST_CHECK(!tracker.IsRequested(generic_peer_one, generic_one));
    BOOST_CHECK(!tracker.IsRequested(generic_peer_two, generic_two));
    BOOST_REQUIRE(tracker.TakeCancelled(
        generic_peer_one, generic_one, now));
    BOOST_REQUIRE(tracker.TakeCancelled(
        generic_peer_two, generic_two, now));

    BOOST_REQUIRE(tracker.Request(required_peer_two, now, expiry));
}

BOOST_AUTO_TEST_CASE(pq_chainlock_required_reuses_cancelled_provider_immediately)
{
    ChainLockRequestTracker tracker;
    const NodeId only_provider{1290};
    const uint256 generic{uint256S("2b")};
    const uint256 required{uint256S("2c")};
    const auto now{std::chrono::microseconds{100}};
    const auto expiry{std::chrono::microseconds{200}};

    BOOST_REQUIRE(tracker.Announce(
        only_provider, generic,
        ChainLockRequestTracker::SourcePriority::AUTHENTICATED_OUTBOUND,
        /*required=*/false, uint256S("d004")));
    BOOST_REQUIRE(tracker.Request(only_provider, now, expiry));

    // The future dependency may already be known as generic inventory. Its
    // later promotion to the selected required ID must still displace the
    // in-flight generic request immediately.
    BOOST_REQUIRE(tracker.Announce(
        only_provider, required,
        ChainLockRequestTracker::SourcePriority::AUTHENTICATED_OUTBOUND,
        /*required=*/false, uint256S("d004")));
    BOOST_REQUIRE(tracker.Announce(
        only_provider, required,
        ChainLockRequestTracker::SourcePriority::AUTHENTICATED_OUTBOUND,
        /*required=*/true, uint256S("d004")));
    const auto current{tracker.Request(only_provider, now, expiry)};
    BOOST_REQUIRE(current);
    BOOST_CHECK(*current == required);

    // The current response remains requested while one exact late generic
    // response is independently consumed.
    BOOST_CHECK(tracker.IsRequested(only_provider, required));
    BOOST_CHECK(tracker.TakeCancelled(only_provider, generic, now));
    BOOST_CHECK(tracker.IsRequested(only_provider, required));
    BOOST_CHECK(!tracker.TakeCancelled(only_provider, generic, now));
}

BOOST_AUTO_TEST_CASE(pq_chainlock_cold_restart_finishes_historical_download_before_later_receipt)
{
    ChainLockRequestTracker tracker;
    ChainLockUploadTracker uploads;
    const NodeId peer{432};
    const auto priority{ChainLockRequestTracker::SourcePriority::OUTBOUND};
    llmq::pq::ChainLockAnnouncement base;
    base.logical_id = uint256{31};
    base.witness_id = uint256{32};
    llmq::pq::ChainLockAnnouncement recovery;
    recovery.logical_id = uint256{33};
    recovery.witness_id = uint256{34};

    // A lone ordinary peer already served the base once during block download,
    // before the receiver could authenticate it against its completed history.
    BOOST_REQUIRE(uploads.Announce(base.logical_id, base.witness_id));
    BOOST_REQUIRE(uploads.Consume(base.logical_id));
    BOOST_REQUIRE(uploads.Reauthorize(base.logical_id));
    BOOST_REQUIRE(tracker.Announce(peer, base.logical_id, priority, true, {}, 1, &base));
    BOOST_REQUIRE(tracker.Request(peer, 100us, 200us));
    BOOST_REQUIRE(tracker.PrepareDataRequest(peer, base.logical_id, {}));
    BOOST_REQUIRE(uploads.Consume(base.logical_id));
    BOOST_CHECK(!uploads.Reauthorize(base.logical_id));

    // The tip receipt is announced while the last copy of its predecessor
    // is on the wire. Its own validation needs that predecessor first.
    BOOST_REQUIRE(tracker.Announce(peer, recovery.logical_id, priority, true, {}, 1, &recovery,
                                   /*finish_catchup=*/true));
    BOOST_REQUIRE(tracker.IsRequested(peer, base.logical_id));
    BOOST_CHECK(!tracker.TakeCancelled(peer, base.logical_id, 110us));
    BOOST_CHECK(!tracker.Request(peer, 110us, 220us));
    tracker.ReceivedResponse(peer, base.logical_id);
    tracker.ClearRequired(base.logical_id);
    const auto next{tracker.Request(peer, 120us, 230us)};
    BOOST_REQUIRE(next);
    BOOST_CHECK(*next == recovery.logical_id);
    BOOST_CHECK(tracker.PrepareDataRequest(peer, recovery.logical_id, {}));
}

BOOST_AUTO_TEST_CASE(pq_chainlock_two_cancelled_requests_for_same_witness_allow_two_late_replies)
{
    ChainLockRequestTracker tracker;
    const NodeId provider{1290};
    const NodeId winner{1291};
    const auto priority{ChainLockRequestTracker::SourcePriority::OUTBOUND};
    llmq::pq::ChainLockAnnouncement offer;
    offer.logical_id = uint256{41};
    offer.witness_id = uint256{42};

    BOOST_REQUIRE(tracker.Announce(provider, offer.logical_id, priority, false, {}, 1, &offer));
    BOOST_REQUIRE(tracker.Request(provider, 100us, 200us));
    BOOST_REQUIRE(tracker.PrepareDataRequest(provider, offer.logical_id, {}));
    // A different dependency displaces this request. Both attempts for the
    // original ID can still be on the wire when its required hedge wins.
    BOOST_REQUIRE(tracker.Announce(provider, uint256{43}, priority, true, {}, 1));
    BOOST_REQUIRE(tracker.Announce(provider, offer.logical_id, priority, true, {}, 1, &offer));
    BOOST_REQUIRE(tracker.Request(provider, 110us, 300us));
    BOOST_REQUIRE(tracker.PrepareDataRequest(provider, offer.logical_id, {}));
    BOOST_REQUIRE(tracker.Announce(winner, offer.logical_id, priority, true, {}, 2, &offer));
    BOOST_REQUIRE(tracker.Request(winner, 111us, 300us));
    tracker.ReceivedResponse(winner, offer.logical_id);
    tracker.Forget(offer.logical_id);

    BOOST_CHECK(!tracker.TakeCancelled(provider, offer.logical_id, 120us, true, &offer.witness_id));
    BOOST_CHECK(tracker.TakeCancelled(provider, offer.logical_id, 120us, false, &offer.witness_id));
    BOOST_CHECK(tracker.TakeCancelled(provider, offer.logical_id, 220us, false, &offer.witness_id));
    BOOST_CHECK(!tracker.TakeCancelled(provider, offer.logical_id, 221us, false, &offer.witness_id));
}

BOOST_AUTO_TEST_CASE(pq_chainlock_unavailable_only_resolves_its_own_attempt)
{
    const NodeId peer{1290};
    const auto priority{ChainLockRequestTracker::SourcePriority::OUTBOUND};
    llmq::pq::ChainLockAnnouncement offer;
    offer.logical_id = uint256{41};
    offer.witness_id = uint256{42};

    // Reissue on either side of the first deadline. Replay the old miss once
    // more after its record is gone to check it cannot close the live attempt.
    for (const auto reissue : {110us, 210us}) {
        ChainLockRequestTracker tracker;
        BOOST_REQUIRE(tracker.Announce(peer, offer.logical_id, priority, false, {}, 1, &offer));
        BOOST_REQUIRE(tracker.Request(peer, 100us, 200us));
        const auto old{tracker.PrepareDataRequest(peer, offer.logical_id, {})};
        BOOST_REQUIRE(old && old->IsValid());
        BOOST_REQUIRE(tracker.Announce(peer, uint256{43}, priority, true, {}, 1));
        BOOST_REQUIRE(tracker.Announce(peer, offer.logical_id, priority, true, {}, 1, &offer));
        BOOST_REQUIRE(tracker.Request(peer, reissue, 300us));
        const auto live{tracker.PrepareDataRequest(peer, offer.logical_id, {})};
        BOOST_REQUIRE(live && live->IsValid());
        const auto required{tracker.GetRequest(peer)};
        BOOST_REQUIRE(required && required->required);
        BOOST_REQUIRE_NE(old->attempt_id, live->attempt_id);
        BOOST_CHECK(tracker.ReceivedUnavailable(peer, *old, 220us));
        BOOST_CHECK(!tracker.ReceivedUnavailable(peer, *old, 220us));
        BOOST_CHECK(tracker.GetRequest(peer) == required);
        BOOST_CHECK(!tracker.HasCancelled(peer, 220us));
        tracker.ReceivedResponse(peer, offer.logical_id);
        BOOST_CHECK(!tracker.GetRequest(peer));
    }
}

BOOST_AUTO_TEST_CASE(pq_chainlock_positive_reply_then_duplicate_or_miss)
{
    const NodeId peer{1290};
    const auto priority{ChainLockRequestTracker::SourcePriority::OUTBOUND};
    llmq::pq::ChainLockAnnouncement offer;
    offer.logical_id = uint256{41};
    offer.witness_id = uint256{42};
    for (const auto reissue : {110us, 210us}) {
        ChainLockRequestTracker tracker;
        BOOST_REQUIRE(tracker.Announce(peer, offer.logical_id, priority, false, {}, 1, &offer));
        BOOST_REQUIRE(tracker.Request(peer, 100us, 200us));
        const auto first{tracker.PrepareDataRequest(peer, offer.logical_id, {})};
        BOOST_REQUIRE(first);
        BOOST_REQUIRE(tracker.Announce(peer, uint256{43}, priority, true, {}, 1));
        BOOST_REQUIRE(tracker.Announce(peer, offer.logical_id, priority, true, {}, 1, &offer));
        if (reissue >= 200us) {
            BOOST_CHECK(!tracker.HasCancelled(peer, reissue));
        }
        BOOST_REQUIRE(tracker.Request(peer, reissue, 300us));
        const auto second{tracker.PrepareDataRequest(peer, offer.logical_id, {})};
        BOOST_REQUIRE(second);

        // The reply prefix identifies the current attempt independently of
        // the older identical witness and its eventual late miss.
        BOOST_REQUIRE(tracker.HasCancelled(peer, 220us));
        tracker.ReceivedResponse(peer, offer.logical_id);
        BOOST_CHECK(tracker.ReceivedUnavailable(peer, *first, 221us));
        BOOST_CHECK(!tracker.ReceivedUnavailable(peer, *second, 221us));
        BOOST_CHECK(!tracker.TakeCancelled(peer, offer.logical_id, 221us, false,
                                           &offer.witness_id, second->attempt_id));
        BOOST_CHECK(!tracker.HasCancelled(peer, 222us));
    }
}

BOOST_AUTO_TEST_CASE(pq_chainlock_reissue_preserves_matching_expired_attempt_at_capacity)
{
    ChainLockRequestTracker tracker;
    const NodeId peer{1290};
    const auto priority{ChainLockRequestTracker::SourcePriority::OUTBOUND};
    std::vector<ChainLockDataRequest> requests;
    llmq::pq::ChainLockAnnouncement offer;
    for (uint8_t i{1}; i <= ChainLockRequestTracker::MAX_CANCELLED_PER_PEER; ++i) {
        offer.logical_id = uint256{i};
        offer.witness_id = uint256{static_cast<uint8_t>(i + 10)};
        BOOST_REQUIRE(tracker.Announce(peer, offer.logical_id, priority, true, {}, 1, &offer));
        BOOST_REQUIRE(tracker.Request(peer, 100us + i * 1us, 200us + i * 1us));
        const auto data{tracker.PrepareDataRequest(peer, offer.logical_id, {})};
        BOOST_REQUIRE(data);
        requests.push_back(*data);
        tracker.Forget(offer.logical_id);
    }
    // Reuse the oldest exact tuple. The other expired records can make room.
    offer.logical_id = requests.front().logical_id;
    offer.witness_id = requests.front().witness_id;
    BOOST_REQUIRE(tracker.Announce(peer, offer.logical_id, priority, true, {}, 1, &offer));
    BOOST_REQUIRE(tracker.Request(peer, 250us, 350us));
    const auto live{tracker.PrepareDataRequest(peer, offer.logical_id, {})};
    BOOST_REQUIRE(live);
    BOOST_CHECK(tracker.ReceivedUnavailable(peer, requests.front(), 260us));
    BOOST_CHECK(!tracker.ReceivedUnavailable(peer, requests.at(1), 261us));
    BOOST_REQUIRE(tracker.GetRequest(peer));
    BOOST_CHECK_EQUAL(tracker.GetRequest(peer)->attempt_id, live->attempt_id);
    BOOST_CHECK(tracker.ReceivedUnavailable(peer, *live, 262us));
}

BOOST_AUTO_TEST_CASE(pq_chainlock_late_full_after_cancellation_eviction)
{
    ChainLockRequestTracker tracker;
    const NodeId peer{1290};
    const auto priority{ChainLockRequestTracker::SourcePriority::OUTBOUND};
    std::vector<ChainLockDataRequest> sent;
    llmq::pq::ChainLockAnnouncement offer;
    for (uint8_t i{1}; i <= ChainLockRequestTracker::MAX_CANCELLED_PER_PEER + 1; ++i) {
        offer.logical_id = uint256{i};
        offer.witness_id = uint256{static_cast<uint8_t>(i + 10)};
        BOOST_REQUIRE(tracker.Announce(peer, offer.logical_id, priority, true, {}, 1, &offer));
        BOOST_REQUIRE(tracker.Request(peer, 100us + i * 30us, 120us + i * 30us));
        const auto request{tracker.PrepareDataRequest(peer, offer.logical_id, {})};
        BOOST_REQUIRE(request && request->encoding == ChainLockDataRequest::FULL);
        sent.push_back(*request);
        tracker.Forget(offer.logical_id);
    }
    BOOST_CHECK(!tracker.TakeCancelled(peer, sent.front().logical_id, 300us, false,
                                       &sent.front().witness_id, sent.front().attempt_id));
    BOOST_CHECK(tracker.WasIssuedAttempt(peer, sent.front().attempt_id));
    BOOST_CHECK(tracker.WasIssuedAttempt(peer, sent.back().attempt_id));
    BOOST_CHECK(!tracker.WasIssuedAttempt(peer, sent.back().attempt_id + 1));
    tracker.DisconnectedPeer(peer, 300us);
    BOOST_CHECK(!tracker.WasIssuedAttempt(peer, sent.front().attempt_id));
}

BOOST_AUTO_TEST_CASE(pq_chainlock_multiple_replacements_preserve_late_responses)
{
    ChainLockRequestTracker tracker;
    const NodeId provider{1291};
    const uint256 first{uint256S("2d")};
    const uint256 second{uint256S("2e")};
    const uint256 current{uint256S("2f")};
    const uint256 identity{uint256S("d005")};
    const auto now{std::chrono::microseconds{100}};
    const auto expiry{std::chrono::microseconds{200}};

    BOOST_REQUIRE(tracker.Announce(
        provider, first,
        ChainLockRequestTracker::SourcePriority::AUTHENTICATED_OUTBOUND,
        /*required=*/false, identity));
    BOOST_REQUIRE(tracker.Request(provider, now, expiry));

    BOOST_REQUIRE(tracker.Announce(
        provider, second,
        ChainLockRequestTracker::SourcePriority::AUTHENTICATED_OUTBOUND,
        /*required=*/true, identity));
    BOOST_REQUIRE(tracker.Request(provider, now, expiry));

    BOOST_REQUIRE(tracker.Announce(
        provider, current,
        ChainLockRequestTracker::SourcePriority::AUTHENTICATED_OUTBOUND,
        /*required=*/true, identity));
    const auto requested{tracker.Request(provider, now, expiry)};
    BOOST_REQUIRE(requested);
    BOOST_CHECK(*requested == current);

    BOOST_CHECK(tracker.TakeCancelled(provider, first, now));
    BOOST_CHECK(tracker.TakeCancelled(provider, second, now));
    BOOST_CHECK(tracker.IsRequested(provider, current));
    BOOST_CHECK(!tracker.TakeCancelled(provider, first, now));
}

BOOST_AUTO_TEST_CASE(pq_chainlock_cancellation_backlog_never_forgets_honest_response)
{
    ChainLockRequestTracker tracker;
    const NodeId provider{1292};
    const uint256 identity{uint256S("d006")};
    const auto now{std::chrono::microseconds{100}};
    const auto expiry{std::chrono::microseconds{200}};
    std::vector<uint256> requested_ids;

    const uint256 first{uint256S("30")};
    BOOST_REQUIRE(tracker.Announce(
        provider, first,
        ChainLockRequestTracker::SourcePriority::AUTHENTICATED_OUTBOUND,
        /*required=*/false, identity));
    BOOST_REQUIRE(tracker.Request(provider, now, expiry));
    requested_ids.push_back(first);

    // Four dependency replacements leave four legitimate multi-megabyte
    // responses outstanding on this connection. The tracker must retain all
    // four cancellation identities and stop reusing the peer before a fifth
    // response can become ambiguous.
    for (uint8_t value = 0x31; value <= 0x34; ++value) {
        const uint256 next{value};
        BOOST_REQUIRE(tracker.Announce(
            provider, next,
            ChainLockRequestTracker::SourcePriority::AUTHENTICATED_OUTBOUND,
            /*required=*/true, identity));
        const auto requested{tracker.Request(provider, now, expiry)};
        if (value < 0x34) {
            BOOST_REQUIRE(requested);
            BOOST_CHECK(*requested == next);
            requested_ids.push_back(next);
        } else {
            BOOST_CHECK(!requested);
        }
    }

    const uint256 newest{uint256S("35")};
    BOOST_REQUIRE(tracker.Announce(
        provider, newest,
        ChainLockRequestTracker::SourcePriority::AUTHENTICATED_OUTBOUND,
        /*required=*/true, identity));
    BOOST_CHECK(!tracker.Request(provider, now, expiry));

    // Consuming one exact late response frees capacity; the newest required
    // dependency can then use this otherwise-only provider without losing
    // accounting for the other three responses.
    BOOST_REQUIRE(tracker.TakeCancelled(provider, requested_ids.front(), now));
    const auto current{tracker.Request(provider, now, expiry)};
    BOOST_REQUIRE(current);
    BOOST_CHECK(*current == newest);
    for (std::size_t i = 1; i < requested_ids.size(); ++i) {
        BOOST_CHECK(tracker.TakeCancelled(provider, requested_ids[i], now));
    }
    BOOST_CHECK(tracker.IsRequested(provider, newest));
}

BOOST_AUTO_TEST_CASE(pq_chainlock_retired_dependency_drops_stale_sources)
{
    ChainLockRequestTracker tracker;
    const uint256 required_receipt{35};
    const NodeId active_source{1300};
    const NodeId alternate_source{1301};
    BOOST_REQUIRE(tracker.Announce(
        active_source, required_receipt,
        ChainLockRequestTracker::SourcePriority::OUTBOUND,
        /*required=*/true));
    BOOST_REQUIRE(tracker.Announce(
        alternate_source, required_receipt,
        ChainLockRequestTracker::SourcePriority::OUTBOUND,
        /*required=*/true));
    BOOST_REQUIRE(tracker.Request(
        active_source, std::chrono::microseconds{100},
        std::chrono::microseconds{200}));

    tracker.ClearRequired(required_receipt);
    BOOST_CHECK(!tracker.RequiredLogicalId());
    BOOST_CHECK_EQUAL(tracker.Count(alternate_source), 0U);
    BOOST_CHECK(!tracker.IsRequested(active_source, required_receipt));
    BOOST_CHECK(tracker.TakeCancelled(
        active_source, required_receipt,
        std::chrono::microseconds{100}));
    BOOST_CHECK_EQUAL(tracker.Size(), 0U);
}

BOOST_AUTO_TEST_CASE(pq_chainlock_known_catchup_retry_preserves_honest_alternates)
{
    ChainLockRequestTracker tracker;
    const uint256 current_certificate{uint256S("36")};
    const NodeId bad_provider{1310};
    const NodeId honest_provider{1311};
    const NodeId standby_provider{1312};
    const auto now{std::chrono::microseconds{100}};
    const auto expiry{std::chrono::microseconds{200}};

    // C arrived before its historical base B. Completing that deferred fetch
    // leaves C known to the peer, but does not make C locally accepted.
    BOOST_REQUIRE(tracker.Announce(
        bad_provider, current_certificate,
        ChainLockRequestTracker::SourcePriority::AUTHENTICATED_OUTBOUND,
        /*required=*/false, uint256S("e001")));
    BOOST_REQUIRE(tracker.Request(bad_provider, now, expiry));
    tracker.ReceivedResponse(bad_provider, current_certificate);
    BOOST_CHECK_EQUAL(tracker.Size(), 0U);
    BOOST_CHECK(!ShouldProcessPQCertificateAnnouncement(
        /*peer_already_knows=*/true, /*required_dependency=*/false));
    BOOST_REQUIRE(ShouldProcessPQCertificateAnnouncement(
        /*peer_already_knows=*/true, /*required_dependency=*/true));

    BOOST_REQUIRE(tracker.Announce(
        bad_provider, current_certificate,
        ChainLockRequestTracker::SourcePriority::AUTHENTICATED_OUTBOUND,
        /*required=*/true, uint256S("e001")));
    BOOST_REQUIRE(tracker.Announce(
        honest_provider, current_certificate,
        ChainLockRequestTracker::SourcePriority::OUTBOUND,
        /*required=*/true, uint256S("e002")));
    BOOST_REQUIRE(tracker.Announce(
        standby_provider, current_certificate,
        ChainLockRequestTracker::SourcePriority::INBOUND,
        /*required=*/true, uint256S("e003")));
    BOOST_REQUIRE(tracker.Request(bad_provider, now, expiry));
    BOOST_REQUIRE(tracker.Request(honest_provider, now, expiry));

    // A matching logical ID with an invalid witness fails only that source.
    // It must not retire the required ID and cancel the honest hedge.
    BOOST_REQUIRE(tracker.ReceivedFailure(
        bad_provider, current_certificate, now));
    BOOST_REQUIRE(tracker.RequiredLogicalId());
    BOOST_CHECK(*tracker.RequiredLogicalId() == current_certificate);
    BOOST_CHECK(tracker.IsRequested(honest_provider, current_certificate));
    BOOST_CHECK(!tracker.TakeCancelled(honest_provider, current_certificate, now));
    const auto alternate{tracker.Request(standby_provider, now, expiry)};
    BOOST_REQUIRE(alternate);
    BOOST_CHECK(*alternate == current_certificate);

    tracker.ClearRequired(uint256S("37"));
    BOOST_CHECK(tracker.IsRequested(honest_provider, current_certificate));
    BOOST_CHECK(tracker.IsRequested(standby_provider, current_certificate));

    // Acceptance or expiry of this exact round finally retires every lane;
    // a late payload remains recognizable once, without another retry.
    tracker.ClearRequired(current_certificate);
    BOOST_CHECK(!tracker.RequiredLogicalId());
    BOOST_CHECK_EQUAL(tracker.Size(), 0U);
    BOOST_CHECK(!tracker.IsRequested(honest_provider, current_certificate));
    BOOST_CHECK(!tracker.IsRequested(standby_provider, current_certificate));
    BOOST_CHECK(tracker.TakeCancelled(honest_provider, current_certificate, now));
    BOOST_CHECK(tracker.TakeCancelled(standby_provider, current_certificate, now));
    BOOST_CHECK(!tracker.TakeCancelled(honest_provider, current_certificate, now));
    BOOST_CHECK(!tracker.Request(honest_provider, now, expiry));
}

BOOST_AUTO_TEST_CASE(pq_chainlock_upload_authorization_is_consume_once)
{
    ChainLockUploadTracker tracker;
    const uint256 first{16};
    const uint256 second{17};

    BOOST_CHECK(!tracker.Consume(first));
    tracker.Announce(first);
    BOOST_CHECK(tracker.Consume(first));
    BOOST_CHECK(!tracker.Consume(first));

    // Repeating the same INV must not mint another multi-megabyte response.
    tracker.Announce(first);
    BOOST_CHECK(!tracker.Consume(first));

    // Only an explicit targeted GETCLSIG retry renews one response budget.
    BOOST_CHECK(tracker.Reauthorize(
        first, /*upload_budget_reserved=*/true));
    // Repeating GETPQPOSE before its GETDATA is consumed must not renew the
    // targeted authorization or trigger another archive lookup.
    BOOST_CHECK(!tracker.Reauthorize(
        first, /*upload_budget_reserved=*/true));
    bool upload_budget_reserved{false};
    BOOST_CHECK(tracker.Consume(first, &upload_budget_reserved));
    BOOST_CHECK(upload_budget_reserved);
    BOOST_CHECK(!tracker.Consume(first));
    BOOST_CHECK(!tracker.Reauthorize(first));

    // A newly announced winner remains independently requestable.
    tracker.Announce(second);
    BOOST_CHECK(tracker.Consume(second));

    // Evicting and re-announcing an old ID cannot reset its two-upload cap.
    const uint256 third{18};
    tracker.Announce(third);
    tracker.Announce(first);
    BOOST_CHECK(!tracker.Consume(first));
    BOOST_CHECK(!tracker.Reauthorize(first));

    // A lookup which finds no archive row revokes its pending GETDATA grant;
    // the process-wide lookup limiter, not an indefinitely resettable upload
    // authorization, governs any later retry.
    const uint256 missing{19};
    BOOST_REQUIRE(tracker.Reauthorize(
        missing, /*upload_budget_reserved=*/true));
    BOOST_CHECK(tracker.HasActiveTargetedAuthorization(missing));
    tracker.CancelTargetedAuthorization(missing);
    BOOST_CHECK(!tracker.HasActiveTargetedAuthorization(missing));
    BOOST_CHECK(!tracker.Consume(missing));
}

BOOST_AUTO_TEST_CASE(pq_consensus_certificate_state_needs_no_tx_relay)
{
    Peer peer{/*id=*/901, NODE_NETWORK};
    BOOST_CHECK(peer.GetTxRelay() == nullptr);
    peer.m_common_version.store(PQ_MNAUTH_PROTO_VERSION);

    const uint256 witness{uint256S("a901")};
    const CInv current_chainlock{MSG_CLSIG, uint256S("c901")};
    BOOST_REQUIRE(QueuePQCertificateInventory(peer, current_chainlock));
    BOOST_CHECK(!QueuePQCertificateInventory(peer, current_chainlock));
    {
        LOCK(peer.m_pq_certificate_mutex);
        BOOST_REQUIRE_EQUAL(peer.m_pq_certificates_to_send.size(), 1U);
        BOOST_CHECK(peer.m_pq_certificates_to_send.front().type == MSG_CLSIG);
        BOOST_CHECK(peer.m_pq_certificates_to_send.front().hash ==
                    current_chainlock.hash);
        BOOST_REQUIRE(peer.m_payment_audit_uploads.Reauthorize(
            witness, /*upload_budget_reserved=*/true));
        BOOST_CHECK(!peer.m_payment_audit_uploads.Reauthorize(
            witness, /*upload_budget_reserved=*/true));
        bool upload_budget_reserved{false};
        BOOST_REQUIRE(peer.m_payment_audit_uploads.Consume(
            witness, &upload_budget_reserved));
        BOOST_CHECK(upload_budget_reserved);
    }
    BOOST_CHECK(peer.GetTxRelay() == nullptr);
}

BOOST_AUTO_TEST_CASE(pq_chainlock_upload_budget_survives_reconnect)
{
    ChainLockUploadRateLimiter limiter;
    const uint64_t keyed_net_group{0xabc};
    const auto now{std::chrono::microseconds{100}};

    BOOST_CHECK(limiter.Consume({}, keyed_net_group, now));
    BOOST_CHECK(limiter.Consume({}, keyed_net_group, now));
    BOOST_CHECK(!limiter.Consume({}, keyed_net_group, now));

    // A new CNode/Peer object has no effect: the process-wide key is the
    // deterministic network group, not the ephemeral NodeId.
    BOOST_CHECK(!limiter.Consume(
        {}, keyed_net_group,
        now + ChainLockUploadRateLimiter::REFILL_INTERVAL -
            std::chrono::microseconds{1}));
    BOOST_CHECK(limiter.Consume(
        {}, keyed_net_group,
        now + ChainLockUploadRateLimiter::REFILL_INTERVAL));

    // Authentication is even stronger: one proTx identity shares a bucket
    // across addresses/netgroups, while an unrelated source remains live.
    const uint256 pro_tx{uint256S("d007")};
    BOOST_CHECK(limiter.Consume(pro_tx, 1, now));
    BOOST_CHECK(limiter.Consume(pro_tx, 2, now));
    BOOST_CHECK(!limiter.Consume(pro_tx, 3, now));
    BOOST_CHECK(limiter.Consume({}, keyed_net_group + 1, now));
    BOOST_CHECK(!limiter.Consume({}, 0, now));
    BOOST_CHECK_EQUAL(limiter.Size(), 3U);
}

BOOST_AUTO_TEST_CASE(pq_payment_audit_archive_probe_budget_is_independent)
{
    ChainLockUploadRateLimiter upload_budget;
    ChainLockUploadRateLimiter archive_probe_budget;
    const uint64_t keyed_net_group{0xabc};
    const auto now{std::chrono::microseconds{100}};

    BOOST_CHECK(archive_probe_budget.Consume({}, keyed_net_group, now));
    BOOST_CHECK(archive_probe_budget.Consume({}, keyed_net_group, now));
    BOOST_CHECK(!archive_probe_budget.Consume({}, keyed_net_group, now));

    // Speculative INV presence checks must not spend either of the two
    // full-certificate upload tokens reserved for an authorized GETDATA.
    BOOST_CHECK(upload_budget.Consume({}, keyed_net_group, now));
    BOOST_CHECK(upload_budget.Consume({}, keyed_net_group, now));
    BOOST_CHECK(!upload_budget.Consume({}, keyed_net_group, now));

    // Both buckets key reconnects to the same deterministic source identity.
    BOOST_CHECK(!archive_probe_budget.Consume(
        {}, keyed_net_group,
        now + ChainLockUploadRateLimiter::REFILL_INTERVAL -
            std::chrono::microseconds{1}));
    BOOST_CHECK(archive_probe_budget.Consume(
        {}, keyed_net_group,
        now + ChainLockUploadRateLimiter::REFILL_INTERVAL));
}

namespace {

CGovernancePageRequest MakeGovernancePageRequest(
    const uint256& scope = {}, const uint256& cursor = {},
    const uint256& view = {}, uint64_t nonce = 1)
{
    return CGovernancePageRequest{scope, cursor, view, nonce};
}

CGovernancePageResponse MakeGovernancePageResponse(
    const CGovernancePageRequest& request,
    std::vector<CInv> inventory, bool done, const uint256& view,
    uint32_t total_count,
    uint8_t status = GOVERNANCE_PAGE_OK)
{
    return CGovernancePageResponse{
        request.scope_hash,
        request.cursor,
        request.view_id,
        request.nonce,
        status,
        view,
        total_count,
        inventory.empty() ? request.cursor : inventory.back().hash,
        done,
        std::move(inventory)};
}

std::shared_ptr<const GovernancePageImmutableSnapshot>
MakeGovernancePageSnapshot(
    const uint256& scope, const uint256& view,
    const std::vector<CInv>& inventory,
    uint64_t instance_id = 1)
{
    auto budget{std::make_shared<GovernancePageSnapshotBudget>()};
    GovernancePageSnapshotReservation reservation{budget};
    std::vector<GovernancePageSnapshotEntry> entries;
    entries.reserve(inventory.size());
    for (const CInv& inv : inventory) {
        entries.push_back(GovernancePageSnapshotEntry{
            inv, std::vector<unsigned char>{0}});
    }
    std::size_t retained{
        sizeof(GovernancePageImmutableSnapshot) +
        entries.capacity() * sizeof(GovernancePageSnapshotEntry)};
    for (const auto& entry : entries) {
        retained += entry.payload.capacity();
    }
    if (!reservation.Reserve(retained)) return {};
    return GovernancePageImmutableSnapshot::Create(
        std::move(reservation), instance_id,
        /*validation_context_epoch=*/1, scope, view,
        std::move(entries));
}

} // namespace

BOOST_AUTO_TEST_CASE(pq_governance_request_is_source_and_type_bound)
{
    GovernanceRequestTracker tracker;
    const GovernanceRequestTracker::Source first_source{40, 100, {}};
    const GovernanceRequestTracker::Source relay_source{41, 101, {}};
    const CInv object{MSG_GOVERNANCE_OBJECT, uint256{20}};
    const CInv second{MSG_GOVERNANCE_OBJECT, uint256{21}};
    const CInv rejected{MSG_GOVERNANCE_OBJECT, uint256{22}};
    const CInv wrong_type{MSG_GOVERNANCE_OBJECT_VOTE, object.hash};
    const auto now{std::chrono::seconds{10}};
    const auto expiry{now + std::chrono::seconds{30}};

    BOOST_CHECK_LE(GovernanceRequestTracker::MAX_ANNOUNCEMENTS, 32U);
    BOOST_CHECK(tracker.Announce(first_source, object));
    BOOST_CHECK(tracker.Announce(first_source, second));
    BOOST_CHECK(!tracker.Announce(first_source, rejected));
    BOOST_CHECK(tracker.Announce(relay_source, object));

    const auto requested{tracker.Request(first_source.peer, now, expiry)};
    BOOST_REQUIRE(requested);
    BOOST_CHECK_EQUAL(requested->type, object.type);
    BOOST_CHECK(requested->hash == object.hash);
    BOOST_CHECK(!tracker.ReceivedResponse(relay_source.peer, object, now));
    BOOST_CHECK(!tracker.ReceivedResponse(first_source.peer, wrong_type, now));
    BOOST_CHECK(!tracker.ReceivedResponse(first_source.peer, rejected, now));
    BOOST_CHECK(tracker.IsRequested(first_source.peer, object));
    BOOST_CHECK(tracker.ReceivedResponse(first_source.peer, object, now));

    BOOST_CHECK(!tracker.Request(relay_source.peer, now, expiry));
    const auto after_cadence{now +
        GovernanceRequestTracker::MIN_VERIFICATION_INTERVAL};
    const auto relayed{
        tracker.Request(relay_source.peer, after_cadence, expiry)};
    BOOST_REQUIRE(relayed);
    BOOST_CHECK_EQUAL(relayed->type, object.type);
    BOOST_CHECK(relayed->hash == object.hash);
}

BOOST_AUTO_TEST_CASE(pq_governance_source_budget_survives_reconnect)
{
    GovernanceRequestTracker tracker;
    const GovernanceRequestTracker::Source first_connection{50, 200, {}};
    const GovernanceRequestTracker::Source reconnected{51, 200, {}};
    const CInv first{MSG_GOVERNANCE_OBJECT_VOTE, uint256{30}};
    const CInv second{MSG_GOVERNANCE_OBJECT_VOTE, uint256{31}};
    const CInv third{MSG_GOVERNANCE_OBJECT_VOTE, uint256{32}};
    const auto now{std::chrono::seconds{20}};
    const auto expiry{now + std::chrono::seconds{30}};

    BOOST_REQUIRE(tracker.Announce(first_connection, first));
    BOOST_REQUIRE(tracker.Request(first_connection.peer, now, expiry));
    tracker.Forget(first);
    BOOST_REQUIRE(tracker.Announce(first_connection, second));
    BOOST_REQUIRE(tracker.Request(first_connection.peer, now, expiry));
    tracker.Forget(second);

    tracker.DisconnectedPeer(first_connection.peer, now);
    BOOST_REQUIRE(tracker.Announce(reconnected, third));
    BOOST_CHECK(!tracker.Request(reconnected.peer, now, expiry));
    const auto refilled{now +
        GovernanceRequestTracker::SOURCE_REFILL_INTERVAL};
    BOOST_REQUIRE(tracker.Request(reconnected.peer, refilled,
                                  refilled + std::chrono::seconds{30}));

    GovernanceRequestTracker authenticated_tracker;
    const uint256 authenticated_id{99};
    const GovernanceRequestTracker::Source authenticated_first{
        60, 300, authenticated_id};
    const GovernanceRequestTracker::Source authenticated_reconnect{
        61, 301, authenticated_id};
    BOOST_REQUIRE(authenticated_tracker.Announce(authenticated_first, first));
    BOOST_REQUIRE(authenticated_tracker.Request(authenticated_first.peer, now,
                                                expiry));
    authenticated_tracker.Forget(first);
    BOOST_REQUIRE(authenticated_tracker.Announce(authenticated_first, second));
    BOOST_REQUIRE(authenticated_tracker.Request(authenticated_first.peer, now,
                                                expiry));
    authenticated_tracker.Forget(second);
    authenticated_tracker.DisconnectedPeer(authenticated_first.peer, now);
    BOOST_REQUIRE(authenticated_tracker.Announce(authenticated_reconnect,
                                                 third));
    BOOST_CHECK(!authenticated_tracker.Request(authenticated_reconnect.peer,
                                               now, expiry));
    BOOST_REQUIRE(authenticated_tracker.Request(
        authenticated_reconnect.peer, refilled,
        refilled + std::chrono::seconds{30}));
}

BOOST_AUTO_TEST_CASE(pq_governance_withhold_rotates_stable_source)
{
    const auto now{std::chrono::seconds{30}};
    const auto timeout{now + std::chrono::seconds{30}};

    // SYSCOIN: a newly connected inbound source cannot preempt an outbound
    // source merely by having its SendMessages turn run first.
    GovernanceRequestTracker priority_tracker;
    const GovernanceRequestTracker::Source inbound{70, 400, {}, false};
    const GovernanceRequestTracker::Source outbound{71, 401, {}, true};
    const CInv inbound_inv{MSG_GOVERNANCE_OBJECT, uint256{40}};
    const CInv outbound_inv{MSG_GOVERNANCE_OBJECT, uint256{41}};
    BOOST_REQUIRE(priority_tracker.Announce(inbound, inbound_inv));
    BOOST_REQUIRE(priority_tracker.Announce(outbound, outbound_inv));
    BOOST_CHECK(!priority_tracker.Request(inbound.peer, now, timeout));
    const auto preferred{
        priority_tracker.Request(outbound.peer, now, timeout)};
    BOOST_REQUIRE(preferred);
    BOOST_CHECK(preferred->hash == outbound_inv.hash);

    // SYSCOIN: withholding cools the stable netgroup and immediately rotates
    // the one global verification lane to a distinct source.
    GovernanceRequestTracker tracker;
    const GovernanceRequestTracker::Source withholder{72, 500, {}, true};
    const GovernanceRequestTracker::Source honest{73, 501, {}, true};
    const CInv fake{MSG_GOVERNANCE_OBJECT_VOTE, uint256{42}};
    const CInv real{MSG_GOVERNANCE_OBJECT_VOTE, uint256{43}};
    BOOST_REQUIRE(tracker.Announce(withholder, fake));
    BOOST_REQUIRE(tracker.Announce(honest, real));
    const auto requested{tracker.Request(withholder.peer, now, timeout)};
    BOOST_REQUIRE(requested);
    BOOST_CHECK(requested->hash == fake.hash);

    std::optional<GovernanceRequestTracker::InFlight> expired;
    const auto rotated{tracker.Request(
        honest.peer, timeout, timeout + std::chrono::seconds{30}, &expired)};
    BOOST_REQUIRE(expired);
    BOOST_CHECK_EQUAL(expired->source.peer, withholder.peer);
    BOOST_CHECK(expired->inv.hash == fake.hash);
    BOOST_REQUIRE(rotated);
    BOOST_CHECK(rotated->hash == real.hash);
    tracker.Forget(real);

    const GovernanceRequestTracker::Source reconnected{
        74, withholder.keyed_net_group, {}, true};
    const CInv next_fake{MSG_GOVERNANCE_OBJECT_VOTE, uint256{44}};
    BOOST_REQUIRE(tracker.Announce(reconnected, next_fake));
    const auto before_cooldown{
        timeout + GovernanceRequestTracker::SOURCE_FAILURE_COOLDOWN -
        std::chrono::microseconds{1}};
    BOOST_CHECK(!tracker.Request(
        reconnected.peer, before_cooldown,
        before_cooldown + std::chrono::seconds{30}));
    const auto after_cooldown{
        timeout + GovernanceRequestTracker::SOURCE_FAILURE_COOLDOWN};
    BOOST_REQUIRE(tracker.Request(
        reconnected.peer, after_cooldown,
        after_cooldown + std::chrono::seconds{30}));
}

BOOST_AUTO_TEST_CASE(pq_governance_mnauth_migrates_failure_history)
{
    GovernanceRequestTracker tracker;
    const auto now{std::chrono::seconds{40}};
    const auto expiry{now + std::chrono::seconds{30}};
    const uint256 pro_tx{uint256S("a11ce")};
    const GovernanceRequestTracker::Source unauthenticated{
        80, 600, {}, true};
    const CInv fake{MSG_GOVERNANCE_OBJECT, uint256{50}};

    BOOST_REQUIRE(tracker.Announce(unauthenticated, fake));
    BOOST_REQUIRE(tracker.Request(unauthenticated.peer, now, expiry));
    BOOST_REQUIRE(tracker.ReceivedFailure(
        unauthenticated.peer, fake, now));
    tracker.UpdateSourceIdentity(
        unauthenticated.peer, pro_tx,
        unauthenticated.keyed_net_group, true);
    tracker.DisconnectedPeer(unauthenticated.peer, now);

    // SYSCOIN: reconnecting on another network group with the authenticated
    // identity cannot discard the pre-authentication failure cooldown.
    const GovernanceRequestTracker::Source authenticated_reconnect{
        81, 601, pro_tx, true};
    const CInv retry{MSG_GOVERNANCE_OBJECT, uint256{51}};
    BOOST_REQUIRE(tracker.Announce(authenticated_reconnect, retry));
    BOOST_CHECK(!tracker.Request(
        authenticated_reconnect.peer, now, expiry));
    const auto after_cooldown{
        now + GovernanceRequestTracker::SOURCE_FAILURE_COOLDOWN};
    BOOST_REQUIRE(tracker.Request(
        authenticated_reconnect.peer, after_cooldown,
        after_cooldown + std::chrono::seconds{30}));

    GovernanceRequestTracker reverse_tracker;
    const GovernanceRequestTracker::Source reverse_connection{
        82, 700, {}, true};
    const CInv reverse_fake{MSG_GOVERNANCE_OBJECT, uint256{52}};
    BOOST_REQUIRE(reverse_tracker.Announce(
        reverse_connection, reverse_fake));
    BOOST_REQUIRE(reverse_tracker.Request(
        reverse_connection.peer, now, expiry));
    reverse_tracker.UpdateSourceIdentity(
        reverse_connection.peer, pro_tx,
        reverse_connection.keyed_net_group, true);
    BOOST_REQUIRE(reverse_tracker.ReceivedFailure(
        reverse_connection.peer, reverse_fake, now));
    reverse_tracker.DisconnectedPeer(reverse_connection.peer, now);

    // A failure after authentication is mirrored back to the network-group
    // key, so reconnecting without MNAUTH cannot recover a fresh burst.
    const GovernanceRequestTracker::Source unauthenticated_reconnect{
        83, reverse_connection.keyed_net_group, {}, true};
    const CInv reverse_retry{MSG_GOVERNANCE_OBJECT, uint256{53}};
    BOOST_REQUIRE(reverse_tracker.Announce(
        unauthenticated_reconnect, reverse_retry));
    BOOST_CHECK(!reverse_tracker.Request(
        unauthenticated_reconnect.peer, now, expiry));
    BOOST_REQUIRE(reverse_tracker.Request(
        unauthenticated_reconnect.peer, after_cooldown,
        after_cooldown + std::chrono::seconds{30}));
}

BOOST_AUTO_TEST_CASE(
    pq_governance_metadata_timeout_cools_only_exact_unauthenticated_connection)
{
    GovernanceRequestTracker tracker;
    const auto now{std::chrono::seconds{100}};
    const auto timeout{now + GOVERNANCE_PAGE_RESPONSE_TIMEOUT};
    const auto transfer_deadline{
        timeout + GOVERNANCE_PAGE_TRANSFER_TIMEOUT};
    const uint64_t shared_netgroup{750};
    const GovernanceRequestTracker::Source silent{
        84, shared_netgroup, {}, true};
    const GovernanceRequestTracker::Source sibling{
        85, shared_netgroup, {}, true};
    const auto request{MakeGovernancePageRequest({}, {}, {}, 7)};

    BOOST_REQUIRE(tracker.BeginPageSession(silent, now));
    BOOST_REQUIRE(tracker.BeginPage(request, now, transfer_deadline));
    const auto result{tracker.TakePageResult(timeout)};
    BOOST_REQUIRE(result);
    BOOST_CHECK(!result->success);
    tracker.EndPageSession();

    BOOST_CHECK(!tracker.CanUsePageSource(silent, timeout));
    BOOST_CHECK(tracker.CanUsePageSource(sibling, timeout));

    const CInv silent_inv{MSG_GOVERNANCE_OBJECT, uint256{57}};
    const CInv sibling_inv{MSG_GOVERNANCE_OBJECT, uint256{58}};
    BOOST_REQUIRE(tracker.Announce(silent, silent_inv));
    BOOST_REQUIRE(tracker.Announce(sibling, sibling_inv));
    BOOST_CHECK(!tracker.Request(
        silent.peer, timeout, timeout + std::chrono::seconds{30}));
    const auto sibling_request{tracker.Request(
        sibling.peer, timeout, timeout + std::chrono::seconds{30})};
    BOOST_REQUIRE(sibling_request);
    BOOST_CHECK(sibling_request->hash == sibling_inv.hash);
    BOOST_REQUIRE(tracker.ReceivedResponse(
        sibling.peer, sibling_inv, timeout));

    BOOST_CHECK(!tracker.BeginPageSession(silent, timeout));
    BOOST_REQUIRE(tracker.BeginPageSession(sibling, timeout));
    tracker.EndPageSession();

    const auto cooldown_boundary{
        timeout + GovernanceRequestTracker::SOURCE_FAILURE_COOLDOWN};
    const auto recovered{tracker.Request(
        silent.peer, cooldown_boundary,
        cooldown_boundary + std::chrono::seconds{30})};
    BOOST_REQUIRE(recovered);
    BOOST_CHECK(recovered->hash == silent_inv.hash);
}

BOOST_AUTO_TEST_CASE(
    pq_governance_late_valid_metadata_is_a_local_timeout)
{
    GovernanceRequestTracker tracker;
    const auto now{std::chrono::seconds{110}};
    const auto response_deadline{now + GOVERNANCE_PAGE_RESPONSE_TIMEOUT};
    const auto transfer_deadline{
        response_deadline + GOVERNANCE_PAGE_TRANSFER_TIMEOUT};
    const uint256 pro_tx{uint256S("b101")};
    const GovernanceRequestTracker::Source source{
        93, 755, pro_tx, true};
    const auto request{MakeGovernancePageRequest({}, {}, {}, 71)};
    const std::vector<CInv> inventory;
    const auto view{ComputeGovernancePageViewHash({}, inventory)};
    BOOST_REQUIRE(view);
    const auto response{MakeGovernancePageResponse(
        request, inventory, true, *view, 0)};

    BOOST_REQUIRE(tracker.BeginPageSession(source, now));
    BOOST_REQUIRE(tracker.BeginPage(request, now, transfer_deadline));
    BOOST_CHECK(!tracker.ReceivedPage(
        source.peer, response, {}, response_deadline));
    const auto result{tracker.TakePageResult(response_deadline)};
    BOOST_REQUIRE(result);
    BOOST_CHECK(!result->success);
    tracker.EndPageSession();

    // The canonical response proves delivery. A local clock discontinuity
    // must not suppress a later live governance object from this ProTx.
    BOOST_CHECK(tracker.CanUsePageSource(source, response_deadline));
    const CInv live_object{MSG_GOVERNANCE_OBJECT, uint256{64}};
    BOOST_REQUIRE(tracker.Announce(source, live_object));
    const auto live_request{tracker.Request(
        source.peer, response_deadline,
        response_deadline + std::chrono::seconds{30})};
    BOOST_REQUIRE(live_request);
    BOOST_CHECK(*live_request == live_object);
}

BOOST_AUTO_TEST_CASE(
    pq_governance_malformed_bound_metadata_is_strongly_attributed)
{
    GovernanceRequestTracker tracker;
    const auto now{std::chrono::seconds{115}};
    const auto transfer_deadline{
        now + GOVERNANCE_PAGE_RESPONSE_TIMEOUT +
        GOVERNANCE_PAGE_TRANSFER_TIMEOUT};
    const uint64_t shared_netgroup{757};
    const GovernanceRequestTracker::Source malformed_source{
        94, shared_netgroup, {}, true};
    const GovernanceRequestTracker::Source sibling{
        95, shared_netgroup, {}, true};
    const auto request{MakeGovernancePageRequest({}, {}, {}, 72)};
    const std::vector<CInv> inventory;
    const auto view{ComputeGovernancePageViewHash({}, inventory)};
    BOOST_REQUIRE(view);
    auto response{MakeGovernancePageResponse(
        request, inventory, true, *view, 0)};
    response.status = std::numeric_limits<uint8_t>::max();

    BOOST_REQUIRE(tracker.BeginPageSession(malformed_source, now));
    BOOST_REQUIRE(tracker.BeginPage(request, now, transfer_deadline));
    BOOST_CHECK(!tracker.ReceivedPage(
        malformed_source.peer, response, {}, now));
    const auto result{tracker.TakePageResult(now)};
    BOOST_REQUIRE(result);
    BOOST_CHECK(!result->success);
    tracker.EndPageSession();

    BOOST_CHECK(!tracker.CanUsePageSource(malformed_source, now));
    BOOST_CHECK(!tracker.CanUsePageSource(sibling, now));
    const auto cooldown_boundary{
        now + GovernanceRequestTracker::SOURCE_FAILURE_COOLDOWN};
    BOOST_CHECK(tracker.CanUsePageSource(sibling, cooldown_boundary));
}

BOOST_AUTO_TEST_CASE(
    pq_governance_metadata_timeout_migrates_on_mnauth)
{
    GovernanceRequestTracker tracker;
    const auto now{std::chrono::seconds{120}};
    const auto timeout{now + GOVERNANCE_PAGE_RESPONSE_TIMEOUT};
    const auto transfer_deadline{
        timeout + GOVERNANCE_PAGE_TRANSFER_TIMEOUT};
    const uint64_t shared_netgroup{760};
    const uint256 pro_tx{uint256S("b201")};
    const GovernanceRequestTracker::Source before_auth{
        86, shared_netgroup, {}, true};
    const auto request{MakeGovernancePageRequest({}, {}, {}, 8)};

    // No ordinary request precedes the timeout. MNAUTH must therefore create
    // the ProTx rate record from exact pre-authentication history alone.
    BOOST_REQUIRE(tracker.BeginPageSession(before_auth, now));
    BOOST_REQUIRE(tracker.BeginPage(request, now, transfer_deadline));
    BOOST_REQUIRE(tracker.TakePageResult(timeout));
    tracker.EndPageSession();
    tracker.UpdateSourceIdentity(
        before_auth.peer, pro_tx, shared_netgroup, true);
    tracker.DisconnectedPeer(before_auth.peer, timeout);

    const GovernanceRequestTracker::Source authenticated_reconnect{
        87, shared_netgroup + 1, pro_tx, true};
    const GovernanceRequestTracker::Source sibling{
        88, shared_netgroup, {}, true};
    const CInv cooled_inv{MSG_GOVERNANCE_OBJECT, uint256{59}};
    const CInv sibling_inv{MSG_GOVERNANCE_OBJECT, uint256{60}};
    BOOST_REQUIRE(tracker.Announce(
        authenticated_reconnect, cooled_inv));
    BOOST_REQUIRE(tracker.Announce(sibling, sibling_inv));
    BOOST_CHECK(!tracker.Request(
        authenticated_reconnect.peer, timeout,
        timeout + std::chrono::seconds{30}));
    const auto sibling_request{tracker.Request(
        sibling.peer, timeout, timeout + std::chrono::seconds{30})};
    BOOST_REQUIRE(sibling_request);
    BOOST_CHECK(sibling_request->hash == sibling_inv.hash);
    BOOST_REQUIRE(tracker.ReceivedResponse(
        sibling.peer, sibling_inv, timeout));
    BOOST_CHECK(!tracker.BeginPageSession(
        authenticated_reconnect, timeout));

    const auto cooldown_boundary{
        timeout + GovernanceRequestTracker::SOURCE_FAILURE_COOLDOWN};
    const auto recovered{tracker.Request(
        authenticated_reconnect.peer, cooldown_boundary,
        cooldown_boundary + std::chrono::seconds{30})};
    BOOST_REQUIRE(recovered);
    BOOST_CHECK(recovered->hash == cooled_inv.hash);
}

BOOST_AUTO_TEST_CASE(
    pq_governance_authenticated_metadata_timeout_does_not_cool_shared_nat)
{
    GovernanceRequestTracker tracker;
    const auto now{std::chrono::seconds{140}};
    const auto timeout{now + GOVERNANCE_PAGE_RESPONSE_TIMEOUT};
    const auto transfer_deadline{
        timeout + GOVERNANCE_PAGE_TRANSFER_TIMEOUT};
    const uint64_t shared_netgroup{770};
    const uint256 failed_identity{uint256S("b301")};
    const uint256 sibling_identity{uint256S("b302")};
    const GovernanceRequestTracker::Source failed{
        89, shared_netgroup, failed_identity, true};
    const auto request{MakeGovernancePageRequest({}, {}, {}, 9)};

    BOOST_REQUIRE(tracker.BeginPageSession(failed, now));
    BOOST_REQUIRE(tracker.BeginPage(request, now, transfer_deadline));
    BOOST_REQUIRE(tracker.TakePageResult(timeout));
    tracker.EndPageSession();

    const GovernanceRequestTracker::Source failed_reconnect{
        90, shared_netgroup + 1, failed_identity, true};
    const GovernanceRequestTracker::Source authenticated_sibling{
        91, shared_netgroup, sibling_identity, true};
    const CInv failed_inv{MSG_GOVERNANCE_OBJECT, uint256{61}};
    const CInv authenticated_inv{MSG_GOVERNANCE_OBJECT, uint256{62}};
    BOOST_REQUIRE(tracker.Announce(failed_reconnect, failed_inv));
    BOOST_REQUIRE(tracker.Announce(
        authenticated_sibling, authenticated_inv));
    BOOST_CHECK(!tracker.Request(
        failed_reconnect.peer, timeout,
        timeout + std::chrono::seconds{30}));
    const auto authenticated_request{tracker.Request(
        authenticated_sibling.peer, timeout,
        timeout + std::chrono::seconds{30})};
    BOOST_REQUIRE(authenticated_request);
    BOOST_CHECK(authenticated_request->hash == authenticated_inv.hash);
    BOOST_REQUIRE(tracker.ReceivedResponse(
        authenticated_sibling.peer, authenticated_inv, timeout));

    const GovernanceRequestTracker::Source unauthenticated_sibling{
        92, shared_netgroup, {}, true};
    const CInv unauthenticated_inv{
        MSG_GOVERNANCE_OBJECT, uint256{63}};
    const auto next_request_time{
        timeout + GovernanceRequestTracker::MIN_VERIFICATION_INTERVAL};
    BOOST_REQUIRE(tracker.Announce(
        unauthenticated_sibling, unauthenticated_inv));
    const auto unauthenticated_request{tracker.Request(
        unauthenticated_sibling.peer, next_request_time,
        next_request_time + std::chrono::seconds{30})};
    BOOST_REQUIRE(unauthenticated_request);
    BOOST_CHECK(unauthenticated_request->hash == unauthenticated_inv.hash);
    BOOST_REQUIRE(tracker.ReceivedResponse(
        unauthenticated_sibling.peer, unauthenticated_inv,
        next_request_time));

    BOOST_CHECK(!tracker.BeginPageSession(
        failed_reconnect, next_request_time));
    BOOST_REQUIRE(tracker.BeginPageSession(
        authenticated_sibling, next_request_time));
    tracker.EndPageSession();
}

BOOST_AUTO_TEST_CASE(
    pq_governance_authenticated_failures_do_not_cool_shared_nat_peers)
{
    GovernanceRequestTracker tracker;
    const auto now{std::chrono::seconds{50}};
    const uint64_t shared_netgroup{800};
    const uint256 first_identity{uint256S("b001")};
    const uint256 second_identity{uint256S("b002")};
    const GovernanceRequestTracker::Source failed{
        90, shared_netgroup, first_identity, true};
    const GovernanceRequestTracker::Source same_nat_honest{
        91, shared_netgroup, second_identity, true};

    BOOST_REQUIRE(tracker.BeginPageSession(failed, now));
    BOOST_REQUIRE(tracker.FailPageSource(failed.peer, now));
    tracker.EndPageSession();

    // The authenticated identity is the blame key. A second masternode behind
    // the same NAT remains usable, while either identity downgrade still
    // inherits the mirrored netgroup cooldown.
    BOOST_REQUIRE(tracker.BeginPageSession(same_nat_honest, now));
    tracker.EndPageSession();
    const GovernanceRequestTracker::Source failed_reconnect{
        92, shared_netgroup + 1, first_identity, true};
    BOOST_CHECK(!tracker.BeginPageSession(failed_reconnect, now));
    const GovernanceRequestTracker::Source unauthenticated_reconnect{
        93, shared_netgroup, {}, true};
    BOOST_CHECK(!tracker.BeginPageSession(
        unauthenticated_reconnect, now));
}

BOOST_AUTO_TEST_CASE(
    pq_governance_mnauth_ignores_unrelated_shared_nat_cooldown)
{
    GovernanceRequestTracker tracker;
    const auto now{std::chrono::seconds{60}};
    const auto expiry{now + std::chrono::seconds{30}};
    const uint64_t shared_netgroup{810};
    const uint256 failed_identity{uint256S("b101")};
    const uint256 migrating_identity{uint256S("b102")};
    const GovernanceRequestTracker::Source before_auth{
        94, shared_netgroup, {}, true};
    const CInv first{MSG_GOVERNANCE_OBJECT, uint256{54}};
    const CInv second{MSG_GOVERNANCE_OBJECT, uint256{55}};
    const CInv retry{MSG_GOVERNANCE_OBJECT, uint256{56}};

    // Consume the shared burst before MNAUTH so identity migration must carry
    // the restrictive token state rather than minting a new ProTx budget.
    BOOST_REQUIRE(tracker.Announce(before_auth, first));
    BOOST_REQUIRE(tracker.Request(before_auth.peer, now, expiry));
    BOOST_REQUIRE(tracker.ReceivedResponse(before_auth.peer, first, now));
    const auto second_time{
        now + GovernanceRequestTracker::MIN_VERIFICATION_INTERVAL};
    BOOST_REQUIRE(tracker.Announce(before_auth, second));
    BOOST_REQUIRE(tracker.Request(
        before_auth.peer, second_time, expiry));
    BOOST_REQUIRE(tracker.ReceivedResponse(
        before_auth.peer, second, second_time));

    const GovernanceRequestTracker::Source failed{
        95, shared_netgroup, failed_identity, true};
    BOOST_REQUIRE(tracker.BeginPageSession(failed, second_time));
    BOOST_REQUIRE(tracker.FailPageSource(failed.peer, second_time));
    tracker.EndPageSession();

    // The authenticated failure still blocks an unauthenticated reconnect on
    // this netgroup, but it must not become the newly authenticated peer's
    // ProTx cooldown merely because both peers share a NAT.
    const GovernanceRequestTracker::Source unauthenticated_reconnect{
        96, shared_netgroup, {}, true};
    BOOST_CHECK(!tracker.BeginPageSession(
        unauthenticated_reconnect, second_time));
    BOOST_REQUIRE(tracker.Announce(before_auth, retry));
    tracker.UpdateSourceIdentity(
        before_auth.peer, migrating_identity, shared_netgroup, true);

    const auto before_refill{
        second_time + GovernanceRequestTracker::MIN_VERIFICATION_INTERVAL};
    BOOST_CHECK(!tracker.Request(before_auth.peer, before_refill, expiry));
    const auto refilled{
        now + GovernanceRequestTracker::SOURCE_REFILL_INTERVAL};
    BOOST_REQUIRE(tracker.Request(before_auth.peer, refilled, expiry));
}

BOOST_AUTO_TEST_CASE(
    pq_governance_ordinary_stale_transport_is_nonpunitive)
{
    const GovernanceRequestTracker::Source source{
        96, 819, uint256S("b101"), true};
    const CInv local_context{
        MSG_GOVERNANCE_OBJECT_VOTE, uint256S("b102")};
    const CInv newer{
        MSG_GOVERNANCE_OBJECT_VOTE, uint256S("b103")};
    const CInv followup{
        MSG_GOVERNANCE_OBJECT, uint256S("b104")};
    const auto now{std::chrono::seconds{60}};
    const auto deadline{now + std::chrono::seconds{30}};

    GovernanceRequestTracker tracker;
    BOOST_REQUIRE(tracker.Announce(source, local_context));
    BOOST_REQUIRE(tracker.Announce(source, newer));
    const auto local_request{tracker.Request(source.peer, now, deadline)};
    BOOST_REQUIRE(local_request);
    const auto local_authorization{
        tracker.BeginResponse(source.peer, *local_request, now)};
    BOOST_REQUIRE(local_authorization);
    BOOST_REQUIRE(tracker.CompleteResponse(
        *local_authorization,
        GovernanceRequestTracker::ResponseOutcome::LOCAL_CONTEXT_CHANGED,
        now));
    BOOST_CHECK_EQUAL(tracker.Count(source.peer), 2U);

    const auto second_time{
        now + GovernanceRequestTracker::MIN_VERIFICATION_INTERVAL};
    const auto newer_request{
        tracker.Request(source.peer, second_time, deadline)};
    BOOST_REQUIRE(newer_request);
    BOOST_CHECK(*newer_request == newer);
    BOOST_REQUIRE(tracker.ReceivedResponse(
        source.peer, *newer_request, second_time));

    const auto retry_time{
        now + GovernanceRequestTracker::SOURCE_REFILL_INTERVAL};
    const auto missing_request{
        tracker.Request(source.peer, retry_time, deadline)};
    BOOST_REQUIRE(missing_request);
    BOOST_CHECK(*missing_request == local_context);
    const auto missing_authorization{
        tracker.BeginResponse(source.peer, *missing_request, retry_time)};
    BOOST_REQUIRE(missing_authorization);
    BOOST_REQUIRE(tracker.CompleteResponse(
        *missing_authorization,
        GovernanceRequestTracker::ResponseOutcome::NOT_FOUND,
        retry_time));
    BOOST_CHECK_EQUAL(tracker.Count(source.peer), 0U);

    // The semantic retry consumed a mutable ordinary relay promise. Its
    // subsequent disappearance must not impose the exact-page source
    // cooldown when the advertised object changed before GETDATA arrived.
    const auto third_time{
        now + 2 * GovernanceRequestTracker::SOURCE_REFILL_INTERVAL};
    BOOST_REQUIRE(tracker.Announce(source, followup));
    const auto followup_request{
        tracker.Request(source.peer, third_time, deadline)};
    BOOST_REQUIRE(followup_request);
    BOOST_CHECK(*followup_request == followup);

    GovernanceRequestTracker capacity_tracker;
    BOOST_REQUIRE(capacity_tracker.Announce(source, local_context));
    BOOST_REQUIRE(capacity_tracker.Announce(source, newer));
    const auto deferred_request{
        capacity_tracker.Request(source.peer, now, deadline)};
    BOOST_REQUIRE(deferred_request);
    const auto deferred_authorization{capacity_tracker.BeginResponse(
        source.peer, *deferred_request, now)};
    BOOST_REQUIRE(deferred_authorization);
    BOOST_REQUIRE(capacity_tracker.CompleteResponse(
        *deferred_authorization,
        GovernanceRequestTracker::ResponseOutcome::LOCAL_CONTEXT_CHANGED,
        now));
    // A tried, locally deferred item must not occupy one of the peer's two
    // ordinary slots forever and suppress a newly announced object.
    BOOST_REQUIRE(capacity_tracker.Announce(source, followup));
    BOOST_CHECK_EQUAL(capacity_tracker.Count(source.peer), 2U);
    const auto capacity_next{
        capacity_tracker.Request(source.peer, second_time, deadline)};
    BOOST_REQUIRE(capacity_next);
    BOOST_CHECK(*capacity_next == followup);
    BOOST_REQUIRE(capacity_tracker.ReceivedResponse(
        source.peer, *capacity_next, second_time));
    const auto capacity_followup{
        capacity_tracker.Request(source.peer, retry_time, deadline)};
    BOOST_REQUIRE(capacity_followup);
    BOOST_CHECK(*capacity_followup == newer);

    GovernanceRequestTracker full_tracker;
    BOOST_REQUIRE(full_tracker.Announce(source, local_context));
    BOOST_REQUIRE(full_tracker.Announce(source, newer));
    // Parent objects take precedence even if both bounded vote slots have not
    // yet been attempted; exact vote paging repairs the displaced vote.
    BOOST_REQUIRE(full_tracker.Announce(source, followup));
    BOOST_CHECK_EQUAL(full_tracker.Count(source.peer), 2U);
    const auto full_next{full_tracker.Request(source.peer, now, deadline)};
    BOOST_REQUIRE(full_next);
    BOOST_CHECK(*full_next == followup);

    const GovernanceRequestTracker::Source lower_priority{
        98, 821, {}, false};
    const CInv lower_fresh{
        MSG_GOVERNANCE_OBJECT, uint256S("b105")};
    GovernanceRequestTracker priority_tracker;
    BOOST_REQUIRE(priority_tracker.Announce(source, local_context));
    BOOST_REQUIRE(priority_tracker.Announce(source, newer));
    BOOST_REQUIRE(priority_tracker.Announce(lower_priority, lower_fresh));
    const auto first_deferred{
        priority_tracker.Request(source.peer, now, deadline)};
    BOOST_REQUIRE(first_deferred);
    auto deferred_auth{priority_tracker.BeginResponse(
        source.peer, *first_deferred, now)};
    BOOST_REQUIRE(deferred_auth);
    BOOST_REQUIRE(priority_tracker.CompleteResponse(
        *deferred_auth,
        GovernanceRequestTracker::ResponseOutcome::LOCAL_CONTEXT_CHANGED,
        now));
    const auto second_deferred{
        priority_tracker.Request(source.peer, second_time, deadline)};
    BOOST_REQUIRE(second_deferred);
    deferred_auth = priority_tracker.BeginResponse(
        source.peer, *second_deferred, second_time);
    BOOST_REQUIRE(deferred_auth);
    BOOST_REQUIRE(priority_tracker.CompleteResponse(
        *deferred_auth,
        GovernanceRequestTracker::ResponseOutcome::LOCAL_CONTEXT_CHANGED,
        second_time));
    const auto lower_time{
        second_time +
        GovernanceRequestTracker::MIN_VERIFICATION_INTERVAL};
    const auto lower_request{priority_tracker.Request(
        lower_priority.peer, lower_time, deadline)};
    BOOST_REQUIRE(lower_request);
    BOOST_CHECK(*lower_request == lower_fresh);
}

BOOST_AUTO_TEST_CASE(
    pq_governance_global_cap_admits_fresh_page_source_objects)
{
    const auto now{std::chrono::seconds{65}};
    const auto deadline{now + std::chrono::seconds{30}};
    const auto second_time{
        now + GovernanceRequestTracker::MIN_VERIFICATION_INTERVAL};
    uint64_t next_hash{0xc100};
    uint64_t next_nonce{51};
    const auto fill_to_capacity =
        [&](GovernanceRequestTracker& tracker, NodeId first_peer) {
            while (tracker.Size() <
                   GovernanceRequestTracker::MAX_ANNOUNCEMENTS) {
                const GovernanceRequestTracker::Source filler{
                    first_peer, static_cast<uint64_t>(first_peer + 5000),
                    {}, false};
                for (std::size_t slot{0};
                     slot <
                         GovernanceRequestTracker::MAX_ANNOUNCEMENTS_PER_PEER &&
                     tracker.Size() <
                         GovernanceRequestTracker::MAX_ANNOUNCEMENTS;
                     ++slot) {
                    if (!tracker.Announce(
                            filler,
                            CInv{MSG_GOVERNANCE_OBJECT,
                                 uint256S(strprintf(
                                     "%016x", next_hash++))})) {
                        return false;
                    }
                }
                ++first_peer;
            }
            return true;
        };
    const auto begin_page =
        [&](GovernanceRequestTracker& tracker,
            const GovernanceRequestTracker::Source& page_source) {
            if (!tracker.BeginPageSession(page_source, now)) return false;
            const auto request{MakeGovernancePageRequest(
                {}, {}, {}, next_nonce++)};
            return tracker.BeginPage(request, now, deadline);
        };

    {
        GovernanceRequestTracker tracker;
        const GovernanceRequestTracker::Source page_source{
            300, 5300, uint256S("c101"), true};
        const GovernanceRequestTracker::Source deferred_source{
            301, 5301, uint256S("c102"), true};
        const GovernanceRequestTracker::Source queued_vote_source{
            302, 5302, uint256S("c103"), true};
        const CInv deferred_vote{
            MSG_GOVERNANCE_OBJECT_VOTE, uint256S("c104")};
        const CInv companion_object{
            MSG_GOVERNANCE_OBJECT, uint256S("c105")};
        const CInv queued_vote{
            MSG_GOVERNANCE_OBJECT_VOTE, uint256S("c106")};
        const CInv fresh_object{
            MSG_GOVERNANCE_OBJECT, uint256S("c107")};

        BOOST_REQUIRE(begin_page(tracker, page_source));
        BOOST_REQUIRE(tracker.Announce(deferred_source, deferred_vote));
        const auto attempted{
            tracker.Request(deferred_source.peer, now, deadline)};
        BOOST_REQUIRE(attempted);
        const auto authorization{tracker.BeginResponse(
            deferred_source.peer, *attempted, now)};
        BOOST_REQUIRE(authorization);
        BOOST_REQUIRE(tracker.CompleteResponse(
            *authorization,
            GovernanceRequestTracker::ResponseOutcome::
                LOCAL_CONTEXT_CHANGED,
            now));
        BOOST_REQUIRE(tracker.Announce(
            deferred_source, companion_object));
        BOOST_REQUIRE(tracker.Announce(
            queued_vote_source, queued_vote));
        BOOST_REQUIRE(fill_to_capacity(tracker, 1000));

        BOOST_REQUIRE(tracker.Announce(page_source, fresh_object));
        BOOST_CHECK_EQUAL(tracker.Count(deferred_source.peer), 1U);
        BOOST_CHECK_EQUAL(tracker.Count(queued_vote_source.peer), 1U);
        BOOST_CHECK_EQUAL(
            tracker.Size(),
            GovernanceRequestTracker::MAX_ANNOUNCEMENTS);
        tracker.EndPageSession();
        const auto survivor{
            tracker.Request(deferred_source.peer, second_time, deadline)};
        BOOST_REQUIRE(survivor);
        BOOST_CHECK(*survivor == companion_object);
    }

    {
        GovernanceRequestTracker tracker;
        const GovernanceRequestTracker::Source page_source{
            310, 5310, uint256S("c111"), true};
        const GovernanceRequestTracker::Source deferred_source{
            311, 5311, uint256S("c112"), true};
        const GovernanceRequestTracker::Source queued_vote_source{
            312, 5312, uint256S("c113"), true};
        const CInv deferred_object{
            MSG_GOVERNANCE_OBJECT, uint256S("c114")};
        const CInv queued_vote{
            MSG_GOVERNANCE_OBJECT_VOTE, uint256S("c115")};
        const CInv fresh_object{
            MSG_GOVERNANCE_OBJECT, uint256S("c116")};

        BOOST_REQUIRE(begin_page(tracker, page_source));
        BOOST_REQUIRE(tracker.Announce(
            deferred_source, deferred_object));
        const auto attempted{
            tracker.Request(deferred_source.peer, now, deadline)};
        BOOST_REQUIRE(attempted);
        const auto authorization{tracker.BeginResponse(
            deferred_source.peer, *attempted, now)};
        BOOST_REQUIRE(authorization);
        BOOST_REQUIRE(tracker.CompleteResponse(
            *authorization,
            GovernanceRequestTracker::ResponseOutcome::
                LOCAL_CONTEXT_CHANGED,
            now));
        BOOST_REQUIRE(tracker.Announce(
            queued_vote_source, queued_vote));
        BOOST_REQUIRE(fill_to_capacity(tracker, 1100));

        BOOST_REQUIRE(tracker.Announce(page_source, fresh_object));
        BOOST_CHECK_EQUAL(tracker.Count(deferred_source.peer), 1U);
        BOOST_CHECK_EQUAL(tracker.Count(queued_vote_source.peer), 0U);
        BOOST_CHECK_EQUAL(
            tracker.Size(),
            GovernanceRequestTracker::MAX_ANNOUNCEMENTS);
    }

    {
        GovernanceRequestTracker tracker;
        const GovernanceRequestTracker::Source page_source{
            320, 5320, uint256S("c121"), true};
        const GovernanceRequestTracker::Source deferred_source{
            321, 5321, uint256S("c122"), true};
        const CInv deferred_object{
            MSG_GOVERNANCE_OBJECT, uint256S("c123")};
        const CInv rejected_vote{
            MSG_GOVERNANCE_OBJECT_VOTE, uint256S("c124")};
        const CInv fresh_object{
            MSG_GOVERNANCE_OBJECT, uint256S("c125")};

        BOOST_REQUIRE(begin_page(tracker, page_source));
        BOOST_REQUIRE(tracker.Announce(
            deferred_source, deferred_object));
        const auto attempted{
            tracker.Request(deferred_source.peer, now, deadline)};
        BOOST_REQUIRE(attempted);
        const auto authorization{tracker.BeginResponse(
            deferred_source.peer, *attempted, now)};
        BOOST_REQUIRE(authorization);
        BOOST_REQUIRE(tracker.CompleteResponse(
            *authorization,
            GovernanceRequestTracker::ResponseOutcome::
                LOCAL_CONTEXT_CHANGED,
            now));
        BOOST_REQUIRE(fill_to_capacity(tracker, 1200));

        BOOST_CHECK(!tracker.Announce(page_source, rejected_vote));
        BOOST_CHECK_EQUAL(tracker.Count(deferred_source.peer), 1U);
        BOOST_CHECK_EQUAL(
            tracker.Count(page_source.peer),
            MAX_GOVERNANCE_PAGE_INVENTORY);
        BOOST_REQUIRE(tracker.Announce(page_source, fresh_object));
        BOOST_CHECK_EQUAL(tracker.Count(deferred_source.peer), 0U);
        BOOST_CHECK_EQUAL(
            tracker.Count(page_source.peer),
            MAX_GOVERNANCE_PAGE_INVENTORY + 1U);
        BOOST_CHECK_EQUAL(
            tracker.Size(),
            GovernanceRequestTracker::MAX_ANNOUNCEMENTS);
    }

    {
        GovernanceRequestTracker tracker;
        const GovernanceRequestTracker::Source page_source{
            330, 5330, uint256S("c131"), true};
        const GovernanceRequestTracker::Source protected_source{
            331, 5331, uint256S("c132"), true};
        const GovernanceRequestTracker::Source queued_vote_source{
            332, 5332, uint256S("c133"), true};
        const CInv protected_vote{
            MSG_GOVERNANCE_OBJECT_VOTE, uint256S("c134")};
        const CInv queued_vote{
            MSG_GOVERNANCE_OBJECT_VOTE, uint256S("c135")};
        const CInv fresh_object{
            MSG_GOVERNANCE_OBJECT, uint256S("c136")};

        BOOST_REQUIRE(begin_page(tracker, page_source));
        BOOST_REQUIRE(tracker.Announce(
            protected_source, protected_vote));
        const auto requested{
            tracker.Request(protected_source.peer, now, deadline)};
        BOOST_REQUIRE(requested);
        const auto authorization{tracker.BeginResponse(
            protected_source.peer, *requested, now)};
        BOOST_REQUIRE(authorization);
        BOOST_REQUIRE(tracker.Announce(
            queued_vote_source, queued_vote));
        BOOST_REQUIRE(fill_to_capacity(tracker, 1300));

        // Global admission must not evict an ordinary item whose delivered
        // response is still being verified; a local-context result needs the
        // retained entry so it can be deferred and retried fairly.
        BOOST_REQUIRE(tracker.Announce(page_source, fresh_object));
        BOOST_CHECK_EQUAL(tracker.Count(protected_source.peer), 1U);
        BOOST_CHECK_EQUAL(tracker.Count(queued_vote_source.peer), 0U);
        BOOST_CHECK(tracker.IsRequested(
            protected_source.peer, protected_vote));
        BOOST_REQUIRE(tracker.CompleteResponse(
            *authorization,
            GovernanceRequestTracker::ResponseOutcome::
                LOCAL_CONTEXT_CHANGED,
            now));
        BOOST_CHECK_EQUAL(tracker.Count(protected_source.peer), 1U);
        BOOST_CHECK_EQUAL(
            tracker.Size(),
            GovernanceRequestTracker::MAX_ANNOUNCEMENTS);
    }

    {
        GovernanceRequestTracker tracker;
        const GovernanceRequestTracker::Source page_source{
            340, 5340, uint256S("c141"), true};
        const GovernanceRequestTracker::Source protected_source{
            341, 5341, uint256S("c142"), true};
        const CInv protected_vote{
            MSG_GOVERNANCE_OBJECT_VOTE, uint256S("c143")};
        const CInv fresh_object{
            MSG_GOVERNANCE_OBJECT, uint256S("c144")};

        BOOST_REQUIRE(begin_page(tracker, page_source));
        BOOST_REQUIRE(tracker.Announce(
            protected_source, protected_vote));
        const auto requested{
            tracker.Request(protected_source.peer, now, deadline)};
        BOOST_REQUIRE(requested);
        const auto authorization{tracker.BeginResponse(
            protected_source.peer, *requested, now)};
        BOOST_REQUIRE(authorization);
        BOOST_REQUIRE(fill_to_capacity(tracker, 1400));

        // When every other slot contains a fresh parent object, admission
        // fails instead of consuming the only delivered ordinary request.
        BOOST_CHECK(!tracker.Announce(page_source, fresh_object));
        BOOST_CHECK(tracker.IsRequested(
            protected_source.peer, protected_vote));
        BOOST_CHECK_EQUAL(
            tracker.Size(),
            GovernanceRequestTracker::MAX_ANNOUNCEMENTS);
    }
}

BOOST_AUTO_TEST_CASE(
    pq_governance_verified_orphan_transport_semantics)
{
    const GovernanceRequestTracker::Source source{
        97, 820, uint256S("b201"), true};
    const uint256 parent_hash{uint256S("b202")};
    const CInv orphan_vote{
        MSG_GOVERNANCE_OBJECT_VOTE, uint256S("b203")};
    const CInv parent{MSG_GOVERNANCE_OBJECT, parent_hash};
    const auto now{std::chrono::seconds{70}};
    const auto deadline{now + std::chrono::seconds{30}};

    GovernanceRequestTracker ordinary;
    BOOST_REQUIRE(ordinary.Announce(source, orphan_vote));
    const auto requested{
        ordinary.Request(source.peer, now, deadline)};
    BOOST_REQUIRE(requested);
    BOOST_CHECK(*requested == orphan_vote);
    const auto authorization{
        ordinary.BeginResponse(source.peer, *requested, now)};
    BOOST_REQUIRE(authorization);
    BOOST_REQUIRE(ordinary.CompleteResponse(
        *authorization,
        GovernanceRequestTracker::ResponseOutcome::
            VALID_ORPHAN_STORED,
        now));
    BOOST_CHECK(!ordinary.CompleteResponse(
        *authorization,
        GovernanceRequestTracker::ResponseOutcome::
            VALID_ORPHAN_STORED,
        now));
    BOOST_CHECK_EQUAL(ordinary.Count(source.peer), 0U);

    BOOST_REQUIRE(ordinary.Announce(source, parent));
    BOOST_CHECK(!ordinary.Request(source.peer, now, deadline));
    const auto after_cadence{
        now + GovernanceRequestTracker::MIN_VERIFICATION_INTERVAL};
    const auto parent_request{
        ordinary.Request(source.peer, after_cadence, deadline)};
    BOOST_REQUIRE(parent_request);
    BOOST_CHECK(*parent_request == parent);

    GovernanceRequestTracker exact_page;
    const std::vector<CInv> inventory{orphan_vote};
    const auto view{
        ComputeGovernancePageViewHash(parent_hash, inventory)};
    BOOST_REQUIRE(view);
    auto page_request{
        MakeGovernancePageRequest(parent_hash, {}, {}, 61)};
    const auto page_response{MakeGovernancePageResponse(
        page_request, inventory, /*done=*/true, *view,
        /*total_count=*/1)};
    BOOST_REQUIRE(exact_page.BeginPageSession(source, now));
    BOOST_REQUIRE(exact_page.BeginPage(
        page_request, now, deadline));
    BOOST_REQUIRE(exact_page.ReceivedPage(
        source.peer, page_response, inventory, now));
    const auto page_item{
        exact_page.Request(source.peer, now, deadline)};
    BOOST_REQUIRE(page_item);
    const auto page_authorization{
        exact_page.BeginResponse(source.peer, *page_item, now)};
    BOOST_REQUIRE(page_authorization);
    BOOST_CHECK(page_authorization->page_required);
    BOOST_REQUIRE(exact_page.CompleteResponse(
        *page_authorization,
        GovernanceRequestTracker::ResponseOutcome::
            VALID_ORPHAN_STORED,
        now));
    const auto failed_page{exact_page.TakePageResult(now)};
    BOOST_REQUIRE(failed_page);
    BOOST_CHECK(!failed_page->success);
    BOOST_CHECK(failed_page->request.cursor.IsNull());

    ++page_request.nonce;
    BOOST_CHECK(exact_page.BeginPage(
        page_request, after_cadence, deadline));
}

BOOST_AUTO_TEST_CASE(pq_governance_page_protocol_and_codec_are_canonical)
{
    BOOST_CHECK(!SupportsGovernancePages(
        GOVERNANCE_PAGE_PROTO_VERSION - 1));
    BOOST_CHECK(SupportsGovernancePages(GOVERNANCE_PAGE_PROTO_VERSION));
    BOOST_CHECK_LE(GOVERNANCE_PAGE_PROTO_VERSION, PROTOCOL_VERSION);

    const std::vector<CInv> complete{
        {MSG_GOVERNANCE_OBJECT, uint256{1}},
        {MSG_GOVERNANCE_OBJECT, uint256{2}},
        {MSG_GOVERNANCE_OBJECT, uint256{3}}};
    const auto view{ComputeGovernancePageViewHash({}, complete)};
    BOOST_REQUIRE(view);
    const auto request{MakeGovernancePageRequest()};
    const auto first{MakeGovernancePageResponse(
        request, {complete[0], complete[1]}, false, *view, 3)};
    BOOST_CHECK(IsValidGovernancePageResponse(request, first));

    auto malformed{first};
    malformed.nonce++;
    BOOST_CHECK(!IsValidGovernancePageResponse(request, malformed));
    malformed = first;
    malformed.status = 255;
    BOOST_CHECK(!IsValidGovernancePageResponse(request, malformed));
    malformed = first;
    malformed.inventory[1] = malformed.inventory[0];
    BOOST_CHECK(!IsValidGovernancePageResponse(request, malformed));
    malformed = first;
    malformed.total_count = 2;
    BOOST_CHECK(!IsValidGovernancePageResponse(request, malformed));

    const auto noncanonical_restart{
        MakeGovernancePageRequest({}, {}, *view, 2)};
    BOOST_CHECK(!IsValidGovernancePageResponse(
        noncanonical_restart,
        MakeGovernancePageResponse(
            noncanonical_restart, {}, true, *view, 0)));

    const auto continuation{
        MakeGovernancePageRequest({}, complete[1].hash, *view, 3)};
    const auto terminal{MakeGovernancePageResponse(
        continuation, {complete[2]}, true, *view, 3)};
    BOOST_CHECK(IsValidGovernancePageResponse(continuation, terminal));

    auto changed{MakeGovernancePageResponse(
        continuation, {}, false, uint256{99}, 4,
        GOVERNANCE_PAGE_VIEW_CHANGED)};
    BOOST_CHECK(IsValidGovernancePageResponse(continuation, changed));
    auto restart{MakeGovernancePageResponse(
        continuation, {}, false, {}, 0,
        GOVERNANCE_PAGE_RESTART_REQUIRED)};
    BOOST_CHECK(IsValidGovernancePageResponse(continuation, restart));
    auto unavailable{MakeGovernancePageResponse(
        continuation, {}, false, {}, 0,
        GOVERNANCE_PAGE_TEMPORARILY_UNAVAILABLE)};
    BOOST_CHECK(IsValidGovernancePageResponse(
        continuation, unavailable));
    auto scope_too_large{MakeGovernancePageResponse(
        continuation, {}, false, {}, 0,
        GOVERNANCE_PAGE_SCOPE_TOO_LARGE)};
    BOOST_CHECK(IsValidGovernancePageResponse(
        continuation, scope_too_large));
    scope_too_large.total_count = 1;
    BOOST_CHECK(!IsValidGovernancePageResponse(
        continuation, scope_too_large));

    CDataStream encoded{SER_NETWORK, PROTOCOL_VERSION};
    encoded << terminal;
    CGovernancePageResponse decoded;
    encoded >> decoded;
    BOOST_CHECK(decoded.scope_hash == terminal.scope_hash);
    BOOST_CHECK(decoded.cursor == terminal.cursor);
    BOOST_CHECK(decoded.request_view_id == terminal.request_view_id);
    BOOST_CHECK_EQUAL(decoded.nonce, terminal.nonce);
    BOOST_CHECK_EQUAL(decoded.status, terminal.status);
    BOOST_CHECK(decoded.view_id == terminal.view_id);
    BOOST_CHECK_EQUAL(decoded.total_count, terminal.total_count);
    BOOST_CHECK(decoded.next_cursor == terminal.next_cursor);
    BOOST_CHECK_EQUAL(decoded.done, terminal.done);
    BOOST_REQUIRE_EQUAL(decoded.inventory.size(), 1U);
    BOOST_CHECK(decoded.inventory[0].hash == complete[2].hash);

    auto oversized{first};
    oversized.inventory.push_back(complete[2]);
    CDataStream oversized_encoding{SER_NETWORK, PROTOCOL_VERSION};
    BOOST_CHECK_THROW(oversized_encoding << oversized,
                      std::ios_base::failure);

    CDataStream oversized_wire{SER_NETWORK, PROTOCOL_VERSION};
    oversized_wire << first.scope_hash << first.cursor
                   << first.request_view_id << first.nonce
                   << first.status << first.view_id << first.total_count
                   << first.next_cursor << first.done;
    WriteCompactSize(oversized_wire, 3);
    for (const CInv& inv : complete) oversized_wire << inv;
    CGovernancePageResponse rejected;
    BOOST_CHECK_THROW(oversized_wire >> rejected,
                      std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(
    pq_governance_page_accepts_bounded_masternode_transport)
{
    in_addr ipv4_addr;
    ipv4_addr.s_addr = 0xa0b0c001;
    const CAddress address{CService{ipv4_addr, 7777}, NODE_NETWORK};
    const std::string destination;
    CNode inbound{
        /*id=*/1, /*sock=*/nullptr, address,
        /*nKeyedNetGroupIn=*/1, /*nLocalHostNonceIn=*/1, CAddress{},
        destination, ConnectionType::INBOUND,
        /*inbound_onion=*/false};
    inbound.SetCommonVersion(GOVERNANCE_PAGE_PROTO_VERSION);
    BOOST_CHECK(CanUseGovernancePageProtocol(inbound));

    inbound.m_masternode_connection = true;
    BOOST_CHECK(!inbound.CanRelay());
    // An unauthenticated ordinary peer can already request bounded pages. A
    // VERSION-level masternode claim must not remove that bootstrap path while
    // MNAUTH is deferred during blockchain sync; it remains netgroup-limited.
    BOOST_CHECK(inbound.GetVerifiedProRegTxHash().IsNull());
    BOOST_CHECK(CanUseGovernancePageProtocol(inbound));
    inbound.SetVerifiedMasternode(
        uint256::ONEV, uint256::ONEV, /*global_key_version=*/1);
    BOOST_CHECK(CanUseGovernancePageProtocol(inbound));
    inbound.m_masternode_probe_connection = true;
    BOOST_CHECK(!CanUseGovernancePageProtocol(inbound));
    inbound.m_masternode_probe_connection = false;

    CNode block_only{
        /*id=*/2, /*sock=*/nullptr, address,
        /*nKeyedNetGroupIn=*/1, /*nLocalHostNonceIn=*/2, CAddress{},
        destination, ConnectionType::BLOCK_RELAY,
        /*inbound_onion=*/false};
    block_only.SetCommonVersion(GOVERNANCE_PAGE_PROTO_VERSION);
    block_only.SetVerifiedMasternode(
        uint256::ONEV, uint256::ONEV, /*global_key_version=*/1);
    BOOST_CHECK(!CanUseGovernancePageProtocol(block_only));

    CNode old_peer{
        /*id=*/3, /*sock=*/nullptr, address,
        /*nKeyedNetGroupIn=*/1, /*nLocalHostNonceIn=*/3, CAddress{},
        destination, ConnectionType::INBOUND,
        /*inbound_onion=*/false};
    old_peer.SetCommonVersion(GOVERNANCE_PAGE_PROTO_VERSION - 1);
    BOOST_CHECK(!CanUseGovernancePageProtocol(old_peer));
}

BOOST_AUTO_TEST_CASE(
    pq_governance_page_busy_response_preserves_serve_phase)
{
    in_addr ipv4_addr;
    ipv4_addr.s_addr = 0xa0b0c002;
    const CAddress address{CService{ipv4_addr, 7778}, NODE_NETWORK};
    CNode node{
        /*id=*/3, /*sock=*/nullptr, address,
        /*nKeyedNetGroupIn=*/2, /*nLocalHostNonceIn=*/3, CAddress{},
        /*addrNameIn=*/std::string{},
        ConnectionType::OUTBOUND_FULL_RELAY,
        /*inbound_onion=*/false};
    node.SetCommonVersion(GOVERNANCE_PAGE_PROTO_VERSION);
    m_node.peerman->InitializeNode(node, NODE_NETWORK);

    const PeerRef peer{m_node.peerman->GetPeerRef(node.GetId())};
    BOOST_REQUIRE(peer);
    const uint256 scope{uint256{20}};
    const uint256 prior_scope{uint256{19}};
    const uint256 view{uint256{21}};
    const uint256 cursor{uint256{22}};
    const CInv upload{MSG_GOVERNANCE_OBJECT_VOTE, uint256{23}};
    const auto now{GetTime<std::chrono::microseconds>()};
    {
        LOCK(peer->m_governance_page_upload_mutex);
        peer->m_governance_page_serve_phase =
            Peer::GovernancePageServePhase{
                /*object_done=*/true, prior_scope,
                now + std::chrono::hours{1}};
        peer->m_governance_page_serve_session =
            Peer::GovernancePageServeSession{
                /*generation=*/1, /*snapshot=*/nullptr, scope, view,
                cursor, /*last_nonce=*/10,
                /*cursor_zero_restarts=*/0,
                now + std::chrono::hours{1},
                now + std::chrono::hours{2}};
        peer->m_governance_page_uploads.emplace(
            upload, Peer::GovernancePageUpload{
                        scope, now + std::chrono::hours{1},
                        /*exact_page=*/true, /*snapshot=*/nullptr,
                        /*entry_index=*/0});
        peer->m_last_governance_page_serve_nonce = 10;
    }

    CGovernancePageRequest continuation;
    continuation.scope_hash = scope;
    continuation.cursor = cursor;
    continuation.view_id = view;
    continuation.nonce = 11;
    const auto prepared{
        m_node.peerman->PrepareGovernancePageRequest(node, continuation)};
    BOOST_REQUIRE(prepared.has_value());

    GovernancePageBuildResult busy;
    busy.response.scope_hash = scope;
    busy.response.cursor = cursor;
    busy.response.request_view_id = view;
    busy.response.nonce = continuation.nonce;
    busy.response.status = GOVERNANCE_PAGE_TEMPORARILY_UNAVAILABLE;
    busy.response.next_cursor = cursor;
    BOOST_REQUIRE(IsValidGovernancePageResponse(
        continuation, busy.response));
    BOOST_REQUIRE(m_node.peerman->SendGovernancePage(node, busy));

    {
        LOCK(peer->m_governance_page_upload_mutex);
        BOOST_CHECK(peer->m_governance_page_uploads.empty());
        BOOST_CHECK(!peer->m_governance_page_serve_session);
        BOOST_REQUIRE(peer->m_governance_page_serve_phase);
        BOOST_CHECK(peer->m_governance_page_serve_phase->object_done);
        BOOST_CHECK(peer->m_governance_page_serve_phase->last_vote_scope ==
                    prior_scope);
        BOOST_CHECK_EQUAL(peer->m_last_governance_page_serve_nonce, 11U);
    }
    BOOST_CHECK(!m_node.peerman->SendGovernancePage(node, busy));

    CGovernancePageRequest retry;
    retry.scope_hash = scope;
    retry.nonce = 12;
    BOOST_CHECK(m_node.peerman
                    ->PrepareGovernancePageRequest(node, retry)
                    .has_value());

    m_node.peerman->FinalizeNode(node);
}

BOOST_AUTO_TEST_CASE(
    pq_governance_page_upload_lanes_are_isolated)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    in_addr ipv4_addr;
    ipv4_addr.s_addr = 0xa0b0c003;
    const CAddress address{CService{ipv4_addr, 7779}, NODE_NETWORK};
    CNode node{
        /*id=*/4, /*sock=*/nullptr, address,
        /*nKeyedNetGroupIn=*/3, /*nLocalHostNonceIn=*/4, CAddress{},
        /*addrNameIn=*/std::string{},
        ConnectionType::OUTBOUND_FULL_RELAY,
        /*inbound_onion=*/false};
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    connman.Handshake(
        node, /*successfully_connected=*/true,
        ServiceFlags(NODE_NETWORK | NODE_WITNESS),
        ServiceFlags(NODE_NETWORK | NODE_WITNESS),
        PROTOCOL_VERSION, /*relay_txs=*/true);
    TestOnlyResetTimeData();

    const PeerRef peer{m_node.peerman->GetPeerRef(node.GetId())};
    BOOST_REQUIRE(peer);
    Peer::TxRelay* const tx_relay{peer->GetTxRelay()};
    BOOST_REQUIRE(tx_relay);

    const uint256 view{uint256{30}};
    const std::vector<CInv> inventory{
        {MSG_GOVERNANCE_OBJECT, uint256{10}},
        {MSG_GOVERNANCE_OBJECT, uint256{20}},
        {MSG_GOVERNANCE_OBJECT, uint256{30}},
        {MSG_GOVERNANCE_OBJECT, uint256{40}},
    };
    const auto snapshot{
        MakeGovernancePageSnapshot({}, view, inventory)};
    BOOST_REQUIRE(snapshot);

    const auto first_request{MakeGovernancePageRequest()};
    GovernancePageBuildResult first_page{
        MakeGovernancePageResponse(
            first_request, {inventory[0], inventory[1]},
            /*done=*/false, view,
            static_cast<uint32_t>(inventory.size())),
        snapshot, {0, 1}};
    BOOST_REQUIRE(IsValidGovernancePageResponse(
        first_request, first_page.response));
    BOOST_REQUIRE(m_node.peerman->SendGovernancePage(
        node, first_page));

    // Model an all-known page by leaving both exact credits unconsumed. A
    // newly accepted live object must still receive the independent ordinary
    // relay credit.
    const CInv live{
        MSG_GOVERNANCE_OBJECT, uint256{50}};
    m_node.peerman->PushTxInventoryOther(*peer, live);
    {
        LOCK(tx_relay->m_tx_inventory_mutex);
        tx_relay->m_next_inv_send_time = 1us;
    }
    BOOST_REQUIRE(m_node.peerman->SendMessages(&node));
    {
        LOCK(tx_relay->m_tx_inventory_mutex);
        BOOST_CHECK(!tx_relay->m_tx_inventory_to_send_other.count(live));
    }
    {
        LOCK(peer->m_governance_page_upload_mutex);
        BOOST_REQUIRE_EQUAL(
            peer->m_governance_page_uploads.size(),
            Peer::MAX_GOVERNANCE_UPLOADS);
        BOOST_CHECK_EQUAL(
            std::count_if(
                peer->m_governance_page_uploads.begin(),
                peer->m_governance_page_uploads.end(),
                [](const auto& upload) {
                    return upload.second.exact_page;
                }),
            MAX_GOVERNANCE_PAGE_INVENTORY);
        const auto ordinary{
            peer->m_governance_page_uploads.find(live)};
        BOOST_REQUIRE(ordinary !=
                      peer->m_governance_page_uploads.end());
        BOOST_CHECK(!ordinary->second.exact_page);
    }

    const auto continuation_request{MakeGovernancePageRequest(
        {}, first_page.response.next_cursor, view, /*nonce=*/2)};
    const auto prepared{m_node.peerman->PrepareGovernancePageRequest(
        node, continuation_request)};
    BOOST_REQUIRE(prepared.has_value());
    BOOST_CHECK(*prepared == snapshot);
    {
        LOCK(peer->m_governance_page_upload_mutex);
        BOOST_REQUIRE_EQUAL(
            peer->m_governance_page_uploads.size(), 1U);
        BOOST_REQUIRE(peer->m_governance_page_uploads.count(live));
        BOOST_CHECK(!peer->m_governance_page_uploads.at(live).exact_page);
    }

    GovernancePageBuildResult terminal_page{
        MakeGovernancePageResponse(
            continuation_request, {inventory[2], inventory[3]},
            /*done=*/true, view,
            static_cast<uint32_t>(inventory.size())),
        snapshot, {2, 3}};
    BOOST_REQUIRE(IsValidGovernancePageResponse(
        continuation_request, terminal_page.response));
    BOOST_REQUIRE(m_node.peerman->SendGovernancePage(
        node, terminal_page));
    {
        LOCK(peer->m_governance_page_upload_mutex);
        BOOST_REQUIRE_EQUAL(
            peer->m_governance_page_uploads.size(),
            Peer::MAX_GOVERNANCE_UPLOADS);
        BOOST_REQUIRE(peer->m_governance_page_uploads.count(live));
        BOOST_CHECK(!peer->m_governance_page_uploads.at(live).exact_page);
        for (std::size_t i{2}; i < inventory.size(); ++i) {
            const auto exact{
                peer->m_governance_page_uploads.find(inventory[i])};
            BOOST_REQUIRE(exact !=
                          peer->m_governance_page_uploads.end());
            BOOST_CHECK(exact->second.exact_page);
            BOOST_CHECK(exact->second.snapshot == snapshot);
            BOOST_CHECK_EQUAL(exact->second.entry_index, i);
        }
    }

    const CInv blocked_live{
        MSG_GOVERNANCE_OBJECT, uint256{60}};
    m_node.peerman->PushTxInventoryOther(*peer, blocked_live);
    {
        LOCK(tx_relay->m_tx_inventory_mutex);
        tx_relay->m_next_inv_send_time = 1us;
    }
    BOOST_REQUIRE(m_node.peerman->SendMessages(&node));
    {
        LOCK(peer->m_governance_page_upload_mutex);
        BOOST_CHECK_EQUAL(
            peer->m_governance_page_uploads.size(),
            Peer::MAX_GOVERNANCE_UPLOADS);
        BOOST_CHECK(!peer->m_governance_page_uploads.count(
            blocked_live));
    }
    {
        LOCK(tx_relay->m_tx_inventory_mutex);
        BOOST_CHECK(tx_relay->m_tx_inventory_to_send_other.count(
            blocked_live));
    }

    // A later exact page commitment for the live hash replaces the weaker
    // ordinary authorization instead of increasing the bounded capacity.
    const uint256 replacement_view{uint256{31}};
    const std::vector<CInv> replacement_inventory{
        live, {MSG_GOVERNANCE_OBJECT, uint256{70}}};
    const auto replacement_snapshot{MakeGovernancePageSnapshot(
        {}, replacement_view, replacement_inventory,
        /*instance_id=*/2)};
    BOOST_REQUIRE(replacement_snapshot);
    const auto restart_request{MakeGovernancePageRequest(
        {}, {}, {}, /*nonce=*/3)};
    const auto restarted{m_node.peerman->PrepareGovernancePageRequest(
        node, restart_request)};
    BOOST_REQUIRE(restarted.has_value());
    GovernancePageBuildResult replacement_page{
        MakeGovernancePageResponse(
            restart_request, replacement_inventory,
            /*done=*/true, replacement_view,
            static_cast<uint32_t>(replacement_inventory.size())),
        replacement_snapshot, {0, 1}};
    BOOST_REQUIRE(IsValidGovernancePageResponse(
        restart_request, replacement_page.response));
    BOOST_REQUIRE(m_node.peerman->SendGovernancePage(
        node, replacement_page));
    {
        LOCK(peer->m_governance_page_upload_mutex);
        BOOST_REQUIRE_EQUAL(
            peer->m_governance_page_uploads.size(),
            MAX_GOVERNANCE_PAGE_INVENTORY);
        for (const CInv& inv : replacement_inventory) {
            const auto exact{
                peer->m_governance_page_uploads.find(inv)};
            BOOST_REQUIRE(exact !=
                          peer->m_governance_page_uploads.end());
            BOOST_CHECK(exact->second.exact_page);
            BOOST_CHECK(exact->second.snapshot ==
                        replacement_snapshot);
        }
    }

    m_node.peerman->FinalizeNode(node);
}

BOOST_AUTO_TEST_CASE(
    pq_governance_page_lease_renews_only_on_progress)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    in_addr ipv4_addr;
    ipv4_addr.s_addr = 0xa0b0c004;
    const CAddress address{CService{ipv4_addr, 7780}, NODE_NETWORK};
    CNode node{
        /*id=*/5, /*sock=*/nullptr, address,
        /*nKeyedNetGroupIn=*/4, /*nLocalHostNonceIn=*/5, CAddress{},
        /*addrNameIn=*/std::string{},
        ConnectionType::OUTBOUND_FULL_RELAY, /*inbound_onion=*/false};
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    connman.Handshake(
        node, /*successfully_connected=*/true,
        ServiceFlags(NODE_NETWORK | NODE_WITNESS),
        ServiceFlags(NODE_NETWORK | NODE_WITNESS),
        PROTOCOL_VERSION, /*relay_txs=*/true);
    TestOnlyResetTimeData();
    const PeerRef peer{m_node.peerman->GetPeerRef(node.GetId())};
    BOOST_REQUIRE(peer);
    const uint256 view{uint256{31}};
    const std::vector<CInv> inventory{
        {MSG_GOVERNANCE_OBJECT, uint256{10}},
        {MSG_GOVERNANCE_OBJECT, uint256{20}},
        {MSG_GOVERNANCE_OBJECT, uint256{30}},
        {MSG_GOVERNANCE_OBJECT, uint256{40}},
        {MSG_GOVERNANCE_OBJECT, uint256{50}},
    };
    auto snapshot{MakeGovernancePageSnapshot({}, view, inventory)};
    BOOST_REQUIRE(snapshot);
    const std::weak_ptr<const GovernancePageImmutableSnapshot> retained{snapshot};
    const auto send_page = [&](const CGovernancePageRequest& request,
                               std::size_t offset) {
        GovernancePageBuildResult page{
            MakeGovernancePageResponse(
                request, {inventory[offset], inventory[offset + 1]},
                /*done=*/false, view,
                static_cast<uint32_t>(inventory.size())),
            snapshot, {offset, offset + 1}};
        BOOST_REQUIRE(IsValidGovernancePageResponse(request, page.response));
        BOOST_REQUIRE(m_node.peerman->SendGovernancePage(node, page));
    };
    send_page(MakeGovernancePageRequest(), 0);
    const auto original_expiry{GetTime<std::chrono::microseconds>() + 1h};
    {
        LOCK(peer->m_governance_page_upload_mutex);
        BOOST_REQUIRE(peer->m_governance_page_serve_session);
        peer->m_governance_page_serve_session->hard_expiry = original_expiry;
        peer->m_governance_page_serve_session->idle_expiry = original_expiry;
    }

    const auto restart{MakeGovernancePageRequest({}, {}, {}, /*nonce=*/2)};
    {
        const auto prepared{m_node.peerman->PrepareGovernancePageRequest(node, restart)};
        BOOST_REQUIRE(prepared.has_value());
        BOOST_CHECK(*prepared == snapshot);
    }
    send_page(restart, 0);
    {
        LOCK(peer->m_governance_page_upload_mutex);
        BOOST_REQUIRE(peer->m_governance_page_serve_session);
        BOOST_CHECK(peer->m_governance_page_serve_session->hard_expiry == original_expiry);
        BOOST_CHECK_EQUAL(peer->m_governance_page_serve_session->cursor_zero_restarts, 1U);
    }
    const auto continuation{MakeGovernancePageRequest(
        {}, inventory[1].hash, view, /*nonce=*/3)};
    {
        const auto prepared{m_node.peerman->PrepareGovernancePageRequest(node, continuation)};
        BOOST_REQUIRE(prepared.has_value());
        BOOST_CHECK(*prepared == snapshot);
    }
    const auto before{GetTime<std::chrono::microseconds>()};
    send_page(continuation, 2);
    const auto after{GetTime<std::chrono::microseconds>()};
    BOOST_CHECK(!m_node.peerman->PrepareGovernancePageRequest(node, continuation));
    {
        LOCK(peer->m_governance_page_upload_mutex);
        BOOST_REQUIRE(peer->m_governance_page_serve_session);
        const auto& session{*peer->m_governance_page_serve_session};
        BOOST_CHECK(session.hard_expiry >= before + 24h);
        BOOST_CHECK(session.hard_expiry <= after + 24h);
        BOOST_CHECK(session.hard_expiry > original_expiry);
        BOOST_CHECK(session.expected_cursor == inventory[3].hash);
        BOOST_CHECK_EQUAL(session.last_nonce, 3U);
        BOOST_REQUIRE(peer->m_governance_page_serve_phase);
        BOOST_CHECK(!peer->m_governance_page_serve_phase->object_done);
        peer->m_governance_page_serve_session->idle_expiry =
            GetTime<std::chrono::microseconds>() - 1us;
    }
    snapshot.reset();
    BOOST_CHECK(!retained.expired());
    const auto expired{m_node.peerman->PrepareGovernancePageRequest(
        node, MakeGovernancePageRequest({}, inventory[3].hash, view, /*nonce=*/4))};
    BOOST_REQUIRE(expired.has_value());
    BOOST_CHECK(!*expired);
    BOOST_CHECK(retained.expired());
    {
        LOCK(peer->m_governance_page_upload_mutex);
        BOOST_CHECK(!peer->m_governance_page_serve_session);
        BOOST_CHECK(peer->m_governance_page_uploads.empty());
        BOOST_REQUIRE(peer->m_governance_page_serve_phase);
        BOOST_CHECK(!peer->m_governance_page_serve_phase->object_done);
    }
    m_node.peerman->FinalizeNode(node);
}

namespace {
enum class GovernanceUploadRetryOutcome { DELIVER, EXPIRE, CONTEXT_CHANGED };

void CheckGovernanceUploadBackpressure(node::NodeContext& node_context,
                                      bool vote,
                                      GovernanceUploadRetryOutcome outcome)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    const auto saved_time{GetMockTime()};
    const auto now{std::chrono::seconds{1'700'000'000}};
    SetMockTime(now);
    struct RestoreTime {
        std::chrono::seconds saved;
        ~RestoreTime() { SetMockTime(saved); }
    } restore_time{saved_time};
    auto& connman{static_cast<ConnmanTestMsg&>(*node_context.connman)};
    in_addr ipv4_addr;
    ipv4_addr.s_addr = 0xa0b0c007;
    const CAddress address{CService{ipv4_addr, 7783}, NODE_NETWORK};
    CNode node{
        /*id=*/8, /*sock=*/nullptr, address,
        /*nKeyedNetGroupIn=*/7, /*nLocalHostNonceIn=*/8, CAddress{},
        /*addrNameIn=*/std::string{}, ConnectionType::OUTBOUND_FULL_RELAY,
        /*inbound_onion=*/false};
    connman.Handshake(node, /*successfully_connected=*/true,
        ServiceFlags(NODE_NETWORK | NODE_WITNESS),
        ServiceFlags(NODE_NETWORK | NODE_WITNESS),
        PROTOCOL_VERSION, /*relay_txs=*/true);
    TestOnlyResetTimeData();
    struct FinalizePeer {
        PeerManager& peerman;
        CNode& node;
        ~FinalizePeer()
        {
            peerman.FinalizeNode(node);
            governance->ObserveChainTip(nullptr);
        }
    } finalize{*node_context.peerman, node};
    const PeerRef peer{node_context.peerman->GetPeerRef(node.GetId())};
    BOOST_REQUIRE(peer);
    const CBlockIndex* tip{WITH_LOCK(::cs_main,
        return node_context.chainman->ActiveTip())};
    BOOST_REQUIRE(tip);
    // These are transport tests: reuse the existing readiness seam, and do
    // not claim the one-byte payload models governance signature admission.
    BOOST_REQUIRE(governance_tests::PublishGovernanceReadyForTest(*governance, *tip));
    const auto epoch{governance->GetPQGovernanceValidationContextEpoch()};
    BOOST_REQUIRE(epoch);

    const uint256 scope{vote ? uint256{71} : uint256{}};
    const CInv inv{vote ? MSG_GOVERNANCE_OBJECT_VOTE : MSG_GOVERNANCE_OBJECT,
                   uint256{72}};
    const std::vector<CInv> inventory{inv};
    const auto view{ComputeGovernancePageViewHash(scope, inventory)};
    BOOST_REQUIRE(view);
    auto budget{std::make_shared<GovernancePageSnapshotBudget>()};
    GovernancePageSnapshotReservation reservation{budget};
    const std::vector<unsigned char> payload{0x42};
    std::vector<GovernancePageSnapshotEntry> entries{{inv, payload}};
    BOOST_REQUIRE(reservation.Reserve(sizeof(GovernancePageImmutableSnapshot) +
        entries.capacity() * sizeof(GovernancePageSnapshotEntry) + payload.size()));
    const auto snapshot{GovernancePageImmutableSnapshot::Create(
        std::move(reservation), /*instance_id=*/1, *epoch, scope, *view,
        std::move(entries))};
    BOOST_REQUIRE(snapshot);
    if (vote) {
        // Use the actual object-phase completion before opening a vote scope.
        const auto empty_view{ComputeGovernancePageViewHash({}, {})};
        BOOST_REQUIRE(empty_view);
        GovernancePageBuildResult empty_page{
            MakeGovernancePageResponse(MakeGovernancePageRequest(), {},
                /*done=*/true, *empty_view, /*total_count=*/0), {}, {}};
        BOOST_REQUIRE(node_context.peerman->SendGovernancePage(node, empty_page));
    }
    const auto request{MakeGovernancePageRequest(scope, {}, {}, vote ? 2 : 1)};
    GovernancePageBuildResult page{
        MakeGovernancePageResponse(request, inventory, /*done=*/true, *view, 1),
        snapshot, {0}};
    BOOST_REQUIRE(node_context.peerman->SendGovernancePage(node, page));
    std::chrono::microseconds expiry;
    {
        LOCK(peer->m_governance_page_upload_mutex);
        const auto upload{peer->m_governance_page_uploads.find(inv)};
        BOOST_REQUIRE(upload != peer->m_governance_page_uploads.end());
        expiry = upload->second.expiry;
    }
    connman.FlushSendBuffer(node);
    node.fPauseSend = false;
    // Consume accounting directly: no large allocation or synthetic traffic.
    BOOST_REQUIRE(governance->ConsumeGovernancePayloadBytes(
        node.GetId(), {}, node.nKeyedNetGroup,
        GovernancePageServeRateLimiter::SOURCE_BYTE_CAPACITY, now));
    std::atomic<bool> interrupt{false};
    CDataStream getdata{SER_NETWORK, node.GetCommonVersion()};
    getdata << inventory;
    node_context.peerman->ProcessMessage(node, NetMsgType::GETDATA,
                                         getdata, now, interrupt);
    const auto check_pending = [&] {
        {
            LOCK(peer->m_getdata_requests_mutex);
            BOOST_REQUIRE_EQUAL(peer->m_getdata_requests.size(), 1U);
            BOOST_CHECK(peer->m_getdata_requests.front() == inv);
            BOOST_CHECK(peer->m_governance_getdata_retry_after == now + 1s);
        }
        {
            LOCK(peer->m_governance_page_upload_mutex);
            const auto upload{peer->m_governance_page_uploads.find(inv)};
            BOOST_REQUIRE(upload != peer->m_governance_page_uploads.end());
            BOOST_CHECK(upload->second.exact_page);
            BOOST_CHECK(upload->second.snapshot == snapshot);
            BOOST_CHECK(upload->second.scope_hash == scope);
            BOOST_CHECK_EQUAL(upload->second.entry_index, 0U);
            BOOST_CHECK(upload->second.expiry == expiry);
        }
        LOCK(node.cs_vSend);
        BOOST_CHECK(node.vSendMsg.empty());
        BOOST_CHECK(std::get<0>(node.m_transport->GetBytesToSend(false)).empty());
    };
    check_pending();
    // A deferred queue must yield to the scheduler rather than busy-loop,
    // extend its lease, emit NOTFOUND, or consume the same request twice.
    for (int pass{0}; pass < 3; ++pass) {
        BOOST_CHECK(!node_context.peerman->ProcessMessages(&node, interrupt));
        check_pending();
    }
    if (outcome == GovernanceUploadRetryOutcome::EXPIRE) {
        SetMockTime(std::chrono::duration_cast<std::chrono::seconds>(expiry) + 1s);
    } else {
        SetMockTime(now + 1s);
        if (outcome == GovernanceUploadRetryOutcome::CONTEXT_CHANGED) {
            governance->ObserveChainTip(nullptr);
            BOOST_REQUIRE(governance_tests::PublishGovernanceReadyForTest(*governance, *tip));
            BOOST_REQUIRE(governance->GetPQGovernanceValidationContextEpoch() != epoch);
        }
    }
    // No second GETDATA is supplied: the ordinary scheduler owns this retry.
    BOOST_CHECK(!node_context.peerman->ProcessMessages(&node, interrupt));
    {
        LOCK(peer->m_getdata_requests_mutex);
        BOOST_CHECK(peer->m_getdata_requests.empty());
        BOOST_CHECK(peer->m_governance_getdata_retry_after == 0us);
    }
    {
        LOCK(peer->m_governance_page_upload_mutex);
        BOOST_CHECK(!peer->m_governance_page_uploads.count(inv));
    }

    // Read the in-memory V1 send transport; the peer has no socket.
    V1Transport receiver{node.GetId(), SER_NETWORK, node.GetCommonVersion()};
    std::vector<CNetMessage> messages;
    {
        LOCK(node.cs_vSend);
        for (int part{0}; part < 8; ++part) {
            if (!node.vSendMsg.empty()) {
                const auto usage{node.vSendMsg.front().GetMemoryUsage()};
                if (node.m_transport->SetMessageToSend(node.vSendMsg.front())) {
                    node.vSendMsg.pop_front();
                    node.m_send_memusage -= usage;
                }
            }
            auto bytes{std::get<0>(node.m_transport->GetBytesToSend(!node.vSendMsg.empty()))};
            if (bytes.empty()) break;
            const auto size{bytes.size()};
            while (!bytes.empty()) BOOST_REQUIRE(receiver.ReceivedBytes(bytes));
            node.m_transport->MarkBytesSent(size);
            if (receiver.ReceivedMessageComplete()) {
                bool reject{false};
                messages.push_back(receiver.GetReceivedMessage({}, reject));
                BOOST_REQUIRE(!reject);
            }
        }
        BOOST_CHECK(node.vSendMsg.empty());
        BOOST_CHECK(std::get<0>(node.m_transport->GetBytesToSend(false)).empty());
    }
    BOOST_REQUIRE_EQUAL(messages.size(), 1U);
    if (outcome == GovernanceUploadRetryOutcome::DELIVER) {
        BOOST_CHECK_EQUAL(messages.front().m_type, vote
            ? NetMsgType::MNGOVERNANCEOBJECTVOTE : NetMsgType::MNGOVERNANCEOBJECT);
        const auto received{MakeUCharSpan(messages.front().m_recv)};
        BOOST_CHECK_EQUAL_COLLECTIONS(received.begin(), received.end(),
                                      payload.begin(), payload.end());
    } else {
        BOOST_CHECK_EQUAL(messages.front().m_type, NetMsgType::NOTFOUND);
        std::vector<CInv> not_found;
        messages.front().m_recv >> not_found;
        BOOST_CHECK(not_found == inventory);
    }
    BOOST_CHECK(!node_context.peerman->ProcessMessages(&node, interrupt));
    {
        LOCK(node.cs_vSend);
        BOOST_CHECK(node.vSendMsg.empty());
        BOOST_CHECK(std::get<0>(node.m_transport->GetBytesToSend(false)).empty());
    }
    BOOST_CHECK(!node.fDisconnect);
}
} // namespace

BOOST_AUTO_TEST_CASE(pq_governance_object_upload_retries_after_backpressure)
{
    CheckGovernanceUploadBackpressure(m_node, /*vote=*/false,
                                      GovernanceUploadRetryOutcome::DELIVER);
}

BOOST_AUTO_TEST_CASE(pq_governance_vote_upload_retries_after_backpressure)
{
    CheckGovernanceUploadBackpressure(m_node, /*vote=*/true,
                                      GovernanceUploadRetryOutcome::DELIVER);
}

BOOST_AUTO_TEST_CASE(pq_governance_deferred_upload_expires_without_payload)
{
    CheckGovernanceUploadBackpressure(m_node, /*vote=*/false,
                                      GovernanceUploadRetryOutcome::EXPIRE);
}

BOOST_AUTO_TEST_CASE(pq_governance_deferred_upload_rechecks_context)
{
    CheckGovernanceUploadBackpressure(m_node, /*vote=*/true,
                                      GovernanceUploadRetryOutcome::CONTEXT_CHANGED);
}

BOOST_AUTO_TEST_CASE(
    pq_governance_exact_upload_suppresses_redundant_ordinary_inv)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    in_addr ipv4_addr;
    ipv4_addr.s_addr = 0xa0b0c005;
    const CAddress address{CService{ipv4_addr, 7781}, NODE_NETWORK};
    CNode node{
        /*id=*/6, /*sock=*/nullptr, address,
        /*nKeyedNetGroupIn=*/5, /*nLocalHostNonceIn=*/6, CAddress{},
        /*addrNameIn=*/std::string{},
        ConnectionType::OUTBOUND_FULL_RELAY,
        /*inbound_onion=*/false};
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    connman.Handshake(
        node, /*successfully_connected=*/true,
        ServiceFlags(NODE_NETWORK | NODE_WITNESS),
        ServiceFlags(NODE_NETWORK | NODE_WITNESS),
        PROTOCOL_VERSION, /*relay_txs=*/true);
    TestOnlyResetTimeData();

    const PeerRef peer{m_node.peerman->GetPeerRef(node.GetId())};
    BOOST_REQUIRE(peer);
    Peer::TxRelay* const tx_relay{peer->GetTxRelay()};
    BOOST_REQUIRE(tx_relay);

    const CInv exact{MSG_GOVERNANCE_OBJECT, uint256S("d101")};
    const CInv later{MSG_GOVERNANCE_OBJECT, uint256S("d102")};
    const uint256 view{uint256S("d103")};
    const auto snapshot{MakeGovernancePageSnapshot({}, view, {exact})};
    BOOST_REQUIRE(snapshot);
    const auto exact_expiry{
        GetTime<std::chrono::microseconds>() + std::chrono::seconds{10}};
    {
        LOCK(peer->m_governance_page_upload_mutex);
        peer->m_governance_page_uploads.emplace(
            exact, Peer::GovernancePageUpload{
                       {}, exact_expiry, /*exact_page=*/true, snapshot, 0});
    }

    m_node.peerman->PushTxInventoryOther(*peer, exact);
    {
        LOCK(tx_relay->m_tx_inventory_mutex);
        BOOST_REQUIRE(tx_relay->m_tx_inventory_to_send_other.count(exact));
        BOOST_CHECK(!tx_relay->m_tx_inventory_known_filter.contains(
            exact.hash));
        tx_relay->m_next_inv_send_time = 1us;
    }
    BOOST_REQUIRE(m_node.peerman->SendMessages(&node));

    // GOVPAGE already announced this hash. The generic queue entry is
    // redundant and must not create a second, shorter authorization or mark
    // the hash known as though an ordinary INV had been emitted.
    {
        LOCK(tx_relay->m_tx_inventory_mutex);
        BOOST_CHECK(!tx_relay->m_tx_inventory_to_send_other.count(exact));
        BOOST_CHECK(!tx_relay->m_tx_inventory_known_filter.contains(
            exact.hash));
    }
    {
        LOCK(peer->m_governance_page_upload_mutex);
        const auto upload{peer->m_governance_page_uploads.find(exact)};
        BOOST_REQUIRE(upload != peer->m_governance_page_uploads.end());
        BOOST_CHECK(upload->second.exact_page);
        BOOST_CHECK(upload->second.snapshot == snapshot);
        BOOST_CHECK(upload->second.expiry == exact_expiry);
        upload->second.expiry =
            GetTime<std::chrono::microseconds>() - 1us;
    }

    // Once the exact credit is actually gone, an unrelated live item still
    // uses the independent ordinary lane and receives a fresh authorization.
    m_node.peerman->PushTxInventoryOther(*peer, later);
    {
        LOCK(tx_relay->m_tx_inventory_mutex);
        tx_relay->m_next_inv_send_time = 1us;
    }
    const auto before_later{GetTime<std::chrono::microseconds>()};
    BOOST_REQUIRE(m_node.peerman->SendMessages(&node));
    {
        LOCK(tx_relay->m_tx_inventory_mutex);
        BOOST_CHECK(!tx_relay->m_tx_inventory_to_send_other.count(later));
        BOOST_CHECK(tx_relay->m_tx_inventory_known_filter.contains(
            later.hash));
    }
    {
        LOCK(peer->m_governance_page_upload_mutex);
        BOOST_CHECK(!peer->m_governance_page_uploads.count(exact));
        BOOST_CHECK(!peer->m_retired_governance_ordinary_uploads.count(
            exact));
        const auto upload{peer->m_governance_page_uploads.find(later)};
        BOOST_REQUIRE(upload != peer->m_governance_page_uploads.end());
        BOOST_CHECK(!upload->second.exact_page);
        BOOST_CHECK(upload->second.expiry >=
                    before_later +
                        Peer::GOVERNANCE_ORDINARY_UPLOAD_LIFETIME);
    }

    m_node.peerman->FinalizeNode(node);
}

BOOST_AUTO_TEST_CASE(
    pq_governance_retired_ordinary_uploads_are_bounded_and_one_shot)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    in_addr ipv4_addr;
    ipv4_addr.s_addr = 0xa0b0c004;
    const CAddress address{CService{ipv4_addr, 7780}, NODE_NETWORK};
    CNode node{
        /*id=*/5, /*sock=*/nullptr, address,
        /*nKeyedNetGroupIn=*/4, /*nLocalHostNonceIn=*/5, CAddress{},
        /*addrNameIn=*/std::string{},
        ConnectionType::OUTBOUND_FULL_RELAY,
        /*inbound_onion=*/false};
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    connman.Handshake(
        node, /*successfully_connected=*/true,
        ServiceFlags(NODE_NETWORK | NODE_WITNESS),
        ServiceFlags(NODE_NETWORK | NODE_WITNESS),
        PROTOCOL_VERSION, /*relay_txs=*/true);
    TestOnlyResetTimeData();

    const PeerRef peer{m_node.peerman->GetPeerRef(node.GetId())};
    BOOST_REQUIRE(peer);
    Peer::TxRelay* const tx_relay{peer->GetTxRelay()};
    BOOST_REQUIRE(tx_relay);
    BOOST_REQUIRE_GT(
        Peer::MAX_RETIRED_GOVERNANCE_ORDINARY_UPLOADS, 1U);

    const auto now{GetTime<std::chrono::microseconds>()};
    const CInv retiring{
        MSG_GOVERNANCE_OBJECT, uint256S("d001")};
    const CInv next_live{
        MSG_GOVERNANCE_OBJECT, uint256S("d002")};
    std::vector<CInv> seeded_retired;
    seeded_retired.reserve(
        Peer::MAX_RETIRED_GOVERNANCE_ORDINARY_UPLOADS);
    {
        LOCK(peer->m_governance_page_upload_mutex);
        peer->m_governance_page_uploads.emplace(
            retiring, Peer::GovernancePageUpload{
                          {}, now - 1us, /*exact_page=*/false, {}});
        for (std::size_t i{0};
             i < Peer::MAX_RETIRED_GOVERNANCE_ORDINARY_UPLOADS;
             ++i) {
            const CInv filler{
                MSG_GOVERNANCE_OBJECT,
                uint256{static_cast<uint8_t>(100 + i)}};
            seeded_retired.push_back(filler);
            peer->m_retired_governance_ordinary_uploads.emplace(
                filler, now + std::chrono::seconds{
                                  static_cast<int64_t>(i + 1)});
        }
    }
    m_node.peerman->PushTxInventoryOther(*peer, next_live);
    {
        LOCK(tx_relay->m_tx_inventory_mutex);
        tx_relay->m_next_inv_send_time = 1us;
    }
    BOOST_REQUIRE(m_node.peerman->SendMessages(&node));

    // Expiry moves the old exact CInv into a bounded grace set while freeing
    // the independent active lane for the next INV in the same send pass.
    {
        LOCK(peer->m_governance_page_upload_mutex);
        BOOST_REQUIRE_EQUAL(
            peer->m_retired_governance_ordinary_uploads.size(),
            Peer::MAX_RETIRED_GOVERNANCE_ORDINARY_UPLOADS);
        BOOST_CHECK(
            peer->m_retired_governance_ordinary_uploads.count(retiring));
        BOOST_CHECK(!peer->m_retired_governance_ordinary_uploads.count(
            seeded_retired.front()));
        BOOST_REQUIRE(peer->m_governance_page_uploads.count(next_live));
        BOOST_CHECK(!peer->m_governance_page_uploads.at(next_live).exact_page);
    }
    {
        LOCK(tx_relay->m_tx_inventory_mutex);
        BOOST_CHECK(!tx_relay->m_tx_inventory_to_send_other.count(next_live));
    }

    // Dead grace entries are removed independently of active INV traffic.
    const CInv purged{seeded_retired[1]};
    {
        LOCK(peer->m_governance_page_upload_mutex);
        BOOST_REQUIRE(peer->m_retired_governance_ordinary_uploads.count(
            purged));
        peer->m_retired_governance_ordinary_uploads.at(purged) = now - 1us;
    }
    BOOST_REQUIRE(m_node.peerman->SendMessages(&node));
    {
        LOCK(peer->m_governance_page_upload_mutex);
        BOOST_CHECK(!peer->m_retired_governance_ordinary_uploads.count(
            purged));
    }

    // A stronger page commitment for the same hash removes the retired relay
    // grant instead of leaving a second way to consume the payload.
    const auto replacement_view{ComputeGovernancePageViewHash(
        {}, std::vector<CInv>{retiring})};
    BOOST_REQUIRE(replacement_view);
    const auto replacement_snapshot{MakeGovernancePageSnapshot(
        {}, *replacement_view, {retiring}, /*instance_id=*/3)};
    BOOST_REQUIRE(replacement_snapshot);
    const auto replacement_request{MakeGovernancePageRequest(
        {}, {}, {}, /*nonce=*/40)};
    GovernancePageBuildResult replacement_page{
        MakeGovernancePageResponse(
            replacement_request, {retiring}, /*done=*/true,
            *replacement_view, /*total_count=*/1),
        replacement_snapshot, {0}};
    BOOST_REQUIRE(IsValidGovernancePageResponse(
        replacement_request, replacement_page.response));
    BOOST_REQUIRE(m_node.peerman->SendGovernancePage(
        node, replacement_page));
    {
        LOCK(peer->m_governance_page_upload_mutex);
        BOOST_CHECK(!peer->m_retired_governance_ordinary_uploads.count(
            retiring));
        const auto exact{peer->m_governance_page_uploads.find(retiring)};
        BOOST_REQUIRE(exact != peer->m_governance_page_uploads.end());
        BOOST_CHECK(exact->second.exact_page);
        BOOST_CHECK(exact->second.snapshot == replacement_snapshot);
    }

    // Retired ordinary credits are consumed before lookup or serialization,
    // so even a now-missing payload cannot reuse the one-shot authorization.
    const CInv one_shot{
        MSG_GOVERNANCE_OBJECT_VOTE, uint256S("d003")};
    {
        LOCK(peer->m_governance_page_upload_mutex);
        peer->m_retired_governance_ordinary_uploads.emplace(
            one_shot, now + GOVERNANCE_PAGE_TRANSFER_TIMEOUT);
    }
    connman.FlushSendBuffer(node);
    node.fPauseSend = false;
    std::atomic<bool> interrupt{false};
    CDataStream getdata{SER_NETWORK, node.GetCommonVersion()};
    getdata << std::vector<CInv>{one_shot};
    BOOST_REQUIRE(!node.fDisconnect);
    m_node.peerman->ProcessMessage(
        node, NetMsgType::GETDATA, getdata, now, interrupt);
    BOOST_CHECK(!node.fDisconnect);
    {
        LOCK(peer->m_getdata_requests_mutex);
        BOOST_CHECK(peer->m_getdata_requests.empty());
    }
    {
        LOCK(peer->m_governance_page_upload_mutex);
        BOOST_CHECK(!peer->m_retired_governance_ordinary_uploads.count(
            one_shot));
    }
    std::size_t retired_after_first{0};
    {
        LOCK(peer->m_governance_page_upload_mutex);
        retired_after_first =
            peer->m_retired_governance_ordinary_uploads.size();
    }
    CDataStream repeated_getdata{SER_NETWORK, node.GetCommonVersion()};
    repeated_getdata << std::vector<CInv>{one_shot};
    connman.FlushSendBuffer(node);
    node.fPauseSend = false;
    m_node.peerman->ProcessMessage(
        node, NetMsgType::GETDATA, repeated_getdata, now, interrupt);
    {
        LOCK(peer->m_getdata_requests_mutex);
        BOOST_CHECK(peer->m_getdata_requests.empty());
    }
    {
        LOCK(peer->m_governance_page_upload_mutex);
        BOOST_CHECK_EQUAL(
            peer->m_retired_governance_ordinary_uploads.size(),
            retired_after_first);
    }

    m_node.peerman->FinalizeNode(node);
}

// Exercise the serialized payload handler and its scoped response destructor,
// including the distinction between a bad peer and unavailable local authority.
BOOST_AUTO_TEST_CASE(pq_governance_vote_handler_defers_unavailable_registry)
{
    using namespace llmq::pq;
    using ReadFault = test::PQRegistryReadErrorTestAccess;
    LOCK(NetEventsInterface::g_msgproc_mutex);
    auto& chainman{static_cast<TestChainstateManager&>(*m_node.chainman)};
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    constexpr int preparation_height{1295};
    constexpr int activation_height{1296};
    constexpr int tip_height{1297};
    const auto original_time{GetMockTime()};
    SetMockTime(std::chrono::seconds{1'700'000'000});
    std::vector<uint256> hashes(tip_height + 1);
    std::vector<CBlockIndex> indices(tip_height + 1);
    for (int height{0}; height <= tip_height; ++height) {
        WriteLE32(hashes[height].begin(), 920'000 + height);
        indices[height].nHeight = height;
        indices[height].nTime = GetTime<std::chrono::seconds>().count();
        indices[height].pprev = height ? &indices[height - 1] : nullptr;
        indices[height].phashBlock = &hashes[height];
        indices[height].BuildSkip();
    }
    struct RestoreContext {
        ChainstateManager& chainman;
        Consensus::Params& consensus;
        Consensus::Params original_consensus;
        CBlockIndex* original_tip;
        std::unique_ptr<CDeterministicMNManager> original_manager;
        int sync_mode;
        std::chrono::seconds time;
        ~RestoreContext()
        {
            masternodeSync.SetSyncMode(sync_mode);
            LOCK(::cs_main);
            governance->ObserveChainTip(nullptr);
            chainman.ActiveChain().SetTip(*original_tip);
            deterministicMNManager = std::move(original_manager);
            consensus = original_consensus;
            SetMockTime(time);
        }
    } restore{chainman, consensus, consensus,
              WITH_LOCK(::cs_main, return chainman.ActiveTip()),
              std::move(deterministicMNManager), masternodeSync.GetAssetID(),
              original_time};
    BOOST_REQUIRE(restore.original_tip);
    consensus.DIP0003Height = preparation_height - 1;
    consensus.DIP0003EnforcementHeight = preparation_height - 1;
    consensus.nPQPreparationHeight = preparation_height;
    consensus.nPQActivationHeight = activation_height;
    consensus.nPQChainLockEpochOrigin = 1440;
    consensus.nPQRegistrationCutoffBlocks = 144;
    consensus.nPQFutureHorizonEpochs = 8;
    PQRegistryConfig config;
    BOOST_REQUIRE(GetPQRegistryConfig(consensus, config) ==
                  PQRegistryDeploymentResult::VALID);
    const DBParams dmn_params{
        .path = m_path_root / "governance_vote_handler_evodb",
        .cache_bytes = 1 << 20,
        .memory_only = false,
        .wipe_data = false,
    };
    auto registry_params{dmn_params};
    registry_params.path = m_path_root / "governance_vote_handler_evodb_pq_registry";
    registry_params.cache_bytes /= 2;
    const auto root{PQRegistrySnapshot{}.RecomputeConsensusStateRoot(
        consensus.hashGenesisBlock)};
    BOOST_REQUIRE(root);
    {
        PQRegistryManager writer{
            registry_params, consensus.hashGenesisBlock, config,
            evo::MakeAuxiliaryHistoryGCDeployment(consensus).configuration_id};
        for (int height{preparation_height}; height <= tip_height; ++height) {
            PQRegistryDiskSnapshot disk;
            disk.is_checkpoint = height == preparation_height;
            disk.height = height;
            disk.block_hash = hashes[height];
            disk.previous_block_hash = hashes[height - 1];
            disk.previous_consensus_state_root = *root;
            disk.consensus_state_root = *root;
            BOOST_REQUIRE(writer.WriteExactSnapshotForTesting(disk.block_hash, disk));
        }
    }
    const llmq::pq::test::OwnerKey key{71};
    VotingKeyRecord voting_key;
    const auto& voting_public{key.public_key};
    voting_key.commitment = VotingAuthorityCommitment(consensus.hashGenesisBlock, voting_public);
    voting_key.key_version = 1;
    voting_key.activated_height = activation_height;
    const uint256 pro_tx_hash{uint256{211}};
    const COutPoint collateral{uint256{212}, 0};
    CKey owner_key;
    owner_key.MakeNewKey(true);
    auto state{std::make_shared<CDeterministicMNState>()};
    state->keyIDOwner = owner_key.GetPubKey().GetID();
    state->keyIDVoting = state->keyIDOwner;
    state->nRegisteredHeight = preparation_height - 1;
    state->pqVotingKey = voting_key;
    BOOST_REQUIRE(state->pqOwnerKey.UpdateCommitment(llmq::pq::RoleCommitment{0x55}, preparation_height));
    auto member{std::make_shared<CDeterministicMN>(1)};
    member->proTxHash = pro_tx_hash;
    member->collateralOutpoint = collateral;
    member->pdmnState = std::move(state);
    CDeterministicMNList mn_list{hashes[tip_height], tip_height, 1};
    mn_list.AddMN(member, /*fBumpTotalCount=*/false);
    deterministicMNManager = std::make_unique<CDeterministicMNManager>(dmn_params);
    deterministicMNManager->m_evoDb->WriteCache(hashes[tip_height], mn_list);
    WITH_LOCK(::cs_main, chainman.ActiveChain().SetTip(indices[tip_height]));
    if (chainman.IsInitialBlockDownload()) chainman.JumpOutOfIbd();
    masternodeSync.SetSyncMode(MASTERNODE_SYNC_FINISHED);

    // Load minimal proposal parents through the existing store format. Parent
    // collateral admission is independent of the vote/transport boundary here.
    struct ParentStore : GovernanceStore {
        void Add(const CGovernanceObject& object)
        {
            LOCK(cs);
            mapObjects.emplace(object.GetHash(), object);
        }
    } parents;
    std::vector<uint256> parent_hashes;
    for (int revision{1}; revision <= 18; ++revision) {
        CGovernanceObject parent{
            {}, revision, GetTime<std::chrono::seconds>().count(), {},
            "7b2274797065223a317d"};
        parent_hashes.push_back(parent.GetHash());
        parents.Add(parent);
    }
    CDataStream stored{SER_DISK, PROTOCOL_VERSION};
    stored << parents;
    stored >> static_cast<GovernanceStore&>(*governance);
    BOOST_REQUIRE(governance_tests::PublishGovernanceReadyForTest(
        *governance, indices[tip_height]));
    const auto sign_vote{[&](CGovernanceVote& vote, int signed_height,
                           bool bad_signature = false) {
        GovernanceAuthorization authorization;
        authorization.signed_height = signed_height;
        authorization.signed_block_hash = hashes[signed_height];
        authorization.pro_tx_hash = pro_tx_hash;
        authorization.global_key_version = 1;
        authorization.signer_type = GovernanceSigner::FUNDING_VOTER;
        authorization.voting_public_key = voting_public;
        authorization.voting_leaf_version = p2mr::SHRINCS_PAYMENT_LEAF;
        const auto digest{GetGovernanceFundingAuthorizationHash(
            consensus.hashGenesisBlock, voting_key, authorization,
            vote.GetSignatureHash())};
        BOOST_REQUIRE(digest);
        authorization.signature = key.SignVote(*digest);
        std::vector<unsigned char> encoded;
        BOOST_REQUIRE(EncodeGovernanceAuthorization(authorization, encoded));
        if (bad_signature) encoded.back() ^= 1;
        vote.SetSignature(std::move(encoded));
    }};

    enum class VoteKind { FRESH, ALTERNATE_ENCODING, SUPERSEDED };
    enum class Fault { MISSING, THROWN, BAD_SIGNATURE };
    std::size_t scenario{0};
    uint64_t nonce{1};
    for (const auto fault : {Fault::MISSING, Fault::THROWN, Fault::BAD_SIGNATURE}) {
        for (const bool page : {false, true}) {
            for (const auto kind : {VoteKind::FRESH, VoteKind::ALTERNATE_ENCODING,
                                    VoteKind::SUPERSEDED}) {
                BOOST_TEST_CONTEXT("fault=" << int(fault) << ", page=" << page
                                   << ", vote kind=" << int(kind)) {
                    SetMockTime(GetMockTime() + 3s);
                    const auto parent_hash{parent_hashes.at(scenario++)};
                    in_addr ip;
                    ip.s_addr = 0xa0b0c100 + scenario;
                    CNode node{
                        NodeId(9200 + scenario), nullptr,
                        CAddress{CService{ip, 7790}, NODE_NETWORK},
                        9200 + scenario, 9200 + scenario, CAddress{}, {},
                        ConnectionType::OUTBOUND_FULL_RELAY, false};
                    connman.Handshake(node, true,
                        ServiceFlags(NODE_NETWORK | NODE_WITNESS),
                        ServiceFlags(NODE_NETWORK | NODE_WITNESS),
                        PROTOCOL_VERSION, true);
                    TestOnlyResetTimeData();
                    struct Finalize {
                        PeerManager& peerman;
                        CNode& node;
                        ~Finalize()
                        {
                            peerman.EndGovernancePageSession();
                            peerman.FinalizeNode(node);
                        }
                    } finalize{*m_node.peerman, node};
                    const auto peer{m_node.peerman->GetPeerRef(node.GetId())};
                    BOOST_REQUIRE(peer);
                    CGovernanceVote vote{
                        collateral, parent_hash, VOTE_SIGNAL_FUNDING, VOTE_OUTCOME_YES};
                    vote.SetTime(100);
                    sign_vote(vote, tip_height, fault == Fault::BAD_SIGNATURE);
                    CGovernanceVote known{vote};
                    if (kind == VoteKind::SUPERSEDED) known.SetTime(101);
                    if (kind != VoteKind::FRESH) sign_vote(known, activation_height);
                    if (kind == VoteKind::ALTERNATE_ENCODING) {
                        BOOST_REQUIRE(known.GetHash() == vote.GetHash());
                        BOOST_REQUIRE(!known.HasSameWireEncoding(vote));
                    }
                    const CInv inv{MSG_GOVERNANCE_OBJECT_VOTE, vote.GetHash()};
                    bool page_session_started{false};
                    const auto request{[&](bool announce, bool complete_locally = false)
                        EXCLUSIVE_LOCKS_REQUIRED(NetEventsInterface::g_msgproc_mutex) {
                        if (page) {
                            if (!page_session_started) {
                                BOOST_REQUIRE(m_node.peerman->BeginGovernancePageSession(node));
                                page_session_started = true;
                            }
                            const auto req{MakeGovernancePageRequest(
                                parent_hash, {}, {}, nonce++)};
                            const auto view{ComputeGovernancePageViewHash(parent_hash, {inv})};
                            BOOST_REQUIRE(view);
                            const auto response{MakeGovernancePageResponse(
                                req, {inv}, true, *view, 1)};
                            BOOST_REQUIRE(m_node.peerman->RequestGovernancePage(
                                node, req, GetTime<std::chrono::microseconds>() + 30s));
                            BOOST_REQUIRE(m_node.peerman->ReceiveGovernancePage(
                                node.GetId(), response, {inv}));
                        } else if (announce) {
                            CDataStream inventory{SER_NETWORK, node.GetCommonVersion()};
                            inventory << std::vector<CInv>{inv};
                            std::atomic<bool> interrupt{false};
                            m_node.peerman->ProcessMessage(node, NetMsgType::INV,
                                inventory, GetTime<std::chrono::microseconds>(), interrupt);
                        }
                        connman.FlushSendBuffer(node);
                        node.fPauseSend = false;
                        BOOST_REQUIRE(m_node.peerman->SendMessages(&node));
                        BOOST_REQUIRE_EQUAL(WITH_LOCK(::cs_main,
                            return m_node.peerman->GetRequestedCount(node.GetId())),
                            complete_locally ? 0U : 1U);
                    }};
                    const auto install_known{[&] {
                        if (kind == VoteKind::FRESH) return;
                        CGovernanceException error;
                        BOOST_REQUIRE_MESSAGE(governance->ProcessVoteAndRelay(
                            known, mn_list, error, connman, *m_node.peerman), error.what());
                    }};
                    const auto deliver{[&] {
                        CDataStream payload{SER_NETWORK, node.GetCommonVersion()};
                        payload << vote;
                        governance->ProcessMessage(&node, NetMsgType::MNGOVERNANCEOBJECTVOTE,
                            payload, connman, *m_node.peerman);
                        BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main,
                            return m_node.peerman->GetRequestedCount(node.GetId())), 0U);
                    }};
                    const auto check_stored{[&](bool accepted) {
                        LOCK(governance->cs);
                        const auto* object{governance->FindConstGovernanceObject(parent_hash)};
                        BOOST_REQUIRE(object);
                        BOOST_CHECK_EQUAL(object->GetVoteFile().GetVoteCount(),
                            accepted || kind != VoteKind::FRESH ? 1 : 0);
                        if (kind != VoteKind::FRESH) {
                            const auto retained{object->GetVoteFile().GetVote(known.GetHash())};
                            BOOST_REQUIRE(retained);
                            BOOST_CHECK(retained->HasSameWireEncoding(known));
                        }
                        if (kind == VoteKind::SUPERSEDED) {
                            BOOST_CHECK(!object->GetVoteFile().HasVote(vote.GetHash()));
                        }
                    }};
                    // Establish transport authorization before admitting a
                    // same-hash/newer local vote: SendMessages can resolve a
                    // known hash locally without invoking the payload handler.
                    request(true);
                    install_known();
                    if (kind == VoteKind::SUPERSEDED && fault != Fault::BAD_SIGNATURE) {
                        // Let full verification and commit-time context binding
                        // pass, then fail the handler's superseded-response
                        // recheck. Preparing the guard here keeps disk reads and
                        // restoration outside the logger callback.
                        std::optional<ReadFault::ScopedMissingSnapshot> missing;
                        if (fault == Fault::MISSING) missing.emplace(
                            *deterministicMNManager, hashes[tip_height],
                            /*defer_removal=*/true);
                        bool injected{false};
                        {
                            DebugLogHelper inject{
                                "CGovernanceObject::ProcessVote -- Obsolete vote",
                                [&](const std::string* line) {
                                    if (line && !injected) {
                                        if (missing) missing->Remove();
                                        else ReadFault::FailNextRead(*deterministicMNManager);
                                        injected = true;
                                    }
                                    return line != nullptr;
                                }};
                            deliver();
                        }
                        BOOST_REQUIRE(injected);
                        if (missing) BOOST_REQUIRE(missing->Restore());
                    } else if (fault == Fault::MISSING) {
                        ReadFault::ScopedMissingSnapshot missing{
                            *deterministicMNManager, hashes[tip_height]};
                        deliver();
                        BOOST_REQUIRE(missing.Restore());
                    } else {
                        if (fault == Fault::THROWN) ReadFault::FailNextRead(*deterministicMNManager);
                        deliver();
                    }
                    const bool invalid{fault == Fault::BAD_SIGNATURE};
                    BOOST_CHECK_EQUAL(WITH_LOCK(peer->m_misbehavior_mutex,
                        return peer->m_misbehavior_score), invalid && !page ? 20 : 0);
                    BOOST_CHECK_EQUAL(m_node.peerman->CanUseGovernancePageSource(node), !invalid);
                    const auto failed_page{m_node.peerman->TakeGovernancePageResult()};
                    BOOST_CHECK_EQUAL(failed_page.has_value(), page);
                    if (failed_page) BOOST_CHECK(!failed_page->success);
                    check_stored(false);
                    if (invalid) continue;

                    SetMockTime(GetMockTime() + GovernanceRequestTracker::SOURCE_REFILL_INTERVAL);
                    // Ordinary deferral retains its announcement; retry without
                    // a new INV. Both lanes reuse this peer before the failure
                    // cooldown could expire. An alternate's exact known hash is
                    // now completed locally by SendMessages; fresh and superseded
                    // votes pass through the payload handler again after recovery.
                    const bool complete_locally{kind == VoteKind::ALTERNATE_ENCODING};
                    request(false, complete_locally);
                    if (!complete_locally) deliver();
                    BOOST_CHECK_EQUAL(WITH_LOCK(peer->m_misbehavior_mutex,
                        return peer->m_misbehavior_score), 0);
                    BOOST_CHECK(m_node.peerman->CanUseGovernancePageSource(node));
                    const auto recovered_page{m_node.peerman->TakeGovernancePageResult()};
                    BOOST_CHECK_EQUAL(recovered_page.has_value(), page);
                    if (recovered_page) BOOST_CHECK(recovered_page->success);
                    check_stored(kind == VoteKind::FRESH);
                }
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(pq_governance_page_session_reservation_is_atomic)
{
    GovernanceRequestTracker tracker;
    std::vector<GovernanceRequestTracker::Source> sources;
    for (int i{0}; i < 15; ++i) {
        sources.push_back(GovernanceRequestTracker::Source{
            100 + i, static_cast<uint64_t>(1000 + i), {}, i % 2 == 0});
        BOOST_REQUIRE(tracker.Announce(
            sources.back(),
            CInv{MSG_GOVERNANCE_OBJECT,
                 uint256{static_cast<uint8_t>(100 + 2 * i)}}));
        BOOST_REQUIRE(tracker.Announce(
            sources.back(),
            CInv{MSG_GOVERNANCE_OBJECT,
                 uint256{static_cast<uint8_t>(101 + 2 * i)}}));
    }
    BOOST_REQUIRE_EQUAL(tracker.Size(), 30U);

    const auto page_source{sources.front()};
    const auto now{std::chrono::seconds{100}};
    BOOST_REQUIRE(tracker.BeginPageSession(page_source, now));
    BOOST_CHECK(tracker.HasActivePageSession());
    BOOST_CHECK_EQUAL(tracker.Size(), 30U);
    BOOST_CHECK_EQUAL(tracker.Count(page_source.peer), 2U);
    BOOST_REQUIRE(tracker.Announce(
        page_source,
        CInv{MSG_GOVERNANCE_OBJECT, uint256{250}}));
    BOOST_CHECK_EQUAL(tracker.Size(), 31U);

    const auto deadline{now + std::chrono::seconds{30}};
    BOOST_CHECK(!tracker.Request(sources[1].peer, now, deadline));

    const std::vector<CInv> complete{
        {MSG_GOVERNANCE_OBJECT, uint256{104}},
        {MSG_GOVERNANCE_OBJECT, uint256{201}},
        {MSG_GOVERNANCE_OBJECT, uint256{202}}};
    const auto view{ComputeGovernancePageViewHash({}, complete)};
    BOOST_REQUIRE(view);
    const auto request{MakeGovernancePageRequest({}, {}, {}, 11)};
    BOOST_REQUIRE(tracker.BeginPage(request, now, deadline));

    const auto relayed_while_waiting{
        tracker.Request(sources[2].peer, now, deadline)};
    BOOST_REQUIRE(relayed_while_waiting);
    BOOST_CHECK(relayed_while_waiting->hash == uint256{104});
    const auto page_now{now};
    const auto response{MakeGovernancePageResponse(
        request, {complete[0], complete[1]}, false, *view, 3)};
    BOOST_CHECK(!tracker.ReceivedPage(
        page_source.peer, response,
        {complete[0], CInv{MSG_GOVERNANCE_OBJECT, uint256{249}}},
        page_now));
    BOOST_CHECK(tracker.IsPageRequested(page_source.peer, response));
    BOOST_REQUIRE(tracker.ReceivedPage(
        page_source.peer, response, {complete[0], complete[1]},
        page_now));

    const auto ordinary_authorization{tracker.BeginResponse(
        sources[2].peer, *relayed_while_waiting, page_now)};
    BOOST_REQUIRE(ordinary_authorization);
    BOOST_CHECK(!ordinary_authorization->page_required);
    BOOST_REQUIRE(tracker.CompleteResponse(
        *ordinary_authorization,
        GovernanceRequestTracker::ResponseOutcome::NOT_FOUND,
        page_now));
    BOOST_CHECK(!tracker.TakePageResult(page_now));
    BOOST_REQUIRE(tracker.Announce(
        sources[2],
        CInv{MSG_GOVERNANCE_OBJECT, uint256{249}}));

    const auto first{tracker.Request(page_source.peer, page_now, deadline)};
    BOOST_REQUIRE(first);
    BOOST_CHECK(first->hash == complete[0].hash);
    BOOST_CHECK(!tracker.ReceivedResponse(
        page_source.peer, *first, page_now));
    BOOST_CHECK(tracker.IsRequested(page_source.peer, *first));
    const auto authorization{
        tracker.BeginResponse(page_source.peer, *first, page_now)};
    BOOST_REQUIRE(authorization);
    BOOST_CHECK(authorization->page_required);
    BOOST_CHECK(authorization->page_scope.IsNull());
    tracker.Forget(*first);
    BOOST_CHECK(!tracker.BeginResponse(
        page_source.peer, *first, now).has_value());
    BOOST_REQUIRE(tracker.CompleteResponse(
        *authorization,
        GovernanceRequestTracker::ResponseOutcome::
            VALID_OR_EXACT_KNOWN,
        page_now));

    const auto after_cadence{
        page_now + GovernanceRequestTracker::MIN_VERIFICATION_INTERVAL};
    const auto second{
        tracker.Request(page_source.peer, after_cadence, deadline)};
    BOOST_REQUIRE(second);
    BOOST_CHECK(second->hash == complete[1].hash);
    const auto second_authorization{
        tracker.BeginResponse(page_source.peer, *second, after_cadence)};
    BOOST_REQUIRE(second_authorization);
    BOOST_REQUIRE(tracker.CompleteResponse(
        *second_authorization,
        GovernanceRequestTracker::ResponseOutcome::VALID_SUPERSEDED,
        after_cadence));

    const auto result{tracker.TakePageResult(after_cadence)};
    BOOST_REQUIRE(result);
    BOOST_CHECK(result->success);
    BOOST_REQUIRE(result->response);
    BOOST_CHECK_EQUAL(result->response->status, GOVERNANCE_PAGE_OK);
    BOOST_CHECK_EQUAL(result->response->total_count, 3U);
    BOOST_REQUIRE_EQUAL(result->response->inventory.size(), 2U);
    BOOST_CHECK(tracker.HasActivePageSession());
    BOOST_CHECK_EQUAL(tracker.Size(), 31U);
    BOOST_CHECK(!tracker.Request(sources[1].peer, after_cadence, deadline));

    const auto reused_nonce{MakeGovernancePageRequest(
        {}, complete[1].hash, *view, request.nonce)};
    BOOST_CHECK(!tracker.BeginPage(
        reused_nonce, after_cadence, deadline));
    const auto continuation{MakeGovernancePageRequest(
        {}, complete[1].hash, *view, 12)};
    BOOST_CHECK(tracker.BeginPage(
        continuation, after_cadence, deadline));
    tracker.EndPageSession();
    BOOST_CHECK(!tracker.HasActivePageSession());
    BOOST_CHECK_EQUAL(tracker.Size(), 29U);
    BOOST_CHECK(tracker.Announce(
        page_source,
        CInv{MSG_GOVERNANCE_OBJECT, uint256{250}}));

    GovernanceRequestTracker malformed;
    BOOST_REQUIRE(malformed.BeginPageSession(page_source, now));
    BOOST_REQUIRE(malformed.BeginPage(request, now, deadline));
    auto wrong_scope{response};
    wrong_scope.scope_hash = uint256{1};
    BOOST_CHECK(!malformed.ReceivedPage(
        page_source.peer, wrong_scope, {}, now));
    BOOST_CHECK(malformed.RejectPage(
        page_source.peer, wrong_scope, now));
    const auto malformed_result{malformed.TakePageResult(now)};
    BOOST_REQUIRE(malformed_result);
    BOOST_CHECK(!malformed_result->success);
    BOOST_CHECK(!malformed.BeginPage(request, now, deadline));
}

BOOST_AUTO_TEST_CASE(pq_governance_page_semantics_retry_and_deadline)
{
    GovernanceRequestTracker tracker;
    const GovernanceRequestTracker::Source source_a{200, 2000, {}, true};
    const GovernanceRequestTracker::Source source_b{201, 2001, {}, true};
    const uint256 parent{uint256S("5000")};
    const std::vector<CInv> inventory{
        {MSG_GOVERNANCE_OBJECT_VOTE, uint256S("5001")},
        {MSG_GOVERNANCE_OBJECT_VOTE, uint256S("5002")}};
    const auto view{ComputeGovernancePageViewHash(parent, inventory)};
    BOOST_REQUIRE(view);
    const auto now{std::chrono::seconds{200}};
    const auto deadline{now + std::chrono::seconds{30}};

    BOOST_REQUIRE(tracker.BeginPageSession(source_a, now));
    auto request{MakeGovernancePageRequest(parent, {}, {}, 21)};
    BOOST_REQUIRE(tracker.BeginPage(request, now, deadline));
    auto response{MakeGovernancePageResponse(
        request, inventory, true, *view, 2)};
    BOOST_REQUIRE(tracker.ReceivedPage(
        source_a.peer, response, inventory, now));
    const auto first{tracker.Request(source_a.peer, now, deadline)};
    BOOST_REQUIRE(first);
    const auto authorization{
        tracker.BeginResponse(source_a.peer, *first, now)};
    BOOST_REQUIRE(authorization);
    BOOST_CHECK(authorization->page_required);
    BOOST_CHECK(authorization->page_scope == parent);
    BOOST_REQUIRE(tracker.CompleteResponse(
        *authorization,
        GovernanceRequestTracker::ResponseOutcome::PAYLOAD_INVALID,
        now));
    const auto failed{tracker.TakePageResult(now)};
    BOOST_REQUIRE(failed);
    BOOST_CHECK(!failed->success);
    BOOST_REQUIRE(failed->response);
    BOOST_CHECK(failed->request.cursor.IsNull());
    BOOST_CHECK(!tracker.SetPageSessionSource(
        source_a,
        now + GovernanceRequestTracker::MIN_VERIFICATION_INTERVAL));

    const auto retry_time{
        now + GovernanceRequestTracker::MIN_VERIFICATION_INTERVAL};
    BOOST_REQUIRE(tracker.SetPageSessionSource(source_b, retry_time));
    request.nonce++;
    response = MakeGovernancePageResponse(
        request, inventory, true, *view, 2);
    BOOST_REQUIRE(tracker.BeginPage(request, retry_time, deadline));
    BOOST_REQUIRE(tracker.ReceivedPage(
        source_b.peer, response, inventory, retry_time));
    const uint256 authenticated{uint256S("b001")};
    tracker.UpdateSourceIdentity(
        source_b.peer, authenticated, source_b.keyed_net_group, true);
    const auto retry_first{
        tracker.Request(source_b.peer, retry_time, deadline)};
    BOOST_REQUIRE(retry_first);
    const auto migrated{
        tracker.BeginResponse(source_b.peer, *retry_first, retry_time)};
    BOOST_REQUIRE(migrated);
    BOOST_CHECK(migrated->page_source.authenticated_pro_tx == authenticated);
    BOOST_REQUIRE(tracker.CompleteResponse(
        *migrated,
        GovernanceRequestTracker::ResponseOutcome::
            VALID_OR_EXACT_KNOWN,
        retry_time));
    const auto second_time{
        retry_time + GovernanceRequestTracker::MIN_VERIFICATION_INTERVAL};
    const auto retry_second{
        tracker.Request(source_b.peer, second_time, deadline)};
    BOOST_REQUIRE(retry_second);
    const auto migrated_second{
        tracker.BeginResponse(source_b.peer, *retry_second, second_time)};
    BOOST_REQUIRE(migrated_second);
    BOOST_REQUIRE(tracker.CompleteResponse(
        *migrated_second,
        GovernanceRequestTracker::ResponseOutcome::VALID_SUPERSEDED,
        second_time));
    const auto succeeded{tracker.TakePageResult(second_time)};
    BOOST_REQUIRE(succeeded);
    BOOST_CHECK(succeeded->success);
    BOOST_CHECK(succeeded->source.authenticated_pro_tx == authenticated);
    tracker.EndPageSession();

    GovernanceRequestTracker deadline_tracker;
    BOOST_REQUIRE(deadline_tracker.BeginPageSession(source_a, now));
    const auto short_deadline{now + std::chrono::seconds{1}};
    request = MakeGovernancePageRequest(parent, {}, {}, 31);
    response = MakeGovernancePageResponse(
        request, inventory, true, *view, 2);
    BOOST_REQUIRE(deadline_tracker.BeginPage(
        request, now, short_deadline));
    BOOST_REQUIRE(deadline_tracker.ReceivedPage(
        source_a.peer, response, inventory, now));
    BOOST_REQUIRE(deadline_tracker.Request(
        source_a.peer, now, now + std::chrono::seconds{30}));
    const auto expired{deadline_tracker.TakePageResult(short_deadline)};
    BOOST_REQUIRE(expired);
    BOOST_CHECK(!expired->success);
    BOOST_CHECK(deadline_tracker.HasActivePageSession());
}

BOOST_AUTO_TEST_CASE(
    pq_governance_page_session_live_relay_escape_is_bounded)
{
    GovernanceRequestTracker tracker;
    const GovernanceRequestTracker::Source page_source{
        205, 2050, uint256S("c001"), true};
    const GovernanceRequestTracker::Source first_relay{
        206, 2060, uint256S("c002"), true};
    const GovernanceRequestTracker::Source second_relay{
        207, 2070, uint256S("c003"), true};
    const GovernanceRequestTracker::Source third_relay{
        208, 2080, uint256S("c004"), true};
    const CInv known_object{
        MSG_GOVERNANCE_OBJECT, uint256S("c010")};
    const CInv live_trigger{
        MSG_GOVERNANCE_OBJECT, uint256S("c011")};
    const CInv queued_vote{
        MSG_GOVERNANCE_OBJECT_VOTE, uint256S("c012")};
    const CInv exact_object{
        MSG_GOVERNANCE_OBJECT, uint256S("c013")};
    const CInv priority_object{
        MSG_GOVERNANCE_OBJECT, uint256S("c014")};
    const CInv competing_trigger{
        MSG_GOVERNANCE_OBJECT, uint256S("c015")};
    const auto now{std::chrono::seconds{250}};
    const auto deadline{now + std::chrono::seconds{30}};

    BOOST_REQUIRE(tracker.BeginPageSession(page_source, now));
    auto request{MakeGovernancePageRequest({}, {}, {}, 35)};
    BOOST_REQUIRE(tracker.BeginPage(request, now, deadline));
    const auto known_view{ComputeGovernancePageViewHash(
        {}, std::vector<CInv>{known_object})};
    BOOST_REQUIRE(known_view);
    const auto all_known{MakeGovernancePageResponse(
        request, {known_object}, /*done=*/true, *known_view,
        /*total_count=*/1)};
    BOOST_REQUIRE(tracker.ReceivedPage(
        page_source.peer, all_known, {}, now));
    const auto first_result{tracker.TakePageResult(now)};
    BOOST_REQUIRE(first_result);
    BOOST_CHECK(first_result->success);

    // An all-known terminal page must not suppress a trigger announced while
    // the session waits for its next cursor request.
    BOOST_REQUIRE(tracker.Announce(first_relay, live_trigger));
    const auto terminal_escape{
        tracker.Request(first_relay.peer, now, deadline)};
    BOOST_REQUIRE(terminal_escape);
    BOOST_CHECK(*terminal_escape == live_trigger);
    const auto terminal_authorization{tracker.BeginResponse(
        first_relay.peer, *terminal_escape, now)};
    BOOST_REQUIRE(terminal_authorization);
    BOOST_CHECK(!terminal_authorization->page_required);
    BOOST_REQUIRE(tracker.CompleteResponse(
        *terminal_authorization,
        GovernanceRequestTracker::ResponseOutcome::
            VALID_OR_EXACT_KNOWN,
        now));

    const auto second_time{
        now + GovernanceRequestTracker::MIN_VERIFICATION_INTERVAL};
    BOOST_REQUIRE(tracker.Announce(second_relay, queued_vote));
    BOOST_CHECK(!tracker.Request(
        second_relay.peer, second_time, deadline));

    // A successfully begun continuation replenishes exactly one escape. Its
    // immutable ordinary attribution must survive a GOVPAGE arriving before
    // semantic validation completes.
    ++request.nonce;
    BOOST_REQUIRE(tracker.BeginPage(request, second_time, deadline));
    const auto metadata_escape{
        tracker.Request(second_relay.peer, second_time, deadline)};
    BOOST_REQUIRE(metadata_escape);
    BOOST_CHECK(*metadata_escape == queued_vote);

    const auto exact_view{ComputeGovernancePageViewHash(
        {}, std::vector<CInv>{exact_object})};
    BOOST_REQUIRE(exact_view);
    const auto exact_response{MakeGovernancePageResponse(
        request, {exact_object}, /*done=*/true, *exact_view,
        /*total_count=*/1)};
    BOOST_REQUIRE(tracker.ReceivedPage(
        page_source.peer, exact_response, {exact_object}, second_time));
    const auto ordinary_authorization{tracker.BeginResponse(
        second_relay.peer, *metadata_escape, second_time)};
    BOOST_REQUIRE(ordinary_authorization);
    BOOST_CHECK(!ordinary_authorization->page_required);
    BOOST_REQUIRE(tracker.CompleteResponse(
        *ordinary_authorization,
        GovernanceRequestTracker::ResponseOutcome::PAYLOAD_INVALID,
        second_time));
    BOOST_CHECK(!tracker.TakePageResult(second_time));

    const auto exact_time{
        second_time + GovernanceRequestTracker::MIN_VERIFICATION_INTERVAL};
    const auto exact_request{
        tracker.Request(page_source.peer, exact_time, deadline)};
    BOOST_REQUIRE(exact_request);
    BOOST_CHECK(*exact_request == exact_object);
    const auto exact_authorization{tracker.BeginResponse(
        page_source.peer, *exact_request, exact_time)};
    BOOST_REQUIRE(exact_authorization);
    BOOST_CHECK(exact_authorization->page_required);
    BOOST_REQUIRE(tracker.CompleteResponse(
        *exact_authorization,
        GovernanceRequestTracker::ResponseOutcome::
            VALID_OR_EXACT_KNOWN,
        exact_time));
    const auto exact_result{tracker.TakePageResult(exact_time)};
    BOOST_REQUIRE(exact_result);
    BOOST_CHECK(exact_result->success);

    // With a fresh credit still available, a required page payload must win
    // over ordinary inventory. The untouched credit becomes usable as soon as
    // the terminal page is committed.
    const auto priority_time{
        exact_time + GovernanceRequestTracker::MIN_VERIFICATION_INTERVAL};
    ++request.nonce;
    BOOST_REQUIRE(tracker.BeginPage(request, priority_time, deadline));
    const auto priority_view{ComputeGovernancePageViewHash(
        {}, std::vector<CInv>{priority_object})};
    BOOST_REQUIRE(priority_view);
    const auto priority_response{MakeGovernancePageResponse(
        request, {priority_object}, /*done=*/true, *priority_view,
        /*total_count=*/1)};
    BOOST_REQUIRE(tracker.ReceivedPage(
        page_source.peer, priority_response, {priority_object},
        priority_time));
    BOOST_REQUIRE(tracker.Announce(third_relay, competing_trigger));
    BOOST_CHECK(!tracker.Request(
        third_relay.peer, priority_time, deadline));
    const auto priority_request{
        tracker.Request(page_source.peer, priority_time, deadline)};
    BOOST_REQUIRE(priority_request);
    BOOST_CHECK(*priority_request == priority_object);
    const auto priority_authorization{tracker.BeginResponse(
        page_source.peer, *priority_request, priority_time)};
    BOOST_REQUIRE(priority_authorization);
    BOOST_CHECK(priority_authorization->page_required);
    BOOST_REQUIRE(tracker.CompleteResponse(
        *priority_authorization,
        GovernanceRequestTracker::ResponseOutcome::
            VALID_OR_EXACT_KNOWN,
        priority_time));
    const auto priority_result{tracker.TakePageResult(priority_time)};
    BOOST_REQUIRE(priority_result);
    BOOST_CHECK(priority_result->success);

    const auto post_terminal_time{
        priority_time +
        GovernanceRequestTracker::MIN_VERIFICATION_INTERVAL};
    const auto post_terminal_escape{tracker.Request(
        third_relay.peer, post_terminal_time, deadline)};
    BOOST_REQUIRE(post_terminal_escape);
    BOOST_CHECK(*post_terminal_escape == competing_trigger);
    tracker.EndPageSession();

    GovernanceRequestTracker current_source_tracker;
    BOOST_REQUIRE(current_source_tracker.BeginPageSession(
        page_source, now));
    BOOST_REQUIRE(current_source_tracker.BeginPage(
        request, now, deadline));
    BOOST_REQUIRE(current_source_tracker.Announce(
        page_source, live_trigger));
    const auto current_source_escape{current_source_tracker.Request(
        page_source.peer, now, deadline)};
    BOOST_REQUIRE(current_source_escape);
    BOOST_CHECK(*current_source_escape == live_trigger);
    const auto current_source_authorization{
        current_source_tracker.BeginResponse(
            page_source.peer, *current_source_escape, now)};
    BOOST_REQUIRE(current_source_authorization);
    BOOST_CHECK(!current_source_authorization->page_required);
    BOOST_REQUIRE(current_source_tracker.CompleteResponse(
        *current_source_authorization,
        GovernanceRequestTracker::ResponseOutcome::
            VALID_OR_EXACT_KNOWN,
        now));
    current_source_tracker.EndPageSession();
}

BOOST_AUTO_TEST_CASE(pq_governance_page_response_attempt_is_aba_safe)
{
    GovernanceRequestTracker tracker;
    const GovernanceRequestTracker::Source source{210, 2100, {}, true};
    const CInv object{MSG_GOVERNANCE_OBJECT, uint256S("6001")};
    const std::vector<CInv> inventory{object};
    const auto view{ComputeGovernancePageViewHash({}, inventory)};
    BOOST_REQUIRE(view);
    const auto now{std::chrono::seconds{300}};
    const auto deadline{now + std::chrono::seconds{30}};

    BOOST_REQUIRE(tracker.BeginPageSession(source, now));
    auto request{MakeGovernancePageRequest({}, {}, {}, 41)};
    auto response{MakeGovernancePageResponse(
        request, inventory, true, *view, 1)};
    BOOST_REQUIRE(tracker.BeginPage(request, now, deadline));
    BOOST_REQUIRE(tracker.ReceivedPage(
        source.peer, response, inventory, now));
    BOOST_REQUIRE(tracker.Request(source.peer, now, deadline));
    const auto stale{
        tracker.BeginResponse(source.peer, object, now)};
    BOOST_REQUIRE(stale);

    tracker.EndPageSession();
    const auto retry_time{
        now + GovernanceRequestTracker::MIN_VERIFICATION_INTERVAL};
    BOOST_REQUIRE(tracker.BeginPageSession(source, retry_time));
    request.nonce++;
    response = MakeGovernancePageResponse(
        request, inventory, true, *view, 1);
    BOOST_REQUIRE(tracker.BeginPage(request, retry_time, deadline));
    BOOST_REQUIRE(tracker.ReceivedPage(
        source.peer, response, inventory, retry_time));
    BOOST_REQUIRE(tracker.Request(source.peer, retry_time, deadline));
    const auto current{
        tracker.BeginResponse(source.peer, object, retry_time)};
    BOOST_REQUIRE(current);
    BOOST_CHECK_NE(stale->request_id, current->request_id);
    BOOST_CHECK(!tracker.CompleteResponse(
        *stale,
        GovernanceRequestTracker::ResponseOutcome::
            VALID_OR_EXACT_KNOWN,
        retry_time));
    BOOST_CHECK(tracker.IsRequested(source.peer, object));
    BOOST_REQUIRE(tracker.CompleteResponse(
        *current,
        GovernanceRequestTracker::ResponseOutcome::
            VALID_OR_EXACT_KNOWN,
        retry_time));
    const auto result{tracker.TakePageResult(retry_time)};
    BOOST_REQUIRE(result);
    BOOST_CHECK(result->success);
    tracker.EndPageSession();
}

BOOST_AUTO_TEST_CASE(pq_governance_page_deadline_and_disconnect_are_terminal)
{
    const GovernanceRequestTracker::Source source{220, 2200, {}, true};
    const CInv object{MSG_GOVERNANCE_OBJECT, uint256S("7001")};
    const std::vector<CInv> inventory{object};
    const auto view{ComputeGovernancePageViewHash({}, inventory)};
    BOOST_REQUIRE(view);
    const auto now{std::chrono::seconds{400}};
    const auto deadline{now + std::chrono::seconds{1}};
    const auto request{MakeGovernancePageRequest({}, {}, {}, 51)};
    const auto response{MakeGovernancePageResponse(
        request, inventory, true, *view, 1)};

    GovernanceRequestTracker completed;
    BOOST_REQUIRE(completed.BeginPageSession(source, now));
    BOOST_REQUIRE(completed.BeginPage(request, now, deadline));
    BOOST_REQUIRE(completed.ReceivedPage(
        source.peer, response, inventory, now));
    BOOST_REQUIRE(completed.Request(source.peer, now, deadline));
    const auto accepted{completed.BeginResponse(source.peer, object, now)};
    BOOST_REQUIRE(accepted);
    BOOST_REQUIRE(completed.CompleteResponse(
        *accepted,
        GovernanceRequestTracker::ResponseOutcome::
            VALID_OR_EXACT_KNOWN,
        now));
    const auto polled_late{
        completed.TakePageResult(deadline + std::chrono::seconds{1})};
    BOOST_REQUIRE(polled_late);
    BOOST_CHECK(polled_late->success);

    GovernanceRequestTracker late;
    BOOST_REQUIRE(late.BeginPageSession(source, now));
    BOOST_REQUIRE(late.BeginPage(request, now, deadline));
    BOOST_REQUIRE(late.ReceivedPage(
        source.peer, response, inventory, now));
    BOOST_REQUIRE(late.Request(source.peer, now, deadline));
    const auto delivered{late.BeginResponse(source.peer, object, now)};
    BOOST_REQUIRE(delivered);
    BOOST_REQUIRE(late.CompleteResponse(
        *delivered,
        GovernanceRequestTracker::ResponseOutcome::
            VALID_OR_EXACT_KNOWN,
        deadline));
    const auto rejected_late{late.TakePageResult(deadline)};
    BOOST_REQUIRE(rejected_late);
    BOOST_CHECK(!rejected_late->success);

    GovernanceRequestTracker late_invalid;
    BOOST_REQUIRE(late_invalid.BeginPageSession(source, now));
    BOOST_REQUIRE(late_invalid.BeginPage(request, now, deadline));
    BOOST_REQUIRE(late_invalid.ReceivedPage(
        source.peer, response, inventory, now));
    BOOST_REQUIRE(late_invalid.Request(source.peer, now, deadline));
    const auto invalid_delivery{
        late_invalid.BeginResponse(source.peer, object, now)};
    BOOST_REQUIRE(invalid_delivery);
    BOOST_REQUIRE(late_invalid.CompleteResponse(
        *invalid_delivery,
        GovernanceRequestTracker::ResponseOutcome::PAYLOAD_INVALID,
        deadline));
    const auto invalid_late_result{
        late_invalid.TakePageResult(deadline)};
    BOOST_REQUIRE(invalid_late_result);
    BOOST_CHECK(!invalid_late_result->success);
    late_invalid.EndPageSession();
    BOOST_CHECK(!late_invalid.BeginPageSession(source, deadline));

    GovernanceRequestTracker disconnected;
    BOOST_REQUIRE(disconnected.BeginPageSession(source, now));
    BOOST_CHECK_EQUAL(disconnected.Size(), 2U);
    disconnected.DisconnectedPeer(source.peer, now);
    BOOST_CHECK_EQUAL(disconnected.Size(), 0U);
    BOOST_CHECK(disconnected.HasActivePageSession());
    disconnected.EndPageSession();

    GovernanceRequestTracker disconnected_metadata;
    const uint256 disconnected_identity{uint256S("7003")};
    const GovernanceRequestTracker::Source authenticated_source{
        221, source.keyed_net_group, disconnected_identity, true};
    BOOST_REQUIRE(disconnected_metadata.BeginPageSession(
        authenticated_source, now));
    BOOST_REQUIRE(disconnected_metadata.BeginPage(
        request, now, deadline));
    disconnected_metadata.DisconnectedPeer(
        authenticated_source.peer, now);
    const auto disconnected_result{
        disconnected_metadata.TakePageResult(now)};
    BOOST_REQUIRE(disconnected_result);
    BOOST_CHECK(!disconnected_result->success);
    disconnected_metadata.EndPageSession();

    const GovernanceRequestTracker::Source authenticated_reconnect{
        222, source.keyed_net_group + 1, disconnected_identity, true};
    const GovernanceRequestTracker::Source disconnected_sibling{
        223, source.keyed_net_group, {}, true};
    const CInv disconnected_retry{
        MSG_GOVERNANCE_OBJECT, uint256S("7004")};
    const CInv disconnected_sibling_inv{
        MSG_GOVERNANCE_OBJECT, uint256S("7005")};
    BOOST_REQUIRE(disconnected_metadata.Announce(
        authenticated_reconnect, disconnected_retry));
    BOOST_REQUIRE(disconnected_metadata.Announce(
        disconnected_sibling, disconnected_sibling_inv));
    BOOST_CHECK(!disconnected_metadata.Request(
        authenticated_reconnect.peer, now, deadline));
    const auto disconnected_sibling_request{
        disconnected_metadata.Request(
            disconnected_sibling.peer, now, deadline)};
    BOOST_REQUIRE(disconnected_sibling_request);
    BOOST_CHECK(
        disconnected_sibling_request->hash ==
        disconnected_sibling_inv.hash);

    GovernanceRequestTracker interrupted;
    const std::vector<CInv> two_items{
        object,
        {MSG_GOVERNANCE_OBJECT, uint256S("7002")}};
    const auto two_view{ComputeGovernancePageViewHash({}, two_items)};
    BOOST_REQUIRE(two_view);
    const auto two_response{MakeGovernancePageResponse(
        request, two_items, true, *two_view, 2)};
    BOOST_REQUIRE(interrupted.BeginPageSession(source, now));
    BOOST_REQUIRE(interrupted.BeginPage(request, now, deadline));
    BOOST_REQUIRE(interrupted.ReceivedPage(
        source.peer, two_response, two_items, now));
    BOOST_REQUIRE(interrupted.Request(source.peer, now, deadline));
    const auto interrupted_delivery{
        interrupted.BeginResponse(source.peer, object, now)};
    BOOST_REQUIRE(interrupted_delivery);
    interrupted.DisconnectedPeer(source.peer, now);
    BOOST_REQUIRE(interrupted.CompleteResponse(
        *interrupted_delivery,
        GovernanceRequestTracker::ResponseOutcome::
            VALID_OR_EXACT_KNOWN,
        now));
    const auto interrupted_result{interrupted.TakePageResult(now)};
    BOOST_REQUIRE(interrupted_result);
    BOOST_CHECK(!interrupted_result->success);
    interrupted.EndPageSession();
    const GovernanceRequestTracker::Source reconnected{
        source.peer + 1, source.keyed_net_group, {}, true};
    BOOST_CHECK(!interrupted.BeginPageSession(reconnected, now));

    GovernanceRequestTracker final_item;
    BOOST_REQUIRE(final_item.BeginPageSession(source, now));
    BOOST_REQUIRE(final_item.BeginPage(request, now, deadline));
    BOOST_REQUIRE(final_item.ReceivedPage(
        source.peer, response, inventory, now));
    BOOST_REQUIRE(final_item.Request(source.peer, now, deadline));
    const auto final_delivery{
        final_item.BeginResponse(source.peer, object, now)};
    BOOST_REQUIRE(final_delivery);
    final_item.DisconnectedPeer(source.peer, now);
    BOOST_REQUIRE(final_item.CompleteResponse(
        *final_delivery,
        GovernanceRequestTracker::ResponseOutcome::
            VALID_OR_EXACT_KNOWN,
        now));
    const auto final_result{final_item.TakePageResult(now)};
    BOOST_REQUIRE(final_result);
    BOOST_CHECK(final_result->success);
    final_item.EndPageSession();
    BOOST_CHECK(final_item.BeginPageSession(reconnected, now));

    GovernanceRequestTracker slow_transfer;
    const auto transfer_deadline{
        now + GOVERNANCE_PAGE_TRANSFER_TIMEOUT};
    GovernanceRequestTracker silent_response;
    BOOST_REQUIRE(silent_response.BeginPageSession(source, now));
    BOOST_REQUIRE(silent_response.BeginPage(
        request, now, transfer_deadline));
    const auto silent_result{silent_response.TakePageResult(
        now + GOVERNANCE_PAGE_RESPONSE_TIMEOUT)};
    BOOST_REQUIRE(silent_result);
    BOOST_CHECK(!silent_result->success);

    BOOST_REQUIRE(slow_transfer.BeginPageSession(source, now));
    BOOST_REQUIRE(slow_transfer.BeginPage(
        request, now, transfer_deadline));
    BOOST_REQUIRE(slow_transfer.ReceivedPage(
        source.peer, response, inventory, now));
    std::optional<GovernanceRequestTracker::InFlight> expired;
    BOOST_REQUIRE(slow_transfer.Request(
        source.peer, now, now + std::chrono::seconds{30}, &expired));
    const auto after_legacy_timeout{
        now + std::chrono::seconds{31}};
    BOOST_CHECK(!slow_transfer.Request(
        source.peer, after_legacy_timeout,
        after_legacy_timeout + std::chrono::seconds{30}, &expired));
    BOOST_CHECK(!expired);
    const auto slow_delivery{slow_transfer.BeginResponse(
        source.peer, object, after_legacy_timeout)};
    BOOST_REQUIRE(slow_delivery);
    BOOST_REQUIRE(slow_transfer.CompleteResponse(
        *slow_delivery,
        GovernanceRequestTracker::ResponseOutcome::
            VALID_OR_EXACT_KNOWN,
        after_legacy_timeout));
    const auto slow_result{
        slow_transfer.TakePageResult(after_legacy_timeout)};
    BOOST_REQUIRE(slow_result);
    BOOST_CHECK(slow_result->success);
    slow_transfer.EndPageSession();

    GovernanceRequestTracker delayed_response;
    const auto full_request_deadline{
        now + GOVERNANCE_PAGE_RESPONSE_TIMEOUT +
        GOVERNANCE_PAGE_TRANSFER_TIMEOUT};
    const auto response_arrival{
        now + GOVERNANCE_PAGE_RESPONSE_TIMEOUT - std::chrono::seconds{1}};
    const auto payload_arrival{
        full_request_deadline - std::chrono::seconds{2}};
    BOOST_REQUIRE(delayed_response.BeginPageSession(source, now));
    BOOST_REQUIRE(delayed_response.BeginPage(
        request, now, full_request_deadline));
    BOOST_REQUIRE(delayed_response.ReceivedPage(
        source.peer, response, inventory, response_arrival));
    BOOST_REQUIRE(delayed_response.Request(
        source.peer, response_arrival, full_request_deadline));
    const auto delayed_delivery{delayed_response.BeginResponse(
        source.peer, object, payload_arrival)};
    BOOST_REQUIRE(delayed_delivery);
    BOOST_REQUIRE(delayed_response.CompleteResponse(
        *delayed_delivery,
        GovernanceRequestTracker::ResponseOutcome::
            VALID_OR_EXACT_KNOWN,
        payload_arrival));
    const auto delayed_result{
        delayed_response.TakePageResult(payload_arrival)};
    BOOST_REQUIRE(delayed_result);
    BOOST_CHECK(delayed_result->success);
    delayed_response.EndPageSession();
}

// SYSCOIN: end bounded PQ ChainLock and governance relay admission tests.

BOOST_AUTO_TEST_CASE(cnode_listen_port)
{
    // test default
    uint16_t port{GetListenPort()};
    BOOST_CHECK(port == Params().GetDefaultPort());
    // test set port
    uint16_t altPort = 12345;
    BOOST_CHECK(gArgs.SoftSetArg("-port", ToString(altPort)));
    port = GetListenPort();
    BOOST_CHECK(port == altPort);
}

// SYSCOIN BEGIN: Cover the onion permission-isolation backport with explicit whitebind controls.
BOOST_AUTO_TEST_CASE(inbound_onion_permissions)
{
    struct CaptureConnections : NetEventsInterface {
        CNode* last_node{nullptr};
        void InitializeNode(CNode& node, ServiceFlags) override { last_node = &node; }
        void FinalizeNode(const CNode&) override {}
        void ProcessAsyncCompletions() override {}
        bool ProcessMessages(CNode*, std::atomic<bool>&) override { return true; }
        bool SendMessages(CNode*) override { return true; }
    } events;

    const CAddress remote{LookupNumeric("127.0.0.1", 12345), NODE_NONE};
    const CAddress normal_bind{LookupNumeric("127.0.0.1", 18444), NODE_NONE};
    const CAddress onion_bind{LookupNumeric("127.0.0.1", 18445), NODE_NONE};
    for (const std::string whitelist : {"127.0.0.1", "noban,mempool@127.0.0.1"}) {
        ConnmanTestMsg connman{0, 0, *m_node.addrman, *m_node.netgroupman, Params()};
        CConnman::Options options{};
        options.nMaxConnections = 8;
        options.m_msgproc = &events;
        options.onion_binds = {onion_bind};
        NetWhitelistPermissions permissions;
        bilingual_str error;
        BOOST_REQUIRE(NetWhitelistPermissions::TryParse(whitelist, permissions, error));
        options.vWhitelistedRange = {permissions};
        connman.Init(options);

        const auto accept = [&](const CAddress& bind, NetPermissionFlags flags) {
            events.last_node = nullptr;
            connman.CreateNodeFromAcceptedSocket(std::make_unique<StaticContentsSock>(""), flags, bind, remote);
            BOOST_REQUIRE(events.last_node);
            return events.last_node;
        };

        const auto normal = accept(normal_bind, NetPermissionFlags::None);
        BOOST_CHECK(!normal->m_inbound_onion);
        BOOST_CHECK(normal->HasPermission(NetPermissionFlags::NoBan));
        BOOST_CHECK(normal->HasPermission(NetPermissionFlags::Mempool));

        const auto onion = accept(onion_bind, NetPermissionFlags::None);
        BOOST_CHECK(onion->m_inbound_onion);
        BOOST_CHECK(onion->m_permission_flags == NetPermissionFlags::None);

        const auto explicit_bind = accept(onion_bind, NetPermissionFlags::BloomFilter);
        BOOST_CHECK(explicit_bind->m_inbound_onion);
        BOOST_CHECK(explicit_bind->m_permission_flags == NetPermissionFlags::BloomFilter);

        const auto implicit_bind = accept(onion_bind, NetPermissionFlags::Implicit);
        BOOST_CHECK(implicit_bind->m_inbound_onion);
        BOOST_CHECK(implicit_bind->HasPermission(NetPermissionFlags::NoBan));
        BOOST_CHECK(implicit_bind->HasPermission(NetPermissionFlags::Mempool));
        BOOST_CHECK(implicit_bind->HasPermission(NetPermissionFlags::Relay));
        BOOST_CHECK(!implicit_bind->HasPermission(NetPermissionFlags::Implicit));
    }
}

// SYSCOIN END: Cover the onion permission-isolation backport with explicit whitebind controls.
BOOST_AUTO_TEST_CASE(paused_current_protocol_peer_retains_ping_timeout)
{
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    auto& peerman{*m_node.peerman};
    const auto original_mock_time{GetMockTime()};
    SetMockTime(1'700'000'000s);
    CNode node{1, nullptr, CAddress{LookupNumeric("198.51.100.1", 8369), NODE_NETWORK},
               1, 1, CAddress{}, std::string{}, ConnectionType::INBOUND, false};
    struct Restore {
        PeerManager& peerman;
        CNode& node;
        std::chrono::seconds mock_time;
        ~Restore()
        {
            if (peerman.GetPeerRef(node.GetId())) peerman.FinalizeNode(node);
            TestOnlyResetTimeData();
            SetMockTime(mock_time);
        }
    } restore{peerman, node, original_mock_time};

    LOCK(NetEventsInterface::g_msgproc_mutex);
    connman.Handshake(node, true, ServiceFlags(NODE_NETWORK | NODE_WITNESS),
                      ServiceFlags(NODE_NETWORK | NODE_WITNESS), MIN_PEER_PROTO_VERSION, true);
    BOOST_REQUIRE(!node.fDisconnect);
    BOOST_REQUIRE(node.fSuccessfullyConnected);
    const auto peer{peerman.GetPeerRef(node.GetId())};
    BOOST_REQUIRE(peer);
    const auto nonce{peer->m_ping_nonce_sent.load()};
    BOOST_REQUIRE_NE(nonce, 0U);
    const auto ping_start{std::chrono::duration_cast<std::chrono::seconds>(peer->m_ping_start.load())};
    connman.FlushSendBuffer(node);

    node.fPauseSend = true;
    SetMockTime(ping_start + TIMEOUT_INTERVAL / 2);
    const CNetMsgMaker maker{node.GetCommonVersion()};
    // Even a cancelling pong must stay queued while send backpressure stops
    // message processing; it cannot keep the paused connection alive forever.
    BOOST_REQUIRE(connman.ReceiveMsgFrom(node, maker.Make(NetMsgType::PONG, uint64_t{0})));
    BOOST_REQUIRE(connman.ReceiveMsgFrom(node, maker.Make(NetMsgType::PONG, nonce)));
    connman.ProcessMessagesOnce(node);
    BOOST_CHECK_EQUAL(peer->m_ping_nonce_sent.load(), nonce);

    SetMockTime(ping_start + TIMEOUT_INTERVAL);
    peerman.SendMessages(&node);
    BOOST_CHECK(!node.fDisconnect);
    SetMockTime(ping_start + TIMEOUT_INTERVAL + 1s);
    peerman.SendMessages(&node);
    BOOST_CHECK(node.fPauseSend);
    BOOST_CHECK(node.fDisconnect);
}

BOOST_AUTO_TEST_CASE(cnode_simple_test)
{
    NodeId id = 0;

    in_addr ipv4Addr;
    ipv4Addr.s_addr = 0xa0b0c001;

    CAddress addr = CAddress(CService(ipv4Addr, 7777), NODE_NETWORK);
    std::string pszDest;

    std::unique_ptr<CNode> pnode1 = std::make_unique<CNode>(id++,
                                                            /*sock=*/nullptr,
                                                            addr,
                                                            /*nKeyedNetGroupIn=*/0,
                                                            /*nLocalHostNonceIn=*/0,
                                                            CAddress(),
                                                            pszDest,
                                                            ConnectionType::OUTBOUND_FULL_RELAY,
                                                            /*inbound_onion=*/false);
    BOOST_CHECK(pnode1->IsFullOutboundConn() == true);
    BOOST_CHECK(pnode1->IsManualConn() == false);
    BOOST_CHECK(pnode1->IsBlockOnlyConn() == false);
    BOOST_CHECK(pnode1->IsFeelerConn() == false);
    BOOST_CHECK(pnode1->IsAddrFetchConn() == false);
    BOOST_CHECK(pnode1->IsInboundConn() == false);
    BOOST_CHECK(pnode1->m_inbound_onion == false);
    BOOST_CHECK_EQUAL(pnode1->ConnectedThroughNetwork(), Network::NET_IPV4);

    std::unique_ptr<CNode> pnode2 = std::make_unique<CNode>(id++,
                                                            /*sock=*/nullptr,
                                                            addr,
                                                            /*nKeyedNetGroupIn=*/1,
                                                            /*nLocalHostNonceIn=*/1,
                                                            CAddress(),
                                                            pszDest,
                                                            ConnectionType::INBOUND,
                                                            /*inbound_onion=*/false);
    BOOST_CHECK(pnode2->IsFullOutboundConn() == false);
    BOOST_CHECK(pnode2->IsManualConn() == false);
    BOOST_CHECK(pnode2->IsBlockOnlyConn() == false);
    BOOST_CHECK(pnode2->IsFeelerConn() == false);
    BOOST_CHECK(pnode2->IsAddrFetchConn() == false);
    BOOST_CHECK(pnode2->IsInboundConn() == true);
    BOOST_CHECK(pnode2->m_inbound_onion == false);
    BOOST_CHECK_EQUAL(pnode2->ConnectedThroughNetwork(), Network::NET_IPV4);

    std::unique_ptr<CNode> pnode3 = std::make_unique<CNode>(id++,
                                                            /*sock=*/nullptr,
                                                            addr,
                                                            /*nKeyedNetGroupIn=*/0,
                                                            /*nLocalHostNonceIn=*/0,
                                                            CAddress(),
                                                            pszDest,
                                                            ConnectionType::OUTBOUND_FULL_RELAY,
                                                            /*inbound_onion=*/false);
    BOOST_CHECK(pnode3->IsFullOutboundConn() == true);
    BOOST_CHECK(pnode3->IsManualConn() == false);
    BOOST_CHECK(pnode3->IsBlockOnlyConn() == false);
    BOOST_CHECK(pnode3->IsFeelerConn() == false);
    BOOST_CHECK(pnode3->IsAddrFetchConn() == false);
    BOOST_CHECK(pnode3->IsInboundConn() == false);
    BOOST_CHECK(pnode3->m_inbound_onion == false);
    BOOST_CHECK_EQUAL(pnode3->ConnectedThroughNetwork(), Network::NET_IPV4);

    std::unique_ptr<CNode> pnode4 = std::make_unique<CNode>(id++,
                                                            /*sock=*/nullptr,
                                                            addr,
                                                            /*nKeyedNetGroupIn=*/1,
                                                            /*nLocalHostNonceIn=*/1,
                                                            CAddress(),
                                                            pszDest,
                                                            ConnectionType::INBOUND,
                                                            /*inbound_onion=*/true);
    BOOST_CHECK(pnode4->IsFullOutboundConn() == false);
    BOOST_CHECK(pnode4->IsManualConn() == false);
    BOOST_CHECK(pnode4->IsBlockOnlyConn() == false);
    BOOST_CHECK(pnode4->IsFeelerConn() == false);
    BOOST_CHECK(pnode4->IsAddrFetchConn() == false);
    BOOST_CHECK(pnode4->IsInboundConn() == true);
    BOOST_CHECK(pnode4->m_inbound_onion == true);
    BOOST_CHECK_EQUAL(pnode4->ConnectedThroughNetwork(), Network::NET_ONION);
}

BOOST_AUTO_TEST_CASE(cnetaddr_basic)
{
    CNetAddr addr;

    // IPv4, INADDR_ANY
    addr = LookupHost("0.0.0.0", false).value();
    BOOST_REQUIRE(!addr.IsValid());
    BOOST_REQUIRE(addr.IsIPv4());

    BOOST_CHECK(addr.IsBindAny());
    BOOST_CHECK(addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), "0.0.0.0");

    // IPv4, INADDR_NONE
    addr = LookupHost("255.255.255.255", false).value();
    BOOST_REQUIRE(!addr.IsValid());
    BOOST_REQUIRE(addr.IsIPv4());

    BOOST_CHECK(!addr.IsBindAny());
    BOOST_CHECK(addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), "255.255.255.255");

    // IPv4, casual
    addr = LookupHost("12.34.56.78", false).value();
    BOOST_REQUIRE(addr.IsValid());
    BOOST_REQUIRE(addr.IsIPv4());

    BOOST_CHECK(!addr.IsBindAny());
    BOOST_CHECK(addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), "12.34.56.78");

    // IPv6, in6addr_any
    addr = LookupHost("::", false).value();
    BOOST_REQUIRE(!addr.IsValid());
    BOOST_REQUIRE(addr.IsIPv6());

    BOOST_CHECK(addr.IsBindAny());
    BOOST_CHECK(addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), "::");

    // IPv6, casual
    addr = LookupHost("1122:3344:5566:7788:9900:aabb:ccdd:eeff", false).value();
    BOOST_REQUIRE(addr.IsValid());
    BOOST_REQUIRE(addr.IsIPv6());

    BOOST_CHECK(!addr.IsBindAny());
    BOOST_CHECK(addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), "1122:3344:5566:7788:9900:aabb:ccdd:eeff");

    // IPv6, scoped/link-local. See https://tools.ietf.org/html/rfc4007
    // We support non-negative decimal integers (uint32_t) as zone id indices.
    // Normal link-local scoped address functionality is to append "%" plus the
    // zone id, for example, given a link-local address of "fe80::1" and a zone
    // id of "32", return the address as "fe80::1%32".
    const std::string link_local{"fe80::1"};
    const std::string scoped_addr{link_local + "%32"};
    addr = LookupHost(scoped_addr, false).value();
    BOOST_REQUIRE(addr.IsValid());
    BOOST_REQUIRE(addr.IsIPv6());
    BOOST_CHECK(!addr.IsBindAny());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), scoped_addr);

    // Test that the delimiter "%" and default zone id of 0 can be omitted for the default scope.
    addr = LookupHost(link_local + "%0", false).value();
    BOOST_REQUIRE(addr.IsValid());
    BOOST_REQUIRE(addr.IsIPv6());
    BOOST_CHECK(!addr.IsBindAny());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), link_local);

    // TORv2, no longer supported
    BOOST_CHECK(!addr.SetSpecial("6hzph5hv6337r6p2.onion"));

    // TORv3
    const char* torv3_addr = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";
    BOOST_REQUIRE(addr.SetSpecial(torv3_addr));
    BOOST_REQUIRE(addr.IsValid());
    BOOST_REQUIRE(addr.IsTor());

    BOOST_CHECK(!addr.IsI2P());
    BOOST_CHECK(!addr.IsBindAny());
    BOOST_CHECK(!addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), torv3_addr);

    // TORv3, broken, with wrong checksum
    BOOST_CHECK(!addr.SetSpecial("pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscsad.onion"));

    // TORv3, broken, with wrong version
    BOOST_CHECK(!addr.SetSpecial("pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscrye.onion"));

    // TORv3, malicious
    BOOST_CHECK(!addr.SetSpecial(std::string{
        "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd\0wtf.onion", 66}));

    // TOR, bogus length
    BOOST_CHECK(!addr.SetSpecial(std::string{"mfrggzak.onion"}));

    // TOR, invalid base32
    BOOST_CHECK(!addr.SetSpecial(std::string{"mf*g zak.onion"}));

    // I2P
    const char* i2p_addr = "UDHDrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna.b32.I2P";
    BOOST_REQUIRE(addr.SetSpecial(i2p_addr));
    BOOST_REQUIRE(addr.IsValid());
    BOOST_REQUIRE(addr.IsI2P());

    BOOST_CHECK(!addr.IsTor());
    BOOST_CHECK(!addr.IsBindAny());
    BOOST_CHECK(!addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), ToLower(i2p_addr));

    // I2P, correct length, but decodes to less than the expected number of bytes.
    BOOST_CHECK(!addr.SetSpecial("udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jn=.b32.i2p"));

    // I2P, extra unnecessary padding
    BOOST_CHECK(!addr.SetSpecial("udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna=.b32.i2p"));

    // I2P, malicious
    BOOST_CHECK(!addr.SetSpecial("udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v\0wtf.b32.i2p"s));

    // I2P, valid but unsupported (56 Base32 characters)
    // See "Encrypted LS with Base 32 Addresses" in
    // https://geti2p.net/spec/encryptedleaseset.txt
    BOOST_CHECK(
        !addr.SetSpecial("pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscsad.b32.i2p"));

    // I2P, invalid base32
    BOOST_CHECK(!addr.SetSpecial(std::string{"tp*szydbh4dp.b32.i2p"}));

    // Internal
    addr.SetInternal("esffpp");
    BOOST_REQUIRE(!addr.IsValid()); // "internal" is considered invalid
    BOOST_REQUIRE(addr.IsInternal());

    BOOST_CHECK(!addr.IsBindAny());
    BOOST_CHECK(addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), "esffpvrt3wpeaygy.internal");

    // Totally bogus
    BOOST_CHECK(!addr.SetSpecial("totally bogus"));
}

BOOST_AUTO_TEST_CASE(cnetaddr_tostring_canonical_ipv6)
{
    // Test that CNetAddr::ToString formats IPv6 addresses with zero compression as described in
    // RFC 5952 ("A Recommendation for IPv6 Address Text Representation").
    const std::map<std::string, std::string> canonical_representations_ipv6{
        {"0000:0000:0000:0000:0000:0000:0000:0000", "::"},
        {"000:0000:000:00:0:00:000:0000", "::"},
        {"000:000:000:000:000:000:000:000", "::"},
        {"00:00:00:00:00:00:00:00", "::"},
        {"0:0:0:0:0:0:0:0", "::"},
        {"0:0:0:0:0:0:0:1", "::1"},
        {"2001:0:0:1:0:0:0:1", "2001:0:0:1::1"},
        {"2001:0db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"},
        {"2001:0db8:85a3:0000:0000:8a2e:0370:7334", "2001:db8:85a3::8a2e:370:7334"},
        {"2001:0db8::0001", "2001:db8::1"},
        {"2001:0db8::0001:0000", "2001:db8::1:0"},
        {"2001:0db8::1:0:0:1", "2001:db8::1:0:0:1"},
        {"2001:db8:0000:0:1::1", "2001:db8::1:0:0:1"},
        {"2001:db8:0000:1:1:1:1:1", "2001:db8:0:1:1:1:1:1"},
        {"2001:db8:0:0:0:0:2:1", "2001:db8::2:1"},
        {"2001:db8:0:0:0::1", "2001:db8::1"},
        {"2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"},
        {"2001:db8:0:0:1::1", "2001:db8::1:0:0:1"},
        {"2001:DB8:0:0:1::1", "2001:db8::1:0:0:1"},
        {"2001:db8:0:0::1", "2001:db8::1"},
        {"2001:db8:0:0:aaaa::1", "2001:db8::aaaa:0:0:1"},
        {"2001:db8:0:1:1:1:1:1", "2001:db8:0:1:1:1:1:1"},
        {"2001:db8:0::1", "2001:db8::1"},
        {"2001:db8:85a3:0:0:8a2e:370:7334", "2001:db8:85a3::8a2e:370:7334"},
        {"2001:db8::0:1", "2001:db8::1"},
        {"2001:db8::0:1:0:0:1", "2001:db8::1:0:0:1"},
        {"2001:DB8::1", "2001:db8::1"},
        {"2001:db8::1", "2001:db8::1"},
        {"2001:db8::1:0:0:1", "2001:db8::1:0:0:1"},
        {"2001:db8::1:1:1:1:1", "2001:db8:0:1:1:1:1:1"},
        {"2001:db8::aaaa:0:0:1", "2001:db8::aaaa:0:0:1"},
        {"2001:db8:aaaa:bbbb:cccc:dddd:0:1", "2001:db8:aaaa:bbbb:cccc:dddd:0:1"},
        {"2001:db8:aaaa:bbbb:cccc:dddd::1", "2001:db8:aaaa:bbbb:cccc:dddd:0:1"},
        {"2001:db8:aaaa:bbbb:cccc:dddd:eeee:0001", "2001:db8:aaaa:bbbb:cccc:dddd:eeee:1"},
        {"2001:db8:aaaa:bbbb:cccc:dddd:eeee:001", "2001:db8:aaaa:bbbb:cccc:dddd:eeee:1"},
        {"2001:db8:aaaa:bbbb:cccc:dddd:eeee:01", "2001:db8:aaaa:bbbb:cccc:dddd:eeee:1"},
        {"2001:db8:aaaa:bbbb:cccc:dddd:eeee:1", "2001:db8:aaaa:bbbb:cccc:dddd:eeee:1"},
        {"2001:db8:aaaa:bbbb:cccc:dddd:eeee:aaaa", "2001:db8:aaaa:bbbb:cccc:dddd:eeee:aaaa"},
        {"2001:db8:aaaa:bbbb:cccc:dddd:eeee:AAAA", "2001:db8:aaaa:bbbb:cccc:dddd:eeee:aaaa"},
        {"2001:db8:aaaa:bbbb:cccc:dddd:eeee:AaAa", "2001:db8:aaaa:bbbb:cccc:dddd:eeee:aaaa"},
    };
    for (const auto& [input_address, expected_canonical_representation_output] : canonical_representations_ipv6) {
        const std::optional<CNetAddr> net_addr{LookupHost(input_address, false)};
        BOOST_REQUIRE(net_addr.value().IsIPv6());
        BOOST_CHECK_EQUAL(net_addr.value().ToStringAddr(), expected_canonical_representation_output);
    }
}

BOOST_AUTO_TEST_CASE(cnetaddr_serialize_v1)
{
    CNetAddr addr;
    DataStream s{};
    const auto ser_params{CAddress::V1_NETWORK};

    s << WithParams(ser_params, addr);
    BOOST_CHECK_EQUAL(HexStr(s), "00000000000000000000000000000000");
    s.clear();

    addr = LookupHost("1.2.3.4", false).value();
    s << WithParams(ser_params, addr);
    BOOST_CHECK_EQUAL(HexStr(s), "00000000000000000000ffff01020304");
    s.clear();

    addr = LookupHost("1a1b:2a2b:3a3b:4a4b:5a5b:6a6b:7a7b:8a8b", false).value();
    s << WithParams(ser_params, addr);
    BOOST_CHECK_EQUAL(HexStr(s), "1a1b2a2b3a3b4a4b5a5b6a6b7a7b8a8b");
    s.clear();

    // TORv2, no longer supported
    BOOST_CHECK(!addr.SetSpecial("6hzph5hv6337r6p2.onion"));

    BOOST_REQUIRE(addr.SetSpecial("pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion"));
    s << WithParams(ser_params, addr);
    BOOST_CHECK_EQUAL(HexStr(s), "00000000000000000000000000000000");
    s.clear();

    addr.SetInternal("a");
    s << WithParams(ser_params, addr);
    BOOST_CHECK_EQUAL(HexStr(s), "fd6b88c08724ca978112ca1bbdcafac2");
    s.clear();
}

BOOST_AUTO_TEST_CASE(cnetaddr_serialize_v2)
{
    CNetAddr addr;
    DataStream s{};
    const auto ser_params{CAddress::V2_NETWORK};

    s << WithParams(ser_params, addr);
    BOOST_CHECK_EQUAL(HexStr(s), "021000000000000000000000000000000000");
    s.clear();

    addr = LookupHost("1.2.3.4", false).value();
    s << WithParams(ser_params, addr);
    BOOST_CHECK_EQUAL(HexStr(s), "010401020304");
    s.clear();

    addr = LookupHost("1a1b:2a2b:3a3b:4a4b:5a5b:6a6b:7a7b:8a8b", false).value();
    s << WithParams(ser_params, addr);
    BOOST_CHECK_EQUAL(HexStr(s), "02101a1b2a2b3a3b4a4b5a5b6a6b7a7b8a8b");
    s.clear();

    // TORv2, no longer supported
    BOOST_CHECK(!addr.SetSpecial("6hzph5hv6337r6p2.onion"));

    BOOST_REQUIRE(addr.SetSpecial("kpgvmscirrdqpekbqjsvw5teanhatztpp2gl6eee4zkowvwfxwenqaid.onion"));
    s << WithParams(ser_params, addr);
    BOOST_CHECK_EQUAL(HexStr(s), "042053cd5648488c4707914182655b7664034e09e66f7e8cbf1084e654eb56c5bd88");
    s.clear();

    BOOST_REQUIRE(addr.SetInternal("a"));
    s << WithParams(ser_params, addr);
    BOOST_CHECK_EQUAL(HexStr(s), "0210fd6b88c08724ca978112ca1bbdcafac2");
    s.clear();
}

BOOST_AUTO_TEST_CASE(cnetaddr_unserialize_v2)
{
    CNetAddr addr;
    DataStream s{};
    const auto ser_params{CAddress::V2_NETWORK};

    // Valid IPv4.
    s << Span{ParseHex("01"          // network type (IPv4)
                       "04"          // address length
                       "01020304")}; // address
    s >> WithParams(ser_params, addr);
    BOOST_CHECK(addr.IsValid());
    BOOST_CHECK(addr.IsIPv4());
    BOOST_CHECK(addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), "1.2.3.4");
    BOOST_REQUIRE(s.empty());

    // Invalid IPv4, valid length but address itself is shorter.
    s << Span{ParseHex("01"      // network type (IPv4)
                       "04"      // address length
                       "0102")}; // address
    BOOST_CHECK_EXCEPTION(s >> WithParams(ser_params, addr), std::ios_base::failure, HasReason("end of data"));
    BOOST_REQUIRE(!s.empty()); // The stream is not consumed on invalid input.
    s.clear();

    // Invalid IPv4, with bogus length.
    s << Span{ParseHex("01"          // network type (IPv4)
                       "05"          // address length
                       "01020304")}; // address
    BOOST_CHECK_EXCEPTION(s >> WithParams(ser_params, addr), std::ios_base::failure,
                          HasReason("BIP155 IPv4 address with length 5 (should be 4)"));
    BOOST_REQUIRE(!s.empty()); // The stream is not consumed on invalid input.
    s.clear();

    // Invalid IPv4, with extreme length.
    s << Span{ParseHex("01"          // network type (IPv4)
                       "fd0102"      // address length (513 as CompactSize)
                       "01020304")}; // address
    BOOST_CHECK_EXCEPTION(s >> WithParams(ser_params, addr), std::ios_base::failure,
                          HasReason("Address too long: 513 > 512"));
    BOOST_REQUIRE(!s.empty()); // The stream is not consumed on invalid input.
    s.clear();

    // Valid IPv6.
    s << Span{ParseHex("02"                                  // network type (IPv6)
                       "10"                                  // address length
                       "0102030405060708090a0b0c0d0e0f10")}; // address
    s >> WithParams(ser_params, addr);
    BOOST_CHECK(addr.IsValid());
    BOOST_CHECK(addr.IsIPv6());
    BOOST_CHECK(addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), "102:304:506:708:90a:b0c:d0e:f10");
    BOOST_REQUIRE(s.empty());

    // Valid IPv6, contains embedded "internal".
    s << Span{ParseHex(
        "02"                                  // network type (IPv6)
        "10"                                  // address length
        "fd6b88c08724ca978112ca1bbdcafac2")}; // address: 0xfd + sha256("bitcoin")[0:5] +
                                              // sha256(name)[0:10]
    s >> WithParams(ser_params, addr);
    BOOST_CHECK(addr.IsInternal());
    BOOST_CHECK(addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), "zklycewkdo64v6wc.internal");
    BOOST_REQUIRE(s.empty());

    // Invalid IPv6, with bogus length.
    s << Span{ParseHex("02"    // network type (IPv6)
                       "04"    // address length
                       "00")}; // address
    BOOST_CHECK_EXCEPTION(s >> WithParams(ser_params, addr), std::ios_base::failure,
                          HasReason("BIP155 IPv6 address with length 4 (should be 16)"));
    BOOST_REQUIRE(!s.empty()); // The stream is not consumed on invalid input.
    s.clear();

    // Invalid IPv6, contains embedded IPv4.
    s << Span{ParseHex("02"                                  // network type (IPv6)
                       "10"                                  // address length
                       "00000000000000000000ffff01020304")}; // address
    s >> WithParams(ser_params, addr);
    BOOST_CHECK(!addr.IsValid());
    BOOST_REQUIRE(s.empty());

    // Invalid IPv6, contains embedded TORv2.
    s << Span{ParseHex("02"                                  // network type (IPv6)
                       "10"                                  // address length
                       "fd87d87eeb430102030405060708090a")}; // address
    s >> WithParams(ser_params, addr);
    BOOST_CHECK(!addr.IsValid());
    BOOST_REQUIRE(s.empty());

    // TORv2, no longer supported.
    s << Span{ParseHex("03"                      // network type (TORv2)
                       "0a"                      // address length
                       "f1f2f3f4f5f6f7f8f9fa")}; // address
    s >> WithParams(ser_params, addr);
    BOOST_CHECK(!addr.IsValid());
    BOOST_REQUIRE(s.empty());

    // Valid TORv3.
    s << Span{ParseHex("04"                               // network type (TORv3)
                       "20"                               // address length
                       "79bcc625184b05194975c28b66b66b04" // address
                       "69f7f6556fb1ac3189a79b40dda32f1f"
                       )};
    s >> WithParams(ser_params, addr);
    BOOST_CHECK(addr.IsValid());
    BOOST_CHECK(addr.IsTor());
    BOOST_CHECK(!addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(),
                      "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion");
    BOOST_REQUIRE(s.empty());

    // Invalid TORv3, with bogus length.
    s << Span{ParseHex("04" // network type (TORv3)
                       "00" // address length
                       "00" // address
                       )};
    BOOST_CHECK_EXCEPTION(s >> WithParams(ser_params, addr), std::ios_base::failure,
                          HasReason("BIP155 TORv3 address with length 0 (should be 32)"));
    BOOST_REQUIRE(!s.empty()); // The stream is not consumed on invalid input.
    s.clear();

    // Valid I2P.
    s << Span{ParseHex("05"                               // network type (I2P)
                       "20"                               // address length
                       "a2894dabaec08c0051a481a6dac88b64" // address
                       "f98232ae42d4b6fd2fa81952dfe36a87")};
    s >> WithParams(ser_params, addr);
    BOOST_CHECK(addr.IsValid());
    BOOST_CHECK(addr.IsI2P());
    BOOST_CHECK(!addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(),
                      "ukeu3k5oycgaauneqgtnvselmt4yemvoilkln7jpvamvfx7dnkdq.b32.i2p");
    BOOST_REQUIRE(s.empty());

    // Invalid I2P, with bogus length.
    s << Span{ParseHex("05" // network type (I2P)
                       "03" // address length
                       "00" // address
                       )};
    BOOST_CHECK_EXCEPTION(s >> WithParams(ser_params, addr), std::ios_base::failure,
                          HasReason("BIP155 I2P address with length 3 (should be 32)"));
    BOOST_REQUIRE(!s.empty()); // The stream is not consumed on invalid input.
    s.clear();

    // Valid CJDNS.
    s << Span{ParseHex("06"                               // network type (CJDNS)
                       "10"                               // address length
                       "fc000001000200030004000500060007" // address
                       )};
    s >> WithParams(ser_params, addr);
    BOOST_CHECK(addr.IsValid());
    BOOST_CHECK(addr.IsCJDNS());
    BOOST_CHECK(!addr.IsAddrV1Compatible());
    BOOST_CHECK_EQUAL(addr.ToStringAddr(), "fc00:1:2:3:4:5:6:7");
    BOOST_REQUIRE(s.empty());

    // Invalid CJDNS, wrong prefix.
    s << Span{ParseHex("06"                               // network type (CJDNS)
                       "10"                               // address length
                       "aa000001000200030004000500060007" // address
                       )};
    s >> WithParams(ser_params, addr);
    BOOST_CHECK(addr.IsCJDNS());
    BOOST_CHECK(!addr.IsValid());
    BOOST_REQUIRE(s.empty());

    // Invalid CJDNS, with bogus length.
    s << Span{ParseHex("06" // network type (CJDNS)
                       "01" // address length
                       "00" // address
                       )};
    BOOST_CHECK_EXCEPTION(s >> WithParams(ser_params, addr), std::ios_base::failure,
                          HasReason("BIP155 CJDNS address with length 1 (should be 16)"));
    BOOST_REQUIRE(!s.empty()); // The stream is not consumed on invalid input.
    s.clear();

    // Unknown, with extreme length.
    s << Span{ParseHex("aa"             // network type (unknown)
                       "fe00000002"     // address length (CompactSize's MAX_SIZE)
                       "01020304050607" // address
                       )};
    BOOST_CHECK_EXCEPTION(s >> WithParams(ser_params, addr), std::ios_base::failure,
                          HasReason("Address too long: 33554432 > 512"));
    BOOST_REQUIRE(!s.empty()); // The stream is not consumed on invalid input.
    s.clear();

    // Unknown, with reasonable length.
    s << Span{ParseHex("aa"       // network type (unknown)
                       "04"       // address length
                       "01020304" // address
                       )};
    s >> WithParams(ser_params, addr);
    BOOST_CHECK(!addr.IsValid());
    BOOST_REQUIRE(s.empty());

    // Unknown, with zero length.
    s << Span{ParseHex("aa" // network type (unknown)
                       "00" // address length
                       ""   // address
                       )};
    s >> WithParams(ser_params, addr);
    BOOST_CHECK(!addr.IsValid());
    BOOST_REQUIRE(s.empty());
}

// prior to PR #14728, this test triggers an undefined behavior
BOOST_AUTO_TEST_CASE(ipv4_peer_with_ipv6_addrMe_test)
{
    // set up local addresses; all that's necessary to reproduce the bug is
    // that a normal IPv4 address is among the entries, but if this address is
    // !IsRoutable the undefined behavior is easier to trigger deterministically
    in_addr raw_addr;
    raw_addr.s_addr = htonl(0x7f000001);
    const CNetAddr mapLocalHost_entry = CNetAddr(raw_addr);
    {
        LOCK(g_maplocalhost_mutex);
        LocalServiceInfo lsi;
        lsi.nScore = 23;
        lsi.nPort = 42;
        mapLocalHost[mapLocalHost_entry] = lsi;
    }

    // create a peer with an IPv4 address
    in_addr ipv4AddrPeer;
    ipv4AddrPeer.s_addr = 0xa0b0c001;
    CAddress addr = CAddress(CService(ipv4AddrPeer, 7777), NODE_NETWORK);
    std::unique_ptr<CNode> pnode = std::make_unique<CNode>(/*id=*/0,
                                                           /*sock=*/nullptr,
                                                           addr,
                                                           /*nKeyedNetGroupIn=*/0,
                                                           /*nLocalHostNonceIn=*/0,
                                                           CAddress{},
                                                           /*pszDest=*/std::string{},
                                                           ConnectionType::OUTBOUND_FULL_RELAY,
                                                           /*inbound_onion=*/false);
    pnode->fSuccessfullyConnected.store(true);

    // the peer claims to be reaching us via IPv6
    in6_addr ipv6AddrLocal;
    memset(ipv6AddrLocal.s6_addr, 0, 16);
    ipv6AddrLocal.s6_addr[0] = 0xcc;
    CAddress addrLocal = CAddress(CService(ipv6AddrLocal, 7777), NODE_NETWORK);
    pnode->SetAddrLocal(addrLocal);

    // before patch, this causes undefined behavior detectable with clang's -fsanitize=memory
    GetLocalAddrForPeer(*pnode);

    // suppress no-checks-run warning; if this test fails, it's by triggering a sanitizer
    BOOST_CHECK(1);

    // Cleanup, so that we don't confuse other tests.
    {
        LOCK(g_maplocalhost_mutex);
        mapLocalHost.erase(mapLocalHost_entry);
    }
}

BOOST_AUTO_TEST_CASE(get_local_addr_for_peer_port)
{
    // Test that GetLocalAddrForPeer() properly selects the address to self-advertise:
    //
    // 1. GetLocalAddrForPeer() calls GetLocalAddress() which returns an address that is
    //    not routable.
    // 2. GetLocalAddrForPeer() overrides the address with whatever the peer has told us
    //    he sees us as.
    // 2.1. For inbound connections we must override both the address and the port.
    // 2.2. For outbound connections we must override only the address.

    // Pretend that we bound to this port.
    const uint16_t bind_port = 20001;
    m_node.args->ForceSetArg("-bind", strprintf("3.4.5.6:%u", bind_port));

    // Our address:port as seen from the peer, completely different from the above.
    in_addr peer_us_addr;
    peer_us_addr.s_addr = htonl(0x02030405);
    const CService peer_us{peer_us_addr, 20002};

    // Create a peer with a routable IPv4 address (outbound).
    in_addr peer_out_in_addr;
    peer_out_in_addr.s_addr = htonl(0x01020304);
    CNode peer_out{/*id=*/0,
                   /*sock=*/nullptr,
                   /*addrIn=*/CAddress{CService{peer_out_in_addr, 8333}, NODE_NETWORK},
                   /*nKeyedNetGroupIn=*/0,
                   /*nLocalHostNonceIn=*/0,
                   /*addrBindIn=*/CAddress{},
                   /*addrNameIn=*/std::string{},
                   /*conn_type_in=*/ConnectionType::OUTBOUND_FULL_RELAY,
                   /*inbound_onion=*/false};
    peer_out.fSuccessfullyConnected = true;
    peer_out.SetAddrLocal(peer_us);

    // Without the fix peer_us:8333 is chosen instead of the proper peer_us:bind_port.
    auto chosen_local_addr = GetLocalAddrForPeer(peer_out);
    BOOST_REQUIRE(chosen_local_addr);
    const CService expected{peer_us_addr, bind_port};
    BOOST_CHECK(*chosen_local_addr == expected);

    // Create a peer with a routable IPv4 address (inbound).
    in_addr peer_in_in_addr;
    peer_in_in_addr.s_addr = htonl(0x05060708);
    CNode peer_in{/*id=*/0,
                  /*sock=*/nullptr,
                  /*addrIn=*/CAddress{CService{peer_in_in_addr, 8333}, NODE_NETWORK},
                  /*nKeyedNetGroupIn=*/0,
                  /*nLocalHostNonceIn=*/0,
                  /*addrBindIn=*/CAddress{},
                  /*addrNameIn=*/std::string{},
                  /*conn_type_in=*/ConnectionType::INBOUND,
                  /*inbound_onion=*/false};
    peer_in.fSuccessfullyConnected = true;
    peer_in.SetAddrLocal(peer_us);

    // Without the fix peer_us:8333 is chosen instead of the proper peer_us:peer_us.GetPort().
    chosen_local_addr = GetLocalAddrForPeer(peer_in);
    BOOST_REQUIRE(chosen_local_addr);
    BOOST_CHECK(*chosen_local_addr == peer_us);

    m_node.args->ForceSetArg("-bind", "");
}

BOOST_AUTO_TEST_CASE(LimitedAndReachable_Network)
{
    BOOST_CHECK(g_reachable_nets.Contains(NET_IPV4));
    BOOST_CHECK(g_reachable_nets.Contains(NET_IPV6));
    BOOST_CHECK(g_reachable_nets.Contains(NET_ONION));
    BOOST_CHECK(g_reachable_nets.Contains(NET_I2P));
    BOOST_CHECK(g_reachable_nets.Contains(NET_CJDNS));

    g_reachable_nets.Remove(NET_IPV4);
    g_reachable_nets.Remove(NET_IPV6);
    g_reachable_nets.Remove(NET_ONION);
    g_reachable_nets.Remove(NET_I2P);
    g_reachable_nets.Remove(NET_CJDNS);

    BOOST_CHECK(!g_reachable_nets.Contains(NET_IPV4));
    BOOST_CHECK(!g_reachable_nets.Contains(NET_IPV6));
    BOOST_CHECK(!g_reachable_nets.Contains(NET_ONION));
    BOOST_CHECK(!g_reachable_nets.Contains(NET_I2P));
    BOOST_CHECK(!g_reachable_nets.Contains(NET_CJDNS));

    g_reachable_nets.Add(NET_IPV4);
    g_reachable_nets.Add(NET_IPV6);
    g_reachable_nets.Add(NET_ONION);
    g_reachable_nets.Add(NET_I2P);
    g_reachable_nets.Add(NET_CJDNS);

    BOOST_CHECK(g_reachable_nets.Contains(NET_IPV4));
    BOOST_CHECK(g_reachable_nets.Contains(NET_IPV6));
    BOOST_CHECK(g_reachable_nets.Contains(NET_ONION));
    BOOST_CHECK(g_reachable_nets.Contains(NET_I2P));
    BOOST_CHECK(g_reachable_nets.Contains(NET_CJDNS));
}

BOOST_AUTO_TEST_CASE(LimitedAndReachable_NetworkCaseUnroutableAndInternal)
{
    // Should be reachable by default.
    BOOST_CHECK(g_reachable_nets.Contains(NET_UNROUTABLE));
    BOOST_CHECK(g_reachable_nets.Contains(NET_INTERNAL));

    g_reachable_nets.RemoveAll();

    BOOST_CHECK(!g_reachable_nets.Contains(NET_UNROUTABLE));
    BOOST_CHECK(!g_reachable_nets.Contains(NET_INTERNAL));

    g_reachable_nets.Add(NET_IPV4);
    g_reachable_nets.Add(NET_IPV6);
    g_reachable_nets.Add(NET_ONION);
    g_reachable_nets.Add(NET_I2P);
    g_reachable_nets.Add(NET_CJDNS);
    g_reachable_nets.Add(NET_UNROUTABLE);
    g_reachable_nets.Add(NET_INTERNAL);
}

CNetAddr UtilBuildAddress(unsigned char p1, unsigned char p2, unsigned char p3, unsigned char p4)
{
    unsigned char ip[] = {p1, p2, p3, p4};

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sockaddr_in)); // initialize the memory block
    memcpy(&(sa.sin_addr), &ip, sizeof(ip));
    return CNetAddr(sa.sin_addr);
}


BOOST_AUTO_TEST_CASE(LimitedAndReachable_CNetAddr)
{
    CNetAddr addr = UtilBuildAddress(0x001, 0x001, 0x001, 0x001); // 1.1.1.1

    g_reachable_nets.Add(NET_IPV4);
    BOOST_CHECK(g_reachable_nets.Contains(addr));

    g_reachable_nets.Remove(NET_IPV4);
    BOOST_CHECK(!g_reachable_nets.Contains(addr));

    g_reachable_nets.Add(NET_IPV4); // have to reset this, because this is stateful.
}


BOOST_AUTO_TEST_CASE(LocalAddress_BasicLifecycle)
{
    CService addr = CService(UtilBuildAddress(0x002, 0x001, 0x001, 0x001), 1000); // 2.1.1.1:1000

    g_reachable_nets.Add(NET_IPV4);

    BOOST_CHECK(!IsLocal(addr));
    BOOST_CHECK(AddLocal(addr, 1000));
    BOOST_CHECK(IsLocal(addr));

    RemoveLocal(addr);
    BOOST_CHECK(!IsLocal(addr));
}

BOOST_AUTO_TEST_CASE(initial_advertise_from_version_message)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);

    // Tests the following scenario:
    // * -bind=3.4.5.6:20001 is specified
    // * we make an outbound connection to a peer
    // * the peer reports he sees us as 2.3.4.5:20002 in the version message
    //   (20002 is a random port assigned by our OS for the outgoing TCP connection,
    //   we cannot accept connections to it)
    // * we should self-advertise to that peer as 2.3.4.5:20001

    // Pretend that we bound to this port.
    const uint16_t bind_port = 20001;
    m_node.args->ForceSetArg("-bind", strprintf("3.4.5.6:%u", bind_port));
    m_node.args->ForceSetArg("-capturemessages", "1");

    // Our address:port as seen from the peer - 2.3.4.5:20002 (different from the above).
    in_addr peer_us_addr;
    peer_us_addr.s_addr = htonl(0x02030405);
    const CService peer_us{peer_us_addr, 20002};

    // Create a peer with a routable IPv4 address.
    in_addr peer_in_addr;
    peer_in_addr.s_addr = htonl(0x01020304);
    // SYSCOIN: begin PQ VERSION transcript fixture state.
    CNode peer{/*id=*/0,
               /*sock=*/nullptr,
               /*addrIn=*/CAddress{CService{peer_in_addr, 8333}, NODE_NETWORK},
               /*nKeyedNetGroupIn=*/0,
               /*nLocalHostNonceIn=*/3,
               /*addrBindIn=*/CAddress{},
               /*addrNameIn=*/std::string{},
               /*conn_type_in=*/ConnectionType::OUTBOUND_FULL_RELAY,
               /*inbound_onion=*/false};
    // SYSCOIN: end PQ VERSION transcript fixture state.

    const uint64_t services{NODE_NETWORK | NODE_WITNESS};
    const int64_t time{0};
    const CNetMsgMaker msg_maker{PROTOCOL_VERSION};

    // Force ChainstateManager::IsInitialBlockDownload() to return false.
    // Otherwise PushAddress() isn't called by PeerManager::ProcessMessage().
    auto& chainman = static_cast<TestChainstateManager&>(*m_node.chainman);
    chainman.JumpOutOfIbd();

    m_node.peerman->InitializeNode(peer, NODE_NETWORK);

    std::atomic<bool> interrupt_dummy{false};
    std::chrono::microseconds time_received_dummy{0};

    // SYSCOIN: begin PQ VERSION transcript adaptation.
    CMNAuthVersionData mnauth_version;
    mnauth_version.cookie = uint256::ONEV;
    const uint256 mnauth_challenge{uint256::TWOV};
    const auto msg_version = msg_maker.Make(
        NetMsgType::VERSION, PROTOCOL_VERSION, services, time,
        services, CNetAddr::V1(peer_us),
        services, CNetAddr::V1(CService{}),
        uint64_t{1}, std::string{}, int32_t{0}, true,
        mnauth_challenge, false, mnauth_version);
    CDataStream msg_version_stream{msg_version.data, SER_NETWORK, PROTOCOL_VERSION};

    m_node.peerman->ProcessMessage(
        peer, NetMsgType::VERSION, msg_version_stream, time_received_dummy, interrupt_dummy);
    BOOST_REQUIRE(!peer.fDisconnect);
    BOOST_CHECK_EQUAL(peer.nVersion.load(), PROTOCOL_VERSION);
    BOOST_CHECK(peer.GetMNAuthConnectionData().has_remote);
    // SYSCOIN: end PQ VERSION transcript adaptation.

    const auto msg_verack = msg_maker.Make(NetMsgType::VERACK);
    CDataStream msg_verack_stream{msg_verack.data, SER_NETWORK, PROTOCOL_VERSION};

    // Will set peer.fSuccessfullyConnected to true (necessary in SendMessages()).
    m_node.peerman->ProcessMessage(
        peer, NetMsgType::VERACK, msg_verack_stream, time_received_dummy, interrupt_dummy);
    // SYSCOIN: PQ MNAUTH setup must not break the Bitcoin handshake fixture.
    BOOST_REQUIRE(peer.fSuccessfullyConnected);

    // Ensure that peer_us_addr:bind_port is sent to the peer.
    const CService expected{peer_us_addr, bind_port};
    bool sent{false};

    const auto CaptureMessageOrig = CaptureMessage;
    CaptureMessage = [&sent, &expected](const CAddress& addr,
                                        const std::string& msg_type,
                                        Span<const unsigned char> data,
                                        bool is_incoming) -> void {
        if (!is_incoming && msg_type == "addr") {
            DataStream s{data};
            std::vector<CAddress> addresses;

            s >> CAddress::V1_NETWORK(addresses);

            for (const auto& addr : addresses) {
                if (addr == expected) {
                    sent = true;
                    return;
                }
            }
        }
    };

    m_node.peerman->SendMessages(&peer);

    BOOST_CHECK(sent);

    CaptureMessage = CaptureMessageOrig;
    chainman.ResetIbd();
    m_node.args->ForceSetArg("-capturemessages", "0");
    m_node.args->ForceSetArg("-bind", "");
    // PeerManager::ProcessMessage() calls AddTimeData() which changes the internal state
    // in timedata.cpp and later confuses the test "timedata_tests/addtimedata". Thus reset
    // that state as it was before our test was run.
    TestOnlyResetTimeData();
}


BOOST_AUTO_TEST_CASE(advertise_local_address)
{
    auto CreatePeer = [](const CAddress& addr) {
        return std::make_unique<CNode>(/*id=*/0,
                                       /*sock=*/nullptr,
                                       addr,
                                       /*nKeyedNetGroupIn=*/0,
                                       /*nLocalHostNonceIn=*/0,
                                       CAddress{},
                                       /*pszDest=*/std::string{},
                                       ConnectionType::OUTBOUND_FULL_RELAY,
                                       /*inbound_onion=*/false);
    };
    g_reachable_nets.Add(NET_CJDNS);

    CAddress addr_ipv4{Lookup("1.2.3.4", 8333, false).value(), NODE_NONE};
    BOOST_REQUIRE(addr_ipv4.IsValid());
    BOOST_REQUIRE(addr_ipv4.IsIPv4());

    CAddress addr_ipv6{Lookup("1122:3344:5566:7788:9900:aabb:ccdd:eeff", 8333, false).value(), NODE_NONE};
    BOOST_REQUIRE(addr_ipv6.IsValid());
    BOOST_REQUIRE(addr_ipv6.IsIPv6());

    CAddress addr_ipv6_tunnel{Lookup("2002:3344:5566:7788:9900:aabb:ccdd:eeff", 8333, false).value(), NODE_NONE};
    BOOST_REQUIRE(addr_ipv6_tunnel.IsValid());
    BOOST_REQUIRE(addr_ipv6_tunnel.IsIPv6());
    BOOST_REQUIRE(addr_ipv6_tunnel.IsRFC3964());

    CAddress addr_teredo{Lookup("2001:0000:5566:7788:9900:aabb:ccdd:eeff", 8333, false).value(), NODE_NONE};
    BOOST_REQUIRE(addr_teredo.IsValid());
    BOOST_REQUIRE(addr_teredo.IsIPv6());
    BOOST_REQUIRE(addr_teredo.IsRFC4380());

    CAddress addr_onion;
    BOOST_REQUIRE(addr_onion.SetSpecial("pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion"));
    BOOST_REQUIRE(addr_onion.IsValid());
    BOOST_REQUIRE(addr_onion.IsTor());

    CAddress addr_i2p;
    BOOST_REQUIRE(addr_i2p.SetSpecial("udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna.b32.i2p"));
    BOOST_REQUIRE(addr_i2p.IsValid());
    BOOST_REQUIRE(addr_i2p.IsI2P());

    CService service_cjdns{Lookup("fc00:3344:5566:7788:9900:aabb:ccdd:eeff", 8333, false).value(), NODE_NONE};
    CAddress addr_cjdns{MaybeFlipIPv6toCJDNS(service_cjdns), NODE_NONE};
    BOOST_REQUIRE(addr_cjdns.IsValid());
    BOOST_REQUIRE(addr_cjdns.IsCJDNS());

    const auto peer_ipv4{CreatePeer(addr_ipv4)};
    const auto peer_ipv6{CreatePeer(addr_ipv6)};
    const auto peer_ipv6_tunnel{CreatePeer(addr_ipv6_tunnel)};
    const auto peer_teredo{CreatePeer(addr_teredo)};
    const auto peer_onion{CreatePeer(addr_onion)};
    const auto peer_i2p{CreatePeer(addr_i2p)};
    const auto peer_cjdns{CreatePeer(addr_cjdns)};

    // one local clearnet address - advertise to all but privacy peers
    AddLocal(addr_ipv4);
    BOOST_CHECK(GetLocalAddress(*peer_ipv4) == addr_ipv4);
    BOOST_CHECK(GetLocalAddress(*peer_ipv6) == addr_ipv4);
    BOOST_CHECK(GetLocalAddress(*peer_ipv6_tunnel) == addr_ipv4);
    BOOST_CHECK(GetLocalAddress(*peer_teredo) == addr_ipv4);
    BOOST_CHECK(GetLocalAddress(*peer_cjdns) == addr_ipv4);
    BOOST_CHECK(!GetLocalAddress(*peer_onion).IsValid());
    BOOST_CHECK(!GetLocalAddress(*peer_i2p).IsValid());
    RemoveLocal(addr_ipv4);

    // local privacy addresses - don't advertise to clearnet peers
    AddLocal(addr_onion);
    AddLocal(addr_i2p);
    BOOST_CHECK(!GetLocalAddress(*peer_ipv4).IsValid());
    BOOST_CHECK(!GetLocalAddress(*peer_ipv6).IsValid());
    BOOST_CHECK(!GetLocalAddress(*peer_ipv6_tunnel).IsValid());
    BOOST_CHECK(!GetLocalAddress(*peer_teredo).IsValid());
    BOOST_CHECK(!GetLocalAddress(*peer_cjdns).IsValid());
    BOOST_CHECK(GetLocalAddress(*peer_onion) == addr_onion);
    BOOST_CHECK(GetLocalAddress(*peer_i2p) == addr_i2p);
    RemoveLocal(addr_onion);
    RemoveLocal(addr_i2p);

    // local addresses from all networks
    AddLocal(addr_ipv4);
    AddLocal(addr_ipv6);
    AddLocal(addr_ipv6_tunnel);
    AddLocal(addr_teredo);
    AddLocal(addr_onion);
    AddLocal(addr_i2p);
    AddLocal(addr_cjdns);
    BOOST_CHECK(GetLocalAddress(*peer_ipv4) == addr_ipv4);
    BOOST_CHECK(GetLocalAddress(*peer_ipv6) == addr_ipv6);
    BOOST_CHECK(GetLocalAddress(*peer_ipv6_tunnel) == addr_ipv6);
    BOOST_CHECK(GetLocalAddress(*peer_teredo) == addr_ipv4);
    BOOST_CHECK(GetLocalAddress(*peer_onion) == addr_onion);
    BOOST_CHECK(GetLocalAddress(*peer_i2p) == addr_i2p);
    BOOST_CHECK(GetLocalAddress(*peer_cjdns) == addr_cjdns);
    RemoveLocal(addr_ipv4);
    RemoveLocal(addr_ipv6);
    RemoveLocal(addr_ipv6_tunnel);
    RemoveLocal(addr_teredo);
    RemoveLocal(addr_onion);
    RemoveLocal(addr_i2p);
    RemoveLocal(addr_cjdns);
}

namespace {

CKey GenerateRandomTestKey() noexcept
{
    CKey key;
    uint256 key_data = InsecureRand256();
    key.Set(key_data.begin(), key_data.end(), true);
    return key;
}

/** A class for scenario-based tests of V2Transport
 *
 * Each V2TransportTester encapsulates a V2Transport (the one being tested), and can be told to
 * interact with it. To do so, it also encapsulates a BIP324Cipher to act as the other side. A
 * second V2Transport is not used, as doing so would not permit scenarios that involve sending
 * invalid data, or ones using BIP324 features that are not implemented on the sending
 * side (like decoy packets).
 */
class V2TransportTester
{
    V2Transport m_transport; //!< V2Transport being tested
    BIP324Cipher m_cipher; //!< Cipher to help with the other side
    bool m_test_initiator; //!< Whether m_transport is the initiator (true) or responder (false)

    std::vector<uint8_t> m_sent_garbage; //!< The garbage we've sent to m_transport.
    std::vector<uint8_t> m_recv_garbage; //!< The garbage we've received from m_transport.
    std::vector<uint8_t> m_to_send; //!< Bytes we have queued up to send to m_transport.
    std::vector<uint8_t> m_received; //!< Bytes we have received from m_transport.
    std::deque<CSerializedNetMsg> m_msg_to_send; //!< Messages to be sent *by* m_transport to us.
    bool m_sent_aad{false};

public:
    /** Construct a tester object. test_initiator: whether the tested transport is initiator. */
    V2TransportTester(bool test_initiator, ReceiveBudget& budget = ReceiveBudget::ForPeers(true)) :
        m_transport(0, test_initiator, SER_NETWORK, INIT_PROTO_VERSION, budget),
        m_cipher{GenerateRandomTestKey(), MakeByteSpan(InsecureRand256())},
        m_test_initiator(test_initiator) {}

    /** Data type returned by Interact:
     *
     * - std::nullopt: transport error occurred
     * - otherwise: a vector of
     *   - std::nullopt: invalid message received
     *   - otherwise: a CNetMessage retrieved
     */
    using InteractResult = std::optional<std::vector<std::optional<CNetMessage>>>;

    /** Send/receive scheduled/available bytes and messages.
     *
     * This is the only function that interacts with the transport being tested; everything else is
     * scheduling things done by Interact(), or processing things learned by it.
     */
    InteractResult Interact()
    {
        std::vector<std::optional<CNetMessage>> ret;
        while (true) {
            bool progress{false};
            // Send bytes from m_to_send to the transport.
            if (!m_to_send.empty()) {
                Span<const uint8_t> to_send = Span{m_to_send}.first(1 + InsecureRandRange(m_to_send.size()));
                size_t old_len = to_send.size();
                if (!m_transport.ReceivedBytes(to_send)) {
                    return std::nullopt; // transport error occurred
                }
                if (old_len != to_send.size()) {
                    progress = true;
                    m_to_send.erase(m_to_send.begin(), m_to_send.begin() + (old_len - to_send.size()));
                }
            }
            // Retrieve messages received by the transport.
            if (m_transport.ReceivedMessageComplete() && (!progress || InsecureRandBool())) {
                bool reject{false};
                auto msg = m_transport.GetReceivedMessage({}, reject);
                if (reject) {
                    ret.emplace_back(std::nullopt);
                } else {
                    ret.emplace_back(std::move(msg));
                }
                progress = true;
            }
            // Enqueue a message to be sent by the transport to us.
            if (!m_msg_to_send.empty() && (!progress || InsecureRandBool())) {
                if (m_transport.SetMessageToSend(m_msg_to_send.front())) {
                    m_msg_to_send.pop_front();
                    progress = true;
                }
            }
            // Receive bytes from the transport.
            const auto& [recv_bytes, _more, _msg_type] = m_transport.GetBytesToSend(!m_msg_to_send.empty());
            if (!recv_bytes.empty() && (!progress || InsecureRandBool())) {
                size_t to_receive = 1 + InsecureRandRange(recv_bytes.size());
                m_received.insert(m_received.end(), recv_bytes.begin(), recv_bytes.begin() + to_receive);
                progress = true;
                m_transport.MarkBytesSent(to_receive);
            }
            if (!progress) break;
        }
        return ret;
    }

    /** Expose the cipher. */
    BIP324Cipher& GetCipher() { return m_cipher; }

    /** Schedule bytes to be sent to the transport. */
    void Send(Span<const uint8_t> data)
    {
        m_to_send.insert(m_to_send.end(), data.begin(), data.end());
    }

    /** Send V1 version message header to the transport. */
    void SendV1Version(const MessageStartChars& magic)
    {
        CMessageHeader hdr(magic, "version", 126 + InsecureRandRange(11));
        CDataStream ser(SER_NETWORK, CLIENT_VERSION);
        ser << hdr;
        m_to_send.insert(m_to_send.end(), UCharCast(ser.data()), UCharCast(ser.data() + ser.size()));
    }

    /** Schedule bytes to be sent to the transport. */
    void Send(Span<const std::byte> data) { Send(MakeUCharSpan(data)); }

    /** Schedule our ellswift key to be sent to the transport. */
    void SendKey() { Send(m_cipher.GetOurPubKey()); }

    /** Schedule specified garbage to be sent to the transport. */
    void SendGarbage(Span<const uint8_t> garbage)
    {
        // Remember the specified garbage (so we can use it as AAD).
        m_sent_garbage.assign(garbage.begin(), garbage.end());
        // Schedule it for sending.
        Send(m_sent_garbage);
    }

    /** Schedule garbage (of specified length) to be sent to the transport. */
    void SendGarbage(size_t garbage_len)
    {
        // Generate random garbage and send it.
        SendGarbage(g_insecure_rand_ctx.randbytes<uint8_t>(garbage_len));
    }

    /** Schedule garbage (with valid random length) to be sent to the transport. */
    void SendGarbage()
    {
         SendGarbage(InsecureRandRange(V2Transport::MAX_GARBAGE_LEN + 1));
    }

    /** Schedule a message to be sent to us by the transport. */
    void AddMessage(std::string m_type, std::vector<uint8_t> payload)
    {
        CSerializedNetMsg msg;
        msg.m_type = std::move(m_type);
        msg.data = std::move(payload);
        m_msg_to_send.push_back(std::move(msg));
    }

    /** Expect ellswift key to have been received from transport and process it.
     *
     * Many other V2TransportTester functions cannot be called until after ReceiveKey() has been
     * called, as no encryption keys are set up before that point.
     */
    void ReceiveKey()
    {
        // When processing a key, enough bytes need to have been received already.
        BOOST_REQUIRE(m_received.size() >= EllSwiftPubKey::size());
        // Initialize the cipher using it (acting as the opposite side of the tested transport).
        m_cipher.Initialize(MakeByteSpan(m_received).first(EllSwiftPubKey::size()), !m_test_initiator);
        // Strip the processed bytes off the front of the receive buffer.
        m_received.erase(m_received.begin(), m_received.begin() + EllSwiftPubKey::size());
    }

    /** Schedule an encrypted packet with specified content/aad/ignore to be sent to transport
     *  (only after ReceiveKey). */
    void SendPacket(Span<const uint8_t> content, Span<const uint8_t> aad = {}, bool ignore = false)
    {
        // Use cipher to construct ciphertext.
        std::vector<std::byte> ciphertext;
        ciphertext.resize(content.size() + BIP324Cipher::EXPANSION);
        m_cipher.Encrypt(
            /*contents=*/MakeByteSpan(content),
            /*aad=*/MakeByteSpan(aad),
            /*ignore=*/ignore,
            /*output=*/ciphertext);
        // Schedule it for sending.
        Send(ciphertext);
    }

    /** Schedule garbage terminator to be sent to the transport (only after ReceiveKey). */
    void SendGarbageTerm()
    {
        // Schedule the garbage terminator to be sent.
        Send(m_cipher.GetSendGarbageTerminator());
    }

    /** Schedule version packet to be sent to the transport (only after ReceiveKey). */
    void SendVersion(Span<const uint8_t> version_data = {}, bool vers_ignore = false)
    {
        Span<const std::uint8_t> aad;
        // Set AAD to garbage only for first packet.
        if (!m_sent_aad) aad = m_sent_garbage;
        SendPacket(/*content=*/version_data, /*aad=*/aad, /*ignore=*/vers_ignore);
        m_sent_aad = true;
    }

    /** Expect a packet to have been received from transport, process it, and return its contents
     *  (only after ReceiveKey). Decoys are skipped. Optional associated authenticated data (AAD) is
     *  expected in the first received packet, no matter if that is a decoy or not. */
    std::vector<uint8_t> ReceivePacket(Span<const std::byte> aad = {})
    {
        std::vector<uint8_t> contents;
        // Loop as long as there are ignored packets that are to be skipped.
        while (true) {
            // When processing a packet, at least enough bytes for its length descriptor must be received.
            BOOST_REQUIRE(m_received.size() >= BIP324Cipher::LENGTH_LEN);
            // Decrypt the content length.
            size_t size = m_cipher.DecryptLength(MakeByteSpan(Span{m_received}.first(BIP324Cipher::LENGTH_LEN)));
            // Check that the full packet is in the receive buffer.
            BOOST_REQUIRE(m_received.size() >= size + BIP324Cipher::EXPANSION);
            // Decrypt the packet contents.
            contents.resize(size);
            bool ignore{false};
            bool ret = m_cipher.Decrypt(
                /*input=*/MakeByteSpan(
                    Span{m_received}.first(size + BIP324Cipher::EXPANSION).subspan(BIP324Cipher::LENGTH_LEN)),
                /*aad=*/aad,
                /*ignore=*/ignore,
                /*contents=*/MakeWritableByteSpan(contents));
            BOOST_CHECK(ret);
            // Don't expect AAD in further packets.
            aad = {};
            // Strip the processed packet's bytes off the front of the receive buffer.
            m_received.erase(m_received.begin(), m_received.begin() + size + BIP324Cipher::EXPANSION);
            // Stop if the ignore bit is not set on this packet.
            if (!ignore) break;
        }
        return contents;
    }

    /** Expect garbage and garbage terminator to have been received, and process them (only after
     *  ReceiveKey). */
    void ReceiveGarbage()
    {
        // Figure out the garbage length.
        size_t garblen;
        for (garblen = 0; garblen <= V2Transport::MAX_GARBAGE_LEN; ++garblen) {
            BOOST_REQUIRE(m_received.size() >= garblen + BIP324Cipher::GARBAGE_TERMINATOR_LEN);
            auto term_span = MakeByteSpan(Span{m_received}.subspan(garblen, BIP324Cipher::GARBAGE_TERMINATOR_LEN));
            if (term_span == m_cipher.GetReceiveGarbageTerminator()) break;
        }
        // Copy the garbage to a buffer.
        m_recv_garbage.assign(m_received.begin(), m_received.begin() + garblen);
        // Strip garbage + garbage terminator off the front of the receive buffer.
        m_received.erase(m_received.begin(), m_received.begin() + garblen + BIP324Cipher::GARBAGE_TERMINATOR_LEN);
    }

    /** Expect version packet to have been received, and process it (only after ReceiveKey). */
    void ReceiveVersion()
    {
        auto contents = ReceivePacket(/*aad=*/MakeByteSpan(m_recv_garbage));
        // Version packets from real BIP324 peers are expected to be empty, despite the fact that
        // this class supports *sending* non-empty version packets (to test that BIP324 peers
        // correctly ignore version packet contents).
        BOOST_CHECK(contents.empty());
    }

    /** Expect application packet to have been received, with specified short id and payload.
     *  (only after ReceiveKey). */
    void ReceiveMessage(uint8_t short_id, Span<const uint8_t> payload)
    {
        auto ret = ReceivePacket();
        BOOST_CHECK(ret.size() == payload.size() + 1);
        BOOST_CHECK(ret[0] == short_id);
        BOOST_CHECK(Span{ret}.subspan(1) == payload);
    }

    /** Expect application packet to have been received, with specified 12-char message type and
     *  payload (only after ReceiveKey). */
    void ReceiveMessage(const std::string& m_type, Span<const uint8_t> payload)
    {
        auto ret = ReceivePacket();
        BOOST_REQUIRE(ret.size() == payload.size() + 1 + CMessageHeader::COMMAND_SIZE);
        BOOST_CHECK(ret[0] == 0);
        for (unsigned i = 0; i < 12; ++i) {
            if (i < m_type.size()) {
                BOOST_CHECK(ret[1 + i] == m_type[i]);
            } else {
                BOOST_CHECK(ret[1 + i] == 0);
            }
        }
        BOOST_CHECK(Span{ret}.subspan(1 + CMessageHeader::COMMAND_SIZE) == payload);
    }

    /** Schedule an encrypted packet with specified message type and payload to be sent to
     *  transport (only after ReceiveKey). */
    void SendMessage(std::string mtype, Span<const uint8_t> payload)
    {
        // Construct contents consisting of 0x00 + 12-byte message type + payload.
        std::vector<uint8_t> contents(1 + CMessageHeader::COMMAND_SIZE + payload.size());
        std::copy(mtype.begin(), mtype.end(), reinterpret_cast<char*>(contents.data() + 1));
        std::copy(payload.begin(), payload.end(), contents.begin() + 1 + CMessageHeader::COMMAND_SIZE);
        // Send a packet with that as contents.
        SendPacket(contents);
    }

    /** Schedule an encrypted packet with specified short message id and payload to be sent to
     *  transport (only after ReceiveKey). */
    void SendMessage(uint8_t short_id, Span<const uint8_t> payload)
    {
        // Construct contents consisting of short_id + payload.
        std::vector<uint8_t> contents(1 + payload.size());
        contents[0] = short_id;
        std::copy(payload.begin(), payload.end(), contents.begin() + 1);
        // Send a packet with that as contents.
        SendPacket(contents);
    }

    /** Test whether the transport's session ID matches the session ID we expect. */
    void CompareSessionIDs() const
    {
        auto info = m_transport.GetInfo();
        BOOST_CHECK(info.session_id);
        BOOST_CHECK(uint256(MakeUCharSpan(m_cipher.GetSessionID())) == *info.session_id);
    }

    /** Introduce a bit error in the data scheduled to be sent. */
    void Damage()
    {
        m_to_send[InsecureRandRange(m_to_send.size())] ^= (uint8_t{1} << InsecureRandRange(8));
    }
};

} // namespace

// SYSCOIN: Model contention with a small window, without allocating the rest of the pool.
BOOST_AUTO_TEST_CASE(receive_budget_queue_lifetime)
{
    LOCK(NetEventsInterface::g_msgproc_mutex);
    auto& connman{static_cast<ConnmanTestMsg&>(*m_node.connman)};
    auto& incoming{ReceiveBudget::ForPeers(true)};
    auto& outgoing{ReceiveBudget::ForPeers(false)};
    const size_t initial{incoming.Available()}, sync_initial{outgoing.Available()};
    constexpr size_t payload_size{32 * 1024};
    constexpr size_t window{8 * (payload_size + 1024)};
    {
        std::vector<std::unique_ptr<CNode>> peers;
        struct Finalize {
            PeerManager& manager;
            std::vector<std::unique_ptr<CNode>>& nodes;
            ~Finalize()
            {
                for (auto& node : nodes) manager.FinalizeNode(*node);
                TestOnlyResetTimeData();
            }
        } finalize{*m_node.peerman, peers};
        for (int i = 0; i < 9; ++i) {
            auto& peer{*peers.emplace_back(std::make_unique<CNode>(910 + i, nullptr,
                CAddress{LookupNumeric("192.0.2.91", 8369), NODE_NETWORK}, 91, 910 + i,
                CAddress{}, "", ConnectionType::INBOUND, false))};
            connman.Handshake(peer, true, ServiceFlags(NODE_NETWORK | NODE_WITNESS),
                              ServiceFlags(NODE_NETWORK | NODE_WITNESS), PROTOCOL_VERSION, true);
            BOOST_REQUIRE(peer.fSuccessfullyConnected);
        }
        BOOST_REQUIRE_EQUAL(incoming.Available(), initial);
        auto held{incoming.Reserve(initial - window)};
        BOOST_REQUIRE(held);
        const std::vector<uint8_t> payload(payload_size, 1);
        CMessageHeader header{Params().MessageStart(), NetMsgType::BLOCK, payload_size};
        const auto hash{Hash(payload)};
        std::copy_n(hash.begin(), CMessageHeader::CHECKSUM_SIZE, header.pchChecksum);
        CDataStream wire{SER_NETWORK, PROTOCOL_VERSION};
        wire << header;
        wire.write(MakeByteSpan(payload));
        const auto bytes{MakeUCharSpan(wire)};
        bool complete{false};
        for (size_t i = 0; i < peers.size(); ++i) {
            BOOST_CHECK_EQUAL(peers[i]->ReceiveMsgBytes(bytes.first(bytes.size() - 1), complete), i < 8);
            BOOST_CHECK(!complete);
        }
        const auto remaining{incoming.Available()};
        BOOST_CHECK_LT(remaining, payload_size);
        BOOST_CHECK_EQUAL(outgoing.Available(), sync_initial);
        CNode sync{920, nullptr, CAddress{LookupNumeric("192.0.2.92", 8369), NODE_NETWORK},
                   92, 920, CAddress{}, "", ConnectionType::OUTBOUND_FULL_RELAY, false};
        BOOST_REQUIRE(sync.ReceiveMsgBytes(bytes, complete) && complete);
        BOOST_CHECK_LT(outgoing.Available(), sync_initial);

        auto& first{*peers.front()};
        BOOST_REQUIRE(first.ReceiveMsgBytes(bytes.last(1), complete) && complete);
        BOOST_CHECK_EQUAL(incoming.Available(), remaining);
        first.MarkReceivedMsgsForProcessing();
        BOOST_CHECK_EQUAL(incoming.Available(), remaining);
        auto message{first.PollMessage()};
        BOOST_REQUIRE(message);
        BOOST_CHECK_EQUAL(incoming.Available(), remaining);
        message.reset();
        BOOST_CHECK_GE(incoming.Available(), remaining + payload_size);
    }
    BOOST_CHECK_EQUAL(incoming.Available(), initial);
    BOOST_CHECK_EQUAL(outgoing.Available(), sync_initial);
}

BOOST_AUTO_TEST_CASE(receive_budget_v1_growth)
{
    constexpr size_t limit{700 * 1024};
    ReceiveBudget budget{limit};
    const auto begin = [&](Transport& transport, const char* type, uint32_t length) {
        CDataStream wire{SER_NETWORK, PROTOCOL_VERSION};
        wire << CMessageHeader{Params().MessageStart(), type, length};
        Span<const uint8_t> header{MakeUCharSpan(wire)};
        while (!header.empty()) {
            if (!transport.ReceivedBytes(header)) return false;
        }
        return true;
    };
    for (const char* large : {NetMsgType::BLOCK, NetMsgType::TX, NetMsgType::HEADERS,
                              NetMsgType::BLOCKTXN, NetMsgType::BLOCKNOPODA, NetMsgType::CMPCTBLOCK}) {
        V1Transport transport{0, SER_NETWORK, PROTOCOL_VERSION, budget};
        BOOST_REQUIRE(begin(transport, large, MAX_PROTOCOL_MESSAGE_LENGTH));
        BOOST_CHECK_EQUAL(budget.Available(), limit);
    }
    V1Transport transport{0, SER_NETWORK, PROTOCOL_VERSION, budget};
    BOOST_CHECK(!begin(transport, NetMsgType::PING, 64 * 1024 + 1));
    BOOST_CHECK(!begin(transport, NetMsgType::INV, 4 * 1024 * 1024 + 1));
    BOOST_REQUIRE(begin(transport, NetMsgType::BLOCK, MAX_PROTOCOL_MESSAGE_LENGTH));
    const std::vector<uint8_t> chunk(256 * 1024 + 1);
    auto bytes{Span{chunk}.first(1)};
    BOOST_REQUIRE(transport.ReceivedBytes(bytes));
    BOOST_CHECK_LT(budget.Available(), limit - 256 * 1024);
    // The second allocation fits by itself but cannot overlap the first.
    bytes = Span{chunk};
    BOOST_CHECK(!transport.ReceivedBytes(bytes));
    BOOST_CHECK_EQUAL(budget.Available(), limit);
    {
        V1Transport empty{1, SER_NETWORK, PROTOCOL_VERSION, budget};
        BOOST_REQUIRE(begin(empty, NetMsgType::VERACK, 0));
        BOOST_CHECK_LT(budget.Available(), limit);
    }
    BOOST_CHECK_EQUAL(budget.Available(), limit);
    {
        V2Transport fallback{2, false, SER_NETWORK, PROTOCOL_VERSION, budget};
        BOOST_REQUIRE(begin(fallback, NetMsgType::VERSION, 256));
        bytes = Span{chunk}.first(1);
        BOOST_REQUIRE(fallback.ReceivedBytes(bytes));
        BOOST_CHECK_LT(budget.Available(), limit);
    }
    BOOST_CHECK_EQUAL(budget.Available(), limit);
}

BOOST_AUTO_TEST_CASE(receive_budget_v2_decryption)
{
    constexpr size_t limit{192 * 1024};
    ReceiveBudget budget{limit};
    {
        V2TransportTester tester{false, budget};
        tester.SendKey();
        tester.SendGarbage();
        auto ret{tester.Interact()};
        BOOST_REQUIRE(ret && ret->empty());
        tester.ReceiveKey();
        tester.SendGarbageTerm();
        tester.SendVersion();
        ret = tester.Interact();
        BOOST_REQUIRE(ret && ret->empty());
        tester.ReceiveGarbage();
        tester.ReceiveVersion();
        BOOST_CHECK_EQUAL(budget.Available(), limit);

        const std::vector<uint8_t> payload(64 * 1024 + 1, 42);
        tester.SendMessage("ping", payload);
        tester.SendMessage("block", payload);
        ret = tester.Interact();
        BOOST_REQUIRE(ret && ret->size() == 2);
        BOOST_CHECK(!(*ret)[0]);
        BOOST_REQUIRE((*ret)[1]);
        BOOST_CHECK(Span{(*ret)[1]->m_recv} == MakeByteSpan(payload));
        BOOST_CHECK_LE(budget.Available(), limit - payload.size());
        ret.reset();
        BOOST_CHECK_EQUAL(budget.Available(), limit);

        // The ciphertext fits but its simultaneous plaintext allocation does not.
        auto held{budget.Reserve(limit / 2)};
        BOOST_REQUIRE(held);
        tester.SendMessage("block", payload);
        BOOST_CHECK(!tester.Interact());
    }
    BOOST_CHECK_EQUAL(budget.Available(), limit);
}

BOOST_AUTO_TEST_CASE(v2transport_test)
{
    // A mostly normal scenario, testing a transport in initiator mode.
    for (int i = 0; i < 10; ++i) {
        V2TransportTester tester(true);
        auto ret = tester.Interact();
        BOOST_REQUIRE(ret && ret->empty());
        tester.SendKey();
        tester.SendGarbage();
        tester.ReceiveKey();
        tester.SendGarbageTerm();
        tester.SendVersion();
        ret = tester.Interact();
        BOOST_REQUIRE(ret && ret->empty());
        tester.ReceiveGarbage();
        tester.ReceiveVersion();
        tester.CompareSessionIDs();
        auto msg_data_1 = g_insecure_rand_ctx.randbytes<uint8_t>(InsecureRandRange(100000));
        auto msg_data_2 = g_insecure_rand_ctx.randbytes<uint8_t>(InsecureRandRange(1000));
        tester.SendMessage(uint8_t(4), msg_data_1); // cmpctblock short id
        tester.SendMessage(0, {}); // Invalidly encoded message
        tester.SendMessage("tx", msg_data_2); // 12-character encoded message type
        ret = tester.Interact();
        BOOST_REQUIRE(ret && ret->size() == 3);
        BOOST_CHECK((*ret)[0] && (*ret)[0]->m_type == "cmpctblock" && Span{(*ret)[0]->m_recv} == MakeByteSpan(msg_data_1));
        BOOST_CHECK(!(*ret)[1]);
        BOOST_CHECK((*ret)[2] && (*ret)[2]->m_type == "tx" && Span{(*ret)[2]->m_recv} == MakeByteSpan(msg_data_2));

        // Then send a message with a bit error, expecting failure. It's possible this failure does
        // not occur immediately (when the length descriptor was modified), but it should come
        // eventually, and no messages can be delivered anymore.
        tester.SendMessage("bad", msg_data_1);
        tester.Damage();
        while (true) {
            ret = tester.Interact();
            if (!ret) break; // failure
            BOOST_CHECK(ret->size() == 0); // no message can be delivered
            // Send another message.
            auto msg_data_3 = g_insecure_rand_ctx.randbytes<uint8_t>(InsecureRandRange(10000));
            tester.SendMessage(uint8_t(12), msg_data_3); // getheaders short id
        }
    }

    // Normal scenario, with a transport in responder node.
    for (int i = 0; i < 10; ++i) {
        V2TransportTester tester(false);
        tester.SendKey();
        tester.SendGarbage();
        auto ret = tester.Interact();
        BOOST_REQUIRE(ret && ret->empty());
        tester.ReceiveKey();
        tester.SendGarbageTerm();
        tester.SendVersion();
        ret = tester.Interact();
        BOOST_REQUIRE(ret && ret->empty());
        tester.ReceiveGarbage();
        tester.ReceiveVersion();
        tester.CompareSessionIDs();
        auto msg_data_1 = g_insecure_rand_ctx.randbytes<uint8_t>(InsecureRandRange(100000));
        auto msg_data_2 = g_insecure_rand_ctx.randbytes<uint8_t>(InsecureRandRange(1000));
        tester.SendMessage(uint8_t(14), msg_data_1); // inv short id
        tester.SendMessage(uint8_t(19), msg_data_2); // pong short id
        ret = tester.Interact();
        BOOST_REQUIRE(ret && ret->size() == 2);
        BOOST_CHECK((*ret)[0] && (*ret)[0]->m_type == "inv" && Span{(*ret)[0]->m_recv} == MakeByteSpan(msg_data_1));
        BOOST_CHECK((*ret)[1] && (*ret)[1]->m_type == "pong" && Span{(*ret)[1]->m_recv} == MakeByteSpan(msg_data_2));

        // Then send a too-large message.

        // The maximum permitted contents length for a packet, consisting of:
        // - 0x00 byte: indicating long message type encoding
        // - 12 bytes of message type
        // - payload
        // SYSCOIN
        static constexpr size_t MAX_CONTENTS_LEN =
            1 + CMessageHeader::COMMAND_SIZE +
            MAX_PROTOCOL_MESSAGE_LENGTH;
        auto msg_data_3 = g_insecure_rand_ctx.randbytes<uint8_t>(MAX_CONTENTS_LEN+1);
        tester.SendMessage(uint8_t(11), msg_data_3); // getdata short id
        ret = tester.Interact();
        BOOST_CHECK(!ret);
    }

    // Various valid but unusual scenarios.
    for (int i = 0; i < 50; ++i) {
        /** Whether an initiator or responder is being tested. */
        bool initiator = InsecureRandBool();
        /** Use either 0 bytes or the maximum possible (4095 bytes) garbage length. */
        size_t garb_len = InsecureRandBool() ? 0 : V2Transport::MAX_GARBAGE_LEN;
        /** How many decoy packets to send before the version packet. */
        unsigned num_ignore_version = InsecureRandRange(10);
        /** What data to send in the version packet (ignored by BIP324 peers, but reserved for future extensions). */
        auto ver_data = g_insecure_rand_ctx.randbytes<uint8_t>(InsecureRandBool() ? 0 : InsecureRandRange(1000));
        /** Whether to immediately send key and garbage out (required for responders, optional otherwise). */
        bool send_immediately = !initiator || InsecureRandBool();
        /** How many decoy packets to send before the first and second real message. */
        unsigned num_decoys_1 = InsecureRandRange(1000), num_decoys_2 = InsecureRandRange(1000);
        V2TransportTester tester(initiator);
        if (send_immediately) {
            tester.SendKey();
            tester.SendGarbage(garb_len);
        }
        auto ret = tester.Interact();
        BOOST_REQUIRE(ret && ret->empty());
        if (!send_immediately) {
            tester.SendKey();
            tester.SendGarbage(garb_len);
        }
        tester.ReceiveKey();
        tester.SendGarbageTerm();
        for (unsigned v = 0; v < num_ignore_version; ++v) {
            size_t ver_ign_data_len = InsecureRandBool() ? 0 : InsecureRandRange(1000);
            auto ver_ign_data = g_insecure_rand_ctx.randbytes<uint8_t>(ver_ign_data_len);
            tester.SendVersion(ver_ign_data, true);
        }
        tester.SendVersion(ver_data, false);
        ret = tester.Interact();
        BOOST_REQUIRE(ret && ret->empty());
        tester.ReceiveGarbage();
        tester.ReceiveVersion();
        tester.CompareSessionIDs();
        for (unsigned d = 0; d < num_decoys_1; ++d) {
            auto decoy_data = g_insecure_rand_ctx.randbytes<uint8_t>(InsecureRandRange(1000));
            tester.SendPacket(/*content=*/decoy_data, /*aad=*/{}, /*ignore=*/true);
        }
        auto msg_data_1 = g_insecure_rand_ctx.randbytes<uint8_t>(InsecureRandRange(4000000));
        tester.SendMessage(uint8_t(28), msg_data_1);
        for (unsigned d = 0; d < num_decoys_2; ++d) {
            auto decoy_data = g_insecure_rand_ctx.randbytes<uint8_t>(InsecureRandRange(1000));
            tester.SendPacket(/*content=*/decoy_data, /*aad=*/{}, /*ignore=*/true);
        }
        auto msg_data_2 = g_insecure_rand_ctx.randbytes<uint8_t>(InsecureRandRange(1000));
        tester.SendMessage(uint8_t(13), msg_data_2); // headers short id
        // Send invalidly-encoded message
        tester.SendMessage(std::string("blocktxn\x00\x00\x00a", CMessageHeader::COMMAND_SIZE), {});
        tester.SendMessage("foobar", {}); // test receiving unknown message type
        tester.AddMessage("barfoo", {}); // test sending unknown message type
        ret = tester.Interact();
        BOOST_REQUIRE(ret && ret->size() == 4);
        BOOST_CHECK((*ret)[0] && (*ret)[0]->m_type == "addrv2" && Span{(*ret)[0]->m_recv} == MakeByteSpan(msg_data_1));
        BOOST_CHECK((*ret)[1] && (*ret)[1]->m_type == "headers" && Span{(*ret)[1]->m_recv} == MakeByteSpan(msg_data_2));
        BOOST_CHECK(!(*ret)[2]);
        BOOST_CHECK((*ret)[3] && (*ret)[3]->m_type == "foobar" && (*ret)[3]->m_recv.empty());
        tester.ReceiveMessage("barfoo", {});
    }

    // Too long garbage (initiator).
    {
        V2TransportTester tester(true);
        auto ret = tester.Interact();
        BOOST_REQUIRE(ret && ret->empty());
        tester.SendKey();
        tester.SendGarbage(V2Transport::MAX_GARBAGE_LEN + 1);
        tester.ReceiveKey();
        tester.SendGarbageTerm();
        ret = tester.Interact();
        BOOST_CHECK(!ret);
    }

    // Too long garbage (responder).
    {
        V2TransportTester tester(false);
        tester.SendKey();
        tester.SendGarbage(V2Transport::MAX_GARBAGE_LEN + 1);
        auto ret = tester.Interact();
        BOOST_REQUIRE(ret && ret->empty());
        tester.ReceiveKey();
        tester.SendGarbageTerm();
        ret = tester.Interact();
        BOOST_CHECK(!ret);
    }

    // Send garbage that includes the first 15 garbage terminator bytes somewhere.
    {
        V2TransportTester tester(true);
        auto ret = tester.Interact();
        BOOST_REQUIRE(ret && ret->empty());
        tester.SendKey();
        tester.ReceiveKey();
        /** The number of random garbage bytes before the included first 15 bytes of terminator. */
        size_t len_before = InsecureRandRange(V2Transport::MAX_GARBAGE_LEN - 16 + 1);
        /** The number of random garbage bytes after it. */
        size_t len_after = InsecureRandRange(V2Transport::MAX_GARBAGE_LEN - 16 - len_before + 1);
        // Construct len_before + 16 + len_after random bytes.
        auto garbage = g_insecure_rand_ctx.randbytes<uint8_t>(len_before + 16 + len_after);
        // Replace the designed 16 bytes in the middle with the to-be-sent garbage terminator.
        auto garb_term = MakeUCharSpan(tester.GetCipher().GetSendGarbageTerminator());
        std::copy(garb_term.begin(), garb_term.begin() + 16, garbage.begin() + len_before);
        // Introduce a bit error in the last byte of that copied garbage terminator, making only
        // the first 15 of them match.
        garbage[len_before + 15] ^= (uint8_t(1) << InsecureRandRange(8));
        tester.SendGarbage(garbage);
        tester.SendGarbageTerm();
        tester.SendVersion();
        ret = tester.Interact();
        BOOST_REQUIRE(ret && ret->empty());
        tester.ReceiveGarbage();
        tester.ReceiveVersion();
        tester.CompareSessionIDs();
        auto msg_data_1 = g_insecure_rand_ctx.randbytes<uint8_t>(4000000); // test that receiving 4M payload works
        auto msg_data_2 = g_insecure_rand_ctx.randbytes<uint8_t>(4000000); // test that sending 4M payload works
        tester.SendMessage(uint8_t(InsecureRandRange(223) + 33), {}); // unknown short id
        tester.SendMessage(uint8_t(2), msg_data_1); // "block" short id
        tester.AddMessage("blocktxn", msg_data_2); // schedule blocktxn to be sent to us
        ret = tester.Interact();
        BOOST_REQUIRE(ret && ret->size() == 2);
        BOOST_CHECK(!(*ret)[0]);
        BOOST_CHECK((*ret)[1] && (*ret)[1]->m_type == "block" && Span{(*ret)[1]->m_recv} == MakeByteSpan(msg_data_1));
        tester.ReceiveMessage(uint8_t(3), msg_data_2); // "blocktxn" short id
    }

    // Send correct network's V1 header
    {
        V2TransportTester tester(false);
        tester.SendV1Version(Params().MessageStart());
        auto ret = tester.Interact();
        BOOST_CHECK(ret);
    }

    // Send wrong network's V1 header
    {
        V2TransportTester tester(false);
        tester.SendV1Version(CChainParams::Main(CChainParams::MainNetOptions{})->MessageStart());
        auto ret = tester.Interact();
        BOOST_CHECK(!ret);
    }
}
BOOST_AUTO_TEST_SUITE_END()
