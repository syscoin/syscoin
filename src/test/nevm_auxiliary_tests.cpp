// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <consensus/tx_check.h>
#include <consensus/validation.h>
#include <net_processing.h>
#include <nevm/sha3.h>
#include <node/blockconnection.h>
#include <node/tx_decode.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <services/nevmconsensus.h>
#include <streams.h>
#include <sync.h>
#include <test/util/coins.h>
#include <test/util/net.h>
#include <test/util/setup_common.h>
#include <test/util/validation.h>
#include <timedata.h>
#include <txmempool.h>
#include <util/rbf.h>
#include <util/time.h>
#include <validation.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <ios>
#include <memory>
#include <optional>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace {
CMutableTransaction MakeAuxiliaryTransaction(uint8_t hash_type, const std::vector<uint8_t>& data)
{
    CNEVMData payload;
    payload.nVersionHashType = hash_type;
    payload.vchVersionHash = hash_type == NEVM_DATA_LEGACY_VERSION_BYTE ?
        dev::sha3(data).asBytes() : dev::blake2s(dev::bytesConstRef(data.data(), data.size())).asBytes();
    std::vector<unsigned char> commitment;
    payload.SerializeData(commitment);

    CMutableTransaction tx;
    tx.nVersion = SYSCOIN_TX_VERSION_NEVM_DATA_SHA3;
    tx.vout.emplace_back(0, CScript() << OP_RETURN << commitment);
    tx.vout.back().vchNEVMData = data;
    return tx;
}

struct AuxiliaryRetrySetup : TestChain100Setup {
    CBlockIndex* index{nullptr};
    COutPoint input;
    COutPoint output;

    AuxiliaryRetrySetup()
    {
        const CTransaction& funding = *m_coinbase_txns.front();
        CMutableTransaction tx = MakeAuxiliaryTransaction(NEVM_DATA_LEGACY_VERSION_BYTE, {'r', 'e', 't', 'r', 'y'});
        input = COutPoint{funding.GetHash(), 0};
        tx.vin.emplace_back(input);
        tx.vout.emplace_back(funding.vout.front().nValue - 1000, CScript() << OP_TRUE);
        FillableSigningProvider provider;
        provider.AddKey(coinbaseKey);
        SignatureData signature;
        BOOST_REQUIRE(SignSignature(provider, funding, tx, 0, SIGHASH_ALL, signature));
        output = COutPoint{tx.GetHash(), 1};

        const auto block = std::make_shared<const CBlock>(
            CreateBlock({tx}, CScript() << OP_TRUE, m_node.chainman->ActiveChainstate()));
        LOCK(cs_main);
        BlockValidationState state;
        bool new_block{false};
        BOOST_REQUIRE(m_node.chainman->AcceptBlock(block, state, &index, /*fRequested=*/true,
                                                  /*dbp=*/nullptr, &new_block, /*min_pow_checked=*/true));
        BOOST_REQUIRE(new_block);
        BOOST_REQUIRE(index);
        BOOST_REQUIRE(m_node.chainman->ActiveTip() == index->pprev);
    }

    std::shared_ptr<const CBlock> ReadCandidate(bool load_auxiliary_data = true)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        auto block = std::make_shared<CBlock>();
        BOOST_REQUIRE(m_node.chainman->m_blockman.ReadBlockFromDisk(*block, *index, load_auxiliary_data));
        BOOST_REQUIRE_EQUAL(block->vtx.size(), 2U);
        BOOST_REQUIRE_EQUAL(HasNEVMAuxiliaryData(*block), load_auxiliary_data);
        return block;
    }

    void CheckRetry(bool require_data)
    {
        LOCK(cs_main);
        auto& chainstate = m_node.chainman->ActiveChainstate();
        auto& coins_tip = chainstate.CoinsTip();
        const uint256 tip_hash = coins_tip.GetBestBlock();
        SetMockTime(index->GetMedianTimePast() + (require_data ? 0 : NEVM_DATA_ENFORCE_TIME_HAVE_DATA + 1));
        auto block = ReadCandidate();
        const auto original = block;

        // The first failure is injected, not caused by invalid transaction or
        // blob bytes. Establish the ordinary attached representation as a control.
        BlockValidationState control_state;
        node::BlockConnectionState control{coins_tip};
        BOOST_REQUIRE(chainstate.ConnectBlock(*block, control_state, index, *control.view, /*fJustCheck=*/true,
                                              control.mint_txs, control.nevm_tx_roots, control.poda, control.txid_pairs));
        BOOST_REQUIRE_EQUAL(control.poda.size(), 1U);

        CCoinsViewCache parent{&coins_tip};
        node::BlockConnectionState connection{parent};
        BlockValidationState state;
        const uint256 marker{uint256S("01")};
        const std::vector<uint8_t> marker_key(32, 0x42);
        COutPoint staged_coin;
        unsigned int attempts{0};
        const auto result = node::ConnectBlockWithAuxiliaryRetry(
            m_node.chainman->m_blockman, *index, /*loaded_from_disk=*/true, block, state, parent, connection,
            [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
                ++attempts;
                BOOST_REQUIRE(state.IsValid());
                BOOST_CHECK(state.GetRejectReason().empty());
                BOOST_CHECK(state.GetDebugMessage().empty());
                if (attempts == 1) {
                    BOOST_REQUIRE(HasNEVMAuxiliaryData(*block));
                    staged_coin = AddTestCoin(*connection.view);
                    connection.view->SetBestBlock(marker);
                    connection.mint_txs.insert(marker);
                    connection.nevm_tx_roots.emplace(marker, NEVMTxRoot{});
                    connection.poda.emplace(marker_key, MapPoDAPayloadMeta{marker, 0, 0});
                    connection.txid_pairs.emplace_back(marker, 0);
                    return state.Invalid(BlockValidationResult::BLOCK_AUX_DATA_INVALID,
                                         "injected-auxiliary-result", "first-attempt state");
                }
                BOOST_REQUIRE_EQUAL(attempts, 2U);
                BOOST_REQUIRE(!HasNEVMAuxiliaryData(*block));
                BOOST_REQUIRE(block->GetHash() == original->GetHash());
                BOOST_REQUIRE(block->vtx[1]->GetWitnessHash() == original->vtx[1]->GetWitnessHash());
                BOOST_REQUIRE_EQUAL(connection.view->GetCacheSize(), 0U);
                BOOST_REQUIRE(connection.view->GetBestBlock() == tip_hash);
                BOOST_REQUIRE(!connection.view->HaveCoin(staged_coin));
                BOOST_REQUIRE(connection.mint_txs.empty());
                BOOST_REQUIRE(connection.nevm_tx_roots.empty());
                BOOST_REQUIRE(connection.poda.empty());
                BOOST_REQUIRE(connection.txid_pairs.empty());
                return chainstate.ConnectBlock(*block, state, index, *connection.view, /*fJustCheck=*/false,
                                               connection.mint_txs, connection.nevm_tx_roots,
                                               connection.poda, connection.txid_pairs);
            });

        BOOST_CHECK_EQUAL(attempts, 2U);
        BOOST_CHECK(block != original);
        BOOST_CHECK(HasNEVMAuxiliaryData(*original));
        BOOST_CHECK(!HasNEVMAuxiliaryData(*block));
        BOOST_CHECK(!parent.HaveCoin(staged_coin));
        BOOST_CHECK(parent.HaveCoin(input));
        BOOST_CHECK(!parent.HaveCoin(output));
        BOOST_CHECK(parent.GetBestBlock() == tip_hash);
        BOOST_CHECK_EQUAL(connection.mint_txs.count(marker), 0U);
        BOOST_CHECK_EQUAL(connection.nevm_tx_roots.count(marker), 0U);
        BOOST_CHECK_EQUAL(connection.poda.count(marker_key), 0U);
        BOOST_CHECK(std::none_of(connection.txid_pairs.begin(), connection.txid_pairs.end(),
                                 [&](const auto& entry) { return entry.first == marker; }));

        if (require_data) {
            BOOST_CHECK(result == node::BlockConnectionResult::FAILED);
            BOOST_CHECK(state.IsInvalid());
            BOOST_CHECK_EQUAL(state.GetResult(), BlockValidationResult::BLOCK_AUX_DATA_INVALID);
            BOOST_CHECK_EQUAL(state.GetRejectReason(), "poda-aux-data-invalid");
            BOOST_CHECK(!IsBlockRejectionCacheable(state.GetResult()));
            BOOST_CHECK(connection.poda.empty());
            BOOST_CHECK(connection.view->HaveCoin(input));
            BOOST_CHECK(!connection.view->HaveCoin(output));
        } else {
            BOOST_CHECK(result == node::BlockConnectionResult::SUCCESS);
            BOOST_CHECK(state.IsValid());
            BOOST_CHECK_EQUAL(connection.poda.size(), 1U);
            BOOST_CHECK(!connection.view->HaveCoin(input));
            BOOST_CHECK(connection.view->HaveCoin(output));
            BOOST_REQUIRE(connection.view->Flush());
            BOOST_CHECK(!parent.HaveCoin(staged_coin));
            BOOST_CHECK(!parent.HaveCoin(input));
            BOOST_CHECK(parent.HaveCoin(output));
            BOOST_CHECK(parent.GetBestBlock() == index->GetBlockHash());
        }
        BOOST_CHECK(coins_tip.GetBestBlock() == tip_hash);
        BOOST_CHECK(coins_tip.HaveCoin(input));
        BOOST_CHECK(!coins_tip.HaveCoin(output));
        BOOST_CHECK(m_node.chainman->ActiveTip() == index->pprev);
    }
};

// Exercise PoDA activation before the fixture needs a PQ payment roster.
struct PoDAParams {
    Consensus::Params& params;
    const int activation{params.nPQActivationHeight};
    const int superblocks{params.nSuperblockStartBlock};
    const bool reindex{node::fReindex.load()};

    PoDAParams(ChainstateManager& chainman, int height)
        : params{const_cast<Consensus::Params&>(chainman.GetConsensus())}
    {
        params.nPQActivationHeight = height;
        params.nSuperblockStartBlock = height + 2;
    }
    ~PoDAParams()
    {
        params.nPQActivationHeight = activation;
        params.nSuperblockStartBlock = superblocks;
        node::fReindex = reindex;
    }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(nevm_auxiliary_tests, RegTestingSetup)

BOOST_AUTO_TEST_CASE(commitments_and_auxiliary_limits_are_independent)
{
    const std::vector<uint8_t> data{'d', 'a', 't', 'a'};
    for (const uint8_t type : {NEVM_DATA_LEGACY_VERSION_BYTE, NEVM_DATA_BLAKE2S_VERSION_BYTE}) {
        const CMutableTransaction original = MakeAuxiliaryTransaction(type, data);
        const CTransaction valid{original};
        PoDAMAPMemory metadata;
        BOOST_CHECK_EQUAL(ProcessNEVMData(m_node.chainman->m_blockman, valid, 100, 100, metadata),
                          ProcessNEVMDataResult::VALID);
        BOOST_REQUIRE_EQUAL(metadata.size(), 1U);

        CMutableTransaction varied{original};
        varied.vout.front().vchNEVMData.resize(MAX_NEVM_DATA_BLOB + 1);
        const CTransaction bounded{varied};
        const CNEVMData parsed{bounded};
        BOOST_CHECK(!parsed.IsNull());
        BOOST_CHECK(parsed.vchVersionHash == CNEVMData(valid).vchVersionHash);
        BOOST_CHECK(bounded.GetHash() == valid.GetHash());
        BOOST_CHECK(bounded.GetWitnessHash() == valid.GetWitnessHash());
        metadata.clear();
        BOOST_CHECK_EQUAL(ProcessNEVMData(m_node.chainman->m_blockman, bounded, 100, 100, metadata),
                          ProcessNEVMDataResult::AUX_DATA_INVALID);
        BOOST_CHECK(metadata.empty());

        CBlock block;
        block.vtx = {MakeTransactionRef(bounded)};
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(ProcessNEVMData(*m_node.chainman, block, *m_node.chainman->ActiveTip(), metadata),
                          ProcessNEVMDataResult::AUX_DATA_INVALID);
        BOOST_CHECK(metadata.empty());

        varied.vout.front().vchNEVMData.clear();
        BOOST_CHECK_EQUAL(ProcessNEVMData(m_node.chainman->m_blockman, CTransaction{varied}, 100, 100, metadata),
                          ProcessNEVMDataResult::AUX_DATA_INVALID);
        BOOST_CHECK(metadata.empty());
        BOOST_CHECK_EQUAL(ProcessNEVMData(m_node.chainman->m_blockman, valid, 100, 100, metadata),
                          ProcessNEVMDataResult::VALID);
    }
}

BOOST_AUTO_TEST_CASE(auxiliary_output_placement_is_checked)
{
    CMutableTransaction tx = MakeAuxiliaryTransaction(NEVM_DATA_LEGACY_VERSION_BYTE, {'o', 'k'});
    tx.vout.emplace_back(0, CScript() << OP_RETURN);
    PoDAMAPMemory metadata;
    BOOST_CHECK_EQUAL(ProcessNEVMData(m_node.chainman->m_blockman, CTransaction{tx}, 100, 100, metadata),
                      ProcessNEVMDataResult::VALID);
    metadata.clear();
    tx.vout.back().vchNEVMData = {'x'};
    BOOST_CHECK_EQUAL(ProcessNEVMData(m_node.chainman->m_blockman, CTransaction{tx}, 100, 100, metadata),
                      ProcessNEVMDataResult::AUX_DATA_INVALID);
    BOOST_CHECK(metadata.empty());
}

BOOST_AUTO_TEST_CASE(native_receipts_require_activation_and_a_verified_sidecar)
{
    CNEVMData payload;
    payload.nVersionHashType = NEVM_DATA_NATIVE_PROOF_VERSION_BYTE;
    payload.vchVersionHash.assign(NEVM_DATA_VERSIONED_HASH_SIZE, 0);
    payload.vchVersionHash.front() = payload.nVersionHashType;
    std::vector<uint8_t> commitment;
    payload.SerializeData(commitment);
    CMutableTransaction tx;
    tx.nVersion = SYSCOIN_TX_VERSION_NEVM_DATA_SHA3;
    tx.vout.emplace_back(0, CScript() << OP_RETURN << commitment);
    PoDAMAPMemory metadata;
    const auto check = [&](bool legacy) {
        return ProcessNEVMData(m_node.chainman->m_blockman, CTransaction{tx}, 100, 100, metadata, legacy);
    };
    BOOST_CHECK_EQUAL(check(true), ProcessNEVMDataResult::CONSENSUS_INVALID);
    BOOST_CHECK_EQUAL(check(false), ProcessNEVMDataResult::AUX_DATA_INVALID);
    tx.vout.back().vchNEVMData = {'a', 'b', 'c'};
    BOOST_CHECK_EQUAL(check(false), ProcessNEVMDataResult::AUX_DATA_INVALID);
    BOOST_CHECK(metadata.empty());
}

BOOST_AUTO_TEST_CASE(committed_format_and_embedded_payload_checks_remain)
{
    CMutableTransaction tx = MakeAuxiliaryTransaction(NEVM_DATA_LEGACY_VERSION_BYTE, {'o', 'k'});
    tx.vout.front().scriptPubKey = CScript() << OP_RETURN << std::vector<uint8_t>{1};
    PoDAMAPMemory metadata;
    BOOST_CHECK_EQUAL(ProcessNEVMData(m_node.chainman->m_blockman, CTransaction{tx}, 100, 100, metadata),
                      ProcessNEVMDataResult::CONSENSUS_INVALID);
    BOOST_CHECK(metadata.empty());

    CNEVMData payload{CTransaction{MakeAuxiliaryTransaction(NEVM_DATA_LEGACY_VERSION_BYTE, {'o', 'k'})}};
    std::vector<unsigned char> embedded;
    payload.SerializeData(embedded);
    CDataStream stream(embedded, SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_PODA);
    stream << std::vector<uint8_t>(MAX_NEVM_DATA_BLOB + 1);
    const auto bytes = MakeUCharSpan(stream);
    const std::vector<unsigned char> serialized{bytes.begin(), bytes.end()};
    BOOST_CHECK_LT(payload.UnserializeFromData(serialized, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_PODA), 0);
    BOOST_CHECK(payload.IsNull());
}

BOOST_AUTO_TEST_CASE(rejection_cache_uses_only_stable_results)
{
    const CTransaction ordinary{CMutableTransaction{}};
    BOOST_CHECK(!IsTxRejectionCacheable(TxValidationResult::TX_RESULT_UNSET, ordinary));
    BOOST_CHECK(!IsTxRejectionCacheable(TxValidationResult::TX_AUX_DATA_INVALID, ordinary));
    BOOST_CHECK(!IsTxRejectionCacheable(TxValidationResult::TX_WITNESS_STRIPPED, ordinary));
    BOOST_CHECK(IsTxRejectionCacheable(TxValidationResult::TX_CONSENSUS, ordinary));
    BOOST_CHECK(IsTxRejectionCacheable(TxValidationResult::TX_NOT_STANDARD, ordinary));
    BOOST_CHECK(IsTxRejectionCacheable(TxValidationResult::TX_INPUTS_NOT_STANDARD, ordinary));
    BOOST_CHECK(IsTxRejectionCacheable(TxValidationResult::TX_WITNESS_MUTATED, ordinary));
    BOOST_CHECK(IsBlockRejectionCacheable(BlockValidationResult::BLOCK_CONSENSUS));
    BOOST_CHECK(!IsBlockRejectionCacheable(BlockValidationResult::BLOCK_RESULT_UNSET));
    BOOST_CHECK(!IsBlockRejectionCacheable(BlockValidationResult::BLOCK_MUTATED));
    BOOST_CHECK(!IsBlockRejectionCacheable(BlockValidationResult::BLOCK_AUX_DATA_INVALID));
}

BOOST_AUTO_TEST_CASE(optional_auxiliary_data_does_not_enable_identity_rejection_caching)
{
    CMutableTransaction tx = MakeAuxiliaryTransaction(NEVM_DATA_LEGACY_VERSION_BYTE, {'o', 'k'});
    const int64_t now = 100 + NEVM_DATA_ENFORCE_TIME_HAVE_DATA + 1;
    for (const bool include_data : {true, false}) {
        if (!include_data) tx.vout.front().vchNEVMData.clear();
        const CTransaction optional{tx};
        PoDAMAPMemory metadata;
        BOOST_CHECK_EQUAL(ProcessNEVMData(m_node.chainman->m_blockman, optional, 100, now, metadata),
                          ProcessNEVMDataResult::VALID);
        BOOST_CHECK_EQUAL(HasNEVMAuxiliaryData(optional), include_data);
        CBlock block;
        block.vtx = {MakeTransactionRef(optional)};
        BOOST_CHECK_EQUAL(HasNEVMAuxiliaryData(block), include_data);
        for (const auto result : {TxValidationResult::TX_CONSENSUS, TxValidationResult::TX_NOT_STANDARD,
                                  TxValidationResult::TX_MEMPOOL_POLICY, TxValidationResult::TX_CONFLICT}) {
            BOOST_CHECK(!IsTxRejectionCacheable(result, optional));
        }
    }
}

BOOST_AUTO_TEST_CASE(size_failure_classification_accounts_for_auxiliary_data)
{
    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint{uint256S("01"), 0});
    tx.vout.emplace_back(0, CScript{});
    tx.vout.front().scriptPubKey.resize(MAX_BLOCK_WEIGHT / WITNESS_SCALE_FACTOR);
    TxValidationState ordinary;
    BOOST_CHECK(!CheckTransaction(CTransaction{tx}, ordinary));
    BOOST_CHECK_EQUAL(ordinary.GetResult(), TxValidationResult::TX_CONSENSUS);
    BOOST_CHECK_EQUAL(ordinary.GetRejectReason(), "bad-txns-oversize");

    tx.nVersion = SYSCOIN_TX_VERSION_NEVM_DATA_SHA3;
    tx.vout.front().vchNEVMData = {'x'};
    TxValidationState auxiliary;
    BOOST_CHECK(!CheckTransaction(CTransaction{tx}, auxiliary));
    BOOST_CHECK_EQUAL(auxiliary.GetResult(), TxValidationResult::TX_CONSENSUS);
    BOOST_CHECK_EQUAL(auxiliary.GetRejectReason(), "bad-txns-oversize");

    tx.vout.front().scriptPubKey.front() = OP_RETURN;
    TxValidationState unspendable;
    BOOST_CHECK(!CheckTransaction(CTransaction{tx}, unspendable));
    BOOST_CHECK_EQUAL(unspendable.GetResult(), TxValidationResult::TX_CONSENSUS);
    BOOST_CHECK_EQUAL(unspendable.GetRejectReason(), "bad-txns-oversize");
}

BOOST_AUTO_TEST_CASE(committed_size_omits_only_auxiliary_contributions)
{
    for (const size_t data_size : {0U, 1U, 99U, 100U, 101U, 200U}) {
        CMutableTransaction tx = MakeAuxiliaryTransaction(NEVM_DATA_LEGACY_VERSION_BYTE,
                                                        std::vector<uint8_t>(data_size, 'x'));
        tx.vin.emplace_back(COutPoint{uint256S("01"), 0});
        tx.vout.emplace_back(0, CScript() << OP_TRUE);
        tx.vout.back().vchNEVMData.assign(200, 'y');
        for (const bool with_witness : {false, true}) {
            if (with_witness) tx.vin.front().scriptWitness.stack = {{1, 2, 3}};
            CMutableTransaction cleared{tx};
            for (auto& output : cleared.vout) output.vchNEVMData.clear();
            const CTransaction attached{tx};
            const CTransaction committed{cleared};
            CBlock attached_block;
            attached_block.SetNEVMVersion();
            attached_block.vtx = {MakeTransactionRef(attached)};
            CBlock committed_block;
            committed_block.SetNEVMVersion();
            committed_block.vtx = {MakeTransactionRef(committed)};

            for (const int version : {PROTOCOL_VERSION, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS}) {
                const auto committed_size = ::GetSerializeSize(attached, version, SER_SIZE | SER_NO_PODA);
                BOOST_CHECK_EQUAL(committed_size, ::GetSerializeSize(committed, version));
                BOOST_CHECK_EQUAL(::GetSerializeSize(attached, version) - committed_size,
                                  static_cast<size_t>(data_size * NEVM_DATA_SCALE_FACTOR));
                BOOST_CHECK_EQUAL(::GetSerializeSize(attached_block, version, SER_SIZE | SER_NO_PODA),
                                  ::GetSerializeSize(committed_block, version));
                attached_block.vchNEVMBlockData.assign(200, 'z');
                BOOST_CHECK_EQUAL(::GetSerializeSize(attached_block, version, SER_SIZE | SER_NO_PODA),
                                  ::GetSerializeSize(committed_block, version));

                CMutableTransaction ordinary{tx};
                ordinary.nVersion = CTransaction::CURRENT_VERSION;
                BOOST_CHECK_EQUAL(::GetSerializeSize(ordinary, version, SER_SIZE | SER_NO_PODA),
                                  ::GetSerializeSize(ordinary, version));
            }
            const auto committed_weight =
                ::GetSerializeSize(attached_block, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS, SER_SIZE | SER_NO_PODA) * (WITNESS_SCALE_FACTOR - 1) +
                ::GetSerializeSize(attached_block, PROTOCOL_VERSION, SER_SIZE | SER_NO_PODA);
            BOOST_CHECK_EQUAL(committed_weight, GetBlockWeight(committed_block));
        }
    }
}

BOOST_AUTO_TEST_CASE(tx_reader_preserves_max_poda_and_empty_placeholder)
{
    auto tx = MakeAuxiliaryTransaction(NEVM_DATA_BLAKE2S_VERSION_BYTE, std::vector<uint8_t>(MAX_NEVM_DATA_BLOB, 'x'));
    tx.vin.emplace_back(COutPoint{uint256S("01"), 0});
    tx.vin.front().scriptWitness.stack = {{1, 2, 3}};
    tx.vout.emplace_back(0, CScript() << OP_RETURN);
    const CTransaction original{std::move(tx)};
    const size_t committed = ::GetSerializeSize(original, PROTOCOL_VERSION, SER_SIZE | SER_NO_PODA);
    for (const bool include_data : {false, true}) {
        CDataStream wire{include_data ? int{SER_NETWORK} : SER_NETWORK | SER_NO_PODA, PROTOCOL_VERSION};
        wire << original;
        // Both unspendable outputs carry a length on the full wire, even the empty one.
        const size_t payload = include_data ? MAX_NEVM_DATA_BLOB : 0;
        BOOST_REQUIRE_EQUAL(wire.size(), committed + payload + (include_data ? GetSizeOfCompactSize(payload) + 1 : 0));
        CTransactionRef decoded;
        node::TxMessageReader{wire, {.committed = committed, .poda = payload}} >> decoded;
        BOOST_CHECK(wire.empty());
        BOOST_REQUIRE(decoded);
        BOOST_CHECK(decoded->GetWitnessHash() == original.GetWitnessHash());
        BOOST_REQUIRE_EQUAL(decoded->vout.size(), 2U);
        BOOST_CHECK_EQUAL(decoded->vout.front().vchNEVMData.size(), payload);
        if (include_data) BOOST_CHECK(decoded->vout.front().vchNEVMData == original.vout.front().vchNEVMData);
        BOOST_CHECK(decoded->vout.back().vchNEVMData.empty());
        CDataStream weighted{include_data ? int{SER_NETWORK} : SER_NETWORK | SER_NO_PODA, PROTOCOL_VERSION};
        weighted << *decoded;
        const size_t weight = GetTransactionWeight(*decoded);
        CTransactionRef weighted_tx;
        node::TxMessageReader{weighted, {.weight = weight}} >> weighted_tx;
        BOOST_CHECK(weighted.empty());
        BOOST_CHECK_EQUAL(GetTransactionWeight(*weighted_tx), weight);
    }
}

BOOST_AUTO_TEST_CASE(tx_reader_shares_poda_across_transactions_but_not_block_tail)
{
    auto first = MakeAuxiliaryTransaction(NEVM_DATA_LEGACY_VERSION_BYTE, {'a', 'b'});
    auto second = MakeAuxiliaryTransaction(NEVM_DATA_BLAKE2S_VERSION_BYTE, {'c', 'd', 'e'});
    first.vin.emplace_back(COutPoint{uint256S("01"), 0});
    second.vin.emplace_back(COutPoint{uint256S("01"), 1});
    CBlock block;
    block.SetNEVMVersion();
    block.vtx = {MakeTransactionRef(first), MakeTransactionRef(second)};
    block.vchNEVMBlockData = {1, 2, 3, 4, 5, 6};
    const size_t committed = ::GetSerializeSize(first, PROTOCOL_VERSION, SER_SIZE | SER_NO_PODA) +
                             ::GetSerializeSize(second, PROTOCOL_VERSION, SER_SIZE | SER_NO_PODA);
    const auto decode = [&](size_t bytes, size_t poda, size_t per_tx = MAX_NEVM_DATA_BLOB) {
        CDataStream wire{SER_NETWORK, PROTOCOL_VERSION};
        wire << block;
        CBlock decoded;
        const size_t weight = GetTransactionWeight(*block.vtx[0]) + GetTransactionWeight(*block.vtx[1]);
        node::TxMessageReader{wire, {.committed = bytes, .weight = weight, .poda = poda,
                                    .poda_per_tx = per_tx}} >> decoded;
        BOOST_CHECK(wire.empty());
        BOOST_REQUIRE_EQUAL(decoded.vtx.size(), block.vtx.size());
        for (size_t i = 0; i < block.vtx.size(); ++i) {
            BOOST_CHECK(decoded.vtx[i]->GetWitnessHash() == block.vtx[i]->GetWitnessHash());
            BOOST_CHECK(decoded.vtx[i]->vout == block.vtx[i]->vout);
        }
        BOOST_CHECK(decoded.vchNEVMBlockData == block.vchNEVMBlockData);
    };
    decode(committed, 5);
    decode(committed, 5, 3);
    BOOST_CHECK_EXCEPTION(decode(committed, 5, 2), std::ios_base::failure, HasReason("transaction decode budget exceeded"));
    BOOST_CHECK_EXCEPTION(decode(committed, 4), std::ios_base::failure, HasReason("transaction decode budget exceeded"));
    BOOST_CHECK_EXCEPTION(decode(committed - 1, 5), std::ios_base::failure, HasReason("transaction decode budget exceeded"));

    // Preserve the sidecar length but stop before the payload and trailing locktime.
    CDataStream truncated{SER_NETWORK, PROTOCOL_VERSION};
    truncated << first;
    truncated.resize(truncated.size() - first.vout.front().vchNEVMData.size() - sizeof(first.nLockTime));
    node::TxMessageReader reader{truncated, {.poda = 2}};
    CTransactionRef decoded;
    BOOST_CHECK_EXCEPTION(reader >> decoded, std::ios_base::failure, HasReason("transaction decode budget exceeded"));
}

BOOST_AUTO_TEST_CASE(committed_disk_reads_preserve_ordinary_blocks)
{
    LOCK(cs_main);
    const CBlockIndex* index = m_node.chainman->ActiveChain().Tip();
    BOOST_REQUIRE(index);
    CBlock with_auxiliary;
    CBlock committed;
    BOOST_REQUIRE(m_node.chainman->m_blockman.ReadBlockFromDisk(with_auxiliary, *index));
    BOOST_REQUIRE(m_node.chainman->m_blockman.ReadBlockFromDisk(committed, *index, /*load_auxiliary_data=*/false));
    BOOST_CHECK(with_auxiliary.GetHash() == committed.GetHash());
    BOOST_REQUIRE_EQUAL(with_auxiliary.vtx.size(), committed.vtx.size());
    for (size_t i = 0; i < committed.vtx.size(); ++i) {
        BOOST_CHECK(with_auxiliary.vtx[i]->GetHash() == committed.vtx[i]->GetHash());
        BOOST_CHECK(with_auxiliary.vtx[i]->GetWitnessHash() == committed.vtx[i]->GetWitnessHash());
    }
    BlockValidationState state;
    BOOST_CHECK(CheckBlock(committed, state, Params().GetConsensus()));
}

BOOST_FIXTURE_TEST_CASE(poda_header_clock_and_ready_node_retry, AuxiliaryRetrySetup)
{
    auto& chainman = static_cast<TestChainstateManager&>(*m_node.chainman);
    const auto tx = WITH_LOCK(cs_main, return CMutableTransaction(*ReadCandidate()->vtx.back()));
    const auto complete = std::make_shared<CBlock>(CreateBlock({tx}, CScript{} << OP_2, chainman.ActiveChainstate()));
    auto missing = std::make_shared<CBlock>(*complete);
    CMutableTransaction stripped{tx};
    stripped.vout.front().vchNEVMData.clear();
    missing->vtx.back() = MakeTransactionRef(std::move(stripped));
    SetMockTime(index->GetMedianTimePast() + NEVM_DATA_ENFORCE_TIME_HAVE_DATA + 1);

    LOCK(cs_main);
    BOOST_REQUIRE(pnevmdatadb->FlushErase({CNEVMData(*complete->vtx.back()).vchVersionHash}));
    chainman.ResetIbd(PQHistoryAuthState::READY);
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());
    const PoDAParams restore{chainman, index->nHeight};
    CBlockIndex* candidate{nullptr};
    const auto reject_missing = [&](const char* reason) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        BlockValidationState state;
        BOOST_CHECK(!chainman.AcceptBlock(missing, state, &candidate, true, nullptr, nullptr, true));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), reason);
        BOOST_REQUIRE(candidate);
        BOOST_CHECK_EQUAL(candidate->nStatus & (BLOCK_HAVE_DATA | BLOCK_FAILED_MASK), 0U);
    };
    reject_missing("poda-aux-data-invalid");
    SetMockTime(index->GetMedianTimePast() + 24 * 60 * 60);
    reject_missing("poda-aux-data-invalid");

    PoDAMAPMemory blobs;
    bool omitted{false};
    BOOST_CHECK_EQUAL(ProcessNEVMData(chainman, *missing, *candidate, blobs, &omitted, /*disk_replay=*/true),
                      ProcessNEVMDataResult::VALID);
    BOOST_CHECK(omitted);
    CBlock corrupt{*complete};
    CMutableTransaction wrong{tx};
    wrong.vout.front().vchNEVMData.front() ^= 1;
    corrupt.vtx.back() = MakeTransactionRef(std::move(wrong));
    BOOST_CHECK_EQUAL(ProcessNEVMData(chainman, corrupt, *candidate, blobs, &omitted, /*disk_replay=*/true),
                      ProcessNEVMDataResult::AUX_DATA_INVALID);

    // Six of eleven timestamps move MTP to the exact two-hour boundary.
    CBlockHeader header{complete->GetBlockHeader()};
    const auto deadline = candidate->GetMedianTimePast() + NEVM_DATA_ENFORCE_TIME_HAVE_DATA;
    for (int i{0}; i < 7; ++i) {
        header.hashPrevBlock = header.GetHash();
        header.nTime = deadline + i;
        chainman.m_blockman.AddToBlockIndex(header, chainman.m_best_header);
        if (i == 5) {
            BOOST_REQUIRE_EQUAL(chainman.m_best_header->GetMedianTimePast(), deadline);
            reject_missing("poda-aux-data-invalid");
        }
    }
    BOOST_REQUIRE_EQUAL(chainman.m_best_header->GetMedianTimePast(), deadline + 1);
    SetMockTime(candidate->GetMedianTimePast());
    reject_missing("poda-uncovered-data-unavailable");
    // The same headers cannot age the competing carrier at this height.
    BOOST_CHECK_EQUAL(ProcessNEVMData(chainman, *ReadCandidate(false), *index, blobs, &omitted),
                      ProcessNEVMDataResult::AUX_DATA_INVALID);

    // Reusing a digest can cause a peer to refill even a very old carrier.
    for (int i{0}; i < 6; ++i) {
        header.hashPrevBlock = header.GetHash();
        header.nTime = candidate->GetMedianTimePast() + NEVM_DATA_ENFORCE_TIME_NOT_HAVE_DATA + 1 + i;
        chainman.m_blockman.AddToBlockIndex(header, chainman.m_best_header);
    }
    BOOST_REQUIRE_GT(chainman.m_best_header->GetMedianTimePast() - candidate->GetMedianTimePast(),
                     NEVM_DATA_ENFORCE_TIME_NOT_HAVE_DATA);
    BOOST_CHECK(chainman.IsHistoricalPoDA(*candidate));
    BOOST_CHECK(!chainman.IsHistoricalPoDA(*index));
    BOOST_CHECK_EQUAL(ProcessNEVMData(chainman, *missing, *candidate, blobs, &omitted), ProcessNEVMDataResult::VALID);
    BOOST_CHECK(omitted);
    BOOST_CHECK_EQUAL(ProcessNEVMData(chainman, corrupt, *candidate, blobs), ProcessNEVMDataResult::AUX_DATA_INVALID);
    BlockValidationState retry;
    BOOST_REQUIRE_MESSAGE(chainman.AcceptBlock(complete, retry, &candidate, true, nullptr, nullptr, true), retry.ToString());
    BOOST_CHECK(candidate->nStatus & BLOCK_HAVE_DATA);
}

BOOST_FIXTURE_TEST_CASE(poda_cold_download_outlives_base_sync, AuxiliaryRetrySetup)
{
    LOCK(cs_main);
    auto& chainman = static_cast<TestChainstateManager&>(*m_node.chainman);
    const PoDAParams restore{chainman, index->nHeight};
    const auto* tip = chainman.ActiveTip();
    const auto deadline = tip->GetMedianTimePast() + NEVM_DATA_ENFORCE_TIME_NOT_HAVE_DATA;
    SetMockTime(deadline + 10);
    CBlockHeader header{ReadCandidate()->GetBlockHeader()};
    for (int i{0}; i < 7; ++i) {
        header.hashPrevBlock = header.GetHash();
        header.nTime = deadline + i;
        chainman.m_blockman.AddToBlockIndex(header, chainman.m_best_header);
        if (i == 5) BOOST_CHECK(!chainman.IsHistoricalPoDA(*tip));
    }
    BOOST_REQUIRE(chainman.IsBaseBlockSyncComplete());
    chainman.ResetIbd(PQHistoryAuthState::READY);
    BOOST_CHECK(!chainman.HasUnresolvedPoDAHistory());
    BOOST_CHECK(chainman.IsHistoricalPoDA(*tip));
    BOOST_CHECK(chainman.IsInitialBlockDownload());
    chainman.m_best_header = index;
    BOOST_CHECK(!chainman.IsInitialBlockDownload());
}

BOOST_FIXTURE_TEST_CASE(selected_unconnected_carrier_can_recover_its_missing_sidecar, AuxiliaryRetrySetup)
{
    auto& chainman = static_cast<TestChainstateManager&>(*m_node.chainman);
    const auto complete = WITH_LOCK(cs_main, return ReadCandidate());
    const auto missing = WITH_LOCK(cs_main, return ReadCandidate(false));
    const auto key = CNEVMData(*complete->vtx.back()).vchVersionHash;
    BOOST_REQUIRE(pnevmdatadb->FlushErase({key}));
    const PoDAParams restore{chainman, index->nHeight};
    BlockValidationState state;
    BOOST_REQUIRE(!chainman.ActiveChainstate().ActivateBestChain(state));
    // SYSCOIN: Advertise enough missing descendants to consume every free
    // slot before the first post-verack send can request the stored carrier.
    constexpr int slots{16};
    CBlockHeader header{complete->GetBlockHeader()};
    {
        LOCK(cs_main);
        BOOST_REQUIRE(chainman.ActiveTip() == index->pprev);
        BOOST_CHECK(index->nStatus & BLOCK_HAVE_DATA);
        BOOST_CHECK_EQUAL(index->nStatus & (BLOCK_FAILED_MASK | BLOCK_PODA_INDEXED), 0U);
        BOOST_REQUIRE(chainman.GetPendingPoDARepair() == index);
        for (int i{0}; i < slots; ++i) {
            header.hashPrevBlock = header.GetHash();
            ++header.nTime;
            chainman.m_blockman.AddToBlockIndex(header, chainman.m_best_header);
        }
    }
    {
        LOCK(NetEventsInterface::g_msgproc_mutex);
        auto& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
        auto& peerman = *m_node.peerman;
        const auto services = ServiceFlags(NODE_NETWORK | NODE_WITNESS);
        in_addr ip{};
        ip.s_addr = 0xa0b0c009;
        CNode peer{1, nullptr, CAddress{CService{ip, 7779}, services}, 0, 2,
                   CAddress{}, "", ConnectionType::OUTBOUND_FULL_RELAY, false};
        connman.Handshake(peer, /*successfully_connected=*/false, services, services,
                          PROTOCOL_VERSION, /*relay_txs=*/true);
        TestOnlyResetTimeData();
        const std::atomic<bool> interrupt{false};
        const auto now = GetTime<std::chrono::microseconds>();
        CDataStream message{SER_NETWORK, peer.GetCommonVersion()};
        peerman.ProcessMessage(peer, NetMsgType::VERACK, message, now, interrupt);
        message << std::vector<CInv>{{MSG_BLOCK, header.GetHash()}};
        peerman.ProcessMessage(peer, NetMsgType::INV, message, now, interrupt);
        peer.fPauseSend = false;
        BOOST_CHECK(peerman.SendMessages(&peer));
        CNodeStateStats stats;
        BOOST_CHECK(peerman.GetNodeStateStats(peer.GetId(), stats));
        peerman.FinalizeNode(peer);
        BOOST_CHECK_EQUAL(stats.nSyncHeight, index->nHeight + slots);
        BOOST_REQUIRE_EQUAL(stats.vHeightInFlight.size(), static_cast<size_t>(slots));
        int expected{index->nHeight};
        for (int height : stats.vHeightInFlight) {
            BOOST_CHECK_EQUAL(height, expected);
            ++expected;
        }
    }
    BOOST_CHECK(!chainman.ProcessNewBlock(missing, true, true, nullptr));
    BOOST_CHECK(!pnevmdatadb->BlobExists(key));
    BOOST_REQUIRE(chainman.ProcessNewBlock(complete, true, true, nullptr));
    LOCK(cs_main);
    BOOST_CHECK(chainman.ActiveTip() == index);
    BOOST_CHECK(index->nStatus & BLOCK_PODA_CARRIER);
    BOOST_CHECK(!(index->nStatus & BLOCK_PODA_UNCHECKED));
    BOOST_CHECK(!chainman.GetPendingPoDARepair());
}

BOOST_FIXTURE_TEST_CASE(requested_sidecar_rechecks_only_the_pending_active_carrier, AuxiliaryRetrySetup)
{
    auto& chainman = static_cast<TestChainstateManager&>(*m_node.chainman);
    const auto complete = WITH_LOCK(cs_main, return ReadCandidate());
    const auto key = CNEVMData(*complete->vtx.back()).vchVersionHash;
    const auto pos = WITH_LOCK(cs_main, return index->GetBlockPos());
    const PoDAParams restore{chainman, index->nHeight};
    // Prepare a peer's child with complete data. A node replaying the gap
    // must still be able to sync that child while local mining is blocked.
    auto& chainstate{chainman.ActiveChainstate()};
    BlockValidationState state;
    BOOST_REQUIRE_MESSAGE(chainstate.ActivateBestChain(state), state.ToString());
    BOOST_REQUIRE(WITH_LOCK(cs_main, return chainman.ActiveTip() == index));
    const auto child{std::make_shared<const CBlock>(CreateBlock({}, CScript{} << OP_TRUE, chainstate))};
    {
        LOCK(cs_main);
        LOCK(chainstate.MempoolMutex());
        BOOST_REQUIRE_MESSAGE(chainstate.DisconnectTip(state, nullptr), state.ToString());
        // Restore the fresh receiver's lack of a local validation verdict.
        index->nStatus &= ~(BLOCK_PODA_INDEXED | BLOCK_PODA_CARRIER | BLOCK_PODA_UNCHECKED);
        index->UpdatePoDAHistory(index->nHeight);
    }
    BOOST_REQUIRE(pnevmdatadb->FlushErase({key}));
    node::fReindex = true;
    chainman.ResetIbd(PQHistoryAuthState::READY);
    BOOST_REQUIRE_MESSAGE(chainman.ActiveChainstate().ActivateBestChain(state), state.ToString());
    node::fReindex = false;
    {
        LOCK(cs_main);
        BOOST_REQUIRE(chainman.ActiveTip() == index);
        BOOST_REQUIRE(index->nStatus & BLOCK_PODA_UNCHECKED);
        BOOST_CHECK(index->HasUncoveredPoDA(index));
        BOOST_CHECK(!chainman.PrepareNEVMBlockProduction());
    }
    BOOST_REQUIRE(chainman.ProcessNewBlock(child, /*force_processing=*/true, /*min_pow_checked=*/true, nullptr));
    BOOST_REQUIRE(WITH_LOCK(cs_main, return chainman.ActiveTip()->pprev == index));
    BOOST_REQUIRE(chainman.IsInitialBlockDownload());
    const auto missing = WITH_LOCK(cs_main, return ReadCandidate(false));
    const auto deliver = [&](const std::shared_ptr<const CBlock>& block, bool requested) {
        bool fresh{false};
        const bool accepted = chainman.ProcessNewBlock(block, requested, true, &fresh);
        BOOST_CHECK(!fresh);
        return accepted;
    };
    BOOST_CHECK(!deliver(missing, true));
    BOOST_CHECK(deliver(complete, false));
    BOOST_CHECK(chainman.IsInitialBlockDownload());
    BOOST_CHECK(!pnevmdatadb->BlobExists(key));
    auto wrong = std::make_shared<CBlock>(*complete);
    CMutableTransaction tx{*wrong->vtx.back()};
    tx.vout.front().vchNEVMData.front() ^= 1;
    wrong->vtx.back() = MakeTransactionRef(std::move(tx));
    BOOST_CHECK(!deliver(wrong, true));
    BOOST_CHECK(chainman.IsInitialBlockDownload());
    BOOST_CHECK(!pnevmdatadb->BlobExists(key));
    BOOST_REQUIRE(deliver(complete, true));
    LOCK(cs_main);
    BOOST_CHECK(!chainman.HasUnresolvedPoDAHistory());
    BOOST_CHECK(!chainman.IsInitialBlockDownload());
    BOOST_CHECK(chainman.PrepareNEVMBlockProduction());
    BOOST_CHECK(index->GetBlockPos() == pos);
    BOOST_CHECK_EQUAL(index->nStatus & (BLOCK_FAILED_MASK | BLOCK_PODA_UNCHECKED), 0U);
    BOOST_REQUIRE(pnevmdatadb->BlobExists(key));
    BOOST_CHECK(ReadCandidate()->vtx.back()->vout.front().vchNEVMData ==
                complete->vtx.back()->vout.front().vchNEVMData);
}

struct ChainLockPoDASetup : AuxiliaryRetrySetup {
    void CheckRepair(bool extend_sibling);
    void CheckWinnerTime(int offset);
};

void ChainLockPoDASetup::CheckRepair(bool extend_sibling)
{
    auto& chainman = static_cast<TestChainstateManager&>(*m_node.chainman);
    auto& chainstate = chainman.ActiveChainstate();
    const auto complete = WITH_LOCK(cs_main, return ReadCandidate());
    const auto key = CNEVMData(*complete->vtx.back()).vchVersionHash;
    const auto sibling = std::make_shared<const CBlock>(CreateBlock({}, CScript{} << OP_2, chainstate));
    chainman.ResetIbd(PQHistoryAuthState::READY);
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());
    const PoDAParams restore{chainman, index->nHeight};
    BlockValidationState state;
    BOOST_REQUIRE_MESSAGE(chainstate.ActivateBestChain(state), state.ToString());
    CBlockIndex* competitor{nullptr};
    {
        LOCK(cs_main);
        BOOST_REQUIRE(chainman.ActiveTip() == index);
        BOOST_REQUIRE(index->nStatus & BLOCK_PODA_CARRIER);
        BOOST_REQUIRE(!(index->nStatus & BLOCK_PODA_UNCHECKED));
        BOOST_REQUIRE(chainman.AcceptBlock(sibling, state, &competitor, true, nullptr, nullptr, true));
        BOOST_REQUIRE(competitor && competitor != index);
    }
    BOOST_REQUIRE_MESSAGE(chainstate.PreciousBlock(state, competitor), state.ToString());
    BOOST_REQUIRE(WITH_LOCK(cs_main, return chainman.ActiveTip() == competitor));
    if (extend_sibling) CreateAndProcessBlock({}, CScript{} << OP_TRUE);
    const auto* former = WITH_LOCK(cs_main, return chainman.ActiveTip());
    {
        LOCK(cs_main);
        BOOST_REQUIRE(extend_sibling ? former->pprev == competitor : former == competitor);
        BOOST_REQUIRE(extend_sibling ? former->nChainWork > index->nChainWork : former->nChainWork == index->nChainWork);
        BOOST_REQUIRE(index->IsValid(BLOCK_VALID_SCRIPTS));
        // Enter the same verified-certificate seam as the NEVM disconnect preflight tests.
        index->nStatus |= BLOCK_PQ_RECEIPT_INDEX_VALIDATED;
    }
    constexpr auto verified{ChainLockEnforcementProvenance::VERIFIED_DURABLE_CERTIFICATE};
    std::optional<ChainLockPreDisconnectFailure> failure;
    const auto enforce = [&] {
        failure.reset();
        return chainstate.EnforceBestChainLock(index, index->pprev, verified,
            [&](ChainLockPreDisconnectFailure reason) { failure = reason; });
    };
    if (extend_sibling) {
        {
            LOCK(cs_main);
            BOOST_REQUIRE(competitor->nStatus & BLOCK_HAVE_UNDO);
            chainman.m_blockman.m_have_pruned = true;
            competitor->nStatus &= ~BLOCK_HAVE_UNDO;
        }
        const bool switched = enforce();
        LOCK(cs_main);
        competitor->nStatus |= BLOCK_HAVE_UNDO;
        chainman.m_blockman.m_have_pruned = false;
        BOOST_REQUIRE(!switched);
        BOOST_CHECK(chainman.ActiveTip() == former);
        BOOST_CHECK(!chainman.GetPendingPoDARepair());
    }
    // Losing only the sidecar leaves both the checked carrier and its metadata intact.
    BOOST_REQUIRE(pnevmdatablobdb->FlushErase({key}));
    BOOST_REQUIRE(pnevmdatadb->BlobExists(key));
    BOOST_REQUIRE(!enforce());
    BOOST_REQUIRE(failure == ChainLockPreDisconnectFailure::PODA_UNAVAILABLE);
    const auto check_pending = [&] {
        LOCK(cs_main);
        BOOST_CHECK(chainman.ActiveTip() == former);
        BOOST_CHECK(chainstate.CoinsTip().GetBestBlock() == former->GetBlockHash());
        BOOST_CHECK(!(former->nStatus & BLOCK_CONFLICT_CHAINLOCK));
        BOOST_CHECK(!(competitor->nStatus & BLOCK_CONFLICT_CHAINLOCK));
        BOOST_CHECK(!(index->nStatus & BLOCK_FAILED_MASK));
        BOOST_CHECK(chainman.GetPendingPoDARepair() == index);
        BOOST_CHECK(!pnevmdatablobdb->Exists(key));
    };
    check_pending();
    const auto missing = WITH_LOCK(cs_main, return ReadCandidate(false));
    BOOST_CHECK(!chainman.ProcessNewBlock(missing, true, true, nullptr));
    auto wrong = std::make_shared<CBlock>(*complete);
    CMutableTransaction tx{*wrong->vtx.back()};
    tx.vout.front().vchNEVMData.front() ^= 1;
    wrong->vtx.back() = MakeTransactionRef(std::move(tx));
    BOOST_CHECK(!chainman.ProcessNewBlock(wrong, true, true, nullptr));
    BOOST_CHECK(chainman.ProcessNewBlock(complete, false, true, nullptr));
    check_pending();
    BOOST_REQUIRE(!enforce());
    BOOST_REQUIRE(failure == ChainLockPreDisconnectFailure::PODA_UNAVAILABLE);
    check_pending();
    if (extend_sibling) {
        // A present but damaged local row must not defeat a validated repair.
        BOOST_REQUIRE(pnevmdatablobdb->Write(key, wrong->vtx.back()->vout.front().vchNEVMData));
        BOOST_REQUIRE(!enforce());
        BOOST_REQUIRE(failure == ChainLockPreDisconnectFailure::PODA_UNAVAILABLE);
    }
    BOOST_REQUIRE(chainman.ProcessNewBlock(complete, true, true, nullptr));
    BOOST_REQUIRE(pnevmdatablobdb->Exists(key));
    BOOST_CHECK(WITH_LOCK(cs_main, return chainman.ActiveTip() == former));
    BOOST_REQUIRE(enforce());
    BOOST_CHECK(!failure);
    LOCK(cs_main);
    BOOST_CHECK(chainman.ActiveTip() == index);
    BOOST_CHECK(chainstate.CoinsTip().GetBestBlock() == index->GetBlockHash());
    BOOST_CHECK(former->nStatus & BLOCK_CONFLICT_CHAINLOCK);
    BOOST_CHECK(!(index->nStatus & (BLOCK_FAILED_MASK | BLOCK_PODA_UNCHECKED)));
    BOOST_CHECK(!chainman.GetPendingPoDARepair());
}

BOOST_FIXTURE_TEST_CASE(chainlock_waits_for_inactive_carrier_before_disconnect, ChainLockPoDASetup)
{
    CheckRepair(/*extend_sibling=*/false);
}

BOOST_FIXTURE_TEST_CASE(chainlock_repairs_lower_work_winner_before_disconnect, ChainLockPoDASetup)
{
    CheckRepair(/*extend_sibling=*/true);
}

void ChainLockPoDASetup::CheckWinnerTime(int offset)
{
    auto& chainman = static_cast<TestChainstateManager&>(*m_node.chainman);
    auto& chainstate = chainman.ActiveChainstate();
    const auto complete = WITH_LOCK(cs_main, return ReadCandidate());
    const auto key = CNEVMData(*complete->vtx.back()).vchVersionHash;
    chainman.ResetIbd(PQHistoryAuthState::READY);
    BOOST_REQUIRE(!chainman.IsInitialBlockDownload());
    const PoDAParams restore{chainman, index->nHeight};
    restore.params.nSuperblockStartBlock = index->nHeight + 10;
    BlockValidationState state;
    BOOST_REQUIRE_MESSAGE(chainstate.ActivateBestChain(state), state.ToString());
    const auto boundary = index->GetMedianTimePast() + 7'200;
    // Six newer timestamps set the median of eleven to the first of the six.
    for (int i = 0; i < 6; ++i) {
        SetMockTime(boundary + offset + i);
        CreateAndProcessBlock({}, CScript{} << OP_TRUE);
    }
    auto* winner = WITH_LOCK(cs_main, return chainman.ActiveTip());
    BOOST_REQUIRE_EQUAL(winner->GetMedianTimePast(), boundary + offset);
    BOOST_REQUIRE_EQUAL(winner->nHeight, index->nHeight + 6);

    if (offset == 0) {
        SetMockTime(boundary + 6);
        CreateAndProcessBlock({}, CScript{} << OP_TRUE);
    }
    auto* later = WITH_LOCK(cs_main, return chainman.ActiveTip());
    BOOST_REQUIRE_EQUAL(later->GetMedianTimePast(), boundary + 1);

    // Temporarily set the winner aside to build a longer fork with a later clock.
    BOOST_REQUIRE_MESSAGE(chainstate.InvalidateBlock(state, index), state.ToString());
    BOOST_REQUIRE(WITH_LOCK(cs_main, return chainman.ActiveTip() == index->pprev));
    for (int i = 0; i < 9; ++i) {
        SetMockTime(boundary + 100 + i);
        CreateAndProcessBlock({}, CScript{} << OP_2);
    }
    auto* former = WITH_LOCK(cs_main, return chainman.ActiveTip());
    {
        LOCK(cs_main);
        chainstate.ResetBlockFailureFlags(index);
        BOOST_REQUIRE(winner->IsValid(BLOCK_VALID_SCRIPTS));
        BOOST_REQUIRE(winner->m_last_poda_carrier == index);
        BOOST_REQUIRE(!(index->nStatus & BLOCK_PODA_UNCHECKED));
        BOOST_REQUIRE(former->nChainWork > winner->nChainWork);
        BOOST_REQUIRE(former->GetMedianTimePast() > boundary);
        BOOST_REQUIRE(chainman.m_best_header == former);
        winner->nStatus |= BLOCK_PQ_RECEIPT_INDEX_VALIDATED;
        later->nStatus |= BLOCK_PQ_RECEIPT_INDEX_VALIDATED;
    }
    BOOST_REQUIRE(pnevmdatablobdb->FlushErase({key}));
    std::optional<ChainLockPreDisconnectFailure> failure;
    const auto enforce = [&](const CBlockIndex* target) {
        failure.reset();
        return chainstate.EnforceBestChainLock(target, index->pprev,
            ChainLockEnforcementProvenance::VERIFIED_DURABLE_CERTIFICATE,
            [&](ChainLockPreDisconnectFailure reason) { failure = reason; });
    };
    if (offset == 0) {
        BOOST_REQUIRE(!enforce(winner));
        LOCK(cs_main);
        BOOST_CHECK(failure == ChainLockPreDisconnectFailure::PODA_UNAVAILABLE);
        BOOST_CHECK(chainman.GetPendingPoDARepair() == index);
        BOOST_CHECK(chainman.ActiveTip() == former);
        BOOST_CHECK(!(former->nStatus & BLOCK_CONFLICT_CHAINLOCK));
    }
    // A later verified winner can resolve the gap without a peer response.
    BOOST_REQUIRE(enforce(later));
    LOCK(cs_main);
    BOOST_CHECK(!failure);
    BOOST_CHECK(!chainman.GetPendingPoDARepair());
    BOOST_CHECK(chainman.ActiveTip() == later);
    BOOST_CHECK(chainman.m_best_header == later);
    BOOST_CHECK(!chainman.HasUnresolvedPoDAHistory());
    BOOST_CHECK(former->nStatus & BLOCK_CONFLICT_CHAINLOCK);
    BOOST_CHECK(!pnevmdatablobdb->Exists(key));
    BOOST_CHECK(chainstate.CoinsTip().GetBestBlock() == chainman.ActiveTip()->GetBlockHash());
}

BOOST_FIXTURE_TEST_CASE(chainlock_requires_carrier_at_winner_mtp_boundary, ChainLockPoDASetup)
{
    CheckWinnerTime(/*offset=*/0);
}

BOOST_FIXTURE_TEST_CASE(chainlock_can_reconnect_carrier_one_second_past_winner_mtp_boundary, ChainLockPoDASetup)
{
    CheckWinnerTime(/*offset=*/1);
}

BOOST_FIXTURE_TEST_CASE(disk_auxiliary_retry_reconnects_with_fresh_state, AuxiliaryRetrySetup)
{
    CheckRetry(/*require_data=*/false);
}

BOOST_FIXTURE_TEST_CASE(disk_auxiliary_retry_preserves_required_data_checks, AuxiliaryRetrySetup)
{
    CheckRetry(/*require_data=*/true);
}

BOOST_FIXTURE_TEST_CASE(disk_auxiliary_retry_is_limited_to_eligible_failures, AuxiliaryRetrySetup)
{
    LOCK(cs_main);
    struct Case {
        bool loaded_from_disk;
        bool with_auxiliary;
        bool success;
        BlockValidationResult failure;
    };
    for (const auto& test : {
             Case{true, true, true, BlockValidationResult::BLOCK_RESULT_UNSET},
             Case{false, true, false, BlockValidationResult::BLOCK_AUX_DATA_INVALID},
             Case{true, false, false, BlockValidationResult::BLOCK_AUX_DATA_INVALID},
             Case{true, true, false, BlockValidationResult::BLOCK_CONSENSUS},
             Case{true, true, false, BlockValidationResult::BLOCK_MUTATED}}) {
        auto block = ReadCandidate(test.with_auxiliary);
        const auto original = block;
        CCoinsViewCache parent{&m_node.chainman->ActiveChainstate().CoinsTip()};
        node::BlockConnectionState connection{parent};
        BlockValidationState state;
        unsigned int attempts{0};
        const uint256 marker{uint256S("01")};
        const auto result = node::ConnectBlockWithAuxiliaryRetry(
            m_node.chainman->m_blockman, *index, test.loaded_from_disk, block, state, parent, connection,
            [&] {
                ++attempts;
                connection.mint_txs.insert(marker);
                return test.success || state.Invalid(test.failure, "injected-result");
            });
        BOOST_CHECK_EQUAL(attempts, 1U);
        BOOST_CHECK(block == original);
        BOOST_CHECK_EQUAL(connection.mint_txs.count(marker), 1U);
        BOOST_CHECK(result == (test.success ? node::BlockConnectionResult::SUCCESS : node::BlockConnectionResult::FAILED));
        BOOST_CHECK_EQUAL(state.GetResult(), test.failure);
    }
}

BOOST_FIXTURE_TEST_CASE(disk_auxiliary_retry_preserves_reread_errors, AuxiliaryRetrySetup)
{
    LOCK(cs_main);
    auto block = ReadCandidate();
    const auto original = block;
    CCoinsViewCache parent{&m_node.chainman->ActiveChainstate().CoinsTip()};
    node::BlockConnectionState connection{parent};
    BlockValidationState state;
    unsigned int attempts{0};
    const uint256 marker{uint256S("01")};
    CBlockIndex mismatched_index;
    mismatched_index.nStatus = BLOCK_HAVE_DATA;
    mismatched_index.nFile = index->nFile;
    mismatched_index.nDataPos = index->nDataPos;
    // Exercise the real indexed-read failure without changing stored block bytes.
    mismatched_index.phashBlock = &marker;
    const auto result = node::ConnectBlockWithAuxiliaryRetry(
        m_node.chainman->m_blockman, mismatched_index, /*loaded_from_disk=*/true, block, state, parent, connection,
        [&] {
            ++attempts;
            connection.mint_txs.insert(marker);
            connection.view->SetBestBlock(marker);
            return state.Invalid(BlockValidationResult::BLOCK_AUX_DATA_INVALID, "injected-result");
        });
    BOOST_CHECK(result == node::BlockConnectionResult::DISK_READ_FAILED);
    BOOST_CHECK_EQUAL(attempts, 1U);
    BOOST_CHECK(block == original);
    BOOST_CHECK(state.IsInvalid());
    BOOST_CHECK_EQUAL(state.GetResult(), BlockValidationResult::BLOCK_AUX_DATA_INVALID);
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "injected-result");
    BOOST_CHECK_EQUAL(connection.mint_txs.count(marker), 1U);
    BOOST_CHECK(connection.view->GetBestBlock() == marker);
    BOOST_CHECK(parent.GetBestBlock() == index->pprev->GetBlockHash());
}

// SYSCOIN BEGIN: PoDA storage follows accepted transactions through RBF.
struct PoDAMempoolSetup : TestChain100Setup {
    CTransactionRef Spend(uint8_t tag, CAmount fee)
    {
        const auto& funding = *m_coinbase_txns.front();
        FillableSigningProvider provider;
        provider.AddKey(coinbaseKey);
        auto tx = MakeAuxiliaryTransaction(NEVM_DATA_LEGACY_VERSION_BYTE, {tag});
        tx.vin.emplace_back(COutPoint{funding.GetHash(), 0}, CScript{}, MAX_BIP125_RBF_SEQUENCE);
        tx.vout.emplace_back(funding.vout.front().nValue - fee, funding.vout.front().scriptPubKey);
        SignatureData signature;
        BOOST_REQUIRE(SignSignature(provider, funding, tx, 0, SIGHASH_ALL, signature));
        return MakeTransactionRef(std::move(tx));
    }
};

BOOST_FIXTURE_TEST_CASE(poda_mempool_replacement, PoDAMempoolSetup)
{
    LOCK(cs_main);
    const auto submit = [&](const CTransactionRef& tx) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        const auto result = m_node.chainman->ProcessTransaction(tx, /*test_accept=*/false);
        BOOST_REQUIRE_MESSAGE(result.m_result_type == MempoolAcceptResult::ResultType::VALID,
                              result.m_state.ToString());
        BOOST_REQUIRE(m_node.mempool->exists(GenTxid::Txid(tx->GetHash())));
        BOOST_CHECK_EQUAL(m_node.mempool->size(), 1U);
        const auto key = CNEVMData{*tx}.vchVersionHash;
        MapPoDAPayloadMeta metadata;
        BOOST_REQUIRE(pnevmdatadb->GetBlobMetaData(key, metadata));
        BOOST_CHECK(metadata.txid == tx->GetHash());
        std::vector<uint8_t> payload;
        BOOST_REQUIRE(pnevmdatablobdb->Read(key, payload));
        BOOST_CHECK(payload == tx->vout.front().vchNEVMData);
        return key;
    };
    const auto first = submit(Spend(1, 10000));
    const auto rejected = m_node.chainman->ProcessTransaction(Spend(2, 9000), /*test_accept=*/false);
    BOOST_REQUIRE(rejected.m_result_type == MempoolAcceptResult::ResultType::INVALID);
    BOOST_CHECK(pnevmdatadb->BlobExists(first));
    BOOST_CHECK(pnevmdatablobdb->Exists(first));
    BOOST_REQUIRE(pnevmdatadb->FlushCacheToDisk(0));
    const auto second = submit(Spend(2, 20000));
    BOOST_CHECK(!pnevmdatadb->BlobExists(first));
    BOOST_CHECK(!pnevmdatablobdb->Exists(first));
    BOOST_CHECK(submit(Spend(2, 30000)) == second);
    const auto third = submit(Spend(3, 40000));
    BOOST_CHECK(!pnevmdatadb->BlobExists(second));
    BOOST_CHECK(!pnevmdatablobdb->Exists(second));
    BOOST_REQUIRE(pnevmdatadb->FlushCacheToDisk(0));
    BOOST_CHECK(!pnevmdatadb->Exists(first));
    BOOST_CHECK(!pnevmdatadb->Exists(second));
    BOOST_CHECK(pnevmdatadb->Exists(third));

    auto& pool = *m_node.mempool;
    const auto conflicting = Spend(4, 50000);
    {
        LOCK(pool.cs);
        pool.removeConflicts(*conflicting);
    }
    BOOST_CHECK(!pnevmdatadb->BlobExists(third));
    BOOST_CHECK(!pnevmdatablobdb->Exists(third));
    const auto expired = submit(Spend(5, 60000));
    WITH_LOCK(pool.cs, pool.Expire(std::chrono::seconds::max()));
    BOOST_CHECK(!pnevmdatadb->BlobExists(expired));
    BOOST_CHECK(!pnevmdatablobdb->Exists(expired));
    const auto trimmed = submit(Spend(6, 70000));
    WITH_LOCK(pool.cs, pool.TrimToSize(0));
    BOOST_CHECK(!pnevmdatadb->BlobExists(trimmed));
    BOOST_CHECK(!pnevmdatablobdb->Exists(trimmed));
}

BOOST_FIXTURE_TEST_CASE(poda_mempool_package_storage_failure, PoDAMempoolSetup)
{
    struct Probe final : CNEVMDataDB {
        using CNEVMDataDB::CNEVMDataDB;
        bool fail{true};
        bool BlobExistsOnDisk(const std::vector<uint8_t>& key) const override
        {
            if (fail) throw dbwrapper_error("injected PoDA read failure");
            return CNEVMDataDB::BlobExistsOnDisk(key);
        }
    };
    auto probe = std::make_unique<Probe>(DBParams{
        .path = m_path_root / "package_metadata", .cache_bytes = 1 << 20, .memory_only = true});
    auto& db = *probe;
    pnevmdatadb = std::move(probe);
    // The parent needs the child's fee to reach package finalization.
    MockMempoolMinFee(CFeeRate{10000});
    const auto parent = Spend(1, 500);
    const auto& output = parent->vout[1];
    const auto child = MakeTransactionRef(CreateValidMempoolTransaction(
        parent, 1, 101, coinbaseKey, output.scriptPubKey, output.nValue - 10000, /*submit=*/false));
    LOCK(cs_main);
    auto& pool = *m_node.mempool;
    auto& chain = m_node.chainman->ActiveChainstate();
    const auto failed = ProcessNewPackage(chain, pool, {parent, child}, /*test_accept=*/false);
    BOOST_REQUIRE_EQUAL(failed.m_state.GetResult(), PackageValidationResult::PCKG_MEMPOOL_ERROR);
    BOOST_CHECK_EQUAL(failed.m_state.GetRejectReason(), "poda-storage-unavailable");
    BOOST_CHECK(failed.m_tx_results.at(parent->GetWitnessHash()).m_state.IsError());
    BOOST_CHECK(failed.m_tx_results.at(child->GetWitnessHash()).m_state.IsInvalid());
    BOOST_CHECK_EQUAL(pool.size(), 0U);
    db.fail = false;
    const auto success = ProcessNewPackage(chain, pool, {parent, child}, /*test_accept=*/false);
    BOOST_CHECK_MESSAGE(success.m_state.IsValid(), success.m_state.ToString());
    BOOST_CHECK_EQUAL(pool.size(), 2U);
}
// SYSCOIN END: PoDA storage follows accepted transactions through RBF.

BOOST_AUTO_TEST_CASE(admission_checks_auxiliary_data_before_orphan_eligibility)
{
    CMutableTransaction original = MakeAuxiliaryTransaction(NEVM_DATA_LEGACY_VERSION_BYTE, {'o', 'k'});
    original.vin.emplace_back(COutPoint{uint256S("01"), 0});
    CMutableTransaction varied{original};
    varied.vout.front().vchNEVMData.resize(MAX_NEVM_DATA_BLOB + 1);
    LOCK(cs_main);
    const auto auxiliary = m_node.chainman->ProcessTransaction(MakeTransactionRef(varied), /*test_accept=*/true);
    BOOST_CHECK(auxiliary.m_result_type == MempoolAcceptResult::ResultType::INVALID);
    BOOST_CHECK_EQUAL(auxiliary.m_state.GetResult(), TxValidationResult::TX_AUX_DATA_INVALID);
    BOOST_CHECK(!IsTxRejectionCacheable(auxiliary.m_state.GetResult(), CTransaction{varied}));

    // Valid auxiliary data must still reach the ordinary missing-input checks.
    const auto missing = m_node.chainman->ProcessTransaction(MakeTransactionRef(original), /*test_accept=*/true);
    BOOST_CHECK(missing.m_result_type == MempoolAcceptResult::ResultType::INVALID);
    BOOST_CHECK_EQUAL(missing.m_state.GetResult(), TxValidationResult::TX_MISSING_INPUTS);
    BOOST_CHECK(!IsTxRejectionCacheable(missing.m_state.GetResult(), CTransaction{original}));
}

BOOST_AUTO_TEST_SUITE_END()
