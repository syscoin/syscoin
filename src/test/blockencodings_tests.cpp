// Copyright (c) 2011-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blockencodings.h>
#include <chainparams.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <hash.h> // SYSCOIN: Build witness-commitment test vectors.
#include <node/tx_decode.h> // SYSCOIN: Network read limits.
#include <pow.h>
#include <streams.h>
#include <test/util/random.h>
#include <test/util/txmempool.h>
#include <validation.h> // SYSCOIN: Exercise shared witness validation.

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <optional>

std::vector<std::pair<uint256, CTransactionRef>> extra_txn;

BOOST_FIXTURE_TEST_SUITE(blockencodings_tests, RegTestingSetup)
static void SetBlockVersion(CPureBlockHeader& header, int32_t baseVersion) {
  const int32_t nChainId = Params().GetConsensus().nAuxpowChainId;
  header.SetBaseVersion(baseVersion, nChainId);
}
static CBlock BuildBlockTestCase() {
    CBlock block;
    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vin[0].scriptSig.resize(10);
    tx.vout.resize(1);
    tx.vout[0].nValue = 42;

    block.vtx.resize(3);
    block.vtx[0] = MakeTransactionRef(tx);
    SetBlockVersion(block, 42);
    block.hashPrevBlock = InsecureRand256();
    block.nBits = 0x207fffff;

    tx.vin[0].prevout.hash = InsecureRand256();
    tx.vin[0].prevout.n = 0;
    block.vtx[1] = MakeTransactionRef(tx);

    tx.vin.resize(10);
    for (size_t i = 0; i < tx.vin.size(); i++) {
        tx.vin[i].prevout.hash = InsecureRand256();
        tx.vin[i].prevout.n = 0;
    }
    block.vtx[2] = MakeTransactionRef(tx);

    bool mutated;
    block.hashMerkleRoot = BlockMerkleRoot(block, &mutated);
    assert(!mutated);
    while (!CheckProofOfWork(block.GetHash(), block.nBits, Params().GetConsensus())) ++block.nNonce;
    return block;
}

// Number of shared use_counts we expect for a tx we haven't touched
// (block + mempool + our copy from the GetSharedTx call)
constexpr long SHARED_TX_OFFSET{3};

BOOST_AUTO_TEST_CASE(SimpleRoundTripTest)
{
    CTxMemPool& pool = *Assert(m_node.mempool);
    TestMemPoolEntryHelper entry;
    CBlock block(BuildBlockTestCase());

    LOCK2(cs_main, pool.cs);
    pool.addUnchecked(entry.FromTx(block.vtx[2]));
    BOOST_CHECK_EQUAL(pool.mapTx.find(block.vtx[2]->GetHash())->GetSharedTx().use_count(), SHARED_TX_OFFSET + 0);

    // Do a simple ShortTxIDs RT
    {
        CBlockHeaderAndShortTxIDs shortIDs{block};

        CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
        stream << shortIDs;

        CBlockHeaderAndShortTxIDs shortIDs2;
        stream >> shortIDs2;

        PartiallyDownloadedBlock partialBlock(&pool);
        BOOST_CHECK(partialBlock.InitData(shortIDs2, extra_txn) == READ_STATUS_OK);
        BOOST_CHECK( partialBlock.IsTxAvailable(0));
        BOOST_CHECK(!partialBlock.IsTxAvailable(1));
        BOOST_CHECK( partialBlock.IsTxAvailable(2));

        BOOST_CHECK_EQUAL(pool.mapTx.find(block.vtx[2]->GetHash())->GetSharedTx().use_count(), SHARED_TX_OFFSET + 1);

        size_t poolSize = pool.size();
        pool.removeRecursive(*block.vtx[2], MemPoolRemovalReason::REPLACED);
        BOOST_CHECK_EQUAL(pool.size(), poolSize - 1);

        CBlock block2;
        {
            PartiallyDownloadedBlock tmp = partialBlock;
            BOOST_CHECK(partialBlock.FillBlock(block2, {}, /*SYSCOIN: segwit_active=*/true) == READ_STATUS_INVALID); // No transactions
            partialBlock = tmp;
        }

        // Wrong transaction
        {
            PartiallyDownloadedBlock tmp = partialBlock;
            partialBlock.FillBlock(block2, {block.vtx[2]}, /*SYSCOIN: segwit_active=*/true); // Current implementation doesn't check txn here, but don't require that
            partialBlock = tmp;
        }
        bool mutated;
        BOOST_CHECK(block.hashMerkleRoot != BlockMerkleRoot(block2, &mutated));

        CBlock block3;
        BOOST_CHECK(partialBlock.FillBlock(block3, {block.vtx[1]}, /*SYSCOIN: segwit_active=*/true) == READ_STATUS_OK);
        BOOST_CHECK_EQUAL(block.GetHash().ToString(), block3.GetHash().ToString());
        BOOST_CHECK_EQUAL(block.hashMerkleRoot.ToString(), BlockMerkleRoot(block3, &mutated).ToString());
        BOOST_CHECK(!mutated);
    }
}

BOOST_AUTO_TEST_CASE(FillBlockValidationResultTest)
{
    CTxMemPool pool{MemPoolOptionsForTest(m_node)};
    const CBlock block{BuildBlockTestCase()};

    const auto check_status = [&](std::optional<BlockValidationResult> result, ReadStatus expected_status) {
        CBlockHeaderAndShortTxIDs short_ids{block};
        PartiallyDownloadedBlock partial_block{&pool};
        BOOST_REQUIRE(partial_block.InitData(short_ids, {}) == READ_STATUS_OK);

        bool check_block_called{false};
        partial_block.m_check_block_mock = [result, &check_block_called](const CBlock&, BlockValidationState& state, const Consensus::Params&, bool check_pow, bool check_merkle_root) {
            check_block_called = true;
            BOOST_CHECK(check_pow);
            BOOST_CHECK(check_merkle_root);
            return result ? state.Invalid(*result) : true;
        };

        CBlock reconstructed_block;
        BOOST_CHECK(partial_block.FillBlock(reconstructed_block, {block.vtx[1], block.vtx[2]}, /*SYSCOIN: segwit_active=*/true) == expected_status);
        BOOST_CHECK(check_block_called);
        BOOST_CHECK_EQUAL(reconstructed_block.GetHash().ToString(), block.GetHash().ToString());
        BOOST_CHECK(reconstructed_block.vtx == block.vtx);
    };

    check_status(BlockValidationResult::BLOCK_MUTATED, READ_STATUS_FAILED);
    check_status(BlockValidationResult::BLOCK_AUX_DATA_INVALID, READ_STATUS_FAILED);
    check_status(BlockValidationResult::BLOCK_CONSENSUS, READ_STATUS_CHECKBLOCK_FAILED);
    check_status(std::nullopt, READ_STATUS_OK);
}

// SYSCOIN BEGIN: Cover witness validation for missing and prefilled compact-block transactions.
BOOST_AUTO_TEST_CASE(WitnessReconstructionTest)
{
    class MutableShortTxIDs final : public CBlockHeaderAndShortTxIDs {
    public:
        using CBlockHeaderAndShortTxIDs::CBlockHeaderAndShortTxIDs;
        void PrefillAll(const CBlock& block)
        {
            shorttxids.clear();
            prefilledtxn = {{0, block.vtx[0]}, {0, block.vtx[1]}, {0, block.vtx[2]}};
        }
    };
    CTxMemPool pool{MemPoolOptionsForTest(m_node)};
    CBlock block{BuildBlockTestCase()};
    CMutableTransaction tx{*block.vtx[1]};
    tx.vin[0].scriptWitness.stack = {{1, 2, 3}};
    block.vtx[1] = MakeTransactionRef(tx);

    CMutableTransaction coinbase{*block.vtx[0]};
    coinbase.vin[0].scriptWitness.stack = {std::vector<unsigned char>(32, 0)};
    uint256 witness_root = BlockWitnessMerkleRoot(block, nullptr);
    CHash256().Write(witness_root).Write(coinbase.vin[0].scriptWitness.stack[0]).Finalize(witness_root);
    std::vector<unsigned char> commitment{0xaa, 0x21, 0xa9, 0xed};
    commitment.insert(commitment.end(), witness_root.begin(), witness_root.end());
    coinbase.vout.emplace_back(0, CScript() << OP_RETURN << commitment);
    block.vtx[0] = MakeTransactionRef(coinbase);
    block.hashMerkleRoot = BlockMerkleRoot(block);
    while (!CheckProofOfWork(block.GetHash(), block.nBits, Params().GetConsensus())) ++block.nNonce;

    const auto check_reconstruction = [&](const CBlock& candidate, bool segwit_active, ReadStatus expected, const std::string& reject_reason) {
        BlockValidationState state;
        BOOST_CHECK_EQUAL(CheckWitnessMalleation(candidate, state, segwit_active), reject_reason.empty());
        if (!reject_reason.empty()) {
            BOOST_CHECK(state.GetResult() == BlockValidationResult::BLOCK_MUTATED);
            BOOST_CHECK_EQUAL(state.GetRejectReason(), reject_reason);
        }
        for (bool prefilled : {false, true}) {
            MutableShortTxIDs short_ids{candidate};
            std::vector<CTransactionRef> missing{candidate.vtx[1], candidate.vtx[2]};
            if (prefilled) {
                short_ids.PrefillAll(candidate);
                missing.clear();
            }
            PartiallyDownloadedBlock partial_block{&pool};
            BOOST_REQUIRE(partial_block.InitData(short_ids, {}) == READ_STATUS_OK);
            CBlock reconstructed;
            BOOST_CHECK(partial_block.FillBlock(reconstructed, missing, segwit_active) == expected);
            BOOST_CHECK_EQUAL(reconstructed.GetHash().ToString(), candidate.GetHash().ToString());
        }
    };

    check_reconstruction(block, true, READ_STATUS_OK, "");

    CBlock altered{block};
    coinbase.vin[0].scriptWitness.stack.clear();
    altered.vtx[0] = MakeTransactionRef(coinbase);
    check_reconstruction(altered, true, READ_STATUS_FAILED, "bad-witness-nonce-size");

    coinbase.vin[0].scriptWitness.stack = {std::vector<unsigned char>(32, 1)};
    altered.vtx[0] = MakeTransactionRef(coinbase);
    check_reconstruction(altered, true, READ_STATUS_FAILED, "bad-witness-merkle-match");

    altered = block;
    tx.vin[0].scriptWitness.stack = {{4, 5, 6}};
    altered.vtx[1] = MakeTransactionRef(tx);
    check_reconstruction(altered, true, READ_STATUS_FAILED, "bad-witness-merkle-match");
    check_reconstruction(block, false, READ_STATUS_FAILED, "unexpected-witness");

    const CBlock legacy{BuildBlockTestCase()};
    check_reconstruction(legacy, false, READ_STATUS_OK, "");
    check_reconstruction(legacy, true, READ_STATUS_OK, "");

    altered = legacy;
    tx = CMutableTransaction{*legacy.vtx[1]};
    tx.vin[0].scriptWitness.stack = {{1}};
    altered.vtx[1] = MakeTransactionRef(tx);
    check_reconstruction(altered, true, READ_STATUS_FAILED, "unexpected-witness");
}

// SYSCOIN END: Cover witness validation for missing and prefilled compact-block transactions.
class TestHeaderAndShortIDs {
    // Utility to encode custom CBlockHeaderAndShortTxIDs
public:
    CBlockHeader header;
    uint64_t nonce;
    std::vector<uint64_t> shorttxids;
    std::vector<PrefilledTransaction> prefilledtxn;
    // SYSCOIN
    std::vector<unsigned char> vchNEVMBlockData;
    explicit TestHeaderAndShortIDs(const CBlockHeaderAndShortTxIDs& orig) {
        CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
        stream << orig;
        stream >> *this;
    }
    explicit TestHeaderAndShortIDs(const CBlock& block) :
        TestHeaderAndShortIDs(CBlockHeaderAndShortTxIDs{block}) {}

    uint64_t GetShortID(const uint256& txhash) const {
        CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
        stream << *this;
        CBlockHeaderAndShortTxIDs base;
        stream >> base;
        return base.GetShortID(txhash);
    }
    // SYSCOIN
    SERIALIZE_METHODS(TestHeaderAndShortIDs, obj) { READWRITE(obj.header, obj.nonce, Using<VectorFormatter<CustomUintFormatter<CBlockHeaderAndShortTxIDs::SHORTTXIDS_LENGTH>>>(obj.shorttxids), obj.prefilledtxn, obj.vchNEVMBlockData); }
};

BOOST_AUTO_TEST_CASE(NonCoinbasePreforwardRTTest)
{
    CTxMemPool& pool = *Assert(m_node.mempool);
    TestMemPoolEntryHelper entry;
    CBlock block(BuildBlockTestCase());

    LOCK2(cs_main, pool.cs);
    pool.addUnchecked(entry.FromTx(block.vtx[2]));
    BOOST_CHECK_EQUAL(pool.mapTx.find(block.vtx[2]->GetHash())->GetSharedTx().use_count(), SHARED_TX_OFFSET + 0);

    uint256 txhash;

    // Test with pre-forwarding tx 1, but not coinbase
    {
        TestHeaderAndShortIDs shortIDs(block);
        shortIDs.prefilledtxn.resize(1);
        shortIDs.prefilledtxn[0] = {1, block.vtx[1]};
        shortIDs.shorttxids.resize(2);
        shortIDs.shorttxids[0] = shortIDs.GetShortID(block.vtx[0]->GetHash());
        shortIDs.shorttxids[1] = shortIDs.GetShortID(block.vtx[2]->GetHash());

        CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
        stream << shortIDs;

        CBlockHeaderAndShortTxIDs shortIDs2;
        stream >> shortIDs2;

        PartiallyDownloadedBlock partialBlock(&pool);
        BOOST_CHECK(partialBlock.InitData(shortIDs2, extra_txn) == READ_STATUS_OK);
        BOOST_CHECK(!partialBlock.IsTxAvailable(0));
        BOOST_CHECK( partialBlock.IsTxAvailable(1));
        BOOST_CHECK( partialBlock.IsTxAvailable(2));

        BOOST_CHECK_EQUAL(pool.mapTx.find(block.vtx[2]->GetHash())->GetSharedTx().use_count(), SHARED_TX_OFFSET + 1); // +1 because of partialBlock

        CBlock block2;
        {
            PartiallyDownloadedBlock tmp = partialBlock;
            BOOST_CHECK(partialBlock.FillBlock(block2, {}, /*SYSCOIN: segwit_active=*/true) == READ_STATUS_INVALID); // No transactions
            partialBlock = tmp;
        }

        // Wrong transaction
        {
            PartiallyDownloadedBlock tmp = partialBlock;
            partialBlock.FillBlock(block2, {block.vtx[1]}, /*SYSCOIN: segwit_active=*/true); // Current implementation doesn't check txn here, but don't require that
            partialBlock = tmp;
        }
        BOOST_CHECK_EQUAL(pool.mapTx.find(block.vtx[2]->GetHash())->GetSharedTx().use_count(), SHARED_TX_OFFSET + 2); // +2 because of partialBlock and block2
        bool mutated;
        BOOST_CHECK(block.hashMerkleRoot != BlockMerkleRoot(block2, &mutated));

        CBlock block3;
        PartiallyDownloadedBlock partialBlockCopy = partialBlock;
        BOOST_CHECK(partialBlock.FillBlock(block3, {block.vtx[0]}, /*SYSCOIN: segwit_active=*/true) == READ_STATUS_OK);
        BOOST_CHECK_EQUAL(block.GetHash().ToString(), block3.GetHash().ToString());
        BOOST_CHECK_EQUAL(block.hashMerkleRoot.ToString(), BlockMerkleRoot(block3, &mutated).ToString());
        BOOST_CHECK(!mutated);

        BOOST_CHECK_EQUAL(pool.mapTx.find(block.vtx[2]->GetHash())->GetSharedTx().use_count(), SHARED_TX_OFFSET + 3); // +2 because of partialBlock and block2 and block3

        txhash = block.vtx[2]->GetHash();
        block.vtx.clear();
        block2.vtx.clear();
        block3.vtx.clear();
        BOOST_CHECK_EQUAL(pool.mapTx.find(txhash)->GetSharedTx().use_count(), SHARED_TX_OFFSET + 1 - 1); // + 1 because of partialBlock; -1 because of block.
    }
    BOOST_CHECK_EQUAL(pool.mapTx.find(txhash)->GetSharedTx().use_count(), SHARED_TX_OFFSET - 1); // -1 because of block
}

BOOST_AUTO_TEST_CASE(SufficientPreforwardRTTest)
{
    CTxMemPool& pool = *Assert(m_node.mempool);
    TestMemPoolEntryHelper entry;
    CBlock block(BuildBlockTestCase());

    LOCK2(cs_main, pool.cs);
    pool.addUnchecked(entry.FromTx(block.vtx[1]));
    BOOST_CHECK_EQUAL(pool.mapTx.find(block.vtx[1]->GetHash())->GetSharedTx().use_count(), SHARED_TX_OFFSET + 0);

    uint256 txhash;

    // Test with pre-forwarding coinbase + tx 2 with tx 1 in mempool
    {
        TestHeaderAndShortIDs shortIDs(block);
        shortIDs.prefilledtxn.resize(2);
        shortIDs.prefilledtxn[0] = {0, block.vtx[0]};
        shortIDs.prefilledtxn[1] = {1, block.vtx[2]}; // id == 1 as it is 1 after index 1
        shortIDs.shorttxids.resize(1);
        shortIDs.shorttxids[0] = shortIDs.GetShortID(block.vtx[1]->GetHash());

        CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
        stream << shortIDs;

        CBlockHeaderAndShortTxIDs shortIDs2;
        stream >> shortIDs2;

        PartiallyDownloadedBlock partialBlock(&pool);
        BOOST_CHECK(partialBlock.InitData(shortIDs2, extra_txn) == READ_STATUS_OK);
        BOOST_CHECK( partialBlock.IsTxAvailable(0));
        BOOST_CHECK( partialBlock.IsTxAvailable(1));
        BOOST_CHECK( partialBlock.IsTxAvailable(2));

        BOOST_CHECK_EQUAL(pool.mapTx.find(block.vtx[1]->GetHash())->GetSharedTx().use_count(), SHARED_TX_OFFSET + 1);

        CBlock block2;
        PartiallyDownloadedBlock partialBlockCopy = partialBlock;
        BOOST_CHECK(partialBlock.FillBlock(block2, {}, /*SYSCOIN: segwit_active=*/true) == READ_STATUS_OK);
        BOOST_CHECK_EQUAL(block.GetHash().ToString(), block2.GetHash().ToString());
        bool mutated;
        BOOST_CHECK_EQUAL(block.hashMerkleRoot.ToString(), BlockMerkleRoot(block2, &mutated).ToString());
        BOOST_CHECK(!mutated);

        txhash = block.vtx[1]->GetHash();
        block.vtx.clear();
        block2.vtx.clear();
        BOOST_CHECK_EQUAL(pool.mapTx.find(txhash)->GetSharedTx().use_count(), SHARED_TX_OFFSET + 1 - 1); // + 1 because of partialBlock; -1 because of block.
    }
    BOOST_CHECK_EQUAL(pool.mapTx.find(txhash)->GetSharedTx().use_count(), SHARED_TX_OFFSET - 1); // -1 because of block
}

BOOST_AUTO_TEST_CASE(EmptyBlockRoundTripTest)
{
    CTxMemPool& pool = *Assert(m_node.mempool);
    CMutableTransaction coinbase;
    coinbase.vin.resize(1);
    coinbase.vin[0].scriptSig.resize(10);
    coinbase.vout.resize(1);
    coinbase.vout[0].nValue = 42;

    CBlock block;
    block.vtx.resize(1);
    block.vtx[0] = MakeTransactionRef(std::move(coinbase));
    SetBlockVersion(block, 42);
    block.hashPrevBlock = InsecureRand256();
    block.nBits = 0x207fffff;

    bool mutated;
    block.hashMerkleRoot = BlockMerkleRoot(block, &mutated);
    assert(!mutated);
    while (!CheckProofOfWork(block.GetHash(), block.nBits, Params().GetConsensus())) ++block.nNonce;

    // Test simple header round-trip with only coinbase
    {
        CBlockHeaderAndShortTxIDs shortIDs{block};

        CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
        stream << shortIDs;

        CBlockHeaderAndShortTxIDs shortIDs2;
        stream >> shortIDs2;

        PartiallyDownloadedBlock partialBlock(&pool);
        BOOST_CHECK(partialBlock.InitData(shortIDs2, extra_txn) == READ_STATUS_OK);
        BOOST_CHECK(partialBlock.IsTxAvailable(0));

        CBlock block2;
        std::vector<CTransactionRef> vtx_missing;
        BOOST_CHECK(partialBlock.FillBlock(block2, vtx_missing, /*SYSCOIN: segwit_active=*/true) == READ_STATUS_OK);
        BOOST_CHECK_EQUAL(block.GetHash().ToString(), block2.GetHash().ToString());
        BOOST_CHECK_EQUAL(block.hashMerkleRoot.ToString(), BlockMerkleRoot(block2, &mutated).ToString());
        BOOST_CHECK(!mutated);
    }
}

BOOST_AUTO_TEST_CASE(TransactionsRequestSerializationTest) {
    BlockTransactionsRequest req1;
    req1.blockhash = InsecureRand256();
    req1.indexes.resize(4);
    req1.indexes[0] = 0;
    req1.indexes[1] = 1;
    req1.indexes[2] = 3;
    req1.indexes[3] = 4;

    DataStream stream{};
    stream << req1;

    BlockTransactionsRequest req2;
    stream >> req2;

    BOOST_CHECK_EQUAL(req1.blockhash.ToString(), req2.blockhash.ToString());
    BOOST_CHECK_EQUAL(req1.indexes.size(), req2.indexes.size());
    BOOST_CHECK_EQUAL(req1.indexes[0], req2.indexes[0]);
    BOOST_CHECK_EQUAL(req1.indexes[1], req2.indexes[1]);
    BOOST_CHECK_EQUAL(req1.indexes[2], req2.indexes[2]);
    BOOST_CHECK_EQUAL(req1.indexes[3], req2.indexes[3]);
}

BOOST_AUTO_TEST_CASE(TransactionsRequestDeserializationMaxTest) {
    // Check that the highest legal index is decoded correctly
    BlockTransactionsRequest req0;
    req0.blockhash = InsecureRand256();
    req0.indexes.resize(1);
    req0.indexes[0] = 0xffff;
    DataStream stream{};
    stream << req0;

    BlockTransactionsRequest req1;
    stream >> req1;
    BOOST_CHECK_EQUAL(req0.indexes.size(), req1.indexes.size());
    BOOST_CHECK_EQUAL(req0.indexes[0], req1.indexes[0]);
}

BOOST_AUTO_TEST_CASE(TransactionsRequestDeserializationOverflowTest) {
    // Any set of index deltas that starts with N values that sum to (0x10000 - N)
    // causes the edge-case overflow that was originally not checked for. Such
    // a request cannot be created by serializing a real BlockTransactionsRequest
    // due to the overflow, so here we'll serialize from raw deltas.
    BlockTransactionsRequest req0;
    req0.blockhash = InsecureRand256();
    req0.indexes.resize(3);
    req0.indexes[0] = 0x7000;
    req0.indexes[1] = 0x10000 - 0x7000 - 2;
    req0.indexes[2] = 0;
    DataStream stream{};
    stream << req0.blockhash;
    WriteCompactSize(stream, req0.indexes.size());
    WriteCompactSize(stream, req0.indexes[0]);
    WriteCompactSize(stream, req0.indexes[1]);
    WriteCompactSize(stream, req0.indexes[2]);

    BlockTransactionsRequest req1;
    try {
        stream >> req1;
        // before patch: deserialize above succeeds and this check fails, demonstrating the overflow
        BOOST_CHECK(req1.indexes[1] < req1.indexes[2]);
        // this shouldn't be reachable before or after patch
        BOOST_CHECK(0);
    } catch(std::ios_base::failure &) {
        // deserialize should fail
        BOOST_CHECK(true); // Needed to suppress "Test case [...] did not check any assertions"
    }
}

// SYSCOIN BEGIN: Small exact boundaries keep these tests independent of host RAM.
BOOST_AUTO_TEST_CASE(transaction_read_checks_nested_vectors_before_growth)
{
    CMutableTransaction tx;
    tx.vin.resize(2);
    tx.vout.emplace_back(1, CScript{});
    for (auto& in : tx.vin) in.scriptWitness.stack.resize(3);
    const size_t inputs{sizeof(CTransaction) + 2 * sizeof(CTxIn)};
    const size_t outputs{inputs + sizeof(CTxOut)};
    const size_t complete{outputs + 6 * sizeof(std::vector<unsigned char>)};
    const auto decode = [&](CMutableTransaction& dest, size_t budget) {
        CDataStream wire{SER_NETWORK, PROTOCOL_VERSION};
        wire << tx;
        node::TxMessageReader reader{wire, {.allocation = budget}};
        reader >> dest;
        BOOST_CHECK(wire.empty());
    };
    CMutableTransaction no_inputs, no_outputs, partial, exact;
    const HasReason limited{"transaction decode budget exceeded"};
    BOOST_CHECK_EXCEPTION(decode(no_inputs, inputs - 1), std::ios_base::failure, limited);
    BOOST_CHECK_EQUAL(no_inputs.vin.capacity(), 0U);
    BOOST_CHECK_EXCEPTION(decode(no_outputs, outputs - 1), std::ios_base::failure, limited);
    BOOST_CHECK_EQUAL(no_outputs.vout.capacity(), 0U);
    BOOST_CHECK_EXCEPTION(decode(partial, complete - 1), std::ios_base::failure, limited);
    BOOST_REQUIRE_EQUAL(partial.vin.size(), 2U);
    BOOST_CHECK_EQUAL(partial.vin[0].scriptWitness.stack.size(), 3U);
    BOOST_CHECK_EQUAL(partial.vin[1].scriptWitness.stack.capacity(), 0U);
    decode(exact, complete);
    BOOST_CHECK_EQUAL(exact.vin.at(1).scriptWitness.stack.size(), 3U);

    // A byte vector must fit as well as its enclosing stack.
    tx.vin[1].scriptWitness.stack.back().resize(17, 1);
    CMutableTransaction short_item, exact_item;
    BOOST_CHECK_EXCEPTION(decode(short_item, complete + 16), std::ios_base::failure, limited);
    BOOST_CHECK_EQUAL(short_item.vin.at(1).scriptWitness.stack.at(2).capacity(), 0U);
    decode(exact_item, complete + 17);
    BOOST_CHECK_EQUAL(exact_item.vin.at(1).scriptWitness.stack.at(2).size(), 17U);
}

BOOST_AUTO_TEST_CASE(transaction_read_shares_wire_budget_across_transactions)
{
    auto block = BuildBlockTestCase();
    CMutableTransaction tx{*block.vtx[1]};
    tx.vin.front().scriptWitness.stack = {{1, 2, 3}, {}};
    block.vtx[1] = MakeTransactionRef(tx);
    BlockTransactions reply;
    reply.txn = block.vtx;
    const auto check = [](const auto& message, size_t bytes) {
        const auto decode = [&](size_t budget) {
            CDataStream wire{SER_NETWORK, PROTOCOL_VERSION};
            wire << message;
            std::decay_t<decltype(message)> result;
            node::TxMessageReader reader{wire, {.committed = budget}};
            reader >> result;
            BOOST_CHECK(wire.empty());
        };
        BOOST_CHECK_EXCEPTION(decode(bytes - 1), std::ios_base::failure,
                              HasReason("transaction decode budget exceeded"));
        decode(bytes);
    };
    size_t bytes{0};
    for (const auto& item : block.vtx) bytes += ::GetSerializeSize(*item, PROTOCOL_VERSION);
    check(block, bytes);
    check(reply, bytes);
    check(CBlockHeaderAndShortTxIDs{block}, ::GetSerializeSize(*block.vtx.front(), PROTOCOL_VERSION));
}

BOOST_AUTO_TEST_CASE(transaction_read_accepts_weight_boundary)
{
    auto block = BuildBlockTestCase();
    CMutableTransaction tx{*block.vtx[1]};
    // Keep the same length-prefix width when filling the remaining weight.
    tx.vin.front().scriptWitness.stack.emplace_back(65536, 1);
    block.vtx[1] = MakeTransactionRef(tx);
    const auto remaining = MAX_BLOCK_WEIGHT - GetBlockWeight(block);
    BOOST_REQUIRE_GT(remaining, 0);
    tx.vin.front().scriptWitness.stack.front().resize(65536 + remaining, 1);
    block.vtx[1] = MakeTransactionRef(std::move(tx));
    BOOST_REQUIRE_EQUAL(GetBlockWeight(block), MAX_BLOCK_WEIGHT);
    CDataStream wire{SER_NETWORK, PROTOCOL_VERSION};
    wire << block;
    CBlock decoded;
    node::TxMessageReader{wire} >> decoded;
    BOOST_CHECK(wire.empty());
    BOOST_CHECK_EQUAL(GetBlockWeight(decoded), MAX_BLOCK_WEIGHT);
    BOOST_CHECK(decoded.vtx.at(1)->GetWitnessHash() == block.vtx[1]->GetWitnessHash());
}

BOOST_AUTO_TEST_CASE(transaction_read_charges_shared_consensus_weight)
{
    auto block = BuildBlockTestCase();
    CMutableTransaction tx{*block.vtx[1]};
    tx.vin.front().scriptWitness.stack = {{1, 2, 3}, {}};
    block.vtx[1] = MakeTransactionRef(tx);
    size_t weight{0};
    for (const auto& item : block.vtx) weight += GetTransactionWeight(*item);
    BlockTransactions reply;
    reply.txn = block.vtx;
    const auto check = [&](const auto& message) {
        const auto decode = [&](size_t budget) {
            CDataStream wire{SER_NETWORK, PROTOCOL_VERSION};
            wire << message;
            std::decay_t<decltype(message)> result;
            node::TxMessageReader{wire, {.weight = budget}} >> result;
            BOOST_CHECK(wire.empty());
        };
        BOOST_CHECK_EXCEPTION(decode(weight - 1), std::ios_base::failure,
                              HasReason("transaction decode budget exceeded"));
        decode(weight);
    };
    check(block);
    check(reply);

    CDataStream wire{SER_NETWORK, PROTOCOL_VERSION};
    wire << tx;
    CMutableTransaction decoded;
    // The version, witness marker/flag, input count and input are followed
    // by an output count. Reject its declaration before allocating outputs.
    const size_t before_outputs = 4 * (sizeof(tx.nVersion) + GetSizeOfCompactSize(tx.vin.size()) +
        ::GetSerializeSize(tx.vin.front(), PROTOCOL_VERSION) + GetSizeOfCompactSize(tx.vout.size())) + 2;
    node::TxMessageReader reader{wire, {.weight = before_outputs + 4 * 9 - 1}};
    BOOST_CHECK_EXCEPTION(reader >> decoded, std::ios_base::failure,
                          HasReason("transaction decode budget exceeded"));
    BOOST_CHECK_EQUAL(decoded.vout.capacity(), 0U);
}
// SYSCOIN END: Network read boundaries.

BOOST_AUTO_TEST_SUITE_END()
