// Copyright (c) 2011-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/data/tx_invalid.json.h>
#include <test/data/tx_valid.json.h>
#include <test/util/setup_common.h>

#include <chainparams.h>
#include <checkqueue.h>
#include <clientversion.h>
#include <consensus/amount.h>
#include <consensus/pq_migration_config.h>
#include <consensus/tx_check.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <test/util/pq_role_key.h>
#include <evo/pq_providertx.h>
#include <evo/specialtx_payload.h>
#include <evo/pq_registry.h>
#include <key.h>
#include <key_io.h>
#include <llmq/pq_btcc.h> // SYSCOIN: PQ BTCC activation schedule coverage.
#include <nevm/nevm.h>
#include <nevm/sha3.h>
#include <node/miner.h>
#include <policy/policy.h>
#include <policy/settings.h>
#include <pow.h>
#include <script/p2mr.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <services/assetconsensus.h>
#include <streams.h>
#include <test/util/json.h>
#include <test/util/nevm_mint.h>
#include <test/util/random.h>
#include <test/util/script.h>
#include <test/util/transaction_utils.h>
#include <test/util/txmempool.h>
#include <timedata.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <validation.h>

#include <algorithm>
#include <array>
#include <functional>
#include <limits>
#include <map>
#include <string>

#include <boost/test/unit_test.hpp>

#include <univalue.h>

typedef std::vector<unsigned char> valtype;

extern NEVMMintTxSet setMintTxsMempool;

static CFeeRate g_dust{DUST_RELAY_TX_FEE};
static bool g_bare_multi{DEFAULT_PERMIT_BAREMULTISIG};

static std::map<std::string, unsigned int> mapFlagNames = {
    {std::string("P2SH"), (unsigned int)SCRIPT_VERIFY_P2SH},
    {std::string("STRICTENC"), (unsigned int)SCRIPT_VERIFY_STRICTENC},
    {std::string("DERSIG"), (unsigned int)SCRIPT_VERIFY_DERSIG},
    {std::string("LOW_S"), (unsigned int)SCRIPT_VERIFY_LOW_S},
    {std::string("SIGPUSHONLY"), (unsigned int)SCRIPT_VERIFY_SIGPUSHONLY},
    {std::string("MINIMALDATA"), (unsigned int)SCRIPT_VERIFY_MINIMALDATA},
    {std::string("NULLDUMMY"), (unsigned int)SCRIPT_VERIFY_NULLDUMMY},
    {std::string("DISCOURAGE_UPGRADABLE_NOPS"), (unsigned int)SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS},
    {std::string("CLEANSTACK"), (unsigned int)SCRIPT_VERIFY_CLEANSTACK},
    {std::string("MINIMALIF"), (unsigned int)SCRIPT_VERIFY_MINIMALIF},
    {std::string("NULLFAIL"), (unsigned int)SCRIPT_VERIFY_NULLFAIL},
    {std::string("CHECKLOCKTIMEVERIFY"), (unsigned int)SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY},
    {std::string("CHECKSEQUENCEVERIFY"), (unsigned int)SCRIPT_VERIFY_CHECKSEQUENCEVERIFY},
    {std::string("WITNESS"), (unsigned int)SCRIPT_VERIFY_WITNESS},
    {std::string("DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM"), (unsigned int)SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM},
    {std::string("WITNESS_PUBKEYTYPE"), (unsigned int)SCRIPT_VERIFY_WITNESS_PUBKEYTYPE},
    {std::string("CONST_SCRIPTCODE"), (unsigned int)SCRIPT_VERIFY_CONST_SCRIPTCODE},
    {std::string("TAPROOT"), (unsigned int)SCRIPT_VERIFY_TAPROOT},
    {std::string("P2MR"), (unsigned int)SCRIPT_VERIFY_P2MR}, // SYSCOIN
    {std::string("DISCOURAGE_UPGRADABLE_PUBKEYTYPE"), (unsigned int)SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE},
    {std::string("DISCOURAGE_OP_SUCCESS"), (unsigned int)SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS},
    {std::string("DISCOURAGE_UPGRADABLE_TAPROOT_VERSION"), (unsigned int)SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION},
};

unsigned int ParseScriptFlags(std::string strFlags)
{
    if (strFlags.empty() || strFlags == "NONE") return 0;
    unsigned int flags = 0;
    std::vector<std::string> words = SplitString(strFlags, ',');

    for (const std::string& word : words)
    {
        if (!mapFlagNames.count(word))
            BOOST_ERROR("Bad test: unknown verification flag '" << word << "'");
        flags |= mapFlagNames[word];
    }

    return flags;
}

// Check that all flags in STANDARD_SCRIPT_VERIFY_FLAGS are present in mapFlagNames.
bool CheckMapFlagNames()
{
    unsigned int standard_flags_missing{STANDARD_SCRIPT_VERIFY_FLAGS};
    for (const auto& pair : mapFlagNames) {
        standard_flags_missing &= ~(pair.second);
    }
    return standard_flags_missing == 0;
}

std::string FormatScriptFlags(unsigned int flags)
{
    if (flags == 0) {
        return "";
    }
    std::string ret;
    std::map<std::string, unsigned int>::const_iterator it = mapFlagNames.begin();
    while (it != mapFlagNames.end()) {
        if (flags & it->second) {
            ret += it->first + ",";
        }
        it++;
    }
    return ret.substr(0, ret.size() - 1);
}

/*
* Check that the input scripts of a transaction are valid/invalid as expected.
*/
bool CheckTxScripts(const CTransaction& tx, const std::map<COutPoint, CScript>& map_prevout_scriptPubKeys,
    const std::map<COutPoint, int64_t>& map_prevout_values, unsigned int flags,
    const PrecomputedTransactionData& txdata, const std::string& strTest, bool expect_valid)
{
    bool tx_valid = true;
    ScriptError err = expect_valid ? SCRIPT_ERR_UNKNOWN_ERROR : SCRIPT_ERR_OK;
    for (unsigned int i = 0; i < tx.vin.size() && tx_valid; ++i) {
        const CTxIn input = tx.vin[i];
        const CAmount amount = map_prevout_values.count(input.prevout) ? map_prevout_values.at(input.prevout) : 0;
        try {
            tx_valid = VerifyScript(input.scriptSig, map_prevout_scriptPubKeys.at(input.prevout),
                &input.scriptWitness, flags, TransactionSignatureChecker(&tx, i, amount, txdata, MissingDataBehavior::ASSERT_FAIL), &err);
        } catch (...) {
            BOOST_ERROR("Bad test: " << strTest);
            return true; // The test format is bad and an error is thrown. Return true to silence further error.
        }
        if (expect_valid) {
            BOOST_CHECK_MESSAGE(tx_valid, strTest);
            BOOST_CHECK_MESSAGE((err == SCRIPT_ERR_OK), ScriptErrorString(err));
            err = SCRIPT_ERR_UNKNOWN_ERROR;
        }
    }
    if (!expect_valid) {
        BOOST_CHECK_MESSAGE(!tx_valid, strTest);
        BOOST_CHECK_MESSAGE((err != SCRIPT_ERR_OK), ScriptErrorString(err));
    }
    return (tx_valid == expect_valid);
}

/*
 * Trim or fill flags to make the combination valid:
 * WITNESS must be used with P2SH
 * CLEANSTACK must be used WITNESS and P2SH
 */

unsigned int TrimFlags(unsigned int flags)
{
    // WITNESS requires P2SH
    if (!(flags & SCRIPT_VERIFY_P2SH)) flags &= ~(unsigned int)SCRIPT_VERIFY_WITNESS;

    // CLEANSTACK requires WITNESS (and transitively CLEANSTACK requires P2SH)
    if (!(flags & SCRIPT_VERIFY_WITNESS)) flags &= ~(unsigned int)SCRIPT_VERIFY_CLEANSTACK;
    Assert(IsValidFlagCombination(flags));
    return flags;
}

unsigned int FillFlags(unsigned int flags)
{
    // CLEANSTACK implies WITNESS
    if (flags & SCRIPT_VERIFY_CLEANSTACK) flags |= SCRIPT_VERIFY_WITNESS;

    // WITNESS implies P2SH (and transitively CLEANSTACK implies P2SH)
    if (flags & SCRIPT_VERIFY_WITNESS) flags |= SCRIPT_VERIFY_P2SH;
    Assert(IsValidFlagCombination(flags));
    return flags;
}

// Exclude each possible script verify flag from flags. Returns a set of these flag combinations
// that are valid and without duplicates. For example: if flags=1111 and the 4 possible flags are
// 0001, 0010, 0100, and 1000, this should return the set {0111, 1011, 1101, 1110}.
// Assumes that mapFlagNames contains all script verify flags.
std::set<unsigned int> ExcludeIndividualFlags(unsigned int flags)
{
    std::set<unsigned int> flags_combos;
    for (const auto& pair : mapFlagNames) {
        const unsigned int flags_excluding_one = TrimFlags(flags & ~(pair.second));
        if (flags != flags_excluding_one) {
            flags_combos.insert(flags_excluding_one);
        }
    }
    return flags_combos;
}

BOOST_FIXTURE_TEST_SUITE(transaction_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(tx_valid)
{
    BOOST_CHECK_MESSAGE(CheckMapFlagNames(), "mapFlagNames is missing a script verification flag");
    // Read tests from test/data/tx_valid.json
    UniValue tests = read_json(json_tests::tx_valid);

    for (unsigned int idx = 0; idx < tests.size(); idx++) {
        const UniValue& test = tests[idx];
        std::string strTest = test.write();
        if (test[0].isArray())
        {
            if (test.size() != 3 || !test[1].isStr() || !test[2].isStr())
            {
                BOOST_ERROR("Bad test: " << strTest);
                continue;
            }

            std::map<COutPoint, CScript> mapprevOutScriptPubKeys;
            std::map<COutPoint, int64_t> mapprevOutValues;
            UniValue inputs = test[0].get_array();
            bool fValid = true;
            for (unsigned int inpIdx = 0; inpIdx < inputs.size(); inpIdx++) {
                const UniValue& input = inputs[inpIdx];
                if (!input.isArray()) {
                    fValid = false;
                    break;
                }
                const UniValue& vinput = input.get_array();
                if (vinput.size() < 3 || vinput.size() > 4)
                {
                    fValid = false;
                    break;
                }
                COutPoint outpoint{uint256S(vinput[0].get_str()), uint32_t(vinput[1].getInt<int>())};
                mapprevOutScriptPubKeys[outpoint] = ParseScript(vinput[2].get_str());
                if (vinput.size() >= 4)
                {
                    mapprevOutValues[outpoint] = vinput[3].getInt<int64_t>();
                }
            }
            if (!fValid)
            {
                BOOST_ERROR("Bad test: " << strTest);
                continue;
            }

            std::string transaction = test[1].get_str();
            CDataStream stream(ParseHex(transaction), SER_NETWORK, PROTOCOL_VERSION);
            CTransaction tx(deserialize, stream);

            TxValidationState state;
            BOOST_CHECK_MESSAGE(CheckTransaction(tx, state), strTest);
            BOOST_CHECK(state.IsValid());

            PrecomputedTransactionData txdata(tx);
            unsigned int verify_flags = ParseScriptFlags(test[2].get_str());

            // Check that the test gives a valid combination of flags (otherwise VerifyScript will throw). Don't edit the flags.
            if (~verify_flags != FillFlags(~verify_flags)) {
                BOOST_ERROR("Bad test flags: " << strTest);
            }

            BOOST_CHECK_MESSAGE(CheckTxScripts(tx, mapprevOutScriptPubKeys, mapprevOutValues, ~verify_flags, txdata, strTest, /*expect_valid=*/true),
                                "Tx unexpectedly failed: " << strTest);

            // Backwards compatibility of script verification flags: Removing any flag(s) should not invalidate a valid transaction
            for (const auto& [name, flag] : mapFlagNames) {
                // Removing individual flags
                unsigned int flags = TrimFlags(~(verify_flags | flag));
                if (!CheckTxScripts(tx, mapprevOutScriptPubKeys, mapprevOutValues, flags, txdata, strTest, /*expect_valid=*/true)) {
                    BOOST_ERROR("Tx unexpectedly failed with flag " << name << " unset: " << strTest);
                }
                // Removing random combinations of flags
                flags = TrimFlags(~(verify_flags | (unsigned int)InsecureRandBits(mapFlagNames.size())));
                if (!CheckTxScripts(tx, mapprevOutScriptPubKeys, mapprevOutValues, flags, txdata, strTest, /*expect_valid=*/true)) {
                    BOOST_ERROR("Tx unexpectedly failed with random flags " << ToString(flags) << ": " << strTest);
                }
            }

            // Check that flags are maximal: transaction should fail if any unset flags are set.
            for (auto flags_excluding_one : ExcludeIndividualFlags(verify_flags)) {
                if (!CheckTxScripts(tx, mapprevOutScriptPubKeys, mapprevOutValues, ~flags_excluding_one, txdata, strTest, /*expect_valid=*/false)) {
                    BOOST_ERROR("Too many flags unset: " << strTest);
                }
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(tx_invalid)
{
    // Read tests from test/data/tx_invalid.json
    UniValue tests = read_json(json_tests::tx_invalid);

    for (unsigned int idx = 0; idx < tests.size(); idx++) {
        const UniValue& test = tests[idx];
        std::string strTest = test.write();
        if (test[0].isArray())
        {
            if (test.size() != 3 || !test[1].isStr() || !test[2].isStr())
            {
                BOOST_ERROR("Bad test: " << strTest);
                continue;
            }

            std::map<COutPoint, CScript> mapprevOutScriptPubKeys;
            std::map<COutPoint, int64_t> mapprevOutValues;
            UniValue inputs = test[0].get_array();
            bool fValid = true;
            for (unsigned int inpIdx = 0; inpIdx < inputs.size(); inpIdx++) {
                const UniValue& input = inputs[inpIdx];
                if (!input.isArray()) {
                    fValid = false;
                    break;
                }
                const UniValue& vinput = input.get_array();
                if (vinput.size() < 3 || vinput.size() > 4)
                {
                    fValid = false;
                    break;
                }
                COutPoint outpoint{uint256S(vinput[0].get_str()), uint32_t(vinput[1].getInt<int>())};
                mapprevOutScriptPubKeys[outpoint] = ParseScript(vinput[2].get_str());
                if (vinput.size() >= 4)
                {
                    mapprevOutValues[outpoint] = vinput[3].getInt<int64_t>();
                }
            }
            if (!fValid)
            {
                BOOST_ERROR("Bad test: " << strTest);
                continue;
            }

            std::string transaction = test[1].get_str();
            CDataStream stream(ParseHex(transaction), SER_NETWORK, PROTOCOL_VERSION );
            CTransaction tx(deserialize, stream);

            TxValidationState state;
            if (!CheckTransaction(tx, state) || state.IsInvalid()) {
                BOOST_CHECK_MESSAGE(test[2].get_str() == "BADTX", strTest);
                continue;
            }

            PrecomputedTransactionData txdata(tx);
            unsigned int verify_flags = ParseScriptFlags(test[2].get_str());

            // Check that the test gives a valid combination of flags (otherwise VerifyScript will throw). Don't edit the flags.
            if (verify_flags != FillFlags(verify_flags)) {
                BOOST_ERROR("Bad test flags: " << strTest);
            }

            // Not using FillFlags() in the main test, in order to detect invalid verifyFlags combination
            BOOST_CHECK_MESSAGE(CheckTxScripts(tx, mapprevOutScriptPubKeys, mapprevOutValues, verify_flags, txdata, strTest, /*expect_valid=*/false),
                                "Tx unexpectedly passed: " << strTest);

            // Backwards compatibility of script verification flags: Adding any flag(s) should not validate an invalid transaction
            for (const auto& [name, flag] : mapFlagNames) {
                unsigned int flags = FillFlags(verify_flags | flag);
                // Adding individual flags
                if (!CheckTxScripts(tx, mapprevOutScriptPubKeys, mapprevOutValues, flags, txdata, strTest, /*expect_valid=*/false)) {
                    BOOST_ERROR("Tx unexpectedly passed with flag " << name << " set: " << strTest);
                }
                // Adding random combinations of flags
                flags = FillFlags(verify_flags | (unsigned int)InsecureRandBits(mapFlagNames.size()));
                if (!CheckTxScripts(tx, mapprevOutScriptPubKeys, mapprevOutValues, flags, txdata, strTest, /*expect_valid=*/false)) {
                    BOOST_ERROR("Tx unexpectedly passed with random flags " << name << ": " << strTest);
                }
            }

            // Check that flags are minimal: transaction should succeed if any set flags are unset.
            for (auto flags_excluding_one : ExcludeIndividualFlags(verify_flags)) {
                if (!CheckTxScripts(tx, mapprevOutScriptPubKeys, mapprevOutValues, flags_excluding_one, txdata, strTest, /*expect_valid=*/true)) {
                    BOOST_ERROR("Too many flags set: " << strTest);
                }
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(basic_transaction_tests)
{
    // Random real transaction (e2769b09e784f32f62ef849763d4f45b98e07ba658647343b915ff832b110436)
    unsigned char ch[] = {0x01, 0x00, 0x00, 0x00, 0x01, 0x6b, 0xff, 0x7f, 0xcd, 0x4f, 0x85, 0x65, 0xef, 0x40, 0x6d, 0xd5, 0xd6, 0x3d, 0x4f, 0xf9, 0x4f, 0x31, 0x8f, 0xe8, 0x20, 0x27, 0xfd, 0x4d, 0xc4, 0x51, 0xb0, 0x44, 0x74, 0x01, 0x9f, 0x74, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x8c, 0x49, 0x30, 0x46, 0x02, 0x21, 0x00, 0xda, 0x0d, 0xc6, 0xae, 0xce, 0xfe, 0x1e, 0x06, 0xef, 0xdf, 0x05, 0x77, 0x37, 0x57, 0xde, 0xb1, 0x68, 0x82, 0x09, 0x30, 0xe3, 0xb0, 0xd0, 0x3f, 0x46, 0xf5, 0xfc, 0xf1, 0x50, 0xbf, 0x99, 0x0c, 0x02, 0x21, 0x00, 0xd2, 0x5b, 0x5c, 0x87, 0x04, 0x00, 0x76, 0xe4, 0xf2, 0x53, 0xf8, 0x26, 0x2e, 0x76, 0x3e, 0x2d, 0xd5, 0x1e, 0x7f, 0xf0, 0xbe, 0x15, 0x77, 0x27, 0xc4, 0xbc, 0x42, 0x80, 0x7f, 0x17, 0xbd, 0x39, 0x01, 0x41, 0x04, 0xe6, 0xc2, 0x6e, 0xf6, 0x7d, 0xc6, 0x10, 0xd2, 0xcd, 0x19, 0x24, 0x84, 0x78, 0x9a, 0x6c, 0xf9, 0xae, 0xa9, 0x93, 0x0b, 0x94, 0x4b, 0x7e, 0x2d, 0xb5, 0x34, 0x2b, 0x9d, 0x9e, 0x5b, 0x9f, 0xf7, 0x9a, 0xff, 0x9a, 0x2e, 0xe1, 0x97, 0x8d, 0xd7, 0xfd, 0x01, 0xdf, 0xc5, 0x22, 0xee, 0x02, 0x28, 0x3d, 0x3b, 0x06, 0xa9, 0xd0, 0x3a, 0xcf, 0x80, 0x96, 0x96, 0x8d, 0x7d, 0xbb, 0x0f, 0x91, 0x78, 0xff, 0xff, 0xff, 0xff, 0x02, 0x8b, 0xa7, 0x94, 0x0e, 0x00, 0x00, 0x00, 0x00, 0x19, 0x76, 0xa9, 0x14, 0xba, 0xde, 0xec, 0xfd, 0xef, 0x05, 0x07, 0x24, 0x7f, 0xc8, 0xf7, 0x42, 0x41, 0xd7, 0x3b, 0xc0, 0x39, 0x97, 0x2d, 0x7b, 0x88, 0xac, 0x40, 0x94, 0xa8, 0x02, 0x00, 0x00, 0x00, 0x00, 0x19, 0x76, 0xa9, 0x14, 0xc1, 0x09, 0x32, 0x48, 0x3f, 0xec, 0x93, 0xed, 0x51, 0xf5, 0xfe, 0x95, 0xe7, 0x25, 0x59, 0xf2, 0xcc, 0x70, 0x43, 0xf9, 0x88, 0xac, 0x00, 0x00, 0x00, 0x00, 0x00};
    std::vector<unsigned char> vch(ch, ch + sizeof(ch) -1);
    CDataStream stream(vch, SER_DISK, CLIENT_VERSION);
    CMutableTransaction tx;
    stream >> tx;
    TxValidationState state;
    BOOST_CHECK_MESSAGE(CheckTransaction(CTransaction(tx), state) && state.IsValid(), "Simple deserialized transaction should be valid.");

    // Check that duplicate txins fail
    tx.vin.push_back(tx.vin[0]);
    BOOST_CHECK_MESSAGE(!CheckTransaction(CTransaction(tx), state) || !state.IsValid(), "Transaction with duplicate txins should be invalid.");
}

// Post-fork canonical asset commitment rules (CheckAssetAllocationCanonical).
BOOST_AUTO_TEST_CASE(syscoin_reject_noncanonical_asset_commitments)
{
    const uint32_t nForkHeight = (uint32_t)Params().GetConsensus().nCLReceiptStartBlock;

    // Two assets (guids differ) each assigning output index 1, on a burn-to-NEVM (version 141)
    // transaction. The single-asset rule fires before the duplicate-output rule.
    {
        const std::string tx_hex =
            "8d000000021c20c6f72930a91983304748f2d4ac2afdaa24caccecaade2ef164dd0b4eb2360000000000fdffffffe7723d25853300be42aa3c4cbed44f7184a9598a3d2e6a7edd6c570e50bd81f10000000000fdffffff02aca4ed902e0000001600144773f668af479ce0a8d8ba5b77e669a732e1029000000000000000002a6a280286c340010191cf96e30004010191cf96e3001471b216bd593c215cf3d1617718e364908755476900000000";

        CDataStream stream(ParseHex(tx_hex), SER_NETWORK, PROTOCOL_VERSION);
        const CTransaction tx(deserialize, stream);

        TxValidationState state;
        NEVMMintTxSet setMintTxs;
        CAssetsMap mapAssetIn;
        CAssetsMap mapAssetOut;
        BOOST_CHECK(!CheckSyscoinInputs(Params().GetConsensus(), tx, tx.GetHash(), state,
            nForkHeight, true, setMintTxs, mapAssetIn, mapAssetOut));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "assetallocation-single-asset");
    }

    // A single asset whose commitment assigns output index 1 twice: passes the single-asset
    // rule, rejected by the duplicate-output rule. Also proves the rule is fork-gated: the
    // same transaction is accepted one block before the fork height (historically such
    // commitments deserialized with last-writer-wins semantics).
    {
        const std::string tx_hex =
            "8d000000021c20c6f72930a91983304748f2d4ac2afdaa24caccecaade2ef164dd0b4eb2360000000000fdffffffe7723d25853300be42aa3c4cbed44f7184a9598a3d2e6a7edd6c570e50bd81f10000000000fdffffff02aca4ed902e0000001600144773f668af479ce0a8d8ba5b77e669a732e102900000000000000000286a260186c340020191cf96e3000191cf96e3001471b216bd593c215cf3d1617718e364908755476900000000";

        CDataStream stream(ParseHex(tx_hex), SER_NETWORK, PROTOCOL_VERSION);
        const CTransaction tx(deserialize, stream);

        {
            TxValidationState state;
            NEVMMintTxSet setMintTxs;
            CAssetsMap mapAssetIn;
            CAssetsMap mapAssetOut;
            BOOST_CHECK(!CheckSyscoinInputs(Params().GetConsensus(), tx, tx.GetHash(), state,
                nForkHeight, true, setMintTxs, mapAssetIn, mapAssetOut));
            BOOST_CHECK_EQUAL(state.GetRejectReason(), "assetallocation-duplicate-output");
        }
        {
            TxValidationState state;
            NEVMMintTxSet setMintTxs;
            CAssetsMap mapAssetIn;
            CAssetsMap mapAssetOut;
            BOOST_CHECK(!CheckSyscoinInputs(Params().GetConsensus(), tx, tx.GetHash(), state,
                nForkHeight + 1, true, setMintTxs, mapAssetIn, mapAssetOut));
            BOOST_CHECK_EQUAL(state.GetRejectReason(), "assetallocation-duplicate-output");
        }
        // Pre-fork the canonical rules must NOT apply (deserialization stays permissive and
        // no consensus rule rejects the duplicate assignment), or reindex of historical
        // blocks would fail.
        {
            TxValidationState state;
            NEVMMintTxSet setMintTxs;
            CAssetsMap mapAssetIn;
            CAssetsMap mapAssetOut;
            BOOST_CHECK(CheckSyscoinInputs(Params().GetConsensus(), tx, tx.GetHash(), state,
                nForkHeight - 1, true, setMintTxs, mapAssetIn, mapAssetOut));
            BOOST_CHECK(state.IsValid());
        }
    }

    // The same asset guid serialized as two CAssetOut entries with *different* output
    // indexes. This is the exact shape a distinct-asset-count check (mapAssetOut.size())
    // would have missed: the two entries collapse to one map key. Uses an allocation send
    // (version 142) because on burn-to-NEVM/mint the single-asset rule fires first;
    // post-fork the duplicate-asset rule must reject it for every asset tx version.
    {
        const std::string tx_hex =
            "8e000000021c20c6f72930a91983304748f2d4ac2afdaa24caccecaade2ef164dd0b4eb2360000000000fdffffffe7723d25853300be42aa3c4cbed44f7184a9598a3d2e6a7edd6c570e50bd81f10000000000fdffffff02aca4ed902e0000001600144773f668af479ce0a8d8ba5b77e669a732e10290000000000000000017" "6a150286c340010091cf96e30086c340010191cf96e300" "00000000";

        CDataStream stream(ParseHex(tx_hex), SER_NETWORK, PROTOCOL_VERSION);
        const CTransaction tx(deserialize, stream);

        TxValidationState state;
        NEVMMintTxSet setMintTxs;
        CAssetsMap mapAssetIn;
        CAssetsMap mapAssetOut;
        BOOST_CHECK(!CheckSyscoinInputs(Params().GetConsensus(), tx, tx.GetHash(), state,
            nForkHeight, true, setMintTxs, mapAssetIn, mapAssetOut));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "assetallocation-duplicate-asset");
    }
}

BOOST_AUTO_TEST_CASE(syscoin_data_short_witness_markers)
{
    const std::array<unsigned char, 4> marker{0xaa, 0x21, 0xa9, 0xed};
    for (size_t size = 0; size <= 40; ++size) {
        std::vector<unsigned char> pushed(size, 0);
        std::copy_n(marker.begin(), std::min(size, marker.size()), pushed.begin());
        const CScript script = CScript() << OP_RETURN << pushed;
        std::vector<unsigned char> parsed;
        const bool expected = size < 36;
        BOOST_CHECK_EQUAL(GetSyscoinData(script, parsed), expected);
        if (expected) {
            BOOST_CHECK(parsed == pushed);
        }
    }

    std::vector<unsigned char> commitment(36, 0);
    std::copy(marker.begin(), marker.end(), commitment.begin());
    const std::vector<unsigned char> syscoin_data{1, 2, 3};
    const CScript script = CScript() << OP_RETURN << commitment << syscoin_data;
    std::vector<unsigned char> parsed;
    BOOST_CHECK(GetSyscoinData(script, parsed));
    BOOST_CHECK(parsed == syscoin_data);
}

BOOST_AUTO_TEST_CASE(syscoin_mint_parent_node_offsets)
{
    auto check = [](const std::vector<unsigned char>& tx_nodes, uint16_t pos_tx,
                    const std::vector<unsigned char>& receipt_nodes, uint16_t pos_receipt,
                    bool expected) {
        CMintSyscoin encoded;
        encoded.voutAssets.emplace_back(1, std::vector<CAssetOutValue>{{0, 1}});
        encoded.vchTxParentNodes = tx_nodes;
        encoded.posTx = pos_tx;
        encoded.vchReceiptParentNodes = receipt_nodes;
        encoded.posReceipt = pos_receipt;
        std::vector<unsigned char> data;
        encoded.SerializeData(data);

        CMintSyscoin decoded;
        BOOST_CHECK_EQUAL(decoded.UnserializeFromData(data) == 0, expected);
    };

    check({}, 0, {}, 0, false);
    check({0x80}, 0, {0x80}, 0, true);
    check({0x80}, 1, {0x80}, 0, false);
    check({0x80}, 0, {0x80}, 1, false);
    check({0x80}, 2, {0x80}, 0, false);
    check({0x80}, 0, {0x80}, 2, false);
    check({}, std::numeric_limits<uint16_t>::max(), {}, 0, false);
    check({}, 0, {}, std::numeric_limits<uint16_t>::max(), false);
}

namespace {

// Parsed placeholders exercise mempool bookkeeping only. Their proofs are
// never submitted to validation or included in a block template.
CTransactionRef MempoolMintPlaceholder(const uint256& proof, const COutPoint& input)
{
    CMintSyscoin mint;
    mint.nTxHash = proof;
    mint.voutAssets.emplace_back(1, std::vector<CAssetOutValue>{{0, 1}});
    mint.vchTxParentNodes = {0x80};
    mint.vchReceiptParentNodes = {0x80};
    std::vector<unsigned char> mint_data;
    mint.SerializeData(mint_data);
    CMutableTransaction mtx;
    mtx.nVersion = SYSCOIN_TX_VERSION_ALLOCATION_MINT;
    mtx.vin.emplace_back(input);
    mtx.vout.emplace_back(10000, GetScriptForDestination(WitnessV0KeyHash{uint160(ParseHex("0100000000000000000000000000000000000000"))}));
    mtx.vout.emplace_back(0, CScript() << OP_RETURN << mint_data);
    mtx.LoadAssets();
    return MakeTransactionRef(mtx);
}

CTransactionRef MempoolMintChild(const CTransactionRef& parent)
{
    CMutableTransaction child;
    child.vin.emplace_back(COutPoint{parent->GetHash(), 0});
    child.vout.emplace_back(parent->vout[0].nValue - 1000, CScript{} << OP_TRUE);
    return MakeTransactionRef(child);
}

} // namespace

BOOST_FIXTURE_TEST_CASE(syscoin_mint_mempool_reservation_ownership, TestingSetup)
{
    const auto tx{MempoolMintPlaceholder(uint256S("a1"), COutPoint{uint256S("a0"), 0})};
    const CMintSyscoin mint(*tx);
    BOOST_REQUIRE(!CMintSyscoin(*tx).IsNull());

    CTxMemPool& pool = *Assert(m_node.mempool);
    LOCK2(cs_main, pool.cs);
    BOOST_REQUIRE_EQUAL(setMintTxsMempool.count(mint.nTxHash), 0U);
    // This parsed placeholder exercises bookkeeping only; its proof is never submitted for validation.
    pool.addUnchecked(TestMemPoolEntryHelper{}.Time(Now<NodeSeconds>()).FromTx(tx));
    BOOST_CHECK_EQUAL(setMintTxsMempool.count(mint.nTxHash), 1U);

    for (const bool test_accept : {false, true}) {
        const auto result = AcceptToMemoryPool(m_node.chainman->ActiveChainstate(), tx,
                                             GetTime(), false, test_accept);
        BOOST_CHECK_EQUAL(result.m_result_type, MempoolAcceptResult::ResultType::INVALID);
        BOOST_CHECK_EQUAL(result.m_state.GetRejectReason(), "txn-already-in-mempool");
        BOOST_CHECK_EQUAL(setMintTxsMempool.count(mint.nTxHash), 1U);
    }
    const auto package_result = ProcessNewPackage(m_node.chainman->ActiveChainstate(), pool,
                                                  {tx}, /*test_accept=*/true);
    BOOST_CHECK(package_result.m_state.IsInvalid());
    BOOST_CHECK_EQUAL(setMintTxsMempool.count(mint.nTxHash), 1U);

    pool.removeRecursive(*tx, MemPoolRemovalReason::EXPIRY);
    BOOST_CHECK_EQUAL(setMintTxsMempool.count(mint.nTxHash), 0U);
    BOOST_CHECK(!pool.exists(GenTxid::Txid(tx->GetHash())));
}

BOOST_FIXTURE_TEST_CASE(syscoin_mint_mempool_confirmation_conflicts, TestChain100Setup)
{
    CTxMemPool& pool{*Assert(m_node.mempool)};
    LOCK2(cs_main, pool.cs);
    const auto proof{uint256S("b1")};
    const auto pending{MempoolMintPlaceholder(proof, COutPoint{uint256S("b0"), 0})};
    const auto child{MempoolMintChild(pending)};
    const auto grandchild{MempoolMintChild(child)};
    const auto unrelated{MempoolMintPlaceholder(uint256S("b2"), COutPoint{uint256S("b3"), 0})};
    for (const auto& tx : {pending, child, grandchild, unrelated}) {
        BOOST_REQUIRE(pool.addUnchecked(TestMemPoolEntryHelper{}.Time(Now<NodeSeconds>()).FromTx(tx)));
    }

    // Block cleanup receives a different owner with disjoint ordinary inputs.
    const auto confirmed{MempoolMintPlaceholder(proof, COutPoint{uint256S("b4"), 0})};
    BOOST_REQUIRE(confirmed->GetHash() != pending->GetHash());
    BOOST_REQUIRE(confirmed->vin[0].prevout != pending->vin[0].prevout);
    pool.removeForBlock({confirmed}, 1, /*pindexPrev=*/nullptr);
    BOOST_REQUIRE_EQUAL(pool.size(), 1U);
    BOOST_CHECK(pool.exists(GenTxid::Txid(unrelated->GetHash())));
    BOOST_CHECK_EQUAL(setMintTxsMempool.count(proof), 0U);
    BOOST_CHECK_EQUAL(setMintTxsMempool.count(uint256S("b2")), 1U);

    // Repeated cleanup is harmless, and unrelated proof ownership survives.
    pool.removeForBlock({confirmed}, 1, /*pindexPrev=*/nullptr);
    BOOST_CHECK_EQUAL(pool.size(), 1U);
    pool.removeRecursive(*unrelated, MemPoolRemovalReason::EXPIRY);
    BOOST_CHECK_EQUAL(setMintTxsMempool.count(uint256S("b2")), 0U);
    BOOST_REQUIRE_EQUAL(pool.size(), 0U);
    const auto block_template{node::BlockAssembler{
        m_node.chainman->ActiveChainstate(), &pool}.CreateNewBlock(CScript{} << OP_TRUE)};
    BOOST_CHECK_EQUAL(block_template->block.vtx.size(), 1U);
}

BOOST_FIXTURE_TEST_CASE(syscoin_mint_mempool_exact_confirmation, TestingSetup)
{
    CTxMemPool& pool{*Assert(m_node.mempool)};
    LOCK2(cs_main, pool.cs);
    const auto proof{uint256S("c1")};
    const auto confirmed{MempoolMintPlaceholder(proof, COutPoint{uint256S("c0"), 0})};
    const auto child{MempoolMintChild(confirmed)};
    BOOST_REQUIRE(pool.addUnchecked(TestMemPoolEntryHelper{}.Time(Now<NodeSeconds>()).FromTx(confirmed)));
    BOOST_REQUIRE(pool.addUnchecked(TestMemPoolEntryHelper{}.Time(Now<NodeSeconds>()).FromTx(child)));
    pool.removeForBlock({confirmed}, 1, /*pindexPrev=*/nullptr);
    BOOST_REQUIRE_EQUAL(pool.size(), 1U);
    BOOST_CHECK(pool.exists(GenTxid::Txid(child->GetHash())));
    BOOST_CHECK_EQUAL(setMintTxsMempool.count(proof), 0U);
    pool.removeRecursive(*child, MemPoolRemovalReason::EXPIRY);

    // Reuse after removal must point to the new owner, including after expiry.
    const auto replacement{MempoolMintPlaceholder(proof, COutPoint{uint256S("c2"), 0})};
    BOOST_REQUIRE(pool.addUnchecked(TestMemPoolEntryHelper{}.Time(Now<NodeSeconds>()).FromTx(replacement)));
    pool.removeRecursive(*replacement, MemPoolRemovalReason::EXPIRY);
    BOOST_CHECK_EQUAL(setMintTxsMempool.count(proof), 0U);
    BOOST_REQUIRE(pool.addUnchecked(TestMemPoolEntryHelper{}.Time(Now<NodeSeconds>()).FromTx(replacement)));
    pool.removeForBlock({confirmed}, 1, /*pindexPrev=*/nullptr);
    BOOST_CHECK_EQUAL(pool.size(), 0U);
    BOOST_CHECK_EQUAL(setMintTxsMempool.count(proof), 0U);
}

BOOST_FIXTURE_TEST_CASE(syscoin_mint_mempool_reorg_cleanup, TestChain100Setup)
{
    // Keep an ordinary, mature coinbase spend valid across the disconnection.
    mineBlocks(1);
    auto& chainstate{m_node.chainman->ActiveChainstate()};
    CTxMemPool& pool{*Assert(m_node.mempool)};
    const auto ordinary{CreateValidMempoolTransaction(
        m_coinbase_txns.front(), 0, 1, coinbaseKey,
        GetScriptForDestination(WitnessV0KeyHash{coinbaseKey.GetPubKey()}),
        m_coinbase_txns.front()->vout[0].nValue - 10000, /*submit=*/false)};
    const auto proof{uint256S("d1")};
    const auto pending{MempoolMintPlaceholder(proof, COutPoint{uint256S("d0"), 0})};
    const auto child{MempoolMintChild(pending)};
    CBlockIndex* disconnected_tip;
    {
        LOCK2(cs_main, pool.cs);
        disconnected_tip = m_node.chainman->ActiveTip();
        BOOST_REQUIRE_EQUAL(disconnected_tip->nHeight, 101);
        const auto accepted{m_node.chainman->ProcessTransaction(MakeTransactionRef(ordinary))};
        BOOST_REQUIRE_MESSAGE(accepted.m_result_type == MempoolAcceptResult::ResultType::VALID,
                              accepted.m_state.ToString());
        BOOST_REQUIRE(pool.addUnchecked(TestMemPoolEntryHelper{}.Time(Now<NodeSeconds>()).FromTx(pending)));
        BOOST_REQUIRE(pool.addUnchecked(TestMemPoolEntryHelper{}.Time(Now<NodeSeconds>()).FromTx(child)));
        BOOST_CHECK_EQUAL(setMintTxsMempool.count(proof), 1U);
    }

    // Marking an inactive sibling performs empty reconciliation but does not
    // roll back branch state, so it must preserve pending mint ownership.
    CBlockHeader inactive_header{disconnected_tip->GetBlockHeader()};
    ++inactive_header.nTime;
    inactive_header.nNonce = 0;
    while (!CheckProofOfWork(inactive_header.GetHash(), inactive_header.nBits,
                            m_node.chainman->GetConsensus())) {
        ++inactive_header.nNonce;
    }
    BlockValidationState header_state;
    BOOST_REQUIRE_MESSAGE(m_node.chainman->ProcessNewBlockHeaders(
        {inactive_header}, /*min_pow_checked=*/true, header_state), header_state.ToString());
    {
        LOCK(cs_main);
        auto* inactive{m_node.chainman->m_blockman.LookupBlockIndex(inactive_header.GetHash())};
        BOOST_REQUIRE(inactive != nullptr);
        BlockValidationState conflict_state;
        BOOST_REQUIRE_MESSAGE(chainstate.MarkConflictingBlock(conflict_state, inactive),
                              conflict_state.ToString());
        BOOST_CHECK(m_node.chainman->ActiveTip() == disconnected_tip);
        LOCK(pool.cs);
        BOOST_REQUIRE_EQUAL(pool.size(), 3U);
        BOOST_CHECK_EQUAL(setMintTxsMempool.count(proof), 1U);
    }
    BlockValidationState state;
    BOOST_REQUIRE_MESSAGE(chainstate.InvalidateBlock(state, disconnected_tip), state.ToString());
    {
        LOCK2(cs_main, pool.cs);
        BOOST_REQUIRE_EQUAL(m_node.chainman->ActiveHeight(), 100);
        BOOST_REQUIRE_EQUAL(pool.size(), 1U);
        BOOST_REQUIRE(pool.exists(GenTxid::Txid(ordinary.GetHash())));
        BOOST_REQUIRE_EQUAL(setMintTxsMempool.count(proof), 0U);

        // Only the legitimate ordinary transaction reaches the real assembler.
        const auto block_template{node::BlockAssembler{chainstate, &pool}.CreateNewBlock(CScript{} << OP_TRUE)};
        BOOST_REQUIRE_EQUAL(block_template->block.vtx.size(), 2U);
        BOOST_CHECK(block_template->block.vtx[1]->GetHash() == ordinary.GetHash());

        // Repeated reconciliation and reservation reuse remain consistent.
        BOOST_REQUIRE(pool.addUnchecked(TestMemPoolEntryHelper{}.Time(Now<NodeSeconds>()).FromTx(pending)));
        pool.RemoveMintTransactionsForReorg();
        pool.RemoveMintTransactionsForReorg();
        BOOST_CHECK_EQUAL(setMintTxsMempool.count(proof), 0U);
        BOOST_CHECK_EQUAL(pool.size(), 1U);
    }
}

BOOST_AUTO_TEST_CASE(syscoin_mint_compares_roots_before_proof_parsing)
{
    auto previous_roots_db = std::move(pnevmtxrootsdb);
    auto previous_mint_db = std::move(pnevmtxmintdb);
    pnevmtxrootsdb = std::make_unique<CNEVMTxRootsDB>(DBParams{
        .path = "mint_root_order",
        .cache_bytes = static_cast<size_t>(1 << 20),
        .memory_only = true,
        .wipe_data = true});
    pnevmtxmintdb = std::make_unique<CNEVMMintedTxDB>(DBParams{
        .path = "mint_root_order_txs",
        .cache_bytes = static_cast<size_t>(1 << 20),
        .memory_only = true,
        .wipe_data = true});

    const uint256 block_hash = uint256S("01");
    NEVMTxRoot stored_roots;
    stored_roots.nTxRoot = uint256S("02");
    stored_roots.nReceiptRoot = uint256S("03");
    pnevmtxrootsdb->FlushDataToCache({{block_hash, stored_roots}});

    CMintSyscoin mint;
    mint.nBlockHash = block_hash;
    mint.nTxRoot = uint256S("04");
    mint.nReceiptRoot = stored_roots.nReceiptRoot;
    // Empty parent-node buffers are deliberately invalid RLP. Root mismatch must win.
    TxValidationState state;
    NEVMMintTxSet mint_txs;
    uint64_t asset_guid{0};
    CAmount amount{0};
    std::string address;
    BOOST_CHECK(!CheckSyscoinMintInternal(
        mint, state, true, false, /*nHeight=*/0, mint_txs, asset_guid, amount, address));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "mint-mismatching-txroot");

    mint.nTxRoot = stored_roots.nTxRoot;
    mint.vchTxParentNodes = {0xc1, 0xc0};
    mint.posTx = 1;
    mint.vchReceiptParentNodes = {0xc1, 0xc0};
    mint.posReceipt = 1;
    const dev::bytes invalid_tx_value{0xc0};
    const dev::h256 invalid_tx_hash = dev::sha3(
        dev::bytesConstRef(invalid_tx_value.data(), invalid_tx_value.size()));
    std::vector<unsigned char> invalid_tx_hash_bytes = invalid_tx_hash.asBytes();
    std::reverse(invalid_tx_hash_bytes.begin(), invalid_tx_hash_bytes.end());
    mint.nTxHash = uint256S(HexStr(invalid_tx_hash_bytes));
    TxValidationState proof_state;
    BOOST_CHECK(!CheckSyscoinMintInternal(
        mint, proof_state, true, false, /*nHeight=*/0, mint_txs, asset_guid, amount, address));
    BOOST_CHECK_EQUAL(proof_state.GetRejectReason(), "mint-verify-receipt-proof");

    pnevmtxmintdb->FlushDataToCache({mint.nTxHash});
    TxValidationState replay_state;
    BOOST_CHECK(!CheckSyscoinMintInternal(
        mint, replay_state, true, false, /*nHeight=*/0, mint_txs, asset_guid, amount, address));
    BOOST_CHECK_EQUAL(replay_state.GetRejectReason(), "mint-exists");

    mint.nTxHash = uint256S("01");
    TxValidationState forged_hash_state;
    BOOST_CHECK(!CheckSyscoinMintInternal(
        mint, forged_hash_state, true, false, /*nHeight=*/0, mint_txs, asset_guid, amount, address));
    BOOST_CHECK_EQUAL(forged_hash_state.GetRejectReason(), "mint-verify-tx-hash");

    pnevmtxrootsdb = std::move(previous_roots_db);
    pnevmtxmintdb = std::move(previous_mint_db);
}

BOOST_AUTO_TEST_CASE(syscoin_mint_canonical_receipt_activation)
{
    auto previous_roots_db = std::move(pnevmtxrootsdb);
    auto previous_mint_db = std::move(pnevmtxmintdb);
    pnevmtxrootsdb = std::make_unique<CNEVMTxRootsDB>(DBParams{
        .path = "mint_canonical_roots",
        .cache_bytes = static_cast<size_t>(1 << 20),
        .memory_only = true,
        .wipe_data = true});
    pnevmtxmintdb = std::make_unique<CNEVMMintedTxDB>(DBParams{
        .path = "mint_canonical_txs",
        .cache_bytes = static_cast<size_t>(1 << 20),
        .memory_only = true,
        .wipe_data = true});

    const dev::bytes manager = Params().GetConsensus().vchSyscoinVaultManagerLegacy;
    const dev::bytes freeze_topic = Params().GetConsensus().vchTokenFreezeMethod;
    dev::bytes guid_topic(32, 0);
    guid_topic[0] = 1; // Legacy ignores these high bits.
    guid_topic[31] = 1;
    dev::RLPStream topics(4);
    topics.append(freeze_topic);
    topics.append(guid_topic);
    topics.append(dev::bytes{1}); // Legacy does not inspect the freezer topic shape.
    topics.append(dev::bytes{});  // Legacy accepts additional topics.

    const WitnessV0KeyHash destination{uint160(ParseHex("0100000000000000000000000000000000000000"))};
    const std::string witness{EncodeDestination(destination)};
    dev::bytes event_data(96 + ((witness.size() + 31) & ~size_t{31}), 0);
    event_data[31] = 1; // amount
    event_data[32] = 1; // Legacy ignores the offset's high bits.
    event_data[63] = 64;
    event_data[64] = 1; // Legacy ignores the length's high bits.
    event_data[95] = witness.size();
    std::copy(witness.begin(), witness.end(), event_data.begin() + 96);

    dev::RLPStream log(4);
    log.append(manager);
    log.appendRaw(topics.out());
    log.append(event_data);
    log.append(dev::bytes{}); // Legacy accepts additional log fields.
    dev::RLPStream logs(1);
    logs.appendRaw(log.out());
    dev::RLPStream receipt(4);
    receipt.append(1U);
    receipt.append(0U);
    receipt.append(dev::bytes(256, 0));
    receipt.appendRaw(logs.out());
    const dev::bytes receipt_value = receipt.out();

    const uint64_t chain_id = Params().GetConsensus().nNEVMChainID;
    dev::RLPStream eth_tx(9);
    eth_tx.append(0U);
    eth_tx.append(0U);
    eth_tx.append(0U);
    eth_tx.append(manager);
    eth_tx.append(0U);
    eth_tx.append(dev::bytes{});
    eth_tx.append(static_cast<unsigned>(chain_id * 2 + 35));
    eth_tx.append(0U);
    eth_tx.append(0U);
    const dev::bytes tx_value = eth_tx.out();

    auto make_proof = [](const dev::bytes& value, uint16_t& value_pos, uint256& root) {
        dev::RLPStream leaf(2);
        leaf.append(dev::bytes{0x20}); // Leaf with an empty remaining nibble path.
        leaf.append(value);
        const dev::bytes leaf_data = leaf.out();
        dev::RLPStream parents(1);
        parents.appendRaw(leaf_data);
        const dev::bytes parent_data = parents.out();
        const auto value_it = std::search(parent_data.begin(), parent_data.end(), value.begin(), value.end());
        BOOST_REQUIRE(value_it != parent_data.end());
        value_pos = static_cast<uint16_t>(std::distance(parent_data.begin(), value_it));
        const dev::bytes root_bytes = dev::sha3(
            dev::bytesConstRef(leaf_data.data(), leaf_data.size())).asBytes();
        std::copy(root_bytes.begin(), root_bytes.end(), root.begin());
        return std::vector<unsigned char>(parent_data.begin(), parent_data.end());
    };

    CMintSyscoin mint;
    mint.nBlockHash = uint256S("11");
    mint.vchReceiptParentNodes = make_proof(receipt_value, mint.posReceipt, mint.nReceiptRoot);
    mint.vchTxParentNodes = make_proof(tx_value, mint.posTx, mint.nTxRoot);
    const dev::h256 tx_hash = dev::sha3(
        dev::bytesConstRef(tx_value.data(), tx_value.size()));
    std::vector<unsigned char> tx_hash_bytes = tx_hash.asBytes();
    std::reverse(tx_hash_bytes.begin(), tx_hash_bytes.end());
    mint.nTxHash = uint256S(HexStr(tx_hash_bytes));
    pnevmtxrootsdb->FlushDataToCache({{mint.nBlockHash, {mint.nTxRoot, mint.nReceiptRoot}}});

    NEVMMintTxSet mint_txs;
    uint64_t asset_guid{0};
    CAmount amount{0};
    std::string address;
    TxValidationState legacy_state;
    BOOST_CHECK(CheckSyscoinMintInternal(
        mint, legacy_state, true, false, /*nHeight=*/0, mint_txs, asset_guid, amount, address));
    BOOST_CHECK_EQUAL(asset_guid, 1U);
    BOOST_CHECK_EQUAL(amount, 1);
    BOOST_CHECK_EQUAL(address, witness);

    TxValidationState canonical_state;
    BOOST_CHECK(!CheckSyscoinMintInternal(
        mint, canonical_state, true, true, /*nHeight=*/0, mint_txs, asset_guid, amount, address));
    BOOST_CHECK_EQUAL(canonical_state.GetRejectReason(), "mint-log-invalid-field-count");

    mint.voutAssets.emplace_back(1, std::vector<CAssetOutValue>{{0, 1}});
    std::vector<unsigned char> mint_data;
    mint.SerializeData(mint_data);
    CMutableTransaction mint_mtx;
    mint_mtx.nVersion = SYSCOIN_TX_VERSION_ALLOCATION_MINT;
    mint_mtx.vout.emplace_back(0, GetScriptForDestination(destination));
    mint_mtx.vout.emplace_back(0, CScript() << OP_RETURN << mint_data);
    mint_mtx.LoadAssets();
    const CTransaction mint_tx(mint_mtx);

    for (const bool just_check : {false, true}) {
        NEVMMintTxSet reservations;
        CAssetsMap assets_in;
        CAssetsMap assets_out{{1, 2}};
        TxValidationState output_state;
        BOOST_CHECK(!CheckSyscoinMint(mint_tx, mint_tx.GetHash(), output_state, 0,
                                     just_check, reservations, assets_in, assets_out));
        BOOST_CHECK_EQUAL(output_state.GetRejectReason(), "mint-output-mismatch");
        BOOST_CHECK(reservations.empty());

        assets_out = {{1, 1}};
        TxValidationState accepted_state;
        BOOST_CHECK(CheckSyscoinMint(mint_tx, mint_tx.GetHash(), accepted_state, 0,
                                    just_check, reservations, assets_in, assets_out));
        BOOST_CHECK_EQUAL(reservations.size(), 1U);
        BOOST_CHECK_EQUAL(reservations.count(mint.nTxHash), 1U);
        BOOST_CHECK(!pnevmtxmintdb->ExistsTx(mint.nTxHash));

        assets_out = {{1, 1}};
        TxValidationState duplicate_state;
        BOOST_CHECK(!CheckSyscoinMint(mint_tx, mint_tx.GetHash(), duplicate_state, 0,
                                     just_check, reservations, assets_in, assets_out));
        BOOST_CHECK_EQUAL(duplicate_state.GetResult(), TxValidationResult::TX_MINT_DUPLICATE);
        BOOST_CHECK_EQUAL(reservations.size(), 1U);
    }

    pnevmtxrootsdb = std::move(previous_roots_db);
    pnevmtxmintdb = std::move(previous_mint_db);
}

BOOST_AUTO_TEST_CASE(syscoin_mint_typed_transaction_schemas)
{
    auto previous_roots_db = std::move(pnevmtxrootsdb);
    auto previous_mint_db = std::move(pnevmtxmintdb);
    pnevmtxrootsdb = std::make_unique<CNEVMTxRootsDB>(DBParams{
        .path = "mint_typed_roots",
        .cache_bytes = static_cast<size_t>(1 << 20),
        .memory_only = true,
        .wipe_data = true});
    pnevmtxmintdb = std::make_unique<CNEVMMintedTxDB>(DBParams{
        .path = "mint_typed_txs",
        .cache_bytes = static_cast<size_t>(1 << 20),
        .memory_only = true,
        .wipe_data = true});

    const dev::bytes manager = Params().GetConsensus().vchSyscoinVaultManagerLegacy;
    const dev::bytes freeze_topic = Params().GetConsensus().vchTokenFreezeMethod;
    dev::bytes guid_topic(32, 0);
    guid_topic[31] = 1;
    dev::bytes freezer_topic(32, 0);
    freezer_topic[31] = 1;
    dev::RLPStream topics(3);
    topics.append(freeze_topic);
    topics.append(guid_topic);
    topics.append(freezer_topic);

    const std::string witness{"abc"};
    dev::bytes event_data(128, 0);
    event_data[31] = 1;
    event_data[63] = 64;
    event_data[95] = witness.size();
    std::copy(witness.begin(), witness.end(), event_data.begin() + 96);

    dev::RLPStream log(3);
    log.append(manager);
    log.appendRaw(topics.out());
    log.append(event_data);
    dev::RLPStream logs(1);
    logs.appendRaw(log.out());
    dev::RLPStream receipt(4);
    receipt.append(1U);
    receipt.append(0U);
    receipt.append(dev::bytes(256, 0));
    receipt.appendRaw(logs.out());
    const dev::bytes receipt_value = receipt.out();

    const uint64_t chain_id = Params().GetConsensus().nNEVMChainID;
    const dev::RLPStream empty_list(0);
    dev::RLPStream type1_tx(11);
    type1_tx.append(chain_id);
    type1_tx.append(0U);
    type1_tx.append(0U);
    type1_tx.append(0U);
    type1_tx.append(manager);
    type1_tx.append(0U);
    type1_tx.append(dev::bytes{});
    type1_tx.appendRaw(empty_list.out());
    type1_tx.append(0U);
    type1_tx.append(0U);
    type1_tx.append(0U);
    const dev::bytes type1_value = type1_tx.out();

    dev::RLPStream type2_tx(12);
    type2_tx.append(chain_id);
    type2_tx.append(0U);
    type2_tx.append(0U);
    type2_tx.append(0U);
    type2_tx.append(0U);
    type2_tx.append(manager);
    type2_tx.append(0U);
    type2_tx.append(dev::bytes{});
    type2_tx.appendRaw(empty_list.out());
    type2_tx.append(0U);
    type2_tx.append(0U);
    type2_tx.append(0U);
    const dev::bytes type2_value = type2_tx.out();

    auto make_proof = [](const dev::bytes& value,
                         const std::optional<uint8_t>& envelope_type,
                         uint16_t& value_pos,
                         uint256& root) {
        dev::bytes trie_value;
        if (envelope_type.has_value()) {
            trie_value.push_back(*envelope_type);
        }
        trie_value.insert(trie_value.end(), value.begin(), value.end());

        dev::RLPStream leaf(2);
        leaf.append(dev::bytes{0x20});
        leaf.append(trie_value);
        const dev::bytes leaf_data = leaf.out();
        dev::RLPStream parents(1);
        parents.appendRaw(leaf_data);
        const dev::bytes parent_data = parents.out();
        const auto value_it = std::search(
            parent_data.begin(), parent_data.end(), value.begin(), value.end());
        BOOST_REQUIRE(value_it != parent_data.end());
        value_pos = static_cast<uint16_t>(
            std::distance(parent_data.begin(), value_it));
        const dev::bytes root_bytes = dev::sha3(
            dev::bytesConstRef(leaf_data.data(), leaf_data.size())).asBytes();
        std::copy(root_bytes.begin(), root_bytes.end(), root.begin());
        return std::vector<unsigned char>(parent_data.begin(), parent_data.end());
    };

    auto check = [&](const dev::bytes& tx_value,
                     uint8_t tx_type,
                     uint8_t receipt_type,
                     bool expected,
                     const std::string& reason = "") {
        CMintSyscoin mint;
        mint.nBlockHash = uint256S("22");
        mint.vchReceiptParentNodes = make_proof(
            receipt_value, receipt_type, mint.posReceipt, mint.nReceiptRoot);
        mint.vchTxParentNodes = make_proof(
            tx_value, tx_type, mint.posTx, mint.nTxRoot);
        const dev::h256 tx_hash = dev::sha3(
            dev::bytesConstRef(tx_value.data(), tx_value.size()));
        std::vector<unsigned char> tx_hash_bytes = tx_hash.asBytes();
        std::reverse(tx_hash_bytes.begin(), tx_hash_bytes.end());
        mint.nTxHash = uint256S(HexStr(tx_hash_bytes));
        pnevmtxrootsdb->FlushDataToCache(
            {{mint.nBlockHash, {mint.nTxRoot, mint.nReceiptRoot}}});

        NEVMMintTxSet mint_txs;
        uint64_t asset_guid{0};
        CAmount amount{0};
        std::string address;
        TxValidationState state;
        BOOST_CHECK_EQUAL(CheckSyscoinMintInternal(
            mint, state, true, true, /*nHeight=*/0, mint_txs, asset_guid, amount, address), expected);
        if (expected) {
            BOOST_CHECK_EQUAL(asset_guid, 1U);
            BOOST_CHECK_EQUAL(amount, 1);
            BOOST_CHECK_EQUAL(address, witness);
        } else {
            BOOST_CHECK_EQUAL(state.GetRejectReason(), reason);
        }
    };

    check(type1_value, 1, 1, true);
    check(type2_value, 2, 2, true);
    check(type1_value, 2, 2, false, "mint-unsupported-tx-format");
    check(type1_value, 1, 2, false, "mint-envelope-type-mismatch");
    check(type1_value, 3, 3, false, "mint-unsupported-tx-format");
    check(type1_value, 0x7f, 0x7f, false, "mint-unsupported-tx-format");

    pnevmtxrootsdb = std::move(previous_roots_db);
    pnevmtxmintdb = std::move(previous_mint_db);
}

BOOST_AUTO_TEST_CASE(syscoin_mint_database_read_errors_are_retryable)
{
    struct FaultRootsDB : CNEVMTxRootsDB {
        using CNEVMTxRootsDB::CNEVMTxRootsDB;
        bool fail_reads{false};
        size_t disk_reads{0};
        bool ReadTxRootsFromDisk(const uint256& hash, NEVMTxRoot& roots) override
        {
            ++disk_reads;
            if (fail_reads) throw dbwrapper_error("injected NEVM roots read failure");
            return CNEVMTxRootsDB::ReadTxRootsFromDisk(hash, roots);
        }
    };
    struct FaultMintDB : CNEVMMintedTxDB {
        using CNEVMMintedTxDB::CNEVMMintedTxDB;
        bool fail_reads{false};
        size_t disk_reads{0};
        bool ExistsTxOnDisk(const uint256& hash) override
        {
            ++disk_reads;
            if (fail_reads) throw dbwrapper_error("injected NEVM mint read failure");
            return CNEVMMintedTxDB::ExistsTxOnDisk(hash);
        }
    };
    struct RestoreDatabases {
        std::unique_ptr<CNEVMTxRootsDB> roots{std::move(pnevmtxrootsdb)};
        std::unique_ptr<CNEVMMintedTxDB> mints{std::move(pnevmtxmintdb)};
        ~RestoreDatabases()
        {
            pnevmtxrootsdb = std::move(roots);
            pnevmtxmintdb = std::move(mints);
        }
    } restore_databases;
    auto roots = std::make_unique<FaultRootsDB>(DBParams{
        .path = "mint_read_error_roots", .cache_bytes = 1 << 20,
        .memory_only = true, .wipe_data = true});
    auto mints = std::make_unique<FaultMintDB>(DBParams{
        .path = "mint_read_error_txs", .cache_bytes = 1 << 20,
        .memory_only = true, .wipe_data = true});
    auto* const roots_db{roots.get()};
    auto* const mint_db{mints.get()};
    pnevmtxrootsdb = std::move(roots);
    pnevmtxmintdb = std::move(mints);

    const auto& params{Params().GetConsensus()};
    const uint32_t height = std::max(params.nNexusStartBlock, params.nCLReceiptStartBlock);
    const WitnessV0KeyHash destination{uint160{}};
    auto fixture{MakeValidNEVMMintFixture(params, height, destination, uint256S("db01"))};
    fixture.tx.vin.emplace_back(COutPoint{uint256S("db02"), 0});
    const CTransaction tx{fixture.tx};
    const auto& mint{fixture.mint};
    const NEVMTxRootMap valid_roots{{mint.nBlockHash, {mint.nTxRoot, mint.nReceiptRoot}}};
    roots_db->FlushDataToCache(valid_roots);
    BOOST_REQUIRE(roots_db->FlushCacheToDisk()); // Force the injected disk-read seam.
    const NEVMMintTxSet initial_reservations{uint256S("db03")};
    const auto initial_global_mints{WITH_LOCK(cs_main, return setMintTxsMempool)};
    const CAssetsMap initial_outputs{{1, 1}};

    for (const bool just_check : {false, true}) {
        for (const bool roots_failure : {true, false}) {
            BOOST_TEST_CONTEXT("just_check=" << just_check << " roots_failure=" << roots_failure) {
                NEVMMintTxSet reservations{initial_reservations};
                CAssetsMap assets_in;
                CAssetsMap assets_out{initial_outputs};
                roots_db->fail_reads = roots_failure;
                mint_db->fail_reads = !roots_failure;
                const size_t root_reads{roots_db->disk_reads};
                const size_t mint_reads{mint_db->disk_reads};
                TxValidationState failed_state;
                BOOST_CHECK(!CheckSyscoinInputs(params, tx, tx.GetHash(), failed_state,
                    height, just_check, reservations, assets_in, assets_out));
                BOOST_CHECK(failed_state.IsError());
                BOOST_CHECK(!failed_state.IsInvalid());
                BOOST_CHECK_EQUAL(failed_state.GetResult(), TxValidationResult::TX_RESULT_UNSET);
                BOOST_CHECK_EQUAL(failed_state.GetRejectReason(), roots_failure
                    ? "injected NEVM roots read failure" : "injected NEVM mint read failure");
                BOOST_CHECK_EQUAL(roots_db->disk_reads, root_reads + 1);
                BOOST_CHECK_EQUAL(mint_db->disk_reads, mint_reads + (roots_failure ? 0 : 1));
                BOOST_CHECK(reservations == initial_reservations);
                BOOST_CHECK(assets_in.empty());
                BOOST_CHECK(assets_out == initial_outputs);
                BOOST_CHECK(WITH_LOCK(cs_main, return setMintTxsMempool == initial_global_mints));

                roots_db->fail_reads = false;
                mint_db->fail_reads = false;
                BOOST_CHECK(!mint_db->ExistsTx(mint.nTxHash));
                BOOST_REQUIRE(mint_db->FlushCacheToDisk());
                BOOST_CHECK(!mint_db->Exists(mint.nTxHash));

                // The identical proof and caller-owned state succeed as soon as
                // the local read fault is removed, including check-only calls.
                TxValidationState retry_state;
                BOOST_CHECK_MESSAGE(CheckSyscoinInputs(params, tx, tx.GetHash(), retry_state,
                    height, just_check, reservations, assets_in, assets_out), retry_state.ToString());
                BOOST_CHECK(retry_state.IsValid());
                BOOST_CHECK_EQUAL(reservations.size(), initial_reservations.size() + 1);
                BOOST_CHECK_EQUAL(reservations.count(mint.nTxHash), 1U);
                BOOST_CHECK(assets_in.empty());
                BOOST_CHECK(assets_out.empty());
                BOOST_CHECK(!mint_db->ExistsTx(mint.nTxHash));
                BOOST_CHECK(WITH_LOCK(cs_main, return setMintTxsMempool == initial_global_mints));
            }
        }
    }

    const auto check_invalid = [&](const CTransaction& invalid_tx, const std::string& reason) {
        for (const bool just_check : {false, true}) {
            NEVMMintTxSet reservations{initial_reservations};
            CAssetsMap assets_in;
            CAssetsMap assets_out{initial_outputs};
            TxValidationState state;
            BOOST_CHECK(!CheckSyscoinInputs(params, invalid_tx, invalid_tx.GetHash(), state,
                height, just_check, reservations, assets_in, assets_out));
            BOOST_CHECK(state.IsInvalid());
            BOOST_CHECK(!state.IsError());
            BOOST_CHECK_EQUAL(state.GetResult(), just_check
                ? TxValidationResult::TX_CONSENSUS : TxValidationResult::TX_CONFLICT);
            BOOST_CHECK_EQUAL(state.GetRejectReason(), reason);
            BOOST_CHECK(reservations == initial_reservations);
            BOOST_CHECK(assets_in.empty());
            BOOST_CHECK(assets_out == initial_outputs);
            BOOST_CHECK(WITH_LOCK(cs_main, return setMintTxsMempool == initial_global_mints));
        }
    };

    // A normal missing read and a positive consumed-transfer lookup retain
    // their consensus-invalid classification.
    BOOST_REQUIRE(roots_db->FlushErase({mint.nBlockHash}));
    check_invalid(tx, "mint-txroot-missing");
    roots_db->FlushDataToCache(valid_roots);
    BOOST_REQUIRE(roots_db->FlushCacheToDisk());
    mint_db->FlushDataToCache({mint.nTxHash});
    BOOST_REQUIRE(mint_db->FlushCacheToDisk());
    check_invalid(tx, "mint-exists");
    BOOST_REQUIRE(mint_db->FlushErase({mint.nTxHash}));

    CMintSyscoin invalid_proof{tx};
    invalid_proof.vchTxPath = {0x01}; // The committed leaf has an empty nibble path.
    std::vector<unsigned char> payload;
    invalid_proof.SerializeData(payload);
    auto invalid_mtx{fixture.tx};
    invalid_mtx.vout.back().scriptPubKey = CScript{} << OP_RETURN << payload;
    invalid_mtx.LoadAssets();
    check_invalid(CTransaction{invalid_mtx}, "mint-verify-receipt-proof");

    // A malformed RLP exception still describes invalid supplied proof data.
    CMintSyscoin malformed_proof{tx};
    malformed_proof.posReceipt = 0;
    malformed_proof.vchReceiptParentNodes = {0x81}; // Truncated one-byte RLP string.
    malformed_proof.SerializeData(payload);
    invalid_mtx.vout.back().scriptPubKey = CScript{} << OP_RETURN << payload;
    invalid_mtx.LoadAssets();
    check_invalid(CTransaction{invalid_mtx}, "BadRLP");
    BOOST_CHECK(!mint_db->ExistsTx(mint.nTxHash));
}

namespace {
CMutableTransaction MakeOutboundBurn(const std::vector<COutPoint>& inputs, uint64_t asset, CAmount amount, const CTxOut& change)
{
    CBurnSyscoin burn;
    burn.voutAssets.emplace_back(asset, std::vector<CAssetOutValue>{{1, static_cast<uint64_t>(amount)}});
    burn.vchNEVMAddress.assign(20, 1);
    std::vector<unsigned char> payload;
    burn.SerializeData(payload);
    CMutableTransaction tx;
    tx.nVersion = SYSCOIN_TX_VERSION_ALLOCATION_BURN_TO_NEVM;
    for (const auto& prevout : inputs) tx.vin.emplace_back(prevout);
    tx.vout = {change, CTxOut{0, CScript{} << OP_RETURN << payload}};
    tx.LoadAssets();
    return tx;
}

struct NEVMBurnChainSetup : TestChain100Setup {
    NEVMBurnChainSetup()
        : TestChain100Setup{ChainType::REGTEST, {"-pqpreparationheight=550", "-pqactivationheight=1442",
              "-pqchainlockepochorigin=1440", "-pqregistrationcutoffblocks=144", "-pqfuturehorizonepochs=8",
              "-clreceiptstartheight=550", "-checkmempool=1"}} {}
};
} // namespace

BOOST_AUTO_TEST_CASE(shrincs_preparation_phase)
{
    constexpr int disabled{std::numeric_limits<int>::max()};
    constexpr unsigned shrincs_flags{SCRIPT_VERIFY_SHRINCS_PAYMENT | SCRIPT_VERIFY_SHRINCS_OWNER | SCRIPT_VERIFY_P2MR_TYPED_SENTRY};
    for (const auto chain : {ChainType::MAIN, ChainType::TESTNET, ChainType::SIGNET, ChainType::REGTEST}) {
        ArgsManager args;
        const auto params{CreateChainParams(args, chain)->GetConsensus()};
        BOOST_CHECK_EQUAL(p2mr::ShrincsPreparationStart(params), disabled);
        BOOST_CHECK_EQUAL(p2mr::PaymentVerificationFlagsAtHeight(params, disabled), 0U);
    }

    auto params{Params().GetConsensus()};
    constexpr int P{10}, A{2305};
    params.DIP0003Height = 9;
    params.SegwitHeight = 8;
    params.nPQPreparationHeight = P;
    params.nPQActivationHeight = A;
    params.nPQChainLockEpochOrigin = 1440;
    params.nPQRegistrationCutoffBlocks = 288;
    params.nPQFutureHorizonEpochs = 8;
    BOOST_CHECK_EQUAL(p2mr::ShrincsPreparationStart(params), P);
    BOOST_CHECK_EQUAL(p2mr::PaymentVerificationFlagsAtHeight(params, P - 1), 0U);
    BOOST_CHECK_EQUAL(p2mr::PaymentVerificationFlagsAtHeight(params, P), shrincs_flags);
    BOOST_CHECK_EQUAL(p2mr::ExtraPaymentVerificationFlags(params, P - 2), 0U);
    BOOST_CHECK_EQUAL(p2mr::ExtraPaymentVerificationFlags(params, P - 1), shrincs_flags);
    BOOST_CHECK_EQUAL(p2mr::ExtraPaymentVerificationFlags(params, -1), 0U);
    BOOST_CHECK_EQUAL(p2mr::ExtraPaymentVerificationFlags(params, disabled), 0U);

    // Preparation enables the SHRINCS suites without changing the provider era.
    BOOST_CHECK(Consensus::CheckPQLegacyReplay(params, A - 1) == Consensus::PQLegacyReplayResult::ALLOWED);
    BOOST_CHECK(Consensus::CheckPQLegacyReplay(params, A) == Consensus::PQLegacyReplayResult::RETIRED);
    BOOST_CHECK_EQUAL(p2mr::PaymentVerificationFlagsAtHeight(params, A - 1), shrincs_flags);
    BOOST_CHECK_EQUAL(p2mr::PaymentVerificationFlagsAtHeight(params, A), shrincs_flags);
    BOOST_CHECK(!Consensus::IsPQProviderMempoolTransitionTip(params, A - 2));
    BOOST_CHECK(Consensus::IsPQProviderMempoolTransitionTip(params, A - 1));

    // The registry admits the version-2 format on the same derived boundary.
    // Finality isn't required to opt in during preparation.
    params.nPQActivationHeight = disabled;
    llmq::pq::PQRegistryConfig registry;
    BOOST_REQUIRE(llmq::pq::GetPQRegistryConfig(params, registry) == llmq::pq::PQRegistryDeploymentResult::VALID);
    BOOST_CHECK_EQUAL(registry.shrincs_preparation_start, P);
    BOOST_CHECK_EQUAL(p2mr::PaymentVerificationFlagsAtHeight(params, P), shrincs_flags);

    params.SegwitHeight = P + 2;
    BOOST_CHECK_EQUAL(p2mr::PaymentVerificationFlagsAtHeight(params, P + 1), 0U);
    BOOST_CHECK_EQUAL(p2mr::PaymentVerificationFlagsAtHeight(params, P + 2), shrincs_flags);
    BOOST_REQUIRE(llmq::pq::GetPQRegistryConfig(params, registry) == llmq::pq::PQRegistryDeploymentResult::VALID);
    BOOST_CHECK_EQUAL(registry.shrincs_preparation_start, P + 2);
    params.SegwitHeight = disabled;
    BOOST_CHECK_EQUAL(p2mr::PaymentVerificationFlagsAtHeight(params, A), 0U);
}

BOOST_AUTO_TEST_CASE(nevm_burn_payment_opening)
{
    auto params{Params().GetConsensus()};
    const int activation{600};
    params.nPQActivationHeight = activation;
    params.nPQPreparationHeight = activation - 10;
    const auto& genesis{params.hashGenesisBlock};
    const llmq::pq::test::OwnerKey key{12};
    const COutPoint prevout{uint256::ONEV, 1};
    const auto burn{MakeOutboundBurn({prevout}, params.nSYSXAsset, CENT, CTxOut{CENT, CScript{} << OP_TRUE})};
    const auto check_inputs = [&](const CMutableTransaction& spend, const CTxOut& coin, int height) {
        CCoinsView base;
        CCoinsViewCache view{&base};
        view.AddCoin(prevout, Coin{coin, 1, false}, false);
        CAssetsMap assets_in, assets_out;
        CAmount fee;
        TxValidationState state;
        const bool valid{Consensus::CheckTxInputs(CTransaction{spend}, state, view, height, fee, assets_in, assets_out, params)};
        if (!valid) BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-nevm-burn-payment-input");
        return valid;
    };
    const auto verify_script = [&](const CMutableTransaction& spend, const CTxOut& coin) {
        const CTransaction tx{spend};
        PrecomputedTransactionData data;
        data.Init(tx, {coin});
        const TransactionSignatureChecker checker{&tx, 0, coin.nValue, data, MissingDataBehavior::FAIL};
        return VerifyScript(tx.vin[0].scriptSig, coin.scriptPubKey, &tx.vin[0].scriptWitness,
                            SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2MR |
                                p2mr::PaymentVerificationFlagsAtHeight(params, activation), checker, nullptr, &genesis);
    };

    for (const auto& [network, role] : {
             std::pair{genesis, p2mr::Role::PAYMENT}, std::pair{uint256::ONEV, p2mr::Role::PAYMENT},
             std::pair{genesis, p2mr::Role::COLLATERAL}, std::pair{genesis, p2mr::Role::OWNER},
             std::pair{genesis, p2mr::Role::VOTING}}) {
        CTxOut coin{2 * CENT, key.Output(network, role)};
        coin.assetInfo.nAsset = params.nSYSXAsset;
        coin.assetInfo.nValue = CENT;
        CMutableTransaction spend{burn};
        PrecomputedTransactionData data;
        data.Init(spend, {coin}, true);
        BOOST_REQUIRE(key.Spend(network, spend, 0, data, spend.vin[0].scriptWitness, role));
        BOOST_REQUIRE(verify_script(spend, coin));
        BOOST_CHECK(check_inputs(spend, coin, activation - 1));
        const bool payment{network == genesis && role == p2mr::Role::PAYMENT};
        BOOST_CHECK_EQUAL(check_inputs(spend, coin, activation), payment);
        BOOST_CHECK_EQUAL(check_inputs(spend, coin, activation + 1), payment);
        if (!payment) continue;

        // Even a matching root cannot turn an unrecognized payment suite
        // into a valid bridge opening.
        auto future_spend{spend};
        auto& future_stack{future_spend.vin[0].scriptWitness.stack};
        constexpr uint8_t future_leaf_version{0xc6};
        future_stack[3][0] = future_leaf_version | 1;
        const uint256 sibling{Span{future_stack[3]}.subspan(1)};
        const uint256 future_root{ComputeTapbranchHash(ComputeTapleafHash(future_leaf_version, future_stack[2]), sibling)};
        CTxOut future_coin{coin};
        future_coin.scriptPubKey = CScript{} << OP_2 << ToByteVector(future_root);
        BOOST_CHECK(verify_script(future_spend, future_coin));
        BOOST_CHECK(!check_inputs(future_spend, future_coin, activation));

        CTxOut other_root{coin};
        other_root.scriptPubKey.back() ^= 1;
        BOOST_CHECK(!check_inputs(spend, other_root, activation));
        auto malformed{spend};
        malformed.vin[0].scriptSig << OP_0;
        BOOST_CHECK(!check_inputs(malformed, coin, activation));
        for (size_t i{0}; i < spend.vin[0].scriptWitness.stack.size(); ++i) {
            malformed = spend;
            malformed.vin[0].scriptWitness.stack[i].pop_back();
            BOOST_CHECK(!check_inputs(malformed, coin, activation));
        }
        malformed = spend;
        malformed.vin[0].scriptWitness.stack.back().back() ^= 1;
        BOOST_CHECK(!check_inputs(malformed, coin, activation));
        malformed = spend;
        malformed.vin[0].scriptWitness.stack.emplace_back(1, ANNEX_TAG);
        BOOST_CHECK(!check_inputs(malformed, coin, activation));
        malformed = spend;
        malformed.vin[0].scriptWitness.stack.clear();
        BOOST_CHECK(!check_inputs(malformed, coin, activation));
    }

    // A native v2 tapscript opening can pass ordinary script verification
    // without the payment leaf. Exercise the same spend across the boundary.
    const CScript leaf{CScript{} << OP_TRUE};
    const uint256 sibling{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, CScript{} << OP_RETURN)};
    const uint256 root{ComputeTapbranchHash(ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, leaf), sibling)};
    CTxOut coin{2 * CENT, CScript{} << OP_2 << ToByteVector(root)};
    CMutableTransaction spend{burn};
    std::vector<unsigned char> control{TAPROOT_LEAF_TAPSCRIPT | 1};
    control.insert(control.end(), sibling.begin(), sibling.end());
    spend.vin[0].scriptWitness.stack = {{leaf.begin(), leaf.end()}, control};
    BOOST_REQUIRE(verify_script(spend, coin));
    BOOST_CHECK(check_inputs(spend, coin, activation)); // SYS-only prevout
    coin.assetInfo.nAsset = params.nSYSXAsset;
    coin.assetInfo.nValue = CENT;
    BOOST_CHECK(check_inputs(spend, coin, activation - 1));
    BOOST_CHECK(!check_inputs(spend, coin, activation));
    for (const int version : {2, SYSCOIN_TX_VERSION_SYSCOIN_BURN_TO_ALLOCATION,
                              SYSCOIN_TX_VERSION_ALLOCATION_BURN_TO_SYSCOIN, SYSCOIN_TX_VERSION_ALLOCATION_SEND}) {
        spend.nVersion = version;
        BOOST_CHECK(check_inputs(spend, coin, activation));
        BOOST_CHECK(verify_script(spend, coin));
    }
    params.nPQActivationHeight = std::numeric_limits<int>::max();
    spend.nVersion = SYSCOIN_TX_VERSION_ALLOCATION_BURN_TO_NEVM;
    BOOST_CHECK(check_inputs(spend, coin, params.nPQActivationHeight));
}

BOOST_FIXTURE_TEST_CASE(nevm_burn_payment_block_and_mempool, NEVMBurnChainSetup)
{
    auto& chainman{*m_node.chainman};
    auto& chainstate{chainman.ActiveChainstate()};
    const auto& params{chainman.GetConsensus()};
    mineBlocks(params.nPQActivationHeight - 2 - WITH_LOCK(cs_main, return chainman.ActiveHeight()));
    const llmq::pq::test::OwnerKey key{15};
    const auto payment{key.Output(params.hashGenesisBlock, p2mr::Role::PAYMENT)};
    const auto& coinbase{*m_coinbase_txns.front()};
    const CScript ecdsa{coinbase.vout[0].scriptPubKey};
    FillableSigningProvider keys;
    BOOST_REQUIRE(keys.AddKey(coinbaseKey));
    const auto sign_ecdsa = [&](CMutableTransaction& tx, unsigned int index, const CTxOut& coin) {
        SignatureData sigdata;
        BOOST_REQUIRE(SignSignature(keys, coin.scriptPubKey, tx, index, coin.nValue, SIGHASH_ALL, sigdata));
    };

    // Fund disjoint burns so the valid mixed-fee transaction survives both cutovers.
    const auto ecdsa_witness{GetScriptForDestination(WitnessV0KeyHash{coinbaseKey.GetPubKey()})};
    CAssetAllocation allocation;
    allocation.voutAssets.emplace_back(params.nSYSXAsset, std::vector<CAssetOutValue>{{0, CENT}, {1, CENT}, {2, CENT}});
    std::vector<unsigned char> payload;
    allocation.SerializeData(payload);
    CMutableTransaction funding;
    funding.nVersion = SYSCOIN_TX_VERSION_SYSCOIN_BURN_TO_ALLOCATION;
    funding.vin.emplace_back(coinbase.GetHash(), 0);
    funding.vout = {{CENT, payment}, {CENT, ecdsa_witness}, {CENT, payment}, {CENT, ecdsa_witness},
                    {3 * CENT, CScript{} << OP_RETURN << payload},
                    {coinbase.vout[0].nValue - 7 * CENT - 50'000, ecdsa}};
    funding.LoadAssets();
    sign_ecdsa(funding, 0, coinbase.vout[0]);
    const auto make_burn = [&](unsigned int pq_index, unsigned int ecdsa_index, CAmount amount) {
        auto tx{MakeOutboundBurn({{funding.GetHash(), pq_index}, {funding.GetHash(), ecdsa_index}},
                                 params.nSYSXAsset, amount, {2 * CENT - 50'000, ecdsa})};
        PrecomputedTransactionData data;
        data.Init(tx, {funding.vout[pq_index], funding.vout[ecdsa_index]}, true);
        BOOST_REQUIRE(key.Spend(params.hashGenesisBlock, tx, 0, data, tx.vin[0].scriptWitness, p2mr::Role::PAYMENT));
        sign_ecdsa(tx, 1, funding.vout[ecdsa_index]);
        return tx;
    };
    const auto good{make_burn(0, 3, CENT)};          // Payment asset plus ordinary SYS fee.
    const auto mixed{make_burn(2, 1, 2 * CENT)};    // Payment asset plus an ECDSA asset.
    CMutableTransaction child;
    child.vin.emplace_back(mixed.GetHash(), 0);
    child.vout.emplace_back(CENT, ecdsa);
    sign_ecdsa(child, 0, mixed.vout[0]);
    const auto admit = [&](const CMutableTransaction& tx) {
        LOCK(cs_main);
        return chainman.ProcessTransaction(MakeTransactionRef(tx));
    };
    const auto require_admitted = [&](const CMutableTransaction& tx) {
        const auto result{admit(tx)};
        BOOST_REQUIRE_MESSAGE(result.m_result_type == MempoolAcceptResult::ResultType::VALID, result.m_state.ToString());
    };
    const auto in_pool = [&](const CMutableTransaction& tx) { return m_node.mempool->exists(GenTxid::Txid(tx.GetHash())); };
    const auto check_block = [&](const std::vector<CMutableTransaction>& txs, std::string_view reason) {
        const CBlock block{CreateBlock(txs, ecdsa, chainstate)};
        LOCK(cs_main);
        BlockValidationState state;
        const bool valid{TestBlockValidity(state, chainman.GetParams(), chainstate, block, chainman.ActiveTip(), GetAdjustedTime)};
        BOOST_REQUIRE_MESSAGE(valid == reason.empty(), state.ToString());
        BOOST_CHECK_EQUAL(state.GetRejectReason(), reason);
    };

    require_admitted(funding);
    require_admitted(good);
    require_admitted(mixed);
    require_admitted(child);
    check_block({funding, mixed}, {});
    mineBlocks(1); // A - 1 becomes the tip, with the burns and their funding still unconfirmed.
    auto* predecessor{WITH_LOCK(cs_main, return chainman.ActiveTip())};
    BOOST_REQUIRE_EQUAL(predecessor->nHeight + 1, params.nPQActivationHeight);
    BOOST_CHECK(in_pool(funding));
    BOOST_CHECK(in_pool(good));
    BOOST_CHECK(!in_pool(mixed));
    BOOST_CHECK(!in_pool(child));
    BOOST_CHECK_EQUAL(admit(mixed).m_state.GetRejectReason(), "bad-nevm-burn-payment-input");
    check_block({funding, mixed}, "bad-nevm-burn-payment-input");
    check_block({funding, good}, {});

    WITH_LOCK(m_node.mempool->cs, m_node.mempool->removeRecursive(CTransaction{good}, MemPoolRemovalReason::EXPIRY));
    for (const bool omit_signature : {false, true}) {
        auto damaged{good};
        if (omit_signature) {
            damaged.vin[1].scriptWitness.stack.clear();
        } else {
            auto& signature{damaged.vin[1].scriptWitness.stack[0]};
            signature[signature.size() - 2] ^= 1;
        }
        // Same txid, different fee witness. Ordinary script execution must still run.
        BOOST_REQUIRE(damaged.GetHash() == good.GetHash());
        BOOST_CHECK(admit(damaged).m_result_type == MempoolAcceptResult::ResultType::INVALID);
        check_block({funding, damaged}, "block-validation-failed");
    }
    // A freshly signed fee input cannot redirect the change or substitute its
    // prevout without a new signature from the asset owner.
    for (const bool replace_prevout : {false, true}) {
        auto changed{good};
        if (replace_prevout) changed.vin[1].prevout.n = 5;
        else ++changed.vout[0].nValue;
        sign_ecdsa(changed, 1, funding.vout[changed.vin[1].prevout.n]);
        check_block({funding, changed}, "block-validation-failed");
    }
    require_admitted(good);

    BlockValidationState state;
    BOOST_REQUIRE_MESSAGE(chainstate.InvalidateBlock(state, predecessor), state.ToString());
    BOOST_REQUIRE_EQUAL(WITH_LOCK(cs_main, return chainman.ActiveHeight()), params.nPQActivationHeight - 2);
    require_admitted(mixed);
    require_admitted(child);
    WITH_LOCK(cs_main, chainstate.ResetBlockFailureFlags(predecessor));
    BOOST_REQUIRE_MESSAGE(chainstate.ActivateBestChain(state), state.ToString());
    BOOST_REQUIRE(WITH_LOCK(cs_main, return chainman.ActiveTip()) == predecessor);
    BOOST_CHECK(!in_pool(mixed));
    BOOST_CHECK(!in_pool(child));
    BOOST_CHECK(in_pool(good));
}

BOOST_AUTO_TEST_CASE(syscoin_bridge_raw_allocation_canonicality)
{
    const uint32_t fork_height = (uint32_t)Params().GetConsensus().nCLReceiptStartBlock;
    auto make_tx = [](const std::vector<unsigned char>& data,
                      int32_t version = SYSCOIN_TX_VERSION_ALLOCATION_BURN_TO_NEVM) {
        CMutableTransaction mtx;
        mtx.nVersion = version;
        mtx.vout.emplace_back(0, CScript() << OP_TRUE);
        mtx.vout.emplace_back(0, CScript() << OP_RETURN << data);
        mtx.LoadAssets();
        return CTransaction(mtx);
    };
    auto check = [&](const CTransaction& tx, uint32_t height, const std::string& reason) {
        TxValidationState state;
        NEVMMintTxSet set_mint_txs;
        CAssetsMap assets_in;
        CAssetsMap assets_out;
        BOOST_CHECK(!CheckSyscoinInputs(Params().GetConsensus(), tx, tx.GetHash(), state,
                                       height, true, set_mint_txs, assets_in, assets_out));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), reason);
    };
    auto check_valid = [&](const CTransaction& tx, uint32_t height) {
        TxValidationState state;
        NEVMMintTxSet set_mint_txs;
        CAssetsMap assets_in;
        CAssetsMap assets_out;
        BOOST_CHECK(CheckSyscoinInputs(Params().GetConsensus(), tx, tx.GetHash(), state,
                                      height, true, set_mint_txs, assets_in, assets_out));
        BOOST_CHECK(state.IsValid());
    };

    CAssetAllocation null_guid;
    null_guid.voutAssets.emplace_back(0, std::vector<CAssetOutValue>{{1, 1}});
    std::vector<unsigned char> null_guid_data;
    null_guid.SerializeData(null_guid_data);
    const CTransaction null_guid_tx = make_tx(null_guid_data);
    check(null_guid_tx, fork_height, "assetallocation-null-asset");
    check(null_guid_tx, fork_height + 1, "assetallocation-null-asset");

    CMutableTransaction malformed_script_mtx;
    malformed_script_mtx.nVersion = SYSCOIN_TX_VERSION_ALLOCATION_BURN_TO_NEVM;
    malformed_script_mtx.vout.emplace_back(0, CScript() << OP_TRUE);
    CScript malformed_script = CScript() << OP_RETURN << null_guid_data;
    malformed_script.push_back(OP_PUSHDATA1); // Truncated trailing push.
    malformed_script_mtx.vout.emplace_back(0, malformed_script);
    malformed_script_mtx.LoadAssets();
    const CTransaction malformed_script_tx(malformed_script_mtx);
    check_valid(malformed_script_tx, fork_height - 1);
    check(malformed_script_tx, fork_height, "assetallocation-noncanonical-script");

    CDataStream noncanonical(SER_NETWORK, PROTOCOL_VERSION);
    uint64_t asset_count{1};
    uint64_t asset_guid{1};
    uint64_t value_count{1};
    uint64_t output_index{1};
    uint64_t overflowing_compressed_amount{17073621928676916506ULL};
    noncanonical << COMPACTSIZE(asset_count) << VARINT(asset_guid)
                 << COMPACTSIZE(value_count) << COMPACTSIZE(output_index)
                 << VARINT(overflowing_compressed_amount);
    const auto noncanonical_span = MakeUCharSpan(noncanonical);
    std::vector<unsigned char> noncanonical_data(
        noncanonical_span.begin(), noncanonical_span.end());
    // Keep the destination valid so this vector isolates amount canonicality.
    noncanonical_data.push_back(20);
    noncanonical_data.insert(noncanonical_data.end(), 20, 1);
    const CTransaction noncanonical_tx = make_tx(noncanonical_data);
    check(noncanonical_tx, fork_height, "assetallocation-noncanonical-encoding");
    check(noncanonical_tx, fork_height + 1, "assetallocation-noncanonical-encoding");
    check_valid(noncanonical_tx, fork_height - 1);

    CAssetAllocation canonical_allocation;
    canonical_allocation.voutAssets.emplace_back(
        1, std::vector<CAssetOutValue>{{1, 1}});
    std::vector<unsigned char> allocation_data;
    canonical_allocation.SerializeData(allocation_data);

    std::vector<unsigned char> valid_burn_data = allocation_data;
    valid_burn_data.push_back(20);
    valid_burn_data.insert(valid_burn_data.end(), 20, 1);
    check_valid(make_tx(valid_burn_data), fork_height);

    check_valid(make_tx(allocation_data), fork_height - 1);
    check(make_tx(allocation_data), fork_height,
          "assetallocation-invalid-nevm-destination");

    std::vector<unsigned char> short_destination = allocation_data;
    short_destination.push_back(20);
    short_destination.insert(short_destination.end(), 19, 1);
    check(make_tx(short_destination), fork_height,
          "assetallocation-invalid-nevm-destination");

    std::vector<unsigned char> wrong_length = allocation_data;
    wrong_length.push_back(19);
    wrong_length.insert(wrong_length.end(), 19, 1);
    check(make_tx(wrong_length), fork_height,
          "assetallocation-invalid-nevm-destination");

    std::vector<unsigned char> trailing_data = valid_burn_data;
    trailing_data.push_back(0);
    check(make_tx(trailing_data), fork_height,
          "assetallocation-invalid-nevm-destination");

    std::vector<unsigned char> zero_destination = allocation_data;
    zero_destination.push_back(20);
    zero_destination.insert(zero_destination.end(), 20, 0);
    check(make_tx(zero_destination), fork_height,
          "assetallocation-null-nevm-destination");

    // The representation mismatch matters at the bridge boundary. Ordinary
    // SPT accounting uses the decoded, MoneyRange-checked value consistently.
    const CTransaction noncanonical_send =
        make_tx(noncanonical_data, SYSCOIN_TX_VERSION_ALLOCATION_SEND);
    check_valid(noncanonical_send, fork_height);
}

BOOST_AUTO_TEST_CASE(syscoin_bridge_uses_clreceipt_activation)
{
    const auto main = CreateChainParams(*m_node.args, ChainType::MAIN);
    const auto testnet = CreateChainParams(*m_node.args, ChainType::TESTNET);
    const auto signet = CreateChainParams(*m_node.args, ChainType::SIGNET);
    BOOST_CHECK_EQUAL(main->GetConsensus().nCLReceiptStartBlock, 2292816);
    BOOST_CHECK_EQUAL(testnet->GetConsensus().nCLReceiptStartBlock, 1746000);
    // Manager cutover is independently scheduled per network.
    BOOST_CHECK_EQUAL(main->GetConsensus().nBridgeV2StartBlock, 2292816);
    BOOST_CHECK_EQUAL(testnet->GetConsensus().nBridgeV2StartBlock, 1786999);
    BOOST_CHECK_EQUAL(signet->GetConsensus().nBridgeV2StartBlock, std::numeric_limits<int>::max());
    BOOST_CHECK(
        main->GetConsensus().vchSyscoinVaultManager ==
        ParseHex("28bD37C0926575f2568ea8f297c0745EF16174Ab"));
    // The NEVM migration runs one Core block before H so its roots are readable
    // when manager validation switches at H.
    BOOST_CHECK_EQUAL(
        main->GetConsensus().nBridgeV2StartBlock -
            main->GetConsensus().nNEVMStartBlock,
        975316);
    BOOST_CHECK(
        testnet->GetConsensus().vchSyscoinVaultManager ==
        ParseHex("28bD37C0926575f2568ea8f297c0745EF16174Ab"));
    BOOST_CHECK_EQUAL(
        testnet->GetConsensus().nBridgeV2StartBlock -
            testnet->GetConsensus().nNEVMStartBlock + 1,
        947000);

    ArgsManager args;
    args.ForceSetArg("-clreceiptstartheight", "123");
    const auto regtest = CreateChainParams(args, ChainType::REGTEST);
    BOOST_CHECK_EQUAL(regtest->GetConsensus().nCLReceiptStartBlock, 123);
    // Cutover deferred by default so private regtest chains keep the legacy vault.
    BOOST_CHECK_EQUAL(regtest->GetConsensus().nBridgeV2StartBlock, std::numeric_limits<int>::max());

    ArgsManager args_v2;
    args_v2.ForceSetArg("-bridgev2startheight", "1000");
    const auto regtest_v2 = CreateChainParams(args_v2, ChainType::REGTEST);
    BOOST_CHECK_EQUAL(regtest_v2->GetConsensus().nBridgeV2StartBlock, 1000);
    BOOST_CHECK(regtest_v2->GetConsensus().vchSyscoinVaultManagerLegacy !=
                regtest_v2->GetConsensus().vchSyscoinVaultManager);
}

// SYSCOIN: The PQ BTCC schedule is independent from legacy bridge receipts.
BOOST_AUTO_TEST_CASE(syscoin_pq_btcc_activation_is_independent)
{
    const auto main = CreateChainParams(*m_node.args, ChainType::MAIN);
    const auto testnet = CreateChainParams(*m_node.args, ChainType::TESTNET);
    BOOST_CHECK(!llmq::pq::GetBTCCScheduleConfig(main->GetConsensus()).IsValid());
    BOOST_CHECK(!llmq::pq::GetBTCCScheduleConfig(testnet->GetConsensus()).IsValid());

    ArgsManager args_cl;
    args_cl.ForceSetArg("-clreceiptstartheight", "123");
    const auto regtest_cl = CreateChainParams(args_cl, ChainType::REGTEST);
    BOOST_CHECK_EQUAL(regtest_cl->GetConsensus().nCLReceiptStartBlock, 123);
    BOOST_CHECK(!llmq::pq::GetBTCCScheduleConfig(regtest_cl->GetConsensus()).IsValid());

    ArgsManager args_pq_btcc;
    args_pq_btcc.ForceSetArg("-pqbtcccandidateorigin", "407");
    const auto regtest_pq_btcc = CreateChainParams(args_pq_btcc, ChainType::REGTEST);
    const auto config{llmq::pq::GetBTCCScheduleConfig(regtest_pq_btcc->GetConsensus())};
    BOOST_REQUIRE(config.IsValid());
    BOOST_CHECK(!llmq::pq::IsBTCCCandidateHeight(config, 406));
    BOOST_CHECK(llmq::pq::IsBTCPREVCommitmentHeight(regtest_pq_btcc->GetConsensus(), 407));
    BOOST_CHECK(!llmq::pq::IsBTCPREVCommitmentHeight(regtest_pq_btcc->GetConsensus(), 416));
    BOOST_CHECK(llmq::pq::IsBTCPREVCommitmentHeight(regtest_pq_btcc->GetConsensus(), 417));

    ArgsManager args_genesis_origin;
    args_genesis_origin.ForceSetArg("-pqbtcccandidateorigin", "0");
    const auto regtest_genesis_origin =
        CreateChainParams(args_genesis_origin, ChainType::REGTEST);
    const auto genesis_config{llmq::pq::GetBTCCScheduleConfig(
        regtest_genesis_origin->GetConsensus())};
    BOOST_REQUIRE(genesis_config.IsValid());
    BOOST_CHECK(llmq::pq::IsBTCCCandidateHeight(genesis_config, 0));
    // SYSCOIN: Genesis is a schedule sentinel, not an AuxPoW BTCPREV carrier.
    BOOST_CHECK(!llmq::pq::IsBTCPREVCommitmentHeight(
        regtest_genesis_origin->GetConsensus(), 0));
    BOOST_CHECK(llmq::pq::IsBTCPREVCommitmentHeight(
        regtest_genesis_origin->GetConsensus(), 10));
}

BOOST_AUTO_TEST_CASE(syscoin_regtest_nevm_start_height_range)
{
    for (const char* value : {"0", "-1", "2147483648", "4294967297", "1x", ""}) {
        ArgsManager args;
        args.ForceSetArg("-nevmstartheight", value);
        BOOST_CHECK_THROW(CreateChainParams(args, ChainType::REGTEST), std::runtime_error);
    }
    for (const int height : {1, 2050, std::numeric_limits<int32_t>::max()}) {
        ArgsManager args;
        args.ForceSetArg("-nevmstartheight", std::to_string(height));
        BOOST_CHECK_EQUAL(CreateChainParams(args, ChainType::REGTEST)->GetConsensus().nNEVMStartBlock, height);
    }
}

BOOST_AUTO_TEST_CASE(syscoin_pq_recovery_refresh_is_regtest_only)
{
    ArgsManager override_args;
    override_args.ForceSetArg("-pqrecoveryrefresh", "1100:4:2:2:2:1:1:20");
    for (const auto chain : {ChainType::MAIN, ChainType::TESTNET, ChainType::SIGNET}) {
        const auto public_params{CreateChainParams(ArgsManager{}, chain)};
        BOOST_CHECK_EQUAL(public_params->GetConsensus().nPQRecoveryRefreshActivationHeight, -1);
        BOOST_CHECK_EQUAL(public_params->GetConsensus().nPQRecoveryRefreshGraceGroups, 0U);
        BOOST_CHECK_EXCEPTION(CreateChainParams(override_args, chain), std::runtime_error,
            [](const std::runtime_error& error) {
                return std::string{error.what()} == "PQ deployment overrides are valid only on regtest";
            });
    }
    const auto regtest{CreateChainParams(override_args, ChainType::REGTEST)};
    const auto& consensus{regtest->GetConsensus()};
    BOOST_CHECK_EQUAL(consensus.nPQRecoveryRefreshActivationHeight, 1100);
    BOOST_CHECK_EQUAL(consensus.nPQRecoveryRefreshGraceGroups, 1U);
    BOOST_CHECK_EQUAL(consensus.nPQRecoveryRefreshSnapshotLagBlocks, 4U);
    BOOST_CHECK_EQUAL(consensus.nPQRecoveryRefreshEntropyDelayBlocks, 2U);
    BOOST_CHECK_EQUAL(consensus.nPQRecoveryRefreshCarrierDelayBlocks, 2U);
    BOOST_CHECK_EQUAL(consensus.nPQRecoveryRefreshCarrierMinDepthBlocks, 2U);
    BOOST_CHECK_EQUAL(consensus.nPQRecoveryRefreshSnapshotMinWorkBlocks, 1U);
    BOOST_CHECK_EQUAL(consensus.nPQRecoveryRefreshCarrierMinWorkBlocks, 1U);
    BOOST_CHECK_EQUAL(consensus.nPQRecoveryReadinessWindowBlocks, 20U);
}

struct BridgeV2CutoverTestingSetup : BasicTestingSetup {
    BridgeV2CutoverTestingSetup()
        : BasicTestingSetup(ChainType::REGTEST, {"-bridgev2startheight=1000"}) {}
};

BOOST_FIXTURE_TEST_CASE(syscoin_mint_manager_switches_at_bridge_v2_height, BridgeV2CutoverTestingSetup)
{
    auto previous_roots_db = std::move(pnevmtxrootsdb);
    auto previous_mint_db = std::move(pnevmtxmintdb);
    pnevmtxrootsdb = std::make_unique<CNEVMTxRootsDB>(DBParams{
        .path = "mint_bridge_v2_roots",
        .cache_bytes = static_cast<size_t>(1 << 20),
        .memory_only = true,
        .wipe_data = true});
    pnevmtxmintdb = std::make_unique<CNEVMMintedTxDB>(DBParams{
        .path = "mint_bridge_v2_txs",
        .cache_bytes = static_cast<size_t>(1 << 20),
        .memory_only = true,
        .wipe_data = true});

    const Consensus::Params& consensus = Params().GetConsensus();
    const uint32_t h = (uint32_t)consensus.nBridgeV2StartBlock;
    BOOST_REQUIRE_GT(h, 0U);
    const dev::bytes legacy = consensus.vchSyscoinVaultManagerLegacy;
    const dev::bytes v2 = consensus.vchSyscoinVaultManager;
    BOOST_REQUIRE(legacy != v2);

    const dev::bytes freeze_topic = consensus.vchTokenFreezeMethod;
    dev::bytes guid_topic(32, 0);
    guid_topic[31] = 1;
    dev::bytes freezer_topic(32, 0);
    freezer_topic[31] = 1;
    const std::string witness{"abc"};

    auto build_mint = [&](const dev::bytes& manager, const uint256& block_hash) {
        dev::RLPStream topics(3);
        topics.append(freeze_topic);
        topics.append(guid_topic);
        topics.append(freezer_topic);

        dev::bytes event_data(128, 0);
        event_data[31] = 1;
        event_data[63] = 64;
        event_data[95] = witness.size();
        std::copy(witness.begin(), witness.end(), event_data.begin() + 96);

        dev::RLPStream log(3);
        log.append(manager);
        log.appendRaw(topics.out());
        log.append(event_data);
        dev::RLPStream logs(1);
        logs.appendRaw(log.out());
        dev::RLPStream receipt(4);
        receipt.append(1U);
        receipt.append(0U);
        receipt.append(dev::bytes(256, 0));
        receipt.appendRaw(logs.out());
        const dev::bytes receipt_value = receipt.out();

        const uint64_t chain_id = consensus.nNEVMChainID;
        const dev::RLPStream empty_list(0);
        dev::RLPStream type1_tx(11);
        type1_tx.append(chain_id);
        type1_tx.append(0U);
        type1_tx.append(0U);
        type1_tx.append(0U);
        type1_tx.append(manager);
        type1_tx.append(0U);
        type1_tx.append(dev::bytes{});
        type1_tx.appendRaw(empty_list.out());
        type1_tx.append(0U);
        type1_tx.append(0U);
        type1_tx.append(0U);
        const dev::bytes tx_value = type1_tx.out();

        auto make_proof = [](const dev::bytes& value,
                             uint8_t envelope_type,
                             uint16_t& value_pos,
                             uint256& root) {
            dev::bytes trie_value;
            trie_value.push_back(envelope_type);
            trie_value.insert(trie_value.end(), value.begin(), value.end());
            dev::RLPStream leaf(2);
            leaf.append(dev::bytes{0x20});
            leaf.append(trie_value);
            const dev::bytes leaf_data = leaf.out();
            dev::RLPStream parents(1);
            parents.appendRaw(leaf_data);
            const dev::bytes parent_data = parents.out();
            const auto value_it = std::search(
                parent_data.begin(), parent_data.end(), value.begin(), value.end());
            BOOST_REQUIRE(value_it != parent_data.end());
            value_pos = static_cast<uint16_t>(
                std::distance(parent_data.begin(), value_it));
            const dev::bytes root_bytes = dev::sha3(
                dev::bytesConstRef(leaf_data.data(), leaf_data.size())).asBytes();
            std::copy(root_bytes.begin(), root_bytes.end(), root.begin());
            return std::vector<unsigned char>(parent_data.begin(), parent_data.end());
        };

        CMintSyscoin mint;
        // Distinct source hashes: FlushDataToCache replaces by key.
        mint.nBlockHash = block_hash;
        mint.vchReceiptParentNodes =
            make_proof(receipt_value, 1, mint.posReceipt, mint.nReceiptRoot);
        mint.vchTxParentNodes = make_proof(tx_value, 1, mint.posTx, mint.nTxRoot);
        const dev::h256 tx_hash =
            dev::sha3(dev::bytesConstRef(tx_value.data(), tx_value.size()));
        std::vector<unsigned char> tx_hash_bytes = tx_hash.asBytes();
        std::reverse(tx_hash_bytes.begin(), tx_hash_bytes.end());
        mint.nTxHash = uint256S(HexStr(tx_hash_bytes));
        pnevmtxrootsdb->FlushDataToCache(
            {{mint.nBlockHash, {mint.nTxRoot, mint.nReceiptRoot}}});
        return mint;
    };

    auto check = [&](const CMintSyscoin& mint, uint32_t height, bool expected,
                     const std::string& reason = "") {
        NEVMMintTxSet mint_txs;
        uint64_t asset_guid{0};
        CAmount amount{0};
        std::string address;
        TxValidationState state;
        BOOST_CHECK_EQUAL(CheckSyscoinMintInternal(
                              mint, state, true, true, height, mint_txs, asset_guid,
                              amount, address),
                          expected);
        if (expected) {
            BOOST_CHECK_EQUAL(asset_guid, 1U);
            BOOST_CHECK_EQUAL(amount, 1);
            BOOST_CHECK_EQUAL(address, witness);
        } else if (!reason.empty()) {
            BOOST_CHECK_EQUAL(state.GetRejectReason(), reason);
        }
    };

    const CMintSyscoin legacy_mint = build_mint(legacy, uint256S("33"));
    const CMintSyscoin v2_mint = build_mint(v2, uint256S("44"));

    // H-1: legacy succeeds; V2 emitter is skipped → missing freeze log.
    check(legacy_mint, h - 1, true);
    check(v2_mint, h - 1, false, "mint-missing-freeze-log");

    // H: V2 succeeds; legacy emitter is skipped → missing freeze log.
    check(v2_mint, h, true);
    check(legacy_mint, h, false, "mint-missing-freeze-log");

    pnevmtxrootsdb = std::move(previous_roots_db);
    pnevmtxmintdb = std::move(previous_mint_db);
}

BOOST_FIXTURE_TEST_CASE(syscoin_mint_direct_vault_receipt, NEVMBurnChainSetup)
{
    const auto& params{Params().GetConsensus()};
    const uint32_t activation{static_cast<uint32_t>(params.nPQActivationHeight)};
    const WitnessV0KeyHash destination{uint160{}};
    const uint256 commitment{1};
    const auto make_proof = [&](uint8_t block, std::optional<uint256> payment, const NEVMMintReceiptLayout& layout) {
        auto mint{MakeValidNEVMMintFixture(params, activation, destination, uint256{block}, payment, layout).mint};
        pnevmtxrootsdb->FlushDataToCache({{mint.nBlockHash, {mint.nTxRoot, mint.nReceiptRoot}}});
        return mint;
    };
    const auto check = [&](const CMintSyscoin& mint, uint32_t height, std::string_view reason) {
        TxValidationState state;
        NEVMMintTxSet reserved;
        uint64_t guid{0};
        CAmount amount{0};
        std::string address;
        std::optional<uint256> payment;
        BOOST_REQUIRE_MESSAGE(CheckSyscoinMintInternal(mint, state, true, true, height, reserved, guid,
                                                       amount, address, &payment) == reason.empty(), state.ToString());
        BOOST_CHECK_EQUAL(state.GetRejectReason(), reason);
        if (reason.empty()) {
            BOOST_CHECK(!payment);
            BOOST_CHECK_EQUAL(guid, 1U);
            BOOST_CHECK_EQUAL(amount, 1);
        }
    };

    auto direct{make_proof(77, {}, {})};
    check(direct, activation - 1, "");
    check(direct, activation, "mint-frame-proof-required");
    const auto tx_hash{direct.nTxHash};
    direct.nTxHash = uint256{2};
    check(direct, activation - 1, "mint-verify-tx-hash");
    direct.nTxHash = tx_hash;

    const NEVMMintReceiptLayout intermediary{dev::bytes(20, 0x42)};
    const auto indirect{make_proof(78, commitment, intermediary)};
    check(indirect, activation, "mint-frame-proof-required");
    const auto legacy{make_proof(79, {}, intermediary)};
    check(legacy, activation - 1, "mint-invalid-contract-manager");
    check(legacy, activation, "mint-frame-proof-required");
    const auto eoa{make_proof(80, commitment, {})};
    check(eoa, activation - 1, "mint-missing-freeze-log");
    check(eoa, activation, "mint-frame-proof-required");

    // The receipt layout changes above reuse the same transaction bytes.
    pnevmtxmintdb->FlushDataToCache({direct.nTxHash});
    check(direct, activation, "mint-exists");
}

BOOST_FIXTURE_TEST_CASE(syscoin_frame_mint_relay_carrier, TestingSetup)
{
    const FrameMintWire wire;
    auto mint{wire.Make(uint256{1})};
    const auto encode = [&] {
        dev::bytes payload;
        mint.SerializeData(payload);
        return CScript{} << OP_RETURN << payload;
    };
    const auto pad_to = [&](size_t size) {
        auto script{encode()};
        BOOST_REQUIRE_LE(script.size(), size);
        mint.vchTxParentNodes.resize(mint.vchTxParentNodes.size() + size - script.size(), 0);
        script = encode();
        while (script.size() > size) {
            mint.vchTxParentNodes.pop_back();
            script = encode();
        }
        while (script.size() < size) {
            mint.vchTxParentNodes.push_back(0);
            script = encode();
        }
        BOOST_REQUIRE_EQUAL(script.size(), size);
        return script;
    };
    const auto carrier = [](const CScript& script) {
        CMutableTransaction tx;
        tx.nVersion = SYSCOIN_TX_VERSION_ALLOCATION_MINT;
        tx.vin.emplace_back(COutPoint{uint256{2}, 0});
        tx.vout.emplace_back(CENT, GetScriptForDestination(WitnessV0KeyHash{uint160{}}));
        tx.vout.emplace_back(0, script);
        tx.LoadAssets();
        return tx;
    };
    const auto standard = [](const CMutableTransaction& tx, bool active, std::optional<unsigned> limit = MAX_OP_RETURN_RELAY) {
        std::string reason;
        return IsStandardTx(CTransaction{tx}, limit, g_bare_multi, g_dust, reason, true, false, active);
    };

    // Only the carrier policy is under test; consensus authenticates the trie.
    auto tx{carrier(pad_to(MAX_SCRIPT_SIZE + 1))};
    BOOST_CHECK(standard(tx, true));
    BOOST_CHECK(!standard(tx, false));
    BOOST_CHECK(!standard(tx, true, std::nullopt));
    tx = carrier(pad_to(MAX_STANDARD_FRAME_MINT_SCRIPT_SIZE));
    BOOST_CHECK(standard(tx, true));
    CMutableTransaction decoded;
    BOOST_REQUIRE(DecodeHexTx(decoded, EncodeHexTx(CTransaction{tx}), true, true));
    BOOST_REQUIRE_EQUAL(decoded.vout.size(), 2U);
    BOOST_CHECK_EQUAL(decoded.vout[1].scriptPubKey.size(), MAX_STANDARD_FRAME_MINT_SCRIPT_SIZE);
    auto other{tx};
    other.nVersion = 2;
    BOOST_CHECK(!standard(other, true));
    tx = carrier(pad_to(MAX_STANDARD_FRAME_MINT_SCRIPT_SIZE + 1));
    BOOST_CHECK(!standard(tx, true));

    mint = wire.Make(uint256{1});
    tx = carrier(pad_to(MAX_SCRIPT_SIZE + 1));
    mint.vchReceiptParentNodes[mint.posReceipt - 1] = 0x02;
    BOOST_CHECK(!standard(carrier(encode()), true));
    mint = wire.Make(uint256{1});
    pad_to(MAX_SCRIPT_SIZE + 1);
    dev::bytes payload;
    mint.SerializeData(payload);
    CScript noncanonical;
    noncanonical << OP_RETURN << OP_PUSHDATA4;
    for (unsigned shift{0}; shift < 32; shift += 8) {
        noncanonical.push_back(static_cast<unsigned char>(payload.size() >> shift));
    }
    noncanonical.insert(noncanonical.end(), payload.begin(), payload.end());
    BOOST_CHECK(!standard(carrier(noncanonical), true));
}

BOOST_FIXTURE_TEST_CASE(syscoin_frame_mint_large_receipt_proof, NEVMBurnChainSetup)
{
    auto params{Params().GetConsensus()};
    const auto height{static_cast<uint32_t>(params.nPQActivationHeight)};
    params.nBridgeV2StartBlock = height;
    params.nCLReceiptStartBlock = height;
    for (size_t log_bytes : {2U, 8192U, 18000U, 38000U}) {
        FrameMintWire wire;
        wire.unrelated_log_bytes = log_bytes;
        auto mint{wire.Make(uint256{static_cast<uint8_t>(log_bytes / 8192 + 2)})};
        pnevmtxrootsdb->FlushDataToCache({{mint.nBlockHash, {mint.nTxRoot, mint.nReceiptRoot}}});
        dev::bytes payload;
        mint.SerializeData(payload);
        const auto script{CScript{} << OP_RETURN << payload};
        BOOST_REQUIRE_LE(script.size(), MAX_STANDARD_FRAME_MINT_SCRIPT_SIZE);
        if (log_bytes == 18000U) BOOST_REQUIRE_GT(script.size(), MAX_SCRIPT_SIZE);
        const uint256 commitment{wire.commitment};
        CMutableTransaction mtx;
        mtx.nVersion = SYSCOIN_TX_VERSION_ALLOCATION_MINT;
        mtx.vin.emplace_back(COutPoint{uint256{4}, 0});
        mtx.vout.emplace_back(CENT, CScript{} << OP_2 << ToByteVector(p2mr::ShrincsPaymentRootFromCommitment(params.hashGenesisBlock, commitment)));
        mtx.vout.emplace_back(0, script);
        mtx.LoadAssets();
        const CTransaction tx{mtx};
        const auto& asset{tx.vout[0].assetInfo};
        std::string reason;
        BOOST_REQUIRE(IsStandardTx(tx, MAX_OP_RETURN_RELAY, g_bare_multi, g_dust, reason, true, false, true));
        NEVMMintTxSet reserved;
        TxValidationState state;
        CAssetsMap in, out{{asset.nAsset, asset.nValue}};
        BOOST_REQUIRE_MESSAGE(CheckSyscoinInputs(params, tx, tx.GetHash(), state, height, true, reserved, in, out), state.ToString());
    }
}

BOOST_FIXTURE_TEST_CASE(syscoin_mint_frame_cutover, NEVMBurnChainSetup)
{
    // Use the same PQ activation that the node exposes as bridgeActivationHeight.
    auto params{Params().GetConsensus()};
    const auto height{static_cast<uint32_t>(params.nPQActivationHeight)};
    params.nBridgeV2StartBlock = height - 1;
    const FrameMintWire wire;
    const uint256 commitment{wire.commitment};
    const auto script = [&](const uint256& key) {
        return CScript{} << OP_2 << ToByteVector(p2mr::ShrincsPaymentRootFromCommitment(params.hashGenesisBlock, key));
    };
    const auto check = [&](CMintSyscoin& mint, uint32_t at, const CScript& destination,
                           NEVMMintTxSet& reserved, std::string_view reason) {
        pnevmtxrootsdb->FlushDataToCache({{mint.nBlockHash, {mint.nTxRoot, mint.nReceiptRoot}}});
        dev::bytes payload;
        mint.SerializeData(payload);
        CMutableTransaction mtx;
        mtx.nVersion = SYSCOIN_TX_VERSION_ALLOCATION_MINT;
        mtx.vout.emplace_back(10000, destination);
        mtx.vout.emplace_back(0, CScript{} << OP_RETURN << payload);
        mtx.LoadAssets();
        const CTransaction tx{std::move(mtx)};
        const auto& asset{tx.vout[0].assetInfo};
        CAssetsMap in, out{{asset.nAsset, asset.nValue}};
        TxValidationState state;
        const auto before{reserved.size()};
        const bool valid{CheckSyscoinInputs(params, tx, tx.GetHash(), state, at, true, reserved, in, out)};
        BOOST_REQUIRE_MESSAGE(valid == reason.empty(), state.ToString() << " expected " << reason);
        BOOST_CHECK_EQUAL(state.GetRejectReason(), reason);
        BOOST_CHECK_EQUAL(reserved.size(), before + valid);
        if (valid) BOOST_CHECK_EQUAL(reserved.count(mint.nTxHash), 1U);
    };

    NEVMMintTxSet reserved;
    const WitnessV0KeyHash legacy{uint160{}};
    auto old{MakeValidNEVMMintFixture(params, height - 1, legacy, uint256{1})};
    check(old.mint, height - 1, GetScriptForDestination(legacy), reserved, "");
    reserved.clear();
    check(old.mint, height, script(commitment), reserved, "mint-frame-proof-required");
    auto eoa{MakeValidNEVMMintFixture(params, height, legacy, uint256{3}, commitment)};
    check(eoa.mint, height, script(commitment), reserved, "mint-frame-proof-required");
    auto mint{wire.Make(uint256{2})};
    check(mint, height - 1, script(commitment), reserved, "mint-verify-tx-hash");
    params.nBridgeV2StartBlock = height + 1;
    check(mint, height, script(commitment), reserved, "mint-frame-proof-required");
    params.nBridgeV2StartBlock = height;
    params.nCLReceiptStartBlock = height + 1;
    check(mint, height, script(commitment), reserved, "mint-frame-proof-required");
    params.nCLReceiptStartBlock = height;
    check(mint, height, script(uint256{1}), reserved, "mint-mismatch-destination");
    check(mint, height, script(commitment), reserved, "");
    check(mint, height, script(commitment), reserved, "mint-duplicate-transfer");
    reserved.clear();

    uint8_t block{3};
    const auto trial = [&](auto mutate, std::string_view reason = "mint-invalid-frame-deposit") {
        auto candidate{wire};
        mutate(candidate);
        auto m{candidate.Make(uint256{block++})};
        NEVMMintTxSet local;
        check(m, height, script(commitment), local, reason);
    };
    trial([](auto& w) { w.chain = 57; });
    trial([](auto& w) { w.tx_type = 2; }, "mint-frame-proof-required");
    trial([](auto& w) { w.receipt_type = 1; }, "mint-frame-proof-required");
    trial([](auto& w) { w.path = {0}; }, "mint-frame-proof-required");
    trial([](auto& w) { w.path = {1}; }, "");
    trial([](auto& w) { w.proofs = false; }, "");
    trial([](auto& w) { w.witness_end ^= 1; }, "mint-verify-tx-hash");
    trial([](auto& w) { w.duplicate_call = true; });
    trial([](auto& w) { w.duplicate_log = true; });
    trial([](auto& w) { w.misplaced = true; });
    trial([](auto& w) { w.omit_result = true; });
    trial([](auto& w) { w.no_event = true; });
    trial([](auto& w) { w.failed_roll = true; }, "");
    trial([](auto& w) { w.reverted_group = true; });
    trial([](auto& w) { w.status = 0; });
    trial([](auto& w) { w.status = 2; });
    trial([](auto& w) { w.mode = 0; w.value = 0; });
    trial([](auto& w) { w.sender.back() ^= 1; });
    trial([](auto& w) { w.emitter.back() ^= 1; });
    trial([](auto& w) { w.vault.back() ^= 1; });
    trial([](auto& w) { w.freezer.front() = 1; });
    trial([](auto& w) { w.freezer.back() ^= 1; });
    trial([](auto& w) { w.guid.back() ^= 1; });
    trial([](auto& w) { w.guid.front() = 1; });
    trial([](auto& w) { w.event_data[31] ^= 1; });
    trial([](auto& w) { w.event_data[32] ^= 1; });
    trial([](auto& w) { w.value += 1; });
    for (const size_t index : {0, 4, 35, 67, 99, 131}) {
        trial([&](auto& w) { w.call_data[index] ^= 1; });
    }
    trial([](auto& w) { w.call_data.push_back(0); });
    trial([](auto& w) { w.call_data.resize(100); });
    trial([](auto& w) {
        std::fill(w.call_data.begin() + 100, w.call_data.end(), 0);
        std::fill(w.event_data.begin() + 32, w.event_data.end(), 0);
    });
    params.nNEVMChainID = 57;
    trial([](auto& w) { w.chain = 57; }, "");
    trial([](auto& w) { w.chain = 57; w.proofs = false; }, "");
    params.nNEVMChainID = 5700;

    // SYSCOIN: these Frame IDs were computed independently with the SDK.
    // GUID 42 uses six decimals. Token 123 maps to index 7 for its registry.
    const auto token = [&](uint64_t guid, uint64_t raw, uint64_t quantity, uint8_t token_id,
                           const char* frame_id) {
        auto t{wire};
        t.value = 0;
        std::fill(t.call_data.begin() + 48, t.call_data.begin() + 68, 0x66);
        WriteBE64(t.call_data.data() + 28, raw);
        t.call_data[99] = token_id;
        WriteBE64(t.guid.data() + 24, guid);
        WriteBE64(t.event_data.data() + 24, quantity);
        const auto verify = [&](const FrameMintWire& input, uint64_t allocation, uint64_t amount,
                                std::string_view reason) {
            auto m{input.Make(uint256{block++})};
            m.nTxHash = uint256{ParseHex(frame_id)};
            m.voutAssets.clear();
            m.voutAssets.emplace_back(allocation, std::vector<CAssetOutValue>{{0, amount}});
            NEVMMintTxSet local;
            check(m, height, script(commitment), local, reason);
        };
        verify(t, guid, quantity, "");
        verify(t, params.nSYSXAsset, quantity, "mint-mismatch-destination");
        verify(t, guid, quantity + 1, "mint-mismatch-destination");
        for (const auto invalid : {uint64_t{0}, params.nSYSXAsset, token_id ? uint64_t{42} : (uint64_t{1} << 32) | 42}) {
            auto bad{t};
            WriteBE64(bad.guid.data() + 24, invalid);
            verify(bad, guid, quantity, "mint-invalid-frame-deposit");
        }
        auto bad{t};
        bad.value = 1;
        verify(bad, guid, quantity, "mint-invalid-frame-deposit");
        bad = t;
        bad.call_data[36] = 1;
        verify(bad, guid, quantity, "mint-invalid-frame-deposit");
        if (token_id) {
            bad = t;
            WriteBE64(bad.event_data.data() + 24, quantity + 1);
            verify(bad, guid, quantity + 1, "mint-invalid-frame-deposit");
        }
    };
    token(42, 1000000, COIN, 0, "5e5e871a71cea614ff9e63e29afab76952235b1338e74386c7e6f1eedbebf163");
    constexpr uint64_t nft{(uint64_t{7} << 32) | 42};
    token(nft, 1, 1, 123, "acbb1235862944572f931a6529b32082ecfc1c76f19e9f031ae52a241eb9a0ef");
    token(nft, 5, 5, 123, "ce8f5d314d490934db437cc29e797b1535f0b855b7f31f43d0363158c95f8234");

    auto other_index{wire};
    other_index.path = {1};
    auto mismatched{other_index.Make(uint256{block++})};
    mismatched.vchTxPath = wire.path;
    mismatched.vchReceiptParentNodes = mint.vchReceiptParentNodes;
    mismatched.nReceiptRoot = mint.nReceiptRoot;
    check(mismatched, height, script(commitment), reserved, "mint-verify-tx-proof");
    mint.vchTxPath = {1};
    check(mint, height, script(commitment), reserved, "mint-verify-receipt-proof");
    mint.vchTxPath = wire.path;
    for (const auto offset : {mint.posTx, static_cast<uint16_t>(mint.posTx - 1)}) {
        const auto& bytes{mint.vchTxParentNodes};
        mint.nTxHash = uint256{dev::sha3(dev::bytesConstRef(bytes.data() + offset, bytes.size() - offset)).asBytes()};
        check(mint, height, script(commitment), reserved, "mint-verify-tx-hash");
    }
    mint.nTxHash = wire.ExpectedID();
    pnevmtxmintdb->FlushDataToCache({mint.nTxHash});
    check(mint, height, script(commitment), reserved, "mint-exists");
}

BOOST_AUTO_TEST_CASE(syscoin_mint_authorization_survives_untrusted_representation_changes)
{
    struct RestoreDatabases {
        std::unique_ptr<CNEVMTxRootsDB> roots{std::move(pnevmtxrootsdb)};
        std::unique_ptr<CNEVMMintedTxDB> mints{std::move(pnevmtxmintdb)};
        ~RestoreDatabases()
        {
            pnevmtxrootsdb = std::move(roots);
            pnevmtxmintdb = std::move(mints);
        }
    } restore;
    pnevmtxrootsdb = std::make_unique<CNEVMTxRootsDB>(DBParams{
        .path = "mint_authorization_roots", .cache_bytes = 1 << 20,
        .memory_only = true, .wipe_data = true});
    pnevmtxmintdb = std::make_unique<CNEVMMintedTxDB>(DBParams{
        .path = "mint_authorization_replay", .cache_bytes = 1 << 20,
        .memory_only = true, .wipe_data = true});
    const auto& params{Params().GetConsensus()};
    const uint32_t height = std::max(params.nNexusStartBlock, params.nCLReceiptStartBlock);
    const WitnessV0KeyHash destination{uint160{}};
    auto fixture{MakeValidNEVMMintFixture(params, height, destination, uint256S("bc01"))};
    const COutPoint funding{uint256S("bc02"), 0};
    fixture.tx.vin.emplace_back(funding);
    // This test starts at the authenticated-root boundary. Mutated proof bytes
    // never receive new authority: the stored roots remain fixed throughout.
    pnevmtxrootsdb->FlushDataToCache({{fixture.mint.nBlockHash,
        {fixture.mint.nTxRoot, fixture.mint.nReceiptRoot}}});
    BOOST_REQUIRE(pnevmtxrootsdb->FlushCacheToDisk());

    const auto transaction = [](const CMintSyscoin& mint, CMutableTransaction tx) {
        CDataStream encoded(SER_NETWORK, PROTOCOL_VERSION);
        encoded << mint;
        const auto bytes{MakeUCharSpan(encoded)};
        const std::vector<unsigned char> payload{bytes.begin(), bytes.end()};
        tx.vout[1].scriptPubKey = CScript{} << OP_RETURN << payload;
        // Reparse the wire form, rather than preserving in-memory assetInfo
        // from a previous payload after modifying its output commitments.
        CDataStream wire(SER_NETWORK, PROTOCOL_VERSION);
        wire << tx;
        CMutableTransaction decoded;
        wire >> decoded;
        return CTransaction{std::move(decoded)};
    };
    const auto check = [&](const CTransaction& tx, NEVMMintTxSet& reservations,
                           const bool just_check, const std::string& reason,
                           const CAssetCoinInfo& funding_asset = CAssetCoinInfo{}) {
        CCoinsView empty;
        CCoinsViewCache inputs{&empty};
        inputs.AddCoin(funding, Coin{CTxOut{1000000, CScript{} << OP_TRUE,
                                         funding_asset}, 1, false}, false);
        TxValidationState state;
        CAmount fee{0};
        CAssetsMap assets_in, assets_out;
        BOOST_REQUIRE_MESSAGE(Consensus::CheckTxInputs(tx, state, inputs, height,
            fee, assets_in, assets_out), state.ToString());
        const bool accepted{CheckSyscoinInputs(params, tx, tx.GetHash(), state,
            height, just_check, reservations, assets_in, assets_out)};
        BOOST_CHECK_EQUAL(accepted, reason.empty());
        if (!reason.empty()) {
            BOOST_CHECK(state.IsInvalid());
            BOOST_CHECK(!state.IsError());
            if (reason != "any") BOOST_CHECK_EQUAL(state.GetRejectReason(), reason);
        } else {
            BOOST_CHECK(state.IsValid());
            BOOST_CHECK(assets_in.empty());
            BOOST_CHECK(assets_out.empty());
        }
    };
    const CTransaction valid{transaction(fixture.mint, fixture.tx)};
    for (const bool just_check : {false, true}) {
        NEVMMintTxSet reservations;
        check(valid, reservations, just_check, "");
        BOOST_REQUIRE_EQUAL(reservations.count(fixture.mint.nTxHash), 1U);
        BOOST_CHECK(!pnevmtxmintdb->ExistsTx(fixture.mint.nTxHash));
        auto alternate{fixture.tx};
        alternate.nLockTime = 1; // A different Core txid cannot reuse the burn.
        check(transaction(fixture.mint, alternate), reservations, just_check,
              "mint-duplicate-transfer");

        const auto reject = [&](const CMintSyscoin& mint,
                                const CMutableTransaction& tx,
                                const std::string& reason,
                                const CAssetCoinInfo& asset = CAssetCoinInfo{}) {
            NEVMMintTxSet attempt;
            check(transaction(mint, tx), attempt, just_check, reason, asset);
            BOOST_CHECK(attempt.empty());
        };
        auto redirected{fixture.tx};
        redirected.vout[0].scriptPubKey = GetScriptForDestination(
            WitnessV0KeyHash{uint160(ParseHex("0100000000000000000000000000000000000000"))});
        reject(fixture.mint, redirected, "mint-mismatch-destination");
        CMintSyscoin extra_amount{valid};
        extra_amount.voutAssets[0].values.emplace_back(2, 1);
        auto extra_output{fixture.tx};
        extra_output.vout.emplace_back(0, redirected.vout[0].scriptPubKey);
        reject(extra_amount, extra_output, "mint-output-mismatch");
        CMintSyscoin extra_asset{valid};
        extra_asset.voutAssets.emplace_back(2, std::vector<CAssetOutValue>{{2, 1}});
        reject(extra_asset, extra_output, "assetallocation-single-asset");
        CMintSyscoin unspendable{valid};
        unspendable.voutAssets[0].values[0].n = 1;
        reject(unspendable, fixture.tx, "mint-mismatch-destination");
        reject(fixture.mint, fixture.tx, "mint-no-asset-inputs", CAssetCoinInfo{1, 1});

        // Every single-byte mutation is checked against the original roots.
        // Recompute the claimed transaction hash to reach the proof check
        // instead of relying only on its earlier hash comparison.
        for (const bool mutate_receipt : {false, true}) {
            const auto& bytes = mutate_receipt ? fixture.mint.vchReceiptParentNodes
                                              : fixture.mint.vchTxParentNodes;
            for (size_t i = 0; i < bytes.size(); ++i) {
                BOOST_TEST_CONTEXT("receipt=" << mutate_receipt << " byte=" << i) {
                    CMintSyscoin altered{valid};
                    (mutate_receipt ? altered.vchReceiptParentNodes : altered.vchTxParentNodes)[i] ^= 1;
                    if (!mutate_receipt) {
                        const auto hash{dev::sha3(dev::bytesConstRef(
                            altered.vchTxParentNodes.data() + altered.posTx,
                            altered.vchTxParentNodes.size() - altered.posTx)).asBytes()};
                        std::copy(hash.begin(), hash.end(), altered.nTxHash.begin());
                    }
                    reject(altered, fixture.tx, "any");
                }
            }
        }
    }
    pnevmtxmintdb->FlushDataToCache({fixture.mint.nTxHash});
    BOOST_REQUIRE(pnevmtxmintdb->FlushCacheToDisk());
    NEVMMintTxSet next_block;
    check(valid, next_block, false, "mint-exists");
    BOOST_CHECK(next_block.empty());
}

BOOST_AUTO_TEST_CASE(asset_amount_aggregate_range_checks)
{
    constexpr uint64_t SYSX = 123456;
    constexpr CAmount M = MAX_MONEY;
    // R = 2^64 - 18*M; each component is individually MoneyRange-valid.
    constexpr CAmount R = 446744073709551634LL;
    BOOST_REQUIRE(MoneyRange(R));
    BOOST_REQUIRE(MoneyRange(M));
    // Pairwise sums of MoneyRange values fit in int64.
    BOOST_REQUIRE(M <= std::numeric_limits<CAmount>::max() - M);

    std::vector<CAmount> amounts;
    amounts.push_back(1);
    for (int i = 0; i < 18; ++i) {
        amounts.push_back(M);
    }
    amounts.push_back(R);
    BOOST_REQUIRE_EQUAL(amounts.size(), 20U);

    // Per-output amounts are each in range and use unique indices.
    std::unordered_set<uint32_t> setOutputs;
    for (size_t i = 0; i < amounts.size(); ++i) {
        BOOST_CHECK(MoneyRange(amounts[i]));
        BOOST_CHECK(setOutputs.insert(static_cast<uint32_t>(i)).second);
    }

    // Without an aggregate range check, the uint64 modular sum of this vector
    // is 1 (mathematical total is 2^64+1). Emulate modular addition without
    // executing an overflow so integer-overflow sanitizers can run this test.
    uint64_t unchecked_sum = 0;
    for (CAmount a : amounts) {
        const uint64_t value = static_cast<uint64_t>(a);
        const uint64_t room = std::numeric_limits<uint64_t>::max() - unchecked_sum;
        unchecked_sum = value > room ? value - room - 1 : unchecked_sum + value;
    }
    BOOST_CHECK_EQUAL(unchecked_sum, uint64_t{1});

    // Consensus GetAssetValueOut must reject the same vector.
    CMutableTransaction mtx;
    mtx.nVersion = SYSCOIN_TX_VERSION_ALLOCATION_SEND;
    mtx.vout.resize(amounts.size());
    for (size_t i = 0; i < amounts.size(); ++i) {
        mtx.vout[i].nValue = 0;
        mtx.vout[i].scriptPubKey = CScript() << OP_TRUE;
        mtx.vout[i].assetInfo = CAssetCoinInfo(SYSX, amounts[i]);
    }
    CAssetsMap mapAssetOut;
    std::string err;
    BOOST_CHECK(!CTransaction(mtx).GetAssetValueOut(mapAssetOut, err));
    BOOST_CHECK_EQUAL(err, "bad-txns-asset-out-outofrange");

    // Two MAX_MONEY outputs for one asset are also rejected before the total
    // is updated past MAX_MONEY.
    BOOST_CHECK(!MoneyRange(M + M));
    CMutableTransaction two_max;
    two_max.nVersion = SYSCOIN_TX_VERSION_ALLOCATION_SEND;
    two_max.vout.resize(2);
    two_max.vout[0].assetInfo = CAssetCoinInfo(SYSX, M);
    two_max.vout[1].assetInfo = CAssetCoinInfo(SYSX, M);
    CAssetsMap two_max_map;
    std::string two_max_err;
    BOOST_CHECK(!CTransaction(two_max).GetAssetValueOut(two_max_map, two_max_err));
    BOOST_CHECK_EQUAL(two_max_err, "bad-txns-asset-out-outofrange");
    BOOST_CHECK(two_max_map.find(SYSX) == two_max_map.end() ||
                two_max_map.at(SYSX) == M);

    // In-range aggregate still succeeds.
    CMutableTransaction ok_mtx;
    ok_mtx.nVersion = SYSCOIN_TX_VERSION_ALLOCATION_SEND;
    ok_mtx.vout.resize(2);
    ok_mtx.vout[0].assetInfo = CAssetCoinInfo(SYSX, 1);
    ok_mtx.vout[1].assetInfo = CAssetCoinInfo(SYSX, 2);
    CAssetsMap ok_map;
    std::string ok_err;
    BOOST_CHECK(CTransaction(ok_mtx).GetAssetValueOut(ok_map, ok_err));
    BOOST_CHECK_EQUAL(ok_map.at(SYSX), 3);
}

BOOST_AUTO_TEST_CASE(test_Get)
{
    FillableSigningProvider keystore;
    CCoinsView coinsDummy;
    CCoinsViewCache coins(&coinsDummy);
    std::vector<CMutableTransaction> dummyTransactions =
        SetupDummyInputs(keystore, coins, {11*CENT, 50*CENT, 21*CENT, 22*CENT});

    CMutableTransaction t1;
    t1.vin.resize(3);
    t1.vin[0].prevout.hash = dummyTransactions[0].GetHash();
    t1.vin[0].prevout.n = 1;
    t1.vin[0].scriptSig << std::vector<unsigned char>(65, 0);
    t1.vin[1].prevout.hash = dummyTransactions[1].GetHash();
    t1.vin[1].prevout.n = 0;
    t1.vin[1].scriptSig << std::vector<unsigned char>(65, 0) << std::vector<unsigned char>(33, 4);
    t1.vin[2].prevout.hash = dummyTransactions[1].GetHash();
    t1.vin[2].prevout.n = 1;
    t1.vin[2].scriptSig << std::vector<unsigned char>(65, 0) << std::vector<unsigned char>(33, 4);
    t1.vout.resize(2);
    t1.vout[0].nValue = 90*CENT;
    t1.vout[0].scriptPubKey << OP_1;

    BOOST_CHECK(AreInputsStandard(CTransaction(t1), coins));
}

static void CreateCreditAndSpend(const FillableSigningProvider& keystore, const CScript& outscript, CTransactionRef& output, CMutableTransaction& input, bool success = true)
{
    CMutableTransaction outputm;
    outputm.nVersion = 1;
    outputm.vin.resize(1);
    outputm.vin[0].prevout.SetNull();
    outputm.vin[0].scriptSig = CScript();
    outputm.vout.resize(1);
    outputm.vout[0].nValue = 1;
    outputm.vout[0].scriptPubKey = outscript;
    CDataStream ssout(SER_NETWORK, PROTOCOL_VERSION);
    ssout << outputm;
    ssout >> output;
    assert(output->vin.size() == 1);
    assert(output->vin[0] == outputm.vin[0]);
    assert(output->vout.size() == 1);
    assert(output->vout[0] == outputm.vout[0]);

    CMutableTransaction inputm;
    inputm.nVersion = 1;
    inputm.vin.resize(1);
    inputm.vin[0].prevout.hash = output->GetHash();
    inputm.vin[0].prevout.n = 0;
    inputm.vout.resize(1);
    inputm.vout[0].nValue = 1;
    inputm.vout[0].scriptPubKey = CScript();
    SignatureData empty;
    bool ret = SignSignature(keystore, *output, inputm, 0, SIGHASH_ALL, empty);
    assert(ret == success);
    CDataStream ssin(SER_NETWORK, PROTOCOL_VERSION);
    ssin << inputm;
    ssin >> input;
    assert(input.vin.size() == 1);
    assert(input.vin[0] == inputm.vin[0]);
    assert(input.vout.size() == 1);
    assert(input.vout[0] == inputm.vout[0]);
    assert(input.vin[0].scriptWitness.stack == inputm.vin[0].scriptWitness.stack);
}

static void CheckWithFlag(const CTransactionRef& output, const CMutableTransaction& input, uint32_t flags, bool success)
{
    ScriptError error;
    CTransaction inputi(input);
    bool ret = VerifyScript(inputi.vin[0].scriptSig, output->vout[0].scriptPubKey, &inputi.vin[0].scriptWitness, flags, TransactionSignatureChecker(&inputi, 0, output->vout[0].nValue, MissingDataBehavior::ASSERT_FAIL), &error);
    assert(ret == success);
}

static CScript PushAll(const std::vector<valtype>& values)
{
    CScript result;
    for (const valtype& v : values) {
        if (v.size() == 0) {
            result << OP_0;
        } else if (v.size() == 1 && v[0] >= 1 && v[0] <= 16) {
            result << CScript::EncodeOP_N(v[0]);
        } else if (v.size() == 1 && v[0] == 0x81) {
            result << OP_1NEGATE;
        } else {
            result << v;
        }
    }
    return result;
}

static void ReplaceRedeemScript(CScript& script, const CScript& redeemScript)
{
    std::vector<valtype> stack;
    EvalScript(stack, script, SCRIPT_VERIFY_STRICTENC, BaseSignatureChecker(), SigVersion::BASE);
    assert(stack.size() > 0);
    stack.back() = std::vector<unsigned char>(redeemScript.begin(), redeemScript.end());
    script = PushAll(stack);
}

BOOST_AUTO_TEST_CASE(test_big_witness_transaction)
{
    CMutableTransaction mtx;
    mtx.nVersion = 1;

    CKey key;
    key.MakeNewKey(true); // Need to use compressed keys in segwit or the signing will fail
    FillableSigningProvider keystore;
    BOOST_CHECK(keystore.AddKeyPubKey(key, key.GetPubKey()));
    CKeyID hash = key.GetPubKey().GetID();
    CScript scriptPubKey = CScript() << OP_0 << std::vector<unsigned char>(hash.begin(), hash.end());

    std::vector<int> sigHashes;
    sigHashes.push_back(SIGHASH_NONE | SIGHASH_ANYONECANPAY);
    sigHashes.push_back(SIGHASH_SINGLE | SIGHASH_ANYONECANPAY);
    sigHashes.push_back(SIGHASH_ALL | SIGHASH_ANYONECANPAY);
    sigHashes.push_back(SIGHASH_NONE);
    sigHashes.push_back(SIGHASH_SINGLE);
    sigHashes.push_back(SIGHASH_ALL);

    // create a big transaction of 4500 inputs signed by the same key
    for(uint32_t ij = 0; ij < 4500; ij++) {
        uint32_t i = mtx.vin.size();
        uint256 prevId;
        prevId.SetHex("0000000000000000000000000000000000000000000000000000000000000100");
        COutPoint outpoint(prevId, i);

        mtx.vin.resize(mtx.vin.size() + 1);
        mtx.vin[i].prevout = outpoint;
        mtx.vin[i].scriptSig = CScript();

        mtx.vout.resize(mtx.vout.size() + 1);
        mtx.vout[i].nValue = 1000;
        mtx.vout[i].scriptPubKey = CScript() << OP_1;
    }

    // sign all inputs
    for(uint32_t i = 0; i < mtx.vin.size(); i++) {
        SignatureData empty;
        bool hashSigned = SignSignature(keystore, scriptPubKey, mtx, i, 1000, sigHashes.at(i % sigHashes.size()), empty);
        assert(hashSigned);
    }

    CDataStream ssout(SER_NETWORK, PROTOCOL_VERSION);
    ssout << mtx;
    CTransaction tx(deserialize, ssout);

    // check all inputs concurrently, with the cache
    PrecomputedTransactionData txdata(tx);
    CCheckQueue<CScriptCheck> scriptcheckqueue(128);
    CCheckQueueControl<CScriptCheck> control(&scriptcheckqueue);

    scriptcheckqueue.StartWorkerThreads(20);

    std::vector<Coin> coins;
    for(uint32_t i = 0; i < mtx.vin.size(); i++) {
        Coin coin;
        coin.nHeight = 1;
        coin.fCoinBase = false;
        coin.out.nValue = 1000;
        coin.out.scriptPubKey = scriptPubKey;
        coins.emplace_back(std::move(coin));
    }

    for(uint32_t i = 0; i < mtx.vin.size(); i++) {
        std::vector<CScriptCheck> vChecks;
        vChecks.emplace_back(coins[tx.vin[i].prevout.n].out, tx, i, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS, false, &txdata);
        control.Add(std::move(vChecks));
    }

    bool controlCheck = control.Wait();
    assert(controlCheck);
    scriptcheckqueue.StopWorkerThreads();
}

SignatureData CombineSignatures(const CMutableTransaction& input1, const CMutableTransaction& input2, const CTransactionRef tx)
{
    SignatureData sigdata;
    sigdata = DataFromTransaction(input1, 0, tx->vout[0]);
    sigdata.MergeSignatureData(DataFromTransaction(input2, 0, tx->vout[0]));
    ProduceSignature(DUMMY_SIGNING_PROVIDER, MutableTransactionSignatureCreator(input1, 0, tx->vout[0].nValue, SIGHASH_ALL), tx->vout[0].scriptPubKey, sigdata);
    return sigdata;
}

BOOST_AUTO_TEST_CASE(test_witness)
{
    FillableSigningProvider keystore, keystore2;
    CKey key1, key2, key3, key1L, key2L;
    CPubKey pubkey1, pubkey2, pubkey3, pubkey1L, pubkey2L;
    key1.MakeNewKey(true);
    key2.MakeNewKey(true);
    key3.MakeNewKey(true);
    key1L.MakeNewKey(false);
    key2L.MakeNewKey(false);
    pubkey1 = key1.GetPubKey();
    pubkey2 = key2.GetPubKey();
    pubkey3 = key3.GetPubKey();
    pubkey1L = key1L.GetPubKey();
    pubkey2L = key2L.GetPubKey();
    BOOST_CHECK(keystore.AddKeyPubKey(key1, pubkey1));
    BOOST_CHECK(keystore.AddKeyPubKey(key2, pubkey2));
    BOOST_CHECK(keystore.AddKeyPubKey(key1L, pubkey1L));
    BOOST_CHECK(keystore.AddKeyPubKey(key2L, pubkey2L));
    CScript scriptPubkey1, scriptPubkey2, scriptPubkey1L, scriptPubkey2L, scriptMulti;
    scriptPubkey1 << ToByteVector(pubkey1) << OP_CHECKSIG;
    scriptPubkey2 << ToByteVector(pubkey2) << OP_CHECKSIG;
    scriptPubkey1L << ToByteVector(pubkey1L) << OP_CHECKSIG;
    scriptPubkey2L << ToByteVector(pubkey2L) << OP_CHECKSIG;
    std::vector<CPubKey> oneandthree;
    oneandthree.push_back(pubkey1);
    oneandthree.push_back(pubkey3);
    scriptMulti = GetScriptForMultisig(2, oneandthree);
    BOOST_CHECK(keystore.AddCScript(scriptPubkey1));
    BOOST_CHECK(keystore.AddCScript(scriptPubkey2));
    BOOST_CHECK(keystore.AddCScript(scriptPubkey1L));
    BOOST_CHECK(keystore.AddCScript(scriptPubkey2L));
    BOOST_CHECK(keystore.AddCScript(scriptMulti));
    CScript destination_script_1, destination_script_2, destination_script_1L, destination_script_2L, destination_script_multi;
    destination_script_1 = GetScriptForDestination(WitnessV0KeyHash(pubkey1));
    destination_script_2 = GetScriptForDestination(WitnessV0KeyHash(pubkey2));
    destination_script_1L = GetScriptForDestination(WitnessV0KeyHash(pubkey1L));
    destination_script_2L = GetScriptForDestination(WitnessV0KeyHash(pubkey2L));
    destination_script_multi = GetScriptForDestination(WitnessV0ScriptHash(scriptMulti));
    BOOST_CHECK(keystore.AddCScript(destination_script_1));
    BOOST_CHECK(keystore.AddCScript(destination_script_2));
    BOOST_CHECK(keystore.AddCScript(destination_script_1L));
    BOOST_CHECK(keystore.AddCScript(destination_script_2L));
    BOOST_CHECK(keystore.AddCScript(destination_script_multi));
    BOOST_CHECK(keystore2.AddCScript(scriptMulti));
    BOOST_CHECK(keystore2.AddCScript(destination_script_multi));
    BOOST_CHECK(keystore2.AddKeyPubKey(key3, pubkey3));

    CTransactionRef output1, output2;
    CMutableTransaction input1, input2;

    // Normal pay-to-compressed-pubkey.
    CreateCreditAndSpend(keystore, scriptPubkey1, output1, input1);
    CreateCreditAndSpend(keystore, scriptPubkey2, output2, input2);
    CheckWithFlag(output1, input1, 0, true);
    CheckWithFlag(output1, input1, SCRIPT_VERIFY_P2SH, true);
    CheckWithFlag(output1, input1, SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, true);
    CheckWithFlag(output1, input1, STANDARD_SCRIPT_VERIFY_FLAGS, true);
    CheckWithFlag(output1, input2, 0, false);
    CheckWithFlag(output1, input2, SCRIPT_VERIFY_P2SH, false);
    CheckWithFlag(output1, input2, SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, false);
    CheckWithFlag(output1, input2, STANDARD_SCRIPT_VERIFY_FLAGS, false);

    // P2SH pay-to-compressed-pubkey.
    CreateCreditAndSpend(keystore, GetScriptForDestination(ScriptHash(scriptPubkey1)), output1, input1);
    CreateCreditAndSpend(keystore, GetScriptForDestination(ScriptHash(scriptPubkey2)), output2, input2);
    ReplaceRedeemScript(input2.vin[0].scriptSig, scriptPubkey1);
    CheckWithFlag(output1, input1, 0, true);
    CheckWithFlag(output1, input1, SCRIPT_VERIFY_P2SH, true);
    CheckWithFlag(output1, input1, SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, true);
    CheckWithFlag(output1, input1, STANDARD_SCRIPT_VERIFY_FLAGS, true);
    CheckWithFlag(output1, input2, 0, true);
    CheckWithFlag(output1, input2, SCRIPT_VERIFY_P2SH, false);
    CheckWithFlag(output1, input2, SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, false);
    CheckWithFlag(output1, input2, STANDARD_SCRIPT_VERIFY_FLAGS, false);

    // Witness pay-to-compressed-pubkey (v0).
    CreateCreditAndSpend(keystore, destination_script_1, output1, input1);
    CreateCreditAndSpend(keystore, destination_script_2, output2, input2);
    CheckWithFlag(output1, input1, 0, true);
    CheckWithFlag(output1, input1, SCRIPT_VERIFY_P2SH, true);
    CheckWithFlag(output1, input1, SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, true);
    CheckWithFlag(output1, input1, STANDARD_SCRIPT_VERIFY_FLAGS, true);
    CheckWithFlag(output1, input2, 0, true);
    CheckWithFlag(output1, input2, SCRIPT_VERIFY_P2SH, true);
    CheckWithFlag(output1, input2, SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, false);
    CheckWithFlag(output1, input2, STANDARD_SCRIPT_VERIFY_FLAGS, false);

    // P2SH witness pay-to-compressed-pubkey (v0).
    CreateCreditAndSpend(keystore, GetScriptForDestination(ScriptHash(destination_script_1)), output1, input1);
    CreateCreditAndSpend(keystore, GetScriptForDestination(ScriptHash(destination_script_2)), output2, input2);
    ReplaceRedeemScript(input2.vin[0].scriptSig, destination_script_1);
    CheckWithFlag(output1, input1, 0, true);
    CheckWithFlag(output1, input1, SCRIPT_VERIFY_P2SH, true);
    CheckWithFlag(output1, input1, SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, true);
    CheckWithFlag(output1, input1, STANDARD_SCRIPT_VERIFY_FLAGS, true);
    CheckWithFlag(output1, input2, 0, true);
    CheckWithFlag(output1, input2, SCRIPT_VERIFY_P2SH, true);
    CheckWithFlag(output1, input2, SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, false);
    CheckWithFlag(output1, input2, STANDARD_SCRIPT_VERIFY_FLAGS, false);

    // Normal pay-to-uncompressed-pubkey.
    CreateCreditAndSpend(keystore, scriptPubkey1L, output1, input1);
    CreateCreditAndSpend(keystore, scriptPubkey2L, output2, input2);
    CheckWithFlag(output1, input1, 0, true);
    CheckWithFlag(output1, input1, SCRIPT_VERIFY_P2SH, true);
    CheckWithFlag(output1, input1, SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, true);
    CheckWithFlag(output1, input1, STANDARD_SCRIPT_VERIFY_FLAGS, true);
    CheckWithFlag(output1, input2, 0, false);
    CheckWithFlag(output1, input2, SCRIPT_VERIFY_P2SH, false);
    CheckWithFlag(output1, input2, SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, false);
    CheckWithFlag(output1, input2, STANDARD_SCRIPT_VERIFY_FLAGS, false);

    // P2SH pay-to-uncompressed-pubkey.
    CreateCreditAndSpend(keystore, GetScriptForDestination(ScriptHash(scriptPubkey1L)), output1, input1);
    CreateCreditAndSpend(keystore, GetScriptForDestination(ScriptHash(scriptPubkey2L)), output2, input2);
    ReplaceRedeemScript(input2.vin[0].scriptSig, scriptPubkey1L);
    CheckWithFlag(output1, input1, 0, true);
    CheckWithFlag(output1, input1, SCRIPT_VERIFY_P2SH, true);
    CheckWithFlag(output1, input1, SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, true);
    CheckWithFlag(output1, input1, STANDARD_SCRIPT_VERIFY_FLAGS, true);
    CheckWithFlag(output1, input2, 0, true);
    CheckWithFlag(output1, input2, SCRIPT_VERIFY_P2SH, false);
    CheckWithFlag(output1, input2, SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, false);
    CheckWithFlag(output1, input2, STANDARD_SCRIPT_VERIFY_FLAGS, false);

    // Signing disabled for witness pay-to-uncompressed-pubkey (v1).
    CreateCreditAndSpend(keystore, destination_script_1L, output1, input1, false);
    CreateCreditAndSpend(keystore, destination_script_2L, output2, input2, false);

    // Signing disabled for P2SH witness pay-to-uncompressed-pubkey (v1).
    CreateCreditAndSpend(keystore, GetScriptForDestination(ScriptHash(destination_script_1L)), output1, input1, false);
    CreateCreditAndSpend(keystore, GetScriptForDestination(ScriptHash(destination_script_2L)), output2, input2, false);

    // Normal 2-of-2 multisig
    CreateCreditAndSpend(keystore, scriptMulti, output1, input1, false);
    CheckWithFlag(output1, input1, 0, false);
    CreateCreditAndSpend(keystore2, scriptMulti, output2, input2, false);
    CheckWithFlag(output2, input2, 0, false);
    BOOST_CHECK(*output1 == *output2);
    UpdateInput(input1.vin[0], CombineSignatures(input1, input2, output1));
    CheckWithFlag(output1, input1, STANDARD_SCRIPT_VERIFY_FLAGS, true);

    // P2SH 2-of-2 multisig
    CreateCreditAndSpend(keystore, GetScriptForDestination(ScriptHash(scriptMulti)), output1, input1, false);
    CheckWithFlag(output1, input1, 0, true);
    CheckWithFlag(output1, input1, SCRIPT_VERIFY_P2SH, false);
    CreateCreditAndSpend(keystore2, GetScriptForDestination(ScriptHash(scriptMulti)), output2, input2, false);
    CheckWithFlag(output2, input2, 0, true);
    CheckWithFlag(output2, input2, SCRIPT_VERIFY_P2SH, false);
    BOOST_CHECK(*output1 == *output2);
    UpdateInput(input1.vin[0], CombineSignatures(input1, input2, output1));
    CheckWithFlag(output1, input1, SCRIPT_VERIFY_P2SH, true);
    CheckWithFlag(output1, input1, STANDARD_SCRIPT_VERIFY_FLAGS, true);

    // Witness 2-of-2 multisig
    CreateCreditAndSpend(keystore, destination_script_multi, output1, input1, false);
    CheckWithFlag(output1, input1, 0, true);
    CheckWithFlag(output1, input1, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS, false);
    CreateCreditAndSpend(keystore2, destination_script_multi, output2, input2, false);
    CheckWithFlag(output2, input2, 0, true);
    CheckWithFlag(output2, input2, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS, false);
    BOOST_CHECK(*output1 == *output2);
    UpdateInput(input1.vin[0], CombineSignatures(input1, input2, output1));
    CheckWithFlag(output1, input1, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS, true);
    CheckWithFlag(output1, input1, STANDARD_SCRIPT_VERIFY_FLAGS, true);

    // P2SH witness 2-of-2 multisig
    CreateCreditAndSpend(keystore, GetScriptForDestination(ScriptHash(destination_script_multi)), output1, input1, false);
    CheckWithFlag(output1, input1, SCRIPT_VERIFY_P2SH, true);
    CheckWithFlag(output1, input1, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS, false);
    CreateCreditAndSpend(keystore2, GetScriptForDestination(ScriptHash(destination_script_multi)), output2, input2, false);
    CheckWithFlag(output2, input2, SCRIPT_VERIFY_P2SH, true);
    CheckWithFlag(output2, input2, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS, false);
    BOOST_CHECK(*output1 == *output2);
    UpdateInput(input1.vin[0], CombineSignatures(input1, input2, output1));
    CheckWithFlag(output1, input1, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS, true);
    CheckWithFlag(output1, input1, STANDARD_SCRIPT_VERIFY_FLAGS, true);
}

BOOST_AUTO_TEST_CASE(pq_owner_data_relay_limits)
{
    using namespace llmq::pq;
    CMutableTransaction tx;
    tx.nVersion = SYSCOIN_TX_VERSION_PQ_GLOBAL_KEY;
    tx.vin.emplace_back(COutPoint{uint256{1}, 0});
    tx.vin[0].scriptSig << std::vector<unsigned char>(65, 0);
    GlobalKeyTxPayload registration;
    registration.operation = GlobalKeyOperation::ROTATE;
    registration.owner_type = GlobalKeyOwner::P2MR;
    registration.pro_tx_hash = uint256{2};
    registration.candidate.key_version = 2;
    registration.candidate.public_key[0] = 1;
    auto& child = registration.candidate.child_key_commitment;
    child.generation = 1;
    child.tree_id = uint256{3};
    child.root = uint256{4};
    registration.transaction_inputs_hash = CalcTxInputsHash(CTransaction{tx});
    registration.owner_key_version = 1;
    registration.owner_leaf_version = shrincs_dev::OWNER_SUITE;
    registration.shrincs_owner_opening[0] = 1;
    registration.next_owner_commitment[0] = 2;
    // Relay checks encoding and input binding. Consensus verifies the signatures.
    registration.shrincs_owner_authorization.assign(shrincs_dev::STATELESS_SIGNATURE_BYTES, 0xff);
    registration.authorization[0] = registration.candidate_pop[0] = 0xff;
    CDataStream stream{SER_NETWORK, PROTOCOL_VERSION};
    stream << registration;
    const auto payload{ToByteVector(MakeUCharSpan(stream))};
    BOOST_REQUIRE_EQUAL(payload.size(), GlobalKeyTxPayload::MAX_WIRE_SIZE);
    tx.vout.emplace_back(0, CScript{} << OP_RETURN << payload);
    const auto check = [](const CMutableTransaction& candidate, bool standard, const std::string& expected = "scriptpubkey",
                          bool active = true, std::optional<unsigned> limit = MAX_OP_RETURN_RELAY) {
        std::string reason;
        BOOST_CHECK_EQUAL(IsStandardTx(CTransaction{candidate}, limit, g_bare_multi, g_dust, reason, active, active), standard);
        BOOST_CHECK_EQUAL(reason, standard ? "" : expected);
    };
    check(tx, true);
    check(tx, false, "scriptpubkey", false);
    check(tx, false, "scriptpubkey", true, std::nullopt);
    auto changed = tx;
    ++changed.vin[0].prevout.n;
    check(changed, false);
    for (size_t i : {0U, 1U}) {
        changed = tx;
        changed.vout[0].scriptPubKey[4 + i] ^= 1;
        check(changed, false);
    }
    for (auto op : {OP_0, OP_RETURN}) {
        changed = tx;
        changed.vout[0].scriptPubKey << op;
        check(changed, false);
    }
    CScript noncanonical;
    noncanonical << OP_RETURN << OP_PUSHDATA4;
    for (unsigned shift = 0; shift < 32; shift += 8) {
        noncanonical.push_back(static_cast<unsigned char>(payload.size() >> shift));
    }
    noncanonical.insert(noncanonical.end(), payload.begin(), payload.end());
    changed = tx;
    changed.vout[0].scriptPubKey = noncanonical;
    check(changed, false);
    changed = tx;
    changed.vout[0].nValue = 1;
    check(changed, false);
    changed = tx;
    changed.vout.push_back(tx.vout[0]);
    check(changed, false, "multi-op-return");
    for (int version : {int{SYSCOIN_TX_VERSION_MN_REGISTER}, int{SYSCOIN_TX_VERSION_MN_UPDATE_REGISTRAR}}) {
        changed = tx;
        changed.nVersion = version;
        check(changed, false);
        changed.vout[0].scriptPubKey = CScript{} << OP_RETURN << std::vector<unsigned char>(MAX_SCRIPT_SIZE - 4);
        check(changed, true);
        changed.vout[0].scriptPubKey = CScript{} << OP_RETURN << std::vector<unsigned char>(MAX_SCRIPT_SIZE - 3);
        check(changed, false);
    }
    changed = tx;
    changed.nVersion = 2;
    check(changed, false);
}

BOOST_AUTO_TEST_CASE(test_IsStandard)
{
    FillableSigningProvider keystore;
    CCoinsView coinsDummy;
    CCoinsViewCache coins(&coinsDummy);
    std::vector<CMutableTransaction> dummyTransactions =
        SetupDummyInputs(keystore, coins, {11*CENT, 50*CENT, 21*CENT, 22*CENT});

    CMutableTransaction t;
    t.vin.resize(1);
    t.vin[0].prevout.hash = dummyTransactions[0].GetHash();
    t.vin[0].prevout.n = 1;
    t.vin[0].scriptSig << std::vector<unsigned char>(65, 0);
    t.vout.resize(1);
    t.vout[0].nValue = 90*CENT;
    CKey key;
    key.MakeNewKey(true);
    t.vout[0].scriptPubKey = GetScriptForDestination(PKHash(key.GetPubKey()));

    constexpr auto CheckIsStandard = [](const auto& t) {
        std::string reason;
        BOOST_CHECK(IsStandardTx(CTransaction{t}, MAX_OP_RETURN_RELAY, g_bare_multi, g_dust, reason));
        BOOST_CHECK(reason.empty());
    };
    constexpr auto CheckIsNotStandard = [](const auto& t, const std::string& reason_in) {
        std::string reason;
        BOOST_CHECK(!IsStandardTx(CTransaction{t}, MAX_OP_RETURN_RELAY, g_bare_multi, g_dust, reason));
        BOOST_CHECK_EQUAL(reason_in, reason);
    };

    CheckIsStandard(t);

    // Check dust with default relay fee:
    CAmount nDustThreshold = 182 * g_dust.GetFeePerK() / 1000;
    BOOST_CHECK_EQUAL(nDustThreshold, 546);
    // dust:
    t.vout[0].nValue = nDustThreshold - 1;
    CheckIsNotStandard(t, "dust");
    // not dust:
    t.vout[0].nValue = nDustThreshold;
    CheckIsStandard(t);

    // Disallowed nVersion
    t.nVersion = -1;
    CheckIsNotStandard(t, "version");

    t.nVersion = 0;
    CheckIsNotStandard(t, "version");

    t.nVersion = 3;
    CheckIsNotStandard(t, "version");

    // Allowed nVersion
    t.nVersion = 1;
    CheckIsStandard(t);

    t.nVersion = 2;
    CheckIsStandard(t);

    // Check dust with odd relay fee to verify rounding:
    // nDustThreshold = 182 * 3702 / 1000
    g_dust = CFeeRate(3702);
    // dust:
    t.vout[0].nValue = 674 - 1;
    CheckIsNotStandard(t, "dust");
    // not dust:
    t.vout[0].nValue = 674;
    CheckIsStandard(t);
    g_dust = CFeeRate{DUST_RELAY_TX_FEE};

    t.vout[0].scriptPubKey = CScript() << OP_1;
    CheckIsNotStandard(t, "scriptpubkey");

    // MAX_OP_RETURN_RELAY-byte TxoutType::NULL_DATA (standard)
    t.vout[0].scriptPubKey = CScript() << OP_RETURN << ParseHex("04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef3804678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38");
    BOOST_CHECK_EQUAL(MAX_OP_RETURN_RELAY, t.vout[0].scriptPubKey.size());
    CheckIsStandard(t);

    // MAX_OP_RETURN_RELAY+1-byte TxoutType::NULL_DATA (non-standard)
    t.vout[0].scriptPubKey = CScript() << OP_RETURN << ParseHex("04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef3804678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef3800");
    BOOST_CHECK_EQUAL(MAX_OP_RETURN_RELAY + 1, t.vout[0].scriptPubKey.size());
    CheckIsNotStandard(t, "scriptpubkey");

    // Data payload can be encoded in any way...
    t.vout[0].scriptPubKey = CScript() << OP_RETURN << ParseHex("");
    CheckIsStandard(t);
    t.vout[0].scriptPubKey = CScript() << OP_RETURN << ParseHex("00") << ParseHex("01");
    CheckIsStandard(t);
    // OP_RESERVED *is* considered to be a PUSHDATA type opcode by IsPushOnly()!
    t.vout[0].scriptPubKey = CScript() << OP_RETURN << OP_RESERVED << -1 << 0 << ParseHex("01") << 2 << 3 << 4 << 5 << 6 << 7 << 8 << 9 << 10 << 11 << 12 << 13 << 14 << 15 << 16;
    CheckIsStandard(t);
    t.vout[0].scriptPubKey = CScript() << OP_RETURN << 0 << ParseHex("01") << 2 << ParseHex("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    CheckIsStandard(t);

    // ...so long as it only contains PUSHDATA's
    t.vout[0].scriptPubKey = CScript() << OP_RETURN << OP_RETURN;
    CheckIsNotStandard(t, "scriptpubkey");

    // TxoutType::NULL_DATA w/o PUSHDATA
    t.vout.resize(1);
    t.vout[0].scriptPubKey = CScript() << OP_RETURN;
    CheckIsStandard(t);

    // Only one TxoutType::NULL_DATA permitted in all cases
    t.vout.resize(2);
    t.vout[0].scriptPubKey = CScript() << OP_RETURN << ParseHex("04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38");
    t.vout[0].nValue = 0;
    t.vout[1].scriptPubKey = CScript() << OP_RETURN << ParseHex("04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38");
    t.vout[1].nValue = 0;
    CheckIsNotStandard(t, "multi-op-return");

    t.vout[0].scriptPubKey = CScript() << OP_RETURN << ParseHex("04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38");
    t.vout[1].scriptPubKey = CScript() << OP_RETURN;
    CheckIsNotStandard(t, "multi-op-return");

    t.vout[0].scriptPubKey = CScript() << OP_RETURN;
    t.vout[1].scriptPubKey = CScript() << OP_RETURN;
    CheckIsNotStandard(t, "multi-op-return");

    // Check large scriptSig (non-standard if size is >1650 bytes)
    t.vout.resize(1);
    t.vout[0].nValue = MAX_MONEY;
    t.vout[0].scriptPubKey = GetScriptForDestination(PKHash(key.GetPubKey()));
    // OP_PUSHDATA2 with len (3 bytes) + data (1647 bytes) = 1650 bytes
    t.vin[0].scriptSig = CScript() << std::vector<unsigned char>(1647, 0); // 1650
    CheckIsStandard(t);

    t.vin[0].scriptSig = CScript() << std::vector<unsigned char>(1648, 0); // 1651
    CheckIsNotStandard(t, "scriptsig-size");

    // Check scriptSig format (non-standard if there are any other ops than just PUSHs)
    t.vin[0].scriptSig = CScript()
        << OP_TRUE << OP_0 << OP_1NEGATE << OP_16 // OP_n (single byte pushes: n = 1, 0, -1, 16)
        << std::vector<unsigned char>(75, 0)      // OP_PUSHx [...x bytes...]
        << std::vector<unsigned char>(235, 0)     // OP_PUSHDATA1 x [...x bytes...]
        << std::vector<unsigned char>(1234, 0)    // OP_PUSHDATA2 x [...x bytes...]
        << OP_9;
    CheckIsStandard(t);

    const std::vector<unsigned char> non_push_ops = { // arbitrary set of non-push operations
        OP_NOP, OP_VERIFY, OP_IF, OP_ROT, OP_3DUP, OP_SIZE, OP_EQUAL, OP_ADD, OP_SUB,
        OP_HASH256, OP_CODESEPARATOR, OP_CHECKSIG, OP_CHECKLOCKTIMEVERIFY };

    CScript::const_iterator pc = t.vin[0].scriptSig.begin();
    while (pc < t.vin[0].scriptSig.end()) {
        opcodetype opcode;
        CScript::const_iterator prev_pc = pc;
        t.vin[0].scriptSig.GetOp(pc, opcode); // advance to next op
        // for the sake of simplicity, we only replace single-byte push operations
        if (opcode >= 1 && opcode <= OP_PUSHDATA4)
            continue;

        int index = prev_pc - t.vin[0].scriptSig.begin();
        unsigned char orig_op = *prev_pc; // save op
        // replace current push-op with each non-push-op
        for (auto op : non_push_ops) {
            t.vin[0].scriptSig[index] = op;
            CheckIsNotStandard(t, "scriptsig-not-pushonly");
        }
        t.vin[0].scriptSig[index] = orig_op; // restore op
        CheckIsStandard(t);
    }

    // Check tx-size (non-standard if transaction weight is > MAX_STANDARD_TX_WEIGHT)
    t.vin.clear();
    t.vin.resize(2438); // size per input (empty scriptSig): 41 bytes
    t.vout[0].scriptPubKey = CScript() << OP_RETURN << std::vector<unsigned char>(19, 0); // output size: 30 bytes
    // tx header:                12 bytes =>     48 vbytes
    // 2438 inputs: 2438*41 = 99958 bytes => 399832 vbytes
    //    1 output:              30 bytes =>    120 vbytes
    //                      ===============================
    //                                total: 400000 vbytes
    BOOST_CHECK_EQUAL(GetTransactionWeight(CTransaction(t)), 400000);
    CheckIsStandard(t);

    // increase output size by one byte, so we end up with 400004 vbytes
    t.vout[0].scriptPubKey = CScript() << OP_RETURN << std::vector<unsigned char>(20, 0); // output size: 31 bytes
    BOOST_CHECK_EQUAL(GetTransactionWeight(CTransaction(t)), 400004);
    CheckIsNotStandard(t, "tx-size");

    // Check bare multisig (standard if policy flag g_bare_multi is set)
    g_bare_multi = true;
    t.vout[0].scriptPubKey = GetScriptForMultisig(1, {key.GetPubKey()}); // simple 1-of-1
    t.vin.resize(1);
    t.vin[0].scriptSig = CScript() << std::vector<unsigned char>(65, 0);
    CheckIsStandard(t);

    g_bare_multi = false;
    CheckIsNotStandard(t, "bare-multisig");
    g_bare_multi = DEFAULT_PERMIT_BAREMULTISIG;

    // Check compressed P2PK outputs dust threshold (must have leading 02 or 03)
    t.vout[0].scriptPubKey = CScript() << std::vector<unsigned char>(33, 0x02) << OP_CHECKSIG;
    t.vout[0].nValue = 576;
    CheckIsStandard(t);
    t.vout[0].nValue = 575;
    CheckIsNotStandard(t, "dust");

    // Check uncompressed P2PK outputs dust threshold (must have leading 04/06/07)
    t.vout[0].scriptPubKey = CScript() << std::vector<unsigned char>(65, 0x04) << OP_CHECKSIG;
    t.vout[0].nValue = 672;
    CheckIsStandard(t);
    t.vout[0].nValue = 671;
    CheckIsNotStandard(t, "dust");

    // Check P2PKH outputs dust threshold
    t.vout[0].scriptPubKey = CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, 0) << OP_EQUALVERIFY << OP_CHECKSIG;
    t.vout[0].nValue = 546;
    CheckIsStandard(t);
    t.vout[0].nValue = 545;
    CheckIsNotStandard(t, "dust");

    // Check P2SH outputs dust threshold
    t.vout[0].scriptPubKey = CScript() << OP_HASH160 << std::vector<unsigned char>(20, 0) << OP_EQUAL;
    t.vout[0].nValue = 540;
    CheckIsStandard(t);
    t.vout[0].nValue = 539;
    CheckIsNotStandard(t, "dust");

    // Check P2WPKH outputs dust threshold
    t.vout[0].scriptPubKey = CScript() << OP_0 << std::vector<unsigned char>(20, 0);
    t.vout[0].nValue = 294;
    CheckIsStandard(t);
    t.vout[0].nValue = 293;
    CheckIsNotStandard(t, "dust");

    // Check P2WSH outputs dust threshold
    t.vout[0].scriptPubKey = CScript() << OP_0 << std::vector<unsigned char>(32, 0);
    t.vout[0].nValue = 330;
    CheckIsStandard(t);
    t.vout[0].nValue = 329;
    CheckIsNotStandard(t, "dust");

    // Check P2TR outputs dust threshold (Invalid xonly key ok!)
    t.vout[0].scriptPubKey = CScript() << OP_1 << std::vector<unsigned char>(32, 0);
    t.vout[0].nValue = 330;
    CheckIsStandard(t);
    t.vout[0].nValue = 329;
    CheckIsNotStandard(t, "dust");

    // Check future Witness Program versions dust threshold (non-32-byte pushes are undefined for version 1)
    for (int op = OP_1; op <= OP_16; op += 1) {
        t.vout[0].scriptPubKey = CScript() << (opcodetype)op << std::vector<unsigned char>(2, 0);
        t.vout[0].nValue = 240;
        CheckIsStandard(t);

        t.vout[0].nValue = 239;
        CheckIsNotStandard(t, "dust");
    }
}

static CBlock MakeNEVMCoinbaseBlock(const std::vector<unsigned char>& syscoin_payload)
{
    CMutableTransaction coinbase;
    coinbase.nVersion = 1;
    coinbase.vin.resize(1);
    coinbase.vin[0].prevout.SetNull();
    coinbase.vin[0].scriptSig = CScript() << 0;
    coinbase.vout.resize(1);
    coinbase.vout[0].nValue = 0;
    coinbase.vout[0].scriptPubKey = CScript() << OP_RETURN << syscoin_payload;

    CBlock block;
    block.vtx.push_back(MakeTransactionRef(std::move(coinbase)));
    return block;
}

static std::vector<unsigned char> SerializeNEVMHeaderPayload(const CNEVMHeader& header, bool with_trailing)
{
    std::vector<unsigned char> payload(std::begin(NEVM_MAGIC_BYTES), std::end(NEVM_MAGIC_BYTES));
    CDataStream ds(SER_NETWORK, PROTOCOL_VERSION);
    ds << header;
    const auto serialized_header = MakeUCharSpan(ds);
    payload.insert(payload.end(), serialized_header.begin(), serialized_header.end());
    if (with_trailing) {
        // Trailing BTCC-style bytes after the header must be ignored by GetNEVMData.
        payload.insert(payload.end(), {0x62, 0x74, 0x63, 0x63, 0x01, 0x02, 0x03});
    }
    return payload;
}

BOOST_AUTO_TEST_CASE(getnevmdata_rejects_short_suffix_after_magic)
{
    const std::vector<unsigned char> short_payload(std::begin(NEVM_MAGIC_BYTES), std::end(NEVM_MAGIC_BYTES));
    const CBlock block = MakeNEVMCoinbaseBlock(short_payload);

    BlockValidationState state;
    CNEVMHeader header;
    BOOST_CHECK(!GetNEVMData(state, block, header));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "nevm-block-data-short");
}

BOOST_AUTO_TEST_CASE(getnevmdata_accepts_header_with_trailing_payload)
{
    CNEVMHeader expected;
    expected.nBlockHash = uint256S("0x1111111111111111111111111111111111111111111111111111111111111111");
    expected.nTxRoot = uint256S("0x2222222222222222222222222222222222222222222222222222222222222222");
    expected.nReceiptRoot = uint256S("0x3333333333333333333333333333333333333333333333333333333333333333");

    const CBlock block = MakeNEVMCoinbaseBlock(SerializeNEVMHeaderPayload(expected, /*with_trailing=*/true));
    BlockValidationState state;
    CNEVMHeader parsed;
    std::vector<unsigned char> coinbase_payload;
    BOOST_CHECK(GetNEVMData(state, block, parsed, &coinbase_payload));
    BOOST_CHECK(state.IsValid());
    BOOST_CHECK(parsed.nBlockHash == expected.nBlockHash);
    BOOST_CHECK(parsed.nTxRoot == expected.nTxRoot);
    BOOST_CHECK(parsed.nReceiptRoot == expected.nReceiptRoot);
    // Full coinbase syscoin payload retained for BTCC parsing.
    BOOST_CHECK(coinbase_payload.size() > 4 + 96);
}

BOOST_AUTO_TEST_CASE(getnevmdata_rejects_short_suffix_after_witness_commitment_push)
{
    std::vector<unsigned char> commitment(36, 0);
    commitment[0] = 0xaa;
    commitment[1] = 0x21;
    commitment[2] = 0xa9;
    commitment[3] = 0xed;
    const std::vector<unsigned char> short_payload(std::begin(NEVM_MAGIC_BYTES), std::end(NEVM_MAGIC_BYTES));

    CMutableTransaction coinbase;
    coinbase.nVersion = 1;
    coinbase.vin.resize(1);
    coinbase.vin[0].prevout.SetNull();
    coinbase.vin[0].scriptSig = CScript() << 0;
    coinbase.vout.resize(1);
    coinbase.vout[0].nValue = 0;
    coinbase.vout[0].scriptPubKey = CScript() << OP_RETURN << commitment << short_payload;

    CBlock block;
    block.vtx.push_back(MakeTransactionRef(std::move(coinbase)));

    BlockValidationState state;
    CNEVMHeader header;
    BOOST_CHECK(!GetNEVMData(state, block, header));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "nevm-block-data-short");
}

BOOST_AUTO_TEST_CASE(spends_witness_program)
{
    CCoinsView dummy;
    CCoinsViewCache coins{&dummy};
    CMutableTransaction funding;
    funding.vout.emplace_back(1, CScript{});
    CMutableTransaction spending;
    spending.vin.emplace_back(uint256::ONEV, 0);
    const auto check_spend = [&](const CScript& output, const CScript& script_sig, bool expected) {
        funding.vout[0].scriptPubKey = output;
        spending.vin[0].prevout.hash = funding.GetHash();
        spending.vin[0].scriptSig = script_sig;
        AddCoins(coins, CTransaction{funding}, 0, true);
        BOOST_CHECK_EQUAL(SpendsWitnessProgram(CTransaction{spending}, coins), expected);
    };

    check_spend(CScript{} << OP_TRUE, {}, false);
    check_spend(GetScriptForDestination(PKHash{uint160{}}), {}, false);
    const CScript legacy_redeem{CScript{} << OP_TRUE};
    check_spend(GetScriptForDestination(ScriptHash{legacy_redeem}), CScript{} << ToByteVector(legacy_redeem), false);

    // Include undefined witness versions and program sizes, which must not poison
    // rejection caches when their witness has been stripped.
    for (int version = 0; version <= 16; ++version) {
        for (const size_t size : {2U, 20U, 32U, 40U}) {
            const std::vector<unsigned char> program(size, 0x42);
            const CScript witness{CScript{} << CScript::EncodeOP_N(version) << program};
            check_spend(witness, {}, true);
            const CScript wrapped{GetScriptForDestination(ScriptHash{witness})};
            check_spend(wrapped, CScript{} << ToByteVector(witness), true);
            check_spend(wrapped, {}, false);
            // Non-push scriptSigs never execute signature checks in this detector.
            check_spend(wrapped, CScript{} << OP_CHECKSIG << ToByteVector(witness), false);
        }
    }
    for (const size_t size : {1U, 41U}) {
        check_spend(CScript{} << OP_0 << std::vector<unsigned char>(size, 0x42), {}, false);
    }

    spending.vin[0].prevout.SetNull();
    BOOST_CHECK(!SpendsWitnessProgram(CTransaction{spending}, coins));
}

BOOST_AUTO_TEST_SUITE_END()
