// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <coins.h>
#include <crypto/slhdsa/slhdsa.h>
#include <evo/deterministicmns.h>
#include <evo/providertx.h>
#include <evo/specialtx.h>
#include <llmq/quorums_blockprocessor.h>
#include <llmq/quorums_commitment.h>
#include <key.h>
#include <messagesigner.h>
#include <netbase.h>
#include <node/blockstorage.h>
#include <node/kernel_notifications.h>
#include <primitives/block.h>
#include <policy/policy.h>
#include <script/p2mr.h>
#include <script/script.h>
#include <test/util/pq_registry_read_error.h>
#include <test/util/setup_common.h>
#include <timedata.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <utility>

namespace {

uint256 NonNullHash(uint32_t value)
{
    uint256 hash;
    hash.begin()[0] = value & 0xff;
    hash.begin()[1] = (value >> 8) & 0xff;
    hash.begin()[2] = (value >> 16) & 0xff;
    hash.begin()[3] = (value >> 24) & 0xff;
    if (hash.IsNull()) hash.begin()[0] = 1;
    return hash;
}

CKeyID NonNullKeyID(uint8_t value)
{
    CKeyID key_id;
    key_id.begin()[0] = value == 0 ? 1 : value;
    return key_id;
}

class PostPQProviderAuthSetup : public BasicTestingSetup
{
private:
    Consensus::Params& m_consensus;
    const int m_old_dip3_height;
    const int m_old_activation_height;
    const int m_old_preparation_height;
    const int m_old_epoch_origin;
    const uint32_t m_old_registration_cutoff;
    const uint32_t m_old_future_horizon;
    std::unique_ptr<CDeterministicMNManager> m_previous_manager;

public:
    static constexpr int ACTIVATION_HEIGHT{1000};

    const uint256 pro_tx_hash{NonNullHash(1)};
    uint256 parent_hash{NonNullHash(2)};
    const uint256 previous_hash{NonNullHash(6)};
    CBlockIndex previous_index;
    CBlockIndex parent_index;
    CService replacement_service;

    PostPQProviderAuthSetup()
        : BasicTestingSetup{ChainType::REGTEST},
          m_consensus{const_cast<Consensus::Params&>(Params().GetConsensus())},
          m_old_dip3_height{m_consensus.DIP0003Height},
          m_old_activation_height{m_consensus.nPQActivationHeight},
          m_old_preparation_height{m_consensus.nPQPreparationHeight},
          m_old_epoch_origin{m_consensus.nPQChainLockEpochOrigin},
          m_old_registration_cutoff{m_consensus.nPQRegistrationCutoffBlocks},
          m_old_future_horizon{m_consensus.nPQFutureHorizonEpochs},
          m_previous_manager{std::move(deterministicMNManager)}
    {
        // Keep the two-block fixture's inverse-history base available.
        m_consensus.DIP0003Height = ACTIVATION_HEIGHT - 2;
        m_consensus.nPQActivationHeight = ACTIVATION_HEIGHT;
        m_consensus.nPQPreparationHeight = ACTIVATION_HEIGHT - 1;
        m_consensus.nPQChainLockEpochOrigin = 1440;
        m_consensus.nPQRegistrationCutoffBlocks = 144;
        m_consensus.nPQFutureHorizonEpochs = 8;

        previous_index.nHeight = ACTIVATION_HEIGHT - 2;
        previous_index.phashBlock = &previous_hash;
        parent_index.nHeight = ACTIVATION_HEIGHT - 1;
        parent_index.pprev = &previous_index;
        parent_index.phashBlock = &parent_hash;

        const auto network_address = LookupHost("1.2.3.4", false);
        assert(network_address);
        replacement_service = CService{*network_address, 12345};

        auto db_params = DBParams{
            .path = m_path_root / "provider_auth_evo",
            .cache_bytes = static_cast<std::size_t>(1 << 20),
            .memory_only = true,
            .wipe_data = true,
        };
        deterministicMNManager =
            std::make_unique<CDeterministicMNManager>(db_params);

        CDeterministicMNList parent_list{
            parent_hash, ACTIVATION_HEIGHT - 1, 1};
        auto member = std::make_shared<CDeterministicMN>(0);
        member->proTxHash = pro_tx_hash;
        member->collateralOutpoint = COutPoint{NonNullHash(5), 0};
        member->nOperatorReward = 100;
        auto state = std::make_shared<CDeterministicMNState>();
        state->nVersion = CProRegTx::PQ_VERSION;
        state->nRegisteredHeight = ACTIVATION_HEIGHT - 100;
        state->nCollateralHeight = ACTIVATION_HEIGHT - 200;
        state->keyIDOwner = NonNullKeyID(1);
        state->keyIDVoting = NonNullKeyID(2);
        member->pdmnState = std::move(state);
        parent_list.AddMN(member, /*fBumpTotalCount=*/false);
        deterministicMNManager->m_evoDb->WriteCache(parent_hash,
                                                     std::move(parent_list));
    }

    ~PostPQProviderAuthSetup()
    {
        deterministicMNManager.reset();
        deterministicMNManager = std::move(m_previous_manager);
        m_consensus.DIP0003Height = m_old_dip3_height;
        m_consensus.nPQActivationHeight = m_old_activation_height;
        m_consensus.nPQPreparationHeight = m_old_preparation_height;
        m_consensus.nPQChainLockEpochOrigin = m_old_epoch_origin;
        m_consensus.nPQRegistrationCutoffBlocks =
            m_old_registration_cutoff;
        m_consensus.nPQFutureHorizonEpochs = m_old_future_horizon;
    }

    void UseDisabledPQActivation()
    {
        m_consensus.nPQActivationHeight = std::numeric_limits<int>::max();
    }

    void SetFixtureOwnerEnrolled(bool enrolled)
    {
        auto list{deterministicMNManager->GetListForBlock(&parent_index)};
        auto state{std::make_shared<CDeterministicMNState>(*list.GetMN(pro_tx_hash)->pdmnState)};
        state->pqOwnerKey = {};
        if (enrolled) {
            llmq::pq::GlobalPublicKey opening{};
            opening.fill(0x31);
            BOOST_REQUIRE(state->pqOwnerKey.UpdateCommitment(
                llmq::pq::OwnerAuthorityCommitment(m_consensus.hashGenesisBlock, opening), parent_index.nHeight));
        }
        list.UpdateMN(pro_tx_hash, state);
        deterministicMNManager->m_evoDb->WriteCache(parent_hash, list);
    }

    void LoadEmptyParentRegistry()
    {
        LOCK(cs_main);
        auto previous_list{deterministicMNManager->GetListForBlock(&parent_index)};
        previous_list.SetBlockHash(previous_hash);
        previous_list.SetHeight(previous_index.nHeight);
        deterministicMNManager->m_evoDb->WriteCache(
            previous_hash, std::move(previous_list));

        CBlock preparation;
        preparation.hashPrevBlock = previous_hash;
        preparation.nTime = parent_index.nHeight;
        preparation.nNonce = parent_index.nHeight;
        preparation.vtx.emplace_back(MakeTransactionRef(CMutableTransaction{}));
        parent_hash = preparation.GetHash();
        CCoinsView base_view;
        CCoinsViewCache view{&base_view};
        const llmq::CFinalCommitmentTxPayload no_legacy_commitment;
        BlockValidationState state;
        CDeterministicMNListNEVMAddressDiff diff;
        BOOST_REQUIRE_MESSAGE(deterministicMNManager->ProcessBlock(
            preparation, &parent_index, state, view, no_legacy_commitment,
            diff, /*fJustCheck=*/false, /*ibd=*/true), state.ToString());

        llmq::pq::PQRegistryReadView registry;
        std::string error;
        BOOST_REQUIRE_MESSAGE(deterministicMNManager->GetPQRegistryReadView(
            &parent_index, registry, error), error);
        BOOST_CHECK_EQUAL(registry.OperatorCount(), 0U);
        BOOST_REQUIRE(deterministicMNManager->GetListForBlock(
            &parent_index).GetMN(pro_tx_hash));
    }

    CTransaction ServiceMutation() const
    {
        CMutableTransaction transaction;
        transaction.nVersion = SYSCOIN_TX_VERSION_MN_UPDATE_SERVICE;
        transaction.vin.emplace_back(COutPoint{NonNullHash(10), 0});
        transaction.vout.emplace_back(1, CScript{} << OP_TRUE);

        CProUpServTx payload;
        payload.nVersion = CProUpServTx::PQ_VERSION;
        payload.proTxHash = pro_tx_hash;
        payload.addr = replacement_service;
        payload.inputsHash = CalcTxInputsHash(CTransaction{transaction});
        payload.globalKeyVersion = 1;
        payload.pqSig[0] = 1;
        SetTxPayload(transaction, payload);
        return CTransaction{transaction};
    }

    CTransaction RevokeMutation() const
    {
        CMutableTransaction transaction;
        transaction.nVersion = SYSCOIN_TX_VERSION_MN_UPDATE_REVOKE;
        transaction.vin.emplace_back(COutPoint{NonNullHash(11), 0});
        transaction.vout.emplace_back(1, CScript{} << OP_TRUE);

        CProUpRevTx payload;
        payload.nVersion = CProUpRevTx::PQ_VERSION;
        payload.proTxHash = pro_tx_hash;
        payload.nReason = CProUpRevTx::REASON_COMPROMISED_KEYS;
        payload.inputsHash = CalcTxInputsHash(CTransaction{transaction});
        payload.globalKeyVersion = 1;
        payload.pqSig[0] = 1;
        SetTxPayload(transaction, payload);
        return CTransaction{transaction};
    }

    CTransaction LegacyServiceMutation() const
    {
        CMutableTransaction transaction;
        transaction.nVersion = SYSCOIN_TX_VERSION_MN_UPDATE_SERVICE;
        transaction.vin.emplace_back(COutPoint{NonNullHash(12), 0});
        transaction.vout.emplace_back(1, CScript{} << OP_TRUE);

        CProUpServTx payload;
        payload.nVersion = CProUpServTx::UPDATE_NEVM_VERSION;
        payload.proTxHash = pro_tx_hash;
        payload.addr = replacement_service;
        payload.inputsHash = CalcTxInputsHash(CTransaction{transaction});
        std::array<uint8_t, CLegacyBLSSignature::SERIALIZED_SIZE> signature{};
        signature[0] = 1;
        assert(payload.legacySig.SetBytes(signature));
        SetTxPayload(transaction, payload);
        return CTransaction{transaction};
    }

    CTransaction LegacyRevokeMutation() const
    {
        CMutableTransaction transaction;
        transaction.nVersion = SYSCOIN_TX_VERSION_MN_UPDATE_REVOKE;
        transaction.vin.emplace_back(COutPoint{NonNullHash(13), 0});
        transaction.vout.emplace_back(1, CScript{} << OP_TRUE);

        CProUpRevTx payload;
        payload.nVersion = CProUpRevTx::BASIC_BLS_VERSION;
        payload.proTxHash = pro_tx_hash;
        payload.nReason = CProUpRevTx::REASON_COMPROMISED_KEYS;
        payload.inputsHash = CalcTxInputsHash(CTransaction{transaction});
        std::array<uint8_t, CLegacyBLSSignature::SERIALIZED_SIZE> signature{};
        signature[0] = 1;
        assert(payload.legacySig.SetBytes(signature));
        SetTxPayload(transaction, payload);
        return CTransaction{transaction};
    }

    CTransaction Registration(bool legacy) const
    {
        CMutableTransaction transaction;
        transaction.nVersion = SYSCOIN_TX_VERSION_MN_REGISTER;
        transaction.vin.emplace_back(COutPoint{NonNullHash(14), 0});
        transaction.vout.emplace_back(nMNCollateralRequired,
            GetScriptForDestination(WitnessV0KeyHash{NonNullKeyID(70)}));

        CProRegTx payload;
        payload.nVersion = legacy ? CProRegTx::LEGACY_BLS_VERSION
                                 : CProRegTx::PQ_VERSION;
        payload.collateralOutpoint = COutPoint{uint256{}, 0};
        payload.keyIDOwner = NonNullKeyID(20);
        payload.keyIDVoting = NonNullKeyID(21);
        payload.scriptPayout =
            GetScriptForDestination(WitnessV0KeyHash{NonNullKeyID(72)});
        if (legacy) {
            std::array<uint8_t, CLegacyBLSPublicKey::SERIALIZED_SIZE> key{};
            key.fill(1);
            assert(payload.pubKeyOperator.SetBytes(key));
        } else {
            payload.pqVotingCommitment.fill(0x31);
            payload.pqOwnerCommitment.fill(0x32);
        }
        payload.inputsHash = CalcTxInputsHash(CTransaction{transaction});
        SetTxPayload(transaction, payload);
        return CTransaction{transaction};
    }

    CTransaction RegistrarMutation(bool legacy) const
    {
        CMutableTransaction transaction;
        transaction.nVersion = SYSCOIN_TX_VERSION_MN_UPDATE_REGISTRAR;
        transaction.vin.emplace_back(COutPoint{NonNullHash(15), 0});
        transaction.vout.emplace_back(1, CScript{} << OP_TRUE);

        CProUpRegTx payload;
        payload.nVersion = legacy ? CProUpRegTx::LEGACY_BLS_VERSION
                                 : CProUpRegTx::PQ_VERSION;
        payload.proTxHash = pro_tx_hash;
        payload.keyIDVoting = NonNullKeyID(21);
        payload.scriptPayout =
            GetScriptForDestination(WitnessV0KeyHash{NonNullKeyID(72)});
        if (legacy) {
            std::array<uint8_t, CLegacyBLSPublicKey::SERIALIZED_SIZE> key{};
            key.fill(2);
            assert(payload.pubKeyOperator.SetBytes(key));
        } else {
            payload.pqVotingCommitment.fill(0x41);
        }
        payload.inputsHash = CalcTxInputsHash(CTransaction{transaction});
        SetTxPayload(transaction, payload);
        return CTransaction{transaction};
    }

    std::array<CTransaction, 4> ProviderTransactions(bool legacy) const
    {
        CMutableTransaction registrar{RegistrarMutation(legacy)};
        if (!legacy) {
            CProUpRegTx payload;
            BOOST_REQUIRE(GetTxPayload(CTransaction{registrar}, payload));
            payload.pqOwnerOpening.fill(0x31);
            payload.ownerKeyVersion = 1;
            payload.pqOwnerLeafVersion = p2mr::SLH_LEAF_VERSION;
            payload.pqOwnerCommitment.fill(0x32);
            SetTxPayload(registrar, payload);
        }
        return {Registration(legacy),
                legacy ? LegacyServiceMutation() : ServiceMutation(),
                CTransaction{registrar},
                legacy ? LegacyRevokeMutation() : RevokeMutation()};
    }

    std::array<CTransaction, 2> RegistryTransactions() const
    {
        using namespace llmq::pq;
        PQRegistryConfig config;
        BOOST_REQUIRE(GetPQRegistryConfig(m_consensus, config) ==
                      PQRegistryDeploymentResult::VALID);
        const auto schedule{DeriveOperatorKeyScheduleView(
            config.schedule, parent_index.nHeight + 1,
            config.registration_cutoff_blocks, config.future_horizon_epochs)};
        BOOST_REQUIRE(schedule);

        CMutableTransaction global;
        global.nVersion = PQ_GLOBAL_KEY_TX_VERSION;
        global.vin.emplace_back(COutPoint{NonNullHash(92), 0});
        global.vout.emplace_back(1, CScript{} << OP_TRUE);
        GlobalKeyTxPayload key;
        key.pro_tx_hash = pro_tx_hash;
        key.candidate.key_version = 1;
        key.candidate.public_key[0] = 1;
        auto& commitment{key.candidate.child_key_commitment};
        commitment.generation = 1;
        commitment.first_epoch = schedule->first_mutable_epoch;
        const auto tree_id{GetChildKeyTreeId(m_consensus.hashGenesisBlock,
            pro_tx_hash, commitment.generation, commitment.first_epoch)};
        BOOST_REQUIRE(tree_id);
        commitment.tree_id = *tree_id;
        commitment.root = NonNullHash(93);
        key.transaction_inputs_hash = CalcTxInputsHash(CTransaction{global});
        // Structurally canonical placeholders, not valid authorization.
        key.owner_authorization[0] = 27;
        key.owner_authorization[1] = 1;
        key.owner_authorization.back() = 1;
        key.authorization[0] = 1;
        SetTxPayload(global, key);

        CMutableTransaction recovery;
        recovery.nVersion = PQ_RECOVERY_READINESS_TX_VERSION;
        recovery.vin.emplace_back(COutPoint{NonNullHash(94), 0});
        recovery.vout.emplace_back(1, CScript{} << OP_TRUE);
        RecoveryReadinessTxPayload readiness;
        readiness.readiness.pro_tx_hash = pro_tx_hash;
        readiness.readiness.global_key_version = 1;
        readiness.readiness.reference_height = parent_index.nHeight;
        readiness.readiness.reference_hash = parent_hash;
        readiness.readiness.transaction_inputs_hash =
            CalcTxInputsHash(CTransaction{recovery});
        readiness.signature[0] = 1;
        SetTxPayload(recovery, readiness);
        return {CTransaction{global}, CTransaction{recovery}};
    }

    bool CheckProvider(const CTransaction& transaction,
                       const CBlockIndex* parent,
                       TxValidationState& state,
                       bool just_check,
                       bool check_sigs,
                       SpecialTxValidationContext context =
                           SpecialTxValidationContext::MEMPOOL_PRECHECK) const
        EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        CCoinsView base_view;
        CCoinsViewCache view{&base_view};
        view.AddCoin(COutPoint{NonNullHash(5), 0},
            Coin{CTxOut{nMNCollateralRequired, GetScriptForDestination(
                WitnessV0KeyHash{NonNullKeyID(70)})},
                ACTIVATION_HEIGHT - 200, false}, false);
        switch (transaction.nVersion) {
        case SYSCOIN_TX_VERSION_MN_REGISTER:
            return CheckProRegTx(transaction, parent, state, view,
                                 just_check, check_sigs, context);
        case SYSCOIN_TX_VERSION_MN_UPDATE_SERVICE:
            return CheckProUpServTx(transaction, parent, state, view,
                                    just_check, check_sigs, context);
        case SYSCOIN_TX_VERSION_MN_UPDATE_REGISTRAR:
            return CheckProUpRegTx(transaction, parent, state, view,
                                   just_check, check_sigs, context);
        case SYSCOIN_TX_VERSION_MN_UPDATE_REVOKE:
            return CheckProUpRevTx(transaction, parent, state,
                                   just_check, check_sigs, context);
        default:
            assert(false);
            return false;
        }
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_provider_auth_tests, PostPQProviderAuthSetup)

BOOST_AUTO_TEST_CASE(disabled_activation_replays_legacy_provider_versions)
{
    UseDisabledPQActivation();
    const CTransaction service{LegacyServiceMutation()};
    const CTransaction revoke{LegacyRevokeMutation()};

    LOCK(cs_main);

    TxValidationState service_state;
    BOOST_CHECK(CheckProvider(
        service, &parent_index, service_state, /*fJustCheck=*/false,
        /*check_sigs=*/true, SpecialTxValidationContext::NORMAL));

    TxValidationState revoke_state;
    BOOST_CHECK(CheckProUpRevTx(
        revoke, &parent_index, revoke_state, /*fJustCheck=*/false,
        /*check_sigs=*/true, SpecialTxValidationContext::NORMAL));

    TxValidationState pq_state;
    BOOST_CHECK(!CheckProvider(
        ServiceMutation(), &parent_index, pq_state, /*fJustCheck=*/false,
        /*check_sigs=*/true, SpecialTxValidationContext::NORMAL));
    BOOST_CHECK_EQUAL(pq_state.GetRejectReason(), "bad-protx-version");
}

BOOST_AUTO_TEST_CASE(post_pq_auth_is_independent_of_script_checks)
{
    SetFixtureOwnerEnrolled(true);
    LoadEmptyParentRegistry();
    const CTransaction service{ServiceMutation()};
    const CTransaction revoke{RevokeMutation()};

    LOCK(cs_main);

    TxValidationState service_precheck;
    BOOST_CHECK(CheckProvider(
        service, &parent_index, service_precheck, /*fJustCheck=*/true,
        /*check_sigs=*/false,
        SpecialTxValidationContext::MEMPOOL_PRECHECK));

    TxValidationState revoke_precheck;
    BOOST_CHECK(CheckProUpRevTx(
        revoke, &parent_index, revoke_precheck, /*fJustCheck=*/true,
        /*check_sigs=*/false,
        SpecialTxValidationContext::MEMPOOL_PRECHECK));

    // The post-script mempool pass and every normal ConnectBlock call use this
    // context, so check_sigs=false must not suppress post-quantum authorization.
    TxValidationState service_normal;
    BOOST_CHECK(!CheckProvider(
        service, &parent_index, service_normal, /*fJustCheck=*/false,
        /*check_sigs=*/false, SpecialTxValidationContext::NORMAL));
    BOOST_CHECK_EQUAL(service_normal.GetRejectReason(), "bad-protx-pq-key");
    BOOST_CHECK(service_normal.IsInvalid());

    TxValidationState revoke_normal;
    BOOST_CHECK(!CheckProUpRevTx(
        revoke, &parent_index, revoke_normal, /*fJustCheck=*/false,
        /*check_sigs=*/false, SpecialTxValidationContext::NORMAL));
    BOOST_CHECK_EQUAL(revoke_normal.GetRejectReason(), "bad-protx-pq-key");
    BOOST_CHECK(revoke_normal.IsInvalid());

    // Block connection delegates only PQ revocation authorization to the
    // registry state transition. Service updates are not registry-owned and
    // must still authenticate in this context.
    TxValidationState revoke_registry_precheck;
    BOOST_CHECK(CheckProUpRevTx(
        revoke, &parent_index, revoke_registry_precheck,
        /*fJustCheck=*/false, /*check_sigs=*/true,
        SpecialTxValidationContext::PQ_REGISTRY_PRECHECK));

    TxValidationState service_registry_precheck;
    BOOST_CHECK(!CheckProvider(
        service, &parent_index, service_registry_precheck,
        /*fJustCheck=*/false, /*check_sigs=*/true,
        SpecialTxValidationContext::PQ_REGISTRY_PRECHECK));
    BOOST_CHECK_EQUAL(service_registry_precheck.GetRejectReason(),
                      "bad-protx-pq-key");
    BOOST_CHECK(service_registry_precheck.IsInvalid());

    // Roll-forward is not a second validation path. It only reapplies effects
    // from a block which passed full validation before the interrupted flush.
    TxValidationState service_rollforward;
    BOOST_CHECK(CheckProvider(
        service, &parent_index, service_rollforward, /*fJustCheck=*/false,
        /*check_sigs=*/false,
        SpecialTxValidationContext::ALREADY_VALIDATED_ROLLFORWARD));

    TxValidationState revoke_rollforward;
    BOOST_CHECK(CheckProUpRevTx(
        revoke, &parent_index, revoke_rollforward, /*fJustCheck=*/false,
        /*check_sigs=*/false,
        SpecialTxValidationContext::ALREADY_VALIDATED_ROLLFORWARD));
}

BOOST_AUTO_TEST_CASE(unavailable_parent_registry_is_a_local_error)
{
    LOCK(cs_main);
    SetFixtureOwnerEnrolled(true);
    // The fixture has a DMN list but has not processed its preparation block.
    // Missing local registry state must not be classified as an invalid key.
    for (const bool just_check : {false, true}) {
        for (const bool check_sigs : {false, true}) {
            for (const auto& transaction : {ServiceMutation(), RevokeMutation()}) {
                TxValidationState state;
                BOOST_CHECK(!CheckProvider(transaction, &parent_index, state,
                    just_check, check_sigs, SpecialTxValidationContext::NORMAL));
                BOOST_CHECK(state.IsError());
                BOOST_CHECK(!state.IsInvalid());
                BOOST_CHECK_EQUAL(state.GetRejectReason(), "failed-protx-pq-registry");
            }
        }
    }
    TxValidationState service_precheck;
    BOOST_CHECK(!CheckProvider(ServiceMutation(), &parent_index,
        service_precheck, /*fJustCheck=*/false, /*check_sigs=*/true,
        SpecialTxValidationContext::PQ_REGISTRY_PRECHECK));
    BOOST_CHECK(service_precheck.IsError());
}

BOOST_AUTO_TEST_CASE(service_payout_replay_handles_a_subsequently_spent_collateral)
{
    LOCK(cs_main);
    SetFixtureOwnerEnrolled(true);
    auto parent{deterministicMNManager->GetListForBlock(&parent_index)};
    auto member{std::make_shared<CDeterministicMN>(*parent.GetMN(pro_tx_hash))};
    member->nOperatorReward = 100;
    parent.RemoveMN(pro_tx_hash);
    parent.AddMN(member, false);
    deterministicMNManager->m_evoDb->WriteCache(parent_hash, parent);
    CMutableTransaction tx{ServiceMutation()};
    CProUpServTx payload;
    BOOST_REQUIRE(GetTxPayload(CTransaction{tx}, payload));
    payload.scriptOperatorPayout = p2mr::CollateralScript(Params().GetConsensus().hashGenesisBlock, NonNullHash(904));
    SetTxPayload(tx, payload);
    CCoinsView base;
    CCoinsViewCache view{&base};
    const auto check = [&](SpecialTxValidationContext context, bool expected) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        TxValidationState state;
        BOOST_CHECK_MESSAGE(CheckProUpServTx(CTransaction{tx}, &parent_index, state, view, false, false, context) == expected,
            state.ToString());
        if (!expected) BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-protx-collateral-reuse");
    };
    check(SpecialTxValidationContext::NORMAL, false);
    check(SpecialTxValidationContext::ALREADY_VALIDATED_ROLLFORWARD, true);
    view.AddCoin(member->collateralOutpoint, Coin{CTxOut{nMNCollateralRequired, payload.scriptOperatorPayout}, 1, false}, false);
    check(SpecialTxValidationContext::ALREADY_VALIDATED_ROLLFORWARD, false);
}

BOOST_AUTO_TEST_CASE(registry_database_exceptions_preserve_validation_state)
{
    LOCK(cs_main);
    // These legacy registration placeholders model the last preparation block.
    const_cast<Consensus::Params&>(Params().GetConsensus()).nPQActivationHeight = parent_index.nHeight + 2;
    CCoinsView base_view;
    CCoinsViewCache view{&base_view};
    const auto member{deterministicMNManager->GetListForBlock(&parent_index).GetMN(pro_tx_hash)};
    BOOST_REQUIRE(member);
    view.AddCoin(member->collateralOutpoint, Coin{CTxOut{nMNCollateralRequired, CScript{} << OP_TRUE}, 1, false}, false);
    // Missing local state uses the existing false + populated-error path.
    for (const auto& transaction : RegistryTransactions()) {
        TxValidationState missing_parent;
        BOOST_CHECK(!deterministicMNManager->CheckPQTransaction(transaction,
            &parent_index, missing_parent, view, false, false));
        BOOST_CHECK(missing_parent.IsError());
        BOOST_CHECK_EQUAL(missing_parent.GetRejectReason(),
                          "failed-pq-missing-parent-snapshot");
    }
    LoadEmptyParentRegistry();
    kernel::Notifications notifications;
    node::BlockManager blockman{
        m_node.kernel->interrupt,
        {.chainparams = Params(), .fast_prune = true,
         .blocks_dir = m_args.GetBlocksDirPath(), .notifications = notifications}};
    const auto transactions{RegistryTransactions()};
    for (const auto& transaction : transactions) {
        for (const bool just_check : {false, true}) {
            for (const bool check_sigs : {false, true}) {
                BOOST_TEST_CONTEXT("version=" << transaction.nVersion
                    << " just_check=" << just_check
                    << " check_sigs=" << check_sigs) {
                    llmq::pq::test::PQRegistryReadErrorTestAccess::FailNextRead(
                        *deterministicMNManager);
                    TxValidationState direct;
                    BOOST_CHECK(!deterministicMNManager->CheckPQTransaction(
                        transaction, &parent_index, direct, view, just_check, check_sigs));
                    BOOST_CHECK(direct.IsError());
                    BOOST_CHECK(!direct.IsInvalid());
                    BOOST_CHECK_EQUAL(direct.GetRejectReason(),
                                      "failed-pq-registry-validation");

                    for (const auto context : {
                             SpecialTxValidationContext::NORMAL,
                             SpecialTxValidationContext::MEMPOOL_PRECHECK,
                             SpecialTxValidationContext::PQ_REGISTRY_PRECHECK,
                             SpecialTxValidationContext::ALREADY_VALIDATED_ROLLFORWARD}) {
                        llmq::pq::test::PQRegistryReadErrorTestAccess::FailNextRead(
                            *deterministicMNManager);
                        TxValidationState special;
                        BOOST_CHECK(!CheckSpecialTx(blockman, transaction,
                            &parent_index, special, view, just_check,
                            check_sigs, context));
                        BOOST_CHECK(special.IsError());
                        BOOST_CHECK(!special.IsInvalid());
                        BOOST_CHECK_EQUAL(special.GetRejectReason(),
                                          "failed-pq-registry-validation");
                    }
                }
            }
        }

        // Once the local failure clears, normal authorization must still
        // reject these placeholders instead of converting every false to Error.
        TxValidationState unauthorized;
        BOOST_CHECK(!CheckSpecialTx(blockman, transaction, &parent_index,
            unauthorized, view, false, true, SpecialTxValidationContext::NORMAL));
        BOOST_CHECK(unauthorized.IsInvalid());
        BOOST_CHECK(!unauthorized.IsError());

        CMutableTransaction malformed{transaction};
        malformed.vout.pop_back(); // Remove the payload output.
        TxValidationState invalid_payload;
        BOOST_CHECK(!CheckSpecialTx(blockman, CTransaction{malformed},
            &parent_index, invalid_payload, view, false, false,
            SpecialTxValidationContext::PQ_REGISTRY_PRECHECK));
        BOOST_CHECK(invalid_payload.IsInvalid());
        BOOST_CHECK(!invalid_payload.IsError());
    }

    // The global registration's structural prepass succeeds on retry without
    // reinitializing the manager. Full authentication is checked separately.
    TxValidationState retry;
    BOOST_REQUIRE_MESSAGE(CheckSpecialTx(blockman, transactions.front(),
        &parent_index, retry, view, false, false,
        SpecialTxValidationContext::PQ_REGISTRY_PRECHECK), retry.ToString());
    BOOST_CHECK(retry.IsValid());
}

BOOST_AUTO_TEST_CASE(provider_parent_snapshot_failures_are_local_errors)
{
    LOCK(cs_main);
    LoadEmptyParentRegistry();
    auto& db{*deterministicMNManager->m_evoDb};
    enum class Failure { MISSING, HEIGHT, HASH, DATABASE };
    for (const bool legacy : {false, true}) {
        if (legacy) UseDisabledPQActivation();
        SetFixtureOwnerEnrolled(!legacy);
        const auto parent_list{deterministicMNManager->GetListForBlock(&parent_index)};
        for (const auto& transaction : ProviderTransactions(legacy)) {
            for (const bool just_check : {false, true}) {
                for (const bool check_sigs : {false, true}) {
                    for (const auto failure : {Failure::MISSING, Failure::HEIGHT,
                                               Failure::HASH, Failure::DATABASE}) {
                        BOOST_TEST_CONTEXT("version=" << transaction.nVersion
                            << " legacy=" << legacy << " just_check=" << just_check
                            << " check_sigs=" << check_sigs
                            << " failure=" << static_cast<int>(failure)) {
                            auto snapshot{parent_list};
                            if (failure == Failure::HEIGHT) {
                                snapshot.SetHeight(parent_index.nHeight + 1);
                            } else if (failure == Failure::HASH) {
                                snapshot.SetBlockHash(NonNullHash(90));
                            }
                            db.WriteCache(parent_hash, snapshot);
                            if (failure == Failure::MISSING) {
                                db.EraseCache(parent_hash);
                            } else if (failure == Failure::DATABASE) {
                                // ReadCache must flush this unrelated tombstone
                                // before returning even a cached parent snapshot.
                                db.EraseCache(NonNullHash(91));
                                db.FailNextFlushBatchForTesting();
                            }
                            TxValidationState failed;
                            BOOST_CHECK(!CheckProvider(transaction, &parent_index,
                                failed, just_check, check_sigs,
                                SpecialTxValidationContext::NORMAL));
                            BOOST_CHECK(failed.IsError());
                            BOOST_CHECK(!failed.IsInvalid());
                            BOOST_CHECK_EQUAL(failed.GetRejectReason(),
                                              "failed-protx-parent-state");

                            db.WriteCache(parent_hash, parent_list);
                            // These fixtures check the structural admission
                            // pass; their placeholder PQ signatures do not
                            // claim successful normal operator authorization.
                            TxValidationState restored;
                            BOOST_REQUIRE_MESSAGE(CheckProvider(transaction,
                                &parent_index, restored, just_check,
                                /*check_sigs=*/false), restored.ToString());
                            BOOST_CHECK(restored.IsValid());
                        }
                    }
                }
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(provider_parent_lookup_preserves_consensus_checks)
{
    LOCK(cs_main);
    LoadEmptyParentRegistry();
    auto& db{*deterministicMNManager->m_evoDb};
    for (const bool legacy : {false, true}) {
        if (legacy) UseDisabledPQActivation();
        SetFixtureOwnerEnrolled(!legacy);
        const auto parent_list{deterministicMNManager->GetListForBlock(&parent_index)};
        for (const auto& transaction : ProviderTransactions(legacy)) {
            BOOST_TEST_CONTEXT("version=" << transaction.nVersion
                               << " legacy=" << legacy) {
                TxValidationState valid;
                BOOST_REQUIRE_MESSAGE(CheckProvider(transaction, &parent_index,
                    valid, false, false), valid.ToString());

                CMutableTransaction changed_inputs{transaction};
                ++changed_inputs.vin.front().prevout.n;
                TxValidationState inputs_state;
                BOOST_CHECK(!CheckProvider(CTransaction{changed_inputs},
                    &parent_index, inputs_state, false, false));
                BOOST_CHECK(inputs_state.IsInvalid());
                BOOST_CHECK_EQUAL(inputs_state.GetRejectReason(),
                                  "bad-protx-inputs-hash");

                CMutableTransaction no_payload{transaction};
                no_payload.vout.clear();
                no_payload.vout.emplace_back(1, CScript{} << OP_TRUE);
                TxValidationState payload_state;
                BOOST_CHECK(!CheckProvider(CTransaction{no_payload},
                    &parent_index, payload_state, false, false));
                BOOST_CHECK(payload_state.IsInvalid());
                BOOST_CHECK_EQUAL(payload_state.GetRejectReason(),
                                  "bad-protx-payload");

                TxValidationState null_parent;
                BOOST_CHECK(!CheckProvider(transaction, nullptr,
                    null_parent, false, false));
                BOOST_CHECK(null_parent.IsInvalid());
                BOOST_CHECK_EQUAL(null_parent.GetRejectReason(),
                                  "bad-protx-version");

                auto altered_list{parent_list};
                const bool registration{
                    transaction.nVersion == SYSCOIN_TX_VERSION_MN_REGISTER};
                if (registration) {
                    auto member_state{std::make_shared<CDeterministicMNState>(
                        *altered_list.GetMN(pro_tx_hash)->pdmnState)};
                    member_state->keyIDOwner = NonNullKeyID(20);
                    altered_list.UpdateMN(pro_tx_hash, member_state);
                } else {
                    altered_list.RemoveMN(pro_tx_hash);
                }
                db.WriteCache(parent_hash, altered_list);
                TxValidationState membership_state;
                BOOST_CHECK(!CheckProvider(transaction, &parent_index,
                    membership_state, false, false));
                BOOST_CHECK(membership_state.IsInvalid());
                BOOST_CHECK_EQUAL(membership_state.GetRejectReason(),
                    registration ? "bad-protx-dup-key" : "bad-protx-hash");
                db.WriteCache(parent_hash, parent_list);
            }
        }
    }

    // Before DIP3, the manager legitimately returns an empty list without
    // consulting persistent snapshots. Keep that registration contract.
    CBlockIndex pre_dip3;
    pre_dip3.nHeight = ACTIVATION_HEIGHT - 3;
    pre_dip3.phashBlock = &previous_hash;
    TxValidationState pre_dip3_state;
    BOOST_REQUIRE_MESSAGE(CheckProvider(Registration(/*legacy=*/true),
        &pre_dip3, pre_dip3_state, false, true), pre_dip3_state.ToString());
}

BOOST_AUTO_TEST_CASE(unavailable_provider_parent_manager_is_a_local_error)
{
    LOCK(cs_main);
    struct RestoreManager {
        std::unique_ptr<CDeterministicMNManager> manager{
            std::move(deterministicMNManager)};
        ~RestoreManager() { deterministicMNManager = std::move(manager); }
    } restore;
    for (const auto& transaction : ProviderTransactions(/*legacy=*/false)) {
        TxValidationState state;
        BOOST_CHECK(!CheckProvider(transaction, &parent_index, state,
                                   false, false));
        BOOST_CHECK(state.IsError());
        BOOST_CHECK(!state.IsInvalid());
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "failed-protx-parent-state");
    }
}

BOOST_AUTO_TEST_CASE(legacy_owner_can_only_migrate_after_activation)
{
    LOCK(cs_main);
    CKey owner;
    owner.MakeNewKey(true);
    auto list{deterministicMNManager->GetListForBlock(&parent_index)};
    const auto member{list.GetMN(pro_tx_hash)};
    BOOST_REQUIRE(member);
    auto current{std::make_shared<CDeterministicMNState>(*member->pdmnState)};
    current->keyIDOwner = owner.GetPubKey().GetID();
    current->scriptPayout = GetScriptForDestination(WitnessV0KeyHash{NonNullKeyID(72)});
    llmq::pq::GlobalPublicKey voter{};
    voter.fill(0x31);
    BOOST_REQUIRE(current->pqVotingKey.UpdateCommitment(voter, parent_index.nHeight));
    list.UpdateMN(pro_tx_hash, current);
    deterministicMNManager->m_evoDb->WriteCache(parent_hash, list);
    LoadEmptyParentRegistry();

    CMutableTransaction tx{RegistrarMutation(false)};
    CProUpRegTx enrollment;
    BOOST_REQUIRE(GetTxPayload(CTransaction{tx}, enrollment));
    enrollment.keyIDVoting = current->keyIDVoting;
    enrollment.pqVotingCommitment = voter;
    enrollment.pqOwnerCommitment.fill(0x41);
    enrollment.scriptPayout = current->scriptPayout;
    const auto check = [&](CProUpRegTx payload, bool allowed) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        const auto digest{GetProUpRegOwnerAuthorizationHash(Params().GetConsensus().hashGenesisBlock, payload)};
        BOOST_REQUIRE(CHashSigner::SignHash(digest, owner, payload.vchSig));
        SetTxPayload(tx, payload);
        TxValidationState result;
        BOOST_CHECK_MESSAGE(CheckProvider(CTransaction{tx}, &parent_index, result, false, true,
            SpecialTxValidationContext::NORMAL) == allowed, result.ToString());
        if (!allowed) BOOST_CHECK_EQUAL(result.GetRejectReason(), "bad-protx-owner-migration-fields");
    };
    check(enrollment, true);
    auto changed{enrollment};
    changed.pqOwnerCommitment = {};
    check(changed, false);
    changed = enrollment;
    changed.scriptPayout = GetScriptForDestination(WitnessV0KeyHash{NonNullKeyID(73)});
    check(changed, false);
    changed = enrollment;
    changed.keyIDVoting = NonNullKeyID(74);
    check(changed, false);
    changed = enrollment;
    changed.pqVotingCommitment = {};
    check(changed, false);
    changed.pqVotingCommitment.fill(0x52);
    check(changed, false);

    auto no_voter{std::make_shared<CDeterministicMNState>(*current)};
    no_voter->pqVotingKey = {};
    list.SetBlockHash(parent_hash);
    list.UpdateMN(pro_tx_hash, no_voter);
    deterministicMNManager->m_evoDb->WriteCache(parent_hash, list);
    check(enrollment, true);
}

BOOST_AUTO_TEST_CASE(pq_collateral_rollover_authenticates_and_rebinds_exact_output)
{
    LOCK(cs_main);
    auto& consensus = const_cast<Consensus::Params&>(Params().GetConsensus());
    consensus.nPQActivationHeight = parent_index.nHeight + 2;
    LoadEmptyParentRegistry();
    const auto& genesis = consensus.hashGenesisBlock;
    auto parent = deterministicMNManager->GetListForBlock(&parent_index);
    const auto member = parent.GetMN(pro_tx_hash);
    BOOST_REQUIRE(member);
    auto original = std::make_shared<CDeterministicMNState>(*member->pdmnState);
    original->scriptPayout = GetScriptForDestination(WitnessV0KeyHash{NonNullKeyID(72)});
    original->nPoSePenalty = 13;
    original->BanIfNotBanned(parent_index.nHeight - 5);
    slhdsa::KeyGenerationSeed seed{};
    seed.fill(0x61);
    auto owner = slhdsa::GenerateSecretKey(seed);
    BOOST_REQUIRE(owner);
    llmq::pq::GlobalPublicKey owner_public{};
    BOOST_REQUIRE(owner->GetPublicKey(owner_public));
    BOOST_REQUIRE(original->pqOwnerKey.UpdateCommitment(llmq::pq::OwnerAuthorityCommitment(genesis, owner_public), parent_index.nHeight));
    parent.UpdateMN(pro_tx_hash, original);
    deterministicMNManager->m_evoDb->WriteCache(parent_hash, parent);

    CCoinsView base_view;
    CCoinsViewCache view{&base_view};
    view.AddCoin(member->collateralOutpoint, Coin{CTxOut{nMNCollateralRequired,
        GetScriptForDestination(WitnessV0KeyHash{NonNullKeyID(70)})}, parent_index.nHeight - 100, false}, false);

    CProUpRegTx payload;
    payload.nVersion = CProUpRegTx::PQ_VERSION;
    payload.nMode = CProUpRegTx::COLLATERAL_ROLLOVER;
    payload.proTxHash = pro_tx_hash;
    payload.ownerKeyVersion = original->pqOwnerKey.key_version;
    payload.pqOwnerLeafVersion = p2mr::SLH_LEAF_VERSION;
    payload.pqOwnerOpening = owner_public;
    payload.pqOwnerCommitment.fill(0x70);
    payload.keyIDVoting = original->keyIDVoting;
    payload.scriptPayout = original->scriptPayout;
    payload.collateralOutputIndex = 1;
    llmq::pq::GlobalPublicKey cold_key{};
    cold_key.fill(0x90);
    payload.collateralKeyCommitment = p2mr::KeyCommitment(genesis, cold_key);
    CMutableTransaction tx;
    tx.nVersion = SYSCOIN_TX_VERSION_MN_UPDATE_REGISTRAR;
    tx.vin.emplace_back(member->collateralOutpoint);
    tx.vout.emplace_back(0, CScript{} << OP_TRUE);
    tx.vout.emplace_back(nMNCollateralRequired, p2mr::CollateralScript(genesis, payload.collateralKeyCommitment));
    payload.inputsHash = CalcTxInputsHash(CTransaction{tx});
    const auto digest = GetProUpRegOwnerAuthorizationHash(genesis, payload);
    llmq::pq::GlobalSignature signature{};
    const auto context = llmq::pq::PQ_OWNER_UPDATE_CONTEXT;
    BOOST_REQUIRE(slhdsa::SignDeterministic(*owner, {digest.begin(), digest.size()},
        {reinterpret_cast<const uint8_t*>(context.data()), context.size()}, signature));
    payload.vchSig.assign(signature.begin(), signature.end());

    const auto check = [&](CMutableTransaction tx_copy, const CProUpRegTx& candidate, const std::string& reason,
                           SpecialTxValidationContext validation_context = SpecialTxValidationContext::NORMAL) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        SetTxPayload(tx_copy, candidate);
        TxValidationState state;
        const bool ok = CheckProUpRegTx(CTransaction{tx_copy}, &parent_index, state, view,
            false, true, validation_context);
        BOOST_CHECK_MESSAGE(ok == reason.empty(), state.ToString());
        BOOST_CHECK_EQUAL(state.GetRejectReason(), reason);
    };
    check(tx, payload, "");
    {
        // A flush can put the rollover's spend on disk before replaying its
        // registrar. An ordinary registrar has the same issue if a later
        // block in that flush spent its collateral.
        Coin funded;
        BOOST_REQUIRE(view.SpendCoin(member->collateralOutpoint, &funded));
        check(tx, payload, "bad-protx-collateral");
        check(tx, payload, "", SpecialTxValidationContext::ALREADY_VALIDATED_ROLLFORWARD);
        auto wrong_output = tx;
        --wrong_output.vout[1].nValue;
        check(wrong_output, payload, "bad-protx-collateral-output", SpecialTxValidationContext::ALREADY_VALIDATED_ROLLFORWARD);
        auto ordinary_tx = tx;
        ordinary_tx.vin.front().prevout = COutPoint{NonNullHash(942), 0};
        ordinary_tx.vout.resize(1);
        auto ordinary = payload;
        ordinary.nMode = 0;
        ordinary.collateralOutputIndex = 0;
        ordinary.collateralKeyCommitment.SetNull();
        ordinary.inputsHash = CalcTxInputsHash(CTransaction{ordinary_tx});
        const auto ordinary_digest{GetProUpRegOwnerAuthorizationHash(genesis, ordinary)};
        BOOST_REQUIRE(slhdsa::SignDeterministic(*owner, {ordinary_digest.begin(), ordinary_digest.size()},
            {reinterpret_cast<const uint8_t*>(context.data()), context.size()}, signature));
        ordinary.vchSig.assign(signature.begin(), signature.end());
        check(ordinary_tx, ordinary, "bad-protx-collateral");
        check(ordinary_tx, ordinary, "", SpecialTxValidationContext::ALREADY_VALIDATED_ROLLFORWARD);
        view.AddCoin(member->collateralOutpoint, std::move(funded), false);
    }
    auto replacement = tx;
    replacement.vin.front().prevout.n++;
    check(replacement, payload, "bad-protx-collateral-input");
    replacement = tx;
    --replacement.vout[1].nValue;
    check(replacement, payload, "bad-protx-collateral-output");
    replacement = tx;
    replacement.vout[1].scriptPubKey.back() ^= 1;
    check(replacement, payload, "bad-protx-collateral-output");
    auto changed = payload;
    changed.collateralOutputIndex = 3;
    check(tx, changed, "bad-protx-collateral-index");
    replacement = tx;
    std::swap(replacement.vout[0], replacement.vout[1]);
    changed.collateralOutputIndex = 0;
    check(replacement, changed, "bad-protx-pq-owner-sig");
    changed = payload;
    changed.collateralKeyCommitment = NonNullHash(91);
    replacement = tx;
    replacement.vout[1].scriptPubKey = p2mr::CollateralScript(genesis, changed.collateralKeyCommitment);
    check(replacement, changed, "bad-protx-pq-owner-sig");
    changed.collateralKeyCommitment = p2mr::KeyCommitment(genesis, owner_public);
    replacement.vout[1].scriptPubKey = p2mr::CollateralScript(genesis, changed.collateralKeyCommitment);
    check(replacement, changed, "bad-protx-collateral-reuse");
    changed = payload;
    const auto replacement_root{p2mr::CollateralRoot(genesis, payload.collateralKeyCommitment)};
    std::copy(replacement_root.begin(), replacement_root.end(), changed.pqOwnerCommitment.begin());
    check(tx, changed, "bad-protx-collateral-reuse");
    consensus.nPQPreparationHeight += 2;
    check(tx, payload, "bad-protx-version");
    consensus.nPQPreparationHeight -= 2;

    // Even the first spend of the protected collateral reveals the old key.
    // Rolling it back to that script, or publishing its key for another role,
    // would lose the intended unopened-key protection.
    view.AddCoin(member->collateralOutpoint, Coin{tx.vout[1], parent_index.nHeight - 100, false}, true);
    check(tx, payload, "bad-protx-collateral-reuse");
    const int preparation_activation = consensus.nPQActivationHeight;
    consensus.nPQActivationHeight = parent_index.nHeight + 1;
    changed = payload;
    changed.nMode = 0;
    changed.scriptPayout = tx.vout[1].scriptPubKey;
    check(tx, changed, "bad-protx-collateral-reuse");
    changed.scriptPayout = original->scriptPayout;
    changed.pqOwnerOpening = cold_key;
    check(tx, changed, "bad-protx-collateral-reuse");
    consensus.nPQActivationHeight = preparation_activation;
    // A bound script differs from an ordinary collateral script even when they hide the same cold key.
    const auto set_bound = [&](const uint256& old_commitment) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        auto bound{std::make_shared<CDeterministicMNState>(*original)};
        bound->boundCollateralKeyCommitment = old_commitment;
        bound->boundCollateralOwnerRoot = NonNullHash(905);
        bound->pqOwnerKey.derivation_nonce = NonNullHash(907);
        parent.UpdateMN(pro_tx_hash, bound);
        deterministicMNManager->m_evoDb->WriteCache(parent_hash, parent);
        const auto script{p2mr::BoundCollateralScript(genesis, old_commitment, bound->boundCollateralOwnerRoot)};
        view.AddCoin(member->collateralOutpoint, Coin{CTxOut{nMNCollateralRequired, script}, parent_index.nHeight - 100, false}, true);
    };
    set_bound(payload.collateralKeyCommitment);
    check(tx, payload, "bad-protx-collateral-reuse");
    set_bound(NonNullHash(906));
    check(tx, payload, "");
    changed = payload;
    const auto old_root{NonNullHash(905)};
    std::copy(old_root.begin(), old_root.end(), changed.pqOwnerCommitment.begin());
    check(tx, changed, "bad-protx-bootstrap-owner-reuse");

    SetTxPayload(tx, payload);
    const auto rollover = MakeTransactionRef(tx);
    BOOST_CHECK(CDeterministicMNManager::IsProTxWithCollateral(rollover, payload.collateralOutputIndex));
    BOOST_CHECK(!CDeterministicMNManager::IsProTxWithCollateral(rollover, 0));
    const COutPoint new_collateral{rollover->GetHash(), payload.collateralOutputIndex};
    CBlock block;
    block.vtx = {MakeTransactionRef(CMutableTransaction{}), rollover};
    const llmq::CFinalCommitmentTxPayload no_legacy_commitment;
    CDeterministicMNList child, old;
    BlockValidationState state;
    BOOST_REQUIRE_MESSAGE(deterministicMNManager->BuildNewListFromBlock(
        block, &parent_index, state, view, child, old, no_legacy_commitment), state.ToString());
    const auto rebound = child.GetMNByCollateral(new_collateral);
    BOOST_REQUIRE(rebound);
    BOOST_CHECK(rebound->proTxHash == pro_tx_hash);
    BOOST_CHECK_EQUAL(rebound->GetInternalId(), member->GetInternalId());
    BOOST_CHECK_EQUAL(rebound->pdmnState->nCollateralHeight, original->nCollateralHeight);
    BOOST_CHECK_EQUAL(rebound->pdmnState->nRegisteredHeight, original->nRegisteredHeight);
    BOOST_CHECK_EQUAL(rebound->pdmnState->nPoSePenalty, original->nPoSePenalty);
    BOOST_CHECK_EQUAL(rebound->pdmnState->GetBannedHeight(), original->GetBannedHeight());
    BOOST_CHECK(!child.GetMNByCollateral(member->collateralOutpoint));
    BOOST_CHECK_EQUAL(child.GetTotalRegisteredCount(), parent.GetTotalRegisteredCount());
    BOOST_CHECK(child.GetOrComputePQGovernanceAuthorityHash(genesis) != parent.GetOrComputePQGovernanceAuthorityHash(genesis));

    CDeterministicMNListDiff forward, inverse;
    CDeterministicMNListNEVMAddressDiff nevm;
    parent.BuildDiff(child, forward, nevm);
    const auto child_hash = NonNullHash(92);
    child.SetBlockHash(child_hash);
    CBlockIndex child_index;
    child_index.nHeight = parent_index.nHeight + 1;
    child_index.phashBlock = &child_hash;
    const auto reapplied = parent.ApplyDiff(&child_index, forward, child.GetTotalRegisteredCount());
    BOOST_CHECK(reapplied.GetPQLegacyStateHash(genesis) == child.GetPQLegacyStateHash(genesis));
    BOOST_CHECK(reapplied.GetOrComputePQGovernanceAuthorityHash(genesis) == child.GetOrComputePQGovernanceAuthorityHash(genesis));
    child.BuildTrackedInverseDiff(parent, inverse);
    CDataStream disk{SER_DISK, PROTOCOL_VERSION};
    disk << inverse;
    CDeterministicMNListDiff decoded;
    disk >> decoded;
    const auto recovered = child.ApplyDiff(&parent_index, decoded, parent.GetTotalRegisteredCount());
    BOOST_CHECK(recovered.GetPQLegacyStateHash(genesis) == parent.GetPQLegacyStateHash(genesis));
    BOOST_CHECK(recovered.GetOrComputePQGovernanceAuthorityHash(genesis) == parent.GetOrComputePQGovernanceAuthorityHash(genesis));
    BOOST_CHECK(recovered.GetMNByCollateral(member->collateralOutpoint));
    BOOST_CHECK(rebound->pdmnState->boundCollateralKeyCommitment.IsNull());
    BOOST_CHECK(rebound->pdmnState->boundCollateralOwnerRoot.IsNull());
    BOOST_CHECK(recovered.GetMN(pro_tx_hash)->pdmnState->boundCollateralKeyCommitment == NonNullHash(906));
    BOOST_CHECK(recovered.GetMN(pro_tx_hash)->pdmnState->boundCollateralOwnerRoot == old_root);
    BOOST_CHECK(!recovered.GetMNByCollateral(new_collateral));

    for (bool rollover_first : {false, true}) {
        const auto service = MakeTransactionRef(ServiceMutation());
        CBlock conflict;
        conflict.vtx = {block.vtx.front(), rollover_first ? rollover : service, rollover_first ? service : rollover};
        BlockValidationState rejected;
        BOOST_CHECK(!deterministicMNManager->BuildNewListFromBlock(
            conflict, &parent_index, rejected, view, child, old, no_legacy_commitment));
        BOOST_CHECK_EQUAL(rejected.GetRejectReason(), "bad-protx-collateral-update-conflict");
    }

    CMutableTransaction spend;
    spend.vin.emplace_back(new_collateral);
    block.vtx.push_back(MakeTransactionRef(spend));
    BOOST_REQUIRE(deterministicMNManager->BuildNewListFromBlock(
        block, &parent_index, state, view, child, old, no_legacy_commitment));
    BOOST_CHECK(!child.HasMN(pro_tx_hash));
}

BOOST_AUTO_TEST_CASE(pq_owner_migration_and_rotation_require_current_authority)
{
    LOCK(cs_main);
    LoadEmptyParentRegistry();
    CKey legacy_owner;
    legacy_owner.MakeNewKey(true);
    slhdsa::KeyGenerationSeed seed{};
    seed.fill(0x61);
    auto owner = slhdsa::GenerateSecretKey(seed);
    seed.front() ^= 1;
    auto successor = slhdsa::GenerateSecretKey(seed);
    BOOST_REQUIRE(owner);
    BOOST_REQUIRE(successor);
    llmq::pq::GlobalPublicKey owner_public{}, successor_public{};
    BOOST_REQUIRE(owner->GetPublicKey(owner_public));
    BOOST_REQUIRE(successor->GetPublicKey(successor_public));

    auto parent_list = deterministicMNManager->GetListForBlock(&parent_index);
    const auto member = parent_list.GetMN(pro_tx_hash);
    BOOST_REQUIRE(member);
    auto owner_state = std::make_shared<CDeterministicMNState>(*member->pdmnState);
    owner_state->keyIDOwner = legacy_owner.GetPubKey().GetID();
    owner_state->scriptPayout = GetScriptForDestination(WitnessV0KeyHash{NonNullKeyID(72)});
    const auto& genesis = Params().GetConsensus().hashGenesisBlock;
    // The successor secret initially has only delegated voting authority.
    BOOST_REQUIRE(owner_state->pqVotingKey.UpdateCommitment(llmq::pq::VotingAuthorityCommitment(genesis, successor_public), parent_index.nHeight));
    parent_list.UpdateMN(pro_tx_hash, owner_state);
    deterministicMNManager->m_evoDb->WriteCache(parent_hash, parent_list);

    CCoinsView base_view;
    CCoinsViewCache view{&base_view};
    view.AddCoin(member->collateralOutpoint,
        Coin{CTxOut{nMNCollateralRequired, GetScriptForDestination(
            WitnessV0KeyHash{NonNullKeyID(70)})}, parent_index.nHeight - 100, false}, false);
    CMutableTransaction transaction;
    transaction.nVersion = SYSCOIN_TX_VERSION_MN_UPDATE_REGISTRAR;
    transaction.vin.emplace_back(COutPoint{NonNullHash(81), 0});
    transaction.vout.emplace_back(1, CScript{} << OP_TRUE);
    CProUpRegTx payload;
    payload.nVersion = CProUpRegTx::PQ_VERSION;
    payload.proTxHash = pro_tx_hash;
    payload.keyIDVoting = owner_state->keyIDVoting;
    payload.pqVotingCommitment = owner_state->pqVotingKey.commitment;
    payload.scriptPayout = GetScriptForDestination(WitnessV0KeyHash{NonNullKeyID(72)});
    payload.inputsHash = CalcTxInputsHash(CTransaction{transaction});
    payload.pqOwnerCommitment = llmq::pq::OwnerAuthorityCommitment(genesis, owner_public);
    const auto sign_slh = [](const slhdsa::SecretKey& secret, const uint256& digest,
                             std::string_view context, auto& signature) {
        return slhdsa::SignDeterministic(secret,
            std::span<const uint8_t>{digest.begin(), digest.size()},
            std::span<const uint8_t>{reinterpret_cast<const uint8_t*>(context.data()), context.size()},
            signature);
    };
    const auto check = [&](const CProUpRegTx& update, bool expected,
                           const char* reason = "") {
        LOCK(cs_main);
        SetTxPayload(transaction, update);
        TxValidationState result;
        const bool accepted = CheckProUpRegTx(CTransaction{transaction}, &parent_index,
            result, view, false, false, SpecialTxValidationContext::NORMAL);
        BOOST_CHECK_MESSAGE(accepted == expected, result.ToString());
        if (!expected) BOOST_CHECK_EQUAL(result.GetRejectReason(), reason);
    };
    auto digest = GetProUpRegOwnerAuthorizationHash(Params().GetConsensus().hashGenesisBlock, payload);
    BOOST_REQUIRE(CHashSigner::SignHash(digest, legacy_owner, payload.vchSig));
    check(payload, true);
    {
        // Preparation admits owner migration, but cannot smuggle payout or
        // voting changes through the otherwise activation-gated registrar.
        auto& consensus = const_cast<Consensus::Params&>(Params().GetConsensus());
        const auto activation = consensus.nPQActivationHeight;
        consensus.nPQActivationHeight = parent_index.nHeight + 2;
        check(payload, true);
        auto preparation_change = payload;
        preparation_change.scriptPayout = GetScriptForDestination(WitnessV0KeyHash{NonNullKeyID(73)});
        check(preparation_change, false, "bad-protx-owner-preparation-fields");
        preparation_change = payload;
        preparation_change.pqVotingCommitment.front() ^= 1;
        check(preparation_change, false, "bad-protx-owner-preparation-fields");
        auto not_enrolled = std::make_shared<CDeterministicMNState>(*owner_state);
        not_enrolled->pqVotingKey = {};
        parent_list.UpdateMN(pro_tx_hash, not_enrolled);
        deterministicMNManager->m_evoDb->WriteCache(parent_hash, parent_list);
        // A missing independent voting key can be enrolled in the same
        // authenticated owner migration, ready for activation payments.
        check(payload, true);
        preparation_change = payload;
        preparation_change.pqVotingCommitment.front() ^= 1;
        check(preparation_change, false, "bad-protx-hash-sig");
        parent_list.UpdateMN(pro_tx_hash, owner_state);
        deterministicMNManager->m_evoDb->WriteCache(parent_hash, parent_list);
        consensus.nPQActivationHeight = activation;
    }
    auto changed = payload;
    changed.pqOwnerCommitment.back() ^= 1;
    check(changed, false, "bad-protx-hash-sig");
    changed = payload;
    changed.vchSig.back() ^= 1;
    check(changed, false, "bad-protx-hash-sig");

    BOOST_REQUIRE(owner_state->pqOwnerKey.UpdateCommitment(llmq::pq::OwnerAuthorityCommitment(genesis, owner_public), parent_index.nHeight));
    parent_list.UpdateMN(pro_tx_hash, owner_state);
    deterministicMNManager->m_evoDb->WriteCache(parent_hash, parent_list);
    payload.ownerKeyVersion = 1;
    payload.pqOwnerLeafVersion = p2mr::SLH_LEAF_VERSION;
    payload.pqOwnerOpening = owner_public;
    payload.pqOwnerCommitment = llmq::pq::OwnerAuthorityCommitment(genesis, successor_public);
    digest = GetProUpRegOwnerAuthorizationHash(Params().GetConsensus().hashGenesisBlock, payload);
    llmq::pq::GlobalSignature signature{};
    BOOST_REQUIRE(sign_slh(*owner, digest, llmq::pq::PQ_OWNER_UPDATE_CONTEXT, signature));
    payload.vchSig.assign(signature.begin(), signature.end());
    check(payload, true);

    // A different collateral holder can register the announced successor before this
    // signed update. The update is authorized by this sentry's current owner.
    CMutableTransaction registration{Registration(false)};
    CProRegTx copied;
    BOOST_REQUIRE(GetTxPayload(CTransaction{registration}, copied));
    copied.keyIDOwner.SetNull();
    copied.pqOwnerCommitment = payload.pqOwnerCommitment;
    SetTxPayload(registration, copied);
    TxValidationState registration_state;
    BOOST_REQUIRE_MESSAGE(CheckProvider(CTransaction{registration}, &parent_index, registration_state,
        false, false, SpecialTxValidationContext::NORMAL), registration_state.ToString());
    auto registered{std::make_shared<CDeterministicMN>(parent_list.GetTotalRegisteredCount())};
    registered->proTxHash = registration.GetHash();
    registered->collateralOutpoint = {registration.GetHash(), 0};
    auto registered_state{std::make_shared<CDeterministicMNState>(copied)};
    BOOST_REQUIRE(registered_state->pqOwnerKey.UpdateCommitment(copied.pqOwnerCommitment, parent_index.nHeight));
    registered->pdmnState = registered_state;
    parent_list.AddMN(registered);
    deterministicMNManager->m_evoDb->WriteCache(parent_hash, parent_list);
    check(payload, true);

    changed = payload;
    changed.pqOwnerDerivationNonce = uint256{11};
    check(changed, false, "bad-protx-pq-owner-sig");
    changed = payload;
    BOOST_REQUIRE(CHashSigner::SignHash(::SerializeHash(changed), legacy_owner, changed.vchSig));
    check(changed, false, "bad-protx-pq-owner-sig");
    changed = payload;
    BOOST_REQUIRE(sign_slh(*successor, digest, llmq::pq::PQ_OWNER_UPDATE_CONTEXT, signature));
    changed.vchSig.assign(signature.begin(), signature.end());
    check(changed, false, "bad-protx-pq-owner-sig");
    changed = payload;
    changed.ownerKeyVersion = 2;
    check(changed, false, "bad-protx-pq-owner-version");
    for (const uint8_t version : {0x00, 0xc0, 0xc3, 0xc4}) {
        changed = payload;
        changed.pqOwnerLeafVersion = version;
        BOOST_CHECK(GetProUpRegOwnerAuthorizationHash(genesis, changed) != digest);
        check(changed, false, "bad-protx-pq-owner-opening");
    }
    changed = payload;
    changed.scriptPayout = GetScriptForDestination(WitnessV0KeyHash{NonNullKeyID(73)});
    check(changed, false, "bad-protx-pq-owner-sig");

    changed = payload;
    changed.pqOwnerCommitment = {};
    check(changed, false, "bad-protx-pq-owner-key");
    changed.pqOwnerCommitment = owner_state->pqOwnerKey.commitment;
    check(changed, false, "bad-protx-pq-owner-key");
    changed = payload;
    changed.pqOwnerOpening = successor_public;
    check(changed, false, "bad-protx-pq-owner-opening");
    changed = payload;
    changed.pqVotingCommitment = changed.pqOwnerCommitment;
    check(changed, false, "bad-protx-pq-authority-reuse");
    changed = payload;
    changed.scriptPayout = p2mr::AuthorityScript(genesis, p2mr::KeyCommitment(genesis, successor_public, p2mr::Role::OWNER), p2mr::Role::OWNER);
    check(changed, false, "bad-protx-payee-reuse");
    changed = payload;
    changed.scriptPayout = p2mr::AuthorityScript(genesis,
        p2mr::KeyCommitment(genesis, owner_public, p2mr::Role::PAYMENT), p2mr::Role::PAYMENT);
    check(changed, false, "bad-protx-payee-reuse");
    changed = payload;
    changed.pqVotingCommitment = llmq::pq::VotingAuthorityCommitment(genesis, owner_public);
    check(changed, false, "bad-protx-pq-voting-reuse");

    // Repair a prior setup in which one key had both roles. Leaving that
    // voter active discloses it; revoking it while rotating the owner is safe.
    auto shared_roles = std::make_shared<CDeterministicMNState>(*owner_state);
    BOOST_REQUIRE(shared_roles->pqVotingKey.UpdateCommitment(changed.pqVotingCommitment, parent_index.nHeight));
    parent_list.UpdateMN(pro_tx_hash, shared_roles);
    deterministicMNManager->m_evoDb->WriteCache(parent_hash, parent_list);
    check(changed, false, "bad-protx-pq-voting-reuse");
    changed.pqVotingCommitment = {};
    digest = GetProUpRegOwnerAuthorizationHash(genesis, changed);
    BOOST_REQUIRE(sign_slh(*owner, digest, llmq::pq::PQ_OWNER_UPDATE_CONTEXT, signature));
    changed.vchSig.assign(signature.begin(), signature.end());
    check(changed, true);

}

BOOST_AUTO_TEST_CASE(global_and_registrar_cannot_consume_the_same_owner_in_one_block)
{
    LOCK(cs_main);
    using namespace llmq::pq;
    auto& consensus = const_cast<Consensus::Params&>(Params().GetConsensus());
    consensus.nPQActivationHeight = parent_index.nHeight + 2;
    const auto& genesis = consensus.hashGenesisBlock;
    auto parent = deterministicMNManager->GetListForBlock(&parent_index);
    const auto dmn = parent.GetMN(pro_tx_hash);
    BOOST_REQUIRE(dmn);
    auto state = std::make_shared<CDeterministicMNState>(*dmn->pdmnState);
    GlobalPublicKey incumbent{};
    incumbent.fill(0x41);
    BOOST_REQUIRE(state->pqOwnerKey.UpdateCommitment(OwnerAuthorityCommitment(genesis, incumbent), parent_index.nHeight));
    parent.UpdateMN(pro_tx_hash, state);
    deterministicMNManager->m_evoDb->WriteCache(parent_hash, parent);

    CMutableTransaction registrar{RegistrarMutation(false)};
    CProUpRegTx update;
    BOOST_REQUIRE(GetTxPayload(CTransaction{registrar}, update));
    update.pqOwnerOpening = incumbent;
    update.ownerKeyVersion = 1;
    update.pqOwnerLeafVersion = p2mr::SLH_LEAF_VERSION;
    update.pqOwnerCommitment.fill(0x53);
    SetTxPayload(registrar, update);
    const auto registrar_tx = MakeTransactionRef(registrar);
    CMutableTransaction global{RegistryTransactions().front()};
    GlobalKeyTxPayload install;
    BOOST_REQUIRE(GetTxPayload(CTransaction{global}, install));
    install.owner_type = GlobalKeyOwner::P2MR;
    install.owner_key_version = 1;
    install.owner_leaf_version = p2mr::SLH_LEAF_VERSION;
    install.owner_opening = incumbent;
    install.next_owner_commitment.fill(0x52);
    install.next_owner_nonce = uint256{52};
    install.owner_authorization = {};
    install.pq_owner_authorization.front() = 1;
    CCoinsView base_view;
    CCoinsViewCache view{&base_view};
    view.AddCoin(dmn->collateralOutpoint, Coin{CTxOut{nMNCollateralRequired, CScript{} << OP_TRUE}, 1, false}, false);
    const llmq::CFinalCommitmentTxPayload no_legacy;
    for (const auto operation : {GlobalKeyOperation::INITIAL, GlobalKeyOperation::ROTATE}) {
        install.operation = operation;
        install.candidate.key_version = operation == GlobalKeyOperation::INITIAL ? 1 : 2;
        SetTxPayload(global, install);
        const auto global_tx = MakeTransactionRef(global);
        for (bool global_first : {false, true}) {
            CBlock block;
            block.vtx = {MakeTransactionRef(CMutableTransaction{}),
                         global_first ? global_tx : registrar_tx, global_first ? registrar_tx : global_tx};
            CDeterministicMNList next, old;
            BlockValidationState invalid;
            BOOST_CHECK(!deterministicMNManager->BuildNewListFromBlock(block, &parent_index, invalid, view, next, old, no_legacy));
            BOOST_CHECK_EQUAL(invalid.GetRejectReason(), "bad-protx-owner-transition-conflict");
        }
    }
    // During preparation a legacy operator may rotate before owner
    // enrollment, but cannot combine the two actions in the same block.
    auto legacy_state = std::make_shared<CDeterministicMNState>(*state);
    legacy_state->pqOwnerKey = {};
    parent.UpdateMN(pro_tx_hash, legacy_state);
    deterministicMNManager->m_evoDb->WriteCache(parent_hash, parent);
    auto legacy_install = install;
    legacy_install.owner_type = GlobalKeyOwner::ECDSA;
    legacy_install.owner_key_version = 0;
    legacy_install.owner_leaf_version = 0;
    legacy_install.owner_opening = {};
    legacy_install.next_owner_commitment = {};
    legacy_install.next_owner_nonce.SetNull();
    legacy_install.pq_owner_authorization = {};
    CMutableTransaction legacy_tx{global};
    SetTxPayload(legacy_tx, legacy_install);
    auto enrollment = registrar;
    update.ownerKeyVersion = 0;
    update.pqOwnerLeafVersion = 0;
    update.pqOwnerOpening = {};
    SetTxPayload(enrollment, update);
    CBlock legacy_block;
    legacy_block.vtx = {MakeTransactionRef(CMutableTransaction{}), MakeTransactionRef(legacy_tx)};
    CDeterministicMNList legacy_child, legacy_parent;
    BlockValidationState separate_block;
    BOOST_REQUIRE_MESSAGE(deterministicMNManager->BuildNewListFromBlock(legacy_block, &parent_index, separate_block, view, legacy_child, legacy_parent, no_legacy), separate_block.ToString());
    legacy_block.vtx.emplace_back(MakeTransactionRef(enrollment));
    for (int order = 0; order < 2; ++order) {
        BlockValidationState conflict;
        BOOST_CHECK(!deterministicMNManager->BuildNewListFromBlock(legacy_block, &parent_index, conflict, view, legacy_child, legacy_parent, no_legacy));
        BOOST_CHECK_EQUAL(conflict.GetRejectReason(), "bad-protx-owner-transition-conflict");
        std::swap(legacy_block.vtx[1], legacy_block.vtx[2]);
    }
    parent.UpdateMN(pro_tx_hash, state);
    deterministicMNManager->m_evoDb->WriteCache(parent_hash, parent);
    // The deterministic transition is the state side of the action. The
    // registry separately verifies the two real signatures before commit.
    CBlock block;
    block.vtx = {MakeTransactionRef(CMutableTransaction{}), MakeTransactionRef(global)};
    CDeterministicMNList next, old;
    BlockValidationState valid;
    BOOST_REQUIRE_MESSAGE(deterministicMNManager->BuildNewListFromBlock(block, &parent_index, valid, view, next, old, no_legacy), valid.ToString());
    BOOST_CHECK(next.GetMN(pro_tx_hash)->pdmnState->pqOwnerKey.commitment == install.next_owner_commitment);
    BOOST_CHECK_EQUAL(next.GetMN(pro_tx_hash)->pdmnState->pqOwnerKey.key_version, 2U);
    BOOST_CHECK(next.GetMN(pro_tx_hash)->pdmnState->pqOwnerKey.derivation_nonce == install.next_owner_nonce);
    BOOST_CHECK(parent.GetMN(pro_tx_hash)->pdmnState->pqOwnerKey == state->pqOwnerKey);

    auto shared = std::make_shared<CDeterministicMNState>(*state);
    BOOST_REQUIRE(shared->pqVotingKey.UpdateCommitment(VotingAuthorityCommitment(genesis, incumbent), parent_index.nHeight));
    parent.UpdateMN(pro_tx_hash, shared);
    deterministicMNManager->m_evoDb->WriteCache(parent_hash, parent);
    BlockValidationState reused_voter;
    BOOST_CHECK(!deterministicMNManager->BuildNewListFromBlock(block, &parent_index, reused_voter, view, next, old, no_legacy));
    BOOST_CHECK_EQUAL(reused_voter.GetRejectReason(), "bad-protx-pq-voting-reuse");
}

BOOST_AUTO_TEST_CASE(same_block_operator_registration_cannot_set_its_payment_payout)
{
    LOCK(cs_main);
    using namespace llmq::pq;
    // Exercise the preparation block, when role updates are active and the
    // existing payee list still applies.
    const_cast<Consensus::Params&>(Params().GetConsensus()).nPQActivationHeight = parent_index.nHeight + 2;
    SetFixtureOwnerEnrolled(true);
    LoadEmptyParentRegistry();
    const auto parent{deterministicMNManager->GetListForBlock(&parent_index)};
    const auto member{parent.GetMN(pro_tx_hash)};
    BOOST_REQUIRE(member);

    CMutableTransaction global{RegistryTransactions().front()};
    GlobalKeyTxPayload install;
    BOOST_REQUIRE(GetTxPayload(CTransaction{global}, install));
    install.owner_type = GlobalKeyOwner::P2MR;
    install.owner_key_version = 1;
    install.owner_leaf_version = p2mr::SLH_LEAF_VERSION;
    install.owner_opening.fill(0x31);
    install.next_owner_commitment.fill(0x52);
    install.next_owner_nonce = uint256{52};
    install.owner_authorization = {};
    install.pq_owner_authorization.front() = 1;
    SetTxPayload(global, install);
    CMutableTransaction service{ServiceMutation()};
    CProUpServTx update;
    BOOST_REQUIRE(GetTxPayload(CTransaction{service}, update));
    const auto& genesis{Params().GetConsensus().hashGenesisBlock};
    update.scriptOperatorPayout = p2mr::AuthorityScript(genesis,
        p2mr::KeyCommitment(genesis, install.candidate.public_key, p2mr::Role::PAYMENT), p2mr::Role::PAYMENT);
    SetTxPayload(service, update);

    CCoinsView base;
    CCoinsViewCache view{&base};
    view.AddCoin(member->collateralOutpoint,
        Coin{CTxOut{nMNCollateralRequired, CScript{} << OP_TRUE}, 1, false}, false);
    const llmq::CFinalCommitmentTxPayload no_legacy;
    for (const bool global_first : {false, true}) {
        CBlock block;
        block.vtx = {MakeTransactionRef(CMutableTransaction{}),
                     global_first ? MakeTransactionRef(global) : MakeTransactionRef(service),
                     global_first ? MakeTransactionRef(service) : MakeTransactionRef(global)};
        CDeterministicMNList next, old;
        BlockValidationState result;
        BOOST_CHECK(!deterministicMNManager->BuildNewListFromBlock(
            block, &parent_index, result, view, next, old, no_legacy));
        BOOST_CHECK_EQUAL(result.GetRejectReason(), "bad-protx-payee-reuse");
    }

    CMutableTransaction registrar{RegistrarMutation(false)};
    CProUpRegTx rotation;
    BOOST_REQUIRE(GetTxPayload(CTransaction{registrar}, rotation));
    rotation.ownerKeyVersion = 1;
    rotation.pqOwnerLeafVersion = p2mr::SLH_LEAF_VERSION;
    rotation.pqOwnerOpening = install.owner_opening;
    rotation.pqOwnerCommitment.fill(0x53);
    SetTxPayload(registrar, rotation);
    update.scriptOperatorPayout = p2mr::AuthorityScript(genesis,
        p2mr::KeyCommitment(genesis, rotation.pqOwnerOpening, p2mr::Role::PAYMENT), p2mr::Role::PAYMENT);
    SetTxPayload(service, update);
    for (const bool registrar_first : {false, true}) {
        CBlock block;
        block.vtx = {MakeTransactionRef(CMutableTransaction{}),
                     registrar_first ? MakeTransactionRef(registrar) : MakeTransactionRef(service),
                     registrar_first ? MakeTransactionRef(service) : MakeTransactionRef(registrar)};
        CDeterministicMNList next, old;
        BlockValidationState result;
        BOOST_CHECK(!deterministicMNManager->BuildNewListFromBlock(
            block, &parent_index, result, view, next, old, no_legacy));
        BOOST_CHECK_EQUAL(result.GetRejectReason(), "bad-protx-payee-reuse");
    }
}

BOOST_AUTO_TEST_CASE(unenrolled_sentry_operator_duties_end_at_activation)
{
    LOCK(cs_main);
    LoadEmptyParentRegistry();
    for (const auto& tx : {ServiceMutation(), RevokeMutation()}) {
        for (const auto context : {SpecialTxValidationContext::MEMPOOL_PRECHECK,
                                   SpecialTxValidationContext::PQ_REGISTRY_PRECHECK,
                                   SpecialTxValidationContext::NORMAL}) {
            TxValidationState result;
            BOOST_CHECK(!CheckProvider(tx, &parent_index, result, false, false, context));
            BOOST_CHECK_EQUAL(result.GetRejectReason(), "bad-protx-pq-owner-enrollment-required");
        }
    }
    CCoinsView base;
    CCoinsViewCache view{&base};
    for (const auto& tx : RegistryTransactions()) {
        for (const bool check_sigs : {false, true}) {
            TxValidationState result;
            BOOST_CHECK(!deterministicMNManager->CheckPQTransaction(tx, &parent_index, result, view, false, check_sigs));
            BOOST_CHECK_EQUAL(result.GetRejectReason(), "bad-pq-owner-enrollment-required");
        }
    }
}

BOOST_AUTO_TEST_CASE(global_update_rejects_publishing_the_collateral_key)
{
    LOCK(cs_main);
    using namespace llmq::pq;
    // Exercise preparation before payment eligibility switches to PQ rosters.
    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    consensus.nPQActivationHeight = parent_index.nHeight + 2;
    LoadEmptyParentRegistry();
    const auto& genesis{Params().GetConsensus().hashGenesisBlock};
    auto parent{deterministicMNManager->GetListForBlock(&parent_index)};
    const auto member{parent.GetMN(pro_tx_hash)};
    BOOST_REQUIRE(member);
    CMutableTransaction tx{RegistryTransactions().front()};
    GlobalKeyTxPayload payload;
    BOOST_REQUIRE(GetTxPayload(CTransaction{tx}, payload));
    const auto legacy_payload{payload};
    payload.owner_type = GlobalKeyOwner::P2MR;
    payload.owner_key_version = 1;
    payload.owner_leaf_version = p2mr::SLH_LEAF_VERSION;
    payload.owner_opening.fill(0x41);
    payload.next_owner_commitment.fill(0x42);
    payload.owner_authorization = {};
    payload.pq_owner_authorization.front() = 1;
    auto enrolled{std::make_shared<CDeterministicMNState>(*member->pdmnState)};
    BOOST_REQUIRE(enrolled->pqOwnerKey.UpdateCommitment(OwnerAuthorityCommitment(genesis, payload.owner_opening), parent_index.nHeight));
    parent.UpdateMN(pro_tx_hash, enrolled);
    deterministicMNManager->m_evoDb->WriteCache(parent_hash, parent);
    const auto check = [&](const GlobalKeyTxPayload& candidate, const GlobalPublicKey& cold, bool expected,
                           const char* reason = "bad-protx-collateral-reuse", const uint256& bootstrap = {}) {
        LOCK(cs_main);
        CCoinsView base_view;
        CCoinsViewCache view{&base_view};
        const auto cold_key{p2mr::KeyCommitment(genesis, cold)};
        const auto script{bootstrap.IsNull() ? p2mr::CollateralScript(genesis, cold_key)
            : p2mr::BoundCollateralScript(genesis, cold_key, bootstrap)};
        view.AddCoin(member->collateralOutpoint, Coin{CTxOut{nMNCollateralRequired, script}, 1, false}, false);
        SetTxPayload(tx, candidate);
        TxValidationState admission;
        BOOST_CHECK_MESSAGE(deterministicMNManager->CheckPQTransaction(CTransaction{tx}, &parent_index, admission, view,
            false, /*check_sigs=*/false) == expected, admission.ToString());
        CBlock block;
        block.vtx = {MakeTransactionRef(CMutableTransaction{}), MakeTransactionRef(tx)};
        CDeterministicMNList next, previous;
        BlockValidationState connection;
        BOOST_CHECK_MESSAGE(deterministicMNManager->BuildNewListFromBlock(block, &parent_index, connection, view,
            next, previous, llmq::CFinalCommitmentTxPayload{}) == expected, connection.ToString());
        if (!expected) {
            BOOST_CHECK_EQUAL(admission.GetRejectReason(), reason);
            BOOST_CHECK_EQUAL(connection.GetRejectReason(), reason);
        }
    };
    GlobalPublicKey independent{};
    independent.fill(0x64);
    check(payload, independent, true);
    check(payload, payload.owner_opening, false);
    check(payload, payload.candidate.public_key, false);
    const uint256 bootstrap{Span{payload.next_owner_commitment}};
    auto bound{std::make_shared<CDeterministicMNState>(*enrolled)};
    bound->pqOwnerKey.derivation_nonce = NonNullHash(908);
    bound->boundCollateralOwnerRoot = bootstrap;
    for (const auto& cold : {independent, payload.owner_opening, payload.candidate.public_key}) {
        bound->boundCollateralKeyCommitment = p2mr::KeyCommitment(genesis, cold);
        parent.UpdateMN(pro_tx_hash, std::make_shared<CDeterministicMNState>(*bound));
        deterministicMNManager->m_evoDb->WriteCache(parent_hash, parent);
        auto fresh{payload};
        fresh.next_owner_commitment.fill(0x43);
        check(fresh, cold, cold == independent, "bad-protx-collateral-reuse", bootstrap);
        if (cold == independent) check(payload, cold, false, "bad-protx-bootstrap-owner-reuse", bootstrap);
    }
    const auto reused_payment_script{p2mr::AuthorityScript(genesis,
        p2mr::KeyCommitment(genesis, payload.candidate.public_key, p2mr::Role::PAYMENT), p2mr::Role::PAYMENT)};
    auto reused_payee{std::make_shared<CDeterministicMNState>(*enrolled)};
    reused_payee->scriptPayout = reused_payment_script;
    parent.UpdateMN(pro_tx_hash, reused_payee);
    deterministicMNManager->m_evoDb->WriteCache(parent_hash, parent);
    check(payload, independent, false, "bad-protx-payee-reuse");
    reused_payee = std::make_shared<CDeterministicMNState>(*enrolled);
    reused_payee->scriptOperatorPayout = reused_payment_script;
    parent.UpdateMN(pro_tx_hash, reused_payee);
    deterministicMNManager->m_evoDb->WriteCache(parent_hash, parent);
    check(payload, independent, false, "bad-protx-payee-reuse");
    reused_payee = std::make_shared<CDeterministicMNState>(*enrolled);
    reused_payee->scriptPayout = p2mr::AuthorityScript(genesis,
        p2mr::KeyCommitment(genesis, payload.owner_opening, p2mr::Role::PAYMENT), p2mr::Role::PAYMENT);
    parent.UpdateMN(pro_tx_hash, reused_payee);
    deterministicMNManager->m_evoDb->WriteCache(parent_hash, parent);
    check(payload, independent, false, "bad-protx-payee-reuse");
    parent.UpdateMN(pro_tx_hash, enrolled);
    deterministicMNManager->m_evoDb->WriteCache(parent_hash, parent);
    auto displaced{payload};
    const auto cold_root{p2mr::CollateralRoot(genesis, p2mr::KeyCommitment(genesis, independent))};
    std::copy(cold_root.begin(), cold_root.end(), displaced.next_owner_commitment.begin());
    check(displaced, independent, false);
    auto reused_voter{std::make_shared<CDeterministicMNState>(*enrolled)};
    BOOST_REQUIRE(reused_voter->pqVotingKey.UpdateCommitment(VotingAuthorityCommitment(genesis, payload.candidate.public_key), parent_index.nHeight));
    parent.UpdateMN(pro_tx_hash, reused_voter);
    deterministicMNManager->m_evoDb->WriteCache(parent_hash, parent);
    check(payload, independent, false, "bad-protx-pq-operator-reuse");
    displaced.next_owner_commitment = reused_voter->pqVotingKey.commitment;
    check(displaced, independent, false, "bad-protx-pq-authority-reuse");
    parent.UpdateMN(pro_tx_hash, member->pdmnState);
    deterministicMNManager->m_evoDb->WriteCache(parent_hash, parent);
    check(legacy_payload, independent, true);
    check(legacy_payload, legacy_payload.candidate.public_key, false);
}

BOOST_AUTO_TEST_CASE(verified_global_update_replays_after_a_later_collateral_spend_is_on_disk)
{
    LOCK(cs_main);
    using namespace llmq::pq;
    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    consensus.nPQActivationHeight = parent_index.nHeight + 2;
    auto parent{deterministicMNManager->GetListForBlock(&parent_index)};
    const auto member{parent.GetMN(pro_tx_hash)};
    BOOST_REQUIRE(member);
    CKey owner;
    owner.MakeNewKey(true);
    auto state{std::make_shared<CDeterministicMNState>(*member->pdmnState)};
    state->keyIDOwner = owner.GetPubKey().GetID();
    parent.UpdateMN(pro_tx_hash, state);
    deterministicMNManager->m_evoDb->WriteCache(parent_hash, parent);
    // The signed owner must already be in the base snapshot when the
    // preparation block commits the inverse journal used during replay.
    LoadEmptyParentRegistry();

    CMutableTransaction tx{RegistryTransactions().front()};
    GlobalKeyTxPayload payload;
    BOOST_REQUIRE(GetTxPayload(CTransaction{tx}, payload));
    slhdsa::KeyGenerationSeed seed{};
    seed.fill(0x37);
    const auto signer{slhdsa::GenerateSecretKey(seed)};
    BOOST_REQUIRE(signer && signer->GetPublicKey(payload.candidate.public_key));
    const auto operator_digest{GetGlobalRegistrationAuthorizationHash(consensus.hashGenesisBlock, pro_tx_hash,
        payload.candidate, payload.transaction_inputs_hash)};
    BOOST_REQUIRE(operator_digest);
    BOOST_REQUIRE(slhdsa::SignDeterministic(*signer, {operator_digest->begin(), operator_digest->size()},
        GetGlobalAuthContext(GlobalAuthPurpose::GLOBAL_REGISTRATION), payload.authorization));
    const auto owner_digest{GetGlobalOwnerRegistrationAuthorizationHash(consensus.hashGenesisBlock, payload)};
    BOOST_REQUIRE(owner_digest);
    std::vector<unsigned char> signature;
    BOOST_REQUIRE(CHashSigner::SignHash(*owner_digest, owner, signature));
    BOOST_REQUIRE_EQUAL(signature.size(), payload.owner_authorization.size());
    std::copy(signature.begin(), signature.end(), payload.owner_authorization.begin());
    SetTxPayload(tx, payload);
    CBlock block;
    block.hashPrevBlock = parent_hash;
    block.vtx = {MakeTransactionRef(CMutableTransaction{}), MakeTransactionRef(tx)};
    const auto hash{block.GetHash()};
    CBlockIndex index;
    index.pprev = &parent_index;
    index.phashBlock = &hash;
    index.nHeight = parent_index.nHeight + 1;
    CCoinsView base;
    CCoinsViewCache view{&base};
    view.AddCoin(member->collateralOutpoint, Coin{CTxOut{nMNCollateralRequired, CScript{} << OP_TRUE}, 1, false}, false);
    const auto check = [&](SpecialTxValidationContext context, bool expected, const std::string& reason = {}) {
        LOCK(cs_main);
        TxValidationState tx_state;
        BOOST_CHECK_MESSAGE(deterministicMNManager->CheckPQTransaction(CTransaction{tx}, &parent_index, tx_state,
            view, false, /*check_sigs=*/true, context) == expected, tx_state.ToString());
        CDeterministicMNListNEVMAddressDiff diff;
        BlockValidationState block_state;
        BOOST_CHECK_MESSAGE(deterministicMNManager->ProcessBlock(block, &index, block_state, view, {}, diff,
            /*fJustCheck=*/true, /*ibd=*/true, /*nevm_delivery_deferred=*/false, context) == expected, block_state.ToString());
        if (!expected) {
            BOOST_CHECK_EQUAL(tx_state.GetRejectReason(), reason);
            BOOST_CHECK_EQUAL(block_state.GetRejectReason(), reason);
        }
    };
    check(SpecialTxValidationContext::NORMAL, true);
    BOOST_REQUIRE(view.SpendCoin(member->collateralOutpoint));
    for (auto context : {SpecialTxValidationContext::NORMAL, SpecialTxValidationContext::MEMPOOL_PRECHECK,
                         SpecialTxValidationContext::PQ_REGISTRY_PRECHECK}) check(context, false, "bad-protx-collateral");
    check(SpecialTxValidationContext::ALREADY_VALIDATED_ROLLFORWARD, true);
    view.AddCoin(member->collateralOutpoint, Coin{CTxOut{nMNCollateralRequired,
        p2mr::CollateralScript(consensus.hashGenesisBlock, p2mr::KeyCommitment(consensus.hashGenesisBlock, payload.candidate.public_key))}, 1, false}, false);
    check(SpecialTxValidationContext::ALREADY_VALIDATED_ROLLFORWARD, false, "bad-protx-collateral-reuse");

    // Exercise the dispatcher used by ConnectBlock and RollforwardBlock.
    // It must confirm stored validation before reusing the previous check.
    BOOST_REQUIRE(view.SpendCoin(member->collateralOutpoint));
    kernel::Notifications notifications;
    ChainstateManager chainman{m_node.kernel->interrupt,
        {.chainparams = Params(), .datadir = m_path_root, .adjusted_time_callback = GetAdjustedTime, .notifications = notifications},
        {.chainparams = Params(), .blocks_dir = m_args.GetBlocksDirPath(), .notifications = notifications}};
    llmq::CQuorumBlockProcessor processor;
    const auto dispatch = [&](SpecialTxValidationContext context, bool just_check) {
        LOCK(cs_main);
        CDeterministicMNListNEVMAddressDiff diff;
        BlockValidationState status;
        const auto previous = std::exchange(llmq::quorumBlockProcessor, &processor);
        const bool accepted{ProcessSpecialTxsInBlock(chainman, block, &index, status, diff, view,
            just_check, /*check_sigs=*/false, /*ibd=*/true, context)};
        llmq::quorumBlockProcessor = previous;
        if (!accepted) BOOST_CHECK_EQUAL(status.GetRejectReason(), "bad-protx-collateral");
        return accepted;
    };
    BOOST_CHECK(!dispatch(SpecialTxValidationContext::ALREADY_VALIDATED_ROLLFORWARD, false));
    BOOST_REQUIRE(index.RaiseValidity(BLOCK_VALID_SCRIPTS));
    BOOST_CHECK(!dispatch(SpecialTxValidationContext::ALREADY_VALIDATED_ROLLFORWARD, true));
    BOOST_CHECK(!dispatch(SpecialTxValidationContext::NORMAL, false));
    BOOST_CHECK(dispatch(SpecialTxValidationContext::ALREADY_VALIDATED_ROLLFORWARD, false));
}

BOOST_AUTO_TEST_CASE(external_collateral_signs_the_registered_authority_addresses)
{
    LOCK(cs_main);
    CKey cold;
    cold.MakeNewKey(true);
    const COutPoint outpoint{NonNullHash(192), 0};
    CCoinsView base;
    CCoinsViewCache view{&base};
    view.AddCoin(outpoint, Coin{CTxOut{nMNCollateralRequired, GetScriptForDestination(WitnessV0KeyHash{cold.GetPubKey().GetID()})}, 1, false}, false);
    for (const bool legacy : {false, true}) {
        if (legacy) UseDisabledPQActivation();
        CMutableTransaction tx{Registration(legacy)};
        CProRegTx registration;
        BOOST_REQUIRE(GetTxPayload(CTransaction{tx}, registration));
        registration.collateralOutpoint = outpoint;
        CTxDestination payout;
        BOOST_REQUIRE(ExtractDestination(registration.scriptPayout, payout));
        const auto owner{legacy ? EncodeDestination(WitnessV0KeyHash(registration.keyIDOwner)) : EncodeP2MRAddress(registration.pqOwnerCommitment)};
        const auto voter{legacy ? EncodeDestination(WitnessV0KeyHash(registration.keyIDVoting)) : EncodeP2MRAddress(registration.pqVotingCommitment)};
        const auto expected{EncodeDestination(payout) + "|" + std::to_string(registration.nOperatorReward) + "|" +
                            owner + "|" + voter + "|" + ::SerializeHash(registration).ToString()};
        BOOST_CHECK_EQUAL(registration.MakeSignString(), expected);
        BOOST_CHECK(registration.ToString().find(owner) != std::string::npos);
        BOOST_CHECK(registration.ToString().find(voter) != std::string::npos);
        BOOST_REQUIRE(CMessageSigner::SignMessage(expected, registration.vchSig, cold));
        SetTxPayload(tx, registration);
        TxValidationState valid;
        BOOST_REQUIRE_MESSAGE(CheckProRegTx(CTransaction{tx}, &parent_index, valid, view, false, true), valid.ToString());
        if (!legacy) {
            std::swap(registration.pqOwnerCommitment, registration.pqVotingCommitment);
            SetTxPayload(tx, registration);
            TxValidationState changed;
            BOOST_CHECK(!CheckProRegTx(CTransaction{tx}, &parent_index, changed, view, false, true));
            BOOST_CHECK_EQUAL(changed.GetRejectReason(), "bad-protx-message-sig");
        }
    }
}

BOOST_AUTO_TEST_CASE(funded_pq_collateral_requires_the_canonical_cold_policy)
{
    LOCK(cs_main);
    const auto& genesis{Params().GetConsensus().hashGenesisBlock};
    const auto cold{NonNullHash(907)};
    CMutableTransaction tx{Registration(false)};
    CProRegTx registration;
    BOOST_REQUIRE(GetTxPayload(tx, registration));
    const auto ordinary{tx.vout[0].scriptPubKey};
    const auto unbound{p2mr::CollateralScript(genesis, cold)};
    const auto bound{p2mr::BoundCollateralScript(genesis, cold, NonNullHash(909))};
    const auto check = [&](const CScript& collateral, const char* reason) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        tx.vout[0].scriptPubKey = collateral;
        SetTxPayload(tx, registration);
        TxValidationState state;
        const bool accepted{CheckProvider(CTransaction{tx}, &parent_index, state, false, true,
                                          SpecialTxValidationContext::NORMAL)};
        BOOST_CHECK_MESSAGE(accepted == (reason == nullptr), state.ToString());
        if (reason) BOOST_CHECK_EQUAL(state.GetRejectReason(), reason);
    };
    check(ordinary, nullptr);
    check(unbound, "bad-protx-funded-collateral");
    check(bound, "bad-protx-funded-collateral");
    registration.nMode = CProRegTx::FUNDED_P2MR_COLLATERAL;
    check(unbound, "bad-protx-funded-collateral");
    registration.collateralKeyCommitment = cold;
    check(unbound, nullptr);
    check(ordinary, "bad-protx-funded-collateral");
    check(bound, "bad-protx-funded-collateral");
    check(p2mr::CollateralScript(genesis, NonNullHash(908)), "bad-protx-funded-collateral");
    registration.collateralOutpoint.hash = NonNullHash(910);
    check(unbound, "bad-protx-funded-collateral");
}

BOOST_AUTO_TEST_CASE(owner_bound_external_registration_authenticates_the_transaction_and_consumes_bootstrap)
{
    LOCK(cs_main);
    // Connect preparation and the registration cutoff so payment eligibility
    // at activation uses a real, empty epoch-zero registry.
    auto& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
    consensus.nPQActivationHeight = consensus.nPQChainLockEpochOrigin;
    consensus.nPQRegistrationCutoffBlocks = 1;
    auto fixture_parent{deterministicMNManager->GetListForBlock(&parent_index)};
    parent_index.nHeight = consensus.nPQPreparationHeight = consensus.nPQActivationHeight - 2;
    previous_index.nHeight = consensus.DIP0003Height = parent_index.nHeight - 1;
    fixture_parent.SetHeight(parent_index.nHeight);
    deterministicMNManager->m_evoDb->WriteCache(parent_hash, std::move(fixture_parent));
    LoadEmptyParentRegistry();
    CBlock cutoff;
    cutoff.hashPrevBlock = parent_hash;
    cutoff.nTime = parent_index.nHeight + 1;
    cutoff.vtx.emplace_back(MakeTransactionRef(CMutableTransaction{}));
    const auto cutoff_hash{cutoff.GetHash()};
    CBlockIndex registration_parent;
    registration_parent.phashBlock = &cutoff_hash;
    registration_parent.pprev = &parent_index;
    registration_parent.nHeight = parent_index.nHeight + 1;
    CCoinsView base;
    CCoinsViewCache view{&base};
    const llmq::CFinalCommitmentTxPayload no_legacy;
    BlockValidationState cutoff_state;
    CDeterministicMNListNEVMAddressDiff diff;
    BOOST_REQUIRE_MESSAGE(deterministicMNManager->ProcessBlock(cutoff, &registration_parent,
        cutoff_state, view, no_legacy, diff, /*fJustCheck=*/false, /*ibd=*/true), cutoff_state.ToString());
    const auto& genesis{Params().GetConsensus().hashGenesisBlock};
    slhdsa::KeyGenerationSeed seed{};
    seed.fill(0x91);
    const auto owner{slhdsa::GenerateSecretKey(seed)};
    BOOST_REQUIRE(owner);
    CMutableTransaction tx{Registration(false)};
    CProRegTx payload;
    BOOST_REQUIRE(GetTxPayload(tx, payload));
    payload.nMode = CProRegTx::OWNER_BOUND_EXTERNAL_COLLATERAL;
    payload.keyIDOwner.SetNull();
    payload.keyIDVoting.SetNull();
    payload.collateralOutpoint = COutPoint{NonNullHash(910), 2};
    payload.collateralKeyCommitment = NonNullHash(911);
    payload.bootstrapOwnerNonce = NonNullHash(912);
    BOOST_REQUIRE(owner->GetPublicKey(payload.bootstrapOwnerOpening));
    const auto bootstrap{llmq::pq::OwnerAuthorityCommitment(genesis, payload.bootstrapOwnerOpening)};
    const uint256 root{Span{bootstrap}};
    const CScript cold{p2mr::BoundCollateralScript(genesis, payload.collateralKeyCommitment, root)};
    const unsigned int coin_height{85};
    view.AddCoin(payload.collateralOutpoint, Coin{CTxOut{nMNCollateralRequired, cold}, coin_height, false}, false);
    tx.vout[0].nValue = COIN;
    const auto sign = [&](CMutableTransaction& registration) {
        SetTxPayload(registration, payload);
        auto digest{GetProRegCollateralOwnerAuthorizationHash(genesis, registration, payload)};
        BOOST_REQUIRE(digest);
        llmq::pq::GlobalSignature signature{};
        BOOST_REQUIRE(slhdsa::SignDeterministic(*owner, {digest->begin(), digest->size()},
            {reinterpret_cast<const uint8_t*>(PQ_BOUND_COLLATERAL_REGISTER_CONTEXT.data()), PQ_BOUND_COLLATERAL_REGISTER_CONTEXT.size()}, signature));
        payload.vchSig.assign(signature.begin(), signature.end());
        SetTxPayload(registration, payload);
    };
    sign(tx);
    const auto check = [&](const CMutableTransaction& registration, const CBlockIndex& parent, const char* reason) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        TxValidationState state;
        const bool accepted{CheckProRegTx(CTransaction{registration}, &parent, state, view, false, false, SpecialTxValidationContext::NORMAL)};
        BOOST_CHECK_MESSAGE(accepted == (reason == nullptr), state.ToString());
        if (reason) BOOST_CHECK_EQUAL(state.GetRejectReason(), reason);
    };
    check(tx, registration_parent, nullptr);
    check(tx, parent_index, "bad-protx-version");
    std::string standard_reason;
    BOOST_CHECK_MESSAGE(IsStandardTx(CTransaction{tx}, MAX_OP_RETURN_RELAY, true, CFeeRate{3000}, standard_reason, true), standard_reason);
    auto changed{tx};
    ++changed.vout[0].nValue;
    check(changed, registration_parent, "bad-protx-bootstrap-owner-sig");
    changed = tx;
    changed.vout[0].scriptPubKey = payload.scriptPayout;
    check(changed, registration_parent, "bad-protx-bootstrap-owner-sig");
    changed = tx;
    --changed.vin[0].nSequence;
    check(changed, registration_parent, "bad-protx-bootstrap-owner-sig");
    changed = tx;
    int payload_index{-1};
    std::vector<unsigned char> raw_payload;
    BOOST_REQUIRE(GetSyscoinData(changed, raw_payload, payload_index));
    changed.vout[payload_index].scriptPubKey << OP_NOP;
    check(changed, registration_parent, "bad-protx-payload");
    raw_payload.push_back(0);
    changed.vout[payload_index].scriptPubKey = CScript{} << OP_RETURN << raw_payload;
    CProRegTx decoded;
    BOOST_REQUIRE(GetTxPayload(changed, decoded));
    BOOST_CHECK(!GetProRegCollateralOwnerAuthorizationHash(genesis, changed, decoded));
    check(changed, registration_parent, "bad-protx-payload");
    changed = tx;
    changed.vin[0].scriptSig << OP_1;
    check(changed, registration_parent, nullptr); // The fee-input script signs after bootstrap approval.
    changed = tx;
    changed.vin[0].prevout = payload.collateralOutpoint;
    check(changed, registration_parent, "bad-protx-bound-collateral");
    const CProRegTx valid_payload{payload};
    changed = tx;
    payload.pqOwnerCommitment = bootstrap;
    SetTxPayload(changed, payload);
    check(changed, registration_parent, "bad-protx-bound-key-reuse");
    payload = valid_payload;
    payload.pqVotingCommitment = llmq::pq::VotingAuthorityCommitment(genesis, payload.bootstrapOwnerOpening);
    SetTxPayload(changed, payload);
    check(changed, registration_parent, "bad-protx-bound-key-reuse");
    payload = valid_payload;
    payload.scriptPayout = p2mr::AuthorityScript(genesis,
        p2mr::KeyCommitment(genesis, payload.bootstrapOwnerOpening, p2mr::Role::PAYMENT), p2mr::Role::PAYMENT);
    SetTxPayload(changed, payload);
    check(changed, registration_parent, "bad-protx-bound-key-reuse");
    payload = valid_payload;
    payload.bootstrapOwnerNonce.SetNull();
    SetTxPayload(changed, payload);
    check(changed, registration_parent, "bad-protx-bound-collateral");
    payload = valid_payload;
    payload.collateralKeyCommitment = NonNullHash(913);
    SetTxPayload(changed, payload);
    check(changed, registration_parent, "bad-protx-bound-collateral");
    payload = valid_payload;
    changed = tx;
    ++changed.nLockTime;
    sign(changed);
    check(changed, registration_parent, nullptr);
    CBlock block;
    block.vtx = {MakeTransactionRef(CMutableTransaction{}), MakeTransactionRef(tx)};
    CDeterministicMNList next, parent;
    BlockValidationState connected;
    BOOST_REQUIRE_MESSAGE(deterministicMNManager->BuildNewListFromBlock(block, &registration_parent, connected, view, next, parent, no_legacy), connected.ToString());
    const auto registered{next.GetMNByCollateral(payload.collateralOutpoint)};
    BOOST_REQUIRE(registered);
    const auto& state{*registered->pdmnState};
    BOOST_CHECK_EQUAL(state.nCollateralHeight, coin_height);
    BOOST_CHECK_EQUAL(state.pqOwnerKey.key_version, 1U);
    BOOST_CHECK(state.pqOwnerKey.commitment == payload.pqOwnerCommitment);
    BOOST_CHECK(state.pqOwnerKey.derivation_nonce == payload.bootstrapOwnerNonce);
    BOOST_CHECK(state.boundCollateralKeyCommitment == payload.collateralKeyCommitment);
    BOOST_CHECK(state.boundCollateralOwnerRoot == root);
    CDataStream stream{SER_DISK, PROTOCOL_VERSION};
    stream << state;
    CDeterministicMNState restored;
    stream >> restored;
    BOOST_CHECK(stream.empty());
    BOOST_CHECK(restored.pqOwnerKey == state.pqOwnerKey);
    BOOST_CHECK(restored.boundCollateralKeyCommitment == state.boundCollateralKeyCommitment);
    BOOST_CHECK(restored.boundCollateralOwnerRoot == state.boundCollateralOwnerRoot);
    block.vtx.push_back(MakeTransactionRef(changed));
    for (int order{0}; order < 2; ++order) {
        BlockValidationState duplicate;
        BOOST_CHECK(!deterministicMNManager->BuildNewListFromBlock(block, &registration_parent, duplicate, view, next, parent, no_legacy));
        BOOST_CHECK_EQUAL(duplicate.GetRejectReason(), "bad-protx-collateral-already-registered");
        std::swap(block.vtx[1], block.vtx[2]);
    }
    // Parent-scoped validation also rejects use of this already registered outpoint in a later block.
    parent.AddMN(registered);
    deterministicMNManager->m_evoDb->WriteCache(cutoff_hash, parent);
    check(changed, registration_parent, "bad-protx-collateral-already-registered");
}

BOOST_AUTO_TEST_CASE(new_pq_registration_keeps_the_owner_unopened_and_requires_a_commitment)
{
    LOCK(cs_main);
    CMutableTransaction transaction{Registration(false)};
    CProRegTx payload;
    BOOST_REQUIRE(GetTxPayload(CTransaction{transaction}, payload));
    payload.keyIDOwner.SetNull();
    slhdsa::KeyGenerationSeed seed{};
    seed.fill(0x63);
    auto owner = slhdsa::GenerateSecretKey(seed);
    BOOST_REQUIRE(owner);
    llmq::pq::GlobalPublicKey opening{};
    BOOST_REQUIRE(owner->GetPublicKey(opening));
    payload.pqOwnerCommitment = llmq::pq::OwnerAuthorityCommitment(Params().GetConsensus().hashGenesisBlock, opening);
    SetTxPayload(transaction, payload);
    TxValidationState valid;
    BOOST_REQUIRE_MESSAGE(CheckProvider(CTransaction{transaction}, &parent_index,
        valid, false, false, SpecialTxValidationContext::NORMAL), valid.ToString());
    const auto valid_payload{payload};
    const auto valid_output{transaction.vout[0]};
    const CScript owner_output{p2mr::AuthorityScript(Params().GetConsensus().hashGenesisBlock,
        p2mr::KeyCommitment(Params().GetConsensus().hashGenesisBlock, opening, p2mr::Role::OWNER), p2mr::Role::OWNER)};
    const auto reject = [&](const char* reason) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        SetTxPayload(transaction, payload);
        TxValidationState state;
        BOOST_CHECK(!CheckProvider(CTransaction{transaction}, &parent_index, state, false, false, SpecialTxValidationContext::NORMAL));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), reason);
    };
    payload.pqVotingCommitment = payload.pqOwnerCommitment;
    reject("bad-protx-pq-authority-reuse");
    payload = valid_payload;
    payload.scriptPayout = owner_output;
    reject("bad-protx-payee-reuse");
    payload = valid_payload;
    transaction.vout[0].scriptPubKey = owner_output;
    reject("bad-protx-collateral-reuse");
    const auto& genesis{Params().GetConsensus().hashGenesisBlock};
    payload.scriptPayout = p2mr::CollateralScript(genesis, NonNullHash(85));
    transaction.vout[0].scriptPubKey = payload.scriptPayout;
    reject("bad-protx-collateral-reuse");
    payload = valid_payload;
    transaction.vout[0] = valid_output;
    payload.pqOwnerCommitment = {};
    SetTxPayload(transaction, payload);
    TxValidationState invalid;
    BOOST_CHECK(!CheckProvider(CTransaction{transaction}, &parent_index,
        invalid, false, false, SpecialTxValidationContext::NORMAL));
    BOOST_CHECK_EQUAL(invalid.GetRejectReason(), "bad-protx-pq-owner-key");
    TxValidationState precheck;
    BOOST_CHECK(!CheckProvider(CTransaction{transaction}, &parent_index,
        precheck, true, false, SpecialTxValidationContext::MEMPOOL_PRECHECK));
}

BOOST_AUTO_TEST_SUITE_END()
