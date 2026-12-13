#include <crypto/sha256.h>
#include <evo/pq_operator_provider_v3.h>
#include <array>
#include <cassert>
#include <iostream>
using namespace llmq::pq;
namespace v2 = operator_v2;
using Seed = std::array<unsigned char,48>;
using Digest = std::array<unsigned char,32>;
extern "C" size_t syscoin_shrincs_operator_sign(const Seed*, const Digest*, const Digest*, unsigned char, v2::PublicKey*, v2::Signature*);
extern "C" size_t syscoin_shrincs_owner_sign(const Seed*, const Digest*, unsigned char, v2::PublicKey*, v2::Signature*);
uint256 H(unsigned char fill) {
    Digest digest{}; digest.fill(fill); return uint256{Span{digest}};
}
Digest Bytes(const uint256& hash) {
    Digest digest{}; std::copy(hash.begin(), hash.end(), digest.begin()); return digest;
}
int main() {
    std::cout << SHA256AutoDetect() << "\n";
    const uint256 genesis{H(0x54)};
    const Digest network{Bytes(genesis)};
    const Digest nil{};
    const auto seed = [](unsigned char fill) { Seed bytes{}; bytes.fill(fill); return bytes; };
    Seed owner_seed{seed(0x31)}, successor_owner_seed{seed(0x32)}, next_owner_seed{seed(0x33)};
    const Seed initial_op_seed{seed(0x56)}, updated_op_seed{seed(0x57)}, recovered_op_seed{seed(0x58)};
    const auto owner_key = [&](const Seed& key_seed) {
        v2::PublicKey key{}; v2::Signature scratch{};
        assert(syscoin_shrincs_owner_sign(&key_seed, &nil, 0, &key, &scratch) == 1);
        return key;
    };
    const auto root = [&](const Seed& key_seed) {
        return OwnerOpeningCommitment(genesis, shrincs_dev::OWNER_SUITE, {}, owner_key(key_seed));
    };
    v2::ProviderParentState parent;
    parent.protx = H(0x20);
    assert(parent.owner.UpdateCommitment(root(owner_seed), 3, {}, shrincs_dev::OWNER_SUITE));
    CMutableTransaction funded;
    funded.nVersion = SYSCOIN_TX_VERSION_PQ_GLOBAL_KEY;
    funded.vin.emplace_back(H(0xa1), 0);
    funded.vout.emplace_back(100'000, CScript{} << OP_TRUE);

    auto v3 = [&](const v2::ProviderParentState& prev, v2::Operation op, const Seed& candidate,
                  const Seed* incumbent, const Seed& owner, const Seed& next_owner,
                  uint32_t version, uint32_t gen, bool compact_owner = false) {
        v2::ProviderKeyPayload payload;
        auto& t = payload.transition;
        t.operation = op; t.protx = prev.protx; t.inputs_hash = CalcTxInputsHash(CTransaction{funded});
        t.candidate.key_version = version;
        assert(syscoin_shrincs_operator_sign(&candidate, &network, nullptr, 0, &t.candidate.public_key, nullptr) == 1);
        t.candidate.child.generation = gen;
        t.candidate.child.tree_id = *GetChildKeyTreeId(genesis, t.protx, gen, 0);
        t.candidate.child.root = H(0x66 + gen);
        auto digests = v2::GetTransitionDigests(genesis, prev.current_operator, t);
        assert(digests);
        auto sign = [&](const Seed& k, const v2::PublicKey& expected, const uint256& hash, v2::Signature& sig) {
            const Digest digest{Bytes(hash)};
            v2::PublicKey public_key{};
            assert(syscoin_shrincs_operator_sign(&k, &network, &digest, 1, &public_key, &sig) == 5777);
            assert(public_key == expected);
        };
        sign(candidate, t.candidate.public_key, digests->candidate, t.candidate_pop);
        if (incumbent) sign(*incumbent, prev.current_operator->public_key, *digests->current, t.current_authorization);
        payload.owner_key_version = prev.owner.key_version;
        payload.owner_opening = owner_key(owner);
        payload.successor_owner_root = root(next_owner);
        const auto authorization{v2::GetProviderOwnerDigest(genesis, prev, payload)};
        assert(authorization);
        v2::Signature owner_sig{};
        const Digest digest{Bytes(*authorization)};
        const auto n{syscoin_shrincs_owner_sign(&owner, &digest, compact_owner ? 2 : 1,
            &payload.owner_opening, &owner_sig)};
        assert(compact_owner ? (n > 0 && n < 5777) : n == 5777);
        payload.owner_proof.assign(owner_sig.begin(), owner_sig.begin() + n);
        return payload;
    };

    auto apply = [&](const v2::ProviderParentState& prev, const v2::ProviderKeyPayload& payload, int height) {
        CMutableTransaction candidate = funded;
        SetTxPayload(candidate, payload);
        CDataStream bytes{SER_NETWORK, PROTOCOL_VERSION};
        bytes << candidate;
        CMutableTransaction parsed;
        bytes >> parsed;
        assert(bytes.empty());
        v2::ProviderKeyPayload readback;
        assert(v2::DecodeProviderKeyPayload(CTransaction{parsed}, readback) && payload == readback);
        assert(v2::IsProviderKeyRelayEnvelope(CTransaction{parsed}, parsed.vout.size() - 1));
        assert(!v2::IsProviderKeyRelayEnvelope(CTransaction{parsed}, 0));
        return v2::CheckProviderKeyTransition(genesis, prev, CTransaction{parsed}, height);
    };
    auto registration = v3(parent, v2::Operation::INITIAL, initial_op_seed, nullptr, owner_seed, successor_owner_seed, 1, 1);
    CMutableTransaction maximum_initial = funded;
    SetTxPayload(maximum_initial, registration);
    assert(maximum_initial.vout.back().scriptPubKey.size() ==
           v2::ProviderKeyPayload::MAX_INITIAL_OR_RECOVERY_WIRE_SIZE + 4);
    auto admitted = apply(parent, registration, 9);
    assert(admitted && admitted->global.activated_height == 9 && admitted->owner.key_version == 2);
    assert(!v2::GetProviderOwnerDigest(H(0xff), parent, registration));
    auto distinct = parent;
    distinct.bound_collateral_owner_root = H(0x46);
    const auto set_voter = [&](const v2::PublicKey& key) {
        const auto vote = p2mr::MakeShrincsVotingOpening(genesis, key);
        assert(vote);
        distinct.voting_root = Bytes(vote->root);
    };
    const auto set_cold = [&](const v2::PublicKey& key) {
        const auto cold = p2mr::MakeShrincsBoundCollateralOpening(genesis, distinct.bound_collateral_owner_root, key);
        assert(cold);
        distinct.collateral_script = CScript{} << OP_2 << ToByteVector(cold->root);
    };
    const auto voter = owner_key(seed(0x47));
    const auto cold = owner_key(seed(0x48));
    set_voter(voter);
    set_cold(cold);
    assert(apply(distinct, registration, 9));
    for (const auto& disclosed : {registration.owner_opening, registration.transition.candidate.public_key}) {
        set_voter(disclosed);
        assert(!apply(distinct, registration, 9));
        set_voter(voter);
        set_cold(disclosed);
        assert(!apply(distinct, registration, 9));
        set_cold(cold);
    }
    auto altered = registration;
    altered.owner_proof[150] ^= 1;
    assert(!apply(parent, altered, 9));
    CMutableTransaction rebound = funded;
    rebound.vin[0].prevout.n = 1;
    SetTxPayload(rebound, registration);
    assert(!v2::CheckProviderKeyTransition(genesis, parent, CTransaction{rebound}, 9));
    assert(!v2::IsProviderKeyRelayEnvelope(CTransaction{rebound}, 1));
    parent.current_operator = admitted->global;
    parent.owner = admitted->owner;
    auto rotate = v3(parent, v2::Operation::ROTATE, updated_op_seed, &initial_op_seed, successor_owner_seed, next_owner_seed, 2, 1);
    auto updated = apply(parent, rotate, 10);
    assert(updated && updated->global.key_version == 2 && updated->owner.key_version == 3);
    CMutableTransaction boundary = funded;
    SetTxPayload(boundary, rotate);
    assert(boundary.vout.back().scriptPubKey.size() == v2::ProviderKeyPayload::MAX_WIRE_SIZE + 4);
    assert(v2::IsProviderKeyRelayEnvelope(CTransaction{boundary}, 1));
    auto wrong_type = boundary; wrong_type.nVersion = 2;
    assert(!v2::IsProviderKeyRelayEnvelope(CTransaction{wrong_type}, 1));
    auto no_inputs = boundary; no_inputs.vin.clear();
    assert(!v2::IsProviderKeyRelayEnvelope(CTransaction{no_inputs}, 1));
    auto null_prevout = boundary; null_prevout.vin.front().prevout.SetNull();
    assert(!v2::IsProviderKeyRelayEnvelope(CTransaction{null_prevout}, 1));
    auto value_burn = boundary; value_burn.vout.back().nValue = 1;
    assert(!v2::IsProviderKeyRelayEnvelope(CTransaction{value_burn}, 1));
    auto two_data = boundary; two_data.vout.emplace_back(0, CScript{} << OP_RETURN);
    assert(!v2::IsProviderKeyRelayEnvelope(CTransaction{two_data}, 1));
    std::vector<unsigned char> body;
    assert(GetSyscoinData(boundary.vout.back().scriptPubKey, body));
    auto nonminimal = boundary;
    CScript long_push;
    long_push.push_back(OP_RETURN);
    long_push.push_back(OP_PUSHDATA4);
    const uint32_t length{static_cast<uint32_t>(body.size())};
    for (int i = 0; i < 4; ++i) long_push.push_back(static_cast<uint8_t>(length >> (8 * i)));
    long_push.insert(long_push.end(), body.begin(), body.end());
    nonminimal.vout.back().scriptPubKey = long_push;
    assert(!v2::IsProviderKeyRelayEnvelope(CTransaction{nonminimal}, 1));
    auto previous_version = boundary;
    body[0] = 2;
    previous_version.vout.back().scriptPubKey = CScript{} << OP_RETURN << body;
    assert(!v2::IsProviderKeyRelayEnvelope(CTransaction{previous_version}, 1));
    body[0] = 3;
    auto excess = boundary;
    body.push_back(0);
    excess.vout.back().scriptPubKey = CScript{} << OP_RETURN << body;
    assert(!v2::IsProviderKeyRelayEnvelope(CTransaction{excess}, 1));
    body.pop_back();
    body.pop_back();
    auto truncated = boundary;
    truncated.vout.back().scriptPubKey = CScript{} << OP_RETURN << body;
    assert(!v2::IsProviderKeyRelayEnvelope(CTransaction{truncated}, 1));
    altered = rotate;
    altered.transition.current_authorization[150] ^= 1;
    assert(!apply(parent, altered, 10));
    auto changed_context = parent;
    changed_context.protx = H(0x77);
    assert(!apply(changed_context, rotate, 10));
    parent.current_operator = updated->global;
    parent.owner = updated->owner;
    parent.revoked_height = 11;
    auto recovery = v3(parent, v2::Operation::RECOVERY, recovered_op_seed, nullptr, next_owner_seed, owner_seed, 3, 2, /*compact_owner=*/true);
    const int recovery_height{11 + static_cast<int>(OWNER_RECOVERY_DELAY_BLOCKS)};
    assert(!apply(parent, recovery, recovery_height - 1));
    auto live = parent; live.revoked_height = 0;
    assert(!apply(live, recovery, recovery_height));
    auto wrong_cutoff = parent; wrong_cutoff.first_mutable_epoch = 1;
    assert(!apply(wrong_cutoff, recovery, recovery_height));
    auto recovered = apply(parent, recovery, recovery_height);
    assert(recovered && recovered->global.key_version == 3 && recovered->owner.key_version == 4);
    std::cout << "funded provider v3 native owner registration, rotation, recovery and strict reserved relay envelope passed\n";
}
