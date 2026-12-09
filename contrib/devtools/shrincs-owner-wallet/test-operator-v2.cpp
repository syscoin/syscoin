// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see COPYING.
// Build and run with test-operator-v2.sh; checks use public deterministic credentials.
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <crypto/sha256.h>
#include <llmq/pq_operator_shrincs.h>
#include <array>
#include <cassert>
#include <iostream>
using namespace llmq::pq;
namespace v2=operator_v2;
using Seed=std::array<unsigned char,48>;
using Digest=std::array<unsigned char,32>;
extern "C" size_t syscoin_shrincs_operator_sign(const Seed*,const Digest*,const Digest*,unsigned char,v2::PublicKey*,v2::Signature*);
uint256 H(unsigned char d) { std::array<unsigned char,32> a{};a.fill(d);return uint256{Span{a}}; }
Digest Input(const uint256& digest) { Digest h{};std::copy(digest.begin(),digest.end(),h.begin());return h; }
template<class T> std::vector<unsigned char> Encode(const T& value) {
    CDataStream wire{SER_NETWORK, PROTOCOL_VERSION}; wire << value;
    const auto* p = reinterpret_cast<const unsigned char*>(wire.data()); return {p,p + wire.size()};
}
int main() {
    std::cout<<SHA256AutoDetect()<<"\n";
    const auto genesis=H(0x44), protx=H(0x21);
    const auto g=Input(genesis);
    Seed a{},b{},c{};
    a.fill(0x56);b.fill(0x57);c.fill(0x58);
    auto key = [&](const Seed& seed) {
        v2::PublicKey k{};assert(syscoin_shrincs_operator_sign(&seed,&g,nullptr,0,&k,nullptr)==1);return k;
    };
    auto sign = [&](const Seed& seed, const v2::PublicKey& expected, const uint256& digest, v2::Signature& sig) {
        v2::PublicKey k{};const auto d=Input(digest);
        assert(syscoin_shrincs_operator_sign(&seed,&g,&d,1,&k,&sig)==5777 && k==expected);
    };
    auto record = [&](const uint256 &id, const Seed& seed, unsigned key_no, unsigned gen, unsigned char root) {
       v2::OperatorRecord r; r.key_version=key_no;r.public_key=key(seed);
       r.child.generation=gen;r.child.root=H(root);
       r.child.tree_id=*GetChildKeyTreeId(genesis,id,gen,0);
       return r;
    };
    v2::KeyTransition t,roundtrip;
    t.protx=protx;t.inputs_hash=H(0x11);t.candidate=record(protx,a,1,1,2);
    auto auth=v2::GetTransitionDigests(genesis,std::nullopt,t);
    assert(auth && !auth->current);
    sign(a,t.candidate.public_key,auth->candidate,t.candidate_pop);
    assert(v2::VerifyTransition(genesis,std::nullopt,t));
    auto wire=Encode(t);
    assert(wire.size()==5983 && v2::DecodeKeyTransition(wire,roundtrip) && roundtrip==t);
    wire.push_back(0);
    assert(!v2::DecodeKeyTransition(wire,roundtrip) && roundtrip==t);
    auto active=t.candidate;active.activated_height=11;
    v2::OperatorRecord record_out;
    wire=Encode(active);assert(v2::DecodeStoredOperatorRecord(wire,record_out)&&record_out==active);
    wire[0]=1;assert(!v2::DecodeStoredOperatorRecord(wire,record_out)&&record_out==active);
    assert(!v2::DecodeStoredOperatorRecord(Encode(t.candidate), record_out) && record_out==active);
    t.operation=v2::Operation::ROTATE;t.candidate=record(protx,b,2,1,2);
    auth=v2::GetTransitionDigests(genesis,active,t);assert(auth&&auth->current);
    sign(b,t.candidate.public_key,auth->candidate,t.candidate_pop);
    sign(a,active.public_key,*auth->current,t.current_authorization);
    assert(v2::VerifyTransition(genesis,active,t));
    wire=Encode(t);assert(wire.size()==11760&&v2::DecodeKeyTransition(wire,roundtrip)&&roundtrip==t);
    auto wrong=t;wrong.candidate_pop=t.current_authorization;assert(!v2::VerifyTransition(genesis,active,wrong));
    wrong=t;wrong.current_authorization={};assert(!v2::VerifyTransition(genesis,active,wrong));
    wrong=t;wrong.inputs_hash=H(14);assert(!v2::VerifyTransition(genesis,active,wrong));
    auto current=t.candidate;current.activated_height=12;
    t.operation=v2::Operation::RECOVERY;t.candidate=record(protx,c,3,2,5);t.current_authorization={};
    auth=v2::GetTransitionDigests(genesis,current,t);assert(auth&&!auth->current);
    sign(c,t.candidate.public_key,auth->candidate,t.candidate_pop);
    assert(v2::VerifyTransition(genesis,current,t)&&!v2::VerifyTransition(genesis,active,t));
    const auto responder_id=H(0x22);auto responder=record(responder_id,b,1,1,3);
    responder.activated_height=10;
    MNAUTHTranscript tr;
    tr.network_magic={1,2,3,4};tr.initiator_pro_tx_hash=protx;tr.responder_pro_tx_hash=responder_id;
    tr.initiator_global_key_version=active.key_version;tr.responder_global_key_version=responder.key_version;
    tr.initiator_cookie=H(3);tr.responder_cookie=H(4);tr.initiator_challenge=H(5);tr.responder_challenge=H(6);
    tr.initiator_version_nonce=7;tr.responder_version_nonce=8;
    tr.initiator_protocol_version=70018;tr.responder_protocol_version=70018;
    tr.initiator_service_flags=1;tr.responder_service_flags=1;
    tr.initiator_endpoint.address_size=4;tr.initiator_endpoint.address[0]=127;tr.initiator_endpoint.port=100;
    tr.responder_endpoint=tr.initiator_endpoint;tr.responder_endpoint.port=200;
    v2::MNAUTHMessage message,mroundtrip;
    message.protx=protx;message.key_version=active.key_version;
    auto mn=v2::GetMNAUTHAuthorizationHash(genesis,active,responder,tr,1);assert(mn);
    sign(a,active.public_key,*mn,message.signature);
    assert(v2::VerifyMNAUTH(genesis,active,responder,tr,1,message));
    wire=Encode(message);assert(wire.size()==5816&&v2::DecodeMNAUTHMessage(wire,mroundtrip)&&mroundtrip==message);
    wire[0]=1;assert(!v2::DecodeMNAUTHMessage(wire,mroundtrip));
    wire=Encode(message);wire[39]=0;assert(!v2::DecodeMNAUTHMessage(wire,mroundtrip));
    tr.responder_cookie=H(97);
    assert(!v2::VerifyMNAUTH(genesis,active,responder,tr,1,message));
    ProviderServiceAuthorization service;
    service.pro_tx_hash=protx;service.payload_version=4;service.global_key_version=active.key_version;
    service.service=tr.initiator_endpoint;service.transaction_inputs_hash=H(33);
    auto service_digest=v2::GetProviderServiceAuthorizationHash(genesis,active,service);assert(service_digest);
    v2::Signature service_proof{};
    sign(a,active.public_key,*service_digest,service_proof);
    assert(v2::VerifyProviderServiceAuthorization(genesis,active,service,service_proof));
    assert(!v2::VerifyProviderServiceAuthorization(genesis,current,service,service_proof));
    ProviderRevokeAuthorization revoke;
    revoke.pro_tx_hash=protx;revoke.payload_version=4;revoke.global_key_version=active.key_version;
    revoke.transaction_inputs_hash=service.transaction_inputs_hash;
    const auto revoke_digest=v2::GetProviderRevokeAuthorizationHash(genesis,active,revoke);assert(revoke_digest);
    v2::Signature revoke_proof{};
    sign(a,active.public_key,*revoke_digest,revoke_proof);
    assert(v2::VerifyProviderRevokeAuthorization(genesis,active,revoke,revoke_proof));
    assert(!v2::VerifyProviderRevokeAuthorization(genesis,active,revoke,service_proof));
    std::cout<<"OperatorRecord, KeyTransition INITIAL/ROTATE/RECOVERY, MNAUTHMessage portable wire checks passed\n";
}
