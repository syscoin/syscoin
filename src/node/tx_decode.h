// Copyright (c) 2026 The Syscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_NODE_TX_DECODE_H
#define SYSCOIN_NODE_TX_DECODE_H

#include <consensus/consensus.h>
#include <primitives/transaction.h>
#include <serialize.h>
#include <streams.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <ios>
#include <type_traits>
#include <utility>
#include <vector>

namespace node {
// SYSCOIN: Share one allowance across all transaction reads in a peer message.
// Even an empty witness element needs a vector object but only one wire byte.
// Derive the object allowance from the densest valid representation on this
// platform, including the minimum 41/9-byte input/output and 10-byte tx shell.
struct TxReadLimits {
    static constexpr size_t MAX_EXPANSION = std::max({
        sizeof(std::vector<unsigned char>),
        (sizeof(CTxIn) + 40) / 41,
        (sizeof(CTxOut) + 8) / 9,
        (sizeof(CTransaction) + sizeof(CTransactionRef) + 9) / 10,
    });
    size_t committed{MAX_BLOCK_WEIGHT};
    size_t weight{MAX_BLOCK_WEIGHT};
    size_t allocation{MAX_BLOCK_WEIGHT * MAX_EXPANSION};
    size_t poda{MAX_NEVM_DATA_BLOCK};
    size_t poda_per_tx{MAX_NEVM_DATA_BLOB};
};

class TxMessageReader
{
    CDataStream& m_stream;
    TxReadLimits m_left;
    bool m_in_tx{false};
    size_t m_weight_scale{WITNESS_SCALE_FACTOR};
    size_t m_tx_poda{0};

    static void Require(bool ok)
    {
        if (!ok) throw std::ios_base::failure("transaction decode budget exceeded");
    }

public:
    explicit TxMessageReader(CDataStream& stream, TxReadLimits limits = {})
        : m_stream{stream}, m_left{limits} {}

    int GetVersion() const { return m_stream.GetVersion(); }
    int GetType() const { return m_stream.GetType(); }
    int GetTxVersion() const { return m_stream.GetTxVersion(); }
    void SetTxVersion(int version) { m_stream.SetTxVersion(version); }
    void seek(size_t n) { m_stream.seek(n); }

    template<typename T>
    TxMessageReader& operator>>(T&& obj)
    {
        ::Unserialize(*this, obj);
        return *this;
    }

    void read(Span<std::byte> bytes)
    {
        if (m_in_tx) {
            Require(bytes.size() <= m_left.committed);
            Require(bytes.size() <= m_left.weight / m_weight_scale);
            m_left.committed -= bytes.size();
            m_left.weight -= bytes.size() * m_weight_scale;
        }
        m_stream.read(bytes);
    }

    void ReadTransaction(CMutableTransaction& tx)
    {
        Require(m_left.allocation >= sizeof(CTransaction));
        m_left.allocation -= sizeof(CTransaction);
        m_in_tx = true;
        m_weight_scale = WITNESS_SCALE_FACTOR;
        m_tx_poda = m_left.poda_per_tx;
        UnserializeTransaction(tx, *this);
        m_in_tx = false;
    }

    // The marker and flag disappear from the stripped encoding. They have
    // already been read at base weight when their presence is established.
    void WitnessEncoding() { m_left.weight += 2 * (WITNESS_SCALE_FACTOR - 1); }
    void WitnessRead(bool witness) { m_weight_scale = witness ? 1 : WITNESS_SCALE_FACTOR; }

    // Check a lower bound on the remaining wire representation before
    // reserve/resize. Actual bytes (including all length prefixes) are
    // charged once by read(). Division keeps the checks safe on 32-bit hosts.
    template<typename T>
    void CheckVector(size_t count)
    {
        if (!m_in_tx && !std::is_same_v<T, CTransactionRef>) return;
        constexpr size_t min_bytes = std::is_same_v<T, CTxIn> ? 41 :
            std::is_same_v<T, CTxOut> ? 9 : std::is_same_v<T, CTransactionRef> ? 10 : 1;
        Require(count <= std::min(m_stream.size(), m_left.committed) / min_bytes);
        Require(count <= m_left.weight / m_weight_scale / min_bytes);
        Require(count <= m_left.allocation / sizeof(T));
        m_left.allocation -= count * sizeof(T);
    }

    // PoDA length prefixes (including empty placeholders) and data are
    // absent from the committed encoding. The NEVM block tail is separate.
    void ReadPoDA(std::vector<uint8_t>& data)
    {
        const auto count = ReadCompactSize(m_stream);
        Require(count <= m_tx_poda && count <= m_left.poda && count <= m_stream.size());
        // Match the existing per-output size rounding and PoDA discount.
        const size_t weight = size_t(count * NEVM_DATA_SCALE_FACTOR) * WITNESS_SCALE_FACTOR;
        Require(weight <= m_left.weight);
        m_left.weight -= weight;
        m_tx_poda -= count;
        m_left.poda -= count;
        data.resize(count);
        m_stream.read(MakeWritableByteSpan(data));
    }
};
} // namespace node

#endif // SYSCOIN_NODE_TX_DECODE_H
