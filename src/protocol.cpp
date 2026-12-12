// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <protocol.h>

#include <common/system.h>

#include <atomic>
#include <string> // SYSCOIN: governance page view domain separation.

static std::atomic<bool> g_initial_block_download_completed(false);

namespace NetMsgType {
const char* VERSION = "version";
const char* VERACK = "verack";
const char* ADDR = "addr";
const char* ADDRV2 = "addrv2";
const char* SENDADDRV2 = "sendaddrv2";
const char* INV = "inv";
const char* GETDATA = "getdata";
const char* MERKLEBLOCK = "merkleblock";
const char* GETBLOCKS = "getblocks";
const char* GETHEADERS = "getheaders";
const char* TX = "tx";
const char* HEADERS = "headers";
const char* BLOCK = "block";
const char* BLOCKNOPODA = "blocknopoda";
const char* GETADDR = "getaddr";
const char* MEMPOOL = "mempool";
const char* PING = "ping";
const char* PONG = "pong";
const char* NOTFOUND = "notfound";
const char* FILTERLOAD = "filterload";
const char* FILTERADD = "filteradd";
const char* FILTERCLEAR = "filterclear";
const char* SENDHEADERS = "sendheaders";
const char* FEEFILTER = "feefilter";
const char* SENDCMPCT = "sendcmpct";
const char* CMPCTBLOCK = "cmpctblock";
const char* GETBLOCKTXN = "getblocktxn";
const char* BLOCKTXN = "blocktxn";
const char* GETCFILTERS = "getcfilters";
const char* CFILTER = "cfilter";
const char* GETCFHEADERS = "getcfheaders";
const char* CFHEADERS = "cfheaders";
const char* GETCFCHECKPT = "getcfcheckpt";
const char* CFCHECKPT = "cfcheckpt";
const char* WTXIDRELAY = "wtxidrelay";
const char* SENDTXRCNCL = "sendtxrcncl";
// SYSCOIN BEGIN: Fork-specific P2P commands.
const char *SPORK="spork";
const char *GETSPORKS="getsporks";
const char *MNGOVERNANCEOBJECT="govobj";
const char *MNGOVERNANCEOBJECTVOTE="govobjvote";
const char *GETGOVPAGE="getgovpage";
const char *GOVPAGE="govpage";
const char *CLSIG="clsig";
const char *GETCLSIG="getclsig";
const char *CLCACHE="clcache";
const char *GETCLDESC="getcldesc";
const char *CLDESC="cldesc";
const char *CMPCLSIG="cmpclsig";
const char *PARTCLSIG="partclsig";
const char *CLANN="clann";
const char *GETCLDATA="getcldata";
const char *CLNOTFOUND="clnotfound";
const char *PQCLSHARE="pqclshare";
const char *PQCLBATCH="pqclbatch";
const char *PQCLACK="pqclack";
const char *PQPOSEHAVE="pqposehave";
const char *PQPOSERESP="pqposeresp";
const char *PQPOSESHARE="pqposeshare";
const char *PQPOSECERT="pqposecert";
const char *GETPQPOSE="getpqpose";
const char *MNAUTH="mnauth";
// SYSCOIN END: Fork-specific P2P commands.
} // namespace NetMsgType

/** All known message types. Keep this in the same order as the list of
 * messages above and in protocol.h.
 */
const static std::vector<std::string> g_all_net_message_types{
    NetMsgType::VERSION,
    NetMsgType::VERACK,
    NetMsgType::ADDR,
    NetMsgType::ADDRV2,
    NetMsgType::SENDADDRV2,
    NetMsgType::INV,
    NetMsgType::GETDATA,
    NetMsgType::MERKLEBLOCK,
    NetMsgType::GETBLOCKS,
    NetMsgType::GETHEADERS,
    NetMsgType::TX,
    NetMsgType::HEADERS,
    NetMsgType::BLOCK,
    NetMsgType::BLOCKNOPODA,
    NetMsgType::GETADDR,
    NetMsgType::MEMPOOL,
    NetMsgType::PING,
    NetMsgType::PONG,
    NetMsgType::NOTFOUND,
    NetMsgType::FILTERLOAD,
    NetMsgType::FILTERADD,
    NetMsgType::FILTERCLEAR,
    NetMsgType::SENDHEADERS,
    NetMsgType::FEEFILTER,
    NetMsgType::SENDCMPCT,
    NetMsgType::CMPCTBLOCK,
    NetMsgType::GETBLOCKTXN,
    NetMsgType::BLOCKTXN,
    // SYSCOIN BEGIN: Fork-specific P2P commands.
    // NOTE: include non-implmented here, we must keep this list in sync with enum in protocol.h
    NetMsgType::SPORK,
    NetMsgType::GETSPORKS,
    NetMsgType::MNGOVERNANCEOBJECT,
    NetMsgType::MNGOVERNANCEOBJECTVOTE,
    NetMsgType::GETGOVPAGE,
    NetMsgType::GOVPAGE,
    NetMsgType::CLSIG,
    NetMsgType::GETCLSIG,
    NetMsgType::CLCACHE,
    NetMsgType::GETCLDESC,
    NetMsgType::CLDESC,
    NetMsgType::CMPCLSIG,
    NetMsgType::PARTCLSIG,
    NetMsgType::CLANN,
    NetMsgType::GETCLDATA,
    NetMsgType::CLNOTFOUND,
    NetMsgType::PQCLSHARE,
    NetMsgType::PQCLBATCH,
    NetMsgType::PQCLACK,
    NetMsgType::PQPOSEHAVE,
    NetMsgType::PQPOSERESP,
    NetMsgType::PQPOSESHARE,
    NetMsgType::PQPOSECERT,
    NetMsgType::GETPQPOSE,
    NetMsgType::MNAUTH,  
    // SYSCOIN END: Fork-specific P2P commands.
    NetMsgType::GETCFILTERS,
    NetMsgType::CFILTER,
    NetMsgType::GETCFHEADERS,
    NetMsgType::CFHEADERS,
    NetMsgType::GETCFCHECKPT,
    NetMsgType::CFCHECKPT,
    NetMsgType::WTXIDRELAY,
    NetMsgType::SENDTXRCNCL,
};

// SYSCOIN: begin governance page view commitment.
namespace {
constexpr const char* GOVERNANCE_PAGE_VIEW_DOMAIN{
    "syscoin-governance-page-view-v1"};
} // namespace

CGovernancePageViewHasher::CGovernancePageViewHasher(
    const uint256& scope_hash, uint32_t total_count)
    : m_scope_hash{scope_hash}, m_total_count{total_count}
{
    m_writer << std::string{GOVERNANCE_PAGE_VIEW_DOMAIN} << m_scope_hash;
    WriteCompactSize(m_writer, m_total_count);
}

bool CGovernancePageViewHasher::Append(const CInv& inv)
{
    const uint32_t expected_type{m_scope_hash.IsNull()
        ? MSG_GOVERNANCE_OBJECT
        : MSG_GOVERNANCE_OBJECT_VOTE};
    if (m_finalized || m_seen_count >= m_total_count ||
        inv.type != expected_type || inv.hash.IsNull() ||
        !(m_last_hash < inv.hash)) {
        return false;
    }
    m_writer << inv;
    m_last_hash = inv.hash;
    ++m_seen_count;
    return true;
}

std::optional<uint256> CGovernancePageViewHasher::Finalize()
{
    if (m_finalized || m_seen_count != m_total_count) return std::nullopt;
    m_finalized = true;
    return m_writer.GetHash();
}

std::optional<uint256> ComputeGovernancePageViewHash(
    const uint256& scope_hash, const std::vector<CInv>& inventory)
{
    if (inventory.size() > std::numeric_limits<uint32_t>::max()) {
        return std::nullopt;
    }
    CGovernancePageViewHasher hasher{
        scope_hash, static_cast<uint32_t>(inventory.size())};
    for (const CInv& inv : inventory) {
        if (!hasher.Append(inv)) return std::nullopt;
    }
    return hasher.Finalize();
}
// SYSCOIN: end governance page view commitment.

CMessageHeader::CMessageHeader(const MessageStartChars& pchMessageStartIn, const char* pszCommand, unsigned int nMessageSizeIn)
{
    pchMessageStart = pchMessageStartIn;

    // Copy the command name
    size_t i = 0;
    for (; i < COMMAND_SIZE && pszCommand[i] != 0; ++i) pchCommand[i] = pszCommand[i];
    assert(pszCommand[i] == 0); // Assert that the command name passed in is not longer than COMMAND_SIZE

    nMessageSize = nMessageSizeIn;
}

std::string CMessageHeader::GetCommand() const
{
    return std::string(pchCommand, pchCommand + strnlen(pchCommand, COMMAND_SIZE));
}

bool CMessageHeader::IsCommandValid() const
{
    // Check the command string for errors
    for (const char* p1 = pchCommand; p1 < pchCommand + COMMAND_SIZE; ++p1) {
        if (*p1 == 0) {
            // Must be all zeros after the first zero
            for (; p1 < pchCommand + COMMAND_SIZE; ++p1) {
                if (*p1 != 0) {
                    return false;
                }
            }
        } else if (*p1 < ' ' || *p1 > 0x7E) {
            return false;
        }
    }

    return true;
}


ServiceFlags GetDesirableServiceFlags(ServiceFlags services) {
    if ((services & NODE_NETWORK_LIMITED) && g_initial_block_download_completed) {
        return ServiceFlags(NODE_NETWORK_LIMITED | NODE_WITNESS);
    }
    return ServiceFlags(NODE_NETWORK | NODE_WITNESS);
}

void SetServiceFlagsIBDCache(bool state) {
    g_initial_block_download_completed = state;
}

CInv::CInv()
{
    type = 0;
    hash.SetNull();
}

CInv::CInv(uint32_t typeIn, const uint256& hashIn) : type(typeIn), hash(hashIn) {}

bool operator<(const CInv& a, const CInv& b)
{
    // SYSCOIN std::map process inv instead of hash, use hash since its unique, type + hash does not work it seems
    return (a.hash < b.hash);
}

std::string CInv::GetCommand() const
{
    std::string cmd;
    if (type & MSG_WITNESS_FLAG)
        cmd.append("witness-");
    if (type == MSG_WITNESS_BLOCK_NO_PODA) return cmd.append(NetMsgType::BLOCKNOPODA);
    int masked = type & MSG_TYPE_MASK;
    switch (masked)
    {
    case MSG_TX:             return cmd.append(NetMsgType::TX);
    // WTX is not a message type, just an inv type
    case MSG_WTX:            return cmd.append("wtx");
    case MSG_BLOCK:          return cmd.append(NetMsgType::BLOCK);
    case MSG_FILTERED_BLOCK: return cmd.append(NetMsgType::MERKLEBLOCK);
    case MSG_CMPCT_BLOCK:    return cmd.append(NetMsgType::CMPCTBLOCK);
    // SYSCOIN
    case MSG_SPORK:                         return cmd.append(NetMsgType::SPORK);
    case MSG_GOVERNANCE_OBJECT:             return cmd.append(NetMsgType::MNGOVERNANCEOBJECT);
    case MSG_GOVERNANCE_OBJECT_VOTE:        return cmd.append(NetMsgType::MNGOVERNANCEOBJECTVOTE);
    case MSG_CLSIG:                         return cmd.append(NetMsgType::CLSIG);
    case MSG_PQPOSECERT:                    return cmd.append(NetMsgType::PQPOSECERT);


    default:
        throw std::out_of_range(strprintf("CInv::GetCommand(): type=%d unknown type", type));
    }
}

std::string CInv::ToString() const
{
    try {
        return strprintf("%s %s", GetCommand(), hash.ToString());
    } catch(const std::out_of_range &) {
        return strprintf("0x%08x %s", type, hash.ToString());
    }
}

const std::vector<std::string> &getAllNetMessageTypes()
{
    return g_all_net_message_types;
}

/**
 * Convert a service flag (NODE_*) to a human readable string.
 * It supports unknown service flags which will be returned as "UNKNOWN[...]".
 * @param[in] bit the service flag is calculated as (1 << bit)
 */
static std::string serviceFlagToStr(size_t bit)
{
    const uint64_t service_flag = 1ULL << bit;
    switch ((ServiceFlags)service_flag) {
    case NODE_NONE: abort();  // impossible
    case NODE_NETWORK:         return "NETWORK";
    case NODE_BLOOM:           return "BLOOM";
    case NODE_WITNESS:         return "WITNESS";
    case NODE_COMPACT_FILTERS: return "COMPACT_FILTERS";
    case NODE_NETWORK_LIMITED: return "NETWORK_LIMITED";
    case NODE_P2P_V2:          return "P2P_V2";
    // Not using default, so we get warned when a case is missing
    }

    return strprintf("UNKNOWN[2^%u]", bit);
}

std::vector<std::string> serviceFlagsToStr(uint64_t flags)
{
    std::vector<std::string> str_flags;

    for (size_t i = 0; i < sizeof(flags) * 8; ++i) {
        if (flags & (1ULL << i)) {
            str_flags.emplace_back(serviceFlagToStr(i));
        }
    }

    return str_flags;
}

GenTxid ToGenTxid(const CInv& inv)
{
    assert(inv.IsGenTxMsg());
    // SYSCOIN
    return inv.IsMsgWtx() ? GenTxid::Wtxid(inv.hash, inv.type) : GenTxid::Txid(inv.hash, inv.type);
}
