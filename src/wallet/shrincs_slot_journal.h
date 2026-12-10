// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_WALLET_SHRINCS_SLOT_JOURNAL_H
#define SYSCOIN_WALLET_SHRINCS_SLOT_JOURNAL_H

#include <hash.h>
#include <wallet/sqlite.h>

#include <sqlite3.h>

#include <cstring>
#include <memory>
#include <span>
#include <string>

namespace wallet {

// A separate, non-backed-up database. Only fresh local key generation inserts
// a master or successor slot. Restore/import/sign never recreate eligibility. The live journal itself
// must not be rolled back with a full data-directory snapshot.
enum class ShrincsSlotOp { Enroll, Consume, Retire };

inline bool UpdateShrincsSlot(const std::string& filename, std::span<const unsigned char> key,
                              std::span<const unsigned char> binding, ShrincsSlotOp op,
                              std::span<const unsigned char> master = {})
{
    if (key.size() != 32 || (op != ShrincsSlotOp::Retire && binding.size() != 32) ||
        (!master.empty() && (master.size() != 32 || op == ShrincsSlotOp::Retire))) return false;
    // A separate, domain-separated row records continued custody of the master after
    // its initial slot is consumed. Older journals prove custody only while the initial slot is unused.
    const auto owner{master.empty() ? key : master};
    auto writer{TaggedHash("Syscoin/Wallet/SHRINCS/CompactMaster/v1")};
    writer.write(AsBytes(Span{owner.data(), owner.size()}));
    const auto custody{writer.GetSHA256()};
    const SQLiteConnectionGuard sqlite;
    if (sqlite.Result() != SQLITE_OK) return false;
    sqlite3* handle{nullptr};
    const bool enroll{op == ShrincsSlotOp::Enroll};
    const int opened = sqlite3_open_v2(filename.c_str(), &handle,
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX | (enroll && master.empty() ? SQLITE_OPEN_CREATE : 0), nullptr);
    const std::unique_ptr<sqlite3, decltype(&sqlite3_close)> db(handle, sqlite3_close);
    if (opened != SQLITE_OK || sqlite3_busy_timeout(db.get(), 1000) != SQLITE_OK) return false;
    const auto exec = [&](const char* sql) { return sqlite3_exec(db.get(), sql, nullptr, nullptr, nullptr) == SQLITE_OK; };
    const auto statement = [&](const char* sql) {
        sqlite3_stmt* raw{nullptr};
        sqlite3_prepare_v2(db.get(), sql, -1, &raw, nullptr);
        return std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)>(raw, sqlite3_finalize);
    };
    if (!exec("PRAGMA synchronous=EXTRA") || !exec("PRAGMA fullfsync=ON")) return false;
    {
        auto mode = statement("PRAGMA journal_mode");
        if (!mode || sqlite3_step(mode.get()) != SQLITE_ROW) return false;
        const auto* name = sqlite3_column_text(mode.get(), 0);
        if (!name || std::strcmp(reinterpret_cast<const char*>(name), "delete") != 0) return false;
        auto sync = statement("PRAGMA synchronous");
        if (!sync || sqlite3_step(sync.get()) != SQLITE_ROW || sqlite3_column_int(sync.get(), 0) != 3) return false;
    }
    if (enroll && master.empty() && !exec("CREATE TABLE IF NOT EXISTS compact_owner("
                        "key_id BLOB PRIMARY KEY NOT NULL CHECK(length(key_id)=32),"
                        "binding BLOB NOT NULL CHECK(length(binding)=32),"
                        "used INTEGER NOT NULL CHECK(used IN (0,1))) WITHOUT ROWID")) return false;

    // Migrate a still-unused master from an older journal before its first signature
    // or a fresh bootstrap handoff. Previously spent and retired legacy rows are indistinguishable.
    const bool migrate{(master.empty() && op == ShrincsSlotOp::Consume) || (!master.empty() && enroll)};
    if (migrate) {
        if (!exec("BEGIN IMMEDIATE")) return false;
        auto stmt = statement("INSERT OR IGNORE INTO compact_owner SELECT ?3,?2,0 FROM compact_owner "
                              "WHERE key_id=?1 AND binding=?2 AND used=0");
        if (!stmt || sqlite3_bind_blob(stmt.get(), 1, owner.data(), static_cast<int>(owner.size()), SQLITE_STATIC) != SQLITE_OK ||
            sqlite3_bind_blob(stmt.get(), 2, binding.data(), static_cast<int>(binding.size()), SQLITE_STATIC) != SQLITE_OK ||
            sqlite3_bind_blob(stmt.get(), 3, custody.begin(), custody.size(), SQLITE_STATIC) != SQLITE_OK ||
            sqlite3_step(stmt.get()) != SQLITE_DONE) return false;
    }

    const char* sql;
    if (op == ShrincsSlotOp::Retire) {
        sql = "UPDATE compact_owner SET used=1 WHERE key_id IN (?1,?3) AND used=0";
    } else if (master.empty()) {
        sql = enroll ? "INSERT INTO compact_owner VALUES(?1,?2,0),(?3,?2,0)"
                     : "UPDATE compact_owner SET used=1 WHERE key_id=?1 AND binding=?2 AND used=0";
    } else {
        sql = enroll ? "INSERT INTO compact_owner SELECT ?1,?4,0 WHERE EXISTS "
                       "(SELECT 1 FROM compact_owner WHERE key_id=?3 AND binding=?2 AND used=0)"
                     : "UPDATE compact_owner SET used=1 WHERE key_id=?1 AND binding=?4 AND used=0 AND EXISTS "
                       "(SELECT 1 FROM compact_owner WHERE key_id=?3 AND binding=?2 AND used=0)";
    }
    auto stmt = statement(sql);
    if (!stmt || sqlite3_bind_blob(stmt.get(), 1, key.data(), static_cast<int>(key.size()), SQLITE_STATIC) != SQLITE_OK ||
        (op != ShrincsSlotOp::Retire && sqlite3_bind_blob(stmt.get(), 2, binding.data(), static_cast<int>(binding.size()), SQLITE_STATIC) != SQLITE_OK) ||
        (sqlite3_bind_parameter_count(stmt.get()) >= 3 && sqlite3_bind_blob(stmt.get(), 3, custody.begin(), custody.size(), SQLITE_STATIC) != SQLITE_OK) ||
        (!master.empty() && sqlite3_bind_blob(stmt.get(), 4, master.data(), static_cast<int>(master.size()), SQLITE_STATIC) != SQLITE_OK)) return false;
    // The reservation must commit before the caller computes a signature.
    // There is no undo for failed signing, cancellation, or a chain reorg.
    if (sqlite3_step(stmt.get()) != SQLITE_DONE) return false;
    const bool updated{op == ShrincsSlotOp::Retire || sqlite3_changes(db.get()) > 0};
    return updated && (!migrate || exec("COMMIT")) && sqlite3_get_autocommit(db.get());
}

} // namespace wallet

#endif // SYSCOIN_WALLET_SHRINCS_SLOT_JOURNAL_H
