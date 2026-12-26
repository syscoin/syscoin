// Copyright (c) 2026 The Syscoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_WALLET_SHRINCS_SLOT_JOURNAL_H
#define SYSCOIN_WALLET_SHRINCS_SLOT_JOURNAL_H

#include <wallet/sqlite.h>

#include <sqlite3.h>

#include <cstring>
#include <memory>
#include <span>
#include <string>

namespace wallet {

// A separate, non-backed-up database. Only fresh local key generation inserts
// a row. Restore/import/sign never recreate eligibility. The live journal itself
// must not be rolled back with a full data-directory snapshot.
enum class ShrincsSlotOp { Enroll, Consume, Retire };

inline bool UpdateShrincsSlot(const std::string& filename, std::span<const unsigned char> key,
                              std::span<const unsigned char> binding, ShrincsSlotOp op,
                              std::span<const unsigned char> master = {})
{
    if (master.empty()) master = key;
    if (key.size() != 32 || master.size() != 32 ||
        (op != ShrincsSlotOp::Retire && binding.size() != 32)) return false;
    const SQLiteConnectionGuard sqlite;
    if (sqlite.Result() != SQLITE_OK) return false;
    sqlite3* handle{nullptr};
    const bool enroll{op == ShrincsSlotOp::Enroll};
    const int opened = sqlite3_open_v2(filename.c_str(), &handle,
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX | (enroll ? SQLITE_OPEN_CREATE : 0), nullptr);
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
    if (enroll && !exec("CREATE TABLE IF NOT EXISTS compact_owner("
                        "key_id BLOB PRIMARY KEY NOT NULL CHECK(length(key_id)=32),"
                        "binding BLOB NOT NULL CHECK(length(binding)=32),"
                        "master BLOB NOT NULL CHECK(length(master)=32),"
                        "used INTEGER NOT NULL CHECK(used IN (0,1))) WITHOUT ROWID")) return false;

    // Exporting any address discloses the master, including all its existing children.
    const auto* sql = enroll ? "INSERT INTO compact_owner VALUES(?1,?2,?3,0)" :
        op == ShrincsSlotOp::Consume ? "UPDATE compact_owner SET used=1 WHERE key_id=?1 AND binding=?2 AND master=?3 AND used=0" :
        "UPDATE compact_owner SET used=1 WHERE master=?1 AND used=0";
    auto stmt = statement(sql);
    const auto bind = [&](int index, std::span<const unsigned char> value) {
        return sqlite3_bind_blob(stmt.get(), index, value.data(), static_cast<int>(value.size()), SQLITE_STATIC) == SQLITE_OK;
    };
    if (!stmt || !bind(1, key) || (op != ShrincsSlotOp::Retire && (!bind(2, binding) || !bind(3, master)))) return false;
    // The autocommit UPDATE must finish before the caller computes a signature.
    // There is no undo for failed signing, cancellation, or a chain reorg.
    if (sqlite3_step(stmt.get()) != SQLITE_DONE || !sqlite3_get_autocommit(db.get())) return false;
    return op == ShrincsSlotOp::Retire || sqlite3_changes(db.get()) == 1;
}

} // namespace wallet

#endif // SYSCOIN_WALLET_SHRINCS_SLOT_JOURNAL_H
