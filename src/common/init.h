// Copyright (c) 2023 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef SYSCOIN_COMMON_INIT_H
#define SYSCOIN_COMMON_INIT_H

#include <util/fs.h>
#include <util/translation.h>

#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

class ArgsManager;

namespace common {
enum class ConfigStatus {
    FAILED,       //!< Failed generically.
    FAILED_WRITE, //!< Failed to write settings.json
    ABORTED,      //!< Aborted by user
};

struct ConfigError {
    ConfigStatus status;
    bilingual_str message{};
    std::vector<std::string> details{};
};

//! Callback function to let the user decide whether to abort loading if
//! settings.json file exists and can't be parsed, or to ignore the error and
//! overwrite the file.
using SettingsAbortFn = std::function<bool(const bilingual_str& message, const std::vector<std::string>& details)>;

//! The settings used for daemon initialization before acquiring the retained lock.
struct SettingsSnapshot {
    std::optional<fs::path> path;
    bool existed{false};
    std::map<std::string, std::string> values;
};

//! Read without publishing. Only use a snapshot after a successful read.
std::optional<ConfigError> ReadDeferredSettings(ArgsManager& args, SettingsSnapshot& snapshot);
//! The caller must hold the retained datadir lock. Refuse stale snapshots.
std::optional<ConfigError> WriteDeferredSettings(ArgsManager& args, const SettingsSnapshot& snapshot);

/* Read config files, and create datadir and settings.json if they don't exist.
 * If deferred_settings is supplied, defer publication until the retained lock.
 */
std::optional<ConfigError> InitConfig(ArgsManager& args, SettingsAbortFn settings_abort_fn = nullptr, SettingsSnapshot* deferred_settings = nullptr);
} // namespace common

#endif // SYSCOIN_COMMON_INIT_H
