// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Everything a command needs that is known once, up front: the parsed options,
// the privilege level, the host facts and a monotonic clock for the elapsed
// time report.

#pragma once

#include <chrono>
#include <string>

#include "krypt/app/cli.hpp"
#include "krypt/common/status.hpp"
#include "krypt/console/terminal.hpp"
#include "krypt/console/renderer.hpp"
#include "krypt/system/environment.hpp"
#include "krypt/system/privileges.hpp"

namespace krypt::app {

// Process wide exit codes, kept small and stable for scripting.
enum class ExitCode {
  Success = 0,
  // The file was inspected and found to be in a suspicious state.
  Warning = 1,
  // Structural failure, parse error, verification failure.
  Failure = 2,
  // Usage error.
  Usage = 64,
  // Environment problem (no console, file too large, ...).
  Environment = 69,
};

struct RunContext {
  Options options;
  sys::TokenInfo token;
  sys::OsInfo os;
  std::string console_host;

  std::chrono::steady_clock::time_point started;

  [[nodiscard]] double elapsed_seconds() const {
    return std::chrono::duration<double>(std::chrono::steady_clock::now() -
                                         started)
        .count();
  }

  // Applies the option driven renderer/terminal overrides. Called exactly once
  // from `main` before any output is produced.
  void apply_display_options();
};

}  // namespace krypt::app