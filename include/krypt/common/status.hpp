// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Semantic status codes shared by every subsystem. The console renderer maps
// these onto the `[+]` / `[-]` / `[!]` / `[*]` prefixed glyphs so that error
// handling and presentation never drift apart.

#pragma once

#include <string_view>

namespace krypt {

enum class Status {
  // Successful, neutral-good outcome.
  Ok = 0,
  // Informational / progress message, no judging implied.
  Info = 1,
  // Degraded but recoverable; the tool kept going.
  Warning = 2,
  // Fatal for the current operation; the command aborted.
  Error = 3,
};

// Single bracket glyph + its print form. Kept here so that the CLI, the
// library and the test harness agree on the vocabulary.
inline constexpr const char* kPrefixOk = "[+]";
inline constexpr const char* kPrefixInfo = "[*]";
inline constexpr const char* kPrefixWarning = "[!]";
inline constexpr const char* kPrefixError = "[-]";

// Stable, machine readable name of a status (used in JSON/`--quiet` modes and
// in unit tests).
[[nodiscard]] constexpr std::string_view status_name(Status status) noexcept {
  switch (status) {
    case Status::Ok: return "ok";
    case Status::Info: return "info";
    case Status::Warning: return "warning";
    case Status::Error: return "error";
  }
  return "unknown";
}

// The glyph a status should be rendered with.
[[nodiscard]] constexpr const char* status_prefix(Status status) noexcept {
  switch (status) {
    case Status::Ok: return kPrefixOk;
    case Status::Info: return kPrefixInfo;
    case Status::Warning: return kPrefixWarning;
    case Status::Error: return kPrefixError;
  }
  return "[?]";
}

}  // namespace krypt