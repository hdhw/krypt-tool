// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Access token introspection: elevation, Administrators membership and the
// process integrity level. Report only - KRYPT never privileges itself up.

#pragma once

#include <string>

namespace krypt::sys {

enum class IntegrityLevel {
  Untrusted,
  Low,
  Medium,
  MediumPlus,
  High,
  System,
  ProtectedProcess,
  Unknown,
};

[[nodiscard]] const char* to_string(IntegrityLevel level) noexcept;

struct TokenInfo {
  // True when the process token carries the elevated (full) flavour, i.e.
  // `TokenElevation == TRUE`. Not the same as "is in the Administrators
  // group", which is why both are reported.
  bool elevated = false;

  // True when the token's groups contain the Administrators SID.
  bool administrator = false;

  // True when UAC is present and the process is running split/filtered.
  bool uac_filtered = false;

  IntegrityLevel integrity = IntegrityLevel::Unknown;

  // "DOMAIN\user"
  std::string user;
  // "S-1-5-32-544" style string of the user SID.
  std::string user_sid;
};

// Reads the current process token. Never fails: on error the fields are left
// at their pessimistic defaults so the caller can still render a report.
[[nodiscard]] TokenInfo query_process_token();

// One-line human summary, e.g.
// "administrator (elevated, high integrity)".
[[nodiscard]] std::string describe(const TokenInfo& token);

}  // namespace krypt::sys