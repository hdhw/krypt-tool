// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Host environment facts: OS build, edition, console width source. Used by the
// `sysinfo` diagnostics and the compatibility banner.

#pragma once

#include <string>

namespace krypt::sys {

struct OsInfo {
  std::string marketing_name;  // "Windows 11 Pro 23H2"
  std::string edition;         // "Pro"
  std::string version;         // "10.0.22631"
  std::string current_build;   // "22631"
  std::string display_version; // "23H2"
  std::string ubr;             // "3733"
  bool server = false;
  bool is_windows_11_or_newer = false;
};

// Negotiates the information above. Never fails.
[[nodiscard]] OsInfo query_os();

// Best effort host description, e.g. "Windows Terminal" or "Windows Console
// Host", used for issue reports and `--diagnostics`.
[[nodiscard]] std::string console_host();

// Name of the current process image, e.g. "krypt.exe".
[[nodiscard]] std::string current_image_name();

// True when the C runtime is a mangled/unrecognised build (guards future
// format string assumptions).
[[nodiscard]] std::string cpp_dialect();

}  // namespace krypt::sys