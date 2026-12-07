// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Project version metadata. The single source of truth for every version
// string that appears in the console banner, the `--version` output and the
// generated documentation macros.

#pragma once

#include <string_view>

namespace krypt {

// Semantic version. Keep the literals in sync with `project(... VERSION ...)`.
inline constexpr int kVersionMajor = 1;
inline constexpr int kVersionMinor = 0;
inline constexpr int kVersionPatch = 0;

// Human readable triple, e.g. "1.0.0".
inline constexpr std::string_view kVersionNumber = "1.0.0";

// Version plus the product codename, e.g. "1.0.0".
inline constexpr std::string_view kVersionName = "KRYPT";

// Full tag line used by the banner and the `version` command.
inline constexpr std::string_view kVersionString = "KRYPT v1.0.0";

inline constexpr std::string_view kProductTagline =
    "Windows Kernel Driver Toolkit";

// Build stamp. Filled in by the build system via the KRYPT_BUILD_STAMP
// compile definition when available, otherwise a static placeholder.
#ifndef KRYPT_BUILD_STAMP
#define KRYPT_BUILD_STAMP "unknown"
#endif

inline constexpr std::string_view kBuildStamp = KRYPT_BUILD_STAMP;

// Supported OS targets. Reported by `krypt sysinfo / version`.
inline constexpr std::string_view kSupportedOs = "Windows 10 / Windows 11";

}  // namespace krypt