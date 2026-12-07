// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Colour vocabulary. Tones are semantic, never literal: the renderer decides
// which escape sequence a tone maps to, which keeps "green == good" true in
// every code path and makes a theme swap a one table edit.

#pragma once

#include <string_view>

namespace krypt::console {

// A palette slot. Semantic meaning only.
enum class Tone {
  Neutral,    // ordinary body text
  Muted,      // secondary / decorative text (rules, timestamps, dim values)
  Accent,     // primary brand colour, section titles, keys
  Positive,   // verification succeeded
  Warning,    // suspicious but not fatal
  Negative,   // failed
  Secondary,  // informational payload (paths, numbers)
  Strong,     // emphasis, table headers
};

// SGR parameter list for a tone, e.g. "\x1b[32m" for Positive.
// Returns an empty view when colours are disabled conceptually invalid - the
// caller must check `Terminal::colors_enabled()` first.
[[nodiscard]] constexpr std::string_view sgr(Tone tone) noexcept {
  switch (tone) {
    case Tone::Neutral: return "\x1b[0m";
    case Tone::Muted: return "\x1b[90m";
    case Tone::Accent: return "\x1b[96m";
    case Tone::Positive: return "\x1b[32m";
    case Tone::Warning: return "\x1b[33m";
    case Tone::Negative: return "\x1b[91m";
    case Tone::Secondary: return "\x1b[36m";
    case Tone::Strong: return "\x1b[1;97m";
  }
  return "\x1b[0m";
}

inline constexpr std::string_view kSgrReset = "\x1b[0m";
inline constexpr std::string_view kSgrBold = "\x1b[1m";
inline constexpr std::string_view kSgrDim = "\x1b[2m";
inline constexpr std::string_view kSgrUnderline = "\x1b[4m";

}  // namespace krypt::console