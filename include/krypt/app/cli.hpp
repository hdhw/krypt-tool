// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Command line contract. Parsing is deliberately strict: unknown switches are
// reported (with the nearest suggestion) instead of being silently ignored,
// and a bare `.sys` path is accepted so that drag-and-drop works.

#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace krypt::app {

enum class Command {
  None,
  Inspect,   // full inspection (default)
  Verify,     // integrity + Authenticode verification
  Info,       // quick metadata summary
  Sysinfo,   // host / environment diagnostics
  Help,
  Version,
};

// What a user typed, normalised.
struct Options {
  Command command = Command::None;
  bool command_set = false;

  std::vector<std::string> positional;
  std::string input_path;
  std::string requested_path_as_typed;

  bool no_color = false;
  bool ascii_glyphs = false;
  bool with_timestamps = false;
  bool no_banner = false;
  bool quiet = false;
  bool verbose = false;

  // Set when a syntax problem was found; the exit code reflects it.
  bool parse_error = false;
  std::string parse_error_message;
  std::string parse_error_hint;

  [[nodiscard]] bool has_input() const noexcept { return !input_path.empty(); }
};

// Parses `argv` (without the program name). Swap `argv` for a tokenised
// command line so drag-and-drop and shell arguments use one code path.
[[nodiscard]] Options parse(int argc, char** argv);

// Same, over a pre-tokenised argument list.
[[nodiscard]] Options parse(const std::vector<std::string>& args);

// Case insensitive command name lookup; returns `Command::None` when unknown.
[[nodiscard]] Command command_from_name(std::string_view name);

[[nodiscard]] constexpr std::string_view command_name(Command command) noexcept;

// Levenshtein-ish suggestion for an unknown command ("inspec" -> "inspect").
[[nodiscard]] std::string closest_command(std::string_view input);

}  // namespace krypt::app