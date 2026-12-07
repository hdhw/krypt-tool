// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Argument parsing. Rules:
//   * the first non-switch token is the command, unless it looks like a file
//   * a second non-switch token is the input path
//   * switches may appear before, between or after both
//   * `--` ends switch parsing
// Unknown switches fail loudly with a suggestion.

#include "krypt/app/cli.hpp"

#include <algorithm>
#include <cctype>
#include <string>
#include <string_view>
#include <vector>

namespace krypt::app {
namespace {

bool is_switch(std::string_view token) {
  return token.size() >= 2 && token.front() == '-';
}

std::string lowercase(std::string_view text) {
  std::string out(text);
  std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) {
    return static_cast<char>((c >= 'A' && c <= 'Z') ? c + 32 : c);
  });
  return out;
}

// Damerau-Levenshtein distance, enough for typo suggestions.
std::size_t edit_distance(std::string_view a, std::string_view b) {
  const std::size_t rows = a.size() + 1;
  const std::size_t columns = b.size() + 1;
  std::vector<std::size_t> previous(columns, 0);
  std::vector<std::size_t> current(columns, 0);

  for (std::size_t column = 0; column < columns; ++column) {
    previous[column] = column;
  }
  for (std::size_t row = 1; row < rows; ++row) {
    current[0] = row;
    for (std::size_t column = 1; column < columns; ++column) {
      const std::size_t substitution =
          previous[column - 1] + (a[row - 1] == b[column - 1] ? 0 : 1);
      const std::size_t insertion = current[column - 1] + 1;
      const std::size_t deletion = previous[column] + 1;
      current[column] = std::min({substitution, insertion, deletion});
    }
    std::swap(previous, current);
  }
  return previous[columns - 1];
}

// A path is anything that carries an extension, a separator or a drive letter;
// commands never do.
bool looks_like_path(std::string_view token) {
  if (token.find_first_of("\\/") != std::string_view::npos) return true;
  if (token.size() >= 2 && token[1] == ':') return true;
  const std::size_t dot = token.find_last_of('.');
  if (dot == std::string_view::npos) return false;
  if (dot + 1 >= token.size()) return false;
  // Only a plausible extension counts; "v1.0.0" style tokens are commands.
  return token.size() - dot <= 6;
}

void fail(Options& options, std::string message, std::string hint = {}) {
  options.parse_error = true;
  if (options.parse_error_message.empty()) {
    options.parse_error_message = std::move(message);
    options.parse_error_hint = std::move(hint);
  }
}

// Applies a switch. Returns false when the switch is unknown.
bool apply_switch(Options& options, std::string_view name) {
  const std::string lowered = lowercase(name);

  if (lowered == "no-color" || lowered == "nocolor" || lowered == "colourless") {
    options.no_color = true;
    return true;
  }
  if (lowered == "ascii" || lowered == "no-unicode") {
    options.ascii_glyphs = true;
    return true;
  }
  if (lowered == "timestamps" || lowered == "timestamp" || lowered == "ts") {
    options.with_timestamps = true;
    return true;
  }
  if (lowered == "no-banner" || lowered == "nobanner" || lowered == "bare") {
    options.no_banner = true;
    return true;
  }
  if (lowered == "quiet" || lowered == "silent") {
    options.quiet = true;
    return true;
  }
  if (lowered == "verbose" || lowered == "debug") {
    options.verbose = true;
    return true;
  }
  if (lowered == "help" || lowered == "h" || lowered == "?") {
    options.command = Command::Help;
    options.command_set = true;
    return true;
  }
  if (lowered == "version" || lowered == "v") {
    options.command = Command::Version;
    options.command_set = true;
    return true;
  }
  return false;
}

}  // namespace

Command command_from_name(std::string_view name) {
  const std::string lowered = lowercase(name);
  if (lowered == "inspect" || lowered == "scan" || lowered == "analyse" ||
      lowered == "analyze") {
    return Command::Inspect;
  }
  if (lowered == "verify" || lowered == "check" || lowered == "validate") {
    return Command::Verify;
  }
  if (lowered == "info" || lowered == "summary" || lowered == "meta") {
    return Command::Info;
  }
  if (lowered == "sysinfo" || lowered == "diag" || lowered == "diagnostics" ||
      lowered == "host") {
    return Command::Sysinfo;
  }
  if (lowered == "help") return Command::Help;
  if (lowered == "version" || lowered == "ver") return Command::Version;
  return Command::None;
}

constexpr std::string_view command_name(Command command) noexcept {
  switch (command) {
    case Command::None: return "";
    case Command::Inspect: return "inspect";
    case Command::Verify: return "verify";
    case Command::Info: return "info";
    case Command::Sysinfo: return "sysinfo";
    case Command::Help: return "help";
    case Command::Version: return "version";
  }
  return "";
}

std::string closest_command(std::string_view input) {
  const std::string lowered = lowercase(input);
  std::string best;
  std::size_t best_distance = static_cast<std::size_t>(-1);

  constexpr const char* kCommands[] = {"inspect", "verify", "info", "sysinfo",
                                       "help", "version"};
  for (const char* candidate : kCommands) {
    const std::size_t distance = edit_distance(candidate, lowered);
    if (distance < best_distance) {
      best_distance = distance;
      best = candidate;
    }
  }

  if (best_distance * 2 > lowered.size()) return {};
  return best;
}

Options parse(const std::vector<std::string>& args) {
  Options options;
  bool only_positional = false;
  std::vector<std::string> positionals;

  for (const std::string& raw : args) {
    if (!only_positional && raw == "--") {
      only_positional = true;
      continue;
    }

    if (!only_positional && is_switch(raw)) {
      const std::string_view body =
          std::string_view(raw).substr(raw.size() >= 2 && raw[1] == '-' ? 2 : 1);

      // Long switches may be given as --flag or -flag.
      const std::string name(body);
      if (name.empty()) {
        fail(options, "empty command line switch");
        continue;
      }
      if (!apply_switch(options, name)) {
        const std::string suggestion = closest_command(name);
        fail(options, "unknown option '" + raw + "'",
             suggestion.empty()
                 ? "run 'krypt help' for the list of options"
                 : "did you mean 'krypt " + suggestion + "'?");
      }
      continue;
    }

    positionals.push_back(raw);
  }

  if (positionals.empty()) {
    if (!options.command_set) {
      options.command = Command::Help;
      options.command_set = true;
    }
    return options;
  }

  // A leading path means the user dropped a file on the executable or typed
  // only the file name: default to a full inspection.
  std::size_t index = 0;
  if (command_from_name(positionals[0]) == Command::None &&
      looks_like_path(positionals[0])) {
    options.input_path = positionals[0];
    options.requested_path_as_typed = positionals[0];
    ++index;
    if (!options.command_set) {
      options.command = Command::Inspect;
      options.command_set = true;
    }
  } else if (options.command_set) {
    // An explicit --help/--version with a positional still needs the command.
    options.command = Command::Help;
  } else {
    const Command command = command_from_name(positionals[0]);
    if (command != Command::None) {
      options.command = command;
      options.command_set = true;
      ++index;
    } else {
      const std::string suggestion = closest_command(positionals[0]);
      fail(options, "unknown command '" + positionals[0] + "'",
           suggestion.empty()
               ? "run 'krypt help' for the list of commands"
               : "did you mean 'krypt " + suggestion + "'?");
      options.command = Command::Help;
      options.command_set = true;
    }
  }

  for (std::size_t i = index; i < positionals.size(); ++i) {
    if (looks_like_path(positionals[i]) || options.input_path.empty()) {
      if (!options.input_path.empty()) {
        fail(options, "more than one input file was given ('" +
                          options.input_path + "' and '" + positionals[i] +
                          "')");
      } else {
        options.input_path = positionals[i];
        options.requested_path_as_typed = positionals[i];
      }
    } else {
      fail(options, "unexpected extra argument '" + positionals[i] + "'");
    }
  }

  return options;
}

Options parse(int argc, char** argv) {
  std::vector<std::string> tokens;
  tokens.reserve(static_cast<std::size_t>(argc > 0 ? argc : 0));
  for (int index = 0; index < argc; ++index) {
    if (argv[index] != nullptr) tokens.emplace_back(argv[index]);
  }
  return parse(tokens);
}

}  // namespace krypt::app