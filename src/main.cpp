// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Entry point. Responsibilities are deliberately tiny:
//   1. get the raw command line, including the drag-and-drop case where the
//      only argument is an unquoted path
//   2. run the requested command
//   3. translate the outcome into an exit code
// Everything else lives in the library.

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <string>
#include <string_view>
#include <vector>

#include <windows.h>

#include "krypt/app/commands.hpp"
#include "krypt/app/context.hpp"
#include "krypt/common/strings.hpp"
#include "krypt/common/version.hpp"
#include "krypt/console/terminal.hpp"
#include "krypt/console/renderer.hpp"
#include "krypt/system/pathutil.hpp"

namespace {

using namespace krypt;

// When the CRT hands us nothing (a bare double-click, or a launcher that
// starts the process without an argument vector) `GetCommandLineW` is still
// reliable. `CommandLineToArgvW` would lose the quoting information KRYPT
// needs for paths containing spaces, so build the tokens directly.
std::vector<std::string> tokens_from_command_line() {
  const wchar_t* raw = GetCommandLineW();
  if (raw == nullptr) return {};

  const std::string command_line = krypt::str::narrow(raw);
  std::string_view view(command_line);

  // Skip the program name.
  const std::size_t program_end = view.find_first_of(" \t");
  if (program_end == std::string_view::npos) return {};
  view.remove_prefix(program_end);

  std::vector<std::string> tokens;
  for (const std::string& token :
       krypt::sys::tokenize_command_line(view)) {
    if (token.empty()) continue;
    tokens.push_back(krypt::sys::strip_quotes(token));
  }
  return tokens;
}

}  // namespace

int main(int argc, char* argv[]) {
  using namespace krypt;

  // Never crash silently: an unhandled failure should at least say why.
  std::set_terminate([] {
    console::Renderer::instance().error(
        "an unrecoverable internal error occurred; KRYPT is terminating");
    std::fflush(stdout);
    std::abort();
  });

  app::RunContext context;
  context.token = sys::query_process_token();
  context.os = sys::query_os();
  context.console_host = sys::console_host();
  context.started = std::chrono::steady_clock::now();

  // Prefer argv, but fall back to the raw command line when the CRT hands us
  // nothing (a bare double-click, or a GUI launcher).
  std::vector<std::string> tokens;
  if (argc > 1 && argv != nullptr) {
    for (int index = 1; index < argc; ++index) {
      if (argv[index] != nullptr) tokens.emplace_back(argv[index]);
    }
  }
  if (tokens.empty()) {
    tokens = tokens_from_command_line();
  }
  if (tokens.empty()) {
    tokens.emplace_back("help");
  }

  context.options = app::parse(tokens);
  context.apply_display_options();

  if (context.options.parse_error &&
      context.options.command == app::Command::None) {
    console::Renderer::instance().error(context.options.parse_error_message);
    if (!context.options.parse_error_hint.empty()) {
      console::Renderer::instance().hint(context.options.parse_error_hint);
    }
    return static_cast<int>(app::ExitCode::Usage);
  }

  const int exit_code = app::dispatch(context.options, context);
  console::Terminal::instance().flush();
  return exit_code;
}