// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Command dispatch plus the `help`, `version` and `sysinfo` commands. These
// four are the "no input file" paths, so they are kept together and free of PE
// dependencies.

#include "krypt/app/commands.hpp"

#include <algorithm>
#include <string>
#include <string_view>
#include <vector>

#include "krypt/common/strings.hpp"
#include "krypt/common/version.hpp"
#include "krypt/system/pathutil.hpp"

namespace krypt::app {

using namespace krypt::console;
namespace {

constexpr struct CommandDoc {
  Command command;
  const char* name;
  const char* summary;
  const char* usage;
  const char* body;
} kCommandDocs[] = {
    {Command::Inspect,
     "inspect",
     "Full inspection: PE structure, metadata, integrity, Authenticode",
     "krypt inspect <driver.sys>",
     "Parses the PE headers, enumerates the sections, data directories, "
     "imports, exports, debug information and version resources, recomputes "
     "the PE checksum, audits the section permissions and verifies the "
     "Authenticode signature with every certificate it carries."},
    {Command::Verify,
     "verify",
     "Integrity and Authenticode verification with SHA-256 digests",
     "krypt verify <driver.sys>",
     "Focuses on trust: recomputes the PE checksum, computes the MD5/SHA-1/SHA-256 "
     "digests, runs WinVerifyTrust (including the catalog path) and reports "
     "the signing certificate, its chain and the countersignature."},
    {Command::Info,
     "info",
     "Compact metadata summary",
     "krypt info <driver.sys>",
     "One screen answer: architecture, subsystem, driver model, "
     "timestamp, company and version strings plus the signature state."},
    {Command::Sysinfo,
     "sysinfo",
     "Host diagnostics and capability report",
     "krypt sysinfo",
     "Reports the OS build, the privilege level of this process, the console "
     "capabilities KRYPT detected and the supported input formats."},
    {Command::Help, "help", "Show help, or help for a single command",
     "krypt help [command]", "With no argument it lists every command."},
    {Command::Version, "version", "Print the version banner", "krypt version",
     "Prints the version, the build stamp and the supported OS targets."},
};

}  // namespace

void print_banner(const RunContext& context) {
  auto& renderer = console::Renderer::instance();
  const bool quiet = context.options.quiet || context.options.no_banner;
  if (!quiet) {
    renderer.banner(true, context.token.administrator);
  }
}

bool open_input_file(const RunContext& context, std::string_view path) {
  auto& renderer = console::Renderer::instance();
  (void)context;

  if (path.empty()) {
    renderer.error("no input file");
    renderer.hint("drag a .sys file onto krypt.exe, or pass the path as an argument");
    renderer.hint("usage: krypt <inspect|verify|info> <driver.sys>");
    return false;
  }

  if (!sys::file_exists(path)) {
    renderer.error("input file not found: " + std::string(path));
    renderer.hint("if the path was pasted, make sure surrounding quotes were removed");
    return false;
  }
  if (!sys::file_exists(path)) {
    renderer.error("cannot read input file: " + std::string(path));
    renderer.hint("the file may be locked by another process, or access may be denied");
    return false;
  }
  return true;
}

const char* status_glyph(Status status) noexcept { return status_prefix(status); }

int command_help(const Options& options) {
  auto& renderer = console::Renderer::instance();

  // `krypt help <command>` prints the long form for that command.
  if (!options.positional.empty() && options.positional.size() >= 1 &&
      options.positional[0] != "help") {
    const Command requested = command_from_name(options.positional[0]);
    for (const CommandDoc& doc : kCommandDocs) {
      if (doc.command == requested) {
        renderer.accent("COMMAND", console::Tone::Accent);
        renderer.field("name", doc.name);
        renderer.field("summary", doc.summary);
        renderer.field("usage", doc.usage);
        renderer.blank();
        renderer.text(doc.body);
        renderer.blank();
        return static_cast<int>(ExitCode::Success);
      }
    }
    renderer.warning("unknown command '" + options.positional[0] +
                     "'; showing the full help instead");
    renderer.blank();
  }

  renderer.accent("USAGE", console::Tone::Accent);
  renderer.field("inspect", "krypt inspect <driver.sys>");
  renderer.field("verify", "krypt verify <driver.sys>");
  renderer.field("info", "krypt info <driver.sys>");
  renderer.field("sysinfo", "krypt sysinfo");
  renderer.field("version", "krypt version");
  renderer.field("help", "krypt help [command]");
  renderer.blank();

  renderer.accent("COMMANDS", console::Tone::Accent);
  for (const CommandDoc& doc : kCommandDocs) {
    if (doc.command == Command::Help || doc.command == Command::Version) {
      continue;
    }
    renderer.field(doc.name, doc.summary);
  }
  renderer.blank();

  renderer.accent("OPTIONS", console::Tone::Accent);
  renderer.field("--no-color", "disable coloured output (also honours NO_COLOR)");
  renderer.field("--ascii", "use ASCII rules instead of Unicode box drawing");
  renderer.field("--timestamps", "prefix every status line with a local timestamp");
  renderer.field("--no-banner", "suppress the startup banner");
  renderer.field("--quiet", "suppress non-essential output");
  renderer.field("--verbose", "print the full findings list");
  renderer.field("--help", "show this help");
  renderer.field("--version", "show version information");
  renderer.blank();

  renderer.accent("DRAG AND DROP", console::Tone::Accent);
  renderer.text(
      "Dragging a .sys file onto krypt.exe runs a full inspection of that "
      "file. A bare path on the command line does the same:");
  renderer.text("    krypt.exe C:\\Windows\\System32\\drivers\\tcpip.sys");
  renderer.blank();

  renderer.accent("EXIT CODES", console::Tone::Accent);
  renderer.field("0", "success");
  renderer.field("1", "completed, but something suspicious was found");
  renderer.field("2", "failure (bad file, verification failed, I/O error)");
  renderer.field("64", "command line usage error");
  renderer.blank();

  return static_cast<int>(ExitCode::Success);
}

int command_version(const Options& options) {
  auto& renderer = console::Renderer::instance();
  (void)options;
  renderer.field("product", kVersionName);
  renderer.field("version", kVersionNumber);
  renderer.field("tagline", kProductTagline);
  renderer.field("build", kBuildStamp);
  renderer.field("platform", "Windows (x64)");
  renderer.field("supports", kSupportedOs);
  renderer.field("scope", "read-only inspection and Authenticode verification");
  renderer.blank();
  return static_cast<int>(ExitCode::Success);
}

int command_sysinfo(const Options& options, RunContext& context) {
  auto& renderer = console::Renderer::instance();
  print_banner(context);
  const sys::OsInfo os = context.os;

  renderer.section("HOST");
  renderer.field("edition", os.marketing_name);
  renderer.field("version", os.version);
  renderer.field("build", os.current_build);
  if (!os.ubr.empty()) renderer.field("revision", os.ubr);
  if (!os.display_version.empty()) renderer.field("release", os.display_version);
  renderer.field("server", os.server ? "yes" : "no");
  renderer.field("supported", kSupportedOs);
  renderer.blank();

  renderer.section("PROCESS");
  const sys::TokenInfo token = sys::query_process_token();
  renderer.field("user", token.user.empty() ? "unknown" : token.user);
  renderer.field("sid", token.user_sid.empty() ? "unknown" : token.user_sid);
  renderer.field("elevated", token.elevated ? "yes" : "no");
  renderer.field("administrator", token.administrator ? "yes" : "no");
  renderer.field("uac filtered", token.uac_filtered ? "yes" : "no");
  renderer.field("integrity", sys::to_string(token.integrity));
  renderer.field("summary", sys::describe(token));
  renderer.blank();

  renderer.section("CONSOLE");
  auto& terminal = console::Terminal::instance();
  renderer.field("host", sys::console_host());
  renderer.field("attached", terminal.is_console() ? "console" : "redirected");
  renderer.field("colours", terminal.colors_enabled() ? "enabled" : "disabled");
  renderer.field("glyphs", terminal.unicode_enabled() ? "unicode" : "ascii");
  renderer.field("width", std::to_string(terminal.width()) + " cells");
  renderer.blank();

  renderer.section("TOOLKIT");
  renderer.field("product", kVersionName);
  renderer.field("version", kVersionNumber);
  renderer.field("build", kBuildStamp);
  renderer.field("dialect", sys::cpp_dialect());
  renderer.field("image", sys::current_image_name());
  renderer.field("scope", "read-only inspection and Authenticode verification");
  renderer.blank();

  renderer.section("PRIVILEGE NOTES");
  if (token.elevated) {
    renderer.status(Status::Ok,
                    "running with an elevated token; all file operations are "
                    "available");
  } else {
    renderer.status(Status::Warning,
                    "running as a standard user; system owned drivers may be "
                    "unreadable");
  }
  if (!token.elevated) {
    renderer.text(
        "KRYPT never elevates itself. Launch it from an elevated prompt when "
        "you get an access denied on a file under %SystemRoot%\\System32\\drivers "
        "or a \\Device\\HarddiskVolume shadow copy.");
  }
  renderer.blank();

  (void)options;
  return static_cast<int>(ExitCode::Success);
}

int dispatch(const Options& options, RunContext& context) {
  switch (options.command) {
    case Command::Help: return command_help(options);
    case Command::Version: return command_version(options);
    case Command::Sysinfo: return command_sysinfo(options, context);
    case Command::Inspect: return command_inspect(options, context);
    case Command::Verify: return command_verify(options, context);
    case Command::Info: return command_info(options, context);
    case Command::None: break;
  }

  if (options.parse_error) {
    console::Renderer::instance().error(options.parse_error_message);
    if (!options.parse_error_hint.empty()) {
      console::Renderer::instance().hint(options.parse_error_hint);
    }
    return static_cast<int>(ExitCode::Usage);
  }

  return command_inspect(options, context);
}

}  // namespace krypt::app