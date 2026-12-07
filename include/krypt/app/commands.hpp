// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Command dispatch. Each command owns its output format; they share the
// renderer through `RunContext` so the look stays consistent.

#pragma once

#include "krypt/app/cli.hpp"
#include "krypt/app/context.hpp"

namespace krypt::app {

// Runs the parsed command and returns the process exit code.
[[nodiscard]] int dispatch(const Options& options, RunContext& context);

// `krypt inspect <driver.sys>`
[[nodiscard]] int command_inspect(const Options& options, RunContext& context);
// `krypt verify <driver.sys>`
[[nodiscard]] int command_verify(const Options& options, RunContext& context);
// `krypt info <driver.sys>`
[[nodiscard]] int command_info(const Options& options, RunContext& context);

// `krypt help [command]`
int command_help(const Options& options);
// `krypt version`
int command_version(const Options& options);
// `krypt sysinfo`
int command_sysinfo(const Options& options, RunContext& context);

// Prints the shared banner. `quiet` and `no_banner` suppress it.
void print_banner(const RunContext& context);

// Shared prologue for the file based commands: echoes the resolved path and
// the privilege level. Returns false (after printing the reason) when the file
// does not exist or cannot be opened.
[[nodiscard]] bool open_input_file(const RunContext& context,
                                   std::string_view path);

// Short report helpers shared by every command.
[[nodiscard]] const char* status_glyph(Status status) noexcept;

}  // namespace krypt::app