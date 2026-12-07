// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Unit tests for the command line contract.

#include "krypt/app/cli.hpp"
#include "krypt/test_framework.hpp"

#include <string>
#include <vector>

using namespace krypt::app;

namespace {

Options parse_from(std::initializer_list<const char*> args) {
  std::vector<std::string> tokens;
  for (const char* arg : args) tokens.emplace_back(arg);
  return parse(tokens);
}

}  // namespace

TEST_CASE(cli, explicit_commands) {
  EXPECT_EQ(parse_from({"inspect", "driver.sys"}).command, Command::Inspect);
  EXPECT_EQ(parse_from({"verify", "driver.sys"}).command, Command::Verify);
  EXPECT_EQ(parse_from({"info", "driver.sys"}).command, Command::Info);
  EXPECT_EQ(parse_from({"sysinfo"}).command, Command::Sysinfo);
  EXPECT_EQ(parse_from({"help"}).command, Command::Help);
  EXPECT_EQ(parse_from({"version"}).command, Command::Version);
}

TEST_CASE(cli, aliases) {
  EXPECT_EQ(command_from_name("scan"), Command::Inspect);
  EXPECT_EQ(command_from_name("check"), Command::Verify);
  EXPECT_EQ(command_from_name("summary"), Command::Info);
  EXPECT_EQ(command_from_name("diag"), Command::Sysinfo);
  EXPECT_EQ(command_from_name("nope"), Command::None);
}

TEST_CASE(cli, bare_path_is_inspect) {
  // Drag-and-drop: the only argument is the file.
  const Options bare = parse_from({"C:\\drivers\\tcpip.sys"});
  EXPECT_EQ(bare.command, Command::Inspect);
  EXPECT_EQ(bare.input_path, "C:\\drivers\\tcpip.sys");
  EXPECT_FALSE(bare.parse_error);
}

TEST_CASE(cli, quoted_path_is_kept) {
  const Options quoted = parse_from({"\"C:\\a b\\tcpip.sys\""});
  EXPECT_EQ(quoted.input_path, "\"C:\\a b\\tcpip.sys\"");
}

TEST_CASE(cli, switches_anywhere) {
  const Options before = parse_from({"--no-color", "inspect", "driver.sys"});
  EXPECT_TRUE(before.no_color);

  const Options after = parse_from({"inspect", "driver.sys", "--no-color"});
  EXPECT_TRUE(after.no_color);

  const Options between =
      parse_from({"inspect", "--ascii", "driver.sys", "--timestamps"});
  EXPECT_TRUE(between.ascii_glyphs);
  EXPECT_TRUE(between.with_timestamps);
  EXPECT_EQ(between.input_path, "driver.sys");

  const Options dashdash = parse_from({"inspect", "--", "--weird.sys"});
  EXPECT_FALSE(dashdash.parse_error);
  EXPECT_EQ(dashdash.input_path, "--weird.sys");
}

TEST_CASE(cli, unknown_switch_is_an_error) {
  const Options bad = parse_from({"inspect", "driver.sys", "--frobnicate"});
  EXPECT_TRUE(bad.parse_error);
  EXPECT_TRUE(bad.parse_error_message.find("frobnicate") != std::string::npos);
  EXPECT_TRUE(bad.parse_error_hint.find("help") != std::string::npos);
}

TEST_CASE(cli, unknown_command_suggests) {
  const Options typo = parse_from({"inspec", "driver.sys"});
  EXPECT_TRUE(typo.parse_error);
  // The hint points at the correction; the suggestion itself is checked below.
  EXPECT_TRUE(typo.parse_error_hint.find("inspect") != std::string::npos);
  // A command error still renders help rather than doing nothing.
  EXPECT_EQ(typo.command, Command::Help);
}

TEST_CASE(cli, no_arguments_shows_help) {
  EXPECT_EQ(parse_from({}).command, Command::Help);
}

TEST_CASE(cli, missing_file_is_an_error) {
  const Options missing = parse_from({"verify"});
  EXPECT_EQ(missing.command, Command::Verify);
  EXPECT_FALSE(missing.has_input());
}

TEST_CASE(cli, suggestion_distance) {
  EXPECT_EQ(closest_command("inspec"), "inspect");
  EXPECT_EQ(closest_command("inf"), "info");
  EXPECT_EQ(closest_command("xyzzy"), "");
}
