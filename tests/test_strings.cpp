// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Unit tests for the formatting helpers and the path utilities.

#include "krypt/common/status.hpp"
#include "krypt/common/strings.hpp"
#include "krypt/system/pathutil.hpp"
#include "krypt/test_framework.hpp"

#include <string>

using namespace krypt;

TEST_CASE(strings, hex_formatting) {
  EXPECT_EQ(str::hex32(0x5A4D), "0x00005A4D");
  EXPECT_EQ(str::hex32(0x8664u), "0x00008664");
  EXPECT_EQ(str::hex32(0), "0x00000000");
  EXPECT_EQ(str::hex_dotted(0x0100007Fu, '.'), "01.00.00.7F");
}

TEST_CASE(strings, byte_formatting) {
  EXPECT_EQ(str::format_bytes(0), "0 B");
  EXPECT_EQ(str::format_bytes(512), "512 B");
  EXPECT_EQ(str::format_bytes(1024), "1.00 KiB");
  EXPECT_EQ(str::format_bytes(1536), "1.50 KiB");
  EXPECT_EQ(str::format_bytes(5ULL * 1024 * 1024), "5.00 MiB");
}

TEST_CASE(strings, number_formatting) {
  EXPECT_EQ(str::format_number(0), "0");
  EXPECT_EQ(str::format_number(1), "1");
  EXPECT_EQ(str::format_number(999), "999");
  EXPECT_EQ(str::format_number(1000), "1,000");
  EXPECT_EQ(str::format_number(1234567), "1,234,567");
}

TEST_CASE(strings, timestamp_utc) {
  // The PE timestamp field uses UNIX seconds; 0 means "not stamped".
  EXPECT_EQ(str::format_timestamp_utc(0), "not stamped (0)");
  // 2024-02-29 12:00:00 UTC.
  EXPECT_EQ(str::format_timestamp_utc(1709208000u),
            "2024-02-29 12:00:00 UTC");
}

TEST_CASE(strings, narrow_wide_roundtrip) {
  const std::string original = "krypt.exe driver.sys";
  const std::wstring wide = str::widen(original);
  EXPECT_TRUE(wide.size() == original.size());
  EXPECT_EQ(str::narrow(wide), original);
}

TEST_CASE(strings, case_insensitive_compare) {
  EXPECT_TRUE(str::equals_ignore_case("wdfldr.sys", "WDFLDR.SYS"));
  EXPECT_FALSE(str::equals_ignore_case("wdfldr.sys", "ndis.sys"));
  EXPECT_TRUE(str::equals_ignore_case("", ""));
}

TEST_CASE(status, prefixes) {
  EXPECT_EQ(status_prefix(Status::Ok), "[+]");
  EXPECT_EQ(status_prefix(Status::Info), "[*]");
  EXPECT_EQ(status_prefix(Status::Warning), "[!]");
  EXPECT_EQ(status_prefix(Status::Error), "[-]");
  EXPECT_EQ(status_name(Status::Ok), "ok");
  EXPECT_EQ(status_name(Status::Error), "error");
}

TEST_CASE(path, extension_and_name) {
  EXPECT_EQ(sys::file_name("C:\\drivers\\tcpip.sys"), "tcpip.sys");
  EXPECT_EQ(sys::extension("C:\\drivers\\tcpip.SYS"), ".sys");
  EXPECT_EQ(sys::extension("driver"), "");
  EXPECT_EQ(sys::parent_directory("C:\\drivers\\tcpip.sys"), "C:\\drivers");
  EXPECT_EQ(sys::parent_directory("tcpip.sys"), "");
}

TEST_CASE(path, quote_stripping) {
  // Explorer quotes a dropped path only when it contains spaces.
  EXPECT_EQ(sys::strip_quotes("\"C:\\a b\\tcpip.sys\""), "C:\\a b\\tcpip.sys");
  EXPECT_EQ(sys::strip_quotes("C:\\drivers\\tcpip.sys"),
            "C:\\drivers\\tcpip.sys");
  EXPECT_EQ(sys::strip_quotes("'quoted'"), "quoted");
}

TEST_CASE(path, tokenises_command_line) {
  const std::vector<std::string> tokens =
      sys::tokenize_command_line("inspect \"C:\\a b\\tcpip.sys\" --no-color");
  EXPECT_EQ(tokens.size(), 3u);
  EXPECT_EQ(tokens[0], "inspect");
  EXPECT_EQ(tokens[1], "C:\\a b\\tcpip.sys");
  EXPECT_EQ(tokens[2], "--no-color");
}

TEST_CASE(path, normalise_absolute) {
  const std::string result = sys::normalize("C:\\drivers\\tcpip.sys");
  EXPECT_TRUE(result.find("tcpip.sys") != std::string::npos);
}
