// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Header-only string / value formatting helpers used across the plugin based
// reporting layer. Kept dependency free (no fmt/sstream in the hot paths) so
// the utility stays a single pass, single binary tool.

#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace krypt::str {

//--------------------------------------------------------------------------
// Element access
//--------------------------------------------------------------------------

// Reinterprets raw bytes as a printable hex dump. `group` inserts a space
// every `group` bytes; a group of <= 1 disables grouping.
std::string to_hex(const void* data, std::size_t size, int group = 1);

// Formats a 32 bit value as a zero padded hex literal, e.g. "0x00005A4D".
std::string hex32(std::uint32_t value);
std::string hex64(std::uint64_t value);

// Turns a u32 into a dotted-decimal string using '.' as the separator.
std::string hex_dotted(std::uint32_t value, char separator);

//--------------------------------------------------------------------------
// Byte / number formatting
//--------------------------------------------------------------------------

// Human readable storage size: "512 B", "1.44 MB", "3.01 GiB".
std::string format_bytes(std::uint64_t bytes);

// Adds thin separators to a decimal integer: 1234567 -> "1,234,567".
std::string format_number(std::uint64_t value);

//--------------------------------------------------------------------------
// Time
//--------------------------------------------------------------------------

// Renders a raw msdos/unix time `t` as "2003-08-13 04:11:33 UTC" using
// mutating conversion via the Windows API in the .cpp.
std::string format_timestamp_utc(std::uint32_t unix_seconds);

// Renders a FILETIME tick count (100ns intervals since 1601-01-01).
std::string format_filetime(std::uint64_t filetime);

//--------------------------------------------------------------------------
// Text utilities
//--------------------------------------------------------------------------

[[nodiscard]] std::string to_lower(std::string_view text);
[[nodiscard]] std::string to_upper(std::string_view text);
[[nodiscard]] std::string trim(std::string_view text);

// Splits on arbitrary single character delimiters.
[[nodiscard]] std::vector<std::string> split(std::string_view text, char delimiter);

//--------------------------------------------------------------------------
// Narrow / wide conversion (thin wrappers over MultiByteToWideChar).
//--------------------------------------------------------------------------

[[nodiscard]] std::wstring widen(std::string_view utf8);
[[nodiscard]] std::string narrow(std::wstring_view utf16);

// ISO-8859-1 / UTF-8 aware comparison helper used by the manifest scanner.
[[nodiscard]] bool equals_ignore_case(std::string_view a, std::string_view b);

// Builds a null-terminated C string from a `wchar_t` buffer, skipping nuls.
[[nodiscard]] std::string from_cstring(const wchar_t* text);

// Builds a human readable GUID in canonical registry form.
[[nodiscard]] std::string guid_string(const unsigned char* bytes, std::size_t size);

}  // namespace krypt::str