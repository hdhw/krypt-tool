// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Path helpers. Drop-to-EXE and relative arguments both land here, so path
// normalisation, quoting and Win32 long-path prefix handling have exactly one
// home.

#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace krypt::sys {

// "C:\dir\file.sys"
[[nodiscard]] std::string file_name(std::string_view path);

// ".sys" (lowercased, with the dot)
[[nodiscard]] std::string extension(std::string_view path);

// "C:\dir"
[[nodiscard]] std::string parent_directory(std::string_view path);

// Joins two fragments with the correct separator, collapsing duplicates.
[[nodiscard]] std::string join(std::string_view left, std::string_view right);

// Resolves to an absolute path when it exists; otherwise returns the input
// unchanged so that error messages keep quoting what the user actually typed.
[[nodiscard]] std::string normalize(std::string_view path);

// True for an existing regular file (not a directory, not a device).
[[nodiscard]] bool file_exists(std::string_view path);

// True when the extension marks a loadable driver image (.sys / .dll).
[[nodiscard]] bool looks_like_driver(std::string_view path);

// Prefers the `\\?\` extended prefix for paths longer than MAX_PATH.
[[nodiscard]] std::string extended_prefix(std::string_view path);

// Removes the surrounding double quotes a drag & drop argument carries.
[[nodiscard]] std::string strip_quotes(std::string_view path);

// Splits a raw Windows command line into argv-style tokens, honouring quotes.
[[nodiscard]] std::vector<std::string> tokenize_command_line(std::string_view command_line);

// Size in bytes, 0 when unknown.
[[nodiscard]] unsigned long long file_size(std::string_view path);

// Last write time as a "2024-02-01 11:20:03" string, "" when unavailable.
[[nodiscard]] std::string last_write_time(std::string_view path);

}  // namespace krypt::sys