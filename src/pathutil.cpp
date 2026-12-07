// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Path helper implementation, including drop-on-EXE friendly quoting removal.

#include "krypt/system/pathutil.hpp"

#include <algorithm>
#include <string>
#include <vector>

#include <windows.h>

#include "krypt/common/strings.hpp"

namespace krypt::sys {
namespace {

constexpr std::wstring_view kExtendedPrefix = L"\\\\?\\";
constexpr std::wstring_view kUncPrefix = L"\\\\";

// Adds the Win32 extended length prefix only when the path is long enough to
// need it; short paths stay short so that Explorer's drop handling keeps
// quoting exactly as the user sees it.
std::wstring to_platform_path(std::string_view path) {
  std::wstring wide = str::widen(path);
  if (wide.empty()) return wide;

  const bool already_prefixed =
      wide.rfind(kExtendedPrefix, 0) == 0 || wide.rfind(kUncPrefix, 0) == 0;
  if (already_prefixed || wide.size() < MAX_PATH) return wide;
  return std::wstring(kExtendedPrefix) + wide;
}

}  // namespace

std::string file_name(std::string_view path) {
  const std::string view(path);
  const auto slash = view.find_last_of("\\/");
  if (slash == std::string::npos) return view;
  return view.substr(slash + 1);
}

std::string extension(std::string_view path) {
  const std::string name = file_name(path);
  const auto dot = name.find_last_of('.');
  if (dot == std::string::npos || dot + 1 >= name.size()) return {};
  return str::to_lower(name.substr(dot));
}

std::string parent_directory(std::string_view path) {
  const std::string view(path);
  const auto slash = view.find_last_of("\\/");
  if (slash == std::string::npos) return {};
  if (slash == 0) return view.substr(0, 1);
  return view.substr(0, slash);
}

std::string join(std::string_view left, std::string_view right) {
  std::string out(left);
  while (!out.empty() && (out.back() == '\\' || out.back() == '/')) {
    out.pop_back();
  }
  if (!out.empty() && out != "\\") out.push_back('\\');

  std::string tail(right);
  while (!tail.empty() && (tail.front() == '\\' || tail.front() == '/')) {
    tail.erase(tail.begin());
  }
  out.append(tail);
  return out;
}

std::string normalize(std::string_view path) {
  if (path.empty()) return {};
  const std::wstring wide = to_platform_path(path);

  const DWORD needed = GetFullPathNameW(wide.c_str(), 0, nullptr, nullptr);
  if (needed == 0) return std::string(path);

  std::wstring buffer(needed, L'\0');
  const DWORD written =
      GetFullPathNameW(wide.c_str(), needed, buffer.data(), nullptr);
  if (written == 0) return std::string(path);

  buffer.resize(written);
  return str::narrow(buffer);
}

bool file_exists(std::string_view path) {
  const std::wstring wide = to_platform_path(path);
  const DWORD attributes = GetFileAttributesW(wide.c_str());
  if (attributes == INVALID_FILE_ATTRIBUTES) return false;
  return (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

bool looks_like_driver(std::string_view path) {
  const std::string ext = extension(path);
  return ext == ".sys" || ext == ".dll" || ext.empty();
}

std::string extended_prefix(std::string_view path) {
  std::wstring wide = str::widen(path);
  if (wide.empty()) return {};
  const bool already_prefixed =
      wide.rfind(kExtendedPrefix, 0) == 0 || wide.rfind(kUncPrefix, 0) == 0;
  if (!already_prefixed) wide.insert(0, std::wstring(kExtendedPrefix));
  return str::narrow(wide);
}

std::string strip_quotes(std::string_view path) {
  std::string out(path);
  while (!out.empty() && (out.back() == '"' || out.back() == '\'')) {
    out.pop_back();
  }
  if (!out.empty() && (out.front() == '"' || out.front() == '\'')) {
    out.erase(out.begin());
  }
  return out;
}

std::vector<std::string> tokenize_command_line(std::string_view command_line) {
  // Mimics CommandLineToArgvW semantics closely enough for KRYPT's own
  // arguments: double quotes group, backslashes are literal (KRYPT never takes
  // escaped path arguments), and whitespace delimits.
  std::vector<std::string> tokens;
  std::string current;
  bool quoted = false;
  bool has_token = false;

  for (std::size_t i = 0; i < command_line.size(); ++i) {
    const char c = command_line[i];
    if (quoted) {
      if (c == '"') {
        quoted = false;
      } else {
        current.push_back(c);
      }
      continue;
    }
    if (c == '"') {
      quoted = true;
      has_token = true;
      continue;
    }
    if (c == ' ' || c == '\t') {
      if (has_token) {
        tokens.push_back(current);
        current.clear();
        has_token = false;
      }
      continue;
    }
    current.push_back(c);
    has_token = true;
  }
  if (has_token) tokens.push_back(current);
  return tokens;
}

unsigned long long file_size(std::string_view path) {
  const std::wstring wide = to_platform_path(path);
  WIN32_FILE_ATTRIBUTE_DATA data{};
  if (GetFileAttributesExW(wide.c_str(), GetFileExInfoStandard, &data) ==
      FALSE) {
    return 0;
  }
  return (static_cast<unsigned long long>(data.nFileSizeHigh) << 32) |
         data.nFileSizeLow;
}

std::string last_write_time(std::string_view path) {
  const std::wstring wide = to_platform_path(path);
  HANDLE handle = CreateFileW(wide.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE |
                                  FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                              nullptr);
  if (handle == INVALID_HANDLE_VALUE) return {};

  FILETIME created{};
  FILETIME accessed{};
  FILETIME write{};
  std::string out;
  if (GetFileTime(handle, &created, &accessed, &write) != FALSE) {
    SYSTEMTIME st{};
    if (FileTimeToSystemTime(&write, &st) != FALSE) {
      char buffer[32]{};
      std::snprintf(buffer, sizeof(buffer), "%04u-%02u-%02u %02u:%02u:%02u",
                    st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute,
                    st.wSecond);
      out = buffer;
    }
  }
  CloseHandle(handle);
  return out;
}

}  // namespace krypt::sys