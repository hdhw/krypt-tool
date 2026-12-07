// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Implementation of the dependency free formatting helpers declared in
// `common/strings.hpp`.

#include "krypt/common/strings.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>

#include <windows.h>

namespace krypt::str {
namespace {

constexpr char kHexDigits[] = "0123456789ABCDEF";

void append_hex_byte(std::string& out, unsigned char byte) {
  out.push_back(kHexDigits[(byte >> 4) & 0x0F]);
  out.push_back(kHexDigits[byte & 0x0F]);
}

}  // namespace

std::string to_hex(const void* data, std::size_t size, int group) {
  if (data == nullptr || size == 0) return {};

  const auto* bytes = static_cast<const unsigned char*>(data);
  std::string out;
  out.reserve(size * 3);

  for (std::size_t i = 0; i < size; ++i) {
    append_hex_byte(out, bytes[i]);
    const bool last = (i + 1) == size;
    if (!last && group > 1 && ((i + 1) % static_cast<std::size_t>(group)) == 0) {
      out.push_back(' ');
    }
  }
  return out;
}

std::string hex32(std::uint32_t value) {
  std::string out = "0x";
  out.reserve(10);
  for (int shift = 28; shift >= 0; shift -= 4) {
    out.push_back(kHexDigits[(value >> shift) & 0x0F]);
  }
  return out;
}

std::string hex64(std::uint64_t value) {
  std::string out = "0x";
  out.reserve(18);
  for (int shift = 60; shift >= 0; shift -= 4) {
    out.push_back(kHexDigits[(value >> shift) & 0x0F]);
  }
  return out;
}

std::string hex_dotted(std::uint32_t value, char separator) {
  std::string out;
  out.reserve(11);
  for (int shift = 24; shift >= 0; shift -= 8) {
    const auto byte = static_cast<unsigned char>((value >> shift) & 0xFF);
    const int hi = (byte >> 4) & 0x0F;
    const int lo = byte & 0x0F;
    out.push_back(kHexDigits[hi]);
    out.push_back(kHexDigits[lo]);
    if (shift != 0) out.push_back(separator);
  }
  return out;
}

std::string format_bytes(std::uint64_t bytes) {
  static constexpr std::string_view kUnits[] = {"B", "KiB", "MiB", "GiB", "TiB"};
  constexpr std::uint64_t kThreshold = 1024;

  double scaled = static_cast<double>(bytes);
  std::size_t unit = 0;
  while (scaled >= static_cast<double>(kThreshold) &&
         unit + 1 < std::size(kUnits)) {
    scaled /= static_cast<double>(kThreshold);
    ++unit;
  }

  char buffer[64]{};
  if (unit == 0) {
    std::snprintf(buffer, sizeof(buffer), "%llu %.*s",
                  static_cast<unsigned long long>(bytes),
                  static_cast<int>(std::size(kUnits[0])),
                  std::data(kUnits[0]));
  } else {
    std::snprintf(buffer, sizeof(buffer), "%.2f %.*s", scaled,
                  static_cast<int>(kUnits[unit].length()),
                  std::data(kUnits[unit]));
  }
  return buffer;
}

std::string format_number(std::uint64_t value) {
  std::string digits = std::to_string(value);
  std::string out;
  out.reserve(digits.size() + digits.size() / 3);

  std::size_t seen = 0;
  for (auto it = digits.rbegin(); it != digits.rend(); ++it) {
    if (seen > 0 && (seen % 3) == 0) out.push_back(',');
    out.push_back(*it);
    ++seen;
  }
  std::reverse(out.begin(), out.end());
  return out;
}

std::string format_timestamp_utc(std::uint32_t unix_seconds) {
  // The PE COFF header stores a 32-bit seconds-since-epoch value which lands
  // in 1970..2106. Zero means "not stamped" and is reported as such.
  if (unix_seconds == 0) return "not stamped (0)";

  const auto seconds = static_cast<std::int64_t>(unix_seconds);
  const auto filetime =
      static_cast<std::uint64_t>(seconds * 10000000LL + 116444736000000000LL);

  FILETIME ft{};
  ft.dwLowDateTime = static_cast<unsigned long>(filetime & 0xFFFFFFFFULL);
  ft.dwHighDateTime = static_cast<unsigned long>(filetime >> 32);
  SYSTEMTIME st{};
  if (FileTimeToSystemTime(&ft, &st) == FALSE) return "invalid";

  char buffer[40]{};
  std::snprintf(buffer, sizeof(buffer), "%04u-%02u-%02u %02u:%02u:%02u UTC",
                st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
  return buffer;
}

std::string format_filetime(std::uint64_t filetime) {
  if (filetime == 0 || filetime > 0x7FFFFFFFFFFFFFFFULL) return "n/a";

  FILETIME ft{};
  ft.dwLowDateTime = static_cast<unsigned long>(filetime & 0xFFFFFFFFULL);
  ft.dwHighDateTime = static_cast<unsigned long>(filetime >> 32);
  SYSTEMTIME st{};
  if (FileTimeToSystemTime(&ft, &st) == FALSE) return "invalid";

  char buffer[40]{};
  std::snprintf(buffer, sizeof(buffer), "%04u-%02u-%02u %02u:%02u:%02u UTC",
                st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
  return buffer;
}

std::string to_lower(std::string_view text) {
  std::string out(text);
  std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) {
    return static_cast<char>((c >= 'A' && c <= 'Z') ? c + 32 : c);
  });
  return out;
}

std::string to_upper(std::string_view text) {
  std::string out(text);
  std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) {
    return static_cast<char>((c >= 'a' && c <= 'z') ? c - 32 : c);
  });
  return out;
}

std::string trim(std::string_view text) {
  const auto is_space = [](unsigned char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' ||
           c == '\f';
  };
  std::size_t begin = 0;
  std::size_t end = text.size();
  while (begin < end && is_space(static_cast<unsigned char>(text[begin]))) {
    ++begin;
  }
  while (end > begin && is_space(static_cast<unsigned char>(text[end - 1]))) {
    --end;
  }
  return std::string(text.substr(begin, end - begin));
}

std::vector<std::string> split(std::string_view text, char delimiter) {
  std::vector<std::string> parts;
  std::size_t start = 0;
  for (std::size_t i = 0; i <= text.size(); ++i) {
    if (i == text.size() || text[i] == delimiter) {
      parts.emplace_back(text.substr(start, i - start));
      start = i + 1;
    }
  }
  return parts;
}

std::wstring widen(std::string_view utf8) {
  if (utf8.empty()) return {};
  const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(),
                                       static_cast<int>(utf8.size()), nullptr,
                                       0);
  if (size <= 0) {
    // Not valid UTF-8, fall back to a permissive conversion.
    const int fallback =
        MultiByteToWideChar(CP_ACP, 0, utf8.data(),
                            static_cast<int>(utf8.size()), nullptr, 0);
    if (fallback <= 0) return {};
    std::wstring out(static_cast<std::size_t>(fallback), L'\0');
    MultiByteToWideChar(CP_ACP, 0, utf8.data(),
                        static_cast<int>(utf8.size()), out.data(), fallback);
    return out;
  }
  std::wstring out(static_cast<std::size_t>(size), L'\0');
  MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(),
                      static_cast<int>(utf8.size()), out.data(), size);
  return out;
}

std::string narrow(std::wstring_view utf16) {
  if (utf16.empty()) return {};
  const int size = WideCharToMultiByte(CP_UTF8, 0, utf16.data(),
                                       static_cast<int>(utf16.size()),
                                       nullptr, 0, nullptr, nullptr);
  if (size <= 0) return {};
  std::string out(static_cast<std::size_t>(size), '\0');
  WideCharToMultiByte(CP_UTF8, 0, utf16.data(), static_cast<int>(utf16.size()),
                      out.data(), size, nullptr, nullptr);
  return out;
}

bool equals_ignore_case(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) return false;
  for (std::size_t i = 0; i < a.size(); ++i) {
    const auto ca = static_cast<unsigned char>(a[i]);
    const auto cb = static_cast<unsigned char>(b[i]);
    const auto la = static_cast<unsigned char>((ca >= 'A' && ca <= 'Z')
                                                   ? ca + 32
                                                   : ca);
    const auto lb = static_cast<unsigned char>((cb >= 'A' && cb <= 'Z')
                                                   ? cb + 32
                                                   : cb);
    if (la != lb) return false;
  }
  return true;
}

std::string from_cstring(const wchar_t* text) {
  if (text == nullptr) return {};
  std::wstring_view view(text);
  while (!view.empty() && view.back() == L'\0') view.remove_suffix(1);
  return narrow(view);
}

std::string guid_string(const unsigned char* bytes, std::size_t size) {
  // Canonical form of a 16 byte little endian GUID:
  //   DWORD WORD WORD BYTE BYTE[6]
  if (bytes == nullptr || size < 16) return "n/a";

  std::uint32_t part1 = 0;
  std::uint16_t part2 = 0;
  std::uint16_t part3 = 0;
  std::memcpy(&part1, bytes, 4);
  std::memcpy(&part2, bytes + 4, 2);
  std::memcpy(&part3, bytes + 6, 2);

  char buffer[48]{};
  std::snprintf(buffer, sizeof(buffer),
                "%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X", part1,
                part2, part3, bytes[8], bytes[9], bytes[10], bytes[11],
                bytes[12], bytes[13], bytes[14], bytes[15]);
  return buffer;
}

}  // namespace krypt::str