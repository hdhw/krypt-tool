// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Error formatting for the `Result<T>` type.

#include "krypt/common/error.hpp"

#include <windows.h>

#include "krypt/common/strings.hpp"

namespace krypt {

std::string Error::describe() const {
  std::string out = message;
  if (code.has_value()) {
    out += " (Win32 ";
    out += std::to_string(*code);

    wchar_t* buffer = nullptr;
    const DWORD written = FormatMessageW(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
            FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, *code, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);
    if (written != 0 && buffer != nullptr) {
      std::wstring text(buffer, written);
      LocalFree(buffer);
      // Trim the trailing CRLF and trailing spaces.
      while (!text.empty() && (text.back() == L'\n' || text.back() == L'\r' ||
                               text.back() == L' ')) {
        text.pop_back();
      }
      if (!text.empty()) out += ": " + str::narrow(text);
    }
    out += ")";
  }
  return out;
}

Error make_win32_error(const char* what) {
  const unsigned long code = GetLastError();
  std::string message = what;
  message += ": failed";
  return Error{std::move(message), code};
}

Error make_hresult_error(const char* what, long hr) {
  std::string message = what;
  message += ": failed";
  return Error{std::move(message), static_cast<unsigned long>(hr)};
}

}  // namespace krypt