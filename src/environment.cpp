// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Host environment queries (OS build data, console host, process image).

#include "krypt/system/environment.hpp"

#include <array>
#include <string>
#include <cstdio>
#include <string>
#include <vector>

#include <windows.h>

#include "krypt/common/strings.hpp"

namespace krypt::sys {
namespace {

// `RtlGetVersion` is the only API that reports the real build once a process
// is manifested for an older Windows version (GetVersionEx lies by design).
using RtlGetVersionFn = LONG(WINAPI*)(PRTL_OSVERSIONINFOW);

std::string read_registry_string(HKEY root, const wchar_t* sub_key,
                                 const wchar_t* value) {
  HKEY key = nullptr;
  if (RegOpenKeyExW(root, sub_key, 0, KEY_READ, &key) != ERROR_SUCCESS) {
    return {};
  }

  wchar_t buffer[512]{};
  DWORD size = sizeof(buffer);
  DWORD type = 0;
  const LSTATUS status =
      RegQueryValueExW(key, value, nullptr, &type,
                       reinterpret_cast<LPBYTE>(buffer), &size);
  RegCloseKey(key);

  if (status != ERROR_SUCCESS) return {};
  if (type == REG_SZ || type == REG_EXPAND_SZ) {
    return str::narrow(buffer);
  }
  if (type == REG_DWORD && size >= sizeof(DWORD)) {
    DWORD value_num = 0;
    std::memcpy(&value_num, buffer, sizeof(value_num));
    return std::to_string(value_num);
  }
  return {};
}

std::string os_version_number() {
  // Prefer the manifest-independent value if present, else the compat one.
  std::string value =
      read_registry_string(HKEY_LOCAL_MACHINE,
                           L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                           L"CurrentVersion");
  if (value.empty()) value = "10.0";
  return value;
}

}  // namespace

OsInfo query_os() {
  OsInfo info;
  info.version = os_version_number();
  info.current_build =
      read_registry_string(HKEY_LOCAL_MACHINE,
                           L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                           L"CurrentBuildNumber");
  info.ubr = read_registry_string(HKEY_LOCAL_MACHINE,
                                  L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                                  L"UBR");
  info.display_version =
      read_registry_string(HKEY_LOCAL_MACHINE,
                           L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                           L"DisplayVersion");
  info.edition = read_registry_string(
      HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
      L"EditionID");
  if (info.edition.empty()) {
    info.edition = read_registry_string(
        HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
        L"ProductName");
  }

  HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  if (ntdll != nullptr) {
    const auto rtl_get_version =
        reinterpret_cast<RtlGetVersionFn>(GetProcAddress(ntdll, "RtlGetVersion"));
    if (rtl_get_version != nullptr) {
      // `RtlGetVersion` fills OSVERSIONINFOEXW, the only flavour that also
      // reports the product type. Its `dwOSVersionInfoSize` selects the
      // layout, so set it to the EX size.
      OSVERSIONINFOEXW version{};
      version.dwOSVersionInfoSize = sizeof(version);
      if (rtl_get_version(reinterpret_cast<PRTL_OSVERSIONINFOW>(&version)) ==
          0) {
        info.version = std::to_string(version.dwMajorVersion) + "." +
                       std::to_string(version.dwMinorVersion) + "." +
                       std::to_string(version.dwBuildNumber);
        info.current_build = std::to_string(version.dwBuildNumber);
        info.server = version.wProductType != VER_NT_WORKSTATION;
        info.is_windows_11_or_newer = version.dwBuildNumber >= 22000;
      }
    }
  }

  // Marketing name. Windows 11 still reports product type 1 (workstation) but
  // hides behind build >= 22000.
  if (info.is_windows_11_or_newer) {
    info.marketing_name = "Windows 11 " + info.edition;
    if (!info.display_version.empty()) {
      info.marketing_name += " " + info.display_version;
    }
  } else if (info.version.rfind("10.0", 0) == 0) {
    info.marketing_name = "Windows 10 " + info.edition;
    if (!info.display_version.empty()) {
      info.marketing_name += " " + info.display_version;
    }
  } else {
    info.marketing_name = std::string("Windows ") + info.version +
                          (info.edition.empty() ? "" : " " + info.edition);
  }

  return info;
}

std::string console_host() {
  // Windows Terminal sets the WT_SESSION environment variable for panes.
  if (GetEnvironmentVariableW(L"WT_SESSION", nullptr, 0) != 0) {
    return "Windows Terminal";
  }
  wchar_t term[64] = {};
  if (GetEnvironmentVariableW(L"TERM_PROGRAM", term,
                              static_cast<DWORD>(std::size(term))) != 0) {
    return str::narrow(term);
  }
  return "Windows Console Host";
}
std::string current_image_name() {
  std::wstring path(MAX_PATH, L'\0');
  DWORD copied = GetModuleFileNameW(
      nullptr, path.data(), static_cast<DWORD>(path.size()));
  path.resize(copied != 0 ? copied : 0);

  const std::wstring::size_type slash = path.find_last_of(L"\\/");
  const std::wstring name =
      slash == std::wstring::npos ? path : path.substr(slash + 1);
  return str::narrow(name);
}

std::string cpp_dialect() {
#if defined(_MSVC_LANG)
  return "MSVC /std:c++" + std::to_string(_MSVC_LANG / 100);
#elif defined(__cplusplus)
  return "C++ standard " + std::to_string(__cplusplus / 100);
#else
  return "unknown";
#endif
}

}  // namespace krypt::sys