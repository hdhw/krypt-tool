// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Access token introspection implementation. Everything here is read-only:
// no token duplication, no SeDebugPrivilege enabling, no self-elevation.

#include "krypt/system/privileges.hpp"

#include <memory>
#include <string>
#include <vector>

#include <windows.h>
#include <sddl.h>

#include "krypt/common/strings.hpp"

namespace krypt::sys {
namespace {

// Well known SIDs, resolved at runtime rather than through the
// `CreateWellKnownSid` variants to keep the code path single.
bool token_in_group(TOKEN_GROUPS* groups, const wchar_t* sid_string) {
  if (groups == nullptr || sid_string == nullptr) return false;

  PSID target = nullptr;
  if (ConvertStringSidToSidW(sid_string, &target) == FALSE) return false;

  bool found = false;
  for (DWORD i = 0; i < groups->GroupCount; ++i) {
    if (EqualSid(groups->Groups[i].Sid, target) != FALSE) {
      found = true;
      break;
    }
  }
  LocalFree(target);
  return found;
}

std::string sid_to_string(PSID sid) {
  LPWSTR raw = nullptr;
  if (ConvertSidToStringSidW(sid, &raw) == FALSE) return {};
  std::string out = str::narrow(raw);
  LocalFree(raw);
  return out;
}

IntegrityLevel classify_integrity(DWORD rid) {
  switch (static_cast<unsigned long>(rid)) {
    case SECURITY_MANDATORY_UNTRUSTED_RID: return IntegrityLevel::Untrusted;
    case SECURITY_MANDATORY_LOW_RID: return IntegrityLevel::Low;
    case SECURITY_MANDATORY_MEDIUM_RID: return IntegrityLevel::Medium;
    case SECURITY_MANDATORY_MEDIUM_PLUS_RID:
      return IntegrityLevel::MediumPlus;
    case SECURITY_MANDATORY_HIGH_RID: return IntegrityLevel::High;
    case SECURITY_MANDATORY_SYSTEM_RID: return IntegrityLevel::System;
    case SECURITY_MANDATORY_PROTECTED_PROCESS_RID:
      return IntegrityLevel::ProtectedProcess;
    default: return IntegrityLevel::Unknown;
  }
}

}  // namespace

const char* to_string(IntegrityLevel level) noexcept {
  switch (level) {
    case IntegrityLevel::Untrusted: return "untrusted";
    case IntegrityLevel::Low: return "low";
    case IntegrityLevel::Medium: return "medium";
    case IntegrityLevel::MediumPlus: return "medium+";
    case IntegrityLevel::High: return "high";
    case IntegrityLevel::System: return "system";
    case IntegrityLevel::ProtectedProcess: return "protected process";
    case IntegrityLevel::Unknown: return "unknown";
  }
  return "unknown";
}

TokenInfo query_process_token() {
  TokenInfo info;

  HANDLE token = nullptr;
  if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) == FALSE) {
    return info;
  }

  auto read_token = [&](TOKEN_INFORMATION_CLASS cls, std::vector<BYTE>& out) {
    DWORD needed = 0;
    if (GetTokenInformation(token, cls, nullptr, 0, &needed) != FALSE ||
        GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
      return;
    }
    out.resize(needed);
    if (GetTokenInformation(token, cls, out.data(), needed, &needed) ==
        FALSE) {
      out.clear();
    }
  };

  // TokenElevation: FALSE while the token is merely a member of the group.
  std::vector<BYTE> elevation;
  read_token(TokenElevation, elevation);
  if (!elevation.empty()) {
    const auto* value = reinterpret_cast<const TOKEN_ELEVATION*>(
        elevation.data());
    info.elevated = value->TokenIsElevated != 0;
  }

  // Group membership drives `administrator`. On a filtered (split) token both
  // checks matter, so the deny-only SID tells us the token was filtered.
  std::vector<BYTE> groups;
  read_token(TokenGroups, groups);
  if (!groups.empty()) {
    const auto* group_list = reinterpret_cast<const TOKEN_GROUPS*>(
        groups.data());
    info.administrator =
        token_in_group(const_cast<TOKEN_GROUPS*>(group_list),
                       L"S-1-5-32-544")  // BUILTIN\Administrators
        || token_in_group(const_cast<TOKEN_GROUPS*>(group_list),
                          L"S-1-5-18");    // SYSTEM
    info.uac_filtered = token_in_group(
        const_cast<TOKEN_GROUPS*>(group_list), L"S-1-16-8192");
  }

  // Mandatory label -> integrity level.
  std::vector<BYTE> label;
  read_token(TokenIntegrityLevel, label);
  if (!label.empty()) {
    const auto* mandatory = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(
        label.data());
    const auto* sub = GetSidSubAuthority(mandatory->Label.Sid,
                                         static_cast<DWORD>(0));
    if (sub != nullptr) {
      info.integrity = classify_integrity(*sub);
    }
  }

  // User principal for the report.
  std::vector<BYTE> user;
  read_token(TokenUser, user);
  if (!user.empty()) {
    const auto* owner = reinterpret_cast<const TOKEN_USER*>(user.data());
    info.user_sid = sid_to_string(owner->User.Sid);

    wchar_t name[256]{};
    wchar_t domain[256]{};
    DWORD name_size = 256;
    DWORD domain_size = 256;
    SID_NAME_USE use = SidTypeUnknown;
    if (LookupAccountSidW(nullptr, owner->User.Sid, name, &name_size, domain,
                          &domain_size, &use) != FALSE) {
      if (domain_size > 1 && domain[0] != L'\0') {
        info.user = str::narrow(domain) + "\\" + str::narrow(name);
      } else {
        info.user = str::narrow(name);
      }
    }
  }

  CloseHandle(token);
  return info;
}

std::string describe(const TokenInfo& token) {
  std::string out;

  if (token.administrator) {
    out += token.elevated ? "administrator, elevated" : "administrator, not elevated";
  } else {
    out += "standard user";
  }

  out += ", ";
  out += to_string(token.integrity);
  out += " integrity";

  if (token.uac_filtered) {
    out += ", UAC filtered";
  }
  if (!token.user.empty()) {
    out += " (";
    out += token.user;
    out += ")";
  }
  return out;
}

}  // namespace krypt::sys