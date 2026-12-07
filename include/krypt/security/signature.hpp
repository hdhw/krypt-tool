// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Trust evaluation through `WinVerifyTrust`. This is the only honest way to
// judge an Authenticode signature on Windows, because it is the routine the
// kernel itself consults: it resolves catalog-signed in-box drivers, follows
// the trusted publisher rules and honours enterprise policy.

#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "krypt/security/certificate.hpp"

namespace krypt::sec {

struct TrustResult {
  bool verified = false;
  SignatureState state = SignatureState::NotSigned;
  std::string state_detail;
  std::string issuer_error;

  // File signed through the system catalog store rather than embedded.
  bool catalog_signed = false;
  std::string catalog_path;
  std::string catalog_member_tag;

  // Signing certificate of the file (or of the catalog that covers it).
  CertificateInfo signer;

  // True when a timestamp countersignature was found in the signature.
  bool has_timestamp = false;
  std::string timestamp_time;
  CertificateInfo timestamp_authority;

  // Enumerated observations, rendered as notes by the reporting layer.
  std::vector<std::string> notes;
};

// Runs the generic verify policy on `path` with no UI and a bounded
// revocation check. The file is never modified.
[[nodiscard]] TrustResult verify(std::string_view path);

// Combines the two independent passes into one report:
//   * `embedded` is what the PKCS#7 inside the file carries (empty when the
//     file is signed by a catalog instead, which is how Windows ships its
//     in-box drivers);
//   * `trust` is what WinVerifyTrust decided, including the catalog path.
// The merged report is what the commands print, so the signer, the chain and
// the trust state always agree.
[[nodiscard]] SignatureReport merge(const SignatureReport& embedded,
                                    const TrustResult& trust);

// Translates a WinTrust/WinVerifyTrust HRESULT into the KRYPT vocabulary.
[[nodiscard]] SignatureState state_from_status(long status) noexcept;

[[nodiscard]] const char* error_hint(long status) noexcept;

}  // namespace krypt::sec