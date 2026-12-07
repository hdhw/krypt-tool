// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Authenticode certificate inspection. Everything is read-only: the file is
// decoded through CryptoAPI/CAPI2012, no trust decision is ever taken on the
// user's behalf and no import dialog is ever shown.

#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace krypt::sec {

enum class SignatureState {
  // The signature verifies, the chain is trusted and it is time valid.
  Valid,
  // A signature exists but the chain does not validate.
  Invalid,
  // A signature exists but its signing certificate has expired.
  Expired,
  // A signature exists but the root is not trusted on this machine.
  UntrustedRoot,
  // No signature is embedded in the file.
  NotSigned,
  // The state could not be determined.
  Unknown,
};

[[nodiscard]] const char* to_string(SignatureState state) noexcept;

// One X.509 certificate, flattened for reporting.
struct CertificateInfo {
  std::string subject;
  std::string issuer;
  std::string serial_number;
  std::string thumbprint_sha1;
  std::string thumbprint_sha256;
  std::string not_before;
  std::string not_after;
  std::string signature_algorithm;
  std::string public_key_algorithm;
  std::string key_size;      // "2048" or "" when not derivable
  std::string subject_key_id;
  std::string issuer_key_id;

  bool self_signed = false;
  bool time_valid = false;
  bool in_root_store = false;
  bool kernel_mode_eku = false;
  bool has_basic_constraints = false;
  bool has_enhanced_key_usage = false;

  // "code signing (1.3.6.1.4.1.311.10.3.6) ..." style list.
  std::vector<std::string> enhanced_key_usages;
};

// Full assessment of a file's signature.
struct SignatureReport {
  bool has_embedded_signature = false;

  // True when the file is signed but only through the catalog store (this is
  // how Windows ships its in-box drivers).
  bool catalog_signed = false;
  std::string catalog_file;

  SignatureState state = SignatureState::NotSigned;
  std::string state_detail;
  bool time_valid = false;

  // Signing certificate (chain leaf).
  CertificateInfo signer;

  // The whole chain, leaf first, root last.
  std::vector<CertificateInfo> chain;

  // Countersignature (RFC 3161 timestamp authority certificate).
  bool has_timestamp = false;
  CertificateInfo timestamp_authority;
  std::string timestamp_time;

  // Signing details.
  std::string digest_algorithm;
  std::string content_type;
  std::string signature_algorithm;

  // Interesting properties worth calling out.
  bool kernel_mode_eku = false;
  bool has_basic_constraints = false;
  bool has_enhanced_key_usage = false;

  // Human readable list of things to look at.
  std::vector<std::string> notes;
};

// Reads the embedded Authenticode signature of `path` and decodes every
// certificate it carries. Never prompts, never modifies the file.
[[nodiscard]] SignatureReport analyze(std::string_view path);

// Flattens a DER encoded certificate into a `CertificateInfo`. Used when the
// certificate comes from somewhere other than an embedded PKCS#7 message.
[[nodiscard]] CertificateInfo describe_encoded(const std::uint8_t* der,
                                               std::size_t size);

// Short answer used by the summary line: "valid", "invalid", "not signed".
[[nodiscard]] const char* summarize_state(SignatureState state) noexcept;

}  // namespace krypt::sec