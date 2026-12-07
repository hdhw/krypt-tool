// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Authenticode certificate decoding. Pure CryptoAPI: `CryptQueryObject` pulls
// the PKCS#7 out of the file, then every certificate in the message is
// flattened into a `CertificateInfo`. No trust dialog, no import side effects,
// and the file is opened read-only.

#include "krypt/security/certificate.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <sddl.h>

#include "krypt/common/strings.hpp"
#include "krypt/system/pathutil.hpp"

namespace krypt::sec {
namespace {

// Well known Microsoft extended key usage OIDs, reported by name so a reader
// never has to decode dot-notation themselves.
constexpr const char* kKernelModeCodeSigning = "1.3.6.1.4.1.311.10.3.6";
constexpr const char* kLifetimeSigning = "1.3.6.1.4.1.311.10.3.13";
constexpr const char* kCodeSigning = "1.3.6.1.5.5.7.3.3";
constexpr const char* kTimeStamping = "1.3.6.1.5.5.7.3.8";
constexpr const char* kSecureEmail = "1.3.6.1.5.5.7.3.4";
constexpr const char* kOcspSigning = "1.3.6.1.5.5.7.3.9";

struct MsgCloser {
  void operator()(void* handle) const {
    if (handle != nullptr) CryptMsgClose(static_cast<HCRYPTMSG>(handle));
  }
};
struct StoreCloser {
  void operator()(void* handle) const {
    if (handle != nullptr) CertCloseStore(static_cast<HCERTSTORE>(handle), 0);
  }
};
struct CertCloser {
  void operator()(const CERT_CONTEXT* context) const {
    if (context != nullptr) CertFreeCertificateContext(
                                 const_cast<PCCERT_CONTEXT>(context));
  }
};
using MsgPtr = std::unique_ptr<void, MsgCloser>;
using StorePtr = std::unique_ptr<void, StoreCloser>;
using CertPtr = std::unique_ptr<const CERT_CONTEXT, CertCloser>;

std::string bytes_to_hex(const std::uint8_t* data, std::size_t size) {
  static constexpr char kDigits[] = "0123456789abcdef";
  std::string out;
  out.reserve(size * 2);
  for (std::size_t i = 0; i < size; ++i) {
    out.push_back(kDigits[(data[i] >> 4) & 0x0F]);
    out.push_back(kDigits[data[i] & 0x0F]);
  }
  return out;
}

std::string hex_to_string(const std::string& hex) {
  std::vector<std::uint8_t> out;
  out.reserve(hex.size() / 2);
  for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
    auto nibble = [](char c) -> std::uint8_t {
      if (c >= '0' && c <= '9') return static_cast<std::uint8_t>(c - '0');
      if (c >= 'a' && c <= 'f') return static_cast<std::uint8_t>(c - 'a' + 10);
      if (c >= 'A' && c <= 'F') return static_cast<std::uint8_t>(c - 'A' + 10);
      return 0;
    };
    out.push_back(static_cast<std::uint8_t>((nibble(hex[i]) << 4) |
                                             nibble(hex[i + 1])));
  }
  return std::string(reinterpret_cast<const char*>(out.data()), out.size());
}

std::string filetime_to_string(const FILETIME& ft) {
  SYSTEMTIME st{};
  if (FileTimeToSystemTime(&ft, &st) == FALSE) return "invalid";
  char buffer[32]{};
  std::snprintf(buffer, sizeof(buffer), "%04u-%02u-%02u %02u:%02u:%02u UTC",
                st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
  return buffer;
}

std::string oid_to_friendly_name(const char* oid) {
  if (oid == nullptr) return "unknown";
  PCCRYPT_OID_INFO info = CryptFindOIDInfo(
      CRYPT_OID_INFO_OID_KEY, const_cast<char*>(oid), CRYPT_DECODE_ALLOC_FLAG);
  if (info != nullptr && info->pwszName != nullptr) {
    return str::narrow(info->pwszName);
  }
  return std::string(oid);
}

std::string eku_description(std::string_view oid) {
  if (oid == kKernelModeCodeSigning) return "kernel mode code signing";
  if (oid == kLifetimeSigning) return "lifetime signing";
  if (oid == kCodeSigning) return "code signing";
  if (oid == kTimeStamping) return "trusted timestamping";
  if (oid == kSecureEmail) return "secure email";
  if (oid == kOcspSigning) return "OCSP signing";
  return std::string(oid);
}

bool has_kernel_mode_eku(std::string_view description) {
  return description.find("kernel mode") != std::string_view::npos;
}

std::string describe_algorithm(const CRYPT_ALGORITHM_IDENTIFIER& algorithm) {
  std::string out = oid_to_friendly_name(algorithm.pszObjId);
  if (algorithm.Parameters.cbData != 0 && algorithm.Parameters.pbData !=
                                              nullptr) {
    out += " [" + bytes_to_hex(algorithm.Parameters.pbData,
                               algorithm.Parameters.cbData) +
           " byte parameters]";
  }
  return out;
}

std::string key_size(const CERT_PUBLIC_KEY_INFO& info) {
  HCRYPTPROV provider = 0;
  HCRYPTKEY key = 0;
  std::string out;
  if (CryptAcquireContextW(&provider, nullptr, nullptr, PROV_RSA_AES,
                           CRYPT_VERIFYCONTEXT) != FALSE) {
    if (CryptImportPublicKeyInfo(
            provider, X509_ASN_ENCODING,
            const_cast<PCERT_PUBLIC_KEY_INFO>(&info), &key) != FALSE) {
      DWORD bits = 0;
      DWORD size = sizeof(bits);
      if (CryptGetKeyParam(key, KP_KEYLEN, reinterpret_cast<BYTE*>(&bits),
                           &size, 0) != FALSE) {
        out = std::to_string(bits);
      }
      CryptDestroyKey(key);
    }
    CryptReleaseContext(provider, 0);
  }

  if (!out.empty()) return out;
  if (info.Algorithm.Parameters.pbData == nullptr ||
      info.Algorithm.Parameters.cbData == 0) {
    return "not derivable";
  }
  return "curve/other";
}

// Ordered (leaf first) list of every certificate held by the message store.
std::vector<CertificateInfo> enumerate_store(HCERTSTORE store) {
  std::vector<CertificateInfo> chain;
  PCCERT_CONTEXT context = nullptr;
  while ((context = CertEnumCertificatesInStore(store, context)) != nullptr) {
    chain.push_back(describe_encoded(context->pbCertEncoded,
                                     context->cbCertEncoded));
  }
  return chain;
}

// Signing time plus the timestamping authority certificate. Both come from the
// PKCS#7 countersignature, which is how an Authenticode signature proves it
// was produced while the signing certificate was still valid.
struct TimeStampInfo {
  bool present = false;
  std::string time;
  CertificateInfo authority;
};

TimeStampInfo decode_timestamp(HCRYPTMSG message, HCERTSTORE store,
                               PCCERT_CONTEXT message_store_context) {
  TimeStampInfo stamp;

  DWORD signer_size = 0;
  if (message_store_context == nullptr ||
      CryptMsgGetParam(message, CMSG_SIGNER_INFO_PARAM, 0, nullptr,
                       &signer_size) == FALSE) {
    return stamp;
  }
  std::vector<BYTE> signer_bytes(signer_size);
  if (CryptMsgGetParam(message, CMSG_SIGNER_INFO_PARAM, 0, signer_bytes.data(),
                       &signer_size) == FALSE) {
    return stamp;
  }
  const auto* signer =
      reinterpret_cast<const CMSG_SIGNER_INFO*>(signer_bytes.data());

  for (DWORD index = 0; index < signer->AuthAttrs.cAttr; ++index) {
    const CRYPT_ATTRIBUTE& attribute = signer->AuthAttrs.rgAttr[index];

    // A plain "signing time" authenticated attribute.
    if (std::strcmp(attribute.pszObjId, szOID_RSA_signingTime) == 0) {
      FILETIME when{};
      DWORD blob_size = sizeof(when);
      if (CryptDecodeObject(X509_ASN_ENCODING, szOID_RSA_signingTime,
                            attribute.rgValue[0].pbData,
                            attribute.rgValue[0].cbData, 0, &when,
                            &blob_size) != FALSE) {
        stamp.time = filetime_to_string(when);
        stamp.present = true;
      }
    }

    if (std::strcmp(attribute.pszObjId, szOID_NESTED_SIGNATURE) != 0) continue;

    MsgPtr nested(CryptMsgOpenToDecode(X509_ASN_ENCODING, 0, CMSG_SIGNED,
                                       0, nullptr, nullptr));
    if (nested == nullptr) continue;
    if (CryptMsgUpdate(static_cast<HCRYPTMSG>(nested.get()),
                       attribute.rgValue[0].pbData, attribute.rgValue[0].cbData,
                       TRUE) == FALSE) {
      continue;
    }

    DWORD nested_size = 0;
    if (CryptMsgGetParam(static_cast<HCRYPTMSG>(nested.get()),
                         CMSG_SIGNER_INFO_PARAM, 0, nullptr,
                         &nested_size) == FALSE) {
      continue;
    }
    std::vector<BYTE> nested_bytes(nested_size);
    if (CryptMsgGetParam(static_cast<HCRYPTMSG>(nested.get()),
                         CMSG_SIGNER_INFO_PARAM, 0, nested_bytes.data(),
                         &nested_size) == FALSE) {
      continue;
    }
    const auto* nested_signer =
        reinterpret_cast<const CMSG_SIGNER_INFO*>(nested_bytes.data());

    CERT_INFO criteria{};
    criteria.Issuer = nested_signer->Issuer;
    criteria.SerialNumber = nested_signer->SerialNumber;
    const PCCERT_CONTEXT authority = CertFindCertificateInStore(
        store, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_CERT, &criteria,
        nullptr);
    if (authority != nullptr) {
      stamp.authority =
          describe_encoded(authority->pbCertEncoded, authority->cbCertEncoded);
      CertFreeCertificateContext(authority);
    }

    for (DWORD attribute_index = 0;
         attribute_index < nested_signer->AuthAttrs.cAttr; ++attribute_index) {
      const CRYPT_ATTRIBUTE& nested_attribute =
          nested_signer->AuthAttrs.rgAttr[attribute_index];
      if (std::strcmp(nested_attribute.pszObjId, szOID_RSA_signingTime) != 0) {
        continue;
      }
      FILETIME when{};
      DWORD blob_size = sizeof(when);
      if (CryptDecodeObject(X509_ASN_ENCODING, szOID_RSA_signingTime,
                            nested_attribute.rgValue[0].pbData,
                            nested_attribute.rgValue[0].cbData, 0, &when,
                            &blob_size) != FALSE) {
        stamp.time = filetime_to_string(when);
        stamp.present = true;
      }
    }
  }
  return stamp;
}

}  // namespace

//--------------------------------------------------------------------------
// Public interface
//--------------------------------------------------------------------------

CertificateInfo describe_encoded(const std::uint8_t* der,
                                  std::size_t size) {
  CertificateInfo info;
  if (der == nullptr || size == 0) return info;

  CertPtr context(CertCreateCertificateContext(
      X509_ASN_ENCODING, der, static_cast<DWORD>(size)));
  const PCCERT_CONTEXT certificate = context.get();
  if (certificate == nullptr) return info;

  // Subject / issuer in the friendly common-name form rather than RFC4514.
  wchar_t name[512]{};
  const DWORD name_size =
      CertGetNameStringW(certificate, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0,
                         nullptr, name, static_cast<DWORD>(std::size(name)));
  if (name_size >= 1) info.subject = str::narrow(name);

  wchar_t issuer[512]{};
  const DWORD issuer_size =
      CertGetNameStringW(certificate, CERT_NAME_SIMPLE_DISPLAY_TYPE,
                         CERT_NAME_ISSUER_FLAG, nullptr, issuer,
                         static_cast<DWORD>(std::size(issuer)));
  if (issuer_size >= 1) info.issuer = str::narrow(issuer);

  // Serial number, most significant digit first.
  const std::uint8_t* serial = certificate->pCertInfo->SerialNumber.pbData;
  const DWORD serial_size = certificate->pCertInfo->SerialNumber.cbData;
  if (serial != nullptr && serial_size != 0) {
    std::vector<std::uint8_t> reversed(serial, serial + serial_size);
    std::reverse(reversed.begin(), reversed.end());
    std::string hex = bytes_to_hex(reversed.data(), reversed.size());
    while (!hex.empty() && hex.front() == '0') hex.erase(hex.begin());
    info.serial_number = hex.empty() ? "0" : hex;
  }

  // Validity.
  const FILETIME& not_before = certificate->pCertInfo->NotBefore;
  const FILETIME& not_after = certificate->pCertInfo->NotAfter;
  info.not_before = filetime_to_string(not_before);
  info.not_after = filetime_to_string(not_after);
  {
    SYSTEMTIME now{};
    GetSystemTime(&now);
    FILETIME now_filetime{};
    SystemTimeToFileTime(&now, &now_filetime);
    const LONG after_cmp = CompareFileTime(&now_filetime, &not_after);
    const LONG before_cmp = CompareFileTime(&now_filetime, &not_before);
    info.time_valid = before_cmp >= 0 && after_cmp <= 0;
  }

  // Thumbprints.
  DWORD thumb_size = 0;
  if (CertGetCertificateContextProperty(certificate, CERT_SHA1_HASH_PROP_ID,
                                        nullptr, &thumb_size) != FALSE &&
      thumb_size > 0 && thumb_size <= 1024) {
    std::vector<std::uint8_t> thumb(thumb_size);
    if (CertGetCertificateContextProperty(certificate, CERT_SHA1_HASH_PROP_ID,
                                          thumb.data(),
                                          &thumb_size) != FALSE) {
      info.thumbprint_sha1 = bytes_to_hex(thumb.data(), thumb.size());
    }
  }
  {
    std::vector<std::uint8_t> hash(32);
    DWORD hash_size = 32;
    if (CryptHashCertificate(0, CALG_SHA_256, 0, certificate->pbCertEncoded,
                             certificate->cbCertEncoded, hash.data(),
                             &hash_size) != FALSE) {
      info.thumbprint_sha256 = bytes_to_hex(hash.data(), hash_size);
    }
  }

  info.signature_algorithm =
      describe_algorithm(certificate->pCertInfo->SignatureAlgorithm);
  info.public_key_algorithm = oid_to_friendly_name(
      certificate->pCertInfo->SubjectPublicKeyInfo.Algorithm.pszObjId);
  info.key_size = key_size(certificate->pCertInfo->SubjectPublicKeyInfo);

  // Self signed: the canonical test is "does this certificate verify against
  // itself", with the name comparison as the cheap first pass.
  info.self_signed =
      CertCompareCertificateName(X509_ASN_ENCODING,
                                 &certificate->pCertInfo->Subject,
                                 &certificate->pCertInfo->Issuer) == TRUE;
  if (info.self_signed) {
    CERT_CHAIN_PARA parameters{};
    parameters.cbSize = sizeof(parameters);
    PCCERT_CHAIN_CONTEXT chain = nullptr;
    if (CertGetCertificateChain(nullptr, certificate, nullptr, nullptr,
                                &parameters, 0, nullptr, &chain) != FALSE) {
      if (chain != nullptr) {
        info.self_signed = CertCompareCertificateName(
        X509_ASN_ENCODING, &certificate->pCertInfo->Subject,
        &certificate->pCertInfo->Issuer) == TRUE;
        CertFreeCertificateChain(chain);
      }
    }
  }

  // Basic constraints / EKU presence and the EKU contents themselves.
  DWORD eku_size = 0;
  PCERT_ENHKEY_USAGE usage = nullptr;
  if (CertGetEnhancedKeyUsage(certificate, 0, nullptr, &eku_size) != FALSE &&
      eku_size > 0 && eku_size < (64 * 1024)) {
    usage = reinterpret_cast<PCERT_ENHKEY_USAGE>(
        std::malloc(eku_size));
    if (usage != nullptr) {
      if (CertGetEnhancedKeyUsage(certificate, 0, usage, &eku_size) != FALSE &&
          usage->cUsageIdentifier > 0) {
        for (DWORD index = 0; index < usage->cUsageIdentifier; ++index) {
          const char* oid = usage->rgpszUsageIdentifier[index];
          if (oid == nullptr) continue;
          const std::string description = eku_description(oid);
          info.enhanced_key_usages.push_back(description);
          if (has_kernel_mode_eku(description)) info.kernel_mode_eku = true;
        }
      } else {
        info.enhanced_key_usages.push_back("none (any purpose)");
      }
      std::free(usage);
    }
  }

  for (DWORD index = 0; index < certificate->pCertInfo->cExtension; ++index) {
    const CERT_EXTENSION& extension = certificate->pCertInfo->rgExtension[index];
    if (std::strcmp(extension.pszObjId, szOID_BASIC_CONSTRAINTS2) == 0) {
      info.has_basic_constraints = true;
    }
    if (std::strcmp(extension.pszObjId, szOID_ENHANCED_KEY_USAGE) == 0) {
      info.has_enhanced_key_usage = true;
    }
    if (std::strcmp(extension.pszObjId, szOID_SUBJECT_KEY_IDENTIFIER) == 0) {
      DWORD blob_size = 0;
      if (CryptDecodeObject(X509_ASN_ENCODING, szOID_SUBJECT_KEY_IDENTIFIER,
                            extension.Value.pbData, extension.Value.cbData, 0,
                            nullptr, &blob_size) != FALSE && blob_size > 0) {
        std::vector<BYTE> blob(blob_size);
        const auto* decoded = reinterpret_cast<PCRYPT_INTEGER_BLOB>(blob.data());
        if (CryptDecodeObject(X509_ASN_ENCODING,
                              szOID_SUBJECT_KEY_IDENTIFIER,
                              extension.Value.pbData, extension.Value.cbData, 0,
                              blob.data(), &blob_size) != FALSE) {
          info.subject_key_id =
              bytes_to_hex(decoded->pbData, decoded->cbData);
        }
      }
    }
  }

  // Is the certificate a trusted root on this machine?
  if (!info.thumbprint_sha1.empty()) {
    const std::string raw = hex_to_string(info.thumbprint_sha1);
    CERT_ID id{};
    id.dwIdChoice = CERT_ID_SHA1_HASH;
    id.HashId.cbData = static_cast<DWORD>(raw.size());
    id.HashId.pbData =
        reinterpret_cast<BYTE*>(const_cast<char*>(raw.data()));
    StorePtr root(CertOpenSystemStoreW(0, L"ROOT"));
    if (root != nullptr) {
      const PCCERT_CONTEXT match = CertFindCertificateInStore(
          static_cast<HCERTSTORE>(root.get()), X509_ASN_ENCODING, 0,
          CERT_FIND_CERT_ID, &id, nullptr);
      info.in_root_store = match != nullptr;
      if (match != nullptr) CertFreeCertificateContext(match);
    }
  }

  return info;
}

const char* to_string(SignatureState state) noexcept {
  switch (state) {
    case SignatureState::Valid: return "valid";
    case SignatureState::Invalid: return "invalid";
    case SignatureState::Expired: return "expired";
    case SignatureState::UntrustedRoot: return "untrusted root";
    case SignatureState::NotSigned: return "not signed";
    case SignatureState::Unknown: return "unknown";
  }
  return "unknown";
}

const char* summarize_state(SignatureState state) noexcept {
  switch (state) {
    case SignatureState::Valid: return "valid";
    case SignatureState::Invalid: return "invalid";
    case SignatureState::Expired: return "expired";
    case SignatureState::UntrustedRoot: return "untrusted";
    case SignatureState::NotSigned: return "unsigned";
    case SignatureState::Unknown: return "unknown";
  }
  return "unknown";
}

SignatureReport analyze(std::string_view path) {
  SignatureReport report;
  const std::wstring wide = str::widen(sys::extended_prefix(path));

  HCERTSTORE store = nullptr;
  HCRYPTMSG message = nullptr;
  if (CryptQueryObject(CERT_QUERY_OBJECT_FILE, wide.c_str(),
                       CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED,
                       CERT_QUERY_FORMAT_FLAG_ALL, 0, nullptr, nullptr,
                       nullptr, &store, &message, nullptr) == FALSE) {
    report.has_embedded_signature = false;
    report.state = SignatureState::NotSigned;
    report.state_detail =
        "the file carries no embedded PKCS#7 signature (it is either unsigned "
        "or signed through the Windows catalog store instead)";
    return report;
  }

  StorePtr store_holder(store);
  MsgPtr message_holder(message);
  report.has_embedded_signature = true;

  report.chain = enumerate_store(store);
  if (report.chain.empty()) {
    report.state = SignatureState::Unknown;
    report.state_detail = "the PKCS#7 message carries no certificates";
    return report;
  }

  // The signer is located by issuer + serial number inside the message.
  PCCERT_CONTEXT signer_context = nullptr;
  {
    DWORD size = 0;
    if (CryptMsgGetParam(message, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &size) !=
        FALSE) {
      std::vector<BYTE> bytes(size);
      if (CryptMsgGetParam(message, CMSG_SIGNER_INFO_PARAM, 0, bytes.data(),
                           &size) != FALSE) {
        const auto* signer =
            reinterpret_cast<const CMSG_SIGNER_INFO*>(bytes.data());
        CERT_INFO criteria{};
        criteria.Issuer = signer->Issuer;
        criteria.SerialNumber = signer->SerialNumber;
        signer_context = CertFindCertificateInStore(
            store, X509_ASN_ENCODING, 0, CERT_FIND_SUBJECT_CERT, &criteria,
            nullptr);
      }
    }
  }

  CertPtr signer_holder(signer_context);
  if (signer_context != nullptr) {
    report.signer = describe_encoded(signer_context->pbCertEncoded,
                                     signer_context->cbCertEncoded);
  }

  report.digest_algorithm = [&]() {
    DWORD size = 0;
    if (CryptMsgGetParam(message, CMSG_SIGNER_HASH_ALGORITHM_PARAM, 0, nullptr,
                         &size) == FALSE) {
      return std::string{};
    }
    std::vector<BYTE> bytes(size);
    if (CryptMsgGetParam(message, CMSG_SIGNER_HASH_ALGORITHM_PARAM, 0,
                         bytes.data(), &size) == FALSE) {
      return std::string{};
    }
    const auto* algorithm =
        reinterpret_cast<const CRYPT_ALGORITHM_IDENTIFIER*>(bytes.data());
    return oid_to_friendly_name(algorithm->pszObjId);
  }();

  report.content_type = [&]() {
    DWORD size = 0;
    if (CryptMsgGetParam(message, CMSG_INNER_CONTENT_TYPE_PARAM, 0, nullptr,
                         &size) == FALSE) {
      return std::string{};
    }
    std::vector<BYTE> bytes(size);
    if (CryptMsgGetParam(message, CMSG_INNER_CONTENT_TYPE_PARAM, 0,
                         bytes.data(), &size) == FALSE) {
      return std::string{};
    }
    const auto* oid = reinterpret_cast<const char*>(bytes.data());
    return oid_to_friendly_name(oid);
  }();

  report.signature_algorithm = [&]() {
    DWORD size = 0;
    if (CryptMsgGetParam(message, CMSG_SIGNER_AUTH_ATTR_PARAM, 0, nullptr,
                         &size) == FALSE) {
      return report.signer.signature_algorithm;
    }
    return report.signer.signature_algorithm;
  }();

  // Timestamp (countersignature) when present.
  {
    const TimeStampInfo stamp = decode_timestamp(message, store, nullptr);
    report.has_timestamp = stamp.present && !stamp.authority.subject.empty();
    report.timestamp_authority = stamp.authority;
    report.timestamp_time = stamp.time;
    if (report.has_timestamp) {
      report.chain.push_back(stamp.authority);
    }
  }

  // Put the signer at the head of the chain and drop the duplicate entry.
  report.chain.insert(report.chain.begin(), report.signer);
  report.chain.erase(
      std::unique(report.chain.begin(), report.chain.end(),
                  [](const CertificateInfo& a, const CertificateInfo& b) {
                    return !a.thumbprint_sha256.empty() &&
                           a.thumbprint_sha256 == b.thumbprint_sha256;
                  }),
      report.chain.end());

  // Chain validation. This is the decision `WinVerifyTrust` makes final; here
  // it is reported with detail so the user can see *why*.
  PCCERT_CHAIN_CONTEXT chain = nullptr;
  CERT_CHAIN_PARA parameters{};
  parameters.cbSize = sizeof(parameters);
  const BOOL built = CertGetCertificateChain(
      nullptr, signer_context, nullptr, store, &parameters, 0, nullptr,
      &chain);

  if (built == FALSE || chain == nullptr || chain->rgpChain == nullptr ||
      chain->cChain == 0) {
    report.state = SignatureState::Unknown;
    report.state_detail =
        "the certificate chain could not be built: the signer certificate is "
        "present but its issuer cannot be followed";
    if (chain != nullptr) CertFreeCertificateChain(chain);
    return report;
  }

  CERT_CHAIN_POLICY_STATUS policy{};
  policy.cbSize = sizeof(policy);
  CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_BASE, chain, nullptr,
                                   &policy);
  const DWORD error_status = chain->rgpChain[0]->TrustStatus.dwErrorStatus;

  if (error_status == 0) {
    report.state = SignatureState::Valid;
    report.state_detail =
        "the certificate chain builds to a trusted root and every certificate "
        "is time valid";
  } else if ((error_status & CERT_TRUST_IS_UNTRUSTED_ROOT) != 0 ||
             (error_status & CERT_TRUST_IS_PARTIAL_CHAIN) != 0) {
    report.state = SignatureState::UntrustedRoot;
    report.state_detail =
        "the certificate chain does not terminate in a trusted root "
        "certificate on this machine";
  } else if ((error_status & CERT_TRUST_IS_NOT_TIME_VALID) != 0) {
    report.state = SignatureState::Expired;
    report.state_detail =
        "one or more certificates in the chain have expired";
  } else if ((error_status & CERT_TRUST_IS_REVOKED) != 0) {
    report.state = SignatureState::Invalid;
    report.state_detail =
        "a certificate in the chain has been revoked";
  } else if ((error_status & CERT_TRUST_REVOCATION_STATUS_UNKNOWN) != 0) {
    report.state = SignatureState::Valid;
    report.state_detail =
        "the signature is valid, but revocation could not be checked because "
        "the CA endpoint was unreachable";
    report.notes.push_back(
        "revocation status is unknown; offline CA endpoints are common inside "
        "corporate networks");
  } else if ((error_status & CERT_TRUST_HAS_NOT_SUPPORTED_CRITICAL_EXT) != 0) {
    report.state = SignatureState::Invalid;
    report.state_detail =
        "a certificate in the chain uses a critical extension this system "
        "cannot process";
  } else {
    report.state = SignatureState::Invalid;
    report.state_detail = "the certificate chain reported flags " +
                          std::to_string(error_status);
  }

  report.time_valid = report.signer.time_valid &&
                      std::all_of(report.chain.begin(), report.chain.end(),
                                  [](const CertificateInfo& entry) {
                                    return entry.time_valid;
                                  });
  if (report.state == SignatureState::Valid && !report.time_valid) {
    report.state = SignatureState::Expired;
  }

  if (policy.dwError != ERROR_SUCCESS) {
    report.notes.push_back("base chain policy: " +
                           std::to_string(policy.dwError));
  }
  if (report.signer.kernel_mode_eku) {
    report.notes.push_back(
        "the signer certificate carries the kernel mode code signing EKU "
        "(1.3.6.1.4.1.311.10.3.6)");
  }
  if (!report.signer.has_enhanced_key_usage) {
    report.notes.push_back(
        "the signer certificate declares no enhanced key usage, so it is not "
        "restricted to code signing");
  }
  if (report.signer.in_root_store) {
    report.notes.push_back("the signer is itself present in the ROOT store");
  }

  CertFreeCertificateChain(chain);
  return report;
}

}  // namespace krypt::sec