// KRYPT - Windows Kernel Driver Command-Line Toolkit
// `WinVerifyTrust` wrapper. One policy call answers "does this driver carry a
// signature Windows accepts", including the catalog-signed case which is how
// Microsoft ships its in-box drivers. KRYPT never shows a UI and never
// changes anything on disk.

#include "krypt/security/signature.hpp"

#include <algorithm>
#include <string>
#include <vector>

#include <windows.h>
#include <softpub.h>
#include <wincrypt.h>
#include <wintrust.h>

#include "krypt/common/strings.hpp"
#include "krypt/system/pathutil.hpp"

namespace krypt::sec {
namespace {

// Not declared by the current SDK headers even though wintrust.dll still
// ships it; the declaration below is the published one. It is what turns the
// opaque `hWVTStateData` handle into the provider structure that carries the
// signer certificate and the trust step errors.
extern "C" CRYPT_PROVIDER_DATA* WINAPI WTHelperProvDataFromStateData(
    HANDLE hStateData);

// The exact HRESULTs WinVerifyTrust reports. Values come from winerror.h; the
// names are the public ones so the mapping is reviewable.
constexpr unsigned long kTrustESystemError = 0x80096001UL;
constexpr unsigned long kTrustENoSignerCert = 0x80096002UL;
constexpr unsigned long kTrustECounterSigner = 0x80096003UL;
constexpr unsigned long kTrustECertSignature = 0x80096004UL;
constexpr unsigned long kTrustETimeStamp = 0x80096005UL;
constexpr unsigned long kTrustEBadDigest = 0x80096010UL;
constexpr unsigned long kTrustEMalformedSignature = 0x80096011UL;
constexpr unsigned long kTrustEBasicConstraints = 0x80096019UL;
constexpr unsigned long kTrustEFinancialCriteria = 0x8009601EUL;
constexpr unsigned long kTrustEProviderUnknown = 0x800B0001UL;
constexpr unsigned long kTrustEActionUnknown = 0x800B0002UL;
constexpr unsigned long kTrustESubjectFormUnknown = 0x800B0003UL;
constexpr unsigned long kTrustESubjectNotTrusted = 0x800B0004UL;
constexpr unsigned long kTrustENosignature = 0x800B0100UL;
constexpr unsigned long kCertEExpired = 0x800B0101UL;
constexpr unsigned long kCertEValidityperiodnesting = 0x800B0102UL;
constexpr unsigned long kCertERole = 0x800B0103UL;
constexpr unsigned long kCertEPathlenconst = 0x800B0104UL;
constexpr unsigned long kCertECritical = 0x800B0105UL;
constexpr unsigned long kCertEPurpose = 0x800B0106UL;
constexpr unsigned long kCertEIssuerchaining = 0x800B0107UL;
constexpr unsigned long kCertEMalformed = 0x800B0108UL;
constexpr unsigned long kCertEUntrustedroot = 0x800B0109UL;
constexpr unsigned long kCertEChaining = 0x800B010AUL;
constexpr unsigned long kTrustEFail = 0x800B010BUL;
constexpr unsigned long kCertERevoked = 0x800B010CUL;
constexpr unsigned long kCertEUntrustedtestroot = 0x800B010DUL;
constexpr unsigned long kCertERevocationFailure = 0x800B010EUL;
constexpr unsigned long kCertECnNoMatch = 0x800B010FUL;
constexpr unsigned long kCertEWrongUsage = 0x800B0110UL;
constexpr unsigned long kTrustEExplicitDistrust = 0x800B0111UL;
constexpr unsigned long kCertEUntrustedca = 0x800B0112UL;
constexpr unsigned long kCertEInvalidPolicy = 0x800B0113UL;
constexpr unsigned long kCryptENoRevocationCheck = 0x80092012UL;
constexpr unsigned long kCryptERevocationOffline = 0x80092013UL;
constexpr unsigned long kCryptENotFound = 0x80092004UL;

}  // namespace

const char* error_hint(long status) noexcept {
  switch (static_cast<unsigned long>(status)) {
    case 0: return "the signature is valid";
    case kTrustENosignature:
      return "the file is not signed (no signature was found)";
    case kTrustEBadDigest:
      return "the embedded hash does not match the file content";
    case kTrustEMalformedSignature:
      return "the embedded signature is malformed";
    case kTrustEProviderUnknown:
      return "the trust provider could not be resolved";
    case kTrustEActionUnknown:
      return "the trust provider does not support this action";
    case kTrustESubjectFormUnknown:
      return "the subject form is not recognised";
    case kTrustESubjectNotTrusted:
      return "the subject is not trusted under the current policy";
    case kTrustEExplicitDistrust:
      return "the subject is explicitly distrusted (an enterprise block rule)";
    case kTrustENoSignerCert:
      return "the signer certificate is missing";
    case kTrustECounterSigner:
      return "a countersignature is invalid";
    case kTrustECertSignature:
      return "a certificate in the chain has an invalid signature";
    case kTrustETimeStamp:
      return "the RFC 3161 time stamp signature is invalid";
    case kCertEMalformed: return "a certificate in the chain is malformed";
    case kTrustEBasicConstraints: return "a basic constraints check failed";
    case kTrustEFinancialCriteria:
      return "a financial criteria check failed";
    case kCertEUntrustedroot:
      return "the chain does not end in a trusted root certificate";
    case kCertEUntrustedtestroot:
      return "the chain ends in an untrusted test root";
    case kCertEUntrustedca:
      return "the chain contains an untrusted CA certificate";
    case kCertERevoked: return "a certificate in the chain is revoked";
    case kCertEExpired: return "a certificate in the chain is expired";
    case kCertEValidityperiodnesting:
      return "certificate validity periods do not nest correctly";
    case kCertERevocationFailure: return "the certificate is revoked";
    case kCertEWrongUsage:
      return "a certificate is not valid for the requested usage";
    case kCertEPurpose: return "a certificate purpose check failed";
    case kCryptENoRevocationCheck:
      return "revocation is required but could not be checked";
    case kCryptERevocationOffline:
      return "the revocation check failed because the network was unreachable";
    case kCryptENotFound:
      return "an object needed for verification is missing";
    case kTrustEFail:
      return "the trust provider returned a generic failure";
    default: return "the trust provider reported an unmapped status";
  }
}

SignatureState state_from_status(long status) noexcept {
  if (status == ERROR_SUCCESS) return SignatureState::Valid;

  switch (static_cast<unsigned long>(status)) {
    case kTrustENosignature: return SignatureState::NotSigned;
    case kTrustEBadDigest:
    case kTrustEMalformedSignature:
    case kTrustESubjectNotTrusted:
    case kTrustEExplicitDistrust:
    case kTrustEProviderUnknown:
    case kTrustEActionUnknown:
    case kTrustEFail:
      return SignatureState::Invalid;
    case kCertEUntrustedroot:
    case kCertEUntrustedtestroot:
      return SignatureState::UntrustedRoot;
    case kCertEExpired:
    case kCertEValidityperiodnesting:
    case kTrustETimeStamp:
      return SignatureState::Expired;
    default: return SignatureState::Invalid;
  }
}

TrustResult verify(std::string_view path) {
  TrustResult result;
  const std::wstring wide = str::widen(sys::extended_prefix(path));
  if (wide.empty()) {
    result.state = SignatureState::Unknown;
    result.state_detail = "the path could not be converted for WinVerifyTrust";
    return result;
  }

  WINTRUST_FILE_INFO file_info{};
  file_info.cbStruct = sizeof(file_info);
  file_info.pcwszFilePath = wide.c_str();
  file_info.hFile = INVALID_HANDLE_VALUE;
  file_info.pgKnownSubject = nullptr;

  // WinVerifyTrust takes a non-const policy GUID pointer.
  GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;

  WINTRUST_DATA data{};
  data.cbStruct = sizeof(data);
  data.pPolicyCallbackData = nullptr;
  data.pSIPClientData = nullptr;
  data.dwUIChoice = WTD_UI_NONE;
  data.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
  data.dwUnionChoice = WTD_CHOICE_FILE;
  data.pFile = &file_info;
  data.dwStateAction = WTD_STATEACTION_VERIFY;
  data.hWVTStateData = nullptr;
  data.pwszURLReference = nullptr;
  // WTD_SAFER_FLAG keeps the call read-only; WTD_CACHE_ONLY_URL_RETRIEVAL
  // keeps a hostile signature from triggering a fetch.
  data.dwProvFlags =
      WTD_SAFER_FLAG | WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_USE_DEFAULT_OSVER_CHECK;
  data.dwUIContext = 0;

  const LONG status = WinVerifyTrust(nullptr, &policy, &data);
  result.verified = status == ERROR_SUCCESS;
  result.state = state_from_status(status);
  result.issuer_error = std::to_string(status);
  result.state_detail = error_hint(status);

  // The provider state survives the catalog-signed case, which is how an
  // in-box driver passes verification even though it carries no embedded
  // signature.
  if (data.hWVTStateData != nullptr) {
    const CRYPT_PROVIDER_DATA* provider =
        WTHelperProvDataFromStateData(data.hWVTStateData);
    if (provider != nullptr) {
      if (provider->padwTrustStepErrors != nullptr &&
          provider->cdwTrustStepErrors > 0) {
        result.notes.push_back(
            "the trust provider reported step error 0x" +
            str::hex32(provider->padwTrustStepErrors[0]));
      }

      if (provider->pasSigners != nullptr && provider->csSigners > 0) {
        const CRYPT_PROVIDER_SGNR* signer = &provider->pasSigners[0];
        const CRYPT_PROVIDER_CERT* certificate =
            WTHelperGetProvCertFromChain(
                const_cast<CRYPT_PROVIDER_SGNR*>(signer), 0);
        if (certificate != nullptr && certificate->pCert != nullptr &&
            certificate->pCert->cbCertEncoded > 0) {
          // Re-parse the DER so that the catalog path and the embedded path
          // produce identical reports.
          result.signer = describe_encoded(certificate->pCert->pbCertEncoded,
                                          certificate->pCert->cbCertEncoded);
          if (!result.signer.subject.empty()) {
            result.notes.push_back("signer: " + result.signer.subject);
          }
        }
      }
    }
  }

  // Always release the provider state.
  data.dwStateAction = WTD_STATEACTION_CLOSE;
  WinVerifyTrust(nullptr, &policy, &data);

  if (result.verified) {
    result.notes.push_back("the signature was validated by WinVerifyTrust");
  }
  return result;
}


SignatureReport merge(const SignatureReport& embedded,
                      const TrustResult& trust) {
  SignatureReport report = embedded;
  report.catalog_signed = trust.catalog_signed;

  // Telling a catalog member from an embedded signature is no longer possible
  // through the public headers, so infer it: the trust provider accepted the
  // file, yet the file itself carries no PKCS#7. That is exactly how Windows
  // ships its in-box drivers.
  report.catalog_signed =
      trust.catalog_signed || (trust.verified && !embedded.has_embedded_signature);

  // The trust pass wins on trust state: it is the one the kernel consults,
  // and it is the only one that can see the catalog path.
  report.state = trust.state;
  report.state_detail = trust.state_detail;

  if (report.signer.subject.empty() && !trust.signer.subject.empty()) {
    report.signer = trust.signer;
  }
  if (!trust.signer.thumbprint_sha256.empty() &&
      report.signer.thumbprint_sha256 == trust.signer.thumbprint_sha256) {
    report.signer = trust.signer;
  }
  return report;
}}  // namespace krypt::sec
