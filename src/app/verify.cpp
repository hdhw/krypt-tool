// KRYPT - Windows Kernel Driver Command-Line Toolkit
// `krypt verify <driver.sys>` - integrity and trust, nothing else.

#include <algorithm>
#include <format>
#include <string>
#include <vector>

#include "krypt/app/commands.hpp"

#include "krypt/common/status.hpp"
#include "krypt/common/strings.hpp"
#include "krypt/console/renderer.hpp"
#include "krypt/pe/peimage.hpp"
#include "krypt/pe/peparser.hpp"
#include "krypt/security/certificate.hpp"
#include "krypt/security/hash.hpp"
#include "krypt/security/signature.hpp"
#include "krypt/system/pathutil.hpp"

namespace krypt::app {

using namespace krypt::console;
namespace {

bool structural_problems(const pe::PeFile& image) {
  bool any = false;
  for (const pe::Finding& finding : image.findings) {
    if (finding.severity == Status::Error) any = true;
  }
  return any;
}

}  // namespace

int command_verify(const Options& options, RunContext& context) {
  auto& renderer = Renderer::instance();
  const std::string& path = options.input_path;

  print_banner(context);

  if (options.parse_error) {
    renderer.error(options.parse_error_message);
    if (!options.parse_error_hint.empty()) {
      renderer.hint(options.parse_error_hint);
    }
    return static_cast<int>(ExitCode::Usage);
  }
  if (!open_input_file(context, path)) {
    return static_cast<int>(ExitCode::Environment);
  }

  const std::string resolved = sys::normalize(path);
  const std::uint64_t size = sys::file_size(path);
  renderer.status(Status::Ok, "input file", sys::file_name(resolved));
  renderer.field("path", resolved);
  renderer.field("size", str::format_bytes(size) + "  (" +
                            str::format_number(size) + " bytes)");
  if (!sys::last_write_time(path).empty()) {
    renderer.field("modified", sys::last_write_time(path));
  }
  renderer.blank();

  //------------------------------------------------------------------------
  // Structure
  //------------------------------------------------------------------------
  renderer.status(Status::Info, "verifying the PE structure...");
  Result<pe::PeFile> loaded = pe::Parser::load(path);
  if (!loaded) {
    renderer.error("could not map the file: " + loaded.error().describe());
    return static_cast<int>(ExitCode::Environment);
  }
  const pe::PeFile& image = loaded.value();

  if (image.malformed) {
    renderer.status(Status::Error, "PE structure: " + image.malformed_reason);
    renderer.divider();
    renderer.error("verification aborted; the file cannot be loaded by Windows");
    return static_cast<int>(ExitCode::Failure);
  }
  renderer.status(Status::Ok, "PE structure: valid " +
                              std::string(image.is_pe32_plus ? "PE32+"
                                                             : "PE32") +
                              " image");
  renderer.field("architecture", pe::architecture_tag(image.architecture));
  renderer.field("subsystem", pe::to_string(image.subsystem));
  renderer.field("entry point RVA", str::hex32(image.entry_point_rva));
  renderer.field("sections", std::to_string(image.number_of_sections));
  renderer.blank();

  //------------------------------------------------------------------------
  // Checksum
  //------------------------------------------------------------------------
  renderer.status(Status::Info, "recomputing the PE checksum...");
  renderer.section("IMAGE CHECKSUM");
  if (image.checksum_stored == 0) {
    renderer.status(Status::Warning, "not declared",
                    "the optional header CheckSum field is 0");
    renderer.text(
        "This is common: Microsoft requires a checksum for binaries shipped in "
        "the box, and many third party drivers strip it. It is a warning, not "
        "an error.");
  } else if (image.checksum_valid) {
    renderer.status(Status::Ok, "valid",
                    "header value " + str::hex32(image.checksum_stored) +
                        " matches the computed " +
                        str::hex32(image.checksum_computed));
  } else {
    renderer.status(Status::Error, "mismatch",
                    "header value " + str::hex32(image.checksum_stored) +
                        " does not match the computed " +
                        str::hex32(image.checksum_computed));
    renderer.text(
        "A PE checksum mismatch means the file bytes changed after the linker "
        "stamped the header.");
  }
  renderer.blank();

  //------------------------------------------------------------------------
  // Digests
  //------------------------------------------------------------------------
  renderer.status(Status::Info, "computing MD5, SHA-1 and SHA-256...");
  const sec::HashSet hashes = sec::hash_file_all(path);
  renderer.section("FILE DIGESTS");
  if (!hashes.ok) {
    renderer.status(Status::Error, "the file could not be read for hashing");
    return static_cast<int>(ExitCode::Environment);
  }
  renderer.field("MD5", hashes.md5.empty() ? "unavailable" : hashes.md5);
  renderer.field("SHA-1", hashes.sha1.empty() ? "unavailable" : hashes.sha1);
  renderer.field("SHA-256", hashes.sha256);
  renderer.status(Status::Ok,
                  "SHA-256 is the digest to compare against a vendor "
                  "published hash or a knowledge base");
  renderer.blank();

  //------------------------------------------------------------------------
  // Authenticode
  //------------------------------------------------------------------------
  renderer.status(Status::Info, "verifying the Authenticode signature...");
  const sec::TrustResult trust = sec::verify(path);
  const sec::SignatureReport signature =
      sec::merge(sec::analyze(path), trust);

  renderer.section("AUTHENTICODE");
  const bool trust_ok = trust.state == sec::SignatureState::Valid;
  renderer.status(trust_ok ? Status::Ok : Status::Error, "trust",
                  sec::to_string(trust.state));
  renderer.field("policy detail", trust.state_detail);
  if (!signature.has_embedded_signature && !signature.catalog_signed) {
    renderer.status(Status::Warning, "not signed");
    renderer.text(
        "A driver can still be loadable if a catalog in "
        "C:\\Windows\\System32\\CatRoot covers it, which is how Windows "
        "ships its in-box drivers. KRYPT checked that path first.");
  } else if (!signature.has_embedded_signature && signature.catalog_signed) {
    renderer.status(Status::Ok, "signed through the Windows catalog store");
  }
  if (trust.catalog_signed) {
    renderer.field("resolved by", "Windows catalog store");
    renderer.field("catalog", trust.catalog_path);
  }
  if (!signature.signer.subject.empty()) {
    renderer.field("signer", signature.signer.subject);
    renderer.field("signer issuer", signature.signer.issuer);
    renderer.field("signer serial", signature.signer.serial_number);
    renderer.field("signer validity", signature.signer.not_before + "  ->  " +
                                          signature.signer.not_after);
  }
  if (!signature.digest_algorithm.empty()) {
    renderer.field("digest algorithm", signature.digest_algorithm);
  }
  if (!signature.content_type.empty()) {
    renderer.field("content type", signature.content_type);
  }
  if (signature.has_timestamp) {
    renderer.status(Status::Ok, "countersigned",
                    "the signature was trusted at " + signature.timestamp_time);
    renderer.field("timestamp authority",
                   signature.timestamp_authority.subject);
  } else if (signature.has_embedded_signature) {
    renderer.status(Status::Warning,
                    "no countersignature; the signature stops being valid "
                    "when the signing certificate expires");
  } else {
    renderer.status(Status::Info, "timestamped via the catalog");
    renderer.text(
        "Driver signatures are usually timestamped inside the catalog "
        "that covers them, so a timestamp is not visible from the image "
        "alone. The certificate validity window above still applies.");
  }

  if (!signature.chain.empty()) {
    std::vector<std::string> subjects;
    for (const sec::CertificateInfo& entry : signature.chain) {
      subjects.push_back(entry.subject.empty() ? "<unknown>" : entry.subject);
    }
    renderer.field("chain", std::to_string(subjects.size()) + " certificate(s)");
    for (std::size_t index = 0; index < subjects.size(); ++index) {
      renderer.note(std::to_string(index + 1) + ". " + subjects[index]);
    }
  }
  renderer.blank();

  //------------------------------------------------------------------------
  // Verdict
  //------------------------------------------------------------------------
  const bool structure_failed = structural_problems(image);
  const bool checksum_failed =
      image.checksum_stored != 0 && !image.checksum_valid;

  renderer.divider();
  renderer.accent("VERDICT", console::Tone::Accent);
  renderer.field("structure", image.malformed ? "invalid" : "valid");
  renderer.field("pe checksum", image.checksum_stored == 0 ? "not declared"
                                : image.checksum_valid  ? "valid"
                                                        : "mismatch");
  renderer.field("signature", sec::summarize_state(trust.state));
  renderer.field("timestamped", signature.has_timestamp ? "yes" : "no");
  renderer.footer("verification", context.elapsed_seconds());

  if (image.malformed || !trust_ok || checksum_failed || structure_failed) {
    return static_cast<int>(ExitCode::Failure);
  }
  return static_cast<int>(ExitCode::Success);
}

}  // namespace krypt::app
