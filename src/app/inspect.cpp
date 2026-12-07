// KRYPT - Windows Kernel Driver Command-Line Toolkit
// `krypt inspect <driver.sys>` - the full read-only inspection report.

#include <algorithm>
#include <format>
#include <string>
#include <string_view>
#include <vector>

#include "krypt/app/commands.hpp"

#include "krypt/common/status.hpp"
#include "krypt/common/strings.hpp"
#include "krypt/common/version.hpp"
#include "krypt/console/renderer.hpp"
#include "krypt/driver/drivermodel.hpp"
#include "krypt/pe/peimage.hpp"
#include "krypt/pe/peparser.hpp"
#include "krypt/security/certificate.hpp"
#include "krypt/security/signature.hpp"
#include "krypt/system/pathutil.hpp"
#include "krypt/system/privileges.hpp"

namespace krypt::app {
namespace {

using namespace krypt::console;

// Bits into one readable string: "writable | executable | contains code".
std::string describe_flags(pe::SectionFlags flags) {
  std::vector<std::string> parts;
  if ((flags & pe::SectionFlags::Executable) != pe::SectionFlags::None) {
    parts.emplace_back("executable");
  }
  if ((flags & pe::SectionFlags::Writable) != pe::SectionFlags::None) {
    parts.emplace_back("writable");
  }
  if ((flags & pe::SectionFlags::Readable) != pe::SectionFlags::None) {
    parts.emplace_back("readable");
  }
  if ((flags & pe::SectionFlags::Discardable) != pe::SectionFlags::None) {
    parts.emplace_back("discardable");
  }
  if ((flags & pe::SectionFlags::Shared) != pe::SectionFlags::None) {
    parts.emplace_back("shared");
  }
  if ((flags & pe::SectionFlags::Uninitialized) != pe::SectionFlags::None) {
    parts.emplace_back("uninitialised");
  }
  if ((flags & pe::SectionFlags::ContainsCode) != pe::SectionFlags::None) {
    parts.emplace_back("code");
  }
  if ((flags & pe::SectionFlags::ContainsInitializedData) !=
      pe::SectionFlags::None) {
    parts.emplace_back("initialised data");
  }
  if (parts.empty()) return "none";

  std::string out = parts[0];
  for (std::size_t i = 1; i < parts.size(); ++i) out += " | " + parts[i];
  return out;
}

std::string describe_dll_characteristics(const pe::PeFile& image) {
  std::vector<std::string> parts;
  if (image.dynamic_base) parts.emplace_back("DYNAMIC_BASE");
  if (image.nx_compat) parts.emplace_back("NX_COMPAT");
  if (image.force_integrity) parts.emplace_back("FORCE_INTEGRITY");
  if (image.no_seh) parts.emplace_back("NO_SEH");
  if (image.terminal_server_aware) parts.emplace_back("TERMINAL_SERVER_AWARE");
  if (image.guard_cf_enabled) parts.emplace_back("GUARD_CF");
  if (parts.empty()) return "none";
  std::string out = parts[0];
  for (std::size_t i = 1; i < parts.size(); ++i) out += " | " + parts[i];
  return out;
}

std::string describe_coff_characteristics(std::uint16_t characteristics) {
  std::vector<std::string> parts;
  if ((characteristics & IMAGE_FILE_EXECUTABLE_IMAGE) != 0) {
    parts.emplace_back("EXECUTABLE_IMAGE");
  }
  if ((characteristics & IMAGE_FILE_DLL) != 0) parts.emplace_back("DLL");
  if ((characteristics & IMAGE_FILE_LARGE_ADDRESS_AWARE) != 0) {
    parts.emplace_back("LARGE_ADDRESS_AWARE");
  }
  if ((characteristics & IMAGE_FILE_SYSTEM) != 0) parts.emplace_back("SYSTEM");
  if ((characteristics & IMAGE_FILE_DEBUG_STRIPPED) != 0) {
    parts.emplace_back("DEBUG_STRIPPED");
  }
  if ((characteristics & IMAGE_FILE_RELOCS_STRIPPED) != 0) {
    parts.emplace_back("RELOCS_STRIPPED");
  }
  if ((characteristics & IMAGE_FILE_32BIT_MACHINE) != 0) {
    parts.emplace_back("32BIT_MACHINE");
  }
  if (parts.empty()) return "none";
  std::string out = parts[0];
  for (std::size_t i = 1; i < parts.size(); ++i) out += " | " + parts[i];
  return out;
}

std::string file_type_name(const std::vector<std::string>& types) {
  if (types.empty()) return "none";
  std::string out = types[0];
  for (std::size_t i = 1; i < types.size(); ++i) out += ", " + types[i];
  return out;
}

void report_sections(const pe::PeFile& image) {
  auto& renderer = Renderer::instance();
  renderer.section("SECTIONS");

  std::vector<Column> rows;
  for (const pe::SectionInfo& section : image.sections) {
    rows.push_back(Column{
        section.name,
        str::format_bytes(section.raw_size) + " raw, " +
            str::format_bytes(section.virtual_size) + " virtual",
        describe_flags(section.flags) + " (" +
            std::format("{:.2f} bits/byte entropy)", section.entropy) +
            (section.contains_entry_point ? ", entry point" : "")});
  }
  if (rows.empty()) {
    renderer.status(Status::Warning, "the image declares no sections");
    return;
  }
  for (const Column& column : rows) {
    renderer.field(column.key, column.value, column.note);
  }
}

void report_directories(const pe::PeFile& image) {
  auto& renderer = Renderer::instance();
  renderer.section("DATA DIRECTORIES");
  bool any = false;
  for (const pe::DirectoryEntry& entry : image.directories) {
    if (!entry.present) continue;
    any = true;
    renderer.field(entry.name,
                   str::hex32(entry.rva) + " [" + std::to_string(entry.size) +
                       " bytes]");
  }
  if (!any) renderer.status(Status::Info, "no data directories are populated");
}

void report_imports(const pe::PeFile& image, std::size_t limit = 12) {
  auto& renderer = Renderer::instance();
  renderer.section("IMPORTS");

  const std::size_t total = image.total_imported_functions();
  renderer.status(Status::Info, std::to_string(image.imports.size()) +
                                    " module(s), " +
                                    str::format_number(total) +
                                    " imported function(s)");

  for (std::size_t index = 0; index < image.imports.size() && index < limit;
       ++index) {
    const pe::ImportedModule& module = image.imports[index];
    const std::size_t shown = std::min<std::size_t>(module.functions.size(), 6);
    std::string detail = std::to_string(module.functions.size()) + " function(s)";
    if (module.functions.size() > shown) detail += " (first " + std::to_string(shown) + ")";
    renderer.field(module.name, detail);
    for (std::size_t function_index = 0; function_index < shown;
         ++function_index) {
      renderer.note(module.functions[function_index].name);
    }
    if (module.functions.size() > shown) {
      renderer.hint("... and " + std::to_string(module.functions.size() - shown) +
                    " more");
    }
  }
  if (image.imports.size() > limit) {
    renderer.status(Status::Info,
                    "showing the first " + std::to_string(limit) + " of " +
                        std::to_string(image.imports.size()) +
                        " imported modules");
  }
}

void report_exports(const pe::PeFile& image, std::size_t limit = 24) {
  auto& renderer = Renderer::instance();
  renderer.section("EXPORTS");
  if (image.exports.empty()) {
    renderer.status(Status::Info, "the image exports no symbols");
    return;
  }
  for (const pe::ExportedSymbol& symbol : image.exports) {
    if (symbol.name.empty()) continue;
    std::string value = str::hex32(symbol.rva);
    if (symbol.forwarder) {
      value += " (forwarded to " + symbol.forwarder_name + ")";
    }
    renderer.field(symbol.name, value, "ordinal " + std::to_string(symbol.ordinal));
  }
  if (image.exports.size() > limit) {
    renderer.status(Status::Info, std::to_string(image.exports.size()) +
                                       " symbols exported in total");
  }
}

void report_debug(const pe::PeFile& image) {
  auto& renderer = Renderer::instance();
  renderer.section("DEBUG INFORMATION");
  if (image.debug.empty()) {
    renderer.status(Status::Info, "no debug directory entries were found");
    return;
  }
  for (const pe::DebugEntry& entry : image.debug) {
    std::string value = entry.pdb_path.empty() ? "no PDB path" : entry.pdb_path;
    renderer.field(entry.name, value);
    if (!entry.guid.empty()) {
      renderer.field("  codeview", entry.guid,
                     "age " + std::to_string(entry.age));
    }
  }
}

void report_resources(const pe::PeFile& image) {
  auto& renderer = Renderer::instance();
  renderer.section("RESOURCES");
  if (image.resources.types.empty()) {
    renderer.status(Status::Info, "the image carries no resources");
    return;
  }
  renderer.field("types", file_type_name(image.resources.types));
  renderer.field("version info", image.resources.has_version ? "present"
                                                            : "absent");
  renderer.field("manifest", image.resources.has_manifest ? "present" : "absent");
  renderer.field("message table",
                 image.resources.has_message_table ? "present" : "absent");
  renderer.field("wdf resource", image.resources.has_wdf ? "present" : "absent");
}

void report_version(const pe::PeFile& image) {
  auto& renderer = Renderer::instance();
  renderer.section("VERSION METADATA");
  if (!image.version.present && image.version.company.empty() &&
      image.version.file_version.empty()) {
    renderer.status(Status::Info,
                    "no version resource was found; nothing to report");
    return;
  }

  auto add = [&](std::string_view key, const std::string& value) {
    if (!value.empty()) renderer.field(key, value);
  };
  add("company", image.version.company);
  add("description", image.version.description);
  add("file version", image.version.file_version);
  add("product name", image.version.product_name);
  add("product version", image.version.product_version);
  add("internal name", image.version.internal_name);
  add("original name", image.version.original_name);
  add("copyright", image.version.legal_copyright);
  add("trademarks", image.version.legal_trademarks);
  add("comments", image.version.comments);
}

void report_certificate(const sec::SignatureReport& report) {
  auto& renderer = Renderer::instance();
  renderer.section("CERTIFICATES");

  if (!report.has_embedded_signature && !report.catalog_signed) {
    renderer.status(Status::Warning,
                    "the file carries no embedded Authenticode signature");
    return;
  }
  if (!report.has_embedded_signature && report.catalog_signed) {
    // The signature lives in a .cat file; there is no PKCS#7 inside the image
    // to walk, but the signer WinVerifyTrust resolved is worth showing.
    renderer.status(Status::Info,
                    "the signature is carried by a catalog, not embedded in "
                    "the image");
  }

  auto report_cert = [&](std::string_view label,
                         const sec::CertificateInfo& certificate) {
    renderer.field(std::string(label) + " subject", certificate.subject);
    renderer.field(std::string(label) + " issuer", certificate.issuer);
    if (!certificate.serial_number.empty()) {
      renderer.field(std::string(label) + " serial", certificate.serial_number);
    }
    renderer.field(std::string(label) + " validity",
                   certificate.not_before + "  ->  " + certificate.not_after);
    if (!certificate.thumbprint_sha1.empty()) {
      renderer.field(std::string(label) + " sha1 thumbprint",
                     certificate.thumbprint_sha1);
    }
    if (!certificate.thumbprint_sha256.empty()) {
      renderer.field(std::string(label) + " sha256 thumbprint",
                     certificate.thumbprint_sha256);
    }
    if (!certificate.public_key_algorithm.empty()) {
      renderer.field(std::string(label) + " public key",
                     certificate.public_key_algorithm + " " +
                         certificate.key_size + " bits");
    }
    if (!certificate.signature_algorithm.empty()) {
      renderer.field(std::string(label) + " signature algorithm",
                     certificate.signature_algorithm);
    }
    if (!certificate.enhanced_key_usages.empty()) {
      std::string usages;
      for (const std::string& usage : certificate.enhanced_key_usages) {
        if (!usages.empty()) usages += ", ";
        usages += usage;
      }
      renderer.field(std::string(label) + " key usage", usages);
    }
  };

  report_cert("signer", report.signer);

  if (report.chain.size() > 1) {
    renderer.blank();
    for (std::size_t index = 1; index < report.chain.size(); ++index) {
      renderer.status(Status::Info,
                      "issuer " + std::to_string(index) + " of " +
                          std::to_string(report.chain.size() - 1));
      report_cert("  ", report.chain[index]);
      renderer.blank();
    }
  }

  if (report.has_timestamp) {
    renderer.status(Status::Ok, "countersignature (trusted timestamp)");
    report_cert("timestamp", report.timestamp_authority);
    renderer.field("timestamp time", report.timestamp_time);
  } else {
    renderer.status(Status::Warning,
                    "no countersignature was found; the signature is only "
                    "valid while the signing certificate is");
  }
}

}  // namespace//--------------------------------------------------------------------------
// Command entry point
//--------------------------------------------------------------------------

int command_inspect(const Options& options, RunContext& context) {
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
  if (!sys::file_exists(path)) {
    return static_cast<int>(ExitCode::Environment);
  }

  const std::string resolved = sys::normalize(path);
  const std::uint64_t size = sys::file_size(path);
  const std::string modified = sys::last_write_time(path);

  renderer.status(Status::Ok, "input file", sys::file_name(resolved));
  renderer.field("path", resolved);
  renderer.field("size", str::format_bytes(size) + "  (" +
                    str::format_number(size) + " bytes)");
  if (!modified.empty()) {
    renderer.field("modified", modified);
  }
  renderer.field("scanned at",
                 std::string(kVersionString) + ", read-only inspection");
  renderer.blank();

  // Load and parse.
  renderer.status(Status::Info, "mapping and parsing the PE image...");
  pe::ParseOptions parse_options;
  parse_options.deep_analysis = true;
  parse_options.parse_resources = true;

  Result<pe::PeFile> loaded = pe::Parser::load(path, parse_options);
  if (!loaded) {
    renderer.error("could not map the file: " + loaded.error().describe());
    return static_cast<int>(ExitCode::Environment);
  }
  const pe::PeFile& image = loaded.value();

  if (image.malformed) {
    renderer.error("the file is not a usable PE image: " + image.malformed_reason);
    renderer.status(Status::Warning, "the findings below describe everything "
                                     "KRYPT was able to recover");
    renderer.blank();
    for (const pe::Finding& finding : image.findings) {
      renderer.status(finding.severity,
                      finding.category + ": " + finding.message);
    }
    renderer.divider();
    renderer.error("inspection aborted; the file cannot be loaded by Windows");
    return static_cast<int>(ExitCode::Failure);
  }

  renderer.status(Status::Ok, "file format: valid PE");
  renderer.field("optional header", image.is_pe32_plus ? "PE32+ (64 bit)"
                                                       : "PE32 (32 bit)");
  renderer.status(Status::Ok, "architecture", pe::architecture_tag(
                                          image.architecture));
  renderer.field("machine", str::hex32(image.machine) + "  (" +
                    pe::machine_constant_name(image.machine) + ")");
  renderer.status(Status::Ok, "subsystem", pe::to_string(image.subsystem));
  renderer.blank();

  //------------------------------------------------------------------------
  // Image layout
  //------------------------------------------------------------------------
  renderer.section("IMAGE LAYOUT");
  renderer.field("image base", str::hex64(image.image_base));
  renderer.field("size of image", str::format_bytes(image.size_of_image));
  renderer.field("size of headers", str::format_bytes(image.size_of_headers));
  renderer.field("section alignment", str::format_number(image.section_alignment));
  renderer.field("file alignment", str::format_number(image.file_alignment));
  renderer.field("entry point RVA", str::hex32(image.entry_point_rva));
  renderer.field("linker version", std::to_string(image.linker_major) + "." +
                                      std::to_string(image.linker_minor));
  renderer.field("subsystem version",
                 std::to_string(image.major_subsystem_version) + "." +
                     std::to_string(image.minor_subsystem_version));
  renderer.field("number of sections",
                 std::to_string(image.number_of_sections));
  renderer.field("COFF characteristics",
                 describe_coff_characteristics(image.characteristics));
  renderer.field("DLL characteristics",
                 describe_dll_characteristics(image));
  if (image.win_sdk_version != 0) {
    renderer.field("win32 version value", str::hex32(image.win_sdk_version));
  }
  renderer.blank();

  // Timestamp
  renderer.section("COFF HEADER");
  if (image.time_date_stamp == 0) {
    renderer.status(Status::Warning, "timestamp",
                    "not stamped (the linker left TimeDateStamp at zero)");
  } else {
    renderer.status(Status::Ok, "timestamp",
                    str::format_timestamp_utc(image.time_date_stamp));
  }
  renderer.field("time date stamp", str::hex32(image.time_date_stamp));
  if (image.has_rich_header) {
    renderer.field("rich header", image.rich_linker);
  }
  renderer.blank();

  //------------------------------------------------------------------------
  // Driver model
  //------------------------------------------------------------------------
  const driver::DriverModelInfo model = driver::identify(image);
  renderer.section("DRIVER MODEL");
  renderer.status(Status::Ok, "classification", model.name + " driver");
  renderer.field("evidence", model.detail);
  if (!model.entry_symbol.empty()) {
    renderer.field("entry point export", model.entry_symbol);
  }
  if (!model.unload_symbol.empty()) {
    renderer.field("unload routine", model.unload_symbol);
  }
  if (!model.evidence.empty()) {
    std::string evidence;
    for (const std::string& item : model.evidence) {
      if (!evidence.empty()) evidence += ", ";
      evidence += item;
    }
    renderer.field("markers", evidence);
  }
  if (image.is_kernel_mode()) {
    renderer.status(Status::Ok, "kernel mode: yes (native subsystem)");
  } else {
    renderer.status(Status::Warning, "kernel mode: no");
  }
  if (image.has_clr_header) {
    renderer.status(Status::Warning, "CLR header",
                    "a .NET runtime header in a kernel image is a "
                    "misconfiguration");
  }
  renderer.blank();

  report_sections(image);
  renderer.blank();
  report_directories(image);
  renderer.blank();
  report_imports(image);
  renderer.blank();
  report_exports(image);
  renderer.blank();
  report_debug(image);
  renderer.blank();
  report_resources(image);
  renderer.blank();
  report_version(image);
  renderer.blank();

  //------------------------------------------------------------------------
  // Integrity
  //------------------------------------------------------------------------
  renderer.section("INTEGRITY");
  if (image.checksum_stored == 0) {
    renderer.status(Status::Warning, "PE checksum",
                    "the image declares no checksum (CheckSum is 0)");
  } else if (image.checksum_valid) {
    renderer.status(Status::Ok, "PE checksum",
                    "valid (header and computed value agree at " +
                        str::hex32(image.checksum_stored) + ")");
  } else {
    renderer.status(Status::Error, "PE checksum",
                    "stored " + str::hex32(image.checksum_stored) +
                        " does not match the computed " +
                        str::hex32(image.checksum_computed));
  }
  renderer.blank();

  //------------------------------------------------------------------------
  // Signature
  //------------------------------------------------------------------------
  const sec::TrustResult trust = sec::verify(path);
  const sec::SignatureReport signature = sec::merge(sec::analyze(path), trust);

  renderer.section("AUTHENTICODE SIGNATURE");
  const bool trust_ok = trust.state == sec::SignatureState::Valid;
  const bool signed_file =
      signature.has_embedded_signature || signature.catalog_signed;
  if (!signed_file) {
    renderer.status(Status::Warning, "signature: not signed");
    renderer.field("reason", trust.state_detail);
  } else {
    renderer.status(trust_ok ? Status::Ok : Status::Error, "signature",
                    sec::to_string(trust.state));
    renderer.field("policy detail", trust.state_detail);
    if (!signature.has_embedded_signature) {
      renderer.field("resolved by", "Windows catalog store");
      renderer.field("form", "catalog signature (no embedded PKCS#7)");
    } else {
      renderer.field("form", "embedded PKCS#7 Authenticode signature");
    }
    if (!signature.signer.subject.empty()) {
      renderer.field("signer", signature.signer.subject);
    }
    if (!signature.digest_algorithm.empty()) {
      renderer.field("digest algorithm", signature.digest_algorithm);
    }
    renderer.field("signing time",
                   signature.has_timestamp ? signature.timestamp_time
                                            : "not timestamped");
  }
  renderer.blank();

  report_certificate(signature);
  renderer.blank();

  //------------------------------------------------------------------------
  // Findings
  //------------------------------------------------------------------------
  renderer.divider();
  const Status worst = image.worst_severity();
  const std::vector<const pe::Finding*> findings =
      options.verbose ? [&]() {
        std::vector<const pe::Finding*> all;
        for (const pe::Finding& finding : image.findings) all.push_back(&finding);
        return all;
      }()
                      : image.findings_at(Status::Warning);

  renderer.accent("FINDINGS", console::Tone::Accent);
  if (findings.empty()) {
    renderer.status(Status::Ok,
                    "no structural, integrity or metadata concerns were found");
  } else {
    const std::size_t errors =
        std::count_if(image.findings.begin(), image.findings.end(),
                      [](const pe::Finding& finding) {
                        return finding.severity == Status::Error;
                      });
    const std::size_t warnings =
        std::count_if(image.findings.begin(), image.findings.end(),
                      [](const pe::Finding& finding) {
                        return finding.severity == Status::Warning;
                      });
    auto& out = Renderer::instance();
    out.status(Status::Info,
               str::format_number(errors) + " error(s), " +
                   str::format_number(warnings) + " warning(s), " +
                   str::format_number(image.findings.size()) +
                   " informational note(s)");
    for (const pe::Finding* finding : findings) {
      renderer.status(finding->severity,
                      finding->category + ": " + finding->message);
    }
  }
  renderer.blank();

  //------------------------------------------------------------------------
  // Verdict
  //------------------------------------------------------------------------
  renderer.divider();
  renderer.accent("VERDICT", console::Tone::Accent);
  if (image.malformed) {
    renderer.status(Status::Error, "the file cannot be loaded by Windows");
  } else if (worst == Status::Error || !trust_ok) {
    renderer.status(Status::Error, "at least one check failed");
  } else if (worst == Status::Warning) {
    renderer.status(Status::Warning, "the file is loadable but has concerns");
  } else {
    renderer.status(Status::Ok, "the file passes every check KRYPT performs");
  }
  renderer.field("kernel driver", image.is_kernel_mode() ? "yes" : "no");
  renderer.field("driver model", model.name);
  renderer.field("signature", sec::summarize_state(trust.state));
  renderer.field("pe checksum", image.checksum_stored == 0
                                    ? "not declared"
                                : image.checksum_valid ? "valid" : "mismatch");
  renderer.footer("inspection", context.elapsed_seconds());

  if (worst == Status::Error || !trust_ok) {
    return static_cast<int>(ExitCode::Failure);
  }
  if (worst == Status::Warning) {
    return static_cast<int>(ExitCode::Warning);
  }
  return static_cast<int>(ExitCode::Success);
}

}  // namespace krypt::app