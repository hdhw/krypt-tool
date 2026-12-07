// KRYPT - Windows Kernel Driver Command-Line Toolkit
// `krypt info <driver.sys>` - one screen, everything a triage needs.

#include <string>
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

namespace krypt::app {

using namespace krypt::console;
namespace {

void summary_row(std::string_view key, std::string_view value) {
  Renderer::instance().field(key, value);
}

}  // namespace

int command_info(const Options& options, RunContext& context) {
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

  Result<pe::PeFile> loaded = pe::Parser::load(path);
  if (!loaded) {
    renderer.error("could not map the file: " + loaded.error().describe());
    return static_cast<int>(ExitCode::Environment);
  }
  const pe::PeFile& image = loaded.value();

  if (image.malformed) {
    renderer.error("the file is not a usable PE image: " +
                      image.malformed_reason);
    renderer.status(Status::Warning, "run 'krypt inspect' for the full "
                                     "diagnosis");
    return static_cast<int>(ExitCode::Failure);
  }

  const driver::DriverModelInfo model = driver::identify(image);
  const sec::TrustResult trust = sec::verify(path);
  const sec::SignatureReport signature = sec::analyze(path);

  renderer.status(Status::Ok, "input file", sys::file_name(sys::normalize(path)));
  renderer.status(Status::Ok, "file format: valid PE");
  renderer.blank();

  renderer.section("DRIVER SUMMARY");
  summary_row("architecture", pe::architecture_tag(image.architecture));
  summary_row("bitness", image.is_pe32_plus ? "64 bit" : "32 bit");
  summary_row("subsystem", pe::to_string(image.subsystem));
  summary_row("driver model", model.name);
  summary_row("kernel mode", image.is_kernel_mode() ? "yes" : "no");
  summary_row("timestamp", str::format_timestamp_utc(image.time_date_stamp));
  summary_row("size", str::format_bytes(sys::file_size(path)));
  summary_row("sections", std::to_string(image.number_of_sections));
  summary_row("imports", std::to_string(image.total_imported_functions()) +
                              " function(s) from " +
                              std::to_string(image.imports.size()) + " module(s)");
  summary_row("exports", std::to_string(image.exports.size()) + " symbol(s)");
  renderer.blank();

  renderer.section("IDENTIFICATION");
  if (image.version.present) {
    summary_row("company", image.version.company);
    summary_row("description", image.version.description);
    summary_row("file version", image.version.file_version);
    summary_row("product", image.version.product_name.empty()
                                 ? image.version.product_version
                                 : image.version.product_name);
    if (!image.version.original_name.empty()) {
      summary_row("original name", image.version.original_name);
    }
  } else {
    renderer.status(Status::Warning, "no version resource was found");
  }
  renderer.blank();

  renderer.section("TRUST");
  summary_row("signature", sec::summarize_state(trust.state));
  summary_row("policy detail", trust.state_detail);
  if (trust.catalog_signed) {
    summary_row("catalog", trust.catalog_path);
  }
  if (!signature.signer.subject.empty()) {
    summary_row("signer", signature.signer.subject);
    summary_row("signer issuer", signature.signer.issuer);
    summary_row("valid until", signature.signer.not_after);
  }
  if (signature.has_timestamp) {
    summary_row("countersigned", signature.timestamp_time);
  } else {
    summary_row("countersigned", "no");
  }
  const std::uint32_t checksum = image.checksum_stored;
  summary_row("pe checksum",
              checksum == 0           ? "not declared"
              : image.checksum_valid  ? "valid"
                                       : "mismatch");
  renderer.blank();

  renderer.status(Status::Ok, "identification completed in " +
                                 std::format("{:.2f}s", context.elapsed_seconds()));
  return static_cast<int>(ExitCode::Success);
}

}  // namespace krypt::app