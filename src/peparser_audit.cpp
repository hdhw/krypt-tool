// KRYPT - Windows Kernel Driver Command-Line Toolkit
// The audit pass: classification into the reportable fields, and every
// structural, security and integrity check that turns raw PE data into a
// Finding a human can act on.

#include "krypt/pe/peparser.hpp"

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <format>
#include <string>
#include <string_view>
#include <vector>

#include <windows.h>

#include "krypt/common/strings.hpp"

namespace krypt::pe {
namespace {

constexpr std::uint32_t kMaxDebugEntries = 32;

// Maximum plausible COFF timestamp: 2037-02-07T06:28:15Z. Anything later is a
// hand-edited or reproducible-build value, which is worth saying out loud.
constexpr std::uint32_t kMaxPlausibleTimestamp = 0x7C000000u;

// A section above this entropy is almost certainly packed or encrypted.
constexpr double kHighEntropyBitsPerByte = 7.2;
constexpr std::size_t kHighEntropyMinimumSize = 4096;

bool has_kernel_entry_export(const PeFile& image) {
  return image.has_export("DriverEntry") || image.has_export("GsDriverEntry") ||
         image.has_export("FxDriverEntry");
}

bool security_dir_present(const std::array<std::uint32_t, 16>& directory_rva,
                          const std::array<std::uint32_t, 16>& directory_size) {
  (void)directory_size;
  return directory_rva[IMAGE_DIRECTORY_ENTRY_SECURITY] != 0;
}

}  // namespace

//--------------------------------------------------------------------------
// Classification
//--------------------------------------------------------------------------

void Parser::classify(PeFile& image) {
  switch (image.subsystem) {
    case Subsystem::Native:
    case Subsystem::NativeWindows:
    case Subsystem::EfiBootServiceDriver:
    case Subsystem::EfiRuntimeDriver:
    case Subsystem::WindowsBootApplication:
    case Subsystem::Xbox:
      image.file_kind = FileKind::Driver;
      break;
    default:
      image.file_kind = (image.characteristics & IMAGE_FILE_DLL) != 0
                            ? FileKind::Library
                            : FileKind::Executable;
      if (!image.exports.empty()) {
        image.file_kind = FileKind::KernelModule;
      }
      break;
  }

  if (has_kernel_entry_export(image)) {
    image.file_kind = FileKind::Driver;
  }

  // Copy the normalised optional header into the reportable fields.
  image.subsystem = static_cast<Subsystem>(optional_.subsystem);
  image.subsystem_raw = optional_.subsystem;
  image.dll_characteristics = optional_.dll_characteristics;
  image.major_subsystem_version = optional_.subsystem_version_major;
  image.minor_subsystem_version = optional_.subsystem_version_minor;
  image.entry_point_rva = optional_.entry_point;
  image.image_base = optional_.image_base;
  image.section_alignment = optional_.section_alignment;
  image.file_alignment = optional_.file_alignment;
  image.size_of_image = optional_.size_of_image;
  image.size_of_headers = optional_.size_of_headers;
  image.linker_major = optional_.major_linker;
  image.linker_minor = optional_.minor_linker;
  image.number_of_rva_and_sizes = optional_.number_of_rva_and_sizes;
  image.win_sdk_version = optional_.win32_version;

  image.dynamic_base = (optional_.dll_characteristics &
                        IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0;
  image.nx_compat = (optional_.dll_characteristics &
                     IMAGE_DLLCHARACTERISTICS_NX_COMPAT) != 0;
  image.force_integrity = (optional_.dll_characteristics &
                           IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY) != 0;
  image.no_seh = (optional_.dll_characteristics &
                  IMAGE_DLLCHARACTERISTICS_NO_SEH) != 0;
  image.terminal_server_aware = (optional_.dll_characteristics &
                                 IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE)
                                    != 0;

  if (image.entry_point_rva != 0) {
    for (SectionInfo& section : image.sections) {
      const std::uint64_t span =
          std::max<std::uint64_t>(section.virtual_size, section.raw_size);
      if (image.entry_point_rva >= section.virtual_address &&
          image.entry_point_rva < section.virtual_address + span) {
        section.contains_entry_point = true;
      }
    }
  }
}

//--------------------------------------------------------------------------
// Audit
//--------------------------------------------------------------------------

void Parser::audit(PeFile& image) {
  // Architecture support.
  if (image.architecture != Architecture::Amd64 &&
      image.architecture != Architecture::Arm64) {
    add(image, Status::Warning, "structure",
        std::string("machine type ") + to_string(image.architecture) +
            " is not a supported driver target; KRYPT analyses x64 and "
            "ARM64 images natively");
  }
  if (image.architecture == Architecture::I386) {
    add(image, Status::Warning, "structure",
        "the image targets 32 bit x86, which is not a supported kernel "
        "driver architecture on Windows 10/11");
  }

  // Writable + executable sections are the classic code injection primitive.
  for (const SectionInfo& section : image.sections) {
    if ((section.characteristics & IMAGE_SCN_MEM_WRITE) != 0 &&
        (section.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0 &&
        section.raw_size > 0) {
      add(image, Status::Warning, "security",
          "section '" + section.name +
              "' is both writable and executable (self modifying code)");
    }
    if (section.entropy >= kHighEntropyBitsPerByte &&
        section.raw_size >= kHighEntropyMinimumSize) {
      add(image, Status::Warning, "security",
          "section '" + section.name + "' has high entropy (" +
              std::format("{:.2f}", section.entropy) +
              " bits/byte) which suggests packing or encryption");
    }
  }

  // Entry point sanity.
  if (image.entry_point_rva == 0) {
    add(image, Status::Warning, "structure",
        "the image declares no entry point (AddressOfEntryPoint is 0)");
  } else if (rva_to_offset(image.entry_point_rva) < 0) {
    add(image, Status::Error, "structure",
        "entry point RVA " + str::hex32(image.entry_point_rva) +
            " does not map into the file - the image cannot be loaded");
  } else {
    for (const SectionInfo& section : image.sections) {
      const std::uint64_t span =
          std::max<std::uint64_t>(section.virtual_size, section.raw_size);
      if (image.entry_point_rva < section.virtual_address ||
          image.entry_point_rva >= section.virtual_address + span) {
        continue;
      }
      if ((section.characteristics & IMAGE_SCN_MEM_EXECUTE) == 0) {
        add(image, Status::Warning, "structure",
            "entry point lives in section '" + section.name +
                "' which is not marked executable");
      }
      break;
    }
  }

  // Driver contract checks.
  if (image.file_kind == FileKind::Driver && !has_kernel_entry_export(image)) {
    // Only native-subsystem drivers are expected to export DriverEntry; an
    // EFI boot driver legitimately does not.
    if (image.subsystem == Subsystem::Native ||
        image.subsystem == Subsystem::NativeWindows) {
      add(image, Status::Warning, "metadata",
          "a native subsystem image is expected to export DriverEntry; this "
          "one does not");
    }
  }

  // Timestamp sanity.
  if (image.time_date_stamp == 0) {
    add(image, Status::Info, "structure",
        "the linker did not stamp the COFF header (TimeDateStamp is 0), so "
        "the build time cannot be derived from the PE header");
  } else if (image.time_date_stamp > kMaxPlausibleTimestamp) {
    add(image, Status::Warning, "structure",
        "TimeDateStamp " + str::hex32(image.time_date_stamp) +
            " lies beyond 2037 and is probably forged or reproducible");
  }

  // Checksum.
  if (image.checksum_stored == 0) {
    add(image, Status::Info, "integrity",
        "the image declares no PE checksum (CheckSum is 0) - normal for "
        "many third party drivers, required for kernel binaries shipped by "
        "Microsoft");
  } else if (!image.checksum_valid) {
    add(image, Status::Error, "integrity",
        "PE checksum mismatch: header says " +
            str::hex32(image.checksum_stored) + ", the image computes to " +
            str::hex32(image.checksum_computed) +
            " - the file has been modified since it was linked");
  }

  // Certificate table presence and bounds.
  const std::uint32_t certificate_rva =
      optional_.directory_rva[IMAGE_DIRECTORY_ENTRY_SECURITY];
  const std::uint32_t certificate_size =
      optional_.directory_size[IMAGE_DIRECTORY_ENTRY_SECURITY];
  if (certificate_rva == 0 || certificate_size == 0) {
    if (image.file_kind == FileKind::Driver) {
      add(image, Status::Warning, "security",
          "the image carries no Authenticode signature table "
          "(WIN_CERTIFICATE is absent)");
    }
  } else if (static_cast<std::uint64_t>(certificate_rva) +
                 certificate_size >
             file_.size() ||
             static_cast<std::uint64_t>(certificate_rva) > file_.size()) {
    // NOTE: the security directory is a file offset, not an RVA.
    add(image, Status::Error, "integrity",
        "the certificate table [" + std::to_string(certificate_rva) + ", " +
            std::to_string(certificate_rva + certificate_size) +
            ") extends past the end of the file");
  }

  // Missing debug information is only noise for a release driver.
  if (image.debug.empty()) {
    add(image, Status::Info, "structure",
        "the debug directory is empty; PDB paths and build identifiers are "
        "unavailable");
  }

  // Import sanity.
  for (const ImportedModule& module : image.imports) {
    if (module.name.empty() || module.name == "<unresolved>" ||
        module.name == "<unnamed>" || module.name == "<empty>") {
      continue;
    }
    const std::string lowered = str::to_lower(module.name);
    if (lowered == "ntoskrnl.exe" || lowered == "ntkrnlmp.exe" ||
        lowered == "ntkrnlpa.exe" || lowered == "ntkrpamp.exe") {
      continue;  // Correct: the driver links against the kernel.
    }
    if (module.functions.empty()) {
      add(image, Status::Warning, "structure",
          "imported module '" + module.name +
              "' contributes no resolvable functions");
    }
  }

  // A CLR header in a driver is nearly always an instrumentation accident.
  if (image.has_clr_header) {
    add(image, Status::Warning, "security",
        "a CLR header in a kernel image is not loadable by the Windows "
        "loader and is a strong misconfiguration signal");
  }

  if (image.has_tls_directory && image.tls_callback_rva != 0) {
    add(image, Status::Info, "security",
        "TLS callbacks are present at RVA " +
            str::hex32(image.tls_callback_rva) +
            "; worth reviewing on a driver");
  }

  if (image.dll_characteristics == 0) {
    add(image, Status::Info, "security",
        "no DllCharacteristics are set (no ASLR / NX / CFG opt-ins)");
  }

  (void)security_dir_present(optional_.directory_rva, optional_.directory_size);
  (void)kMaxDebugEntries;
}

}  // namespace krypt::pe