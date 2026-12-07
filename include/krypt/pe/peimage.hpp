// KRYPT - Windows Kernel Driver Command-Line Toolkit
// The PE data model: everything KRYPT knows about an image after parsing.
// Plain aggregate types with no ownership, so they can be passed around,
// diffed and unit tested without dragging the mapping along.

#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "krypt/common/status.hpp"

namespace krypt::pe {

//--------------------------------------------------------------------------
// Classifications
//--------------------------------------------------------------------------

enum class Architecture {
  Unknown,
  I386,
  Amd64,
  Arm,
  Arm64,
  Ia64,
  Mips,
  Alpha64,
  LoongArch64,
  RiscV64,
  ChpeX86,
  Arm64Ec,
  Arm64X,
};

enum class Subsystem {
  Unknown,
  Native,
  WindowsGui,
  WindowsCui,
  Os2Cui,
  PosixCui,
  NativeWindows,
  WindowsCeGui,
  EfiApplication,
  EfiBootServiceDriver,
  EfiRuntimeDriver,
  EfiRom,
  Xbox,
  WindowsBootApplication,
};

enum class FileKind { Unknown, Driver, Executable, Library, KernelModule };

enum class SectionFlags : std::uint32_t {
  None = 0,
  Executable = 1u << 0,
  Writable = 1u << 1,
  Readable = 1u << 2,
  Discardable = 1u << 3,
  Shared = 1u << 4,
  Uninitialized = 1u << 5,
  ContainsCode = 1u << 6,
  ContainsInitializedData = 1u << 7,
};

[[nodiscard]] constexpr SectionFlags operator|(SectionFlags a, SectionFlags b) {
  return static_cast<SectionFlags>(static_cast<std::uint32_t>(a) |
                                   static_cast<std::uint32_t>(b));
}
[[nodiscard]] constexpr SectionFlags operator&(SectionFlags a, SectionFlags b) {
  return static_cast<SectionFlags>(static_cast<std::uint32_t>(a) &
                                   static_cast<std::uint32_t>(b));
}

[[nodiscard]] const char* to_string(Architecture architecture) noexcept;
[[nodiscard]] const char* to_string(Subsystem subsystem) noexcept;
[[nodiscard]] const char* to_string(FileKind kind) noexcept;

// "IMAGE_FILE_MACHINE_AMD64" style constant name for a raw machine value.
[[nodiscard]] std::string machine_constant_name(std::uint16_t machine);

// Short report tag: "AMD64", "ARM64", "I386". Falls back to the full name.
[[nodiscard]] std::string architecture_tag(Architecture architecture);

//--------------------------------------------------------------------------
// Findings
//--------------------------------------------------------------------------

// A single observation produced while inspecting. `severity` decides which
// glyph it renders with; `category` groups it ("structure", "security",
// "integrity", "metadata").
struct Finding {
  Status severity = Status::Info;
  std::string category;
  std::string message;
};

//--------------------------------------------------------------------------
// Sections, directories, imports, exports
//--------------------------------------------------------------------------

struct SectionInfo {
  std::string name;                // trimmed, "." preserved
  std::uint32_t virtual_size = 0;  // SizeOfRawData
  std::uint32_t virtual_address = 0;
  std::uint32_t raw_size = 0;      // VirtualSize from the header
  std::uint32_t raw_pointer = 0;
  std::uint32_t characteristics = 0;
  SectionFlags flags = SectionFlags::None;

  // Shannon entropy of the raw bytes, 0.0..8.0. Used to flag packed or
  // encrypted regions.
  double entropy = 0.0;

  bool raw_data_in_file = true;
  bool contains_entry_point = false;
  bool zero_raw_data = false;
};

// Data directory row.
struct DirectoryEntry {
  std::uint32_t index = 0;
  std::string name;
  std::uint32_t rva = 0;
  std::uint32_t size = 0;
  bool present = false;
};

struct ImportedFunction {
  std::string name;  // empty for ordinal-only imports
  std::uint16_t ordinal = 0;
  std::uint16_t hint = 0;
  bool by_ordinal = false;
};

struct ImportedModule {
  std::string name;
  std::vector<ImportedFunction> functions;
  std::uint32_t time_date_stamp = 0;
  std::uint32_t bound_rva = 0;
  bool bound = false;
};

struct ExportedSymbol {
  std::string name;
  std::uint32_t ordinal = 0;
  std::uint32_t rva = 0;
  bool forwarder = false;
  std::string forwarder_name;
};

//--------------------------------------------------------------------------
// Resource / version metadata
//--------------------------------------------------------------------------

// Top level resource summary.
struct ResourceSummary {
  bool has_version = false;
  bool has_manifest = false;
  bool has_icon = false;
  bool has_message_table = false;
  bool has_wdf = false;
  std::vector<std::string> types;  // "VERSION", "MANIFEST", "MESSAGETABLE"...
  std::vector<std::string> manifest_guids;
};

struct VersionInfo {
  bool present = false;
  std::string company;
  std::string description;
  std::string file_version;
  std::string product_version;
  std::string internal_name;
  std::string original_name;
  std::string legal_copyright;
  std::string legal_trademarks;
  std::string comments;
  std::string product_name;

  std::uint16_t file_version_parts[4] = {0, 0, 0, 0};
  std::uint16_t product_version_parts[4] = {0, 0, 0, 0};
  std::uint32_t file_flags = 0;
  std::uint32_t file_os = 0;
  std::uint32_t file_type = 0;
  std::uint32_t file_subtype = 0;
};

struct DebugEntry {
  std::string name;      // "CODEVIEW", "REPRO", "VC_FEATURE", ...
  std::string pdb_path;  // RSDS path when present
  std::string guid;      // canonical GUID for CodeView
  std::uint32_t age = 0;
};

//--------------------------------------------------------------------------
// The image
//--------------------------------------------------------------------------

struct PeFile {
  // Provenance
  std::string path;
  std::uint64_t size = 0;

  // Structural outcome
  bool has_dos_header = false;
  bool has_nt_signature = false;
  bool is_pe = false;
  bool is_pe32 = false;       // 0x10B
  bool is_pe32_plus = false;  // 0x20B
  bool malformed = false;
  std::string malformed_reason;

  // COFF header
  std::uint16_t machine = 0;
  Architecture architecture = Architecture::Unknown;
  std::uint16_t number_of_sections = 0;
  std::uint16_t characteristics = 0;
  std::uint32_t time_date_stamp = 0;
  std::uint16_t size_of_optional_header = 0;
  bool has_rich_header = false;
  std::string rich_linker;

  // Optional header
  std::uint16_t optional_magic = 0;
  std::uint16_t linker_major = 0;
  std::uint16_t linker_minor = 0;
  std::uint32_t entry_point_rva = 0;
  std::uint64_t image_base = 0;
  std::uint32_t section_alignment = 0;
  std::uint32_t file_alignment = 0;
  std::uint32_t size_of_image = 0;
  std::uint32_t size_of_headers = 0;
  std::uint32_t checksum_stored = 0;
  std::uint32_t checksum_computed = 0;
  bool checksum_valid = false;
  std::uint16_t subsystem_raw = 0;
  Subsystem subsystem = Subsystem::Unknown;
  std::uint16_t dll_characteristics = 0;
  std::uint16_t major_subsystem_version = 0;
  std::uint16_t minor_subsystem_version = 0;
  std::uint32_t number_of_rva_and_sizes = 0;
  std::uint32_t win_sdk_version = 0;

  FileKind file_kind = FileKind::Unknown;
  bool has_clr_header = false;
  bool has_tls_directory = false;
  std::uint32_t tls_callback_rva = 0;
  bool dynamic_base = false;
  bool nx_compat = false;
  bool force_integrity = false;
  bool no_seh = false;
  bool terminal_server_aware = false;
  bool guard_cf_enabled = false;

  std::vector<SectionInfo> sections;
  std::vector<DirectoryEntry> directories;
  std::vector<ImportedModule> imports;
  std::vector<ExportedSymbol> exports;
  std::vector<DebugEntry> debug;
  ResourceSummary resources;
  VersionInfo version;
  std::vector<Finding> findings;

  //--------------------------------------------------------------------------
  // Derived helpers
  //--------------------------------------------------------------------------

  [[nodiscard]] bool has_export(std::string_view name) const;
  [[nodiscard]] bool imports_module(std::string_view name) const;
  [[nodiscard]] bool imports_symbol(std::string_view name) const;
  [[nodiscard]] const SectionInfo* section_by_name(
      std::string_view name) const;

  // True when the image declares itself a kernel mode driver (native
  // subsystem and/or a DriverEntry export).
  [[nodiscard]] bool is_kernel_mode() const;

  [[nodiscard]] std::size_t total_imported_functions() const;

  [[nodiscard]] std::vector<const Finding*> findings_at(
      Status minimum_severity) const;

  [[nodiscard]] Status worst_severity() const;
};

}  // namespace krypt::pe