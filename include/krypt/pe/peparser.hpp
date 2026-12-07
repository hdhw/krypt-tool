// KRYPT - Windows Kernel Driver Command-Line Toolkit
// The PE parser. Reads every field used by the report out of a mapped file
// and records everything suspicious it notices on the way. Fully read-only and
// allocation-bounded: a hostile file can only ever produce findings.

#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "krypt/common/error.hpp"
#include "krypt/common/status.hpp"
#include "krypt/pe/mappedfile.hpp"
#include "krypt/pe/peimage.hpp"

namespace krypt::pe {

struct ParseOptions {
  // Decode imports, exports, debug, TLS and load config in detail.
  bool deep_analysis = true;
  // Walk the .rsrc tree for version info and manifests.
  bool parse_resources = true;
};

class Parser {
 public:
  // Maps and parses `path`. On structural failure the returned `PeFile` is
  // still populated with whatever was readable and `malformed` is set, so the
  // caller can print a useful diagnosis instead of a bare error.
  [[nodiscard]] static Result<PeFile> load(std::string_view path,
                                           const ParseOptions& options = {});

 private:
  // A normalised view of the optional header. The PE32 and PE32+ layouts
  // differ in pointer widths only, so collapsing them here keeps the rest of
  // the parser free of if/else branches.
  struct OptionalHeader {
    std::uint16_t magic = 0;
    std::uint8_t major_linker = 0;
    std::uint8_t minor_linker = 0;
    std::uint32_t entry_point = 0;
    std::uint64_t base_of_code = 0;
    std::uint64_t image_base = 0;
    std::uint32_t section_alignment = 0;
    std::uint32_t file_alignment = 0;
    std::uint16_t os_version_major = 0;
    std::uint16_t os_version_minor = 0;
    std::uint16_t image_version_major = 0;
    std::uint16_t image_version_minor = 0;
    std::uint16_t subsystem_version_major = 0;
    std::uint16_t subsystem_version_minor = 0;
    std::uint32_t win32_version = 0;
    std::uint32_t size_of_image = 0;
    std::uint32_t size_of_headers = 0;
    std::uint32_t checksum = 0;
    std::uint16_t subsystem = 0;
    std::uint16_t dll_characteristics = 0;
    std::uint64_t size_of_stack_reserve = 0;
    std::uint64_t size_of_stack_commit = 0;
    std::uint64_t size_of_heap_reserve = 0;
    std::uint64_t size_of_heap_commit = 0;
    std::uint32_t loader_flags = 0;
    std::uint32_t number_of_rva_and_sizes = 0;
    std::array<std::uint32_t, 16> directory_size{};
    std::array<std::uint32_t, 16> directory_rva{};
  };

  Parser(std::string path, MappedFile file, ParseOptions options)
      : path_(std::move(path)),
        file_(std::move(file)),
        options_(options) {}

  Result<PeFile> parse();

  // Header walks. Each returns false and records a finding when the structure
  // it inspects does not validate.
  bool read_dos_header(PeFile& image);
  bool read_nt_headers(PeFile& image);
  bool read_optional_header(PeFile& image, OptionalHeader& header);
  void read_sections(PeFile& image);
  void read_directories(PeFile& image);
  void read_rich_header(PeFile& image);
  void read_imports(PeFile& image);
  void read_delay_imports(PeFile& image);
  void read_exports(PeFile& image);
  void read_debug(PeFile& image);
  void read_tls(PeFile& image);
  void read_load_config(PeFile& image);
  void read_resources(PeFile& image);
  void read_version_resource(PeFile& image, std::size_t offset,
                             std::size_t size);
  void read_manifest_resource(PeFile& image, std::size_t offset,
                              std::size_t size);
  void classify(PeFile& image);
  void audit(PeFile& image);

  // RVA -> file offset translation, -1 when unmapped.
  [[nodiscard]] std::ptrdiff_t rva_to_offset(std::uint32_t rva) const;

  void add(PeFile& image, Status severity, std::string category,
           std::string message);

  [[nodiscard]] std::string_view cstring_at(std::size_t offset,
                                            std::size_t limit = 256) const;
  [[nodiscard]] std::string wide_cstring_at(std::size_t offset,
                                            std::size_t limit = 512) const;

  std::string path_;
  MappedFile file_;
  ParseOptions options_;

  OptionalHeader optional_;
  // Scratch used while walking sections.
  std::vector<SectionInfo> sections_;
  std::size_t optional_header_offset_ = 0;
  std::size_t checksum_field_offset_ = 0;
};

//--------------------------------------------------------------------------
// Integrity primitives (also used by `verify`)
//--------------------------------------------------------------------------

// Shannon entropy in bits per byte, 0..8.
[[nodiscard]] double shannon_entropy(const void* data, std::size_t size);

// The classic PE image checksum: one's complement 16 bit sum over the whole
// file excluding the CheckSum field itself, plus the file length.
[[nodiscard]] std::uint32_t compute_pe_checksum(
    const void* data, std::size_t size, std::size_t checksum_field_offset);

}  // namespace krypt::pe