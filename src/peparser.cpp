// KRYPT - Windows Kernel Driver Command-Line Toolkit
// The PE parser driver: file mapping, header walks, directory enumeration and
// the integrity primitives. Nothing here writes to the file, executes it or
// maps it as an image: the bytes are read through a guarded view and every
// structural anomaly becomes a Finding rather than a crash.
//
// The parser is deliberately split across translation units so that each one
// stays readable:
//   peparser.cpp       headers, sections, directories, RVA translation
//   peparser_symbols   imports, delay imports, exports, debug, TLS, load config
//   peparser_resources resource tree, version info, manifests
//   peparser_audit     driver classification and the findings audit

#include "krypt/pe/peparser.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <format>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

#include <windows.h>

#include "krypt/common/strings.hpp"

namespace krypt::pe {
namespace {

constexpr std::uint16_t kDosSignature = IMAGE_DOS_SIGNATURE;  // 0x5A4D
constexpr std::uint32_t kNtSignature = IMAGE_NT_SIGNATURE;    // 0x00004550
constexpr std::uint16_t kOptionalPe32Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
constexpr std::uint16_t kOptionalPe32PlusMagic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;

// Guards against pathological files.
constexpr std::uint16_t kMaxSections = 96;
constexpr std::uint32_t kMaxDirectoryEntries = 64;
constexpr std::uint32_t kMaxImportedModules = 4096;
constexpr std::uint32_t kMaxFunctionsPerModule = 65536;
constexpr std::uint32_t kMaxExportedSymbols = 65536;
constexpr std::uint32_t kMaxTlsCallbacks = 64;
constexpr std::size_t kMaxManifestBytes = 1 << 20;

// Data directory names, indexed by IMAGE_DIRECTORY_ENTRY_*.
constexpr const char* kDirectoryNames[] = {
    "export table",
    "import table",
    "resource table",
    "exception table",
    "security (certificate) table",
    "base relocation table",
    "debug directory",
    "architecture specific data",
    "global pointer register (RVA)",
    "TLS directory",
    "load configuration table",
    "bound import table",
    "import address table",
    "delay import descriptor",
    "CLR runtime header",
    "reserved",
};

SectionFlags section_flags_from(std::uint32_t characteristics) {
  SectionFlags flags = SectionFlags::None;
  const bool code = (characteristics & IMAGE_SCN_CNT_CODE) != 0;
  const bool initialized_data =
      (characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA) != 0;
  const bool uninitialized_data =
      (characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA) != 0;

  if ((characteristics & IMAGE_SCN_MEM_EXECUTE) != 0) {
    flags = flags | SectionFlags::Executable;
  }
  if ((characteristics & IMAGE_SCN_MEM_WRITE) != 0) {
    flags = flags | SectionFlags::Writable;
  }
  if ((characteristics & (IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)) != 0) {
    flags = flags | SectionFlags::Readable;
  }
  if ((characteristics & IMAGE_SCN_MEM_DISCARDABLE) != 0) {
    flags = flags | SectionFlags::Discardable;
  }
  if ((characteristics & IMAGE_SCN_MEM_SHARED) != 0) {
    flags = flags | SectionFlags::Shared;
  }
  if (uninitialized_data && !initialized_data) {
    flags = flags | SectionFlags::Uninitialized;
  }
  if (code) flags = flags | SectionFlags::ContainsCode;
  if (initialized_data) {
    flags = flags | SectionFlags::ContainsInitializedData;
  }
  return flags;
}

// IMAGE_FILE_MACHINE_* -> Architecture. A switch rather than a static_cast:
// the enum is grouped for reporting, and a wrong cast silently reports
// "unknown" for perfectly good drivers.
Architecture architecture_from_machine(std::uint16_t machine) noexcept {
  switch (machine) {
    case IMAGE_FILE_MACHINE_I386: return Architecture::I386;
    case IMAGE_FILE_MACHINE_AMD64: return Architecture::Amd64;
    case IMAGE_FILE_MACHINE_ARM:
    case IMAGE_FILE_MACHINE_ARMNT: return Architecture::Arm;
    case IMAGE_FILE_MACHINE_ARM64: return Architecture::Arm64;
    case IMAGE_FILE_MACHINE_IA64: return Architecture::Ia64;
    case IMAGE_FILE_MACHINE_R4000:
    case IMAGE_FILE_MACHINE_WCEMIPSV2:
    case IMAGE_FILE_MACHINE_MIPSFPU:
    case IMAGE_FILE_MACHINE_MIPSFPU16:
    case IMAGE_FILE_MACHINE_MIPS16: return Architecture::Mips;
    case IMAGE_FILE_MACHINE_ALPHA:
    case IMAGE_FILE_MACHINE_ALPHA64:
    case IMAGE_FILE_MACHINE_AM33: return Architecture::Alpha64;
    default: return Architecture::Unknown;
  }
}

std::string trim_section_name(const char* name, std::size_t size) {
  std::size_t length = 0;
  while (length < size && name[length] != '\0') ++length;
  // 8-byte names are not NUL terminated when they use all 8 slots.
  if (length == size && size == 8) return std::string(name, size);
  return std::string(name, length);
}

std::string resource_type_name(std::uint32_t type) {
  switch (type) {
    case 1: return "CURSOR";
    case 2: return "BITMAP";
    case 3: return "ICON";
    case 4: return "MENU";
    case 5: return "DIALOG";
    case 6: return "STRING";
    case 7: return "FONTDIR";
    case 8: return "FONT";
    case 9: return "ACCELERATOR";
    case 10: return "RCDATA";
    case 11: return "MESSAGETABLE";
    case 12: return "GROUP_CURSOR";
    case 14: return "GROUP_ICON";
    case 16: return "VERSION";
    case 19: return "PNG";
    case 23: return "CONFIGURATION";
    case 24: return "MANIFEST";
    case 1005: return "WOW";
    default: return {};
  }
}

}  // namespace

//--------------------------------------------------------------------------
// Integrity primitives
//--------------------------------------------------------------------------

double shannon_entropy(const void* data, std::size_t size) {
  if (data == nullptr || size == 0) return 0.0;

  std::array<std::uint64_t, 256> histogram{};
  const auto* bytes = static_cast<const unsigned char*>(data);
  for (std::size_t i = 0; i < size; ++i) ++histogram[bytes[i]];

  double entropy = 0.0;
  const double total = static_cast<double>(size);
  for (std::uint64_t count : histogram) {
    if (count == 0) continue;
    const double probability = static_cast<double>(count) / total;
    entropy -= probability * std::log2(probability);
  }
  return entropy;
}

std::uint32_t compute_pe_checksum(const void* data, std::size_t size,
                                   std::size_t checksum_field_offset) {
  if (data == nullptr || size == 0) return 0;

  const auto* bytes = static_cast<const unsigned char*>(data);
  std::uint64_t sum = 0;

  std::size_t i = 0;
  while (i + 2 <= size) {
    // The 4 byte CheckSum field itself is excluded.
    if (checksum_field_offset != 0 &&
        i >= checksum_field_offset && i < checksum_field_offset + 4) {
      i += 2;
      continue;
    }
    const auto word =
        static_cast<std::uint16_t>(bytes[i] | (bytes[i + 1] << 8));
    sum += word;
    sum = (sum & 0xFFFF) + (sum >> 16);
    i += 2;
  }
  if ((size & 1) != 0) {
    sum += bytes[size - 1];
    sum = (sum & 0xFFFF) + (sum >> 16);
  }

  sum = (sum & 0xFFFF) + (sum >> 16);
  sum += static_cast<std::uint64_t>(size);
  return static_cast<std::uint32_t>(sum);
}

//--------------------------------------------------------------------------
// Load and parse
//--------------------------------------------------------------------------

Result<PeFile> Parser::load(std::string_view path, const ParseOptions& options) {
  Result<MappedFile> mapped = MappedFile::open(path);
  if (!mapped) return mapped.error();

  Parser parser(std::string(path), std::move(mapped.value()), options);
  return parser.parse();
}

Result<PeFile> Parser::parse() {
  PeFile image;
  image.path = path_;
  image.size = file_.size();

  if (!read_dos_header(image)) return image;

  if (!read_nt_headers(image)) {
    image.malformed = true;
    image.malformed_reason = "missing or invalid NT header signature";
    return image;
  }

  if (!read_optional_header(image, optional_)) {
    image.malformed = true;
    image.malformed_reason = "unrecognised optional header layout";
    return image;
  }

  read_rich_header(image);
  read_sections(image);

  image.checksum_stored = optional_.checksum;
  image.checksum_computed =
      compute_pe_checksum(file_.data(), file_.size(),
                          checksum_field_offset_);
  image.checksum_valid =
      image.checksum_stored != 0 &&
      image.checksum_stored == image.checksum_computed;

  read_directories(image);
  if (options_.deep_analysis) {
    read_imports(image);
    read_delay_imports(image);
    read_exports(image);
    read_debug(image);
    read_tls(image);
    read_load_config(image);
  }
  if (options_.parse_resources) {
    read_resources(image);
  }

  classify(image);
  audit(image);
  return image;
}

void Parser::add(PeFile& image, Status severity, std::string category,
                 std::string message) {
  image.findings.push_back(
      Finding{severity, std::move(category), std::move(message)});
}

std::string_view Parser::cstring_at(std::size_t offset, std::size_t limit) const {
  return file_.cstring(offset, limit);
}

std::string Parser::wide_cstring_at(std::size_t offset, std::size_t limit) const {
  const std::string_view raw = file_.cstring_wide(offset, limit);
  if (raw.empty()) return {};
  const auto* wide = reinterpret_cast<const wchar_t*>(raw.data());
  return str::narrow(std::wstring_view(wide, raw.size() / sizeof(wchar_t)));
}

//--------------------------------------------------------------------------
// Headers
//--------------------------------------------------------------------------

bool Parser::read_dos_header(PeFile& image) {
  const IMAGE_DOS_HEADER* dos = file_.at<IMAGE_DOS_HEADER>(0);
  if (dos == nullptr) {
    add(image, Status::Error, "structure",
        "file is too small to contain an IMAGE_DOS_HEADER (" +
            std::to_string(sizeof(IMAGE_DOS_HEADER)) + " bytes)");
    image.malformed = true;
    image.malformed_reason = "truncated before the DOS header";
    return false;
  }

  image.has_dos_header = true;
  if (dos->e_magic != kDosSignature) {
    add(image, Status::Error, "structure",
        "IMAGE_DOS_HEADER.e_magic is " + str::hex32(dos->e_magic) +
            ", expected 0x5A4D (\"MZ\") - this is not a PE image");
    image.malformed = true;
    image.malformed_reason = "invalid DOS signature";
    return false;
  }
  return true;
}

bool Parser::read_nt_headers(PeFile& image) {
  const IMAGE_DOS_HEADER* dos = file_.at<IMAGE_DOS_HEADER>(0);
  if (dos == nullptr) return false;

  const auto lfanew = static_cast<std::uint32_t>(dos->e_lfanew);
  if (lfanew == 0 || lfanew > file_.size() ||
      lfanew + sizeof(IMAGE_NT_HEADERS32) > file_.size()) {
    add(image, Status::Error, "structure",
        "IMAGE_DOS_HEADER.e_lfanew (" + str::hex32(lfanew) +
            ") points outside the file");
    image.malformed = true;
    image.malformed_reason = "e_lfanew is out of range";
    return false;
  }

  const IMAGE_NT_HEADERS32* nt =
      file_.at<IMAGE_NT_HEADERS32>(static_cast<std::size_t>(lfanew));
  if (nt == nullptr) {
    add(image, Status::Error, "structure",
        "IMAGE_NT_HEADERS does not fit inside the file");
    return false;
  }

  if (nt->Signature != kNtSignature) {
    add(image, Status::Error, "structure",
        "IMAGE_NT_HEADERS.Signature is " + str::hex32(nt->Signature) +
            ", expected 0x00004550 (\"PE\\0\\0\")");
    return false;
  }

  image.has_nt_signature = true;
  image.is_pe = true;
  image.machine = nt->FileHeader.Machine;
  image.architecture = architecture_from_machine(image.machine);
  image.number_of_sections = nt->FileHeader.NumberOfSections;
  image.characteristics = nt->FileHeader.Characteristics;
  image.time_date_stamp = nt->FileHeader.TimeDateStamp;
  image.size_of_optional_header = nt->FileHeader.SizeOfOptionalHeader;
  optional_header_offset_ = static_cast<std::size_t>(lfanew) +
                            offsetof(IMAGE_NT_HEADERS32, OptionalHeader);

  if (nt->FileHeader.SizeOfOptionalHeader != 0 &&
      nt->FileHeader.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER32)) {
    add(image, Status::Warning, "structure",
        "SizeOfOptionalHeader (" +
            std::to_string(nt->FileHeader.SizeOfOptionalHeader) +
            ") is smaller than a PE32 optional header");
  }
  return true;
}

bool Parser::read_optional_header(PeFile& image, OptionalHeader& header) {
  if (optional_header_offset_ == 0) return false;

  const std::uint16_t* magic =
      file_.at<std::uint16_t>(optional_header_offset_);
  if (magic == nullptr) {
    add(image, Status::Error, "structure",
        "optional header does not fit inside the file");
    return false;
  }

  const bool pe32_plus = *magic == kOptionalPe32PlusMagic;
  const bool pe32 = *magic == kOptionalPe32Magic;
  if (!pe32_plus && !pe32) {
    add(image, Status::Error, "structure",
        "unknown optional header magic " + str::hex32(*magic) +
            " (expected 0x10B IMAGE_NT_OPTIONAL_HDR32_MAGIC or 0x20B "
            "IMAGE_NT_OPTIONAL_HDR64_MAGIC)");
    return false;
  }

  image.is_pe32 = pe32;
  image.is_pe32_plus = pe32_plus;

  if (pe32_plus) {
    const IMAGE_OPTIONAL_HEADER64* optional =
        file_.at<IMAGE_OPTIONAL_HEADER64>(optional_header_offset_);
    if (optional == nullptr) {
      add(image, Status::Error, "structure",
          "IMAGE_OPTIONAL_HEADER64 does not fit inside the file");
      return false;
    }
    header.magic = optional->Magic;
    header.major_linker = optional->MajorLinkerVersion;
    header.minor_linker = optional->MinorLinkerVersion;
    header.entry_point = optional->AddressOfEntryPoint;
    header.base_of_code = optional->BaseOfCode;
    header.image_base = optional->ImageBase;
    header.section_alignment = optional->SectionAlignment;
    header.file_alignment = optional->FileAlignment;
    header.os_version_major = optional->MajorOperatingSystemVersion;
    header.os_version_minor = optional->MinorOperatingSystemVersion;
    header.image_version_major = optional->MajorImageVersion;
    header.image_version_minor = optional->MinorImageVersion;
    header.subsystem_version_major = optional->MajorSubsystemVersion;
    header.subsystem_version_minor = optional->MinorSubsystemVersion;
    header.win32_version = optional->Win32VersionValue;
    header.size_of_image = optional->SizeOfImage;
    header.size_of_headers = optional->SizeOfHeaders;
    header.checksum = optional->CheckSum;
    header.subsystem = optional->Subsystem;
    header.dll_characteristics = optional->DllCharacteristics;
    header.size_of_stack_reserve = optional->SizeOfStackReserve;
    header.size_of_stack_commit = optional->SizeOfStackCommit;
    header.size_of_heap_reserve = optional->SizeOfHeapReserve;
    header.size_of_heap_commit = optional->SizeOfHeapCommit;
    header.loader_flags = optional->LoaderFlags;
    header.number_of_rva_and_sizes = optional->NumberOfRvaAndSizes;
    checksum_field_offset_ = optional_header_offset_ +
                             offsetof(IMAGE_OPTIONAL_HEADER64, CheckSum);
    for (int i = 0; i < 16; ++i) {
      header.directory_rva[static_cast<std::size_t>(i)] =
          optional->DataDirectory[i].VirtualAddress;
      header.directory_size[static_cast<std::size_t>(i)] =
          optional->DataDirectory[i].Size;
    }
  } else {
    const IMAGE_OPTIONAL_HEADER32* optional =
        file_.at<IMAGE_OPTIONAL_HEADER32>(optional_header_offset_);
    if (optional == nullptr) {
      add(image, Status::Error, "structure",
          "IMAGE_OPTIONAL_HEADER32 does not fit inside the file");
      return false;
    }
    header.magic = optional->Magic;
    header.major_linker = optional->MajorLinkerVersion;
    header.minor_linker = optional->MinorLinkerVersion;
    header.entry_point = optional->AddressOfEntryPoint;
    header.base_of_code = optional->BaseOfCode;
    header.image_base = optional->ImageBase;
    header.section_alignment = optional->SectionAlignment;
    header.file_alignment = optional->FileAlignment;
    header.os_version_major = optional->MajorOperatingSystemVersion;
    header.os_version_minor = optional->MinorOperatingSystemVersion;
    header.image_version_major = optional->MajorImageVersion;
    header.image_version_minor = optional->MinorImageVersion;
    header.subsystem_version_major = optional->MajorSubsystemVersion;
    header.subsystem_version_minor = optional->MinorSubsystemVersion;
    header.win32_version = optional->Win32VersionValue;
    header.size_of_image = optional->SizeOfImage;
    header.size_of_headers = optional->SizeOfHeaders;
    header.checksum = optional->CheckSum;
    header.subsystem = optional->Subsystem;
    header.dll_characteristics = optional->DllCharacteristics;
    header.size_of_stack_reserve = optional->SizeOfStackReserve;
    header.size_of_stack_commit = optional->SizeOfStackCommit;
    header.size_of_heap_reserve = optional->SizeOfHeapReserve;
    header.size_of_heap_commit = optional->SizeOfHeapCommit;
    header.loader_flags = optional->LoaderFlags;
    header.number_of_rva_and_sizes = optional->NumberOfRvaAndSizes;
    checksum_field_offset_ = optional_header_offset_ +
                             offsetof(IMAGE_OPTIONAL_HEADER32, CheckSum);
    for (int i = 0; i < 16; ++i) {
      header.directory_rva[static_cast<std::size_t>(i)] =
          optional->DataDirectory[i].VirtualAddress;
      header.directory_size[static_cast<std::size_t>(i)] =
          optional->DataDirectory[i].Size;
    }
  }

  // Sanity: the declared optional header size must cover the directory array.
  const auto expected =
      static_cast<std::uint16_t>(pe32_plus ? sizeof(IMAGE_OPTIONAL_HEADER64)
                                           : sizeof(IMAGE_OPTIONAL_HEADER32));
  if (image.size_of_optional_header < expected) {
    add(image, Status::Warning, "structure",
        "SizeOfOptionalHeader (" +
            std::to_string(image.size_of_optional_header) +
            ") is smaller than the expected " + std::to_string(expected) +
            " bytes");
  }

  return true;
}

//--------------------------------------------------------------------------
// Rich header (stub metadata)
//--------------------------------------------------------------------------

void Parser::read_rich_header(PeFile& image) {
  if (optional_header_offset_ == 0 || optional_header_offset_ > file_.size()) {
    return;
  }

  // The Rich header lives in the DOS stub, between the MS stub program and the
  // PE header. Both markers ("Rich" and "DanS") are stored in the clear, so a
  // byte search is enough to recognise it.
  const std::size_t stub_size = std::min<std::size_t>(
      optional_header_offset_, sizeof(IMAGE_DOS_HEADER) + 512);
  const std::string_view view =
      file_.bytes(sizeof(IMAGE_DOS_HEADER), stub_size);

  const std::size_t rich = view.find("Rich", 0);
  const std::size_t dans = view.find("DanS", 0);
  if (rich == std::string_view::npos && dans == std::string_view::npos) {
    return;
  }

  image.has_rich_header = true;

  if (rich == std::string_view::npos || dans == std::string_view::npos ||
      dans <= rich) {
    image.rich_linker = "present (header could not be decoded)";
    return;
  }

  // The key follows the "Rich" signature, stored unmasked. Every following
  // entry is a (productId:build, count) pair XOR'd with it.
  const std::size_t rich_absolute = sizeof(IMAGE_DOS_HEADER) + rich;
  const std::uint32_t* key_word = file_.at<std::uint32_t>(rich_absolute + 4);
  if (key_word == nullptr) {
    image.rich_linker = "present (key out of range)";
    return;
  }
  const std::uint32_t key = *key_word;

  struct ProductEntry {
    std::uint16_t product;
    std::uint16_t build;
    std::uint32_t count;
  };

  std::vector<ProductEntry> entries;
  std::size_t cursor = rich_absolute + 8;
  const std::size_t end = sizeof(IMAGE_DOS_HEADER) + dans;
  while (cursor + 4 <= end && entries.size() < 64) {
    const std::uint32_t* masked = file_.at<std::uint32_t>(cursor);
    if (masked == nullptr) break;
    const std::uint32_t plain = *masked ^ key;
    ProductEntry entry{};
    entry.product = static_cast<std::uint16_t>((plain >> 16) & 0xFFFF);
    entry.build = static_cast<std::uint16_t>(plain & 0xFFFF);
    ++cursor;
    const std::uint32_t* count_word = file_.at<std::uint32_t>(cursor);
    if (count_word == nullptr) break;
    entry.count = *count_word ^ key;
    cursor += 4;
    if (entry.product == 0 && entry.build == 0) break;
    entries.push_back(entry);
  }

  if (entries.empty()) {
    image.rich_linker = "present";
    return;
  }

  // The product ids carry a well known meaning (see the "Rich header" analysis
  // by Casini / hasherezade). Only the common Microsoft tool chain entries are
  // named so the report never invents details.
  static const struct {
    std::uint16_t id;
    const char* name;
  } kKnownProducts[] = {
      {0x0000, "unknown"},
      {0x0001, "import"},
      {0x0002, "linker"},
      {0x0003, "Cvtomf"},
      {0x0004, "link 5.x"},
      {0x0005, "link 5.20"},
      {0x0006, "cvtres"},
      {0x0007, "link 6.0"},
      {0x0008, "masm"},
      {0x0009, "link 6.10"},
      {0x000A, "utc C"},
      {0x000B, "utc C++"},
      {0x000C, "align"},
      {0x000D, "aliasobj"},
      {0x000E, "utc asm"},
      {0x000F, "masm (mlx64)"},
      {0x0010, "link 6.20"},
      {0x0011, "link 7.00"},
      {0x0012, "link 8.00"},
      {0x0013, "unknown"},
      {0x0014, "link 9.00"},
      {0x0015, "unknown"},
      {0x0016, "link 10.00"},
      {0x0017, "link 11.00"},
      {0x0018, "link 12.00"},
      {0x0019, "link 14.00"},
      {0x001A, "link 14.10"},
      {0x001B, "link 14.20"},
      {0x001C, "link 14.30"},
  };

  std::string summary;
  for (const ProductEntry& entry : entries) {
    if (entry.product == 0) continue;
    const char* name = "linker/tool";
    for (const auto& known : kKnownProducts) {
      if (known.id == entry.product) {
        name = known.name;
        break;
      }
    }
    if (!summary.empty()) summary += ", ";
    summary += std::string(name) + " (" + std::to_string(entry.count) + "x)";
  }

  image.rich_linker = summary.empty() ? "present" : summary;
}

//--------------------------------------------------------------------------
// Sections
//--------------------------------------------------------------------------

void Parser::read_sections(PeFile& image) {
  if (image.number_of_sections == 0) {
    add(image, Status::Warning, "structure",
        "IMAGE_FILE_HEADER.NumberOfSections is 0");
    return;
  }
  if (image.number_of_sections > kMaxSections) {
    add(image, Status::Error, "structure",
        "NumberOfSections (" + std::to_string(image.number_of_sections) +
            ") exceeds the supported maximum of " +
            std::to_string(kMaxSections));
    image.number_of_sections = kMaxSections;
  }

  const std::size_t table_offset =
      optional_header_offset_ + image.size_of_optional_header;
  if (table_offset > file_.size()) {
    add(image, Status::Error, "structure",
        "section table starts beyond the end of the file");
    return;
  }

  const std::size_t table_size =
      static_cast<std::size_t>(image.number_of_sections) *
      sizeof(IMAGE_SECTION_HEADER);
  if (!file_.in_range(table_offset, table_size)) {
    add(image, Status::Warning, "structure",
        "section table is truncated (" +
            std::to_string(table_offset + table_size) +
            " bytes required, file holds " + std::to_string(file_.size()) +
            "); only the sections that fit will be parsed");
  }

  const std::size_t available =
      (file_.size() - table_offset) / sizeof(IMAGE_SECTION_HEADER);
  const std::size_t count = std::min<std::size_t>(
      static_cast<std::size_t>(image.number_of_sections), available);

  for (std::size_t i = 0; i < count; ++i) {
    const IMAGE_SECTION_HEADER* section = file_.at<IMAGE_SECTION_HEADER>(
        table_offset + i * sizeof(IMAGE_SECTION_HEADER));
    if (section == nullptr) break;

    SectionInfo info;
    info.name = trim_section_name(
        reinterpret_cast<const char*>(section->Name), sizeof(section->Name));
    // Misc.VirtualSize is the in-memory size; SizeOfRawData is the on-disk
    // size. Keeping them apart is what makes RVA translation work.
    info.virtual_size = section->Misc.VirtualSize;
    info.virtual_address = section->VirtualAddress;
    info.raw_size = section->SizeOfRawData;
    info.raw_pointer = section->PointerToRawData;
    info.characteristics = section->Characteristics;
    info.flags = section_flags_from(section->Characteristics);
    info.zero_raw_data = info.raw_size == 0;

    if (info.raw_pointer + static_cast<std::uint64_t>(info.raw_size) >
        file_.size()) {
      // Reading past EOF is the single most common marker of a damaged file.
      info.raw_data_in_file = false;
      add(image, Status::Warning, "structure",
          "section '" + info.name + "' raw extent [" +
              std::to_string(info.raw_pointer) + ", " +
              std::to_string(info.raw_pointer + info.raw_size) +
              ") lies outside the " + std::to_string(file_.size()) +
              " byte file");
    } else if (info.raw_size > 0) {
      const std::string_view raw =
          file_.bytes(info.raw_pointer, info.raw_size);
      info.entropy = shannon_entropy(raw.data(), raw.size());
    }

    if (info.virtual_address != 0 &&
        (info.virtual_address & (optional_.section_alignment
                                     ? optional_.section_alignment - 1
                                     : 0xFFFF)) != 0) {
      add(image, Status::Warning, "structure",
          "section '" + info.name +
              "' VirtualAddress is not aligned to SectionAlignment (" +
              std::to_string(optional_.section_alignment) + ")");
    }

    image.sections.push_back(std::move(info));
  }

  image.number_of_sections =
      static_cast<std::uint16_t>(image.sections.size());
  sections_ = image.sections;
}

//--------------------------------------------------------------------------
// Directories
//--------------------------------------------------------------------------

void Parser::read_directories(PeFile& image) {
  const std::uint32_t entries = std::min<std::uint32_t>(
      optional_.number_of_rva_and_sizes, kMaxDirectoryEntries);
  if (entries > 16) return;

  for (std::uint32_t i = 0; i < entries; ++i) {
    DirectoryEntry entry;
    entry.index = i;
    entry.name =
        (i < std::size(kDirectoryNames)) ? kDirectoryNames[i] : "unknown";
    entry.rva = optional_.directory_rva[i];
    entry.size = optional_.directory_size[i];
    entry.present = entry.rva != 0 || entry.size != 0;
    if (entry.present && entry.rva != 0 && rva_to_offset(entry.rva) < 0) {
      add(image, Status::Warning, "structure",
          "data directory " + entry.name + " (index " + std::to_string(i) +
              ") RVA " + str::hex32(entry.rva) +
              " does not map to any section");
    }
    image.directories.push_back(std::move(entry));
  }

  image.has_clr_header =
      optional_.directory_rva[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR] != 0;
  if (image.has_clr_header) {
    add(image, Status::Warning, "metadata",
        "image contains a CLR (.NET) runtime header - unusual for a kernel "
        "mode driver");
  }
}

//--------------------------------------------------------------------------
// RVA translation
//--------------------------------------------------------------------------

std::ptrdiff_t Parser::rva_to_offset(std::uint32_t rva) const {
  if (rva < optional_.size_of_headers) {
    return static_cast<std::ptrdiff_t>(rva);
  }

  for (const SectionInfo& section : sections_) {
    if (section.virtual_address == 0) continue;
    const std::uint64_t span =
        std::max<std::uint64_t>(section.virtual_size, section.raw_size);
    if (rva >= section.virtual_address &&
        rva < section.virtual_address + span && section.raw_size != 0) {
      const std::uint64_t delta = rva - section.virtual_address;
      if (delta >= section.raw_size) return -1;
      return static_cast<std::ptrdiff_t>(section.raw_pointer + delta);
    }
  }
  return -1;
}

}  // namespace krypt::pe