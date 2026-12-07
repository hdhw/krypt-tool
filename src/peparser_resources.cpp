// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Resource parsing for the PE parser: the type/name/language tree, the
// VS_VERSIONINFO blob and the embedded assembly manifest.
//
// A resource is a directory followed by leaves, and a leaf's data offset is an
// RVA that has to be translated through the section table before it can be
// read. Both details are the ones a hand-rolled parser usually gets wrong, so
// they are documented at the point of use.

#include "krypt/pe/peparser.hpp"

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <format>
#include <functional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <windows.h>

#include "krypt/common/strings.hpp"

namespace krypt::pe {
namespace {

constexpr std::size_t kMaxManifestBytes = 1 << 20;
constexpr std::size_t kMaxResourceDepth = 4;
constexpr std::size_t kMaxResourceEntries = 4096;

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

// One level of a VS_VERSIONINFO tree. `next` is relative to the resource base
// so callers can advance without recomputing.
struct VersionBlock {
  std::uint16_t length = 0;
  std::uint16_t value_length = 0;
  std::uint16_t type = 0;
  std::string key;
  std::size_t value_offset = 0;  // relative to base, valid when value_length > 0
  std::size_t child_offset = 0;   // relative to base, valid when value_length == 0
  std::size_t next = 0;           // relative to base
  bool valid = false;
};

bool read_version_block(const MappedFile& file, std::size_t base,
                        std::size_t offset, std::size_t limit,
                        VersionBlock& out) {
  out = VersionBlock{};
  if (offset + 6 > limit) return false;
  if (!file.in_range(base + offset, 6)) return false;

  const std::uint16_t* length = file.at<std::uint16_t>(base + offset);
  const std::uint16_t* value_length = file.at<std::uint16_t>(base + offset + 2);
  const std::uint16_t* type = file.at<std::uint16_t>(base + offset + 4);
  if (length == nullptr || value_length == nullptr || type == nullptr) {
    return false;
  }
  if (*length < 6 || offset + *length > limit) {
    // A bogus length is a corrupt resource, not a reason to stop reading the
    // rest of the image.
    return false;
  }

  out.length = *length;
  out.value_length = *value_length;
  out.type = *type;

  // The key is a NUL terminated UTF-16 string.
  std::size_t cursor = offset + 6;
  std::wstring key;
  while (cursor + sizeof(wchar_t) <= offset + out.length) {
    const auto* rune = reinterpret_cast<const wchar_t*>(file.data() + base +
                                                       cursor);
    if (rune == nullptr) break;
    if (*rune == L'\0') {
      cursor += sizeof(wchar_t);
      break;
    }
    key.push_back(*rune);
    cursor += sizeof(wchar_t);
  }
  out.key = str::narrow(key);

  // Values and children start on a 4 byte boundary relative to the base.
  cursor = ((cursor + 3) / 4) * 4;
  out.value_offset = cursor;
  out.child_offset = cursor;
  out.next = offset + out.length;
  out.valid = true;
  return true;
}

// Recursively collects every (key, text value) leaf in a version tree.
void collect_version_strings(
    const MappedFile& file, std::size_t base, std::size_t offset,
    std::size_t limit, std::vector<std::pair<std::string, std::string>>& out) {
  VersionBlock block;
  if (!read_version_block(file, base, offset, limit, block)) return;

  if (block.value_length != 0) {
    if (block.type != 1) return;  // binary values are handled separately
    const std::size_t bytes =
        static_cast<std::size_t>(block.value_length) * sizeof(wchar_t);
    if (!file.in_range(base + block.value_offset, bytes)) return;
    const std::string_view raw = file.bytes(base + block.value_offset, bytes);
    const auto* wide = reinterpret_cast<const wchar_t*>(raw.data());
    std::wstring value(wide, raw.size() / sizeof(wchar_t));
    const std::size_t nul = value.find(L'\0');
    if (nul != std::wstring::npos) value.resize(nul);
    out.emplace_back(block.key, str::narrow(value));
    return;
  }

  const std::size_t end = block.next;
  std::size_t child = block.child_offset;
  while (child + 6 <= end) {
    collect_version_strings(file, base, child, end, out);
    VersionBlock next;
    if (!read_version_block(file, base, child, end, next)) break;
    if (next.next <= child) break;
    child = next.next;
  }
}

}  // namespace

void Parser::read_resources(PeFile& image) {
  const std::uint32_t rva =
      optional_.directory_rva[IMAGE_DIRECTORY_ENTRY_RESOURCE];
  const std::uint32_t size =
      optional_.directory_size[IMAGE_DIRECTORY_ENTRY_RESOURCE];
  if (rva == 0) return;

  std::ptrdiff_t base = rva_to_offset(rva);
  if (base < 0) {
    add(image, Status::Warning, "structure",
        "resource directory RVA " + str::hex32(rva) +
            " does not map into the file");
    return;
  }

  // A resource tree larger than the read cap is reported, not followed.
  if (size > kMaxManifestBytes) {
    add(image, Status::Warning, "structure",
        "resource directory is " + std::to_string(size) +
            " bytes, which exceeds the " + std::to_string(kMaxManifestBytes) +
            " byte read cap");
    return;
  }

  if (!file_.in_range(static_cast<std::size_t>(base),
                      sizeof(IMAGE_RESOURCE_DIRECTORY))) {
    return;
  }

  const IMAGE_RESOURCE_DIRECTORY* root =
      file_.at<IMAGE_RESOURCE_DIRECTORY>(static_cast<std::size_t>(base));
  if (root == nullptr) return;

  const std::uint32_t entry_count =
      root->NumberOfNamedEntries + root->NumberOfIdEntries;
  if (entry_count > kMaxResourceEntries) {
    add(image, Status::Warning, "structure",
        "resource directory declares an implausible number of entries (" +
            std::to_string(entry_count) + ")");
    return;
  }

  // The resource tree is exactly three directory levels deep (type -> name ->
  // language); the language level points at an IMAGE_RESOURCE_DATA_ENTRY.
  const std::function<void(std::uint32_t, std::string, std::size_t, int)> walk =
      [&](std::uint32_t id, std::string label, std::size_t directory_offset,
          int depth) {
        if (depth > static_cast<int>(kMaxResourceDepth)) return;
        if (!file_.in_range(directory_offset,
                            sizeof(IMAGE_RESOURCE_DIRECTORY))) {
          return;
        }
        const IMAGE_RESOURCE_DIRECTORY* directory =
            file_.at<IMAGE_RESOURCE_DIRECTORY>(directory_offset);
        if (directory == nullptr) return;

        const std::uint32_t children =
            directory->NumberOfNamedEntries + directory->NumberOfIdEntries;
        if (children == 0 || children > kMaxResourceEntries) return;
        const std::size_t entries_offset =
            directory_offset + sizeof(IMAGE_RESOURCE_DIRECTORY);

        for (std::uint32_t index = 0; index < children; ++index) {
          const IMAGE_RESOURCE_DIRECTORY_ENTRY* entry =
              file_.at<IMAGE_RESOURCE_DIRECTORY_ENTRY>(
                  entries_offset +
                  index * sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY));
          if (entry == nullptr) break;

          std::string child_label = label;
          if (depth == 0) {
            child_label = resource_type_name(id);
            if (child_label.empty()) {
              child_label = "type " + std::to_string(id);
            }
          }

          if ((entry->OffsetToData & IMAGE_RESOURCE_DATA_IS_DIRECTORY) != 0) {
            walk(entry->Id, child_label,
                 static_cast<std::size_t>(base) +
                     (entry->OffsetToData & 0x7FFFFFFFu),
                 depth + 1);
            continue;
          }

          // Leaf: the offset points at the data entry, relative to the
          // resource directory root.
          const std::size_t data_entry_offset =
              static_cast<std::size_t>(base) +
              (entry->OffsetToData & 0x7FFFFFFFu);
          const IMAGE_RESOURCE_DATA_ENTRY* data =
              file_.at<IMAGE_RESOURCE_DATA_ENTRY>(data_entry_offset);
          if (data == nullptr) continue;

          // IMAGE_RESOURCE_DATA_ENTRY::OffsetToData is an RVA, so translate it
          // like every other directory pointer before reading it as an offset.
          const std::ptrdiff_t payload = rva_to_offset(data->OffsetToData);
          if (payload < 0) {
            add(image, Status::Warning, "structure",
                "resource payload RVA " + str::hex32(data->OffsetToData) +
                    " does not map into the file");
            continue;
          }
          if (!file_.in_range(static_cast<std::size_t>(payload),
                              data->Size)) {
            add(image, Status::Warning, "structure",
                "resource payload at RVA " + str::hex32(data->OffsetToData) +
                    " is larger than the file");
            continue;
          }

          const std::size_t data_offset = static_cast<std::size_t>(payload);
          if (child_label == "VERSION") {
            image.resources.has_version = true;
            read_version_resource(image, data_offset, data->Size);
          } else if (child_label == "MANIFEST") {
            image.resources.has_manifest = true;
            read_manifest_resource(image, data_offset, data->Size);
          } else if (child_label == "MESSAGETABLE") {
            image.resources.has_message_table = true;
          } else if (child_label == "RCDATA") {
            // KMDF drivers embed the framework library stub here.
            const std::string_view payload_bytes = file_.bytes(
                data_offset, std::min<std::size_t>(data->Size, 512));
            if (payload_bytes.find("KMDF") != std::string_view::npos ||
                payload_bytes.find("WDFLDR") != std::string_view::npos ||
                payload_bytes.find("WdfDriverCreate") !=
                    std::string_view::npos) {
              image.resources.has_wdf = true;
            }
          } else if (child_label == "ICON" || child_label == "GROUP_ICON") {
            image.resources.has_icon = true;
          }
        }
      };

  const std::size_t entries_offset =
      static_cast<std::size_t>(base) + sizeof(IMAGE_RESOURCE_DIRECTORY);
  for (std::uint32_t index = 0; index < entry_count; ++index) {
    const IMAGE_RESOURCE_DIRECTORY_ENTRY* entry =
        file_.at<IMAGE_RESOURCE_DIRECTORY_ENTRY>(
            entries_offset +
            index * sizeof(IMAGE_RESOURCE_DIRECTORY_ENTRY));
    if (entry == nullptr) break;

    // Top-level type names come either from an ID or a directory name string.
    std::string type_name;
    if ((entry->Name & 0x80000000u) != 0) {
      const std::uint32_t name_offset = entry->Name & 0x7FFFFFFFu;
      if (file_.in_range(static_cast<std::size_t>(base) + name_offset,
                         sizeof(std::uint16_t))) {
        const std::uint16_t* length =
            file_.at<std::uint16_t>(static_cast<std::size_t>(base) +
                                    name_offset);
        const std::size_t text_offset = static_cast<std::size_t>(base) +
                                        name_offset +
                                        sizeof(std::uint16_t);
        if (length != nullptr &&
            file_.in_range(text_offset,
                           static_cast<std::size_t>(*length) *
                               sizeof(wchar_t))) {
          const std::string_view raw = file_.bytes(
              text_offset,
              static_cast<std::size_t>(*length) * sizeof(wchar_t));
          const auto* wide = reinterpret_cast<const wchar_t*>(raw.data());
          type_name = str::narrow(std::wstring(wide, *length));
        }
      }
    } else {
      type_name = resource_type_name(entry->Id);
    }

    if (type_name.empty()) {
      type_name = (entry->Name & 0x80000000u) != 0
                      ? "<unnamed>"
                      : "type " + std::to_string(entry->Id);
    }
    if (std::find(image.resources.types.begin(), image.resources.types.end(),
                  type_name) == image.resources.types.end()) {
      image.resources.types.push_back(type_name);
    }

    if ((entry->OffsetToData & IMAGE_RESOURCE_DATA_IS_DIRECTORY) != 0) {
      walk(entry->Id, type_name,
           static_cast<std::size_t>(base) +
               (entry->OffsetToData & 0x7FFFFFFFu),
           1);
    }
  }

  // The WDF marker also shows up as an import from WdfLdr.sys; the resource
  // pass above is the primary signal, this is the fallback.
  if (!image.resources.has_wdf &&
      (image.imports_module("WdfLdr") ||
       image.imports_symbol("WdfDriverCreate"))) {
    image.resources.has_wdf = true;
  }
}

void Parser::read_version_resource(PeFile& image, const std::size_t offset,
                                   const std::size_t size) {
  VersionBlock root;
  if (!read_version_block(file_, offset, 0, size, root)) {
    add(image, Status::Warning, "metadata",
        "the VERSION resource could not be decoded");
    return;
  }

  // The root block carries the fixed FILEVERSION structure inline.
  if (root.value_length >= 52 &&
      file_.in_range(offset + root.value_offset, 52)) {
    const std::uint32_t* signature =
        file_.at<std::uint32_t>(offset + root.value_offset);
    const std::uint64_t* file_version =
        file_.at<std::uint64_t>(offset + root.value_offset + 8);
    const std::uint64_t* product_version =
        file_.at<std::uint64_t>(offset + root.value_offset + 16);
    const std::uint32_t* file_flags =
        file_.at<std::uint32_t>(offset + root.value_offset + 28);
    const std::uint32_t* file_os =
        file_.at<std::uint32_t>(offset + root.value_offset + 32);
    const std::uint32_t* file_type =
        file_.at<std::uint32_t>(offset + root.value_offset + 36);
    const std::uint32_t* file_subtype =
        file_.at<std::uint32_t>(offset + root.value_offset + 40);

    if (signature != nullptr && *signature == 0xFEEF04BD) {
      image.version.present = true;
      if (file_version != nullptr) {
        image.version.file_version = std::format(
            "{}.{}.{}.{}", (*file_version >> 16) & 0xFFFF,
            *file_version & 0xFFFF, (*file_version >> 48) & 0xFFFF,
            (*file_version >> 32) & 0xFFFF);
        image.version.file_version_parts[0] =
            static_cast<std::uint16_t>((*file_version >> 16) & 0xFFFF);
        image.version.file_version_parts[1] =
            static_cast<std::uint16_t>(*file_version & 0xFFFF);
        image.version.file_version_parts[2] =
            static_cast<std::uint16_t>((*file_version >> 48) & 0xFFFF);
        image.version.file_version_parts[3] =
            static_cast<std::uint16_t>((*file_version >> 32) & 0xFFFF);
      }
      if (product_version != nullptr) {
        image.version.product_version = std::format(
            "{}.{}.{}.{}", (*product_version >> 16) & 0xFFFF,
            *product_version & 0xFFFF, (*product_version >> 48) & 0xFFFF,
            (*product_version >> 32) & 0xFFFF);
      }
      if (file_flags != nullptr) image.version.file_flags = *file_flags;
      if (file_os != nullptr) image.version.file_os = *file_os;
      if (file_type != nullptr) image.version.file_type = *file_type;
      if (file_subtype != nullptr) image.version.file_subtype = *file_subtype;
    }
  }

  std::vector<std::pair<std::string, std::string>> strings;
  collect_version_strings(file_, offset, 0, size, strings);

  for (const auto& [key, value] : strings) {
    if (key == "CompanyName") image.version.company = value;
    else if (key == "FileDescription") image.version.description = value;
    else if (key == "FileVersion") image.version.file_version = value;
    else if (key == "ProductVersion") image.version.product_version = value;
    else if (key == "InternalName") image.version.internal_name = value;
    else if (key == "OriginalFilename") image.version.original_name = value;
    else if (key == "LegalCopyright") image.version.legal_copyright = value;
    else if (key == "LegalTrademarks")
      image.version.legal_trademarks = value;
    else if (key == "Comments") image.version.comments = value;
    else if (key == "ProductName") image.version.product_name = value;
  }
}

void Parser::read_manifest_resource(PeFile& image, const std::size_t offset,
                                    const std::size_t size) {
  const std::string_view payload = file_.bytes(offset, size);
  if (payload.empty()) return;

  // Only report the well known supportedOS GUIDs; guessing at arbitrary XML
  // content would produce noise.
  static const struct {
    const char* guid;
    const char* name;
  } kKnownOs[] = {
      {"1ac1e644-4848-4dee-a3f2-7326da31f27c", "Windows 10"},
      {"8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a", "Windows 7"},
      {"35138b9a-5d96-4fbd-8e2d-a2440225f63a", "Windows 8"},
      {"4a2fcaee-5e5e-4c1f-b2c2-f7a9d7fcad11", "Windows 8.1"},
      {"1f676c76-80e1-4239-95bb-83d0f6d0da78", "Windows Vista"},
      {"e2011457-1546-43c5-a5fe-008deee3d3f0", "Windows 7 (SP1)"},
  };

  const std::string text(payload);
  std::size_t cursor = 0;
  while ((cursor = text.find("supportedOS Id=\"{", cursor)) !=
         std::string::npos) {
    const std::size_t start =
        cursor + std::strlen("supportedOS Id=\"{");
    const std::size_t end = text.find('}', start);
    if (end == std::string::npos) break;
    const std::string guid = str::to_lower(text.substr(start, end - start));
    for (const auto& known : kKnownOs) {
      if (guid == known.guid) {
        image.resources.manifest_guids.emplace_back(known.name);
        break;
      }
    }
    cursor = end + 1;
  }

  if (image.resources.manifest_guids.empty()) {
    image.resources.manifest_guids.emplace_back("no supportedOS entry");
  }
}

}  // namespace krypt::pe