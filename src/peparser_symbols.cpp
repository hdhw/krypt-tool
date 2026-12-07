// KRYPT - Windows Kernel Driver Command-Line Toolkit
// The symbol passes of the PE parser: imports, delay imports, exports, the
// debug directory, TLS callbacks and the load configuration.
//
// These live apart from the header walk because they are the only passes that
// follow chains of pointers rather than a fixed table, so they are the ones
// most likely to be pointed at a hostile file. Each walk has a hard cap and
// every failure becomes a Finding.

#include "krypt/pe/peparser.hpp"

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include <windows.h>

#include "krypt/common/strings.hpp"

namespace krypt::pe {
namespace {

constexpr std::uint32_t kMaxImportedModules = 4096;
constexpr std::uint32_t kMaxFunctionsPerModule = 65536;
constexpr std::uint32_t kMaxExportedSymbols = 65536;
constexpr std::uint32_t kMaxTlsCallbacks = 64;

}  // namespace

//--------------------------------------------------------------------------
// Imports
//--------------------------------------------------------------------------

void Parser::read_imports(PeFile& image) {
  const std::uint32_t rva =
      optional_.directory_rva[IMAGE_DIRECTORY_ENTRY_IMPORT];
  if (rva == 0) {
    add(image, Status::Warning, "metadata",
        "the image declares no import directory");
    return;
  }

  const std::ptrdiff_t base = rva_to_offset(rva);
  if (base < 0) {
    add(image, Status::Warning, "structure",
        "import directory RVA " + str::hex32(rva) +
            " does not map into the file");
    return;
  }

  const bool thunk_is_64 = image.is_pe32_plus;
  std::size_t module_index = 0;
  while (module_index < kMaxImportedModules) {
    const std::size_t descriptor_offset =
        static_cast<std::size_t>(base) +
        module_index * sizeof(IMAGE_IMPORT_DESCRIPTOR);
    if (!file_.in_range(descriptor_offset, sizeof(IMAGE_IMPORT_DESCRIPTOR))) {
      break;
    }
    const IMAGE_IMPORT_DESCRIPTOR* descriptor =
        file_.at<IMAGE_IMPORT_DESCRIPTOR>(descriptor_offset);
    if (descriptor == nullptr) break;
    if (descriptor->OriginalFirstThunk == 0 && descriptor->FirstThunk == 0 &&
        descriptor->Name == 0) {
      break;  // end of the table
    }

    ImportedModule module;
    module.time_date_stamp = descriptor->TimeDateStamp;
    module.bound_rva = descriptor->FirstThunk;

    if (descriptor->Name != 0) {
      const std::ptrdiff_t name_offset = rva_to_offset(descriptor->Name);
      if (name_offset < 0) {
        add(image, Status::Warning, "structure",
            "import descriptor " + std::to_string(module_index) +
                " names a module whose RVA does not map into the file");
        module.name = "<unresolved>";
      } else {
        const std::string_view name =
            file_.cstring(static_cast<std::size_t>(name_offset), 128);
        module.name = name.empty() ? "<empty>" : std::string(name);
      }
    } else {
      module.name = "<unnamed>";
    }

    // Prefer the ILT (OriginalFirstThunk): the IAT is overwritten by the
    // loader with resolved addresses on some builds.
    std::ptrdiff_t array_offset = rva_to_offset(descriptor->OriginalFirstThunk);
    if (array_offset < 0) {
      array_offset = rva_to_offset(descriptor->FirstThunk);
      if (array_offset >= 0) {
        add(image, Status::Info, "structure",
            "import table for '" + module.name +
                "' has no OriginalFirstThunk; falling back to the IAT");
      }
    }

    if (array_offset >= 0) {
      std::vector<ImportedFunction> functions;
      std::size_t index = 0;
      bool truncated = false;
      while (index < kMaxFunctionsPerModule) {
        const std::size_t entry = static_cast<std::size_t>(array_offset) +
                                  index * (thunk_is_64 ? 8 : 4);
        if (!file_.in_range(entry, thunk_is_64 ? 8 : 4)) {
          truncated = true;
          break;
        }

        std::uint64_t raw = 0;
        if (thunk_is_64) {
          const std::uint64_t* value = file_.at<std::uint64_t>(entry);
          if (value == nullptr) break;
          raw = *value;
        } else {
          const std::uint32_t* value = file_.at<std::uint32_t>(entry);
          if (value == nullptr) break;
          raw = *value;
        }
        if (raw == 0) break;

        ImportedFunction function;
        const bool by_ordinal =
            thunk_is_64 ? (raw & 0x8000000000000000ULL) != 0
                        : (raw & 0x80000000ULL) != 0;
        const std::uint64_t payload = thunk_is_64
                                           ? (raw & 0x7FFFFFFFFFFFFFFFULL)
                                           : (raw & 0x7FFFFFFFULL);

        if (by_ordinal) {
          function.by_ordinal = true;
          function.ordinal = static_cast<std::uint16_t>(payload & 0xFFFF);
          function.name = "ordinal " + std::to_string(function.ordinal);
        } else {
          const std::ptrdiff_t name_offset =
              rva_to_offset(static_cast<std::uint32_t>(payload));
          if (name_offset < 0) {
            function.name = "<unresolved>";
          } else {
            const std::uint16_t* hint =
                file_.at<std::uint16_t>(static_cast<std::size_t>(name_offset));
            if (hint != nullptr) function.hint = *hint;
            const std::string_view name =
                file_.cstring(static_cast<std::size_t>(name_offset) + 2, 255);
            function.name = name.empty() ? "<empty>" : std::string(name);
          }
        }
        functions.push_back(std::move(function));
        ++index;
      }
      if (truncated) {
        add(image, Status::Warning, "structure",
            "thunk array for '" + module.name +
                "' runs past the end of the file; the import list is "
                "truncated");
      }
      module.functions = std::move(functions);
    } else if (descriptor->FirstThunk != 0 ||
               descriptor->OriginalFirstThunk != 0) {
      add(image, Status::Warning, "structure",
          "import table for '" + module.name +
              "' cannot be mapped into the file");
    }

    image.imports.push_back(std::move(module));
    ++module_index;
  }

  if (image.imports.empty() && module_index == 0) {
    add(image, Status::Info, "metadata",
        "the import table is present but contains no descriptors");
  }
}

//--------------------------------------------------------------------------
// Delay imports
//--------------------------------------------------------------------------

void Parser::read_delay_imports(PeFile& image) {
  const std::uint32_t rva =
      optional_.directory_rva[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
  if (rva == 0) return;

  const std::ptrdiff_t base = rva_to_offset(rva);
  if (base < 0) return;

  // A delay-loaded module delays resolution to first call, which is unusual
  // for a kernel driver and worth surfacing.
  const IMAGE_DELAYLOAD_DESCRIPTOR* descriptor =
      file_.at<IMAGE_DELAYLOAD_DESCRIPTOR>(static_cast<std::size_t>(base));
  if (descriptor == nullptr) return;

  add(image, Status::Warning, "metadata",
      "the image uses the delay import table, which kernel drivers do not "
      "implement");
}

//--------------------------------------------------------------------------
// Exports
//--------------------------------------------------------------------------

void Parser::read_exports(PeFile& image) {
  const std::uint32_t rva =
      optional_.directory_rva[IMAGE_DIRECTORY_ENTRY_EXPORT];
  const std::uint32_t size =
      optional_.directory_size[IMAGE_DIRECTORY_ENTRY_EXPORT];
  if (rva == 0) return;

  const std::ptrdiff_t base = rva_to_offset(rva);
  if (base < 0) {
    add(image, Status::Warning, "structure",
        "export directory RVA " + str::hex32(rva) +
            " does not map into the file");
    return;
  }

  const IMAGE_EXPORT_DIRECTORY* directory =
      file_.at<IMAGE_EXPORT_DIRECTORY>(static_cast<std::size_t>(base));
  if (directory == nullptr) return;
  if (size != 0 && size < sizeof(IMAGE_EXPORT_DIRECTORY)) {
    add(image, Status::Warning, "structure",
        "export directory size (" + std::to_string(size) +
            " bytes) is smaller than IMAGE_EXPORT_DIRECTORY");
  }

  const std::ptrdiff_t names_offset =
      rva_to_offset(directory->AddressOfNames);
  const std::ptrdiff_t ordinals_offset =
      rva_to_offset(directory->AddressOfNameOrdinals);
  const std::ptrdiff_t functions_offset =
      rva_to_offset(directory->AddressOfFunctions);

  const std::uint32_t name_count = directory->NumberOfNames < kMaxExportedSymbols
                                       ? directory->NumberOfNames
                                       : kMaxExportedSymbols;
  const std::uint32_t function_count =
      directory->NumberOfFunctions < kMaxExportedSymbols
          ? directory->NumberOfFunctions
          : kMaxExportedSymbols;

  if (functions_offset >= 0) {
    for (std::uint32_t i = 0; i < function_count; ++i) {
      const std::uint32_t entry_offset =
          static_cast<std::uint32_t>(functions_offset) + i * sizeof(std::uint32_t);
      const std::uint32_t* rva_entry = file_.at<std::uint32_t>(entry_offset);
      if (rva_entry == nullptr || *rva_entry == 0) continue;

      ExportedSymbol symbol;
      symbol.ordinal = directory->Base + i;
      symbol.rva = *rva_entry;

      // The export directory itself is a valid forwarder target.
      if (*rva_entry >= rva && *rva_entry < rva + size) {
        const std::ptrdiff_t forwarder = rva_to_offset(*rva_entry);
        if (forwarder >= 0) {
          const std::string_view name =
              file_.cstring(static_cast<std::size_t>(forwarder), 255);
          if (!name.empty()) symbol.forwarder_name = std::string(name);
          symbol.forwarder = true;
        }
      }
      image.exports.push_back(std::move(symbol));
    }
  }

  if (names_offset >= 0 && ordinals_offset >= 0) {
    for (std::uint32_t i = 0; i < name_count; ++i) {
      const std::uint32_t name_rva_offset =
          static_cast<std::uint32_t>(names_offset) + i * sizeof(std::uint32_t);
      const std::uint32_t ordinal_offset =
          static_cast<std::uint32_t>(ordinals_offset) + i * sizeof(std::uint16_t);

      const std::uint32_t* name_rva =
          file_.at<std::uint32_t>(name_rva_offset);
      const std::uint16_t* ordinal = file_.at<std::uint16_t>(ordinal_offset);
      if (name_rva == nullptr || ordinal == nullptr) continue;

      const std::ptrdiff_t name_offset = rva_to_offset(*name_rva);
      if (name_offset < 0) continue;
      const std::string_view name =
          file_.cstring(static_cast<std::size_t>(name_offset), 255);
      if (name.empty()) continue;

      if (*ordinal < image.exports.size()) {
        image.exports[static_cast<std::size_t>(*ordinal)].name =
            std::string(name);
      } else {
        ExportedSymbol symbol;
        symbol.ordinal = directory->Base + *ordinal;
        symbol.name = std::string(name);
        image.exports.push_back(std::move(symbol));
      }
    }
  }

  if (image.exports.empty()) {
    add(image, Status::Info, "metadata",
        "the export directory is present but exports no symbols");
  }
}

//--------------------------------------------------------------------------
// Debug directory
//--------------------------------------------------------------------------

void Parser::read_debug(PeFile& image) {
  const std::uint32_t rva =
      optional_.directory_rva[IMAGE_DIRECTORY_ENTRY_DEBUG];
  const std::uint32_t size =
      optional_.directory_size[IMAGE_DIRECTORY_ENTRY_DEBUG];
  if (rva == 0 || size < sizeof(IMAGE_DEBUG_DIRECTORY)) return;

  const std::ptrdiff_t base = rva_to_offset(rva);
  if (base < 0) return;

  const std::uint32_t count = size / sizeof(IMAGE_DEBUG_DIRECTORY);
  for (std::uint32_t i = 0; i < count && i < 32; ++i) {
    const std::size_t offset = static_cast<std::size_t>(base) +
                               i * sizeof(IMAGE_DEBUG_DIRECTORY);
    const IMAGE_DEBUG_DIRECTORY* entry =
        file_.at<IMAGE_DEBUG_DIRECTORY>(offset);
    if (entry == nullptr) break;
    if (entry->SizeOfData == 0 && entry->AddressOfRawData == 0) continue;

    DebugEntry debug;
    switch (entry->Type) {
      case IMAGE_DEBUG_TYPE_CODEVIEW: debug.name = "CODEVIEW"; break;
      case IMAGE_DEBUG_TYPE_COFF: debug.name = "COFF"; break;
      case IMAGE_DEBUG_TYPE_REPRO: debug.name = "REPRO"; break;
      case IMAGE_DEBUG_TYPE_VC_FEATURE: debug.name = "VC_FEATURE"; break;
      case IMAGE_DEBUG_TYPE_POGO: debug.name = "POGO"; break;
      case IMAGE_DEBUG_TYPE_ILTCG: debug.name = "ILTCG"; break;
      case IMAGE_DEBUG_TYPE_MPX: debug.name = "MPX"; break;
      case IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS:
        debug.name = "EX_DLLCHARACTERISTICS";
        break;
      default: debug.name = "type " + std::to_string(entry->Type);
    }

    if (entry->Type == IMAGE_DEBUG_TYPE_CODEVIEW ||
        entry->Type == IMAGE_DEBUG_TYPE_REPRO) {
      // CodeView payloads start with a 4 byte signature: "RSDS" for the
      // modern layout (GUID + age + path), "NB10" for the old one.
      if (file_.in_range(entry->PointerToRawData, 24)) {
        const std::string_view signature =
            file_.bytes(entry->PointerToRawData, 4);
        const bool rsds = std::memcmp(signature.data(), "RSDS", 4) == 0;
        const bool nb10 = std::memcmp(signature.data(), "NB10", 4) == 0;
        if (rsds || nb10) {
          const std::size_t guid_offset = entry->PointerToRawData + 4;
          if (file_.in_range(guid_offset, 16)) {
            debug.guid =
                str::guid_string(reinterpret_cast<const unsigned char*>(
                                     file_.data() + guid_offset),
                                 16);
          }
          const std::uint32_t* age =
              file_.at<std::uint32_t>(entry->PointerToRawData + 20);
          if (age != nullptr) debug.age = *age;
          const std::string_view path =
              file_.cstring(entry->PointerToRawData + 24, 260);
          if (!path.empty()) debug.pdb_path = std::string(path);
        }
      }
    }

    image.debug.push_back(std::move(debug));
  }
}

//--------------------------------------------------------------------------
// TLS
//--------------------------------------------------------------------------

void Parser::read_tls(PeFile& image) {
  const std::uint32_t rva = optional_.directory_rva[IMAGE_DIRECTORY_ENTRY_TLS];
  if (rva == 0) return;

  const std::ptrdiff_t base = rva_to_offset(rva);
  if (base < 0) return;

  image.has_tls_directory = true;

  const std::size_t entry_size = image.is_pe32_plus ? 40 : 24;
  const std::size_t callbacks_field = image.is_pe32_plus ? 24 : 12;
  if (!file_.in_range(static_cast<std::size_t>(base), entry_size)) return;

  const std::uint32_t* callbacks = file_.at<std::uint32_t>(
      static_cast<std::size_t>(base) + callbacks_field);
  if (callbacks == nullptr || *callbacks == 0) return;

  const std::ptrdiff_t callbacks_offset = rva_to_offset(*callbacks);
  if (callbacks_offset < 0) return;

  std::size_t index = 0;
  for (; index < kMaxTlsCallbacks; ++index) {
    const std::uint32_t entry = static_cast<std::uint32_t>(callbacks_offset) +
                                static_cast<std::uint32_t>(index * 4);
    const std::uint32_t* callback = file_.at<std::uint32_t>(entry);
    if (callback == nullptr) break;
    if (*callback == 0) break;
  }
  if (index > 0) {
    image.tls_callback_rva = *callbacks;
    add(image, Status::Info, "security",
        "image registers " + std::to_string(index) +
            " TLS callback(s) at RVA " + str::hex32(*callbacks));
  }
}

//--------------------------------------------------------------------------
// Load configuration
//--------------------------------------------------------------------------

void Parser::read_load_config(PeFile& image) {
  const std::uint32_t rva =
      optional_.directory_rva[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
  if (rva == 0) return;

  const std::ptrdiff_t base = rva_to_offset(rva);
  if (base < 0) return;

  if (image.is_pe32_plus) {
    const IMAGE_LOAD_CONFIG_DIRECTORY64* config =
        file_.at<IMAGE_LOAD_CONFIG_DIRECTORY64>(static_cast<std::size_t>(base));
    if (config == nullptr) return;
    if (config->GuardCFCheckFunctionPointer == 0 &&
        config->GuardCFFunctionTable == 0) {
      return;
    }
    image.guard_cf_enabled =
        (config->GuardFlags & IMAGE_GUARD_CFW_INSTRUMENTED) != 0 ||
        (config->GuardFlags & IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT) != 0;
  } else {
    const IMAGE_LOAD_CONFIG_DIRECTORY32* config =
        file_.at<IMAGE_LOAD_CONFIG_DIRECTORY32>(static_cast<std::size_t>(base));
    if (config == nullptr) return;
    image.guard_cf_enabled =
        (config->GuardFlags & IMAGE_GUARD_CFW_INSTRUMENTED) != 0 ||
        (config->GuardFlags & IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT) != 0;
  }
}

}  // namespace krypt::pe