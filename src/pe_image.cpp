// KRYPT - Windows Kernel Driver Command-Line Toolkit
// PeImage member implementations and the classification-to-name tables.

#include "krypt/pe/peimage.hpp"

#include <algorithm>

#include <string>
#include <string_view>

#include <windows.h>
#include <array>

namespace krypt::pe {
namespace {

// IMAGE_FILE_MACHINE_* -> human name. Kept complete so that a driver built for
// an unexpected target still reports something specific.
constexpr auto kMachines =
    std::to_array<std::pair<std::uint16_t, const char*>>({
    {static_cast<std::uint16_t>(IMAGE_FILE_MACHINE_I386), "I386"},
    {static_cast<std::uint16_t>(IMAGE_FILE_MACHINE_R3000), "R3000"},
    {static_cast<std::uint16_t>(IMAGE_FILE_MACHINE_R4000), "R4000 (RISC)"},
    {static_cast<std::uint16_t>(IMAGE_FILE_MACHINE_R10000), "R10000"},
    {static_cast<std::uint16_t>(IMAGE_FILE_MACHINE_WCEMIPSV2), "MIPS16 (WinCE)"},
    {static_cast<std::uint16_t>(IMAGE_FILE_MACHINE_ALPHA), "ALPHA"},
    {static_cast<std::uint16_t>(IMAGE_FILE_MACHINE_SH3), "SH3"},
    {static_cast<std::uint16_t>(IMAGE_FILE_MACHINE_SH3DSP), "SH3DSP"},
    {static_cast<std::uint16_t>(IMAGE_FILE_MACHINE_SH3E), "SH3E"},
    {static_cast<std::uint16_t>(IMAGE_FILE_MACHINE_SH4), "SH4"},
    {static_cast<std::uint16_t>(IMAGE_FILE_MACHINE_SH5), "SH5"},
    {static_cast<std::uint16_t>(IMAGE_FILE_MACHINE_ARM), "ARM"},
    {static_cast<std::uint16_t>(IMAGE_FILE_MACHINE_THUMB), "THUMB"},
    {static_cast<std::uint16_t>(IMAGE_FILE_MACHINE_ARMNT), "ARMNT"},
    {static_cast<std::uint16_t>(IMAGE_FILE_MACHINE_AM33), "AM33"},
    {static_cast<std::uint16_t>(IMAGE_FILE_MACHINE_POWERPC), "POWERPC"},
    {static_cast<std::uint16_t>(IMAGE_FILE_MACHINE_POWERPCFP), "POWERPCFP"},
    {static_cast<std::uint16_t>(IMAGE_FILE_MACHINE_MIPS16), "MIPS16"},
    {static_cast<std::uint16_t>(IMAGE_FILE_MACHINE_MIPSFPU), "MIPSFPU"},
    {static_cast<std::uint16_t>(IMAGE_FILE_MACHINE_MIPSFPU16), "MIPSFPU16"},
    {static_cast<std::uint16_t>(IMAGE_FILE_MACHINE_TRICORE), "TRICORE"},
    {static_cast<std::uint16_t>(IMAGE_FILE_MACHINE_CEF), "CEF"},
    {static_cast<std::uint16_t>(IMAGE_FILE_MACHINE_EBC), "EFI byte code"},
    {static_cast<std::uint16_t>(IMAGE_FILE_MACHINE_AMD64), "AMD64 (x64)"},
    {static_cast<std::uint16_t>(IMAGE_FILE_MACHINE_M32R), "M32R"},
    {static_cast<std::uint16_t>(IMAGE_FILE_MACHINE_ARM64), "ARM64"},
    {static_cast<std::uint16_t>(0xA641), "ARM64EC"},
    {static_cast<std::uint16_t>(IMAGE_FILE_MACHINE_IA64), "IA64 (Itanium)"},
    {static_cast<std::uint16_t>(0x6264), "LoongArch64"},
    {static_cast<std::uint16_t>(0x5032), "RISC-V 32"},
    {static_cast<std::uint16_t>(0x5064), "RISC-V 64"},
    {static_cast<std::uint16_t>(0x5128), "RISC-V 128"},
    {static_cast<std::uint16_t>(0x687), "CHPE x86"},
    {static_cast<std::uint16_t>(0xA64E), "ARM64X"},
    {static_cast<std::uint16_t>(IMAGE_FILE_MACHINE_ALPHA64), "ALPHA64"},
});

}  // namespace

const char* to_string(Architecture architecture) noexcept {
  switch (architecture) {
    case Architecture::Unknown: return "unknown";
    case Architecture::I386: return "I386 (32 bit x86)";
    case Architecture::Amd64: return "AMD64 (64 bit x86)";
    case Architecture::Arm: return "ARM (32 bit)";
    case Architecture::Arm64: return "ARM64 (64 bit)";
    case Architecture::Ia64: return "IA64 (Itanium)";
    case Architecture::Mips: return "MIPS";
    case Architecture::Alpha64: return "ALPHA64";
    case Architecture::LoongArch64: return "LoongArch64";
    case Architecture::RiscV64: return "RISC-V 64";
    case Architecture::ChpeX86: return "CHPE x86";
    case Architecture::Arm64Ec: return "ARM64EC";
    case Architecture::Arm64X: return "ARM64X";
  }
  return "unknown";
}

const char* to_string(Subsystem subsystem) noexcept {
  switch (subsystem) {
    case Subsystem::Unknown: return "unknown";
    case Subsystem::Native: return "NATIVE (kernel mode)";
    case Subsystem::WindowsGui: return "WINDOWS_GUI";
    case Subsystem::WindowsCui: return "WINDOWS_CUI";
    case Subsystem::Os2Cui: return "OS2_CUI";
    case Subsystem::PosixCui: return "POSIX_CUI";
    case Subsystem::NativeWindows: return "NATIVE_WINDOWS";
    case Subsystem::WindowsCeGui: return "WINDOWS_CE_GUI";
    case Subsystem::EfiApplication: return "EFI_APPLICATION";
    case Subsystem::EfiBootServiceDriver: return "EFI_BOOT_SERVICE_DRIVER";
    case Subsystem::EfiRuntimeDriver: return "EFI_RUNTIME_DRIVER";
    case Subsystem::EfiRom: return "EFI_ROM";
    case Subsystem::Xbox: return "XBOX";
    case Subsystem::WindowsBootApplication: return "WINDOWS_BOOT_APPLICATION";
  }
  return "unknown";
}

const char* to_string(FileKind kind) noexcept {
  switch (kind) {
    case FileKind::Unknown: return "unknown";
    case FileKind::Driver: return "kernel mode driver";
    case FileKind::Executable: return "user mode executable";
    case FileKind::Library: return "user mode library";
    case FileKind::KernelModule: return "module library";
  }
  return "unknown";
}

std::string machine_constant_name(std::uint16_t machine) {
  for (const auto& entry : kMachines) {
    if (entry.first == machine) {
      const std::string label(entry.second);
      const std::size_t space = label.find(' ');
      return std::string("IMAGE_FILE_MACHINE_") +
             (space == std::string::npos ? label : label.substr(0, space));
    }
  }
  return "IMAGE_FILE_MACHINE_UNKNOWN";
}

std::string architecture_tag(Architecture architecture) {
  switch (architecture) {
    case Architecture::Amd64: return "AMD64";
    case Architecture::Arm64: return "ARM64";
    case Architecture::I386: return "I386";
    case Architecture::Arm: return "ARM";
    default: return to_string(architecture);
  }
}

//--------------------------------------------------------------------------
// PeFile members
//--------------------------------------------------------------------------

bool PeFile::has_export(std::string_view name) const {
  for (const ExportedSymbol& symbol : exports) {
    if (symbol.name == name) return true;
  }
  return false;
}

bool PeFile::imports_module(std::string_view name) const {
  for (const ImportedModule& module : imports) {
    std::string lowered(module.name);
    std::transform(lowered.begin(), lowered.end(), lowered.begin(),
                   [](unsigned char c) { return static_cast<char>(
                       (c >= 'A' && c <= 'Z') ? c + 32 : c); });
    const std::string target(name);
    if (lowered == target) return true;
  }
  return false;
}

bool PeFile::imports_symbol(std::string_view name) const {
  for (const ImportedModule& module : imports) {
    for (const ImportedFunction& function : module.functions) {
      if (function.name == name) return true;
    }
  }
  return false;
}

const SectionInfo* PeFile::section_by_name(std::string_view name) const {
  for (const SectionInfo& section : sections) {
    if (section.name == name) return &section;
  }
  return nullptr;
}

bool PeFile::is_kernel_mode() const {
  if (subsystem == Subsystem::Native ||
      subsystem == Subsystem::NativeWindows ||
      subsystem == Subsystem::EfiBootServiceDriver ||
      subsystem == Subsystem::EfiRuntimeDriver) {
    return true;
  }
  return has_export("DriverEntry") || has_export("GsDriverEntry");
}

std::size_t PeFile::total_imported_functions() const {
  std::size_t total = 0;
  for (const ImportedModule& module : imports) {
    total += module.functions.size();
  }
  return total;
}

std::vector<const Finding*> PeFile::findings_at(Status minimum) const {
  std::vector<const Finding*> selected;
  for (const Finding& finding : findings) {
    if (static_cast<int>(finding.severity) >= static_cast<int>(minimum)) {
      selected.push_back(&finding);
    }
  }
  return selected;
}

Status PeFile::worst_severity() const {
  if (findings.empty()) return Status::Info;
  Status worst = Status::Info;
  for (const Finding& finding : findings) {
    if (static_cast<int>(finding.severity) > static_cast<int>(worst)) {
      worst = finding.severity;
    }
  }
  return worst;
}

}  // namespace krypt::pe
