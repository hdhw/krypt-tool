// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Driver model identification. Decides whether an image is a plain WDM
// driver, a WDF (KMDF/UMDF) driver, an NDIS filter, a StorPort miniport and
// so on - all of which changes what a correct inspection report should say.

#pragma once

#include <string>
#include <vector>

#include "krypt/pe/peimage.hpp"

namespace krypt::driver {

enum class DriverModel {
  Unknown,
  None,        // user mode code, or a file that is not a driver at all
  Wdm,         // classic Windows Driver Model
  WdmFilter,   // file system / filter driver
  Wdf,         // KMDF (WdfDriverCreate present)
  Legacy,      // DriverEntry present but no model markers
  Ndis,
  StorPort,
  Audio,
  Hid,
  Boot,        // early boot driver
};

[[nodiscard]] const char* to_string(DriverModel model) noexcept;

struct DriverModelInfo {
  DriverModel model = DriverModel::Unknown;
  std::string name;         // "WDM", "KMDF", "NDIS filter"...
  std::string detail;        // one-line explanation of the evidence
  std::string entry_symbol;  // export the loader calls, if any
  std::string unload_symbol;
  std::vector<std::string> evidence;

  [[nodiscard]] bool is_known() const noexcept { return model != DriverModel::Unknown; }
};

[[nodiscard]] DriverModelInfo identify(const pe::PeFile& image);

// True when the image's imports include `pe::module` (case insensitive).
[[nodiscard]] bool imports_from(const pe::PeFile& image,
                                const std::string& module);

// True when any imported function name contains `pe::symbol`.
[[nodiscard]] bool imports_any(const pe::PeFile& image,
                              const std::string& symbol);

}  // namespace krypt::driver