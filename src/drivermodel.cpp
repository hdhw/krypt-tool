// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Driver model inference. Every conclusion is driven by evidence that is also
// printed, so the classification can be audited rather than trusted.

#include "krypt/driver/drivermodel.hpp"

#include "krypt/common/strings.hpp"

namespace krypt::driver {
namespace {

bool exports(const pe::PeFile& image, const char* name) {
  return image.has_export(name);
}

bool imports_module_from(const pe::PeFile& image, const char* module) {
  return image.imports_module(module);
}

bool imports_symbol(const pe::PeFile& image, const char* symbol) {
  return image.imports_symbol(symbol);
}

const char* kEntrySymbols[] = {"DriverEntry", "GsDriverEntry",
                               "FxDriverEntry", "GsDriverEntryEx"};

}  // namespace

const char* to_string(DriverModel model) noexcept {
  switch (model) {
    case DriverModel::Unknown: return "unknown";
    case DriverModel::None: return "not a driver";
    case DriverModel::Wdm: return "WDM";
    case DriverModel::WdmFilter: return "filter driver";
    case DriverModel::Wdf: return "WDF";
    case DriverModel::Legacy: return "legacy kernel module";
    case DriverModel::Ndis: return "NDIS";
    case DriverModel::StorPort: return "StorPort miniport";
    case DriverModel::Audio: return "KS / audio miniport";
    case DriverModel::Hid: return "HID client";
    case DriverModel::Boot: return "boot start";
  }
  return "unknown";
}

bool imports_from(const pe::PeFile& image, const std::string& module) {
  for (const pe::ImportedModule& imported : image.imports) {
    if (str::equals_ignore_case(imported.name, module)) return true;
  }
  return false;
}

bool imports_any(const pe::PeFile& image, const std::string& symbol) {
  for (const pe::ImportedModule& imported : image.imports) {
    for (const pe::ImportedFunction& function : imported.functions) {
      if (function.name.find(symbol) != std::string::npos) return true;
    }
  }
  return false;
}

DriverModelInfo identify(const pe::PeFile& image) {
  DriverModelInfo info;

  // The symbol the operating system actually calls.
  for (const char* entry : kEntrySymbols) {
    if (exports(image, entry)) {
      info.entry_symbol = entry;
      break;
    }
  }
  if (exports(image, "DriverUnload")) info.unload_symbol = "DriverUnload";
  if (exports(image, "DriverEntry")) {
    // Some drivers only export the alias; a plain DriverEntry means the
    // /GS wrapper is absent.
  }

  const bool kernel_mode = image.is_kernel_mode();
  const bool native = image.subsystem == pe::Subsystem::Native;

  // WDF (KMDF) is detected by the WdfLdr helper library every KMDF driver
  // links against, or by the framework entry point it imports.
  const bool wdf_loader =
      imports_module_from(image, "wdfldr.sys") ||
      imports_symbol(image, "WdfDriverCreate") ||
      imports_symbol(image, "WdfDriverCreateDispatcher") ||
      imports_symbol(image, "WdfVersionBind") ||
      imports_symbol(image, "WdfVersionUnbind") ||
      image.resources.has_wdf;

  const bool filter =
      imports_symbol(image, "FltRegisterFilter") ||
      imports_symbol(image, "FltRegisterFilter");

  const bool ndis =
      imports_module_from(image, "ndis.sys") ||
      imports_symbol(image, "NdisMRegisterMiniportDriver") ||
      imports_symbol(image, "NdisFRegisterFilterDriver");

  const bool storport =
      imports_module_from(image, "storport.sys") ||
      imports_symbol(image, "StorPortInitialize");

  const bool audio =
      imports_symbol(image, "PcNewPort") ||
      imports_symbol(image, "StreamClassRegisterMinidriver") ||
      imports_module_from(image, "portcls.sys") ||
      imports_module_from(image, "stream.sys");

  const bool hid = imports_module_from(image, "hidclass.sys") ||
                   imports_symbol(image, "HidRegisterMinidriver");

  if (wdf_loader) {
    info.model = DriverModel::Wdf;
    info.name = "KMDF (Windows Driver Framework)";
    info.detail = "links against the WDF loader library (WdfLdr) and imports "
                  "WdfDriverCreate/WdfDriverCreateDispatcher, so the driver "
                  "is built against KMDF";

    if (imports_symbol(image, "WdfDriverCreateDispatcher")) {
      info.evidence.push_back("imports WdfDriverCreateDispatcher");
    }
    if (imports_symbol(image, "WdfDriverCreate")) {
      info.evidence.push_back("imports WdfDriverCreate");
    }
    if (imports_module_from(image, "wdfldr.sys")) {
      info.evidence.push_back("imports WDFLDR");
    }
    if (image.resources.has_wdf) {
      info.evidence.push_back("carries a WDF resource blob in .rsrc");
    }
  } else if (ndis) {
    info.model = DriverModel::Ndis;
    info.name = "NDIS miniport / filter driver";
    info.detail = "imports the NDIS registration entry points, so it is an "
                  "NDIS 6.x protocol driver, filter driver or miniport";
    if (imports_symbol(image, "NdisMRegisterMiniportDriver")) {
      info.evidence.push_back("imports NdisMRegisterMiniportDriver");
    }
    if (imports_symbol(image, "NdisFRegisterFilterDriver")) {
      info.evidence.push_back("imports NdisFRegisterFilterDriver");
    }
    if (imports_module_from(image, "ndis.sys")) {
      info.evidence.push_back("imports NDIS.SYS");
    }
  } else if (storport) {
    info.model = DriverModel::StorPort;
    info.name = "StorPort miniport driver";
    info.detail = "imports StorPortInitialize, the entry point every StorPort "
                  "miniport calls to register with the storage stack";
    info.evidence.push_back("imports StorPortInitialize");
  } else if (audio) {
    info.model = DriverModel::Audio;
    info.name = "KS / audio miniport driver";
    info.detail = "imports the port class or stream class registration "
                  "entry points used by the Windows audio stack";
    info.evidence.push_back("imports a port/stream class entry point");
  } else if (hid) {
    info.model = DriverModel::Hid;
    info.name = "HID client driver";
    info.detail = "imports the HID class registration entry points";
    info.evidence.push_back("imports HID class entry points");
  } else if (filter && kernel_mode) {
    info.model = DriverModel::WdmFilter;
    info.name = "file system / filter driver";
    info.detail = "imports FltRegisterFilter, the registration entry point of "
                  "the filter manager";
    info.evidence.push_back("imports FltRegisterFilter");
  } else if (kernel_mode && (native || !info.entry_symbol.empty())) {
    info.model = DriverModel::Wdm;
    info.name = "WDM (Windows Driver Model)";
    info.detail = "declares the native subsystem and imports no driver "
                  "framework, so it is a plain WDM driver";
    if (!info.entry_symbol.empty()) {
      info.evidence.push_back("exports " + info.entry_symbol);
    }
    if (native) info.evidence.push_back("subsystem is NATIVE");
  } else if (!info.entry_symbol.empty()) {
    info.model = DriverModel::Legacy;
    info.name = "legacy kernel module";
    info.detail = "exposes DriverEntry but does not declare a native subsystem, "
                  "so it is an older style kernel module";
    info.evidence.push_back("exports " + info.entry_symbol);
  } else {
    info.model = DriverModel::None;
    info.name = "not a driver";
    info.detail = "the image exposes no driver entry point and no driver "
                  "framework imports";
  }

  // Boot start drivers declare addresses that are still 32 bit relative and
  // have no imports at all.
  if (image.imports.empty() && kernel_mode &&
      info.model != DriverModel::None) {
    info.evidence.push_back("no import table (statically linked)");
    if (info.model == DriverModel::Wdm) {
      info.model = DriverModel::Boot;
      info.name = "boot start driver";
      info.detail = "no imports at all, which is the signature of a driver "
                    "loaded before the file system is available";
    }
  }

  if (!info.unload_symbol.empty()) info.evidence.push_back("exports DriverUnload");
  return info;
}

}  // namespace krypt::driver