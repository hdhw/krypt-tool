// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Terminal capability detection and the single write funnel used by the
// renderer. Handles:
//   * redirected output (pipe / file) -> colours lowered, ANSI suppressed
//   * legacy consoles without virtual terminal processing -> colours are
//     re-created with `SetConsoleTextAttribute`
//   * code page juggling so Unicode glyphs survive on OEM consoles

#include "krypt/console/terminal.hpp"

#include <cstdio>


#include <array>
#include <string>

namespace krypt::console {
namespace {

// Environment helpers. `KRYPT_FORCE_COLOR` opts a redirected log back into
// ANSI mode; `NO_COLOR` / `KRYPT_NO_COLOR` opt an interactive console out.
// Read through the native API so no CRT deprecation warnings are needed.

bool env_flag(const wchar_t* name) noexcept {
  wchar_t value[16] = {};
  const DWORD written =
      GetEnvironmentVariableW(name, value, static_cast<DWORD>(std::size(value)));
  if (written == 0 || written >= std::size(value)) return false;
  return value[0] != L'\0' && value[0] != L'0';
}

constexpr unsigned kLegacyAttributes[] = {
    /* Neutral   */ 0x07,
    /* Muted    */ 0x08,
    /* Accent   */ 0x0B,
    /* Positive */ 0x0A,
    /* Warning  */ 0x0E,
    /* Negative */ 0x0C,
    /* Secondary*/ 0x03,
    /* Strong   */ 0x0F,
};

}  // namespace

Terminal::~Terminal() {
  try {
    flush();
    if (is_console_ && previous_cp_ != 0) {
      SetConsoleOutputCP(previous_cp_);
    }
  } catch (...) {
  }
}

Terminal& Terminal::instance() {
  static Terminal terminal;
  return terminal;
}

void Terminal::initialize(bool force_no_color, bool force_ascii) {
  initialized_ = true;
  is_console_ = false;
  colors_enabled_ = false;
  vt_enabled_ = false;
  unicode_enabled_ = !force_ascii && !env_flag(L"KRYPT_ASCII");
  width_ = 80;
  default_attr_ = 7;

  handle_ = GetStdHandle(STD_OUTPUT_HANDLE);
  if (handle_ == nullptr || handle_ == INVALID_HANDLE_VALUE) {
    handle_ = nullptr;
    return;
  }

  DWORD mode = 0;
  if (GetConsoleMode(handle_, &mode) != FALSE) {
    is_console_ = true;
  }

  if (is_console_) {
    CONSOLE_SCREEN_BUFFER_INFO info{};
    if (GetConsoleScreenBufferInfo(handle_, &info) != FALSE) {
      default_attr_ = info.wAttributes;
      const int columns =
          info.srWindow.Right - info.srWindow.Left + 1;
      width_ = (columns >= 40) ? columns : 80;
    }

    previous_cp_ = GetConsoleOutputCP();
    if (unicode_enabled_) {
      SetConsoleOutputCP(CP_UTF8);
    }

    const bool suppress_by_env = env_flag(L"NO_COLOR") || env_flag(L"KRYPT_NO_COLOR");
    if (!force_no_color && !suppress_by_env) {
      const DWORD desired = mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
      colors_enabled_ = true;
      vt_enabled_ = SetConsoleMode(handle_, desired) != FALSE;
    }
  } else {
    // Output is redirected. Never emit escape sequences into a log file unless
    // the caller explicitly asked for them.
    const bool force_color = env_flag(L"KRYPT_FORCE_COLOR");
    colors_enabled_ = force_color && !force_no_color;
    vt_enabled_ = colors_enabled_;
    width_ = 100;
  }
}

void Terminal::apply(Tone tone) {
  if (!colors_enabled_) return;
  if (vt_enabled_) {
    write(sgr(tone));
  } else {
    SetConsoleTextAttribute(handle_, static_cast<unsigned short>(
                                         legacy_attribute(tone)));
  }
}

void Terminal::reset() {
  if (!colors_enabled_) return;
  if (vt_enabled_) {
    write(kSgrReset);
  } else {
    SetConsoleTextAttribute(handle_, default_attr_);
  }
}

void Terminal::write(std::string_view text) {
  if (text.empty()) return;
  buffer_.append(text);
  if (buffer_.size() >= 4096) flush();
}

void Terminal::write_line(std::string_view text) {
  write(text);
  write("\n");
  flush();
}

void Terminal::ensure_newline() {
  if (!buffer_.empty() && buffer_.back() != '\n') {
    buffer_.push_back('\n');
  }
}

void Terminal::flush() {
  if (buffer_.empty()) return;
  std::fwrite(buffer_.data(), 1, buffer_.size(), stdout);
  buffer_.clear();
  std::fflush(stdout);
}

unsigned Terminal::legacy_attribute(Tone tone) const noexcept {
  const auto index = static_cast<std::size_t>(tone);
  if (index >= std::size(kLegacyAttributes)) return default_attr_;
  return kLegacyAttributes[index];
}

}  // namespace krypt::console