// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Terminal facade: capability detection (VT processing, UTF-8, redirected
// output, console width) plus a single write funnel. Every piece of rendered
// text in the product flows through `Terminal::write()`, which keeps colour
// lowering, legacy (non-VT) consoles and redirected output consistent.

#pragma once

#include <cstdint>
#include <string>
#include <string_view>

#include <windows.h>

#include "krypt/console/theme.hpp"

namespace krypt::console {

class Terminal {
 public:
  // Process wide singleton. There is exactly one standard output stream.
  static Terminal& instance();

  // Detects capabilities. Safe to call more than once; subsequent calls
  // re-negotiate (used by tests and by the `--no-color` / `--ascii`
  // overrides).
  void initialize(bool force_no_color, bool force_ascii);

  // True when ANSI SGR output is in effect (either via
  // ENABLE_VIRTUAL_TERMINAL_PROCESSING or a downstream terminal that
  // understands it).
  [[nodiscard]] bool colors_enabled() const noexcept { return colors_enabled_; }

  // True when the output stream is a real console (not a pipe or a file).
  [[nodiscard]] bool is_console() const noexcept { return is_console_; }

  // True when Unicode box drawing glyphs should be emitted. Falls back to the
  // ASCII glyph set on raster / redirected setups when requested.
  [[nodiscard]] bool unicode_enabled() const noexcept {
    return unicode_enabled_;
  }

  // Usable width in cells for rules and banners (1-based, never < 40).
  [[nodiscard]] int width() const noexcept { return width_; }

  // Applies a tone. When VT is active this emits the SGR sequence; otherwise it
  // translates the tone onto a legacy CONSOLE_SCREEN_BUFFER_INFO attribute.
  void apply(Tone tone);

  // Resets all attributes back to the terminal defaults.
  void reset();

  // Buffered write; the buffer is flushed on newline / destroy / explicit
  // flush() so that progress messages appear promptly.
  void write(std::string_view text);
  void write_line(std::string_view text);

  // Ends the current line if it has not already ended.
  void ensure_newline();
  void flush();

 private:
  Terminal() = default;
  ~Terminal();

  Terminal(const Terminal&) = delete;
  Terminal& operator=(const Terminal&) = delete;

  [[nodiscard]] unsigned legacy_attribute(Tone tone) const noexcept;

  bool initialized_ = false;
  bool colors_enabled_ = false;
  bool vt_enabled_ = false;
  bool unicode_enabled_ = true;
  bool is_console_ = false;
  int width_ = 80;
  unsigned short default_attr_ = 7;
  unsigned int previous_cp_ = 0;
  HANDLE handle_ = nullptr;
  std::string buffer_;
};

}  // namespace krypt::console