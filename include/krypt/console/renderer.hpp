// KRYPT - Windows Kernel Driver Command-Line Toolkit
// The renderer owns all visual composition: the banner, section dividers,
// `[+]`/`[-]`/`[!]`/`[*]` status lines and aligned tables. Presentation lives
// in one place so that command implementations only describe *what* to show.

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "krypt/common/status.hpp"
#include "krypt/console/terminal.hpp"
#include "krypt/console/theme.hpp"

namespace krypt::console {

// A cell in a two or three column information table.
struct Column {
  std::string key;
  std::string value;
  // Optional third column: a short annotation such as a constant name or the
  // meaning of a flag. Empty means "omit the column".
  std::string note;
};

// Row styles for `Renderer::table()`.
enum class TableStyle {
  // Plain key/value block, no header, no rule.
  Plain,
  // Header row + rule + rows.
  Sectioned,
};

class Renderer {
 public:
  static Renderer& instance();

  // Writes the product banner. `show_privileges` adds the elevation line.
  void banner(bool show_privileges, bool admin);

  // Full-width horizontal rule, optionally centred around a title:
  //   ──[ PE HEADERS ]──────────────
  void divider(std::string_view title = {}) const;

  // A titled block:
  //   ┌ PE HEADERS ────────────────┐
  void section(std::string_view title) const;

  // `[+] value` / `[*] value` / `[!] value` / `[-] value`.
  void status(Status level, std::string_view message) const;
  // Overload accepting pre-formatted body text with a coloured value segment.
  void status(Status level, std::string_view key,
                std::string_view value) const;

  // `[*] message` convenience helpers.
  void info(std::string_view message) { status(Status::Info, message); }
  void ok(std::string_view message) { status(Status::Ok, message); }
  void warning(std::string_view message) { status(Status::Warning, message); }
  void error(std::string_view message) { status(Status::Error, message); }

  // Indented explanatory text (used for privilege notes and remediation hints).
  void hint(std::string_view message) const;
  void note(std::string_view message) const;

  // A single aligned key/value line without any status glyph:
  //   Architecture ......... AMD64
  void field(std::string_view key, std::string_view value,
             std::string_view note = {}) const;

  // Aligned two/three column table.
  void table(const std::vector<Column>& columns,
             TableStyle style = TableStyle::Plain) const;

  // Raw passthrough, used for ASCII art and multi-line blocks.
  void text(std::string_view line) const;

  // Blank line.
  void blank() const;

  // Paints `text` with `tone` on the current line and appends a newline.
  void accent(std::string_view text, Tone tone = Tone::Accent) const;

  // Writes a summary footer: `[+] Inspection completed in 0.42 s` plus rules.
  void footer(std::string_view command, double elapsed_seconds) const;

  // In quiet mode the informational progress lines are dropped; results,
  // warnings and errors stay.
  void set_quiet(bool enabled) noexcept { quiet_ = enabled; }
  [[nodiscard]] bool quiet() const noexcept { return quiet_; }

  // When enabled, every status line is prefixed with a muted `[HH:MM:SS]`
  // stamp, e.g. `[18:42:07] [*] Inspecting PE headers...`. Interactively off
  // by default; `--timestamps` flips it on.
  void set_timestamps(bool enabled) noexcept { show_timestamps_ = enabled; }
  [[nodiscard]] bool timestamps() const noexcept { return show_timestamps_; }

 private:
  Renderer() = default;

  struct Glyphs {
    std::string_view horizontal;
    std::string_view vertical;
    std::string_view corner_tl, corner_tr, corner_bl, corner_br;
    std::string_view tee_left, tee_right;
  };

  [[nodiscard]] Glyphs glyphs() const;

  void emit(std::string_view text) const;
  void styled(Tone tone, std::string_view text) const;

  // Key / value columns for the un-headed `field()` rows.
  static constexpr int kIndent = 2;
  static constexpr int kKeyWidth = 22;

  bool show_timestamps_ = false;
  bool quiet_ = false;

  // Width of a string in terminal cells.
  [[nodiscard]] std::size_t display_width(std::string_view utf8_text) const;
};

}  // namespace krypt::console