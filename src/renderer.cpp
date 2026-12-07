// KRYPT - Windows Kernel Driver Command-Line Toolkit
// All visual composition lives here: the banner, dividers, status lines and
// aligned field/tables. Command implementations never touch escape sequences.

#include "krypt/console/renderer.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <format>
#include <string>
#include <string_view>

#include "krypt/common/strings.hpp"
#include "krypt/common/version.hpp"

namespace krypt::console {
namespace {

// Block letter wordmark. Stored as an ASCII template ('#' = filled, ' ' =
// empty) so the glyph set survives copy/paste and source diffs; the renderer
// swaps every '#' for U+2588 FULL BLOCK at runtime.
constexpr const char* kLogo[] = {
    "#   # ### #   # #### #####",
    "#  # #  # #   # #   #   # ",
    "# # #  #  # #  #   #   # ",
    "##  ###   #   ####    #   ",
    "# # # #   #   #      #   # ",
    "#  # #  #   #   #    #  #  ",
    "#   # #   #   #   #   #    #",
};

// Palette accents for the wordmark: the first rows read bright, the lower
// rows fade into the accent colour, producing a subtle vertical gradient.
Tone logo_tone(std::size_t row) {
  if (row < 2) return Tone::Strong;
  if (row < 4) return Tone::Accent;
  return Tone::Secondary;
}

std::string current_local_time() {
  SYSTEMTIME st{};
  GetLocalTime(&st);
  char buffer[24]{};
  std::snprintf(buffer, sizeof(buffer), "%02u:%02u:%02u", st.wHour, st.wMinute,
                st.wSecond);
  return buffer;
}

std::string current_utc_time() {
  SYSTEMTIME utc{};
  GetSystemTime(&utc);
  char buffer[40]{};
  std::snprintf(buffer, sizeof(buffer), "%04u-%02u-%02u %02u:%02u:%02u UTC",
                utc.wYear, utc.wMonth, utc.wDay, utc.wHour, utc.wMinute,
                utc.wSecond);
  return buffer;
}

std::string repeat(std::string_view glyph, std::size_t count) {
  std::string out;
  out.reserve(glyph.size() * count);
  for (std::size_t i = 0; i < count; ++i) out.append(glyph);
  return out;
}

// Expands the '#'/space template into block glyphs.
std::string logo_row(const char* template_row) {
  std::string out;
  for (const char* p = template_row; *p != '\0'; ++p) {
    out.append((*p == '#') ? "\xE2\x96\x88" : " ");
  }
  return out;
}

}  // namespace

Renderer& Renderer::instance() {
  static Renderer renderer;
  return renderer;
}

Renderer::Glyphs Renderer::glyphs() const {
  if (Terminal::instance().unicode_enabled()) {
    return Glyphs{
        .horizontal = "\xE2\x94\x80",  // BOX DRAWINGS LIGHT HORIZONTAL
        .vertical = "\xE2\x94\x82",    // BOX DRAWINGS LIGHT VERTICAL
        .corner_tl = "\xE2\x94\x8C",
        .corner_tr = "\xE2\x94\x90",
        .corner_bl = "\xE2\x94\x94",
        .corner_br = "\xE2\x94\x98",
        .tee_left = "\xE2\x94\x9C",
        .tee_right = "\xE2\x94\xA4",
    };
  }
  return Glyphs{
      .horizontal = "-",
      .vertical = "|",
      .corner_tl = "+",
      .corner_tr = "+",
      .corner_bl = "+",
      .corner_br = "+",
      .tee_left = "+",
      .tee_right = "+",
  };
}

void Renderer::emit(std::string_view text) const {
  Terminal::instance().write(text);
}

void Renderer::styled(Tone tone, std::string_view text) const {
  auto& terminal = Terminal::instance();
  terminal.apply(tone);
  terminal.write(text);
  terminal.reset();
}

//----------------------------------------------------------------------------
// Banner
//----------------------------------------------------------------------------

void Renderer::banner(bool show_privileges, bool admin) {
  auto& terminal = Terminal::instance();
  const auto g = glyphs();
  const int outer = std::min(terminal.width() - 2, 72);

  emit("\n");
  if (outer < 44) {
    // Degenerate width: a compact single line banner is better than wrapping.
    styled(Tone::Accent, kVersionString);
    emit("  ");
    styled(Tone::Muted, kProductTagline);
    emit("\n");
    divider();
    terminal.flush();
    return;
  }

  const auto rule_row = [&](std::string_view left, std::string_view fill,
                            std::string_view right) {
    styled(Tone::Muted, left);
    styled(Tone::Muted, repeat(fill, static_cast<std::size_t>(outer) - 2));
    styled(Tone::Muted, right);
    emit("\n");
  };

  const auto content_row = [&](std::string_view body, Tone tone,
                               std::size_t indent) {
    const std::size_t inner = static_cast<std::size_t>(outer) - 2;
    const std::size_t cells = display_width(body);
    // The row is: border, one leading space, the indent, the body, padding.
    const std::size_t used = indent + 1 + cells;
    const std::size_t fill = used < inner ? inner - used : 0;
    styled(Tone::Muted, g.vertical);
    emit(" ");
    emit(std::string(indent, ' '));
    styled(tone, body);
    emit(std::string(fill, ' '));
    styled(Tone::Muted, g.vertical);
    emit("\n");
  };

  rule_row(g.corner_tl, g.horizontal, g.corner_tr);
  content_row("", Tone::Neutral, 1);

  for (std::size_t i = 0; i < std::size(kLogo); ++i) {
    content_row(logo_row(kLogo[i]), logo_tone(i), 4);
  }

  content_row(kProductTagline, Tone::Strong, 4);
  content_row(std::string(kVersionNumber) +
                  "  \xC2\xB7  read-only inspection & Authenticode "
                  "verification",
              Tone::Muted, 4);
  content_row(std::string(kSupportedOs) + "  \xC2\xB7  started " +
                  current_utc_time(),
              Tone::Muted, 4);

  if (show_privileges) {
    content_row(admin ? "token \xE2\x94\x82 administrator (elevated)"
                      : "token \xE2\x94\x82 standard user (not elevated)",
                admin ? Tone::Positive : Tone::Warning, 4);
  }

  content_row("", Tone::Neutral, 1);
  rule_row(g.corner_bl, g.horizontal, g.corner_br);
  terminal.flush();
}

//----------------------------------------------------------------------------
// Dividers and sections
//----------------------------------------------------------------------------

void Renderer::divider(std::string_view title) const {
  auto& terminal = Terminal::instance();
  const auto g = glyphs();
  const auto width = static_cast<std::size_t>(terminal.width());

  if (title.empty()) {
    styled(Tone::Muted, repeat(g.horizontal, width - 1));
    emit("\n");
    terminal.flush();
    return;
  }

  const std::size_t budget = width > 8 ? width - 8 : 4;
  std::string label(title);
  if (label.size() > budget) label.resize(budget);

  const std::size_t used = 2 + label.size() + 3;
  const std::size_t trailing = width > used + 1 ? width - used - 1 : 0;

  emit(" ");
  styled(Tone::Muted, g.horizontal);
  emit("[");
  styled(Tone::Accent, str::to_upper(label));
  emit("]");
  styled(Tone::Muted, repeat(g.horizontal, trailing));
  emit("\n");
  terminal.flush();
}

void Renderer::section(std::string_view title) const {
  divider("  " + std::string(title));
}

//----------------------------------------------------------------------------
// Status lines
//----------------------------------------------------------------------------

void Renderer::status(Status level, std::string_view message) const {
  auto& terminal = Terminal::instance();
  // Quiet mode drops the informational progress lines; results, warnings and
  // errors are all still reported.
  if (quiet_ && level == Status::Info) return;
  if (show_timestamps_) {
    styled(Tone::Muted, "[" + current_local_time() + "] ");
  }

  const Tone prefix_tone = (level == Status::Error)      ? Tone::Negative
                           : (level == Status::Warning)  ? Tone::Warning
                           : (level == Status::Info)    ? Tone::Secondary
                                                        : Tone::Positive;
  const Tone payload_tone = (level == Status::Error)     ? Tone::Negative
                            : (level == Status::Warning) ? Tone::Warning
                            : (level == Status::Info)   ? Tone::Secondary
                                                        : Tone::Neutral;

  styled(prefix_tone, status_prefix(level));
  emit(" ");
  styled(payload_tone, message);
  emit("\n");
  terminal.flush();
}

void Renderer::status(Status level, std::string_view key,
                      std::string_view value) const {
  auto& terminal = Terminal::instance();
  if (show_timestamps_) {
    styled(Tone::Muted, "[" + current_local_time() + "] ");
  }

  const Tone prefix_tone = (level == Status::Error)      ? Tone::Negative
                           : (level == Status::Warning)  ? Tone::Warning
                           : (level == Status::Info)    ? Tone::Secondary
                                                        : Tone::Positive;

  styled(prefix_tone, status_prefix(level));
  emit(" ");
  styled(Tone::Strong, key);
  emit(": ");
  styled(Tone::Secondary, value);
  emit("\n");
  terminal.flush();
}

void Renderer::hint(std::string_view message) const {
  emit("  ");
  styled(Tone::Muted, message);
  emit("\n");
}

void Renderer::note(std::string_view message) const {
  emit("    ");
  styled(Tone::Muted, message);
  emit("\n");
}

void Renderer::field(std::string_view key, std::string_view value,
                     std::string_view note) const {
  const auto key_cells = key.size();
  const std::size_t padding =
      key_cells < static_cast<std::size_t>(kKeyWidth)
          ? static_cast<std::size_t>(kKeyWidth) - key_cells
          : 0;

  emit(std::string(static_cast<std::size_t>(kIndent), ' '));
  styled(Tone::Strong, key);
  emit(std::string(padding, ' '));
  styled(Tone::Muted, ": ");
  if (!note.empty()) {
    styled(Tone::Secondary, value);
    styled(Tone::Muted, std::string(" (") + std::string(note) + ")");
  } else {
    styled(Tone::Secondary, value);
  }
  emit("\n");
}

void Renderer::table(const std::vector<Column>& columns,
                     TableStyle style) const {
  if (columns.empty()) return;
  auto& terminal = Terminal::instance();

  // Derive the column layout from the payload so nothing is truncated; long
  // values simply consume whatever room is left.
  std::size_t key_width = 0;
  std::size_t value_width = 0;
  for (const auto& column : columns) {
    key_width = std::max(key_width, column.key.size());
    value_width = std::max(value_width, column.value.size());
  }
  key_width = std::min<std::size_t>(key_width, 30);
  value_width = std::min<std::size_t>(value_width, 30);

  if (style == TableStyle::Sectioned) {
    emit(std::string(static_cast<std::size_t>(kIndent), ' '));
    styled(Tone::Accent, "PROPERTY");
    emit(std::string(key_width > 8 ? key_width - 8 : 0, ' '));
    emit("  ");
    styled(Tone::Accent, "VALUE");
    emit("\n");

    emit(std::string(static_cast<std::size_t>(kIndent), ' '));
    styled(Tone::Muted, std::string(key_width, '-'));
    emit("  ");
    styled(Tone::Muted, std::string(value_width, '-'));
    emit("\n");
  }

  for (const auto& column : columns) {
    emit(std::string(static_cast<std::size_t>(kIndent), ' '));
    const std::size_t pad = column.key.size() < key_width
                                ? key_width - column.key.size()
                                : 0;
    styled(Tone::Strong, column.key);
    emit(std::string(pad, ' '));
    emit("  ");
    styled(Tone::Secondary, column.value);
    if (!column.note.empty()) {
      emit(std::string(column.value.size() < value_width
                           ? value_width - column.value.size() + 1
                           : 1,
                       ' '));
      styled(Tone::Muted, column.note);
    }
    emit("\n");
  }
  terminal.flush();
}

void Renderer::text(std::string_view line) const {
  auto& terminal = Terminal::instance();
  emit("  ");
  emit(line);
  emit("\n");
  terminal.flush();
}

void Renderer::blank() const { emit("\n"); }

void Renderer::accent(std::string_view text, Tone tone) const {
  styled(tone, text);
  emit("\n");
}

void Renderer::footer(std::string_view command, double elapsed_seconds) const {
  auto& terminal = Terminal::instance();
  divider();
  styled(Tone::Positive, status_prefix(Status::Ok));
  emit(" ");
  styled(Tone::Strong, std::string(command) + " completed");
  emit(" ");
  styled(Tone::Secondary, std::format("{:.2f}s", elapsed_seconds));
  styled(Tone::Muted, std::format("  [{}]", current_local_time()));
  emit("\n");
  terminal.flush();
}

std::size_t Renderer::display_width(std::string_view utf8_text) const {
  // Every glyph KRYPT emits is single width (ASCII or box drawing), so a
  // codepoint count is an accurate terminal cell count.
  std::size_t cells = 0;
  for (std::size_t i = 0; i < utf8_text.size();) {
    const auto lead = static_cast<unsigned char>(utf8_text[i]);
    std::size_t step = 1;
    if ((lead & 0xE0U) == 0xC0U) {
      step = 2;
    } else if ((lead & 0xF0U) == 0xE0U) {
      step = 3;
    } else if ((lead & 0xF8U) == 0xF0U) {
      step = 4;
    }
    if (i + step > utf8_text.size()) step = 1;
    ++cells;
    i += step;
  }
  return cells;
}

}  // namespace krypt::console