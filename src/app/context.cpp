// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Context assembly.

#include "krypt/app/context.hpp"

#include <chrono>

namespace krypt::app {

void RunContext::apply_display_options() {
  auto& terminal = console::Terminal::instance();
  terminal.initialize(options.no_color, options.ascii_glyphs);
  console::Renderer::instance().set_timestamps(options.with_timestamps);
  console::Renderer::instance().set_quiet(options.quiet);
}

}  // namespace krypt::app