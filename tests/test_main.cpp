// KRYPT - Windows Kernel Driver Command-Line Toolkit
// The single entry point for the CTest executable: the assertion framework
// lives in the header, so every test file only registers test cases.

#include "krypt/test_framework.hpp"

#include "krypt/common/strings.hpp"
#include "krypt/console/terminal.hpp"
#include "krypt/console/renderer.hpp"

int main(int argc, char** argv) {
  // The tests produce plain text on purpose; no colours and no banner so the
  // output is diffable in CI.
  krypt::console::Terminal::instance().initialize(true, true);
  krypt::console::Renderer::instance().set_timestamps(false);
  return krypt_test::run(argc, argv);
}