// KRYPT - Windows Kernel Driver Command-Line Toolkit
// A dependency free assertion framework, just enough for the unit tests.

#pragma once

#include <cmath>
#include <cstdio>
#include <string>
#include <vector>

namespace krypt_test {

struct TestCase {
  const char* group;
  const char* name;
  void (*fn)();
};

// Appends a test to the registry. Use through the TEST_CASE macro.
[[nodiscard]] inline std::vector<TestCase>& registry() noexcept {
  static std::vector<TestCase> tests;
  return tests;
}

// Instantiates a test and registers it at static initialisation time.
struct Registrar {
  Registrar(const char* group, const char* name, void (*fn)()) {
    registry().push_back(TestCase{group, name, fn});
  }
};

class Checker {
 public:
  explicit Checker(bool fatal) : fatal_(fatal) {}

  void report(bool passed, const char* expression, const char* file, int line,
             const std::string& message = {}) {
    if (passed) return;
    ++failures();
    std::printf("  FAIL %s\n", expression);
    if (!message.empty()) std::printf("       %s\n", message.c_str());
    std::printf("       at %s:%d\n", file, line);
    if (fatal_) throw std::string(expression);
  }

  static int& failures() {
    static int count = 0;
    return count;
  }

 private:
  bool fatal_;
};

inline int run(int /*argc*/, char** /*argv*/) {
  const std::vector<TestCase>& tests = registry();
  std::printf("\n");
  std::printf("[%zu test(s)]\n", tests.size());

  for (const TestCase& test : tests) {
    std::printf("\n  - %s.%s ", test.group, test.name);
    std::fflush(stdout);
    try {
      test.fn();
      std::printf("ok\n");
    } catch (const std::string&) {
      std::printf("FAILED\n");
    } catch (...) {
      std::printf("FAILED (exception)\n");
    }
  }

  const int failures = Checker::failures();
  std::printf("\n[%s] %d failure(s)\n",
              failures == 0 ? "PASSED" : "FAILED", failures);
  return failures == 0 ? 0 : 1;
}

}  // namespace krypt_test

#define KRYPT_CONCAT_(a, b) a##b
#define KRYPT_CONCAT(a, b) KRYPT_CONCAT_(a, b)

#define TEST_CASE(group, name)                                        \
  static void KRYPT_CONCAT(krypt_test_, KRYPT_CONCAT(group, name))(); \
  static const ::krypt_test::Registrar KRYPT_CONCAT(                   \
      krypt_test_reg_, KRYPT_CONCAT(group, name))(                     \
      #group, #name, &KRYPT_CONCAT(krypt_test_, KRYPT_CONCAT(group, name))); \
  static void KRYPT_CONCAT(krypt_test_, KRYPT_CONCAT(group, name))()

#define EXPECT_TRUE(expression)                                            \
  do {                                                                     \
    (::krypt_test::Checker(false)).report((expression) ? true : false,      \
                                          #expression, __FILE__, __LINE__); \
  } while (false)

#define EXPECT_FALSE(expression) EXPECT_TRUE(!(expression))
#define EXPECT_EQ(a, b) EXPECT_TRUE((a) == (b))
#define EXPECT_NE(a, b) EXPECT_TRUE((a) != (b))
#define EXPECT_NEAR(a, b, tolerance)                             \
  do {                                                            \
    (::krypt_test::Checker(false)).report(                        \
        std::fabs((a) - (b)) <= (tolerance), #a " ~ " #b,        \
        __FILE__, __LINE__);                                      \
  } while (false)

#define ASSERT_TRUE(expression)                                           \
  do {                                                                     \
    (::krypt_test::Checker(true)).report((expression) ? true : false,       \
                                         #expression, __FILE__, __LINE__);  \
  } while (false)