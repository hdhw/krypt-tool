// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Explicit error propagation. Every API that can fail returns `Result<T>`
// carrying either a value or a rich `Error` (message + optional Win32 code).
// No exceptions are used: the toolkit has to behave predictably while
// parsing untrusted, potentially malformed input files.

#pragma once

#include <optional>
#include <string>
#include <utility>
#include <variant>

namespace krypt {

// An operation failure. `code` holds a Win32 last-error when one is
// available, otherwise it is empty and `message` fully describes the problem.
struct Error {
  std::string message;
  std::optional<unsigned long> code;

  [[nodiscard]] std::string describe() const;
};

// Builds an `Error` capturing the current `GetLastError()` value alongside
// `what`. Returns the value so it can be used in a `return` expression.
[[nodiscard]] Error make_win32_error(const char* what);

// Builds an `Error` from a HRESULT.
[[nodiscard]] Error make_hresult_error(const char* what, long hr);

template <typename T>
class Result {
 public:
  // Constructs a successful result from a value convertible to `T`.
  Result(T value)  // NOLINT(runtime/explicit): intentional implicit on `void`
      : payload_(std::move(value)) {}

  Result(Error error) : payload_(std::move(error)) {}

  [[nodiscard]] bool ok() const noexcept {
    return std::holds_alternative<T>(payload_);
  }
  [[nodiscard]] explicit operator bool() const noexcept { return ok(); }

  [[nodiscard]] const T& value() const { return std::get<T>(payload_); }
  [[nodiscard]] T& value() { return std::get<T>(payload_); }
  [[nodiscard]] const Error& error() const {
    return std::get<Error>(payload_);
  }

  // Value if ok, otherwise `fallback`.
  [[nodiscard]] T value_or(T fallback) const {
    return ok() ? value() : std::move(fallback);
  }

 private:
  std::variant<T, Error> payload_;
};

// Specialisation for operations that only report success or failure.
template <>
class Result<void> {
 public:
  Result() = default;
  Result(Error error) : error_(std::move(error)) {}

  [[nodiscard]] bool ok() const noexcept { return !error_.has_value(); }
  [[nodiscard]] explicit operator bool() const noexcept { return ok(); }

  [[nodiscard]] const Error& error() const { return *error_; }

 private:
  std::optional<Error> error_;
};

}  // namespace krypt