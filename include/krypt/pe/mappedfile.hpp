// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Read-only file mapping with hard bounds checks. Every consumer of PE data
// goes through `MappedFile` so that a malformed image can never cause an
// out-of-bounds dereference: `at<T>()` refuses to return a pointer unless the
// entire object fits inside the mapped range.

#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "krypt/common/error.hpp"
#include "krypt/common/status.hpp"

namespace krypt::pe {

// Anything above this is mapped instead of copied; above that, KRYPT refuses
// to read the file at all (a driver image of that size is not a driver image).
constexpr std::uint64_t kMaxMappableSize = 512ULL * 1024 * 1024;
constexpr std::size_t kMaxViewSize = 512ULL * 1024 * 1024;

enum class ReservationMode {
  // Map the file into the address space (fast, zero copy, preferred).
  View,
  // Copy into a private buffer (used when the view cannot be reserved).
  Buffer,
};

class MappedFile {
 public:
  MappedFile() = default;

  // Move-only: the mapping is owned by whoever holds it.
  MappedFile(const MappedFile&) = delete;
  MappedFile& operator=(const MappedFile&) = delete;
  MappedFile(MappedFile&& other) noexcept;
  MappedFile& operator=(MappedFile&& other) noexcept;

  ~MappedFile();

  // Opens `path` for reading and maps/copies it. The file is never locked
  // exclusively and no code is executed.
  [[nodiscard]] static Result<MappedFile> open(std::string_view path);

  // Base address of the mapped bytes. nullptr until a successful open.
  [[nodiscard]] const std::byte* data() const noexcept { return base_; }

  // Size of the mapping in bytes.
  [[nodiscard]] std::size_t size() const noexcept { return size_; }

  // True when the file was mapped rather than copied (diagnostics only).
  [[nodiscard]] ReservationMode mode() const noexcept { return mode_; }

  // True when `offset`..`offset+length` lies inside the mapping.
  [[nodiscard]] bool in_range(std::size_t offset, std::size_t length) const
      noexcept {
    return base_ != nullptr && offset <= size_ &&
           length <= size_ - offset;
  }

  // Bounds checked pointer to `T` at `offset`. Returns nullptr when the object
  // would straddle the end of the file.
  template <typename T>
  [[nodiscard]] const T* at(std::size_t offset) const noexcept {
    if (base_ == nullptr) return nullptr;
    if (offset > size_ || sizeof(T) > size_ - offset) return nullptr;
    return reinterpret_cast<const T*>(base_ + offset);
  }

  // Byte view without bounds checking (callers must check in_range first).
  [[nodiscard]] std::string_view bytes(std::size_t offset,
                                       std::size_t length) const noexcept {
    if (base_ == nullptr || offset > size_) return {};
    const std::size_t available = size_ - offset;
    const std::size_t clamped = length < available ? length : available;
    return std::string_view(reinterpret_cast<const char*>(base_ + offset),
                            clamped);
  }

  // Reads a NUL terminated ASCII string starting at `offset`, clamped to the
  // mapping. Returns an empty view when there is no terminator in range.
  [[nodiscard]] std::string_view cstring(std::size_t offset,
                                        std::size_t limit = 256) const;

  // Reads a NUL terminated UTF-16 string starting at `offset`.
  [[nodiscard]] std::string_view cstring_wide(std::size_t offset,
                                             std::size_t limit = 256) const;

 private:
  void release() noexcept;

  const std::byte* base_ = nullptr;
  std::size_t size_ = 0;
  ReservationMode mode_ = ReservationMode::View;
  void* view_ = nullptr;
  void* mapping_ = nullptr;
  void* file_ = nullptr;
  std::unique_ptr<std::vector<std::byte>> buffer_;
};

}  // namespace krypt::pe