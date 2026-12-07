// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Implementation of the guarded, read-only file mapping.

#include "krypt/pe/mappedfile.hpp"

#include <windows.h>

#include "krypt/common/strings.hpp"

namespace krypt::pe {

MappedFile::MappedFile(MappedFile&& other) noexcept
    : base_(other.base_),
      size_(other.size_),
      mode_(other.mode_),
      view_(other.view_),
      mapping_(other.mapping_),
      file_(other.file_),
      buffer_(std::move(other.buffer_)) {
  other.base_ = nullptr;
  other.size_ = 0;
  other.view_ = nullptr;
  other.mapping_ = nullptr;
  other.file_ = nullptr;
}

MappedFile& MappedFile::operator=(MappedFile&& other) noexcept {
  if (this == &other) return *this;
  release();

  base_ = other.base_;
  size_ = other.size_;
  mode_ = other.mode_;
  view_ = other.view_;
  mapping_ = other.mapping_;
  file_ = other.file_;
  buffer_ = std::move(other.buffer_);

  other.base_ = nullptr;
  other.size_ = 0;
  other.view_ = nullptr;
  other.mapping_ = nullptr;
  other.file_ = nullptr;
  return *this;
}

MappedFile::~MappedFile() { release(); }

void MappedFile::release() noexcept {
  base_ = nullptr;
  size_ = 0;
  view_ = nullptr;

  if (mapping_ != nullptr) {
    CloseHandle(static_cast<HANDLE>(mapping_));
    mapping_ = nullptr;
  }
  if (view_ != nullptr) {
    UnmapViewOfFile(view_);
    view_ = nullptr;
  }
  if (file_ != nullptr) {
    CloseHandle(static_cast<HANDLE>(file_));
    file_ = nullptr;
  }
  buffer_.reset();
}

Result<MappedFile> MappedFile::open(std::string_view path) {
  if (path.empty()) return Error{"empty path", {}};

  // Extended length prefix for long paths; harmless for short ones.
  std::wstring full = str::widen(path);
  if (full.size() >= MAX_PATH && full.rfind(L"\\\\?\\", 0) != 0 &&
      full.rfind(L"\\\\", 0) != 0) {
    full.insert(0, L"\\\\?\\");
  }

  MappedFile mapped;
  mapped.mode_ = ReservationMode::View;

  const HANDLE file = CreateFileW(
      full.c_str(), GENERIC_READ,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (file == INVALID_HANDLE_VALUE) {
    return make_win32_error("opening the input file");
  }
  mapped.file_ = file;

  LARGE_INTEGER size{};
  if (GetFileSizeEx(file, &size) == FALSE) {
    return make_win32_error("querying the input file size");
  }
  if (size.QuadPart <= 0) {
    return Error{"input file is empty", {}};
  }
  if (static_cast<unsigned long long>(size.QuadPart) > kMaxMappableSize) {
    return Error{std::string("input file is too large (" +
                             std::to_string(size.QuadPart) +
                             " bytes); KRYPT supports up to 512 MiB"),
                 {}};
  }
  mapped.size_ = static_cast<std::size_t>(size.QuadPart);

  const HANDLE mapping =
      CreateFileMappingW(file, nullptr, PAGE_READONLY, 0, 0, nullptr);
  if (mapping != nullptr) {
    mapped.mapping_ = mapping;
    if (mapped.size_ <= kMaxViewSize) {
      const LPVOID view =
          MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, mapped.size_);
      if (view != nullptr) {
        mapped.view_ = view;
        mapped.base_ = static_cast<const std::byte*>(view);
        return mapped;
      }
    }
    mapped.view_ = nullptr;
    mapped.mapping_ = nullptr;
    CloseHandle(mapping);
  }

  // Fallback: page cache mapping can be refused (network shares, some
  // removable media, address space pressure). Read the bytes into a private
  // buffer instead - identical view semantics for the parser.
  if (SetFilePointer(file, 0, nullptr, FILE_BEGIN) ==
      INVALID_SET_FILE_POINTER) {
    return make_win32_error("rewinding the input file");
  }

  auto buffer = std::make_unique<std::vector<std::byte>>(mapped.size_);
  std::size_t done = 0;
  while (done < mapped.size_) {
    const DWORD chunk = static_cast<DWORD>(
        std::min<std::size_t>(mapped.size_ - done, 64ULL * 1024 * 1024));
    DWORD read = 0;
    if (ReadFile(file, buffer->data() + done, chunk, &read, nullptr) ==
        FALSE) {
      return make_win32_error("reading the input file");
    }
    if (read == 0) break;
    done += read;
  }
  if (done != mapped.size_) {
    return Error{"input file changed size while it was being read", {}};
  }

  mapped.buffer_ = std::move(buffer);
  mapped.base_ = mapped.buffer_->data();
  mapped.size_ = mapped.buffer_->size();
  mapped.mode_ = ReservationMode::Buffer;
  return mapped;
}

std::string_view MappedFile::cstring(std::size_t offset,
                                     std::size_t limit) const {
  if (base_ == nullptr || offset > size_) return {};
  const std::size_t available = size_ - offset;
  const std::size_t capped = available < limit ? available : limit;
  const char* start = reinterpret_cast<const char*>(base_ + offset);
  for (std::size_t i = 0; i < capped; ++i) {
    if (start[i] == '\0') return std::string_view(start, i);
  }
  return {};
}

std::string_view MappedFile::cstring_wide(std::size_t offset,
                                          std::size_t limit) const {
  if (base_ == nullptr || offset > size_) return {};
  const std::size_t available = size_ - offset;
  const std::size_t capped_bytes = available < limit ? available : limit;
  const auto* start = reinterpret_cast<const wchar_t*>(base_ + offset);
  const std::size_t count = capped_bytes / sizeof(wchar_t);
  for (std::size_t i = 0; i < count; ++i) {
    if (start[i] == L'\0') {
      return std::string_view(reinterpret_cast<const char*>(start),
                              i * sizeof(wchar_t));
    }
  }
  return {};
}

}  // namespace krypt::pe