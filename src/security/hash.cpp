// KRYPT - Windows Kernel Driver Command-Line Toolkit
// CNG digest helpers. Everything is streamed in fixed chunks so that a large
// driver never has to be resident twice.

#include "krypt/security/hash.hpp"

#include <array>
#include <cstdint>
#include <string>
#include <vector>

#include <windows.h>
#include <bcrypt.h>

#include "krypt/common/error.hpp"
#include "krypt/common/strings.hpp"
#include "krypt/system/pathutil.hpp"

namespace krypt::sec {
namespace {

const wchar_t* kAlgorithmId(HashAlgorithm algorithm) {
  switch (algorithm) {
    case HashAlgorithm::Md5: return BCRYPT_MD5_ALGORITHM;
    case HashAlgorithm::Sha1: return BCRYPT_SHA1_ALGORITHM;
    case HashAlgorithm::Sha256: return BCRYPT_SHA256_ALGORITHM;
    case HashAlgorithm::Sha384: return BCRYPT_SHA384_ALGORITHM;
    case HashAlgorithm::Sha512: return BCRYPT_SHA512_ALGORITHM;
  }
  return BCRYPT_SHA256_ALGORITHM;
}

std::string to_hex(const std::uint8_t* data, std::size_t size) {
  static constexpr char kDigits[] = "0123456789abcdef";
  std::string out;
  out.reserve(size * 2);
  for (std::size_t i = 0; i < size; ++i) {
    out.push_back(kDigits[(data[i] >> 4) & 0x0F]);
    out.push_back(kDigits[data[i] & 0x0F]);
  }
  return out;
}

std::size_t digest_length(BCRYPT_ALG_HANDLE handle) {
  DWORD object_length = 0;
  DWORD copied = 0;
  if (BCryptGetProperty(handle, BCRYPT_HASH_LENGTH,
                        reinterpret_cast<PUCHAR>(&object_length),
                        sizeof(object_length), &copied, 0) < 0 ||
      object_length == 0) {
    return 32;
  }
  return object_length;
}

// Streams the file through one hash object. Returns an empty string on error.
std::string digest_stream(BCRYPT_ALG_HANDLE handle, BCRYPT_HASH_HANDLE hash,
                          std::size_t digest_size, std::string_view path) {
  const std::wstring wide = str::widen(sys::extended_prefix(path));
  HANDLE file = CreateFileW(
      wide.c_str(), GENERIC_READ,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (file == INVALID_HANDLE_VALUE) return {};

  std::vector<std::uint8_t> buffer(1 << 20);
  DWORD read = 0;
  for (;;) {
    if (ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()), &read,
                 nullptr) == FALSE) {
      const DWORD last = GetLastError();
      CloseHandle(file);
      if (last == ERROR_HANDLE_EOF) break;
      return {};
    }
    if (read == 0) break;
    if (BCryptHashData(hash, buffer.data(), read, 0) < 0) {
      CloseHandle(file);
      return {};
    }
  }
  CloseHandle(file);

  std::vector<std::uint8_t> digest(digest_size);
  if (BCryptFinishHash(hash, digest.data(),
                       static_cast<ULONG>(digest.size()), 0) < 0) {
    return {};
  }
  (void)handle;
  return to_hex(digest.data(), digest.size());
}

}  // namespace

std::string hash_file(std::string_view path, HashAlgorithm algorithm) {
  BCRYPT_ALG_HANDLE handle = nullptr;
  if (BCryptOpenAlgorithmProvider(&handle, kAlgorithmId(algorithm), nullptr,
                                  0) < 0) {
    return {};
  }

  const std::size_t digest_size = digest_length(handle);

  BCRYPT_HASH_HANDLE hash = nullptr;
  if (BCryptCreateHash(handle, &hash, nullptr, 0, nullptr, 0, 0) < 0) {
    BCryptCloseAlgorithmProvider(handle, 0);
    return {};
  }

  const std::string digest =
      digest_stream(handle, hash, digest_size, path);
  BCryptDestroyHash(hash);
  BCryptCloseAlgorithmProvider(handle, 0);
  return digest;
}

HashSet hash_file_all(std::string_view path) {
  HashSet set;
  set.md5 = hash_file(path, HashAlgorithm::Md5);
  set.sha1 = hash_file(path, HashAlgorithm::Sha1);
  set.sha256 = hash_file(path, HashAlgorithm::Sha256);
  set.ok = !set.sha256.empty();
  return set;
}

std::string hash_bytes(const std::uint8_t* data, std::size_t size,
                       HashAlgorithm algorithm) {
  if (data == nullptr || size == 0) return {};

  BCRYPT_ALG_HANDLE handle = nullptr;
  if (BCryptOpenAlgorithmProvider(&handle, kAlgorithmId(algorithm), nullptr,
                                  0) < 0) {
    return {};
  }

  const std::size_t digest_size = digest_length(handle);

  BCRYPT_HASH_HANDLE hash = nullptr;
  if (BCryptCreateHash(handle, &hash, nullptr, 0, nullptr, 0, 0) < 0) {
    BCryptCloseAlgorithmProvider(handle, 0);
    return {};
  }

  std::string digest;
  if (BCryptHashData(hash, reinterpret_cast<PUCHAR>(const_cast<std::uint8_t*>(
                                             data)),
                     static_cast<ULONG>(size), 0) < 0) {
    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(handle, 0);
    return {};
  }

  std::vector<std::uint8_t> raw(digest_size);
  if (BCryptFinishHash(hash, raw.data(), static_cast<ULONG>(raw.size()), 0) ==
      0) {
    digest = to_hex(raw.data(), raw.size());
  }

  BCryptDestroyHash(hash);
  BCryptCloseAlgorithmProvider(handle, 0);
  return digest;
}

}  // namespace krypt::sec