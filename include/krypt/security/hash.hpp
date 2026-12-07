// KRYPT - Windows Kernel Driver Command-Line Toolkit
// File hashing through the native CNG (bcrypt) API. Used by `verify` as an
// integrity fingerprint that can be compared against vendor published
// digests, and by `--json` consumers.

#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace krypt::sec {

enum class HashAlgorithm { Md5, Sha1, Sha256, Sha384, Sha512 };

[[nodiscard]] constexpr const char* algorithm_name(HashAlgorithm algorithm) {
  switch (algorithm) {
    case HashAlgorithm::Md5: return "MD5";
    case HashAlgorithm::Sha1: return "SHA-1";
    case HashAlgorithm::Sha256: return "SHA-256";
    case HashAlgorithm::Sha384: return "SHA-384";
    case HashAlgorithm::Sha512: return "SHA-512";
  }
  return "SHA-256";
}

// Digest of the whole file, lowercase hex.
[[nodiscard]] std::string hash_file(std::string_view path,
                                   HashAlgorithm algorithm);

struct HashSet {
  std::string md5;
  std::string sha1;
  std::string sha256;

  // True when the requested digest could not be produced (I/O error).
  bool ok = false;
};

// Computes MD5, SHA-1 and SHA-256 in a single pass over the file.
[[nodiscard]] HashSet hash_file_all(std::string_view path);

// Hex digest of an in-memory buffer.
[[nodiscard]] std::string hash_bytes(const std::uint8_t* data,
                                    std::size_t size,
                                    HashAlgorithm algorithm);

}  // namespace krypt::sec