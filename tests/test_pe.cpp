// KRYPT - Windows Kernel Driver Command-Line Toolkit
// Unit tests. Dependency free (no gtest/Catch2): a tiny assertion framework
// keeps `cmake --build` -> `ctest` usable on a bare build machine.

#include "krypt/pe/peparser.hpp"
#include "krypt/pe/peimage.hpp"
#include "krypt/test_framework.hpp"

#include <cstdio>
#include <filesystem>
#include <string>

namespace fs = std::filesystem;

using namespace krypt;

namespace {

// Locates a real driver to parse. Everything from the system driver directory
// is acceptable; the test skips itself when none can be found (a clean CI
// image still has this directory, but a container may not).
std::string find_sample_driver() {
  const char* roots[] = {
      "C:\\Windows\\System32\\drivers",
      "C:\\Windows\\System32",
      "C:\\Windows\\Sysnative\\drivers",
  };
  const char* preferred[] = {"ntfs.sys", "ndis.sys", "tcpip.sys",
                             "volmgr.sys"};
  for (const char* root : roots) {
    for (const char* name : preferred) {
      const fs::path candidate = fs::path(root) / name;
      std::error_code code;
      if (fs::exists(candidate, code)) {
        return candidate.string();
      }
    }
  }
  return {};
}

}  // namespace

TEST_CASE(checksum, matches_known_value) {
  // The reference value comes from the documented one's complement algorithm.
  // 4 bytes "abcd" with no checksum field excluded: the sum plus length is a
  // stable, human-checkable constant.
  const unsigned char data[] = {'a', 'b', 'c', 'd'};
  const std::uint32_t checksum =
      pe::compute_pe_checksum(data, sizeof(data), 0);
  // words: 0x6261 + 0x6463 = 0xC6C4, folded; + size 4.
  EXPECT_EQ(checksum, 0xC6C8u);
}

TEST_CASE(checksum, excludes_field) {
  const unsigned char data[] = {0x01, 0x00, 0xAA, 0xBB, 0x02, 0x00};
  const std::uint32_t with_field =
      pe::compute_pe_checksum(data, sizeof(data), 2);
  const std::uint32_t without_field =
      pe::compute_pe_checksum(data, sizeof(data), 0);
  EXPECT_TRUE(with_field != without_field);
}

TEST_CASE(entropy, detaches_zero_and_max) {
  const unsigned char zeros[512] = {0};
  const unsigned char ramp[256] = {};

  const double zero_entropy = pe::shannon_entropy(zeros, sizeof(zeros));
  EXPECT_NEAR(zero_entropy, 0.0, 0.0001);

  // Every byte value appears exactly once: exactly 8 bits per byte.
  std::vector<unsigned char> all_bytes(256);
  for (int i = 0; i < 256; ++i) {
    all_bytes[static_cast<std::size_t>(i)] = static_cast<unsigned char>(i);
  }
  const double max_entropy = pe::shannon_entropy(all_bytes.data(), all_bytes.size());
  EXPECT_NEAR(max_entropy, 8.0, 0.0001);
  (void)ramp;
}

TEST_CASE(parser, rejects_non_pe_file) {
  // KRYPT's own source is a valid text file, not an image: the parser has to
  // say so instead of reading garbage.
  const fs::path self = fs::path(__FILE__);
  const std::string path = self.string();

  Result<pe::PeFile> loaded = pe::Parser::load(path);
  if (!loaded) {
    // Mapping the test source is fine; the parser then has to reject it.
    EXPECT_TRUE(loaded.error().message.size() > 0);
    return;
  }
  const pe::PeFile& image = loaded.value();
  EXPECT_TRUE(image.malformed);
  EXPECT_FALSE(image.is_pe);
  EXPECT_FALSE(image.malformed_reason.empty());
}

TEST_CASE(parser, parses_real_driver) {
  const std::string sample = find_sample_driver();
  if (sample.empty()) {
    printf("    (skipped: no sample driver available)\n");
    return;
  }

  Result<pe::PeFile> loaded = pe::Parser::load(sample);
  ASSERT_TRUE(static_cast<bool>(loaded));

  const pe::PeFile& image = loaded.value();
  EXPECT_FALSE(image.malformed);
  EXPECT_TRUE(image.is_pe);
  EXPECT_TRUE(image.has_dos_header);
  EXPECT_TRUE(image.has_nt_signature);
  EXPECT_TRUE(image.is_pe32_plus);

  // Any modern Windows driver is x64.
  EXPECT_EQ(image.architecture, pe::Architecture::Amd64);
  EXPECT_TRUE(image.number_of_sections > 0);
  EXPECT_TRUE(image.size_of_image > 0);

  // The report-driving helpers must agree with the raw data.
  EXPECT_TRUE(image.section_by_name(".text") != nullptr ||
              image.sections.empty());
  EXPECT_TRUE(image.worst_severity() != Status::Ok ||
              image.findings.empty());
}

TEST_CASE(parser, driver_metadata_is_sane) {
  const std::string sample = find_sample_driver();
  if (sample.empty()) {
    printf("    (skipped: no sample driver available)\n");
    return;
  }

  Result<pe::PeFile> loaded = pe::Parser::load(sample);
  ASSERT_TRUE(static_cast<bool>(loaded));
  const pe::PeFile& image = loaded.value();

  EXPECT_TRUE(image.is_kernel_mode() || image.subsystem == pe::Subsystem::Native);

  // Every section that claims raw data must live inside the file.
  for (const pe::SectionInfo& section : image.sections) {
    if (section.raw_size == 0) continue;
    EXPECT_TRUE(static_cast<std::uint64_t>(section.raw_pointer) +
                    section.raw_size <=
                image.size + 1);
  }
}

TEST_CASE(pefile, finding_counts) {
  pe::PeFile image;
  EXPECT_TRUE(image.findings.empty());
  EXPECT_EQ(image.worst_severity(), Status::Info);

  image.findings.push_back(pe::Finding{Status::Ok, "structure", "a"});
  image.findings.push_back(pe::Finding{Status::Warning, "security", "c"});
  image.findings.push_back(pe::Finding{Status::Error, "integrity", "bad"});

  EXPECT_EQ(image.findings.size(), 3u);
  EXPECT_EQ(image.worst_severity(), Status::Error);

  const std::vector<const pe::Finding*> errors =
      image.findings_at(Status::Warning);
  EXPECT_EQ(errors.size(), 2u);
}
