// SPDX-License-Identifier: BSD-3-Clause

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string_view>
#include <update/SelfUpdater.hpp>

namespace {

[[noreturn]] void fail_invariant(const char *name, const char *detail) noexcept {
  (void)std::fprintf(stderr, "FORMAL VERIFICATION INVARIANT VIOLATION [%s]: %s\n", name, detail);
  std::abort();
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size) {
  if (size < 2U) {
    return 0;
  }

  const std::uint8_t mode = data[0] % 5U;
  const std::string_view input(reinterpret_cast<const char *>(data + 1U), size - 1U);

  switch (mode) {
  case 0: {
    (void)nxdrop::parse_semver(input);
    break;
  }
  case 1: {
    (void)nxdrop::update_detail::parse_releases_json(input);
    break;
  }
  case 2: {
    if (const auto digest = nxdrop::update_detail::parse_sha256sums(input, "nxdrop-v0.2.0-linux-x86_64.tar.zst");
        digest.has_value()) {
      if (digest->size() != 64U) {
        fail_invariant("sha256_len", "parse_sha256sums returned non-64-char digest");
      }
    }
    break;
  }
  case 3: {
    constexpr std::size_t kMaxDecompressed = 65536U;
    if (const auto bin = nxdrop::update_detail::extract_binary_from_tar(input, "nxdrop-v0.2.0-linux-x86_64/nxdrop",
                                                                        kMaxDecompressed);
        bin.has_value()) {
      if (bin->empty() || bin->size() > kMaxDecompressed) {
        fail_invariant("tar_extract_bounds", "extract_binary_from_tar returned invalid binary size");
      }
    }
    break;
  }
  case 4: {
    constexpr std::size_t kMaxCompressed = 16384U;
    constexpr std::size_t kMaxDecompressed = 65536U;
    if (const auto bin = nxdrop::update_detail::extract_binary_from_tar_zst(input, "nxdrop-v0.2.0-linux-x86_64/nxdrop",
                                                                            kMaxCompressed, kMaxDecompressed);
        bin.has_value()) {
      if (bin->empty() || bin->size() > kMaxDecompressed) {
        fail_invariant("tar_zst_extract_bounds", "extract_binary_from_tar_zst returned invalid binary size");
      }
    }
    break;
  }
  default:
    break;
  }

  return 0;
}
