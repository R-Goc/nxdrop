// SPDX-License-Identifier: BSD-3-Clause

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string_view>
#include <update/ReleaseSignature.hpp>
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

  const std::uint8_t mode = data[0] % 7U;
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
  case 5: {
    if (const auto manifest = nxdrop::update_detail::parse_release_manifest(input); manifest.has_value()) {
      if (manifest->tag.size() < 2U || manifest->tag.front() != 'v') {
        fail_invariant("manifest_tag", "parse_release_manifest returned invalid tag");
      }
      if (manifest->tag.substr(1U) != nxdrop::format_semver(manifest->version)) {
        fail_invariant("manifest_tag_version", "manifest tag did not match canonical version");
      }
      if (!manifest->version.prerelease.empty() && manifest->channel != nxdrop::UpdateChannel::Prerelease) {
        fail_invariant("manifest_channel", "prerelease version accepted on stable channel");
      }
      if (manifest->artifacts.empty()) {
        fail_invariant("manifest_artifacts", "parse_release_manifest returned empty artifacts");
      }
      for (const auto &art : manifest->artifacts) {
        if (art.archive_size == 0U || art.archive_size > nxdrop::kMaxArchiveCompressedBytes || art.binary_size == 0U ||
            art.binary_size > nxdrop::kMaxArchiveDecompressedBytes) {
          fail_invariant("manifest_sizes", "manifest artifact size out of bounds");
        }
      }
    }
    break;
  }
  case 6: {
    if (const auto sigs = nxdrop::update_detail::parse_release_signature_file(input); sigs.has_value()) {
      if (sigs->empty() || sigs->size() > nxdrop::kMaxReleaseSignatures) {
        fail_invariant("sig_count", "parse_release_signature_file returned invalid signature count");
      }
      for (std::size_t i = 0; i < sigs->size(); ++i) {
        if ((*sigs)[i].signature.size() != nxdrop::kMlDsa87SignatureBytes) {
          fail_invariant("sig_length", "parse_release_signature_file returned wrong signature length");
        }
        if ((*sigs)[i].key_id.empty() || (*sigs)[i].key_id.size() > 64U) {
          fail_invariant("sig_key_id", "parse_release_signature_file returned invalid key_id length");
        }
        for (std::size_t j = i + 1U; j < sigs->size(); ++j) {
          if ((*sigs)[i].key_id == (*sigs)[j].key_id) {
            fail_invariant("sig_dup_key_id", "parse_release_signature_file allowed duplicate key_id");
          }
        }
      }
    }
    break;
  }
  default:
    break;
  }

  return 0;
}
