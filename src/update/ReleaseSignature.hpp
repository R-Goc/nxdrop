// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <array>
#include <common/Result.hpp>
#include <config/Config.hpp>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <update/SemVer.hpp>
#include <vector>

namespace nxdrop {

inline constexpr std::size_t kMaxReleaseManifestBytes = std::size_t{16} * 1024U;
inline constexpr std::size_t kMaxReleaseSigFileBytes = std::size_t{32} * 1024U;
inline constexpr std::size_t kMaxReleaseSignatures = 4U;
inline constexpr std::size_t kMlDsa87PublicKeyBytes = 2592U;
inline constexpr std::size_t kMlDsa87SignatureBytes = 4627U;
inline constexpr std::string_view kReleaseManifestHeader = "nxdrop-release-manifest-v1";
inline constexpr std::string_view kReleaseSigHeader = "nxdrop-sig-v1";

enum class ReleaseSignatureAlgorithm : std::uint8_t {
  MlDsa87,
};

struct TrustedReleaseKey {
  std::string_view key_id;
  ReleaseSignatureAlgorithm algorithm{ReleaseSignatureAlgorithm::MlDsa87};
  std::span<const std::uint8_t> public_key;
};

// Owning key descriptor for internal C++-only test hooks; never exposed via CLI, env, config.toml, or HTTP API.
struct OwnedTrustedReleaseKey {
  std::string key_id;
  ReleaseSignatureAlgorithm algorithm{ReleaseSignatureAlgorithm::MlDsa87};
  std::vector<std::uint8_t> public_key;
};

struct ReleaseArtifactEntry {
  std::string target;
  std::string archive_name;
  std::array<std::uint8_t, 32> archive_sha256{};
  std::uint64_t archive_size{0};
  std::array<std::uint8_t, 32> binary_sha256{};
  std::uint64_t binary_size{0};
};

struct ReleaseManifest {
  std::string tag;
  SemVer version{};
  UpdateChannel channel{UpdateChannel::Stable};
  std::string published_at;
  std::vector<ReleaseArtifactEntry> artifacts;
};

struct KeyedReleaseSignature {
  ReleaseSignatureAlgorithm algorithm{ReleaseSignatureAlgorithm::MlDsa87};
  std::string key_id;
  std::vector<std::uint8_t> signature;
};

namespace update_detail {

[[nodiscard]] Result<ReleaseManifest> parse_release_manifest(std::string_view text);
[[nodiscard]] Result<std::vector<KeyedReleaseSignature>> parse_release_signature_file(std::string_view text);
[[nodiscard]] Result<bool> verify_detached_release_signature(const TrustedReleaseKey &key,
                                                             std::span<const std::uint8_t> message,
                                                             std::span<const std::uint8_t> signature);
[[nodiscard]] Result<ReleaseManifest> verify_release_manifest(std::string_view manifest_text, std::string_view sig_text,
                                                              std::span<const TrustedReleaseKey> trusted_keys);
[[nodiscard]] const ReleaseArtifactEntry *find_manifest_artifact(const ReleaseManifest &manifest,
                                                                 std::string_view target) noexcept;
[[nodiscard]] std::span<const TrustedReleaseKey> default_trusted_release_keys() noexcept;
[[nodiscard]] std::span<const TrustedReleaseKey>
resolve_trusted_release_keys(const std::optional<std::vector<OwnedTrustedReleaseKey>> &override_keys,
                             std::vector<TrustedReleaseKey> &backing);
[[nodiscard]] Result<std::array<std::uint8_t, 32>> compute_sha256_bytes(std::span<const std::uint8_t> data);
[[nodiscard]] bool sha256_bytes_equal(const std::array<std::uint8_t, 32> &a,
                                      const std::array<std::uint8_t, 32> &b) noexcept;

} // namespace update_detail
} // namespace nxdrop
