// SPDX-License-Identifier: BSD-3-Clause

#include <update/ReleaseKeys.hpp>
#include <update/ReleaseSignature.hpp>
#include <update/SelfUpdater.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

constexpr std::size_t kMaxKeyIdBytes = 64U;
constexpr std::size_t kMaxTargetBytes = 64U;
constexpr std::size_t kMaxArchiveNameBytes = 128U;
constexpr std::string_view kAlgMlDsa87 = "ml-dsa-87";

struct EvpPkeyDeleter {
  void operator()(EVP_PKEY *pkey) const noexcept {
    if (pkey != nullptr) {
      EVP_PKEY_free(pkey);
    }
  }
};

struct EvpMdCtxDeleter {
  void operator()(EVP_MD_CTX *ctx) const noexcept {
    if (ctx != nullptr) {
      EVP_MD_CTX_free(ctx);
    }
  }
};

[[nodiscard]] Error make_err(ErrorCode code, std::string_view message) noexcept {
  return Error{.code = code, .sys_errno = 0, .message = message};
}

[[nodiscard]] bool is_ascii_digit(char c) noexcept { return c >= '0' && c <= '9'; }

[[nodiscard]] bool is_safe_ident_char(char c) noexcept {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || is_ascii_digit(c) || c == '.' || c == '_' || c == '-';
}

[[nodiscard]] bool is_safe_key_id(std::string_view s) noexcept {
  if (s.empty() || s.size() > kMaxKeyIdBytes) {
    return false;
  }
  return std::ranges::all_of(s, is_safe_ident_char);
}

[[nodiscard]] bool is_safe_name_token(std::string_view s, std::size_t max_len) noexcept {
  if (s.empty() || s.size() > max_len) {
    return false;
  }
  if (s.front() == '.' || s.front() == '-' || s.contains("..")) {
    return false;
  }
  return std::ranges::all_of(s, is_safe_ident_char);
}

[[nodiscard]] bool is_strict_ascii_lf_only(std::string_view text) noexcept {
  return std::ranges::all_of(text, [](char ch) noexcept {
    const auto c = static_cast<unsigned char>(ch);
    return c == '\n' || (c >= 0x20U && c <= 0x7EU);
  });
}

[[nodiscard]] bool split_strict_lines(std::string_view text, std::vector<std::string_view> &out) {
  out.clear();
  if (text.empty()) {
    return false;
  }
  if (text.back() == '\n') {
    text.remove_suffix(1U);
    if (text.empty()) {
      return false;
    }
  }
  std::size_t pos = 0;
  for (;;) {
    const std::size_t nl = text.find('\n', pos);
    const std::string_view line = (nl == std::string_view::npos) ? text.substr(pos) : text.substr(pos, nl - pos);
    if (line.empty()) {
      return false;
    }
    out.push_back(line);
    if (nl == std::string_view::npos) {
      break;
    }
    pos = nl + 1U;
  }
  return true;
}

[[nodiscard]] bool split_single_spaces(std::string_view line, std::size_t expected_count,
                                       std::vector<std::string_view> &out) {
  out.clear();
  std::size_t pos = 0;
  for (;;) {
    const std::size_t sp = line.find(' ', pos);
    const std::string_view tok = (sp == std::string_view::npos) ? line.substr(pos) : line.substr(pos, sp - pos);
    if (tok.empty()) {
      return false;
    }
    out.push_back(tok);
    if (sp == std::string_view::npos) {
      break;
    }
    pos = sp + 1U;
  }
  return out.size() == expected_count;
}

[[nodiscard]] int lower_hex_value(char c) noexcept {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return 10 + (c - 'a');
  }
  return -1;
}

[[nodiscard]] bool parse_sha256_lower_hex(std::string_view hex, std::array<std::uint8_t, 32> &out) noexcept {
  if (hex.size() != 64U) {
    return false;
  }
  for (std::size_t i = 0; i < 32U; ++i) {
    const int hi = lower_hex_value(hex[i * 2U]);
    const int lo = lower_hex_value(hex[(i * 2U) + 1U]);
    if (hi < 0 || lo < 0) {
      return false;
    }
    const auto uhi = static_cast<unsigned int>(hi);
    const auto ulo = static_cast<unsigned int>(lo);
    out[i] = static_cast<std::uint8_t>((uhi << 4U) | ulo);
  }
  return true;
}

[[nodiscard]] bool parse_positive_u64(std::string_view text, std::uint64_t max_value, std::uint64_t &out) noexcept {
  if (text.empty() || text.front() == '0') {
    return false;
  }
  if (!std::ranges::all_of(text, is_ascii_digit)) {
    return false;
  }
  std::uint64_t value = 0;
  const auto [ptr, ec] = std::from_chars(text.data(), text.data() + text.size(), value);
  if (ec != std::errc{} || ptr != text.data() + text.size()) {
    return false;
  }
  if (value == 0 || value > max_value) {
    return false;
  }
  out = value;
  return true;
}

[[nodiscard]] bool parse_digits_in_range(std::string_view s, std::uint32_t min_val, std::uint32_t max_val) noexcept {
  if (!std::ranges::all_of(s, is_ascii_digit)) {
    return false;
  }
  std::uint32_t v = 0;
  const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
  return ec == std::errc{} && ptr == s.data() + s.size() && v >= min_val && v <= max_val;
}

[[nodiscard]] bool is_valid_iso8601_utc(std::string_view s) noexcept {
  // Exact canonical UTC timestamp: YYYY-MM-DDTHH:MM:SSZ
  if (s.size() != 20U) {
    return false;
  }
  if (s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':' || s[19] != 'Z') {
    return false;
  }
  return parse_digits_in_range(s.substr(0, 4), 1970U, 9999U) && parse_digits_in_range(s.substr(5, 2), 1U, 12U) &&
         parse_digits_in_range(s.substr(8, 2), 1U, 31U) && parse_digits_in_range(s.substr(11, 2), 0U, 23U) &&
         parse_digits_in_range(s.substr(14, 2), 0U, 59U) && parse_digits_in_range(s.substr(17, 2), 0U, 59U);
}

[[nodiscard]] int base64_sextet(char c) noexcept {
  if (c >= 'A' && c <= 'Z') {
    return c - 'A';
  }
  if (c >= 'a' && c <= 'z') {
    return 26 + (c - 'a');
  }
  if (c >= '0' && c <= '9') {
    return 52 + (c - '0');
  }
  if (c == '+') {
    return 62;
  }
  if (c == '/') {
    return 63;
  }
  return -1;
}

[[nodiscard]] Result<std::vector<std::uint8_t>> decode_base64_strict(std::string_view input) {
  if (input.empty() || (input.size() % 4U) != 0U) {
    return std::unexpected(make_err(ErrorCode::InvalidArgument, "invalid base64 length"));
  }
  const std::size_t quads = input.size() / 4U;
  std::size_t pad = 0;
  if (input.back() == '=') {
    pad = 1U;
    if (input[input.size() - 2U] == '=') {
      pad = 2U;
    }
  }
  std::vector<std::uint8_t> out;
  out.reserve((quads * 3U) - pad);

  for (std::size_t q = 0; q < quads; ++q) {
    const std::size_t base = q * 4U;
    const bool is_last = (q + 1U == quads);
    const char c0 = input[base];
    const char c1 = input[base + 1U];
    const char c2 = input[base + 2U];
    const char c3 = input[base + 3U];

    const int s0 = base64_sextet(c0);
    const int s1 = base64_sextet(c1);
    if (s0 < 0 || s1 < 0) {
      return std::unexpected(make_err(ErrorCode::InvalidArgument, "invalid base64 character"));
    }
    const auto u0 = static_cast<unsigned int>(s0);
    const auto u1 = static_cast<unsigned int>(s1);

    if (is_last && pad == 2U) {
      if ((u1 & 0x0FU) != 0U) {
        return std::unexpected(make_err(ErrorCode::InvalidArgument, "non-canonical base64 padding bits"));
      }
      out.push_back(static_cast<std::uint8_t>((u0 << 2U) | (u1 >> 4U)));
      continue;
    }

    const int s2 = base64_sextet(c2);
    if (s2 < 0) {
      return std::unexpected(make_err(ErrorCode::InvalidArgument, "invalid base64 character"));
    }
    const auto u2 = static_cast<unsigned int>(s2);

    if (is_last && pad == 1U) {
      if ((u2 & 0x03U) != 0U) {
        return std::unexpected(make_err(ErrorCode::InvalidArgument, "non-canonical base64 padding bits"));
      }
      out.push_back(static_cast<std::uint8_t>((u0 << 2U) | (u1 >> 4U)));
      out.push_back(static_cast<std::uint8_t>(((u1 & 0x0FU) << 4U) | (u2 >> 2U)));
      continue;
    }

    const int s3 = base64_sextet(c3);
    if (s3 < 0) {
      return std::unexpected(make_err(ErrorCode::InvalidArgument, "invalid base64 character"));
    }
    const auto u3 = static_cast<unsigned int>(s3);
    out.push_back(static_cast<std::uint8_t>((u0 << 2U) | (u1 >> 4U)));
    out.push_back(static_cast<std::uint8_t>(((u1 & 0x0FU) << 4U) | (u2 >> 2U)));
    out.push_back(static_cast<std::uint8_t>(((u2 & 0x03U) << 6U) | u3));
  }

  return out;
}

[[nodiscard]] Result<ReleaseArtifactEntry> parse_artifact_line(std::string_view line) {
  std::vector<std::string_view> tokens;
  if (!split_single_spaces(line, 7U, tokens) || tokens[0] != "artifact") {
    return std::unexpected(make_err(ErrorCode::InvalidArgument, "malformed manifest artifact line"));
  }
  ReleaseArtifactEntry entry{};
  if (!is_safe_name_token(tokens[1], kMaxTargetBytes)) {
    return std::unexpected(make_err(ErrorCode::InvalidArgument, "invalid manifest artifact target"));
  }
  entry.target = std::string(tokens[1]);

  if (!tokens[2].starts_with("archive=")) {
    return std::unexpected(make_err(ErrorCode::InvalidArgument, "missing archive= field in artifact line"));
  }
  const std::string_view archive_name = tokens[2].substr(8U);
  if (!is_safe_name_token(archive_name, kMaxArchiveNameBytes)) {
    return std::unexpected(make_err(ErrorCode::InvalidArgument, "invalid archive filename in manifest"));
  }
  entry.archive_name = std::string(archive_name);

  if (!tokens[3].starts_with("archive_sha256=") ||
      !parse_sha256_lower_hex(tokens[3].substr(15U), entry.archive_sha256)) {
    return std::unexpected(make_err(ErrorCode::InvalidArgument, "invalid archive_sha256 in manifest"));
  }

  if (!tokens[4].starts_with("archive_size=") ||
      !parse_positive_u64(tokens[4].substr(13U), kMaxArchiveCompressedBytes, entry.archive_size)) {
    return std::unexpected(make_err(ErrorCode::InvalidArgument, "invalid archive_size in manifest"));
  }

  if (!tokens[5].starts_with("binary_sha256=") || !parse_sha256_lower_hex(tokens[5].substr(14U), entry.binary_sha256)) {
    return std::unexpected(make_err(ErrorCode::InvalidArgument, "invalid binary_sha256 in manifest"));
  }

  if (!tokens[6].starts_with("binary_size=") ||
      !parse_positive_u64(tokens[6].substr(12U), kMaxArchiveDecompressedBytes, entry.binary_size)) {
    return std::unexpected(make_err(ErrorCode::InvalidArgument, "invalid binary_size in manifest"));
  }

  return entry;
}

struct ManifestHeaderState {
  bool seen_tag{false};
  bool seen_version{false};
  bool seen_channel{false};
  bool seen_published_at{false};
  std::string version_raw;
};

[[nodiscard]] Status parse_manifest_header_line(std::string_view line, ManifestHeaderState &hdr,
                                                ReleaseManifest &manifest) {
  if (line.starts_with("tag=")) {
    if (hdr.seen_tag) {
      return std::unexpected(make_err(ErrorCode::InvalidArgument, "duplicate tag in manifest"));
    }
    hdr.seen_tag = true;
    manifest.tag = std::string(line.substr(4U));
    return {};
  }
  if (line.starts_with("version=")) {
    if (hdr.seen_version) {
      return std::unexpected(make_err(ErrorCode::InvalidArgument, "duplicate version in manifest"));
    }
    hdr.seen_version = true;
    hdr.version_raw = std::string(line.substr(8U));
    return {};
  }
  if (line.starts_with("channel=")) {
    if (hdr.seen_channel) {
      return std::unexpected(make_err(ErrorCode::InvalidArgument, "duplicate channel in manifest"));
    }
    hdr.seen_channel = true;
    const std::string_view ch = line.substr(8U);
    if (ch == "stable") {
      manifest.channel = UpdateChannel::Stable;
      return {};
    }
    if (ch == "prerelease") {
      manifest.channel = UpdateChannel::Prerelease;
      return {};
    }
    return std::unexpected(make_err(ErrorCode::InvalidArgument, "invalid channel in manifest"));
  }
  if (line.starts_with("published_at=")) {
    if (hdr.seen_published_at) {
      return std::unexpected(make_err(ErrorCode::InvalidArgument, "duplicate published_at in manifest"));
    }
    hdr.seen_published_at = true;
    const std::string_view ts = line.substr(13U);
    if (!is_valid_iso8601_utc(ts)) {
      return std::unexpected(make_err(ErrorCode::InvalidArgument, "invalid published_at in manifest"));
    }
    manifest.published_at = std::string(ts);
    return {};
  }
  return std::unexpected(make_err(ErrorCode::InvalidArgument, "unknown line in release manifest"));
}

} // namespace NXDROP_TU
} // namespace

namespace update_detail {

Result<ReleaseManifest> parse_release_manifest(std::string_view text) {
  if (text.empty()) {
    return std::unexpected(NXDROP_TU::make_err(ErrorCode::InvalidArgument, "release manifest is empty"));
  }
  if (text.size() > kMaxReleaseManifestBytes) {
    return std::unexpected(NXDROP_TU::make_err(ErrorCode::ResourceExhausted, "release manifest exceeds size limit"));
  }
  if (!NXDROP_TU::is_strict_ascii_lf_only(text)) {
    return std::unexpected(
        NXDROP_TU::make_err(ErrorCode::InvalidArgument, "release manifest must be strict ASCII with LF endings"));
  }

  std::vector<std::string_view> lines;
  if (!NXDROP_TU::split_strict_lines(text, lines)) {
    return std::unexpected(NXDROP_TU::make_err(ErrorCode::InvalidArgument, "release manifest contains empty lines"));
  }
  if (lines[0] != kReleaseManifestHeader) {
    return std::unexpected(NXDROP_TU::make_err(ErrorCode::InvalidArgument, "invalid release manifest header"));
  }

  ReleaseManifest manifest{};
  NXDROP_TU::ManifestHeaderState hdr{};
  bool seen_artifact = false;

  for (std::size_t i = 1U; i < lines.size(); ++i) {
    const std::string_view line = lines[i];
    if (line.starts_with("artifact ")) {
      seen_artifact = true;
      auto entry = NXDROP_TU::parse_artifact_line(line);
      if (!entry.has_value()) {
        return std::unexpected(entry.error());
      }
      if (std::ranges::any_of(manifest.artifacts,
                              [&](const ReleaseArtifactEntry &existing) { return existing.target == entry->target; })) {
        return std::unexpected(NXDROP_TU::make_err(ErrorCode::InvalidArgument, "duplicate target in manifest"));
      }
      manifest.artifacts.push_back(std::move(*entry));
      continue;
    }

    if (seen_artifact) {
      return std::unexpected(
          NXDROP_TU::make_err(ErrorCode::InvalidArgument, "manifest header line appeared after artifact entry"));
    }
    if (const auto st = NXDROP_TU::parse_manifest_header_line(line, hdr, manifest); !st) {
      return std::unexpected(st.error());
    }
  }

  if (!hdr.seen_tag || !hdr.seen_version || !hdr.seen_channel || !hdr.seen_published_at) {
    return std::unexpected(NXDROP_TU::make_err(ErrorCode::InvalidArgument, "missing required header in manifest"));
  }
  if (manifest.artifacts.empty()) {
    return std::unexpected(NXDROP_TU::make_err(ErrorCode::InvalidArgument, "manifest contains no artifacts"));
  }

  const auto parsed_ver = parse_semver(hdr.version_raw);
  if (!parsed_ver.has_value()) {
    return std::unexpected(NXDROP_TU::make_err(ErrorCode::InvalidArgument, "invalid version in manifest"));
  }
  const std::string canonical_ver = format_semver(*parsed_ver);
  if (hdr.version_raw != canonical_ver) {
    return std::unexpected(NXDROP_TU::make_err(ErrorCode::InvalidArgument, "version in manifest is not canonical"));
  }
  if (manifest.tag.size() < 2U || manifest.tag.front() != 'v' ||
      std::string_view(manifest.tag).substr(1U) != canonical_ver) {
    return std::unexpected(
        NXDROP_TU::make_err(ErrorCode::InvalidArgument, "manifest tag does not match canonical version"));
  }
  if (!parsed_ver->prerelease.empty() && manifest.channel != UpdateChannel::Prerelease) {
    return std::unexpected(
        NXDROP_TU::make_err(ErrorCode::InvalidArgument, "prerelease version must use prerelease channel"));
  }
  manifest.version = *parsed_ver;
  return manifest;
}

Result<std::vector<KeyedReleaseSignature>> parse_release_signature_file(std::string_view text) {
  if (text.empty()) {
    return std::unexpected(NXDROP_TU::make_err(ErrorCode::InvalidArgument, "release signature file is empty"));
  }
  if (text.size() > kMaxReleaseSigFileBytes) {
    return std::unexpected(
        NXDROP_TU::make_err(ErrorCode::ResourceExhausted, "release signature file exceeds size limit"));
  }
  if (!NXDROP_TU::is_strict_ascii_lf_only(text)) {
    return std::unexpected(
        NXDROP_TU::make_err(ErrorCode::InvalidArgument, "release signature file must be strict ASCII with LF endings"));
  }

  std::vector<std::string_view> lines;
  if (!NXDROP_TU::split_strict_lines(text, lines)) {
    return std::unexpected(
        NXDROP_TU::make_err(ErrorCode::InvalidArgument, "release signature file contains empty lines"));
  }
  if (lines[0] != kReleaseSigHeader) {
    return std::unexpected(NXDROP_TU::make_err(ErrorCode::InvalidArgument, "invalid release signature header"));
  }

  const std::size_t sig_count = lines.size() - 1U;
  if (sig_count == 0U || sig_count > kMaxReleaseSignatures) {
    return std::unexpected(
        NXDROP_TU::make_err(ErrorCode::InvalidArgument, "release signature count must be between 1 and 4"));
  }

  std::vector<KeyedReleaseSignature> signatures;
  signatures.reserve(sig_count);

  for (std::size_t i = 1U; i < lines.size(); ++i) {
    std::vector<std::string_view> tokens;
    if (!NXDROP_TU::split_single_spaces(lines[i], 3U, tokens)) {
      return std::unexpected(NXDROP_TU::make_err(ErrorCode::InvalidArgument, "malformed release signature line"));
    }
    if (tokens[0] != NXDROP_TU::kAlgMlDsa87) {
      return std::unexpected(NXDROP_TU::make_err(ErrorCode::NotSupported, "unsupported release signature algorithm"));
    }
    if (!NXDROP_TU::is_safe_key_id(tokens[1])) {
      return std::unexpected(NXDROP_TU::make_err(ErrorCode::InvalidArgument, "invalid key_id in signature file"));
    }
    if (std::ranges::any_of(signatures,
                            [&](const KeyedReleaseSignature &existing) { return existing.key_id == tokens[1]; })) {
      return std::unexpected(NXDROP_TU::make_err(ErrorCode::InvalidArgument, "duplicate key_id in signature file"));
    }
    auto decoded = NXDROP_TU::decode_base64_strict(tokens[2]);
    if (!decoded.has_value()) {
      return std::unexpected(decoded.error());
    }
    if (decoded->size() != kMlDsa87SignatureBytes) {
      return std::unexpected(NXDROP_TU::make_err(ErrorCode::InvalidArgument, "invalid ML-DSA-87 signature length"));
    }
    signatures.push_back(KeyedReleaseSignature{
        .algorithm = ReleaseSignatureAlgorithm::MlDsa87,
        .key_id = std::string(tokens[1]),
        .signature = std::move(*decoded),
    });
  }

  return signatures;
}

Result<bool> verify_detached_release_signature(const TrustedReleaseKey &key, std::span<const std::uint8_t> message,
                                               std::span<const std::uint8_t> signature) {
  if (key.algorithm != ReleaseSignatureAlgorithm::MlDsa87) {
    return std::unexpected(NXDROP_TU::make_err(ErrorCode::NotSupported, "unsupported release signature algorithm"));
  }
  if (key.public_key.size() != kMlDsa87PublicKeyBytes) {
    return std::unexpected(NXDROP_TU::make_err(ErrorCode::InvalidArgument, "invalid ML-DSA-87 public key length"));
  }
  if (signature.size() != kMlDsa87SignatureBytes) {
    return std::unexpected(NXDROP_TU::make_err(ErrorCode::InvalidArgument, "invalid ML-DSA-87 signature length"));
  }

  const std::unique_ptr<EVP_PKEY, NXDROP_TU::EvpPkeyDeleter> pkey(
      EVP_PKEY_new_raw_public_key_ex(nullptr, "ML-DSA-87", nullptr, key.public_key.data(), key.public_key.size()));
  if (!pkey) {
    ERR_clear_error();
    return std::unexpected(NXDROP_TU::make_err(ErrorCode::Internal, "failed to load ML-DSA-87 raw public key"));
  }

  const std::unique_ptr<EVP_MD_CTX, NXDROP_TU::EvpMdCtxDeleter> ctx(EVP_MD_CTX_new());
  if (!ctx) {
    ERR_clear_error();
    return std::unexpected(NXDROP_TU::make_err(ErrorCode::Internal, "failed to allocate EVP_MD_CTX"));
  }

  if (EVP_DigestVerifyInit_ex(ctx.get(), nullptr, nullptr, nullptr, nullptr, pkey.get(), nullptr) != 1) {
    ERR_clear_error();
    return std::unexpected(NXDROP_TU::make_err(ErrorCode::Internal, "EVP_DigestVerifyInit_ex failed for ML-DSA-87"));
  }

  static constexpr unsigned char kEmptyByte = 0;
  const unsigned char *msg_ptr = message.empty() ? &kEmptyByte : message.data();
  const int rc = EVP_DigestVerify(ctx.get(), signature.data(), signature.size(), msg_ptr, message.size());
  if (rc == 1) {
    return true;
  }
  ERR_clear_error();
  if (rc == 0) {
    return false;
  }
  return std::unexpected(NXDROP_TU::make_err(ErrorCode::Internal, "EVP_DigestVerify failed for ML-DSA-87"));
}

Result<ReleaseManifest> verify_release_manifest(std::string_view manifest_text, std::string_view sig_text,
                                                std::span<const TrustedReleaseKey> trusted_keys) {
  if (trusted_keys.empty()) {
    return std::unexpected(
        NXDROP_TU::make_err(ErrorCode::InvalidArgument, "no trusted release signing keys configured"));
  }
  if (manifest_text.empty() || manifest_text.size() > kMaxReleaseManifestBytes) {
    return std::unexpected(NXDROP_TU::make_err(ErrorCode::InvalidArgument, "release manifest size out of bounds"));
  }

  auto signatures = parse_release_signature_file(sig_text);
  if (!signatures.has_value()) {
    return std::unexpected(signatures.error());
  }

  const std::span<const std::uint8_t> message(reinterpret_cast<const std::uint8_t *>(manifest_text.data()),
                                              manifest_text.size());

  bool matched_key = false;
  bool verified = false;
  for (const auto &sig : *signatures) {
    for (const auto &key : trusted_keys) {
      if (key.algorithm != sig.algorithm || key.key_id != sig.key_id) {
        continue;
      }
      matched_key = true;
      const auto ok = verify_detached_release_signature(key, message, sig.signature);
      if (!ok.has_value()) {
        return std::unexpected(ok.error());
      }
      if (*ok) {
        verified = true;
        break;
      }
    }
    if (verified) {
      break;
    }
  }

  if (!matched_key) {
    return std::unexpected(
        NXDROP_TU::make_err(ErrorCode::InvalidArgument, "no release signature matched a trusted key"));
  }
  if (!verified) {
    return std::unexpected(
        NXDROP_TU::make_err(ErrorCode::InvalidArgument, "release manifest signature verification failed"));
  }

  return parse_release_manifest(manifest_text);
}

const ReleaseArtifactEntry *find_manifest_artifact(const ReleaseManifest &manifest, std::string_view target) noexcept {
  for (const auto &entry : manifest.artifacts) {
    if (entry.target == target) {
      return &entry;
    }
  }
  return nullptr;
}

std::span<const TrustedReleaseKey> default_trusted_release_keys() noexcept { return kDefaultTrustedReleaseKeys; }

std::span<const TrustedReleaseKey>
resolve_trusted_release_keys(const std::optional<std::vector<OwnedTrustedReleaseKey>> &override_keys,
                             std::vector<TrustedReleaseKey> &backing) {
  backing.clear();
  if (!override_keys.has_value()) {
    return default_trusted_release_keys();
  }
  backing.reserve(override_keys->size());
  for (const auto &key : *override_keys) {
    backing.push_back(TrustedReleaseKey{
        .key_id = key.key_id,
        .algorithm = key.algorithm,
        .public_key = key.public_key,
    });
  }
  return backing;
}

Result<std::array<std::uint8_t, 32>> compute_sha256_bytes(std::span<const std::uint8_t> data) {
  const std::unique_ptr<EVP_MD_CTX, NXDROP_TU::EvpMdCtxDeleter> ctx(EVP_MD_CTX_new());
  if (!ctx) {
    ERR_clear_error();
    return std::unexpected(NXDROP_TU::make_err(ErrorCode::Internal, "failed to allocate EVP_MD_CTX for SHA-256"));
  }
  if (EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
    ERR_clear_error();
    return std::unexpected(NXDROP_TU::make_err(ErrorCode::Internal, "EVP_DigestInit_ex failed for SHA-256"));
  }
  if (!data.empty() && EVP_DigestUpdate(ctx.get(), data.data(), data.size()) != 1) {
    ERR_clear_error();
    return std::unexpected(NXDROP_TU::make_err(ErrorCode::Internal, "EVP_DigestUpdate failed for SHA-256"));
  }
  std::array<std::uint8_t, 32> digest{};
  unsigned int digest_len = 0;
  if (EVP_DigestFinal_ex(ctx.get(), digest.data(), &digest_len) != 1 || digest_len != digest.size()) {
    ERR_clear_error();
    return std::unexpected(NXDROP_TU::make_err(ErrorCode::Internal, "EVP_DigestFinal_ex failed for SHA-256"));
  }
  return digest;
}

bool sha256_bytes_equal(const std::array<std::uint8_t, 32> &a, const std::array<std::uint8_t, 32> &b) noexcept {
  return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

} // namespace update_detail
} // namespace nxdrop
