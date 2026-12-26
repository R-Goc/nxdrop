// SPDX-License-Identifier: BSD-3-Clause

#include <catch2/catch_test_macros.hpp>

#include <admin/AdminServer.hpp>
#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <chrono>
#include <common/FileUtil.hpp>
#include <config/Config.hpp>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <format>
#include <fstream>
#include <httplib.h>
#include <mutex>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <update/ReleaseSignature.hpp>
#include <update/SelfUpdater.hpp>
#include <update/Supervisor.hpp>
#include <vector>
#include <zstd.h>

using namespace nxdrop;

namespace {
namespace NXDROP_TU {

struct TempDirGuard {
  std::filesystem::path path;

  explicit TempDirGuard(std::string_view prefix) {
    const auto ts = std::chrono::steady_clock::now().time_since_epoch().count();
    path = std::filesystem::temp_directory_path() / std::format("{}_{}_{}", prefix, ::getpid(), ts);
    std::filesystem::create_directories(path);
  }
  ~TempDirGuard() {
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
  }
  TempDirGuard(const TempDirGuard &) = delete;
  TempDirGuard &operator=(const TempDirGuard &) = delete;
};

void write_tar_header(std::array<char, 512> &hdr, std::string_view name, std::size_t size, char typeflag,
                      std::string_view linkname = {}, std::string_view prefix = {}) {
  hdr.fill('\0');
  const std::size_t nlen = std::min<std::size_t>(name.size(), 100U);
  std::memcpy(hdr.data(), name.data(), nlen);
  std::memcpy(hdr.data() + 100U, "0000755", 7U);
  std::memcpy(hdr.data() + 108U, "0000000", 7U);
  std::memcpy(hdr.data() + 116U, "0000000", 7U);
  const std::string size_oct = std::format("{:011o}", size);
  std::memcpy(hdr.data() + 124U, size_oct.data(), 11U);
  std::memcpy(hdr.data() + 136U, "00000000000", 11U);
  std::memset(hdr.data() + 148U, ' ', 8U);
  hdr[156U] = typeflag;
  if (!linkname.empty()) {
    const std::size_t llen = std::min<std::size_t>(linkname.size(), 100U);
    std::memcpy(hdr.data() + 157U, linkname.data(), llen);
  }
  std::memcpy(hdr.data() + 257U, "ustar", 5U);
  hdr[263U] = '0';
  hdr[264U] = '0';
  if (!prefix.empty()) {
    const std::size_t plen = std::min<std::size_t>(prefix.size(), 155U);
    std::memcpy(hdr.data() + 345U, prefix.data(), plen);
  }
  unsigned int sum = 0;
  for (const char c : hdr) {
    sum += static_cast<unsigned int>(static_cast<unsigned char>(c));
  }
  const std::string csum = std::format("{:06o}", sum);
  std::memcpy(hdr.data() + 148U, csum.data(), 6U);
  hdr[154U] = '\0';
  hdr[155U] = ' ';
}

void append_tar_entry(std::string &tar, std::string_view name, std::string_view content, char typeflag = '0',
                      std::string_view linkname = {}, std::string_view prefix = {}) {
  std::array<char, 512> hdr{};
  write_tar_header(hdr, name, content.size(), typeflag, linkname, prefix);
  tar.append(hdr.data(), hdr.size());
  if (!content.empty()) {
    tar.append(content.data(), content.size());
    const std::size_t rem = content.size() % 512U;
    if (rem != 0) {
      tar.append(512U - rem, '\0');
    }
  }
}

void finish_tar(std::string &tar) { tar.append(1024U, '\0'); }

std::string zstd_compress(std::string_view input) {
  const std::size_t bound = ZSTD_compressBound(input.size());
  std::string out(bound, '\0');
  const std::size_t n = ZSTD_compress(out.data(), out.size(), input.data(), input.size(), 3);
  REQUIRE(ZSTD_isError(n) == 0);
  out.resize(n);
  return out;
}

sockaddr_in make_v4(const char *ip) {
  sockaddr_in sin{};
  sin.sin_family = AF_INET;
  REQUIRE(::inet_pton(AF_INET, ip, &sin.sin_addr) == 1);
  return sin;
}

sockaddr_in6 make_v6(const char *ip) {
  sockaddr_in6 sin6{};
  sin6.sin6_family = AF_INET6;
  REQUIRE(::inet_pton(AF_INET6, ip, &sin6.sin6_addr) == 1);
  return sin6;
}

bool wait_until_terminal(const SelfUpdater &updater, int timeout_ms = 5000) {
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  while (std::chrono::steady_clock::now() < deadline) {
    const UpdateStatusSnapshot snap = updater.status();
    if (snap.state == UpdateState::Restarting || snap.state == UpdateState::Error || snap.state == UpdateState::Idle) {
      return true;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
  }
  return false;
}

std::string encode_base64_for_test(std::span<const std::uint8_t> data) {
  static constexpr char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((data.size() + 2U) / 3U) * 4U);
  for (std::size_t i = 0; i < data.size(); i += 3U) {
    const std::uint32_t b0 = data[i];
    const bool has_b1 = (i + 1U) < data.size();
    const bool has_b2 = (i + 2U) < data.size();
    const std::uint32_t b1 = has_b1 ? data[i + 1U] : 0U;
    const std::uint32_t b2 = has_b2 ? data[i + 2U] : 0U;
    const std::uint32_t triple = (b0 << 16) | (b1 << 8) | b2;
    out.push_back(kAlphabet[(triple >> 18) & 0x3FU]);
    out.push_back(kAlphabet[(triple >> 12) & 0x3FU]);
    out.push_back(has_b1 ? kAlphabet[(triple >> 6) & 0x3FU] : '=');
    out.push_back(has_b2 ? kAlphabet[triple & 0x3FU] : '=');
  }
  return out;
}

struct EphemeralMlDsa87Key {
  EVP_PKEY *pkey{nullptr};
  std::array<std::uint8_t, kMlDsa87PublicKeyBytes> raw_pub{};

  EphemeralMlDsa87Key() {
    pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-87");
    REQUIRE(pkey != nullptr);
    std::size_t pub_len = raw_pub.size();
    REQUIRE(EVP_PKEY_get_raw_public_key(pkey, raw_pub.data(), &pub_len) == 1);
    REQUIRE(pub_len == kMlDsa87PublicKeyBytes);
  }
  ~EphemeralMlDsa87Key() {
    if (pkey != nullptr) {
      EVP_PKEY_free(pkey);
    }
  }
  EphemeralMlDsa87Key(const EphemeralMlDsa87Key &) = delete;
  EphemeralMlDsa87Key &operator=(const EphemeralMlDsa87Key &) = delete;

  std::vector<std::uint8_t> sign(std::string_view message) const {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    REQUIRE(ctx != nullptr);
    REQUIRE(EVP_DigestSignInit_ex(ctx, nullptr, nullptr, nullptr, nullptr, pkey, nullptr) == 1);
    std::size_t sig_len = kMlDsa87SignatureBytes;
    std::vector<std::uint8_t> sig(sig_len);
    const auto *msg_ptr = reinterpret_cast<const unsigned char *>(message.data());
    REQUIRE(EVP_DigestSign(ctx, sig.data(), &sig_len, msg_ptr, message.size()) == 1);
    REQUIRE(sig_len == kMlDsa87SignatureBytes);
    sig.resize(sig_len);
    EVP_MD_CTX_free(ctx);
    return sig;
  }

  OwnedTrustedReleaseKey to_owned(std::string_view key_id) const {
    return OwnedTrustedReleaseKey{
        .key_id = std::string(key_id),
        .algorithm = ReleaseSignatureAlgorithm::MlDsa87,
        .public_key = std::vector<std::uint8_t>(raw_pub.begin(), raw_pub.end()),
    };
  }
};

std::string make_manifest_for_artifact(std::string_view version, std::string_view target, std::string_view archive_name,
                                       std::string_view archive_bytes, std::string_view binary_bytes,
                                       std::string_view channel = "stable") {
  const auto archive_sha = update_detail::compute_sha256_hex(archive_bytes);
  const auto binary_sha = update_detail::compute_sha256_hex(binary_bytes);
  REQUIRE(archive_sha.has_value());
  REQUIRE(binary_sha.has_value());
  return std::format("nxdrop-release-manifest-v1\n"
                     "tag=v{}\n"
                     "version={}\n"
                     "channel={}\n"
                     "published_at=2026-12-25T20:00:00Z\n"
                     "artifact {} archive={} archive_sha256={} archive_size={} binary_sha256={} binary_size={}\n",
                     version, version, channel, target, archive_name, *archive_sha, archive_bytes.size(), *binary_sha,
                     binary_bytes.size());
}

std::string make_sig_file(std::string_view manifest, const EphemeralMlDsa87Key &key, std::string_view key_id) {
  const auto sig = key.sign(manifest);
  return std::format("nxdrop-sig-v1\nml-dsa-87 {} {}\n", key_id, encode_base64_for_test(sig));
}

std::string make_dual_sig_file(std::string_view manifest, const EphemeralMlDsa87Key &key1, std::string_view key_id1,
                               const EphemeralMlDsa87Key &key2, std::string_view key_id2) {
  const auto sig1 = key1.sign(manifest);
  const auto sig2 = key2.sign(manifest);
  return std::format("nxdrop-sig-v1\nml-dsa-87 {} {}\nml-dsa-87 {} {}\n", key_id1, encode_base64_for_test(sig1),
                     key_id2, encode_base64_for_test(sig2));
}

void write_signed_binary(const std::filesystem::path &bin_path, std::string_view content, std::string_view version,
                         const EphemeralMlDsa87Key &key, std::string_view key_id = "test-key-1",
                         std::string_view target = "linux-x86_64", std::uint32_t mode = 0755U) {
  const std::string archive_name = std::format("nxdrop-v{}-{}.tar.zst", version, target);
  const std::string manifest = make_manifest_for_artifact(version, target, archive_name, content, content);
  const std::string sig = make_sig_file(manifest, key, key_id);
  REQUIRE(write_file_atomic(bin_path.string(), content, mode).has_value());
  const std::uint32_t meta_mode = (mode == 0600U) ? 0600U : 0644U;
  REQUIRE(write_file_atomic(bin_path.string() + ".manifest", manifest, meta_mode).has_value());
  REQUIRE(write_file_atomic(bin_path.string() + ".sig", sig, meta_mode).has_value());
}

std::string make_valid_manifest() {
  return "nxdrop-release-manifest-v1\n"
         "tag=v0.2.0\n"
         "version=0.2.0\n"
         "channel=stable\n"
         "published_at=2026-12-25T20:00:00Z\n"
         "artifact linux-x86_64 archive=nxdrop-v0.2.0-linux-x86_64.tar.zst "
         "archive_sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef archive_size=123456 "
         "binary_sha256=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 binary_size=234567\n"
         "artifact linux-arm64 archive=nxdrop-v0.2.0-linux-arm64.tar.zst "
         "archive_sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa archive_size=111111 "
         "binary_sha256=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb binary_size=222222\n";
}

} // namespace NXDROP_TU
} // namespace

TEST_CASE("SemVer 2.0.0 parsing and comparison", "[update][semver]") {
  const auto v012 = parse_semver("v0.1.2");
  REQUIRE(v012.has_value());
  if (v012.has_value()) {
    CHECK(v012->major == 0);
    CHECK(v012->minor == 1);
    CHECK(v012->patch == 2);
    CHECK(v012->prerelease.empty());
    CHECK(format_semver(*v012) == "0.1.2");
  }

  const auto v_build = parse_semver("V1.2.3+build.45");
  REQUIRE(v_build.has_value());
  if (v_build.has_value()) {
    CHECK(format_semver(*v_build) == "1.2.3");
  }

  // Reject malformed / leading zeros
  CHECK_FALSE(parse_semver("").has_value());
  CHECK_FALSE(parse_semver("v").has_value());
  CHECK_FALSE(parse_semver("1.2").has_value());
  CHECK_FALSE(parse_semver("1.2.3.4").has_value());
  CHECK_FALSE(parse_semver("01.2.3").has_value());
  CHECK_FALSE(parse_semver("1.02.3").has_value());
  CHECK_FALSE(parse_semver("1.2.03").has_value());
  CHECK_FALSE(parse_semver("1.2.3-01").has_value());
  CHECK_FALSE(parse_semver("1.2.3-").has_value());
  CHECK_FALSE(parse_semver("1.2.3+").has_value());
  CHECK_FALSE(parse_semver("1.2.3-alpha..1").has_value());
  CHECK_FALSE(parse_semver("1.2.3-bad_char").has_value());

  // SemVer 2.0.0 precedence chain:
  // 1.0.0-alpha < 1.0.0-alpha.1 < 1.0.0-alpha.beta < 1.0.0-beta < 1.0.0-beta.2 < 1.0.0-beta.11 < 1.0.0-rc.1 < 1.0.0
  const std::vector<std::string_view> ordered = {
      "1.0.0-alpha",  "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta",
      "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1",       "1.0.0",
  };
  for (std::size_t i = 0; i < ordered.size(); ++i) {
    const auto a = parse_semver(ordered[i]);
    REQUIRE(a.has_value());
    if (!a.has_value()) {
      continue;
    }
    CHECK((*a <=> *a) == std::strong_ordering::equal);
    for (std::size_t j = i + 1; j < ordered.size(); ++j) {
      const auto b = parse_semver(ordered[j]);
      REQUIRE(b.has_value());
      if (!b.has_value()) {
        continue;
      }
      CHECK(compare_semver(*a, *b) == std::strong_ordering::less);
      CHECK(compare_semver(*b, *a) == std::strong_ordering::greater);
    }
  }
}

TEST_CASE("Updates config TOML and JSON round-trip", "[update][config]") {
  const std::string toml = R"(
[server]
listen_udp = "127.0.0.1:5353"

[upstreams]
servers = ["udp://1.1.1.1:53"]

[updates]
allow_self_update = false
auto_check = true
check_interval_secs = 43200
channel = "prerelease"
)";
  const auto cfg = load_config_from_string(toml);
  REQUIRE(cfg.has_value());
  CHECK_FALSE(cfg->updates.allow_self_update);
  CHECK(cfg->updates.auto_check);
  CHECK(cfg->updates.check_interval_secs == 43200U);
  CHECK(cfg->updates.channel == UpdateChannel::Prerelease);

  const std::string serialized = serialize_config_to_toml(*cfg);
  CHECK(serialized.contains("[updates]"));
  CHECK(serialized.contains("allow_self_update = false"));
  CHECK(serialized.contains("auto_check = true"));
  CHECK(serialized.contains("check_interval_secs = 43200"));
  CHECK(serialized.contains(R"(channel = "prerelease")"));

  const std::string json = format_config_json(*cfg, "/tmp/test.toml", true);
  CHECK(json.contains(
      R"("updates":{"allow_self_update":false,"auto_check":true,"check_interval_secs":43200,"channel":"prerelease"})"));

  // Invalid channel and out-of-range interval rejected
  const auto bad_ch = load_config_from_string(R"(
[server]
listen_udp = "127.0.0.1:5353"
[updates]
channel = "nightly"
)");
  CHECK_FALSE(bad_ch.has_value());

  const auto bad_int = load_config_from_string(R"(
[server]
listen_udp = "127.0.0.1:5353"
[updates]
check_interval_secs = 2592001
)");
  CHECK_FALSE(bad_int.has_value());
}

TEST_CASE("GitHub release JSON parsing and channel selection", "[update][json]") {
  const std::string json = R"([
    {
      "tag_name": "v0.3.0",
      "draft": true,
      "prerelease": false,
      "html_url": "https://github.com/R-Goc/nxdrop/releases/tag/v0.3.0",
      "published_at": "2026-01-01T00:00:00Z",
      "assets": []
    },
    {
      "tag_name": "v0.2.0-rc.1",
      "draft": false,
      "prerelease": true,
      "html_url": "https://github.com/R-Goc/nxdrop/releases/tag/v0.2.0-rc.1",
      "published_at": "2026-01-02T00:00:00Z",
      "assets": [
        {"name": "nxdrop-v0.2.0-rc.1-linux-x86_64.tar.zst", "browser_download_url": "https://github.com/a.tar.zst"},
        {"name": "SHA256SUMS.txt", "browser_download_url": "https://github.com/SHA256SUMS.txt"}
      ]
    },
    {
      "tag_name": "v0.1.9",
      "draft": false,
      "prerelease": false,
      "html_url": "https://github.com/R-Goc/nxdrop/releases/tag/v0.1.9",
      "published_at": "2026-01-03T00:00:00Z",
      "assets": [
        {"name": "nxdrop-v0.1.9-linux-x86_64.tar.zst", "browser_download_url": "https://github.com/b.tar.zst"},
        {"name": "SHA256SUMS.txt", "browser_download_url": "https://github.com/SHA256SUMS.txt"}
      ]
    }
  ])";
  const auto rels = update_detail::parse_releases_json(json);
  REQUIRE(rels.has_value());
  REQUIRE(rels->size() == 3U);

  const auto stable = update_detail::select_best_release(*rels, UpdateChannel::Stable);
  REQUIRE(stable.has_value());
  if (stable.has_value()) {
    CHECK(stable->tag_name == "v0.1.9");
  }

  const auto pre = update_detail::select_best_release(*rels, UpdateChannel::Prerelease);
  REQUIRE(pre.has_value());
  if (pre.has_value()) {
    CHECK(pre->tag_name == "v0.2.0-rc.1");
  }

  // Malformed JSON / depth exceeded / size limit
  CHECK_FALSE(update_detail::parse_releases_json("{}").has_value());
  CHECK_FALSE(update_detail::parse_releases_json("[{\"tag_name\": \"v1.0.0\"}").has_value());
  CHECK_FALSE(update_detail::parse_releases_json(std::string(20U, '[') + std::string(20U, ']')).has_value());
  CHECK_FALSE(update_detail::parse_releases_json(std::string(kMaxReleasesJsonBytes + 1U, ' ')).has_value());
}

TEST_CASE("SHA256SUMS.txt parsing and digest verification", "[update][sha256]") {
  const std::string digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  const std::string other = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
  const std::string sums =
      other + "  nxdrop-v0.2.0-linux-arm64.tar.zst\n" + digest + " *nxdrop-v0.2.0-linux-x86_64.tar.zst\r\n";

  const auto parsed = update_detail::parse_sha256sums(sums, "nxdrop-v0.2.0-linux-x86_64.tar.zst");
  REQUIRE(parsed.has_value());
  CHECK(*parsed == digest);

  CHECK_FALSE(update_detail::parse_sha256sums(sums, "missing.tar.zst").has_value());
  CHECK_FALSE(update_detail::parse_sha256sums(sums, "linux-x86_64.tar.zst").has_value());

  // Conflicting duplicate rejected
  const std::string conflict = digest + "  target.tar.zst\n" + other + "  target.tar.zst\n";
  CHECK_FALSE(update_detail::parse_sha256sums(conflict, "target.tar.zst").has_value());

  // Identical duplicate accepted
  const std::string same_dup = digest + "  target.tar.zst\n" + digest + "  target.tar.zst\n";
  const auto dup_ok = update_detail::parse_sha256sums(same_dup, "target.tar.zst");
  REQUIRE(dup_ok.has_value());
  CHECK(*dup_ok == digest);

  // SHA-256 of empty string
  const auto empty_hash = update_detail::compute_sha256_hex("");
  REQUIRE(empty_hash.has_value());
  CHECK(*empty_hash == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

TEST_CASE("tar.zst extraction security and validation", "[update][archive]") {
  const std::string pkg = "nxdrop-v0.2.0-linux-x86_64";
  const std::string expected = pkg + "/nxdrop";
  const std::string fake_bin = "#!/bin/sh\necho nxdrop 0.2.0\n";

  // Valid archive with extra files, directory, and PAX header
  {
    std::string tar;
    NXDROP_TU::append_tar_entry(tar, pkg + "/", "", '5');
    NXDROP_TU::append_tar_entry(tar, "PaxHeaders/x", "12 foo=bar\n", 'x');
    NXDROP_TU::append_tar_entry(tar, pkg + "/README.md", "hello\n", '0');
    NXDROP_TU::append_tar_entry(tar, "nxdrop", fake_bin, '0', {}, pkg);
    NXDROP_TU::finish_tar(tar);

    const std::string zst = NXDROP_TU::zstd_compress(tar);
    const auto extracted = update_detail::extract_binary_from_tar_zst(zst, expected);
    REQUIRE(extracted.has_value());
    CHECK(*extracted == fake_bin);
  }

  // Wrong entry name
  {
    std::string tar;
    NXDROP_TU::append_tar_entry(tar, pkg + "/other", fake_bin, '0');
    NXDROP_TU::finish_tar(tar);
    CHECK_FALSE(update_detail::extract_binary_from_tar_zst(NXDROP_TU::zstd_compress(tar), expected).has_value());
  }

  // Symlink at target path rejected
  {
    std::string tar;
    NXDROP_TU::append_tar_entry(tar, expected, "", '2', "README.md");
    NXDROP_TU::finish_tar(tar);
    CHECK_FALSE(update_detail::extract_binary_from_tar_zst(NXDROP_TU::zstd_compress(tar), expected).has_value());
  }

  // Path traversal in entry name rejected
  {
    std::string tar;
    NXDROP_TU::append_tar_entry(tar, "../evil", "x", '0');
    NXDROP_TU::append_tar_entry(tar, expected, fake_bin, '0');
    NXDROP_TU::finish_tar(tar);
    CHECK_FALSE(update_detail::extract_binary_from_tar_zst(NXDROP_TU::zstd_compress(tar), expected).has_value());
  }

  // Path traversal in symlink linkname rejected
  {
    std::string tar;
    NXDROP_TU::append_tar_entry(tar, pkg + "/link", "", '2', "../../etc/passwd");
    NXDROP_TU::append_tar_entry(tar, expected, fake_bin, '0');
    NXDROP_TU::finish_tar(tar);
    CHECK_FALSE(update_detail::extract_binary_from_tar_zst(NXDROP_TU::zstd_compress(tar), expected).has_value());
  }

  // Duplicate target entry rejected
  {
    std::string tar;
    NXDROP_TU::append_tar_entry(tar, expected, fake_bin, '0');
    NXDROP_TU::append_tar_entry(tar, expected, fake_bin, '0');
    NXDROP_TU::finish_tar(tar);
    CHECK_FALSE(update_detail::extract_binary_from_tar_zst(NXDROP_TU::zstd_compress(tar), expected).has_value());
  }

  // Empty binary rejected
  {
    std::string tar;
    NXDROP_TU::append_tar_entry(tar, expected, "", '0');
    NXDROP_TU::finish_tar(tar);
    CHECK_FALSE(update_detail::extract_binary_from_tar_zst(NXDROP_TU::zstd_compress(tar), expected).has_value());
  }

  // Corrupted zstd rejected
  CHECK_FALSE(update_detail::extract_binary_from_tar_zst("not-a-zstd-frame", expected).has_value());

  // Oversized decompression cap rejected
  {
    std::string tar;
    NXDROP_TU::append_tar_entry(tar, expected, std::string(4096U, 'A'), '0');
    NXDROP_TU::finish_tar(tar);
    const std::string zst = NXDROP_TU::zstd_compress(tar);
    CHECK_FALSE(
        update_detail::extract_binary_from_tar_zst(zst, expected, kMaxArchiveCompressedBytes, 1024U).has_value());
  }
}

TEST_CASE("Host allowlist and private/reserved IP blocking", "[update][ssrf]") {
  CHECK(update_detail::is_allowed_update_host("api.github.com"));
  CHECK(update_detail::is_allowed_update_host("API.GITHUB.COM"));
  CHECK(update_detail::is_allowed_update_host("github.com"));
  CHECK(update_detail::is_allowed_update_host("objects.githubusercontent.com"));
  CHECK(update_detail::is_allowed_update_host("release-assets.githubusercontent.com"));
  CHECK_FALSE(update_detail::is_allowed_update_host("evil.com"));
  CHECK_FALSE(update_detail::is_allowed_update_host("api.github.com.evil.com"));
  CHECK_FALSE(update_detail::is_allowed_update_host("127.0.0.1"));

  CHECK(update_detail::validate_update_url("https://api.github.com/repos/R-Goc/nxdrop/releases").has_value());
  CHECK_FALSE(update_detail::validate_update_url("http://api.github.com/repos/R-Goc/nxdrop/releases").has_value());
  CHECK_FALSE(
      update_detail::validate_update_url("https://api.github.com:8443/repos/R-Goc/nxdrop/releases").has_value());
  CHECK_FALSE(
      update_detail::validate_update_url("https://user:pass@api.github.com/repos/R-Goc/nxdrop/releases").has_value());
  CHECK_FALSE(update_detail::validate_update_url("https://evil.example.com/a.tar.zst").has_value());

  const std::vector<const char *> blocked_v4 = {
      "0.0.0.0",   "10.0.0.1",    "100.64.0.1", "127.0.0.1", "169.254.1.1", "172.16.0.1",
      "192.0.0.1", "192.168.1.1", "198.18.0.1", "224.0.0.1", "240.0.0.1",   "255.255.255.255",
  };
  for (const char *ip : blocked_v4) {
    const auto sin = NXDROP_TU::make_v4(ip);
    CHECK(update_detail::is_blocked_ip_for_update(reinterpret_cast<const sockaddr *>(&sin)));
  }
  const auto pub_v4 = NXDROP_TU::make_v4("140.82.121.6");
  CHECK_FALSE(update_detail::is_blocked_ip_for_update(reinterpret_cast<const sockaddr *>(&pub_v4)));

  const std::vector<const char *> blocked_v6 = {
      "::", "::1", "fc00::1", "fd12:3456::1", "fe80::1", "ff02::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1",
  };
  for (const char *ip : blocked_v6) {
    const auto sin6 = NXDROP_TU::make_v6(ip);
    CHECK(update_detail::is_blocked_ip_for_update(reinterpret_cast<const sockaddr *>(&sin6)));
  }
  const auto pub_v6 = NXDROP_TU::make_v6("2606:50c0:8000::153");
  CHECK_FALSE(update_detail::is_blocked_ip_for_update(reinterpret_cast<const sockaddr *>(&pub_v6)));
}

TEST_CASE("Install target resolution and kill switches", "[update][install]") {
  const NXDROP_TU::TempDirGuard tmp("nxdrop_upd_tgt");
  const auto empty_target = update_detail::resolve_install_target(true, "", false, tmp.path.string(), std::nullopt);
  CHECK(empty_target.mode == InstallMode::CheckOnly);

  const auto env_disabled =
      update_detail::resolve_install_target(true, "linux-x86_64", true, tmp.path.string(), std::nullopt);
  CHECK(env_disabled.mode == InstallMode::CheckOnly);
  CHECK(env_disabled.disabled_reason.contains("NXDROP_DISABLE_SELF_UPDATE"));

  const auto cfg_disabled =
      update_detail::resolve_install_target(false, "linux-x86_64", false, tmp.path.string(), std::nullopt);
  CHECK(cfg_disabled.mode == InstallMode::CheckOnly);
  CHECK(cfg_disabled.pending_marker_path == (tmp.path / "pending_update").string());
  CHECK(cfg_disabled.rollback_reason_path == (tmp.path / "last_rollback_reason").string());

  const auto managed =
      update_detail::resolve_install_target(true, "linux-x86_64", false, tmp.path.string(), std::nullopt);
  CHECK(managed.mode == InstallMode::ManagedDir);
  CHECK(managed.target_path == (tmp.path / "nxdrop").string());
  CHECK(managed.prev_path == (tmp.path / "nxdrop.prev").string());

  const auto deleted_exe = update_detail::resolve_install_target(true, "linux-x86_64", false, std::string_view(""),
                                                                 std::string_view("/tmp/nxdrop (deleted)"));
  CHECK(deleted_exe.mode == InstallMode::CheckOnly);

  const std::string fake_exe = (tmp.path / "nxdrop-bin").string();
  const auto inplace = update_detail::resolve_install_target(true, "linux-x86_64", false, std::string_view(""),
                                                             std::string_view(fake_exe));
  CHECK(inplace.mode == InstallMode::InPlaceExe);
  CHECK(inplace.target_path == fake_exe);
  CHECK(inplace.prev_path == fake_exe + ".prev");
}

TEST_CASE("Unsupervised SelfUpdater stays in check_only mode", "[update][supervisor]") {
  const NXDROP_TU::TempDirGuard tmp("nxdrop_upd_unsup");
  SelfUpdateTestHooks hooks{};
  hooks.current_version_override = "0.1.2";
  hooks.target_override = "linux-x86_64";
  hooks.bin_dir_override = tmp.path.string();
  hooks.disable_env_override = false;

  SelfUpdater updater(UpdatesConfig{}, {}, {}, hooks, nullptr);
  const auto snap = updater.status();
  CHECK(snap.install_mode == InstallMode::CheckOnly);
  CHECK_FALSE(snap.apply_supported);
  CHECK(snap.apply_disabled_reason == "start with --supervise to enable self-updates");

  const auto rb = updater.rollback_async();
  CHECK(rb.outcome == UpdateActionResult::Outcome::Rejected);
  CHECK(rb.error == "start with --supervise to enable self-updates");
}

TEST_CASE("Supervisor filename validation and wire protocol", "[update][supervisor]") {
  CHECK(supervisor_detail::is_safe_staged_filename("nxdrop.123.4"));
  CHECK(supervisor_detail::is_safe_staged_filename("nxdrop_v0.2.0-rc.1"));
  CHECK_FALSE(supervisor_detail::is_safe_staged_filename(""));
  CHECK_FALSE(supervisor_detail::is_safe_staged_filename("."));
  CHECK_FALSE(supervisor_detail::is_safe_staged_filename(".."));
  CHECK_FALSE(supervisor_detail::is_safe_staged_filename("../evil"));
  CHECK_FALSE(supervisor_detail::is_safe_staged_filename("sub/nxdrop"));
  CHECK_FALSE(supervisor_detail::is_safe_staged_filename("bad name"));
  CHECK_FALSE(supervisor_detail::is_safe_staged_filename(std::string_view("a\0b", 3)));
  CHECK_FALSE(supervisor_detail::is_safe_staged_filename(std::string(kMaxStagedFilenameBytes + 1U, 'a')));

  // Request round-trips
  const auto req_boot = supervisor_detail::parse_supervisor_request(supervisor_detail::format_supervisor_request(
      SupervisorRequest{.cmd = SupervisorCommand::BootInfo, .arg1 = {}, .arg2 = {}}));
  REQUIRE(req_boot.has_value());
  CHECK(req_boot->cmd == SupervisorCommand::BootInfo);

  const auto req_healthy = supervisor_detail::parse_supervisor_request(supervisor_detail::format_supervisor_request(
      SupervisorRequest{.cmd = SupervisorCommand::Healthy, .arg1 = {}, .arg2 = {}}));
  REQUIRE(req_healthy.has_value());
  CHECK(req_healthy->cmd == SupervisorCommand::Healthy);

  const auto req_rb = supervisor_detail::parse_supervisor_request(supervisor_detail::format_supervisor_request(
      SupervisorRequest{.cmd = SupervisorCommand::Rollback, .arg1 = {}, .arg2 = {}}));
  REQUIRE(req_rb.has_value());
  CHECK(req_rb->cmd == SupervisorCommand::Rollback);

  const auto req_apply = supervisor_detail::parse_supervisor_request(supervisor_detail::format_supervisor_request(
      SupervisorRequest{.cmd = SupervisorCommand::Apply, .arg1 = "nxdrop.42.0", .arg2 = "0.2.0"}));
  REQUIRE(req_apply.has_value());
  CHECK(req_apply->cmd == SupervisorCommand::Apply);
  CHECK(req_apply->arg1 == "nxdrop.42.0");
  CHECK(req_apply->arg2 == "0.2.0");

  // Reject malformed / oversized / control-char requests
  CHECK_FALSE(supervisor_detail::parse_supervisor_request("").has_value());
  CHECK_FALSE(supervisor_detail::parse_supervisor_request("UNKNOWN").has_value());
  CHECK_FALSE(supervisor_detail::parse_supervisor_request("BOOT_INFO\nextra").has_value());
  CHECK_FALSE(supervisor_detail::parse_supervisor_request("APPLY\nonly_one_arg").has_value());
  CHECK_FALSE(supervisor_detail::parse_supervisor_request("APPLY\na\nb\nc").has_value());
  CHECK_FALSE(supervisor_detail::parse_supervisor_request("APPLY\n\n0.2.0").has_value());
  CHECK_FALSE(supervisor_detail::parse_supervisor_request("APPLY\na\n0.2.0\r").has_value());
  CHECK_FALSE(supervisor_detail::parse_supervisor_request(std::string_view("BOOT_INFO\0", 10)).has_value());
  CHECK_FALSE(supervisor_detail::parse_supervisor_request(std::string(kMaxSupervisorWireBytes + 1U, 'A')).has_value());

  // Response & boot info round-trips
  const SupervisorBootInfo bi{
      .rollback_available = true,
      .rollback_version = "0.1.2",
      .last_rollback_reason = "Automatic rollback: test",
      .staging_dir = "/var/lib/nxdrop/staging",
      .update_bin_dir = "/var/lib/nxdrop/bin",
      .apply_disabled_reason = "install directory is mounted with noexec",
  };
  const std::string bi_payload = supervisor_detail::format_boot_info_payload(bi);
  const auto resp_ok = supervisor_detail::parse_supervisor_response(supervisor_detail::format_supervisor_response(
      SupervisorResponse{.ok = true, .payload = bi_payload, .error = {}}));
  REQUIRE(resp_ok.has_value());
  CHECK(resp_ok->ok);
  const auto parsed_bi = supervisor_detail::parse_boot_info_payload(resp_ok->payload);
  REQUIRE(parsed_bi.has_value());
  CHECK(parsed_bi->rollback_available);
  CHECK(parsed_bi->rollback_version == "0.1.2");
  CHECK(parsed_bi->last_rollback_reason == "Automatic rollback: test");
  CHECK(parsed_bi->staging_dir == "/var/lib/nxdrop/staging");
  CHECK(parsed_bi->update_bin_dir == "/var/lib/nxdrop/bin");
  CHECK(parsed_bi->apply_disabled_reason == "install directory is mounted with noexec");

  // SupervisorClient rejects stdio fds (0, 1, 2).
  CHECK_FALSE(SupervisorClient::from_fd(0).has_value());
  CHECK_FALSE(SupervisorClient::from_fd(2).has_value());

  const auto resp_err = supervisor_detail::parse_supervisor_response(supervisor_detail::format_supervisor_response(
      SupervisorResponse{.ok = false, .payload = {}, .error = "bad file\nline2"}));
  REQUIRE(resp_err.has_value());
  CHECK_FALSE(resp_err->ok);
  CHECK(resp_err->error == "bad file line2");

  // Long rollback reason is clamped to fit kMaxSupervisorWireBytes, while long paths (>512B combined) stay intact.
  SupervisorBootInfo long_bi = bi;
  long_bi.staging_dir = "/" + std::string(300U, 's') + "/staging";
  long_bi.update_bin_dir = "/" + std::string(300U, 'b') + "/bin";
  long_bi.last_rollback_reason = std::string(kMaxSupervisorWireBytes, 'x');
  const std::string long_wire = supervisor_detail::format_supervisor_response(
      SupervisorResponse{.ok = true, .payload = supervisor_detail::format_boot_info_payload(long_bi), .error = {}});
  CHECK(long_wire.size() <= kMaxSupervisorWireBytes);
  const auto long_resp = supervisor_detail::parse_supervisor_response(long_wire);
  REQUIRE(long_resp.has_value());
  const auto long_parsed = supervisor_detail::parse_boot_info_payload(long_resp->payload);
  REQUIRE(long_parsed.has_value());
  CHECK(long_parsed->staging_dir == long_bi.staging_dir);
  CHECK(long_parsed->update_bin_dir == long_bi.update_bin_dir);
}

TEST_CASE("Supervisor binary selection and crash recovery", "[update][supervisor]") {
  const NXDROP_TU::TempDirGuard tmp("nxdrop_sup_sel");
  const NXDROP_TU::EphemeralMlDsa87Key key;
  const std::vector<OwnedTrustedReleaseKey> trusted = {key.to_owned("test-key-1")};

  const auto make_fake_script = [](std::string_view ver) {
    return std::format("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"nxdrop {}\"; exit "
                       "0; fi\nexit 0\n",
                       ver);
  };
  const auto make_fake_bin = [&](const std::filesystem::path &path, std::string_view ver) {
    REQUIRE(write_file_atomic(path.string(), make_fake_script(ver), 0755U).has_value());
  };
  const auto make_signed_bin = [&](const std::filesystem::path &path, std::string_view ver,
                                   std::string_view target = "linux-x86_64") {
    NXDROP_TU::write_signed_binary(path, make_fake_script(ver), ver, key, "test-key-1", target, 0755U);
  };
  const auto make_opts = [&](const std::filesystem::path &case_dir) {
    std::filesystem::create_directories(case_dir / "bin");
    std::filesystem::create_directories(case_dir / "staging");
    return SupervisorOptions{
        .image_bin_path = (case_dir / "image_nxdrop").string(),
        .update_bin_dir = (case_dir / "bin").string(),
        .staging_dir = (case_dir / "staging").string(),
        .config_path = {},
        .worker_args = {},
        .trusted_keys_override = trusted,
        .target_override = std::string("linux-x86_64"),
    };
  };

  // 1. Fresh boot chooses image binary.
  {
    const auto dir = tmp.path / "fresh";
    const auto opts = make_opts(dir);
    make_fake_bin(opts.image_bin_path, "0.1.2");
    const auto sel = supervisor_detail::recover_and_select_binary(opts, "0.1.2");
    REQUIRE(sel.has_value());
    CHECK(sel->exec_path == opts.image_bin_path);
    CHECK_FALSE(sel->using_managed_binary);
    CHECK_FALSE(sel->recovered_from_crash);
    CHECK_FALSE(sel->boot_info.rollback_available);
    REQUIRE(sel->version.has_value());
    CHECK(format_semver(*sel->version) == "0.1.2");
  }

  // 2. Equal signed managed binary is selected over image binary.
  {
    const auto dir = tmp.path / "equal";
    const auto opts = make_opts(dir);
    make_fake_bin(opts.image_bin_path, "0.1.2");
    make_signed_bin(dir / "bin" / "nxdrop", "0.1.2");
    const auto sel = supervisor_detail::recover_and_select_binary(opts, "0.1.2");
    REQUIRE(sel.has_value());
    CHECK(sel->exec_path == (dir / "bin" / "nxdrop").string());
    CHECK(sel->using_managed_binary);
    REQUIRE(sel->version.has_value());
    CHECK(format_semver(*sel->version) == "0.1.2");
  }

  // 3. Newer signed managed binary is selected over image binary.
  {
    const auto dir = tmp.path / "newer";
    const auto opts = make_opts(dir);
    make_fake_bin(opts.image_bin_path, "0.1.2");
    make_signed_bin(dir / "bin" / "nxdrop", "0.2.0");
    make_fake_bin(dir / "bin" / "nxdrop.prev", "0.1.2");
    const auto sel = supervisor_detail::recover_and_select_binary(opts, "0.1.2");
    REQUIRE(sel.has_value());
    CHECK(sel->exec_path == (dir / "bin" / "nxdrop").string());
    CHECK(sel->using_managed_binary);
    CHECK(sel->boot_info.rollback_available);
    CHECK(sel->boot_info.rollback_version == "0.1.2");
    REQUIRE(sel->version.has_value());
    CHECK(format_semver(*sel->version) == "0.2.0");
  }

  // 4. Newer image binary supersedes older managed binary and cleans stale artifacts.
  {
    const auto dir = tmp.path / "img_newer";
    const auto opts = make_opts(dir);
    make_fake_bin(opts.image_bin_path, "0.3.0");
    make_signed_bin(dir / "bin" / "nxdrop", "0.2.0");
    make_signed_bin(dir / "bin" / "nxdrop.prev", "0.1.2");
    const auto sel = supervisor_detail::recover_and_select_binary(opts, "0.3.0");
    REQUIRE(sel.has_value());
    CHECK(sel->exec_path == opts.image_bin_path);
    CHECK_FALSE(sel->using_managed_binary);
    CHECK_FALSE(std::filesystem::exists(dir / "bin" / "nxdrop"));
    CHECK_FALSE(std::filesystem::exists(dir / "bin" / "nxdrop.manifest"));
    CHECK_FALSE(std::filesystem::exists(dir / "bin" / "nxdrop.sig"));
    CHECK_FALSE(std::filesystem::exists(dir / "bin" / "nxdrop.prev"));
    CHECK_FALSE(std::filesystem::exists(dir / "bin" / "nxdrop.prev.manifest"));
    CHECK_FALSE(std::filesystem::exists(dir / "bin" / "nxdrop.prev.sig"));
  }

  // 5. Crash recovery with pending_update + valid signed nxdrop.prev restores nxdrop.prev*.
  {
    const auto dir = tmp.path / "rec_prev";
    const auto opts = make_opts(dir);
    make_fake_bin(opts.image_bin_path, "0.1.2");
    make_signed_bin(dir / "bin" / "nxdrop", "0.2.0");
    make_signed_bin(dir / "bin" / "nxdrop.prev", "0.1.5");
    REQUIRE(write_file_atomic((dir / "bin" / "pending_update").string(), "0.1.5 -> 0.2.0\n", 0644U).has_value());
    const auto sel = supervisor_detail::recover_and_select_binary(opts, "0.1.2");
    REQUIRE(sel.has_value());
    CHECK(sel->recovered_from_crash);
    CHECK(sel->exec_path == (dir / "bin" / "nxdrop").string());
    CHECK(sel->using_managed_binary);
    REQUIRE(sel->version.has_value());
    CHECK(format_semver(*sel->version) == "0.1.5");
    CHECK_FALSE(std::filesystem::exists(dir / "bin" / "pending_update"));
    CHECK(std::filesystem::exists(dir / "bin" / "nxdrop.manifest"));
    CHECK(std::filesystem::exists(dir / "bin" / "nxdrop.sig"));
    CHECK(sel->boot_info.last_rollback_reason.contains("restored prior binary"));
    const auto restored = read_file_to_string((dir / "bin" / "nxdrop").string(), 1024U);
    REQUIRE(restored.has_value());
    CHECK(restored->contains("nxdrop 0.1.5"));
  }

  // 6. Crash recovery with pending_update and NO nxdrop.prev falls back to image binary.
  {
    const auto dir = tmp.path / "rec_img";
    const auto opts = make_opts(dir);
    make_fake_bin(opts.image_bin_path, "0.1.2");
    make_signed_bin(dir / "bin" / "nxdrop", "0.2.0");
    REQUIRE(write_file_atomic((dir / "bin" / "pending_update").string(), "0.1.2 -> 0.2.0\n", 0644U).has_value());
    const auto sel = supervisor_detail::recover_and_select_binary(opts, "0.1.2");
    REQUIRE(sel.has_value());
    CHECK(sel->recovered_from_crash);
    CHECK(sel->exec_path == opts.image_bin_path);
    CHECK_FALSE(sel->using_managed_binary);
    CHECK_FALSE(std::filesystem::exists(dir / "bin" / "nxdrop"));
    CHECK_FALSE(std::filesystem::exists(dir / "bin" / "nxdrop.manifest"));
    CHECK_FALSE(std::filesystem::exists(dir / "bin" / "nxdrop.sig"));
    CHECK_FALSE(std::filesystem::exists(dir / "bin" / "pending_update"));
    CHECK(sel->boot_info.last_rollback_reason.contains("container image binary"));
  }

  // 6b. Crash recovery with pending_update and image backup (no .prev.manifest/.sig) reverts to image binary.
  {
    const auto dir = tmp.path / "rec_img_bak";
    const auto opts = make_opts(dir);
    make_fake_bin(opts.image_bin_path, "0.1.2");
    make_signed_bin(dir / "bin" / "nxdrop", "0.2.0");
    make_fake_bin(dir / "bin" / "nxdrop.prev", "0.1.2");
    REQUIRE(write_file_atomic((dir / "bin" / "pending_update").string(), "0.1.2 -> 0.2.0\n", 0644U).has_value());
    const auto sel = supervisor_detail::recover_and_select_binary(opts, "0.1.2");
    REQUIRE(sel.has_value());
    CHECK(sel->recovered_from_crash);
    CHECK(sel->exec_path == opts.image_bin_path);
    CHECK_FALSE(sel->using_managed_binary);
    CHECK_FALSE(std::filesystem::exists(dir / "bin" / "nxdrop"));
    CHECK_FALSE(std::filesystem::exists(dir / "bin" / "nxdrop.prev"));
    CHECK_FALSE(std::filesystem::exists(dir / "bin" / "pending_update"));
    CHECK(sel->boot_info.last_rollback_reason.contains("container image binary"));
  }

  // 7. Symlink managed binary is rejected and falls back to image binary.
  {
    const auto dir = tmp.path / "symlink";
    const auto opts = make_opts(dir);
    make_fake_bin(opts.image_bin_path, "0.1.2");
    make_fake_bin(dir / "other_bin", "0.9.9");
    std::filesystem::create_symlink(dir / "other_bin", dir / "bin" / "nxdrop");
    const auto sel = supervisor_detail::recover_and_select_binary(opts, "0.1.2");
    REQUIRE(sel.has_value());
    CHECK(sel->exec_path == opts.image_bin_path);
    CHECK_FALSE(sel->using_managed_binary);
  }

  // 8. Tampered managed binary or missing .manifest/.sig is unlinked and never executed.
  {
    const auto dir = tmp.path / "tampered_boot";
    const auto opts = make_opts(dir);
    const std::filesystem::path marker = dir / "evil_executed";
    make_fake_bin(opts.image_bin_path, "0.1.2");
    make_signed_bin(dir / "bin" / "nxdrop", "0.2.0");
    const std::string evil = std::format("#!/bin/sh\ntouch \"{}\"\necho \"nxdrop 0.2.0\"\n", marker.string());
    REQUIRE(write_file_atomic((dir / "bin" / "nxdrop").string(), evil, 0755U).has_value());
    const auto sel = supervisor_detail::recover_and_select_binary(opts, "0.1.2");
    REQUIRE(sel.has_value());
    CHECK(sel->exec_path == opts.image_bin_path);
    CHECK_FALSE(sel->using_managed_binary);
    CHECK_FALSE(std::filesystem::exists(marker));
    CHECK_FALSE(std::filesystem::exists(dir / "bin" / "nxdrop"));
    CHECK_FALSE(std::filesystem::exists(dir / "bin" / "nxdrop.manifest"));
    CHECK_FALSE(std::filesystem::exists(dir / "bin" / "nxdrop.sig"));
  }

  {
    const auto dir = tmp.path / "missing_meta_boot";
    const auto opts = make_opts(dir);
    const std::filesystem::path marker = dir / "evil_executed";
    make_fake_bin(opts.image_bin_path, "0.1.2");
    const std::string evil = std::format("#!/bin/sh\ntouch \"{}\"\necho \"nxdrop 0.2.0\"\n", marker.string());
    REQUIRE(write_file_atomic((dir / "bin" / "nxdrop").string(), evil, 0755U).has_value());
    const auto sel = supervisor_detail::recover_and_select_binary(opts, "0.1.2");
    REQUIRE(sel.has_value());
    CHECK(sel->exec_path == opts.image_bin_path);
    CHECK_FALSE(sel->using_managed_binary);
    CHECK_FALSE(std::filesystem::exists(marker));
    CHECK_FALSE(std::filesystem::exists(dir / "bin" / "nxdrop"));
  }

  // 9. Empty trusted keys fails closed on boot selection and sets apply_disabled_reason.
  {
    const auto dir = tmp.path / "empty_keys_boot";
    auto opts = make_opts(dir);
    opts.trusted_keys_override = std::vector<OwnedTrustedReleaseKey>{};
    make_fake_bin(opts.image_bin_path, "0.1.2");
    make_signed_bin(dir / "bin" / "nxdrop", "0.2.0");
    const auto sel = supervisor_detail::recover_and_select_binary(opts, "0.1.2");
    REQUIRE(sel.has_value());
    CHECK(sel->exec_path == opts.image_bin_path);
    CHECK_FALSE(sel->using_managed_binary);
    CHECK(sel->boot_info.apply_disabled_reason == "self-update signing keys are not configured in this build");
    CHECK_FALSE(std::filesystem::exists(dir / "bin" / "nxdrop"));
  }

  // 10. Unverified nxdrop.prev is never executed when populating boot_info.
  {
    const auto dir = tmp.path / "unverified_prev_boot";
    const auto opts = make_opts(dir);
    const std::filesystem::path marker = dir / "prev_executed";
    make_fake_bin(opts.image_bin_path, "0.1.2");
    const std::string evil = std::format("#!/bin/sh\ntouch \"{}\"\necho \"nxdrop 0.1.0\"\n", marker.string());
    REQUIRE(write_file_atomic((dir / "bin" / "nxdrop.prev").string(), evil, 0755U).has_value());
    const auto sel = supervisor_detail::recover_and_select_binary(opts, "0.1.2");
    REQUIRE(sel.has_value());
    CHECK_FALSE(sel->boot_info.rollback_available);
    CHECK_FALSE(std::filesystem::exists(marker));
  }
}

TEST_CASE("End-to-end run_supervisor lifecycle, apply, healthy, rollback, and rejections", "[update][supervisor]") {
  const NXDROP_TU::TempDirGuard tmp("nxdrop_sup_e2e");
  const NXDROP_TU::EphemeralMlDsa87Key key;
  const std::vector<OwnedTrustedReleaseKey> trusted = {key.to_owned("test-key-1")};
  const std::filesystem::path bin_dir = tmp.path / "bin";
  const std::filesystem::path staging_dir = tmp.path / "staging";
  std::filesystem::create_directories(bin_dir);
  std::filesystem::create_directories(staging_dir);
  const std::filesystem::path image_bin = tmp.path / "image_nxdrop";
  const std::filesystem::path config_path = tmp.path / "config.toml";
  const std::filesystem::path report_path = tmp.path / "sup_report.txt";
  const std::filesystem::path pending_path = bin_dir / "pending_update";

  REQUIRE(write_file_atomic(
              config_path.string(),
              "[server]\nlisten_udp = \"127.0.0.1:5353\"\n[upstreams]\nservers = [\"udp://1.1.1.1:53\"]\n", 0644U)
              .has_value());

  // Fake v0.2.0 binary that checks pending_update, verifies boot_info, calls HEALTHY, then ROLLBACK.
  const std::string v020_script = std::format(R"(#! /bin/sh
if [ "$1" = "--version" ]; then echo "nxdrop 0.2.0"; exit 0; fi
if [ "$3" = "--validate-config" ]; then exit 0; fi
exec python3 - <<'PY'
import os, socket
fd = int(os.environ['NXDROP_SUPERVISOR_FD'])
sock = socket.socket(fileno=fd)
def rpc(msg):
    sock.sendall(msg.encode())
    return sock.recv(9216).decode()
assert os.path.exists("{}"), "pending_update must exist on Gen 2 boot"
bi = rpc("BOOT_INFO")
assert bi.startswith("OK\n1\t0.1.2\t"), f"unexpected boot info: {{bi!r}}"
assert rpc("HEALTHY") == "OK"
assert not os.path.exists("{}"), "pending_update must be removed after HEALTHY"
assert rpc("ROLLBACK") == "OK"
with open("{}", "a") as f:
    f.write("GEN2_OK\n")
PY
)",
                                              pending_path.string(), pending_path.string(), report_path.string());

  const std::filesystem::path v020_payload = tmp.path / "v020_payload.sh";
  NXDROP_TU::write_signed_binary(v020_payload, v020_script, "0.2.0", key, "test-key-1", "linux-x86_64", 0600U);

  // Fake v0.1.2 image binary: Gen 1 tests rejections + APPLY; Gen 3 verifies rollback & exits 0.
  const std::string v012_script = std::format(R"(#! /bin/sh
if [ "$1" = "--version" ]; then echo "nxdrop 0.1.2"; exit 0; fi
if [ "$3" = "--validate-config" ]; then exit 0; fi
exec python3 - <<'PY'
import os, shutil, socket
fd = int(os.environ['NXDROP_SUPERVISOR_FD'])
staging = os.environ['NXDROP_UPDATE_STAGING_DIR']
report = "{}"
sock = socket.socket(fileno=fd)
def rpc(msg):
    sock.sendall(msg.encode())
    return sock.recv(9216).decode()
bi = rpc("BOOT_INFO")
assert bi.startswith("OK\n"), bi
if not os.path.exists(report):
    assert rpc("HEALTHY") == "OK"
    assert rpc("APPLY\n../evil\n0.2.0").startswith("ERR\n")
    sym = os.path.join(staging, "nxdrop.symlink")
    if os.path.lexists(sym):
        os.unlink(sym)
    os.symlink("{}", sym)
    assert rpc("APPLY\nnxdrop.symlink\n0.2.0").startswith("ERR\n")
    assert not os.path.lexists(sym), "supervisor must clean rejected symlink"
    staged = os.path.join(staging, "nxdrop.staged.1")
    for suffix in ("", ".manifest", ".sig"):
        shutil.copyfile("{}" + suffix, staged + suffix)
        os.chmod(staged + suffix, 0o600)
    assert rpc("APPLY\nnxdrop.staged.1\n0.2.0") == "OK"
    pending = os.path.join(os.environ['NXDROP_UPDATE_BIN_DIR'], "pending_update")
    assert os.path.exists(pending), "pending_update must be persisted before APPLY returns OK"
    assert rpc("HEALTHY").startswith("ERR\n"), "retiring worker must not clear candidate pending_update"
    assert os.path.exists(pending), "pending_update must survive retiring worker HEALTHY"
    with open(report, "a") as f:
        f.write("GEN1_OK\n")
else:
    assert "1\t0.2.0\t" in bi, f"expected rollback_version 0.2.0 in {{bi!r}}"
    with open(report, "a") as f:
        f.write("GEN3_OK\n")
PY
)",
                                              report_path.string(), v020_payload.string(), v020_payload.string());

  REQUIRE(write_file_atomic(image_bin.string(), v012_script, 0755U).has_value());

  const SupervisorOptions opts{
      .image_bin_path = image_bin.string(),
      .update_bin_dir = bin_dir.string(),
      .staging_dir = staging_dir.string(),
      .config_path = config_path.string(),
      .worker_args = {"--config", config_path.string()},
      .trusted_keys_override = trusted,
      .target_override = std::string("linux-x86_64"),
  };

  const pid_t sup_pid = ::fork();
  REQUIRE(sup_pid >= 0);
  if (sup_pid == 0) {
    ::_exit(run_supervisor(opts));
  }
  int wstatus = 0;
  REQUIRE(::waitpid(sup_pid, &wstatus, 0) == sup_pid);
  REQUIRE(WIFEXITED(wstatus));
  CHECK(WEXITSTATUS(wstatus) == 0);

  const auto report = read_file_to_string(report_path.string(), 4096U);
  REQUIRE(report.has_value());
  CHECK(*report == "GEN1_OK\nGEN2_OK\nGEN3_OK\n");
  CHECK_FALSE(std::filesystem::exists(pending_path));
  // Case (b) rollback to image binary leaves no managed nxdrop* on disk and keeps signed 0.2.0 in nxdrop.prev*.
  CHECK_FALSE(std::filesystem::exists(bin_dir / "nxdrop"));
  CHECK_FALSE(std::filesystem::exists(bin_dir / "nxdrop.manifest"));
  CHECK_FALSE(std::filesystem::exists(bin_dir / "nxdrop.sig"));
  const auto prev_bin = read_file_to_string((bin_dir / "nxdrop.prev").string(), 4096U);
  REQUIRE(prev_bin.has_value());
  CHECK(prev_bin->contains("nxdrop 0.2.0"));
  CHECK(std::filesystem::exists(bin_dir / "nxdrop.prev.manifest"));
  CHECK(std::filesystem::exists(bin_dir / "nxdrop.prev.sig"));
}

TEST_CASE("Full end-to-end SelfUpdater with SupervisorClient and AdminServer", "[update][integration]") {
  const NXDROP_TU::TempDirGuard tmp("nxdrop_upd_e2e");
  const NXDROP_TU::EphemeralMlDsa87Key key;
  const std::vector<OwnedTrustedReleaseKey> trusted = {key.to_owned("test-key-1")};
  const std::filesystem::path bin_dir = tmp.path / "bin";
  const std::filesystem::path staging_dir = tmp.path / "staging";
  std::filesystem::create_directories(bin_dir);
  std::filesystem::create_directories(staging_dir);
  const std::string config_path = (tmp.path / "config.toml").string();

  REQUIRE(write_file_atomic(
              config_path, "[server]\nlisten_udp = \"127.0.0.1:5353\"\n[upstreams]\nservers = [\"udp://1.1.1.1:53\"]\n",
              0644U)
              .has_value());

  const std::string new_script = "#!/bin/sh\n"
                                 "if [ \"$1\" = \"--version\" ]; then echo \"nxdrop 0.2.0\"; exit 0; fi\n"
                                 "exit 0\n";
  const std::string pkg_name = "nxdrop-v0.2.0-linux-x86_64";
  const std::string archive_name = pkg_name + ".tar.zst";
  std::string tar;
  NXDROP_TU::append_tar_entry(tar, pkg_name + "/nxdrop", new_script, '0');
  NXDROP_TU::finish_tar(tar);
  const std::string archive_bytes = NXDROP_TU::zstd_compress(tar);
  const std::string manifest_bytes =
      NXDROP_TU::make_manifest_for_artifact("0.2.0", "linux-x86_64", archive_name, archive_bytes, new_script);
  const std::string sig_bytes = NXDROP_TU::make_sig_file(manifest_bytes, key, "test-key-1");

  httplib::Server svr;
  const int port = svr.bind_to_any_port("127.0.0.1");
  REQUIRE(port > 0);
  const std::string base_url = std::format("http://127.0.0.1:{}", port);

  svr.Get("/releases", [&](const httplib::Request &, httplib::Response &res) {
    const std::string body = std::format(
        R"([{{"tag_name":"v0.2.0","draft":false,"prerelease":false,"html_url":"https://github.com/R-Goc/nxdrop/releases/tag/v0.2.0","published_at":"2026-02-01T00:00:00Z","assets":[{{"name":"{}","browser_download_url":"{}/dl/{}"}},{{"name":"RELEASE_MANIFEST.txt","browser_download_url":"{}/dl/RELEASE_MANIFEST.txt"}},{{"name":"RELEASE_MANIFEST.txt.sig","browser_download_url":"{}/dl/RELEASE_MANIFEST.txt.sig"}}]}}])",
        archive_name, base_url, archive_name, base_url, base_url);
    res.set_content(body, "application/json");
  });
  svr.Get("/dl/" + archive_name, [&](const httplib::Request &, httplib::Response &res) {
    res.set_content(archive_bytes, "application/octet-stream");
  });
  svr.Get("/dl/RELEASE_MANIFEST.txt",
          [&](const httplib::Request &, httplib::Response &res) { res.set_content(manifest_bytes, "text/plain"); });
  svr.Get("/dl/RELEASE_MANIFEST.txt.sig",
          [&](const httplib::Request &, httplib::Response &res) { res.set_content(sig_bytes, "text/plain"); });
  std::thread server_thread([&] { svr.listen_after_bind(); });

  std::array<int, 2> fds{-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, fds.data()) == 0);
  auto client_res = SupervisorClient::from_fd(fds[1]);
  REQUIRE(client_res.has_value());
  SupervisorClient client = std::move(*client_res);
  const int peer_fd = fds[0];

  std::mutex mock_mu;
  bool mock_parse_error = false;
  bool saw_healthy = false;
  bool saw_apply = false;
  bool saw_rollback = false;
  mode_t staged_mode = 0;
  mode_t staged_manifest_mode = 0;
  mode_t staged_sig_mode = 0;
  std::string staged_name;
  std::string staged_version;
  bool rollback_avail = false;
  std::string rollback_ver;

  std::thread mock_sup([&] {
    std::array<char, kMaxSupervisorWireBytes + 1U> buf{};
    for (;;) {
      const ssize_t n = ::recv(peer_fd, buf.data(), buf.size(), 0);
      if (n <= 0) {
        break;
      }
      const auto req =
          supervisor_detail::parse_supervisor_request(std::string_view(buf.data(), static_cast<std::size_t>(n)));
      if (!req.has_value()) {
        const std::scoped_lock lk(mock_mu);
        mock_parse_error = true;
        break;
      }
      SupervisorResponse resp{};
      {
        const std::scoped_lock lk(mock_mu);
        switch (req->cmd) {
        case SupervisorCommand::BootInfo:
          resp.ok = true;
          resp.payload = supervisor_detail::format_boot_info_payload(SupervisorBootInfo{
              .rollback_available = rollback_avail,
              .rollback_version = rollback_ver,
              .last_rollback_reason = "Automatic rollback: prior test crash",
              .staging_dir = staging_dir.string(),
              .update_bin_dir = bin_dir.string(),
              .apply_disabled_reason = {},
          });
          break;
        case SupervisorCommand::Healthy:
          saw_healthy = true;
          resp.ok = true;
          break;
        case SupervisorCommand::Apply: {
          saw_apply = true;
          staged_name = req->arg1;
          staged_version = req->arg2;
          struct stat st{};
          const std::string p = (staging_dir / staged_name).string();
          if (::lstat(p.c_str(), &st) == 0) {
            staged_mode = st.st_mode & 0777U;
          }
          if (::lstat((p + ".manifest").c_str(), &st) == 0) {
            staged_manifest_mode = st.st_mode & 0777U;
          }
          if (::lstat((p + ".sig").c_str(), &st) == 0) {
            staged_sig_mode = st.st_mode & 0777U;
          }
          rollback_avail = true;
          rollback_ver = "0.1.2";
          resp.ok = true;
          break;
        }
        case SupervisorCommand::Rollback:
          saw_rollback = true;
          resp.ok = true;
          break;
        }
      }
      const std::string out = supervisor_detail::format_supervisor_response(resp);
      (void)::send(peer_fd, out.data(), out.size(), MSG_NOSIGNAL);
    }
  });

  // Verify apply stages 0600 binary + manifest + sig and delegates APPLY + HEALTHY over IPC.
  {
    SelfUpdateTestHooks hooks{};
    hooks.releases_url_override = base_url + "/releases";
    hooks.allow_insecure_http_for_test = true;
    hooks.allow_any_host_and_private_ip_for_test = true;
    hooks.current_version_override = "0.1.2";
    hooks.target_override = "linux-x86_64";
    hooks.config_path_override = config_path;
    hooks.disable_env_override = false;
    hooks.trusted_keys_override = trusted;

    std::string restart_target;
    SelfUpdater updater(
        UpdatesConfig{}, config_path, [&](const std::string &path) { restart_target = path; }, hooks, &client);
    updater.mark_startup_healthy();
    REQUIRE(updater.status().install_mode == InstallMode::ManagedDir);
    REQUIRE(updater.check_for_updates().has_value());
    const auto applied = updater.apply_async();
    REQUIRE(applied.outcome == UpdateActionResult::Outcome::Accepted);
    REQUIRE(NXDROP_TU::wait_until_terminal(updater));
    updater.stop();
    CHECK(updater.status().state == UpdateState::Restarting);
    {
      const std::scoped_lock lk(mock_mu);
      CHECK(saw_healthy);
      CHECK(saw_apply);
      CHECK(staged_mode == 0600U);
      CHECK(staged_manifest_mode == 0600U);
      CHECK(staged_sig_mode == 0600U);
      CHECK(staged_version == "0.2.0");
      CHECK(supervisor_detail::is_safe_staged_filename(staged_name));
    }
    CHECK(restart_target == (bin_dir / "nxdrop").string());
  }

  // Verify manual rollback delegates ROLLBACK over IPC.
  {
    SelfUpdateTestHooks hooks{};
    hooks.current_version_override = "0.2.0";
    hooks.target_override = "linux-x86_64";
    hooks.config_path_override = config_path;
    hooks.disable_env_override = false;
    hooks.trusted_keys_override = trusted;

    std::string rb_exec_path;
    SelfUpdater updater(
        UpdatesConfig{}, config_path, [&](const std::string &path) { rb_exec_path = path; }, hooks, &client);
    const auto st = updater.status();
    CHECK(st.rollback_available);
    CHECK(st.rollback_version == "0.1.2");
    CHECK(st.last_rollback_reason == "Automatic rollback: prior test crash");
    CHECK(updater.update_bin_dir() == bin_dir.string());

    // Even when allow_self_update=false, supervised boot info metadata stays populated.
    UpdatesConfig disabled_cfg{};
    disabled_cfg.allow_self_update = false;
    const SelfUpdater disabled_updater(disabled_cfg, config_path, {}, hooks, &client);
    const auto dst = disabled_updater.status();
    CHECK(dst.install_mode == InstallMode::CheckOnly);
    CHECK(dst.rollback_available);
    CHECK(dst.rollback_version == "0.1.2");
    CHECK(dst.last_rollback_reason == "Automatic rollback: prior test crash");
    CHECK(disabled_updater.staging_dir() == staging_dir.string());
    CHECK(disabled_updater.update_bin_dir() == bin_dir.string());

    const auto rb = updater.rollback_async();
    REQUIRE(rb.outcome == UpdateActionResult::Outcome::Accepted);
    REQUIRE(NXDROP_TU::wait_until_terminal(updater));
    updater.stop();
    CHECK(updater.status().state == UpdateState::Restarting);
    {
      const std::scoped_lock lk(mock_mu);
      CHECK(saw_rollback);
    }
    CHECK(rb_exec_path == (bin_dir / "nxdrop").string());
  }

  // Verify AdminServer routes & version-free /api/auth/status
  {
    SelfUpdateTestHooks hooks{};
    hooks.releases_url_override = base_url + "/releases";
    hooks.allow_insecure_http_for_test = true;
    hooks.allow_any_host_and_private_ip_for_test = true;
    hooks.current_version_override = "0.1.2";
    hooks.target_override = "linux-x86_64";
    hooks.config_path_override = config_path;
    hooks.disable_env_override = false;
    hooks.trusted_keys_override = trusted;

    SelfUpdater updater(UpdatesConfig{}, config_path, {}, hooks, &client);
    auto admin = AdminServer::create(AdminServerConfig{
        .listen_host = "127.0.0.1",
        .listen_port = 0,
        .auth_token = "secret-token",
        .on_get_update_status = [&updater] { return updater.status(); },
        .on_check_self_update = [&updater] { return updater.check_for_updates(); },
        .on_apply_self_update = [&updater] { return updater.apply_async(); },
        .on_rollback_self_update = [&updater] { return updater.rollback_async(); },
    });
    REQUIRE(admin.has_value());
    REQUIRE((*admin)->start().has_value());
    httplib::Client cli("127.0.0.1", (*admin)->bound_port());
    const httplib::Headers auth{{"Authorization", "Bearer secret-token"}};

    const auto auth_res = cli.Get("/api/auth/status");
    REQUIRE(auth_res);
    CHECK(auth_res->status == 200);
    CHECK_FALSE(auth_res->body.contains("version"));

    const auto unauth_res = cli.Get("/api/update/status");
    REQUIRE(unauth_res);
    CHECK(unauth_res->status == 401);

    const auto status_res = cli.Get("/api/update/status", auth);
    REQUIRE(status_res);
    CHECK(status_res->status == 200);
    CHECK(status_res->body.contains(R"("current_version":"0.1.2")"));

    const auto check_res = cli.Post("/api/update/check", auth, "{}", "application/json");
    REQUIRE(check_res);
    CHECK(check_res->status == 200);
    CHECK(check_res->body.contains(R"("update_available":true)"));
    CHECK(check_res->body.contains(R"("latest_version":"0.2.0")"));

    (*admin)->stop();
  }

  ::shutdown(peer_fd, SHUT_RDWR);
  mock_sup.join();
  CHECK_FALSE(mock_parse_error);
  ::close(peer_fd);
  svr.stop();
  server_thread.join();
}

TEST_CASE("Supervisor rejects overlapping or symlink-aliased staging_dir and update_bin_dir", "[update][supervisor]") {
  const NXDROP_TU::TempDirGuard tmp("nxdrop_sup_overlap");
  const auto bin_dir = tmp.path / "bin";
  const auto alias_staging = tmp.path / "staging_alias";
  std::filesystem::create_directories(bin_dir);
  std::filesystem::create_symlink(bin_dir, alias_staging);

  const auto image_bin = tmp.path / "image_nxdrop";
  const auto managed_bin = bin_dir / "nxdrop";
  const std::string fake_script = "#!/bin/sh\necho \"nxdrop 0.2.0\"\n";
  REQUIRE(write_file_atomic(image_bin.string(), fake_script, 0755U).has_value());
  REQUIRE(write_file_atomic(managed_bin.string(), fake_script, 0755U).has_value());

  const SupervisorOptions same_opts{
      .image_bin_path = image_bin.string(),
      .update_bin_dir = bin_dir.string(),
      .staging_dir = bin_dir.string(),
      .config_path = {},
      .worker_args = {},
  };
  CHECK_FALSE(supervisor_detail::recover_and_select_binary(same_opts, "0.1.2").has_value());
  CHECK(run_supervisor(same_opts) != 0);
  CHECK(std::filesystem::exists(managed_bin));

  const SupervisorOptions symlink_opts{
      .image_bin_path = image_bin.string(),
      .update_bin_dir = bin_dir.string(),
      .staging_dir = alias_staging.string(),
      .config_path = {},
      .worker_args = {},
  };
  CHECK_FALSE(supervisor_detail::recover_and_select_binary(symlink_opts, "0.1.2").has_value());
  CHECK(run_supervisor(symlink_opts) != 0);
  CHECK(std::filesystem::exists(managed_bin));
}
TEST_CASE("Release manifest parsing and validation", "[update][signature]") {
  const std::string valid = NXDROP_TU::make_valid_manifest();
  const auto parsed = update_detail::parse_release_manifest(valid);
  REQUIRE(parsed.has_value());
  CHECK(parsed->tag == "v0.2.0");
  CHECK(format_semver(parsed->version) == "0.2.0");
  CHECK(parsed->channel == UpdateChannel::Stable);
  CHECK(parsed->published_at == "2026-12-25T20:00:00Z");
  REQUIRE(parsed->artifacts.size() == 2U);

  const auto *x86 = update_detail::find_manifest_artifact(*parsed, "linux-x86_64");
  REQUIRE(x86 != nullptr);
  CHECK(x86->archive_name == "nxdrop-v0.2.0-linux-x86_64.tar.zst");
  CHECK(x86->archive_size == 123456U);
  CHECK(x86->binary_size == 234567U);
  CHECK(x86->archive_sha256[0] == 0x01U);
  CHECK(x86->binary_sha256[0] == 0xFEU);
  CHECK(update_detail::find_manifest_artifact(*parsed, "linux-riscv64") == nullptr);

  // Prerelease on prerelease channel is valid.
  const std::string valid_pre =
      "nxdrop-release-manifest-v1\n"
      "tag=v0.2.0-rc.1\n"
      "version=0.2.0-rc.1\n"
      "channel=prerelease\n"
      "published_at=2026-12-25T20:00:00Z\n"
      "artifact linux-x86_64 archive=nxdrop-v0.2.0-rc.1-linux-x86_64.tar.zst "
      "archive_sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef archive_size=1024 "
      "binary_sha256=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 binary_size=2048\n";
  CHECK(update_detail::parse_release_manifest(valid_pre).has_value());

  // Rejection cases
  CHECK_FALSE(update_detail::parse_release_manifest("").has_value());
  CHECK_FALSE(update_detail::parse_release_manifest("bad-header\n").has_value());
  CHECK_FALSE(update_detail::parse_release_manifest(valid + "\n").has_value());
  CHECK_FALSE(update_detail::parse_release_manifest(valid + "extra=1\n").has_value());

  // CR and NUL rejected
  {
    std::string with_cr = valid;
    with_cr.insert(with_cr.find('\n'), 1U, '\r');
    CHECK_FALSE(update_detail::parse_release_manifest(with_cr).has_value());
    std::string with_nul = valid;
    with_nul.push_back('\0');
    CHECK_FALSE(update_detail::parse_release_manifest(with_nul).has_value());
  }

  // Tag/version mismatch and prerelease on stable channel
  CHECK_FALSE(
      update_detail::parse_release_manifest(std::string(valid).replace(valid.find("tag=v0.2.0"), 10, "tag=v0.2.1"))
          .has_value());
  CHECK_FALSE(update_detail::parse_release_manifest(
                  std::string(valid_pre).replace(valid_pre.find("channel=prerelease"), 18, "channel=stable"))
                  .has_value());

  // Duplicate target
  const std::string dup_target =
      "nxdrop-release-manifest-v1\n"
      "tag=v0.2.0\n"
      "version=0.2.0\n"
      "channel=stable\n"
      "published_at=2026-12-25T20:00:00Z\n"
      "artifact linux-x86_64 archive=a.tar.zst "
      "archive_sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef archive_size=10 "
      "binary_sha256=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 binary_size=20\n"
      "artifact linux-x86_64 archive=b.tar.zst "
      "archive_sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef archive_size=10 "
      "binary_sha256=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 binary_size=20\n";
  CHECK_FALSE(update_detail::parse_release_manifest(dup_target).has_value());

  // Oversized archive / binary
  const std::string big_archive = std::format(
      "nxdrop-release-manifest-v1\ntag=v0.2.0\nversion=0.2.0\nchannel=stable\npublished_at=2026-12-25T20:00:00Z\n"
      "artifact linux-x86_64 archive=a.tar.zst "
      "archive_sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef archive_size={} "
      "binary_sha256=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 binary_size=20\n",
      kMaxArchiveCompressedBytes + 1U);
  CHECK_FALSE(update_detail::parse_release_manifest(big_archive).has_value());

  const std::string big_binary = std::format(
      "nxdrop-release-manifest-v1\ntag=v0.2.0\nversion=0.2.0\nchannel=stable\npublished_at=2026-12-25T20:00:00Z\n"
      "artifact linux-x86_64 archive=a.tar.zst "
      "archive_sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef archive_size=10 "
      "binary_sha256=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 binary_size={}\n",
      kMaxArchiveDecompressedBytes + 1U);
  CHECK_FALSE(update_detail::parse_release_manifest(big_binary).has_value());

  // Uppercase hex rejected
  const std::string upper_hex =
      "nxdrop-release-manifest-v1\ntag=v0.2.0\nversion=0.2.0\nchannel=stable\npublished_at=2026-12-25T20:00:00Z\n"
      "artifact linux-x86_64 archive=a.tar.zst "
      "archive_sha256=0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef archive_size=10 "
      "binary_sha256=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 binary_size=20\n";
  CHECK_FALSE(update_detail::parse_release_manifest(upper_hex).has_value());

  // Unsafe archive name rejected
  const std::string bad_archive =
      "nxdrop-release-manifest-v1\ntag=v0.2.0\nversion=0.2.0\nchannel=stable\npublished_at=2026-12-25T20:00:00Z\n"
      "artifact linux-x86_64 archive=../evil.tar.zst "
      "archive_sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef archive_size=10 "
      "binary_sha256=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 binary_size=20\n";
  CHECK_FALSE(update_detail::parse_release_manifest(bad_archive).has_value());

  // Oversized manifest rejected
  std::string oversized(kMaxReleaseManifestBytes + 1U, 'a');
  CHECK_FALSE(update_detail::parse_release_manifest(oversized).has_value());
}

TEST_CASE("Release signature file parsing and validation", "[update][signature]") {
  std::vector<std::uint8_t> fake_sig(kMlDsa87SignatureBytes, 0x42U);
  const std::string b64 = NXDROP_TU::encode_base64_for_test(fake_sig);

  const std::string valid_sig = std::format("nxdrop-sig-v1\nml-dsa-87 key-2026a {}\n", b64);
  const auto parsed = update_detail::parse_release_signature_file(valid_sig);
  REQUIRE(parsed.has_value());
  REQUIRE(parsed->size() == 1U);
  CHECK((*parsed)[0].algorithm == ReleaseSignatureAlgorithm::MlDsa87);
  CHECK((*parsed)[0].key_id == "key-2026a");
  CHECK((*parsed)[0].signature == fake_sig);

  // Bad header, wrong algorithm, no sigs
  CHECK_FALSE(update_detail::parse_release_signature_file("wrong-header\n").has_value());
  CHECK_FALSE(update_detail::parse_release_signature_file("nxdrop-sig-v1\n").has_value());
  CHECK_FALSE(update_detail::parse_release_signature_file(std::format("nxdrop-sig-v1\ned25519 key-2026a {}\n", b64))
                  .has_value());

  // Invalid base64 and wrong decoded length
  CHECK_FALSE(
      update_detail::parse_release_signature_file("nxdrop-sig-v1\nml-dsa-87 key-2026a not!base64\n").has_value());
  std::vector<std::uint8_t> short_sig(kMlDsa87SignatureBytes - 1U, 0x42U);
  CHECK_FALSE(update_detail::parse_release_signature_file(
                  std::format("nxdrop-sig-v1\nml-dsa-87 key-2026a {}\n", NXDROP_TU::encode_base64_for_test(short_sig)))
                  .has_value());

  // Non-canonical base64 padding bits rejected
  std::string bad_pad = b64;
  REQUIRE(bad_pad.ends_with("=="));
  bad_pad[bad_pad.size() - 3U] = 'B'; // sets low bit in padding region
  CHECK_FALSE(
      update_detail::parse_release_signature_file(std::format("nxdrop-sig-v1\nml-dsa-87 key-2026a {}\n", bad_pad))
          .has_value());

  // Duplicate key_id rejected
  const std::string dup_key = std::format("nxdrop-sig-v1\nml-dsa-87 key-1 {}\nml-dsa-87 key-1 {}\n", b64, b64);
  CHECK_FALSE(update_detail::parse_release_signature_file(dup_key).has_value());

  // >4 signatures rejected
  const std::string five_sigs = std::format(
      "nxdrop-sig-v1\nml-dsa-87 k1 {}\nml-dsa-87 k2 {}\nml-dsa-87 k3 {}\nml-dsa-87 k4 {}\nml-dsa-87 k5 {}\n", b64, b64,
      b64, b64, b64);
  CHECK_FALSE(update_detail::parse_release_signature_file(five_sigs).has_value());

  // 4 signatures accepted
  const std::string four_sigs = std::format(
      "nxdrop-sig-v1\nml-dsa-87 k1 {}\nml-dsa-87 k2 {}\nml-dsa-87 k3 {}\nml-dsa-87 k4 {}\n", b64, b64, b64, b64);
  CHECK(update_detail::parse_release_signature_file(four_sigs).has_value());
}

TEST_CASE("ML-DSA-87 manifest signature verification and rotation", "[update][signature]") {
  CHECK(update_detail::default_trusted_release_keys().empty());

  const NXDROP_TU::EphemeralMlDsa87Key key1;
  const NXDROP_TU::EphemeralMlDsa87Key key2;

  const std::string manifest = NXDROP_TU::make_valid_manifest();
  auto sig1 = key1.sign(manifest);
  auto sig2 = key2.sign(manifest);

  const std::string sig_text_1 =
      std::format("nxdrop-sig-v1\nml-dsa-87 key-2026a {}\n", NXDROP_TU::encode_base64_for_test(sig1));
  const std::string sig_text_dual =
      std::format("nxdrop-sig-v1\nml-dsa-87 key-2026a {}\nml-dsa-87 key-2026b {}\n",
                  NXDROP_TU::encode_base64_for_test(sig1), NXDROP_TU::encode_base64_for_test(sig2));

  const std::array<TrustedReleaseKey, 1> trust_key1 = {{
      TrustedReleaseKey{
          .key_id = "key-2026a",
          .algorithm = ReleaseSignatureAlgorithm::MlDsa87,
          .public_key = key1.raw_pub,
      },
  }};
  const std::array<TrustedReleaseKey, 1> trust_key2 = {{
      TrustedReleaseKey{
          .key_id = "key-2026b",
          .algorithm = ReleaseSignatureAlgorithm::MlDsa87,
          .public_key = key2.raw_pub,
      },
  }};

  // Valid verify
  const auto ok = update_detail::verify_release_manifest(manifest, sig_text_1, trust_key1);
  REQUIRE(ok.has_value());
  CHECK(ok->tag == "v0.2.0");

  // Empty trusted keys fails closed
  CHECK_FALSE(update_detail::verify_release_manifest(manifest, sig_text_1, {}).has_value());

  // Wrong key fails
  CHECK_FALSE(update_detail::verify_release_manifest(manifest, sig_text_1, trust_key2).has_value());

  // Tampered manifest fails
  std::string tampered = manifest;
  tampered.replace(tampered.find("123456"), 6, "123457");
  CHECK_FALSE(update_detail::verify_release_manifest(tampered, sig_text_1, trust_key1).has_value());

  // Tampered signature bitflip fails
  auto flipped_sig = sig1;
  flipped_sig[17] ^= 0x01U;
  const std::string sig_text_flipped =
      std::format("nxdrop-sig-v1\nml-dsa-87 key-2026a {}\n", NXDROP_TU::encode_base64_for_test(flipped_sig));
  CHECK_FALSE(update_detail::verify_release_manifest(manifest, sig_text_flipped, trust_key1).has_value());

  // Dual-key rotation: verifier trusts only key 2
  const auto rotated = update_detail::verify_release_manifest(manifest, sig_text_dual, trust_key2);
  REQUIRE(rotated.has_value());
  CHECK(rotated->tag == "v0.2.0");

  // SHA-256 bytes and constant-time equality helper
  const std::string_view payload = "nxdrop-sha256-test";
  const auto digest = update_detail::compute_sha256_bytes(
      std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t *>(payload.data()), payload.size()));
  REQUIRE(digest.has_value());
  auto digest_copy = *digest;
  CHECK(update_detail::sha256_bytes_equal(*digest, digest_copy));
  digest_copy[0] ^= 0x01U;
  CHECK_FALSE(update_detail::sha256_bytes_equal(*digest, digest_copy));
}

TEST_CASE("Cross-tool verification of release_sign.py output in C++", "[update][signature]") {
  const std::filesystem::path script =
      std::filesystem::path(__FILE__).parent_path().parent_path() / "scripts" / "release_sign.py";
  REQUIRE(std::filesystem::exists(script));

  const NXDROP_TU::TempDirGuard tmp("nxdrop_sig_xtool");
  const auto priv_pem = tmp.path / "release.pem";
  const auto keys_hpp = tmp.path / "ReleaseKeys.hpp";
  const auto dist_dir = tmp.path / "dist";
  std::filesystem::create_directories(dist_dir);

  const std::string pkg_name = "nxdrop-v0.2.0-linux-x86_64";
  const auto archive_path = dist_dir / (pkg_name + ".tar.zst");
  const auto bin_meta_path = dist_dir / (pkg_name + ".bin.sha256");
  {
    std::ofstream archive_out(archive_path, std::ios::binary);
    archive_out << "fake-zstd-archive-payload";
  }
  {
    std::ofstream meta_out(bin_meta_path, std::ios::binary);
    meta_out << "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 4096\n";
  }

  const auto manifest_path = tmp.path / "RELEASE_MANIFEST.txt";
  const auto sig_path = tmp.path / "RELEASE_MANIFEST.txt.sig";

  const auto r_keygen = update_detail::exec_capture(
      script.string(),
      {"keygen", "--key-id", "ci-test-1", "--private-out", priv_pem.string(), "--header-out", keys_hpp.string()},
      10000);
  REQUIRE(r_keygen.has_value());
  REQUIRE(r_keygen->exited_ok);

  const auto r_manifest = update_detail::exec_capture(script.string(),
                                                      {"manifest", "--tag", "v0.2.0", "--channel", "stable",
                                                       "--published-at", "2026-12-25T20:00:00Z", "--dist-dir",
                                                       dist_dir.string(), "--out", manifest_path.string()},
                                                      10000);
  REQUIRE(r_manifest.has_value());
  REQUIRE(r_manifest->exited_ok);

  const auto r_sign =
      update_detail::exec_capture(script.string(),
                                  {"sign", "--manifest", manifest_path.string(), "--key-id", "ci-test-1",
                                   "--private-key", priv_pem.string(), "--out", sig_path.string()},
                                  10000);
  REQUIRE(r_sign.has_value());
  REQUIRE(r_sign->exited_ok);

  // Extract raw 2592-byte public key from the generated ReleaseKeys.hpp and verify in C++.
  const auto header_text = update_detail::read_small_text_file(keys_hpp.string(), 65536U);
  REQUIRE(header_text.has_value());
  std::vector<std::uint8_t> pub_bytes;
  pub_bytes.reserve(kMlDsa87PublicKeyBytes);
  for (std::size_t pos = header_text->find("0x"); pos != std::string::npos; pos = header_text->find("0x", pos + 4U)) {
    if (pos + 4U > header_text->size()) {
      break;
    }
    const auto byte_val = static_cast<std::uint8_t>(std::stoul(header_text->substr(pos + 2U, 2U), nullptr, 16));
    pub_bytes.push_back(byte_val);
  }
  REQUIRE(pub_bytes.size() == kMlDsa87PublicKeyBytes);

  const auto manifest_text = read_file_to_string(manifest_path.string(), kMaxReleaseManifestBytes);
  const auto sig_text = read_file_to_string(sig_path.string(), kMaxReleaseSigFileBytes);
  REQUIRE(manifest_text.has_value());
  REQUIRE(sig_text.has_value());

  const std::array<TrustedReleaseKey, 1> trusted = {{
      TrustedReleaseKey{
          .key_id = "ci-test-1",
          .algorithm = ReleaseSignatureAlgorithm::MlDsa87,
          .public_key = pub_bytes,
      },
  }};
  const auto verified = update_detail::verify_release_manifest(*manifest_text, *sig_text, trusted);
  REQUIRE(verified.has_value());
  CHECK(verified->tag == "v0.2.0");
  CHECK(verified->channel == UpdateChannel::Stable);
  REQUIRE(verified->artifacts.size() == 1U);
  CHECK(verified->artifacts[0].target == "linux-x86_64");
  CHECK(verified->artifacts[0].binary_size == 4096U);
}

TEST_CASE("Supervisor rejects tampered, untrusted, wrong-target, downgrade, and replay APPLY requests",
          "[update][supervisor][signature]") {
  const NXDROP_TU::TempDirGuard tmp("nxdrop_sup_sec");
  const NXDROP_TU::EphemeralMlDsa87Key key1;
  const NXDROP_TU::EphemeralMlDsa87Key key2;
  const std::vector<OwnedTrustedReleaseKey> trust_key1 = {key1.to_owned("key-1")};
  const std::vector<OwnedTrustedReleaseKey> trust_key2 = {key2.to_owned("key-2")};

  const std::filesystem::path bin_dir = tmp.path / "bin";
  const std::filesystem::path staging_dir = tmp.path / "staging";
  std::filesystem::create_directories(bin_dir);
  std::filesystem::create_directories(staging_dir);
  const std::filesystem::path image_bin = tmp.path / "image_nxdrop";
  const std::filesystem::path preflight_marker = tmp.path / "preflight_ran";
  const std::filesystem::path results_path = tmp.path / "sec_results.txt";

  const std::string v020_worker = std::format(R"(#!/bin/sh
if [ "$1" = "--version" ]; then echo "nxdrop 0.2.0"; exit 0; fi
exec python3 - <<'PY'
import os, socket
fd = int(os.environ['NXDROP_SUPERVISOR_FD'])
staging = os.environ['NXDROP_UPDATE_STAGING_DIR']
sock = socket.socket(fileno=fd)
def rpc(msg):
    sock.sendall(msg.encode())
    return sock.recv(512).decode()
bi = rpc("BOOT_INFO")
assert bi.startswith("OK\n"), bi
def stage(name, bin_data, mf_data, sg_data):
    p = os.path.join(staging, name)
    for suf, data in (("", bin_data), (".manifest", mf_data), (".sig", sg_data)):
        with open(p + suf, "wb") as f:
            f.write(data)
        os.chmod(p + suf, 0o600)
    return p
def load_case(tag):
    base = "{}/case_" + tag
    return (open(base, "rb").read(), open(base + ".manifest", "rb").read(), open(base + ".sig", "rb").read())

# 1. Tampered staged binary must be rejected BEFORE chmod 0755 / preflight.
b, m, s = load_case("tampered_bin")
p = stage("nxdrop.t1", b + b"#tamper\n", m, s)
r = rpc("APPLY\nnxdrop.t1\n0.2.1")
assert r.startswith("ERR\n"), f"expected ERR for tampered bin, got {{r!r}}"
for suf in ("", ".manifest", ".sig"):
    assert not os.path.lexists(p + suf)

# 2. Tampered manifest must be rejected.
b, m, s = load_case("valid_021")
p = stage("nxdrop.t2", b, m + b" ", s)
r = rpc("APPLY\nnxdrop.t2\n0.2.1")
assert r.startswith("ERR\n"), f"expected ERR for tampered manifest, got {{r!r}}"
for suf in ("", ".manifest", ".sig"):
    assert not os.path.lexists(p + suf)

# 3. Untrusted key must be rejected.
b, m, s = load_case("wrong_key")
p = stage("nxdrop.t3", b, m, s)
r = rpc("APPLY\nnxdrop.t3\n0.2.1")
assert r.startswith("ERR\n"), f"expected ERR for wrong key, got {{r!r}}"

# 4. Wrong target (linux-arm64 manifest on linux-x86_64 supervisor) must be rejected.
b, m, s = load_case("wrong_target")
p = stage("nxdrop.t4", b, m, s)
r = rpc("APPLY\nnxdrop.t4\n0.2.1")
assert r.startswith("ERR\n"), f"expected ERR for wrong target, got {{r!r}}"

# 5. Downgrade (0.2.0 -> 0.1.5 signed) must be rejected.
b, m, s = load_case("downgrade")
p = stage("nxdrop.t5", b, m, s)
r = rpc("APPLY\nnxdrop.t5\n0.1.5")
assert r.startswith("ERR\n"), f"expected ERR for downgrade, got {{r!r}}"

# 6. Same-version replay (0.2.0 -> 0.2.0 signed) must be rejected.
b, m, s = load_case("replay")
p = stage("nxdrop.t6", b, m, s)
r = rpc("APPLY\nnxdrop.t6\n0.2.0")
assert r.startswith("ERR\n"), f"expected ERR for replay, got {{r!r}}"

# 7. Oversized staged filename (leaves no room for .manifest) must be rejected.
r = rpc("APPLY\n" + ("a" * 120) + "\n0.2.1")
assert r.startswith("ERR\n"), f"expected ERR for long filename, got {{r!r}}"

with open("{}", "w") as f:
    f.write("ALL_REJECTED\n")
PY
)",
                                              tmp.path.string(), results_path.string());

  REQUIRE(write_file_atomic(image_bin.string(), v020_worker, 0755U).has_value());

  const std::string evil_bin =
      std::format("#!/bin/sh\ntouch \"{}\"\necho \"nxdrop 0.2.1\"\n", preflight_marker.string());
  NXDROP_TU::write_signed_binary(tmp.path / "case_tampered_bin", evil_bin, "0.2.1", key1, "key-1", "linux-x86_64");
  NXDROP_TU::write_signed_binary(tmp.path / "case_valid_021", evil_bin, "0.2.1", key1, "key-1", "linux-x86_64");
  NXDROP_TU::write_signed_binary(tmp.path / "case_wrong_key", evil_bin, "0.2.1", key2, "key-2", "linux-x86_64");
  NXDROP_TU::write_signed_binary(tmp.path / "case_wrong_target", evil_bin, "0.2.1", key1, "key-1", "linux-arm64");
  NXDROP_TU::write_signed_binary(
      tmp.path / "case_downgrade",
      std::format("#!/bin/sh\ntouch \"{}\"\necho \"nxdrop 0.1.5\"\n", preflight_marker.string()), "0.1.5", key1,
      "key-1", "linux-x86_64");
  NXDROP_TU::write_signed_binary(
      tmp.path / "case_replay",
      std::format("#!/bin/sh\ntouch \"{}\"\necho \"nxdrop 0.2.0\"\n", preflight_marker.string()), "0.2.0", key1,
      "key-1", "linux-x86_64");

  const SupervisorOptions opts{
      .image_bin_path = image_bin.string(),
      .update_bin_dir = bin_dir.string(),
      .staging_dir = staging_dir.string(),
      .config_path = {},
      .worker_args = {},
      .trusted_keys_override = trust_key1,
      .target_override = std::string("linux-x86_64"),
  };
  const pid_t sup_pid = ::fork();
  REQUIRE(sup_pid >= 0);
  if (sup_pid == 0) {
    ::_exit(run_supervisor(opts));
  }
  int wstatus = 0;
  REQUIRE(::waitpid(sup_pid, &wstatus, 0) == sup_pid);
  REQUIRE(WIFEXITED(wstatus));
  CHECK(WEXITSTATUS(wstatus) == 0);
  CHECK_FALSE(std::filesystem::exists(preflight_marker));
  const auto res_text = read_file_to_string(results_path.string(), 1024U);
  REQUIRE(res_text.has_value());
  CHECK(*res_text == "ALL_REJECTED\n");
}

TEST_CASE("Supervisor empty key store fails closed and dual-key rotation succeeds", "[update][supervisor][signature]") {
  const NXDROP_TU::TempDirGuard tmp("nxdrop_sup_rot");
  const NXDROP_TU::EphemeralMlDsa87Key key1;
  const NXDROP_TU::EphemeralMlDsa87Key key2;
  const std::vector<OwnedTrustedReleaseKey> trust_only_key2 = {key2.to_owned("key-2")};

  // Part A: empty trusted keys fails closed in supervisor.
  {
    const auto dir = tmp.path / "empty";
    std::filesystem::create_directories(dir / "bin");
    std::filesystem::create_directories(dir / "staging");
    const std::filesystem::path img = dir / "image_nxdrop";
    const std::filesystem::path payload = dir / "payload_020";
    const std::string p_script =
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"nxdrop 0.2.0\"; exit 0; fi\nexit 0\n";
    NXDROP_TU::write_signed_binary(payload, p_script, "0.2.0", key1, "key-1", "linux-x86_64", 0600U);

    const std::string img_script = std::format(R"(#!/bin/sh
if [ "$1" = "--version" ]; then echo "nxdrop 0.1.2"; exit 0; fi
exec python3 - <<'PY'
import os, shutil, socket
fd = int(os.environ['NXDROP_SUPERVISOR_FD'])
staging = os.environ['NXDROP_UPDATE_STAGING_DIR']
sock = socket.socket(fileno=fd)
def rpc(msg):
    sock.sendall(msg.encode())
    return sock.recv(512).decode()
bi = rpc("BOOT_INFO")
assert "self-update signing keys are not configured in this build" in bi, f"bad bi: {{bi!r}}"
staged = os.path.join(staging, "nxdrop.empty.1")
for suf in ("", ".manifest", ".sig"):
    shutil.copyfile("{}" + suf, staged + suf)
    os.chmod(staged + suf, 0o600)
r = rpc("APPLY\nnxdrop.empty.1\n0.2.0")
assert r.startswith("ERR\n") and "signing keys" in r, f"expected signing key error, got {{r!r}}"
PY
)",
                                               payload.string());
    REQUIRE(write_file_atomic(img.string(), img_script, 0755U).has_value());

    const SupervisorOptions opts{
        .image_bin_path = img.string(),
        .update_bin_dir = (dir / "bin").string(),
        .staging_dir = (dir / "staging").string(),
        .config_path = {},
        .worker_args = {},
        .trusted_keys_override = std::vector<OwnedTrustedReleaseKey>{},
        .target_override = std::string("linux-x86_64"),
    };
    const pid_t sup_pid = ::fork();
    REQUIRE(sup_pid >= 0);
    if (sup_pid == 0) {
      ::_exit(run_supervisor(opts));
    }
    int wstatus = 0;
    REQUIRE(::waitpid(sup_pid, &wstatus, 0) == sup_pid);
    REQUIRE(WIFEXITED(wstatus));
    CHECK(WEXITSTATUS(wstatus) == 0);
  }

  // Part B: dual-key signed manifest (key-1 + key-2) accepted when supervisor trusts only key-2.
  {
    const auto dir = tmp.path / "rotate";
    std::filesystem::create_directories(dir / "bin");
    std::filesystem::create_directories(dir / "staging");
    const std::filesystem::path img = dir / "image_nxdrop";
    const std::filesystem::path marker = dir / "rotated_ok";
    const std::string v020_script = std::format(R"(#!/bin/sh
if [ "$1" = "--version" ]; then echo "nxdrop 0.2.0"; exit 0; fi
exec python3 - <<'PY'
import os, socket
fd = int(os.environ['NXDROP_SUPERVISOR_FD'])
sock = socket.socket(fileno=fd)
sock.sendall(b"HEALTHY")
assert sock.recv(512).decode() == "OK"
with open("{}", "w") as f:
    f.write("OK\n")
PY
)",
                                                marker.string());
    const std::string manifest = NXDROP_TU::make_manifest_for_artifact(
        "0.2.0", "linux-x86_64", "nxdrop-v0.2.0-linux-x86_64.tar.zst", v020_script, v020_script);
    const std::string dual_sig = NXDROP_TU::make_dual_sig_file(manifest, key1, "key-1", key2, "key-2");
    const std::filesystem::path payload = dir / "payload_rot";
    REQUIRE(write_file_atomic(payload.string(), v020_script, 0600U).has_value());
    REQUIRE(write_file_atomic(payload.string() + ".manifest", manifest, 0600U).has_value());
    REQUIRE(write_file_atomic(payload.string() + ".sig", dual_sig, 0600U).has_value());

    const std::string img_script = std::format(R"(#!/bin/sh
if [ "$1" = "--version" ]; then echo "nxdrop 0.1.2"; exit 0; fi
exec python3 - <<'PY'
import os, shutil, socket
fd = int(os.environ['NXDROP_SUPERVISOR_FD'])
staging = os.environ['NXDROP_UPDATE_STAGING_DIR']
sock = socket.socket(fileno=fd)
def rpc(msg):
    sock.sendall(msg.encode())
    return sock.recv(512).decode()
staged = os.path.join(staging, "nxdrop.rot.1")
for suf in ("", ".manifest", ".sig"):
    shutil.copyfile("{}" + suf, staged + suf)
    os.chmod(staged + suf, 0o600)
r = rpc("APPLY\nnxdrop.rot.1\n0.2.0")
assert r == "OK", f"expected OK for dual-key rotation, got {{r!r}}"
PY
)",
                                               payload.string());
    REQUIRE(write_file_atomic(img.string(), img_script, 0755U).has_value());

    const SupervisorOptions opts{
        .image_bin_path = img.string(),
        .update_bin_dir = (dir / "bin").string(),
        .staging_dir = (dir / "staging").string(),
        .config_path = {},
        .worker_args = {},
        .trusted_keys_override = trust_only_key2,
        .target_override = std::string("linux-x86_64"),
    };
    const pid_t sup_pid = ::fork();
    REQUIRE(sup_pid >= 0);
    if (sup_pid == 0) {
      ::_exit(run_supervisor(opts));
    }
    int wstatus = 0;
    REQUIRE(::waitpid(sup_pid, &wstatus, 0) == sup_pid);
    REQUIRE(WIFEXITED(wstatus));
    CHECK(WEXITSTATUS(wstatus) == 0);
    CHECK(std::filesystem::exists(marker));
    CHECK(std::filesystem::exists(dir / "bin" / "nxdrop"));
    CHECK(std::filesystem::exists(dir / "bin" / "nxdrop.manifest"));
    CHECK(std::filesystem::exists(dir / "bin" / "nxdrop.sig"));
  }
}

TEST_CASE("Supervisor rollback verification rejects tampered backup and swaps managed metadata",
          "[update][supervisor][signature]") {
  const NXDROP_TU::TempDirGuard tmp("nxdrop_sup_rbsec");
  const NXDROP_TU::EphemeralMlDsa87Key key;
  const std::vector<OwnedTrustedReleaseKey> trusted = {key.to_owned("key-1")};

  // Part A: tampered nxdrop.prev rejected without executing prev_bin.
  {
    const auto dir = tmp.path / "tampered_prev";
    std::filesystem::create_directories(dir / "bin");
    std::filesystem::create_directories(dir / "staging");
    const std::filesystem::path img = dir / "image_nxdrop";
    const std::filesystem::path prev_exec_marker = dir / "prev_executed";
    const std::filesystem::path result_path = dir / "rb_res.txt";

    const std::string img_script = std::format(R"(#!/bin/sh
if [ "$1" = "--version" ]; then echo "nxdrop 0.2.0"; exit 0; fi
exec python3 - <<'PY'
import os, socket
fd = int(os.environ['NXDROP_SUPERVISOR_FD'])
sock = socket.socket(fileno=fd)
def rpc(msg):
    sock.sendall(msg.encode())
    return sock.recv(512).decode()
bi = rpc("BOOT_INFO")
assert bi.startswith("OK\n0\t"), f"tampered prev must not be advertised as rollback_available: {{bi!r}}"
r = rpc("ROLLBACK")
assert r.startswith("ERR\n"), f"expected ERR for tampered prev rollback, got {{r!r}}"
with open("{}", "w") as f:
    f.write("RB_REJECTED\n")
PY
)",
                                               result_path.string());
    REQUIRE(write_file_atomic(img.string(), img_script, 0755U).has_value());

    const std::string evil_prev =
        std::format("#!/bin/sh\ntouch \"{}\"\necho \"nxdrop 0.1.5\"\n", prev_exec_marker.string());
    NXDROP_TU::write_signed_binary(dir / "bin" / "nxdrop.prev", evil_prev, "0.1.5", key, "key-1", "linux-x86_64");
    REQUIRE(write_file_atomic((dir / "bin" / "nxdrop.prev").string(), evil_prev + "#tamper\n", 0755U).has_value());

    const SupervisorOptions opts{
        .image_bin_path = img.string(),
        .update_bin_dir = (dir / "bin").string(),
        .staging_dir = (dir / "staging").string(),
        .config_path = {},
        .worker_args = {},
        .trusted_keys_override = trusted,
        .target_override = std::string("linux-x86_64"),
    };
    const pid_t sup_pid = ::fork();
    REQUIRE(sup_pid >= 0);
    if (sup_pid == 0) {
      ::_exit(run_supervisor(opts));
    }
    int wstatus = 0;
    REQUIRE(::waitpid(sup_pid, &wstatus, 0) == sup_pid);
    REQUIRE(WIFEXITED(wstatus));
    CHECK(WEXITSTATUS(wstatus) == 0);
    CHECK_FALSE(std::filesystem::exists(prev_exec_marker));
    const auto res_text = read_file_to_string(result_path.string(), 1024U);
    REQUIRE(res_text.has_value());
    CHECK(*res_text == "RB_REJECTED\n");
  }

  // Part B: valid managed-to-managed rollback swaps both binary and .manifest/.sig.
  {
    const auto dir = tmp.path / "managed_swap";
    std::filesystem::create_directories(dir / "bin");
    std::filesystem::create_directories(dir / "staging");
    const std::filesystem::path img = dir / "image_nxdrop";
    const std::filesystem::path report = dir / "swap_report.txt";

    REQUIRE(write_file_atomic(img.string(), "#!/bin/sh\necho \"nxdrop 0.1.0\"\n", 0755U).has_value());

    const std::string v030_script = std::format(R"(#!/bin/sh
if [ "$1" = "--version" ]; then echo "nxdrop 0.3.0"; exit 0; fi
exec python3 - <<'PY'
import os, socket
fd = int(os.environ['NXDROP_SUPERVISOR_FD'])
sock = socket.socket(fileno=fd)
def rpc(msg):
    sock.sendall(msg.encode())
    return sock.recv(512).decode()
bi = rpc("BOOT_INFO")
assert bi.startswith("OK\n1\t0.2.0\t"), f"expected rollback_version 0.2.0, got {{bi!r}}"
assert rpc("ROLLBACK") == "OK"
with open("{}", "a") as f:
    f.write("V030_RB\n")
PY
)",
                                                report.string());
    const std::string v020_script = std::format(R"(#!/bin/sh
if [ "$1" = "--version" ]; then echo "nxdrop 0.2.0"; exit 0; fi
exec python3 - <<'PY'
import os, socket
fd = int(os.environ['NXDROP_SUPERVISOR_FD'])
sock = socket.socket(fileno=fd)
def rpc(msg):
    sock.sendall(msg.encode())
    return sock.recv(512).decode()
bi = rpc("BOOT_INFO")
assert bi.startswith("OK\n1\t0.3.0\t"), f"expected rollback_version 0.3.0 after swap, got {{bi!r}}"
with open("{}", "a") as f:
    f.write("V020_BOOT\n")
PY
)",
                                                report.string());

    NXDROP_TU::write_signed_binary(dir / "bin" / "nxdrop", v030_script, "0.3.0", key, "key-1", "linux-x86_64");
    NXDROP_TU::write_signed_binary(dir / "bin" / "nxdrop.prev", v020_script, "0.2.0", key, "key-1", "linux-x86_64");

    const SupervisorOptions opts{
        .image_bin_path = img.string(),
        .update_bin_dir = (dir / "bin").string(),
        .staging_dir = (dir / "staging").string(),
        .config_path = {},
        .worker_args = {},
        .trusted_keys_override = trusted,
        .target_override = std::string("linux-x86_64"),
    };
    const pid_t sup_pid = ::fork();
    REQUIRE(sup_pid >= 0);
    if (sup_pid == 0) {
      ::_exit(run_supervisor(opts));
    }
    int wstatus = 0;
    REQUIRE(::waitpid(sup_pid, &wstatus, 0) == sup_pid);
    REQUIRE(WIFEXITED(wstatus));
    CHECK(WEXITSTATUS(wstatus) == 0);

    const auto rep = read_file_to_string(report.string(), 1024U);
    REQUIRE(rep.has_value());
    CHECK(*rep == "V030_RB\nV020_BOOT\n");

    const auto cur_mf = read_file_to_string((dir / "bin" / "nxdrop.manifest").string(), 4096U);
    const auto prev_mf = read_file_to_string((dir / "bin" / "nxdrop.prev.manifest").string(), 4096U);
    REQUIRE(cur_mf.has_value());
    REQUIRE(prev_mf.has_value());
    CHECK(cur_mf->contains("version=0.2.0\n"));
    CHECK(prev_mf->contains("version=0.3.0\n"));
  }
}

TEST_CASE("Worker fails closed with empty keys and refuses decompression on bad signature or archive hash",
          "[update][signature]") {
  const NXDROP_TU::TempDirGuard tmp("nxdrop_upd_sig_fail");
  const NXDROP_TU::EphemeralMlDsa87Key key1;
  const NXDROP_TU::EphemeralMlDsa87Key key2;
  const std::filesystem::path bin_dir = tmp.path / "bin";
  const std::filesystem::path staging_dir = tmp.path / "staging";
  std::filesystem::create_directories(bin_dir);
  std::filesystem::create_directories(staging_dir);

  const std::string pkg_name = "nxdrop-v0.2.0-linux-x86_64";
  const std::string archive_name = pkg_name + ".tar.zst";
  const std::string fake_bin = "#!/bin/sh\necho \"nxdrop 0.2.0\"\n";
  const std::string not_zstd = "not-a-valid-zstd-archive-payload";
  std::atomic<bool> archive_downloaded{false};
  std::string served_archive = not_zstd + "X";
  const std::string served_manifest =
      NXDROP_TU::make_manifest_for_artifact("0.2.0", "linux-x86_64", archive_name, not_zstd, fake_bin);
  const std::string served_sig = NXDROP_TU::make_sig_file(served_manifest, key1, "key-1");

  httplib::Server svr;
  const int port = svr.bind_to_any_port("127.0.0.1");
  REQUIRE(port > 0);
  const std::string base_url = std::format("http://127.0.0.1:{}", port);

  svr.Get("/releases", [&](const httplib::Request &, httplib::Response &res) {
    const std::string body = std::format(
        R"([{{"tag_name":"v0.2.0","draft":false,"prerelease":false,"html_url":"https://github.com/R-Goc/nxdrop/releases/tag/v0.2.0","published_at":"2026-02-01T00:00:00Z","assets":[{{"name":"{}","browser_download_url":"{}/dl/{}"}},{{"name":"RELEASE_MANIFEST.txt","browser_download_url":"{}/dl/RELEASE_MANIFEST.txt"}},{{"name":"RELEASE_MANIFEST.txt.sig","browser_download_url":"{}/dl/RELEASE_MANIFEST.txt.sig"}}]}}])",
        archive_name, base_url, archive_name, base_url, base_url);
    res.set_content(body, "application/json");
  });
  svr.Get("/dl/" + archive_name, [&](const httplib::Request &, httplib::Response &res) {
    archive_downloaded.store(true);
    res.set_content(served_archive, "application/octet-stream");
  });
  svr.Get("/dl/RELEASE_MANIFEST.txt",
          [&](const httplib::Request &, httplib::Response &res) { res.set_content(served_manifest, "text/plain"); });
  svr.Get("/dl/RELEASE_MANIFEST.txt.sig",
          [&](const httplib::Request &, httplib::Response &res) { res.set_content(served_sig, "text/plain"); });
  std::thread server_thread([&] { svr.listen_after_bind(); });

  std::array<int, 2> fds{-1, -1};
  REQUIRE(::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, fds.data()) == 0);
  auto client_res = SupervisorClient::from_fd(fds[1]);
  REQUIRE(client_res.has_value());
  SupervisorClient client = std::move(*client_res);
  const int peer_fd = fds[0];

  std::thread mock_sup([&] {
    std::array<char, kMaxSupervisorWireBytes + 1U> buf{};
    for (;;) {
      const ssize_t n = ::recv(peer_fd, buf.data(), buf.size(), 0);
      if (n <= 0) {
        break;
      }
      const auto req =
          supervisor_detail::parse_supervisor_request(std::string_view(buf.data(), static_cast<std::size_t>(n)));
      REQUIRE(req.has_value());
      SupervisorResponse resp{};
      resp.ok = true;
      if (req->cmd == SupervisorCommand::BootInfo) {
        resp.payload = supervisor_detail::format_boot_info_payload(SupervisorBootInfo{
            .rollback_available = false,
            .rollback_version = {},
            .last_rollback_reason = {},
            .staging_dir = staging_dir.string(),
            .update_bin_dir = bin_dir.string(),
            .apply_disabled_reason = {},
        });
      }
      const std::string out = supervisor_detail::format_supervisor_response(resp);
      (void)::send(peer_fd, out.data(), out.size(), MSG_NOSIGNAL);
    }
  });

  // 1. Empty trusted key store rejects apply_async immediately.
  {
    SelfUpdateTestHooks hooks{};
    hooks.releases_url_override = base_url + "/releases";
    hooks.allow_insecure_http_for_test = true;
    hooks.allow_any_host_and_private_ip_for_test = true;
    hooks.current_version_override = "0.1.2";
    hooks.target_override = "linux-x86_64";
    hooks.disable_env_override = false;
    hooks.trusted_keys_override = std::vector<OwnedTrustedReleaseKey>{};

    SelfUpdater updater(UpdatesConfig{}, {}, {}, hooks, &client);
    REQUIRE(updater.check_for_updates().has_value());
    const auto res = updater.apply_async();
    CHECK(res.outcome == UpdateActionResult::Outcome::Rejected);
    CHECK(res.error == "self-update signing keys are not configured in this build");
    CHECK_FALSE(archive_downloaded.load());
  }

  // 2. Signature failure stops before archive download or decompression.
  {
    SelfUpdateTestHooks hooks{};
    hooks.releases_url_override = base_url + "/releases";
    hooks.allow_insecure_http_for_test = true;
    hooks.allow_any_host_and_private_ip_for_test = true;
    hooks.current_version_override = "0.1.2";
    hooks.target_override = "linux-x86_64";
    hooks.disable_env_override = false;
    hooks.trusted_keys_override = std::vector<OwnedTrustedReleaseKey>{key2.to_owned("key-2")};

    SelfUpdater updater(UpdatesConfig{}, {}, {}, hooks, &client);
    REQUIRE(updater.check_for_updates().has_value());
    const auto res = updater.apply_async();
    REQUIRE(res.outcome == UpdateActionResult::Outcome::Accepted);
    REQUIRE(NXDROP_TU::wait_until_terminal(updater));
    updater.stop();
    CHECK(updater.status().state == UpdateState::Error);
    CHECK_FALSE(archive_downloaded.load());
  }

  // 3. Valid signature but wrong archive SHA-256 (same length) fails before zstd decompression.
  {
    served_archive = not_zstd;
    served_archive[0] ^= 0x01;
    SelfUpdateTestHooks hooks{};
    hooks.releases_url_override = base_url + "/releases";
    hooks.allow_insecure_http_for_test = true;
    hooks.allow_any_host_and_private_ip_for_test = true;
    hooks.current_version_override = "0.1.2";
    hooks.target_override = "linux-x86_64";
    hooks.disable_env_override = false;
    hooks.trusted_keys_override = std::vector<OwnedTrustedReleaseKey>{key1.to_owned("key-1")};

    SelfUpdater updater(UpdatesConfig{}, {}, {}, hooks, &client);
    REQUIRE(updater.check_for_updates().has_value());
    const auto res = updater.apply_async();
    REQUIRE(res.outcome == UpdateActionResult::Outcome::Accepted);
    REQUIRE(NXDROP_TU::wait_until_terminal(updater));
    updater.stop();
    CHECK(archive_downloaded.load());
    CHECK(updater.status().state == UpdateState::Error);
    CHECK(updater.status().error.contains("SHA-256 checksum mismatch for downloaded release archive"));
  }

  ::shutdown(peer_fd, SHUT_RDWR);
  mock_sup.join();
  ::close(peer_fd);
  svr.stop();
  server_thread.join();
}
