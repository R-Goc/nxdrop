// SPDX-License-Identifier: BSD-3-Clause

#include <catch2/catch_test_macros.hpp>

#include <admin/AdminServer.hpp>
#include <arpa/inet.h>
#include <array>
#include <chrono>
#include <common/FileUtil.hpp>
#include <config/Config.hpp>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <format>
#include <httplib.h>
#include <netinet/in.h>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <update/SelfUpdater.hpp>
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

TEST_CASE("Full end-to-end self-update, execv restart, and manual rollback", "[update][integration]") {
  const NXDROP_TU::TempDirGuard tmp("nxdrop_upd_e2e");
  const std::string bin_dir = (tmp.path / "bin").string();
  std::filesystem::create_directories(bin_dir);
  const std::string target_bin = (std::filesystem::path(bin_dir) / "nxdrop").string();
  const std::string prev_bin = (std::filesystem::path(bin_dir) / "nxdrop.prev").string();
  const std::string pending_marker = (std::filesystem::path(bin_dir) / "pending_update").string();
  const std::string pid_report = (tmp.path / "exec_report.txt").string();
  const std::string config_path = (tmp.path / "config.toml").string();

  REQUIRE(write_file_atomic(
              config_path, "[server]\nlisten_udp = \"127.0.0.1:5353\"\n[upstreams]\nservers = [\"udp://1.1.1.1:53\"]\n",
              0644U)
              .has_value());

  const std::string old_script = "#!/bin/sh\n"
                                 "if [ \"$1\" = \"--version\" ]; then echo \"nxdrop 0.1.2\"; exit 0; fi\n"
                                 "if [ \"$3\" = \"--validate-config\" ]; then exit 0; fi\n"
                                 "exit 0\n";
  REQUIRE(write_file_atomic(target_bin, old_script, 0755U).has_value());

  const std::string new_script =
      std::format("#!/bin/sh\n"
                  "if [ \"$1\" = \"--version\" ]; then echo \"nxdrop 0.2.0\"; exit 0; fi\n"
                  "if [ \"$3\" = \"--validate-config\" ]; then exit 0; fi\n"
                  "printf '%s %s\\n' \"$$\" \"$(test -f '{}' && echo had_pending || echo no_pending)\" > '{}'\n"
                  "rm -f '{}'\n"
                  "exit 0\n",
                  pending_marker, pid_report, pending_marker);

  const std::string pkg_name = "nxdrop-v0.2.0-linux-x86_64";
  const std::string archive_name = pkg_name + ".tar.zst";
  std::string tar;
  NXDROP_TU::append_tar_entry(tar, pkg_name + "/nxdrop", new_script, '0');
  NXDROP_TU::finish_tar(tar);
  const std::string archive_bytes = NXDROP_TU::zstd_compress(tar);
  const auto sha_res = update_detail::compute_sha256_hex(archive_bytes);
  REQUIRE(sha_res.has_value());
  const std::string sums_bytes = *sha_res + "  " + archive_name + "\n";

  httplib::Server svr;
  const int port = svr.bind_to_any_port("127.0.0.1");
  REQUIRE(port > 0);
  const std::string base_url = std::format("http://127.0.0.1:{}", port);

  svr.Get("/releases", [&](const httplib::Request &, httplib::Response &res) {
    const std::string body = std::format(
        R"([{{"tag_name":"v0.2.0","draft":false,"prerelease":false,"html_url":"https://github.com/R-Goc/nxdrop/releases/tag/v0.2.0","published_at":"2026-02-01T00:00:00Z","assets":[{{"name":"{}","browser_download_url":"{}/dl/{}"}},{{"name":"SHA256SUMS.txt","browser_download_url":"{}/dl/SHA256SUMS.txt"}}]}}])",
        archive_name, base_url, archive_name, base_url);
    res.set_content(body, "application/json");
  });
  svr.Get("/dl/" + archive_name, [&](const httplib::Request &, httplib::Response &res) {
    res.set_content(archive_bytes, "application/octet-stream");
  });
  svr.Get("/dl/SHA256SUMS.txt",
          [&](const httplib::Request &, httplib::Response &res) { res.set_content(sums_bytes, "text/plain"); });
  std::thread server_thread([&] { svr.listen_after_bind(); });

  // Run apply in the parent process (TSan-safe: no threads created after fork),
  // then fork a child solely to execv() the staged replacement and verify same PID.
  std::string restart_target;
  {
    SelfUpdateTestHooks hooks{};
    hooks.releases_url_override = base_url + "/releases";
    hooks.allow_insecure_http_for_test = true;
    hooks.allow_any_host_and_private_ip_for_test = true;
    hooks.current_version_override = "0.1.2";
    hooks.target_override = "linux-x86_64";
    hooks.bin_dir_override = bin_dir;
    hooks.config_path_override = config_path;
    hooks.disable_env_override = false;

    SelfUpdater updater(UpdatesConfig{}, config_path, [&](const std::string &path) { restart_target = path; }, hooks);
    REQUIRE(updater.check_for_updates().has_value());
    const auto applied = updater.apply_async();
    REQUIRE(applied.outcome == UpdateActionResult::Outcome::Accepted);
    REQUIRE(NXDROP_TU::wait_until_terminal(updater));
    updater.stop();
    REQUIRE(updater.status().state == UpdateState::Restarting);
    REQUIRE_FALSE(restart_target.empty());
  }

  const pid_t child = ::fork();
  REQUIRE(child >= 0);
  if (child == 0) {
    std::array<char *, 2> argv{restart_target.data(), nullptr};
    ::execv(restart_target.c_str(), argv.data());
    ::_exit(14);
  }

  int wstatus = 0;
  REQUIRE(::waitpid(child, &wstatus, 0) == child);
  REQUIRE(WIFEXITED(wstatus));
  CHECK(WEXITSTATUS(wstatus) == 0);

  const auto report = read_file_to_string(pid_report, 1024U);
  REQUIRE(report.has_value());
  CHECK(*report == std::format("{} had_pending\n", child));
  CHECK_FALSE(std::filesystem::exists(pending_marker));
  CHECK(std::filesystem::exists(prev_bin));

  // Verify manual rollback swaps target_bin <-> prev_bin cleanly.
  {
    SelfUpdateTestHooks hooks{};
    hooks.current_version_override = "0.2.0";
    hooks.target_override = "linux-x86_64";
    hooks.bin_dir_override = bin_dir;
    hooks.config_path_override = config_path;
    hooks.disable_env_override = false;

    std::string rb_exec_path;
    SelfUpdater updater(UpdatesConfig{}, config_path, [&](const std::string &path) { rb_exec_path = path; }, hooks);
    const auto st = updater.status();
    CHECK(st.rollback_available);
    CHECK(st.rollback_version == "0.1.2");

    const auto rb = updater.rollback_async();
    REQUIRE(rb.outcome == UpdateActionResult::Outcome::Accepted);
    REQUIRE(NXDROP_TU::wait_until_terminal(updater));
    updater.stop();
    CHECK(updater.status().state == UpdateState::Restarting);
    CHECK(rb_exec_path == target_bin);

    const auto restored_content = read_file_to_string(target_bin, 4096U);
    REQUIRE(restored_content.has_value());
    CHECK(restored_content->contains("nxdrop 0.1.2"));
    const auto swapped_prev = read_file_to_string(prev_bin, 4096U);
    REQUIRE(swapped_prev.has_value());
    CHECK(swapped_prev->contains("nxdrop 0.2.0"));
  }

  // Verify AdminServer routes & version-free /api/auth/status
  {
    SelfUpdateTestHooks hooks{};
    hooks.releases_url_override = base_url + "/releases";
    hooks.allow_insecure_http_for_test = true;
    hooks.allow_any_host_and_private_ip_for_test = true;
    hooks.current_version_override = "0.1.2";
    hooks.target_override = "linux-x86_64";
    hooks.bin_dir_override = bin_dir;
    hooks.config_path_override = config_path;
    hooks.disable_env_override = false;

    SelfUpdater updater(UpdatesConfig{}, config_path, {}, hooks);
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

  svr.stop();
  server_thread.join();
}
