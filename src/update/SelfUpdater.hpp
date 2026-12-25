// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <atomic>
#include <common/Result.hpp>
#include <compare>
#include <condition_variable>
#include <config/Config.hpp>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <vector>

namespace nxdrop {

class SupervisorClient;

inline constexpr std::string_view kUpdateRepoSlug = "R-Goc/nxdrop";
inline constexpr std::string_view kDefaultReleasesApiUrl =
    "https://api.github.com/repos/R-Goc/nxdrop/releases?per_page=20";
inline constexpr std::size_t kMaxReleasesJsonBytes = std::size_t{1} * 1024U * 1024U;
inline constexpr std::size_t kMaxSha256SumsBytes = std::size_t{128} * 1024U;
inline constexpr std::size_t kMaxArchiveCompressedBytes = std::size_t{32} * 1024U * 1024U;
inline constexpr std::size_t kMaxArchiveDecompressedBytes = std::size_t{64} * 1024U * 1024U;
inline constexpr int kMaxUpdateRedirects = 5;
inline constexpr int kMaxUpdateJsonDepth = 16;

struct SemVer {
  std::uint64_t major{0};
  std::uint64_t minor{0};
  std::uint64_t patch{0};
  std::vector<std::string> prerelease;

  bool operator==(const SemVer &) const = default;
  std::strong_ordering operator<=>(const SemVer &other) const noexcept;
};

[[nodiscard]] std::strong_ordering compare_semver(const SemVer &a, const SemVer &b) noexcept;
[[nodiscard]] std::optional<SemVer> parse_semver(std::string_view text);
[[nodiscard]] std::string format_semver(const SemVer &v);

struct ReleaseAsset {
  std::string name;
  std::string download_url;

  bool operator==(const ReleaseAsset &) const = default;
};

struct ReleaseInfo {
  std::string tag_name;
  SemVer version{};
  bool prerelease{false};
  bool draft{false};
  std::string html_url;
  std::string published_at;
  std::vector<ReleaseAsset> assets;
};

enum class UpdateState : std::uint8_t {
  Idle,
  Checking,
  Downloading,
  Verifying,
  Preflight,
  Restarting,
  Error,
};

[[nodiscard]] constexpr std::string_view update_state_name(UpdateState state) noexcept {
  switch (state) {
  case UpdateState::Idle:
    return "idle";
  case UpdateState::Checking:
    return "checking";
  case UpdateState::Downloading:
    return "downloading";
  case UpdateState::Verifying:
    return "verifying";
  case UpdateState::Preflight:
    return "preflight";
  case UpdateState::Restarting:
    return "restarting";
  case UpdateState::Error:
    return "error";
  }
  return "idle";
}

enum class InstallMode : std::uint8_t {
  ManagedDir,
  InPlaceExe,
  CheckOnly,
};

[[nodiscard]] constexpr std::string_view install_mode_name(InstallMode mode) noexcept {
  switch (mode) {
  case InstallMode::ManagedDir:
    return "managed_dir";
  case InstallMode::InPlaceExe:
    return "in_place_exe";
  case InstallMode::CheckOnly:
    return "check_only";
  }
  return "check_only";
}

struct UpdateInstallTarget {
  InstallMode mode{InstallMode::CheckOnly};
  std::string bin_dir;
  std::string target_path;
  std::string prev_path;
  std::string pending_marker_path;
  std::string rollback_reason_path;
  std::string disabled_reason;
};

struct UpdateStatusSnapshot {
  std::int64_t last_check_ms{0};
  std::string current_version;
  std::string target;
  std::string apply_disabled_reason;
  std::string stage_message;
  std::string error;
  std::string latest_version;
  std::string latest_tag;
  std::string latest_html_url;
  std::string latest_published_at;
  std::string rollback_version;
  std::string last_rollback_reason;
  std::uint32_t check_interval_secs{86400};
  UpdateChannel channel{UpdateChannel::Stable};
  bool auto_check{false};
  bool allow_self_update{true};
  InstallMode install_mode{InstallMode::CheckOnly};
  bool apply_supported{false};
  UpdateState state{UpdateState::Idle};
  bool update_available{false};
  bool latest_prerelease{false};
  bool rollback_available{false};
};

[[nodiscard]] std::string format_update_status_json(const UpdateStatusSnapshot &snap);

struct UpdateActionResult {
  enum class Outcome : std::uint8_t {
    Accepted,
    Busy,
    Rejected,
  };

  Outcome outcome{Outcome::Rejected};
  std::string error;
  UpdateStatusSnapshot snapshot{};
};

// Internal C++-only test hooks; never exposed in config.toml or HTTP API.
struct SelfUpdateTestHooks {
  std::optional<std::string> releases_url_override;
  bool allow_insecure_http_for_test{false};
  bool allow_any_host_and_private_ip_for_test{false};
  std::optional<std::string> current_version_override;
  std::optional<std::string> target_override;
  std::optional<std::string> exe_path_override;
  std::optional<std::string> bin_dir_override;
  std::optional<std::string> config_path_override;
  std::optional<bool> disable_env_override;
};

// Pure parsers and validators exposed for unit tests and fuzzers.
namespace update_detail {

[[nodiscard]] Result<std::vector<ReleaseInfo>> parse_releases_json(std::string_view json);
[[nodiscard]] std::optional<ReleaseInfo> select_best_release(const std::vector<ReleaseInfo> &releases,
                                                             UpdateChannel channel);
[[nodiscard]] const ReleaseAsset *find_release_asset(const ReleaseInfo &release, std::string_view name) noexcept;
[[nodiscard]] Result<std::string> parse_sha256sums(std::string_view text, std::string_view expected_filename);
[[nodiscard]] Result<std::string> compute_sha256_hex(std::string_view data);
[[nodiscard]] Result<std::string> extract_binary_from_tar(std::string_view tar_bytes,
                                                          std::string_view expected_member_path,
                                                          std::size_t max_bytes = kMaxArchiveDecompressedBytes);
[[nodiscard]] Result<std::string>
extract_binary_from_tar_zst(std::string_view compressed, std::string_view expected_member_path,
                            std::size_t max_compressed = kMaxArchiveCompressedBytes,
                            std::size_t max_decompressed = kMaxArchiveDecompressedBytes);
[[nodiscard]] bool is_allowed_update_host(std::string_view host) noexcept;
[[nodiscard]] bool is_blocked_ip_for_update(const sockaddr *sa) noexcept;
[[nodiscard]] Status validate_update_url(std::string_view url, bool allow_insecure_http = false,
                                         bool allow_any_host = false);
[[nodiscard]] UpdateInstallTarget
resolve_install_target(bool allow_self_update, std::string_view target,
                       std::optional<bool> disable_env_override = std::nullopt,
                       std::optional<std::string_view> bin_dir_override = std::nullopt,
                       std::optional<std::string_view> exe_path_override = std::nullopt);

struct ExecResult {
  bool exited_ok{false};
  bool timed_out{false};
  int exit_code{-1};
  std::string output;
};

[[nodiscard]] bool is_safe_abs_path(std::string_view path) noexcept;
[[nodiscard]] bool is_dir_writable_and_exec(std::string_view dir, std::string &reason_out);
[[nodiscard]] std::string read_self_exe_path();
void fsync_parent_dir(std::string_view path) noexcept;
[[nodiscard]] std::string make_unique_tmp_path(const std::string &base, std::string_view tag);
[[nodiscard]] Status copy_file_atomic(const std::string &src_path, const std::string &dst_path, std::uint32_t mode);
[[nodiscard]] Result<ExecResult> exec_capture(const std::string &bin_path, const std::vector<std::string> &args,
                                              int timeout_ms);
[[nodiscard]] Status run_preflight(const std::string &binary_path, const std::string &config_path,
                                   const std::optional<SemVer> &expected_version,
                                   std::optional<SemVer> *out_detected_version);
[[nodiscard]] std::optional<std::string> read_small_text_file(const std::string &path, std::size_t max_bytes = 4096U);

} // namespace update_detail

class SelfUpdater {
public:
  using RestartCallback = std::function<void(const std::string &exec_path)>;

  SelfUpdater(UpdatesConfig initial_cfg, std::string config_path, RestartCallback on_request_restart = {},
              SelfUpdateTestHooks test_hooks = {}, SupervisorClient *supervisor = nullptr);
  ~SelfUpdater();

  SelfUpdater(const SelfUpdater &) = delete;
  SelfUpdater &operator=(const SelfUpdater &) = delete;
  SelfUpdater(SelfUpdater &&) = delete;
  SelfUpdater &operator=(SelfUpdater &&) = delete;

  void apply_config(const UpdatesConfig &cfg);
  void mark_startup_healthy();
  void stop();

  [[nodiscard]] UpdateStatusSnapshot status() const;
  [[nodiscard]] std::string staging_dir() const;
  [[nodiscard]] std::string update_bin_dir() const;
  [[nodiscard]] std::string rollback_reason_path() const;
  [[nodiscard]] Result<UpdateStatusSnapshot> check_for_updates();
  [[nodiscard]] UpdateActionResult apply_async();
  [[nodiscard]] UpdateActionResult rollback_async();

private:
  void refresh_install_state_locked();
  void join_worker_if_finished_locked();
  void set_error_locked(std::string message);
  void run_apply_worker(const std::string &archive_url, const std::string &sums_url,
                        const std::string &archive_filename, const std::string &pkg_name,
                        const SemVer &expected_version, const std::string &staging_dir, const std::string &target_path);
  void run_rollback_worker(const std::string &target_path);
  [[nodiscard]] Result<std::string> fetch_url(std::string_view url, std::size_t max_bytes,
                                              std::string_view accept_header) const;
  [[nodiscard]] bool is_stop_requested() const noexcept { return stop_requested_.load(std::memory_order_acquire); }

  mutable std::mutex mu_;
  UpdatesConfig cfg_{};
  std::string config_path_;
  std::string current_version_str_;
  std::optional<SemVer> current_semver_;
  std::string target_;
  UpdateInstallTarget install_target_{};
  std::string staging_dir_;
  std::string update_bin_dir_;
  std::string boot_apply_disabled_reason_;
  std::string boot_info_error_;
  bool boot_info_loaded_{false};
  UpdateState state_{UpdateState::Idle};
  std::string stage_message_;
  std::string error_;
  std::optional<ReleaseInfo> latest_release_;
  bool update_available_{false};
  bool rollback_available_{false};
  std::string rollback_version_;
  std::string last_rollback_reason_;
  std::int64_t last_check_ms_{0};
  std::uint64_t config_generation_{0};
  bool busy_{false};
  bool worker_done_{false};
  bool healthy_marked_{false};
  bool committed_update_{false};
  std::atomic<bool> stop_requested_{false};
  std::thread worker_thread_;
  RestartCallback on_request_restart_{}; // NOLINT(readability-redundant-member-init)
  SelfUpdateTestHooks test_hooks_{};
  SupervisorClient *supervisor_{nullptr};
};

class UpdateCheckScheduler {
public:
  UpdateCheckScheduler(SelfUpdater *updater, const UpdatesConfig &initial_cfg);
  ~UpdateCheckScheduler();

  UpdateCheckScheduler(const UpdateCheckScheduler &) = delete;
  UpdateCheckScheduler &operator=(const UpdateCheckScheduler &) = delete;
  UpdateCheckScheduler(UpdateCheckScheduler &&) = delete;
  UpdateCheckScheduler &operator=(UpdateCheckScheduler &&) = delete;

  void start();
  void apply_config(const UpdatesConfig &cfg);
  void stop();

private:
  void run_loop();

  SelfUpdater *updater_{nullptr};
  std::mutex mu_;
  std::condition_variable cv_;
  bool auto_check_{false};
  std::uint32_t interval_secs_{86400};
  bool stop_{false};
  std::thread thread_;
};

} // namespace nxdrop
