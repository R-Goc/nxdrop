// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <common/Result.hpp>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <update/ReleaseSignature.hpp>
#include <update/SemVer.hpp>
#include <vector>

namespace nxdrop {

inline constexpr std::size_t kMaxSupervisorPathBytes = 4096U;
inline constexpr std::size_t kMaxSupervisorWireBytes = (kMaxSupervisorPathBytes * 2U) + 1024U;
inline constexpr std::size_t kMaxStagedFilenameBytes = 128U;

struct SupervisorOptions {
  std::string image_bin_path;
  std::string update_bin_dir;
  std::string staging_dir;
  std::string config_path;
  std::vector<std::string> worker_args;
  // Internal C++-only test hooks; never exposed via CLI, env, config.toml, or HTTP API.
  std::optional<std::vector<OwnedTrustedReleaseKey>> trusted_keys_override;
  std::optional<std::string> target_override;
};

struct SupervisorBootInfo {
  bool rollback_available{false};
  std::string rollback_version;
  std::string last_rollback_reason;
  std::string staging_dir;
  std::string update_bin_dir;
  std::string apply_disabled_reason;
};

struct SelectedBinaryInfo {
  std::string exec_path;
  bool using_managed_binary{false};
  bool recovered_from_crash{false};
  std::optional<SemVer> version;
  SupervisorBootInfo boot_info{};
};

enum class SupervisorChildState : std::uint8_t {
  Running,
  RespawnRequested,
  Stopping,
};

enum class SupervisorCommand : std::uint8_t {
  BootInfo,
  Healthy,
  Apply,
  Rollback,
};

struct SupervisorRequest {
  SupervisorCommand cmd{SupervisorCommand::BootInfo};
  std::string arg1;
  std::string arg2;
};

struct SupervisorResponse {
  bool ok{false};
  std::string payload;
  std::string error;
};

namespace supervisor_detail {

[[nodiscard]] bool is_safe_staged_filename(std::string_view name) noexcept;
[[nodiscard]] std::string format_supervisor_request(const SupervisorRequest &req);
[[nodiscard]] Result<SupervisorRequest> parse_supervisor_request(std::string_view wire);
[[nodiscard]] std::string format_supervisor_response(const SupervisorResponse &resp);
[[nodiscard]] Result<SupervisorResponse> parse_supervisor_response(std::string_view wire);
[[nodiscard]] std::string format_boot_info_payload(const SupervisorBootInfo &info);
[[nodiscard]] Result<SupervisorBootInfo> parse_boot_info_payload(std::string_view payload);
[[nodiscard]] Result<SelectedBinaryInfo> recover_and_select_binary(const SupervisorOptions &opts,
                                                                   std::string_view image_version_override = {});

} // namespace supervisor_detail

class SupervisorClient {
public:
  SupervisorClient() = default;
  ~SupervisorClient();

  SupervisorClient(const SupervisorClient &) = delete;
  SupervisorClient &operator=(const SupervisorClient &) = delete;
  SupervisorClient(SupervisorClient &&other) noexcept;
  SupervisorClient &operator=(SupervisorClient &&other) noexcept;

  [[nodiscard]] static std::optional<SupervisorClient> from_env();
  [[nodiscard]] static Result<SupervisorClient> from_fd(int fd);

  [[nodiscard]] bool valid() const noexcept { return fd_ >= 0; }
  [[nodiscard]] Result<SupervisorBootInfo> query_boot_info() const;
  [[nodiscard]] Status mark_healthy() const;
  [[nodiscard]] Status request_apply(std::string_view staged_filename, std::string_view expected_version,
                                     std::string *out_error = nullptr) const;
  [[nodiscard]] Status request_rollback(std::string *out_error = nullptr) const;

private:
  explicit SupervisorClient(int fd) noexcept : fd_(fd) {}
  void close_locked() const noexcept;
  [[nodiscard]] Result<SupervisorResponse> send_request(const SupervisorRequest &req, int timeout_ms) const;

  mutable std::mutex mu_;
  mutable int fd_{-1};
};

[[nodiscard]] int run_supervisor(const SupervisorOptions &opts);

} // namespace nxdrop
