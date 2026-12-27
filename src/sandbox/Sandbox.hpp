// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <common/Result.hpp>
#include <cstdint>
#include <linux/filter.h>
#include <string>
#include <vector>

namespace nxdrop {

enum class LandlockAccess : std::uint8_t {
  ReadOnly,
  ReadWrite,
}; // Never grants EXECUTE.

struct LandlockRule {
  std::string path;
  LandlockAccess access{LandlockAccess::ReadOnly};
  bool allow_mkdir{false};

  bool operator==(const LandlockRule &) const = default;
};

struct SandboxInputs {
  std::string config_path;
  bool config_writable{true};
  std::string lists_dir;
  std::vector<std::string> extra_ro_list_paths;
  std::vector<std::string> extra_rw_list_paths;
  std::string stats_path;
  std::string query_log_path;
  std::string dhcp_leases_path;
  std::string staging_dir;       // RW (no EXECUTE) when supervised
  std::string protected_bin_dir; // Must never be overlapped by RW rules
  bool require_sandbox{false};   // NXDROP_REQUIRE_SANDBOX=1
  bool allow_core_dumps{false};  // NXDROP_ALLOW_CORE_DUMPS=1
  bool disable_sandbox{false};   // NXDROP_DISABLE_SANDBOX=1
};

struct SandboxPlan {
  bool disabled{false};
  bool set_no_dumpable{true};
  bool drop_all_caps{true};
  bool set_no_new_privs{true};
  bool enable_landlock{true};
  bool enable_seccomp{true};
  bool require_sandbox{false};
  std::string protected_bin_dir;
  std::vector<LandlockRule> fs_rules;
};

struct SandboxReport {
  bool skipped{false};
  bool dumpable_cleared{false};
  bool caps_dropped{false};
  bool no_new_privs_set{false};
  bool landlock_applied{false};
  int landlock_abi{0};
  bool seccomp_applied{false};
  std::vector<std::string> warnings;
};

struct PreflightSandboxInputs {
  std::string binary_path;
  std::string config_path;
  bool require_sandbox{false};
  bool allow_core_dumps{false};
  bool disable_sandbox{false};
};

struct PreparedPreflightSandbox {
  bool disabled{false};
  bool set_no_dumpable{true};
  bool drop_all_caps{true};
  bool set_no_new_privs{true};
  bool require_sandbox{false};
  int landlock_ruleset_fd{-1};
  std::vector<sock_filter> seccomp_filter;
  bool landlock_ready{false};
  bool seccomp_ready{false};

  PreparedPreflightSandbox() = default;
  ~PreparedPreflightSandbox();
  PreparedPreflightSandbox(const PreparedPreflightSandbox &) = delete;
  PreparedPreflightSandbox &operator=(const PreparedPreflightSandbox &) = delete;
  PreparedPreflightSandbox(PreparedPreflightSandbox &&other) noexcept;
  PreparedPreflightSandbox &operator=(PreparedPreflightSandbox &&other) noexcept;
};

[[nodiscard]] SandboxPlan build_sandbox_plan(const SandboxInputs &in);
[[nodiscard]] Result<SandboxReport> apply_sandbox(const SandboxPlan &plan);
[[nodiscard]] std::string format_sandbox_summary(const SandboxReport &report);
[[nodiscard]] Result<PreparedPreflightSandbox> prepare_preflight_sandbox(const PreflightSandboxInputs &in);
[[nodiscard]] bool apply_prepared_preflight_sandbox_in_child(const PreparedPreflightSandbox &prepared) noexcept;

} // namespace nxdrop
