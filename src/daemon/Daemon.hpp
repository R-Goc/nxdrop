// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <common/Result.hpp>
#include <config/Config.hpp>
#include <csignal>
#include <string>

namespace nxdrop {

struct DaemonSignals {
  volatile sig_atomic_t *stop_requested{nullptr};
  volatile sig_atomic_t *reload_requested{nullptr};
  std::string *restart_exec_path{nullptr};
};

[[nodiscard]] Status validate_daemon_config(const NxdropConfig &cfg);
[[nodiscard]] int run_daemon(const NxdropConfig &cfg, const std::string &config_path, DaemonSignals signals);

} // namespace nxdrop
