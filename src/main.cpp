// SPDX-License-Identifier: BSD-3-Clause

#include <admin/PasswordHash.hpp>
#include <common/Version.hpp>
#include <config/Config.hpp>
#include <csignal>
#include <cstdio>
#include <daemon/Daemon.hpp>
#include <exception>
#include <expected>
#include <io/IoBackend.hpp>
#include <iostream>
#include <optional>
#include <print>
#include <span>
#include <string>
#include <string_view>

namespace {

volatile sig_atomic_t g_stop_requested = 0;
volatile sig_atomic_t g_reload_requested = 0;

void handle_stop_signal(int /*sig*/) noexcept { g_stop_requested = 1; }
void handle_reload_signal(int /*sig*/) noexcept { g_reload_requested = 1; }

void install_signal_handlers() noexcept {
  struct sigaction stop_sa{};
  stop_sa.sa_handler = &handle_stop_signal;
  sigemptyset(&stop_sa.sa_mask);
  stop_sa.sa_flags = 0;
  ::sigaction(SIGINT, &stop_sa, nullptr);
  ::sigaction(SIGTERM, &stop_sa, nullptr);

  struct sigaction hup_sa{};
  hup_sa.sa_handler = &handle_reload_signal;
  sigemptyset(&hup_sa.sa_mask);
  hup_sa.sa_flags = 0;
  ::sigaction(SIGHUP, &hup_sa, nullptr);
}

void print_usage() {
  std::println("Usage: nxdrop [--config <path>] [--validate-config] [--check-backend] [--hash-password [password]] "
               "[--version] [--help]");
}

struct CliOptions {
  bool check_backend{false};
  bool validate_config{false};
  bool hash_password{false};
  bool show_version{false};
  bool show_help{false};
  std::string config_path;
  std::optional<std::string> hash_password_arg;
};

[[nodiscard]] std::expected<CliOptions, int> parse_cli_args(std::span<char *const> args) {
  CliOptions opts{};
  for (std::size_t i = 1; i < args.size(); ++i) {
    const std::string_view arg(args[i]);
    if (arg == "--check-backend") {
      opts.check_backend = true;
    } else if (arg == "--validate-config") {
      opts.validate_config = true;
    } else if (arg == "--hash-password") {
      opts.hash_password = true;
      if (i + 1 < args.size()) {
        const std::string_view next_arg(args[i + 1]);
        if (!next_arg.starts_with('-')) {
          opts.hash_password_arg = std::string(next_arg);
          ++i;
        }
      }
    } else if (arg == "--config" || arg == "-c") {
      if (i + 1 >= args.size()) {
        std::println(stderr, "Missing path after {}", arg);
        return std::unexpected(2);
      }
      opts.config_path = args[++i];
    } else if (arg == "--version" || arg == "-V") {
      opts.show_version = true;
      return opts;
    } else if (arg == "--help" || arg == "-h") {
      opts.show_help = true;
      return opts;
    } else {
      std::println(stderr, "Unknown option: {}", arg);
      return std::unexpected(2);
    }
  }
  if (opts.validate_config && opts.config_path.empty() && !opts.check_backend) {
    std::println(stderr, "--validate-config requires --config <path>");
    return std::unexpected(2);
  }
  return opts;
}

int probe_io_backend(bool check_only) {
  auto backend = nxdrop::select_io_backend();
  if (!backend) {
    std::println(stderr, "Failed to initialize I/O backend: {} ({})", nxdrop::error_code_name(backend.error().code),
                 backend.error().message);
    return 1;
  }
  if (check_only) {
    std::println("{}", backend->name);
    backend->destroy(backend->ctx);
    return 0;
  }
  std::println("nxdrop initialized (io_backend={}); pass --config <path> to start daemon", backend->name);
  backend->destroy(backend->ctx);
  return g_stop_requested != 0 ? 130 : 0;
}

int run_hash_password(const std::optional<std::string> &password_arg) {
  std::string password;
  if (password_arg.has_value()) {
    password = *password_arg;
  } else {
    if (!std::getline(std::cin, password)) {
      std::println(stderr, "Failed to read password from stdin");
      return 1;
    }
    while (!password.empty() && (password.back() == '\r' || password.back() == '\n')) {
      password.pop_back();
    }
  }
  const auto hash = nxdrop::hash_password_argon2id(password);
  if (!hash) {
    std::println(stderr, "Failed to hash password: {}", hash.error().message);
    return 1;
  }
  std::println("{}", *hash);
  return 0;
}

int run(std::span<char *const> args) {
  install_signal_handlers();

  const auto opts = parse_cli_args(args);
  if (!opts) {
    return opts.error();
  }
  if (opts->show_help) {
    print_usage();
    return 0;
  }
  if (opts->show_version) {
    std::println("nxdrop {}", nxdrop::kVersion);
    return 0;
  }
  if (opts->hash_password) {
    return run_hash_password(opts->hash_password_arg);
  }
  if (opts->check_backend) {
    return probe_io_backend(true);
  }
  if (!opts->config_path.empty()) {
    auto cfg_res = nxdrop::load_config_from_file(opts->config_path);
    if (!cfg_res) {
      std::println(stderr, "Invalid config '{}': {} ({})", opts->config_path,
                   nxdrop::error_code_name(cfg_res.error().code), cfg_res.error().message);
      return 1;
    }
    if (opts->validate_config) {
      if (const auto st = nxdrop::validate_daemon_config(*cfg_res); !st) {
        std::println(stderr, "Invalid config '{}': {}", opts->config_path, st.error().message);
        return 1;
      }
      std::println("Config OK: {} (upstreams={}, lists={}, custom_rules={})", opts->config_path,
                   cfg_res->upstreams.servers.size(), cfg_res->rules.lists.size(), cfg_res->rules.custom_rules.size());
      return 0;
    }
    return nxdrop::run_daemon(
        *cfg_res, opts->config_path,
        nxdrop::DaemonSignals{.stop_requested = &g_stop_requested, .reload_requested = &g_reload_requested});
  }
  return probe_io_backend(false);
}

} // namespace

int main(int argc, char *const argv[]) {
  try {
    return run(std::span<char *const>(argv, argc > 0 ? static_cast<std::size_t>(argc) : 0U));
  } catch (const std::exception &ex) {
    (void)std::fputs(ex.what(), stderr);
    (void)std::fputc('\n', stderr);
    return 1;
  } catch (...) {
    (void)std::fputs("nxdrop: unhandled unknown exception\n", stderr);
    return 1;
  }
}
