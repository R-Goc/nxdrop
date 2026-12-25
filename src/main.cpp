// SPDX-License-Identifier: BSD-3-Clause

#include <admin/PasswordHash.hpp>
#include <common/FileUtil.hpp>
#include <common/Version.hpp>
#include <config/Config.hpp>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <daemon/Daemon.hpp>
#include <exception>
#include <expected>
#include <filesystem>
#include <io/IoBackend.hpp>
#include <iostream>
#include <optional>
#include <print>
#include <span>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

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

  struct sigaction pipe_sa{};
  pipe_sa.sa_handler = SIG_IGN;
  sigemptyset(&pipe_sa.sa_mask);
  pipe_sa.sa_flags = 0;
  ::sigaction(SIGPIPE, &pipe_sa, nullptr);
}

void print_usage() {
  std::println("Usage: nxdrop [--config <path>] [--init-config] [--validate-config] [--check-backend] "
               "[--hash-password [password]] [--version] [--help]");
}

struct CliOptions {
  bool check_backend{false};
  bool init_config{false};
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
    } else if (arg == "--init-config") {
      opts.init_config = true;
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
  if (opts.init_config && opts.config_path.empty()) {
    std::println(stderr, "--init-config requires --config <path>");
    return std::unexpected(2);
  }
  if (opts.validate_config && opts.config_path.empty() && !opts.check_backend) {
    std::println(stderr, "--validate-config requires --config <path>");
    return std::unexpected(2);
  }
  return opts;
}

[[nodiscard]] std::optional<std::string> read_startup_env(const char *name) {
  const char *val = std::getenv(name); // NOLINT(concurrency-mt-unsafe)
  if (val == nullptr || *val == '\0') {
    return std::nullopt;
  }
  return std::string(val);
}

[[nodiscard]] std::string resolve_default_data_dir(const std::string &config_path) {
  if (const auto env_dir = read_startup_env("NXDROP_DATA_DIR"); env_dir.has_value()) {
    return *env_dir;
  }
  std::error_code ec;
  if (std::filesystem::is_directory("/var/lib/nxdrop", ec) && ::access("/var/lib/nxdrop", W_OK) == 0) {
    return "/var/lib/nxdrop";
  }
  const std::filesystem::path parent = std::filesystem::path(config_path).parent_path();
  return parent.empty() ? std::string(".") : parent.string();
}

int init_default_config_if_missing(const std::string &config_path) {
  std::error_code ec;
  if (std::filesystem::exists(config_path, ec)) {
    return 0;
  }
  if (ec) {
    std::println(stderr, "Failed to inspect config path '{}': {}", config_path, ec.message());
    return 1;
  }

  const std::string data_dir = resolve_default_data_dir(config_path);
  const nxdrop::NxdropConfig cfg = nxdrop::make_default_config(config_path, data_dir);

  const std::filesystem::path cfg_parent = std::filesystem::path(config_path).parent_path();
  if (!cfg_parent.empty()) {
    std::filesystem::create_directories(cfg_parent, ec);
    if (ec) {
      std::println(stderr, "Failed to create config directory '{}': {}", cfg_parent.string(), ec.message());
      return 1;
    }
  }
  if (!cfg.rules.lists_dir.empty()) {
    std::filesystem::create_directories(cfg.rules.lists_dir, ec);
    if (ec) {
      std::println(stderr, "Failed to create lists directory '{}': {}", cfg.rules.lists_dir, ec.message());
      return 1;
    }
  }
  if (!data_dir.empty()) {
    std::filesystem::create_directories(data_dir, ec);
    if (ec) {
      std::println(stderr, "Failed to create data directory '{}': {}", data_dir, ec.message());
      return 1;
    }
  }

  if (const auto st = nxdrop::save_config_to_file(config_path, nxdrop::serialize_config_to_toml(cfg)); !st) {
    std::println(stderr, "Failed to initialize config '{}': {}", config_path, st.error().message);
    return 1;
  }
  std::println("nxdrop: initialized default config at '{}'", config_path);
  return 0;
}

int bootstrap_admin_password_from_env(nxdrop::NxdropConfig &cfg, const std::string &config_path) {
  if (!cfg.admin.auth_password_hash.empty()) {
    return 0;
  }

  std::optional<std::string> password;
  if (const auto pw_file = read_startup_env("NXDROP_ADMIN_PASSWORD_FILE"); pw_file.has_value()) {
    auto contents = nxdrop::read_file_to_string(*pw_file, 4096U);
    if (!contents) {
      std::println(stderr, "nxdrop: failed to read NXDROP_ADMIN_PASSWORD_FILE '{}': {}", *pw_file,
                   contents.error().message);
      return 1;
    }
    while (!contents->empty() && (contents->back() == '\r' || contents->back() == '\n')) {
      contents->pop_back();
    }
    password = std::move(*contents);
  } else if (const auto pw_env = read_startup_env("NXDROP_ADMIN_PASSWORD"); pw_env.has_value()) {
    password = *pw_env;
  }

  if (!password.has_value()) {
    return 0;
  }

  std::string username;
  if (const auto user_env = read_startup_env("NXDROP_ADMIN_USER"); user_env.has_value()) {
    username = *user_env;
  } else if (!cfg.admin.auth_username.empty()) {
    username = cfg.admin.auth_username;
  } else {
    username = "admin";
  }

  const auto validated_user = nxdrop::validate_admin_credentials(username, *password);
  if (!validated_user) {
    std::println(stderr, "nxdrop: invalid admin credentials from environment: {}", validated_user.error().message);
    return 1;
  }
  const auto hash = nxdrop::hash_password_argon2id(*password);
  if (!hash) {
    std::println(stderr, "nxdrop: failed to hash admin password from environment: {}", hash.error().message);
    return 1;
  }

  cfg.admin.auth_username = *validated_user;
  cfg.admin.auth_password_hash = *hash;
  if (const auto st = nxdrop::save_config_to_file(config_path, nxdrop::serialize_config_to_toml(cfg)); !st) {
    std::println(stderr, "nxdrop: failed to persist admin credentials to '{}': {}", config_path, st.error().message);
    return 1;
  }
  std::println("nxdrop: configured admin password for '{}' from environment", *validated_user);
  return 0;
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
  (void)std::setvbuf(stdout, nullptr, _IOLBF, 0);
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
    if (opts->init_config) {
      if (const int rc = init_default_config_if_missing(opts->config_path); rc != 0) {
        return rc;
      }
    }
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
    if (const int rc = bootstrap_admin_password_from_env(*cfg_res, opts->config_path); rc != 0) {
      return rc;
    }
    std::string restart_exec_path;
    const int rc = nxdrop::run_daemon(*cfg_res, opts->config_path,
                                      nxdrop::DaemonSignals{.stop_requested = &g_stop_requested,
                                                            .reload_requested = &g_reload_requested,
                                                            .restart_exec_path = &restart_exec_path});
    if (rc == 0 && !restart_exec_path.empty()) {
      std::vector<std::string> argv_storage;
      argv_storage.reserve(args.size());
      argv_storage.push_back(restart_exec_path);
      for (std::size_t i = 1; i < args.size(); ++i) {
        argv_storage.emplace_back(args[i]);
      }
      std::vector<char *> exec_argv;
      exec_argv.reserve(argv_storage.size() + 1U);
      for (std::string &arg : argv_storage) {
        exec_argv.push_back(arg.data());
      }
      exec_argv.push_back(nullptr);
      std::println("nxdrop: execv restarting into '{}'", restart_exec_path);
      ::execv(restart_exec_path.c_str(), exec_argv.data());
      std::println(stderr, "nxdrop: execv('{}') failed: errno {}", restart_exec_path, errno);
      return 1;
    }
    return rc;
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
