#include <csignal>
#include <cstdio>
#include <exception>
#include <io/IoBackend.hpp>
#include <print>
#include <span>
#include <string_view>

namespace {

volatile sig_atomic_t g_stop_requested = 0;

void handle_signal(int /*sig*/) noexcept { g_stop_requested = 1; }

void install_signal_handlers() noexcept {
  struct sigaction sa{};
  sa.sa_handler = &handle_signal;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = 0;
  ::sigaction(SIGINT, &sa, nullptr);
  ::sigaction(SIGTERM, &sa, nullptr);
}

int run(std::span<char *const> args) {
  install_signal_handlers();

  bool check_backend = false;
  for (std::size_t i = 1; i < args.size(); ++i) {
    const std::string_view arg(args[i]);
    if (arg == "--check-backend") {
      check_backend = true;
    } else if (arg == "--help" || arg == "-h") {
      std::println("Usage: nxdrop [--check-backend]");
      return 0;
    } else {
      std::println(stderr, "Unknown option: {}", arg);
      return 2;
    }
  }

  auto backend = nxdrop::select_io_backend();
  if (!backend) {
    std::println(stderr, "Failed to initialize I/O backend: {} ({})", nxdrop::error_code_name(backend.error().code),
                 backend.error().message);
    return 1;
  }

  if (check_backend) {
    std::println("{}", backend->name);
    backend->destroy(backend->ctx);
    return 0;
  }

  std::println("nxdrop skeleton initialized (io_backend={})", backend->name);
  backend->destroy(backend->ctx);
  return g_stop_requested != 0 ? 130 : 0;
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
