// SPDX-License-Identifier: BSD-3-Clause

#include <catch2/catch_test_macros.hpp>

#include <admin/AdminServer.hpp>
#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <common/Version.hpp>
#include <cstdint>
#include <cstring>
#include <dns/DnsMessage.hpp>
#include <dns/DnsServer.hpp>
#include <fcntl.h>
#include <filesystem>
#include <httplib.h>
#include <io/SocketUtil.hpp>
#include <linux/landlock.h>
#include <linux/sched.h>
#include <netinet/in.h>
#include <obs/Metrics.hpp>
#include <obs/QueryLog.hpp>
#include <obs/StatsCollector.hpp>
#include <resolver/ResolverBackend.hpp>
#include <rules/RuleEngine.hpp>
#include <sandbox/Sandbox.hpp>
#include <signal.h>
#include <string>
#include <string_view>
#include <sys/epoll.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <update/SelfUpdater.hpp>
#include <vector>

using namespace nxdrop;

namespace {

struct TempDir {
  std::filesystem::path path;

  explicit TempDir(std::string_view prefix) {
    std::string tmpl = "/tmp/" + std::string(prefix) + "_XXXXXX";
    const char *created = ::mkdtemp(tmpl.data());
    REQUIRE(created != nullptr);
    path = created;
  }

  ~TempDir() {
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
  }

  TempDir(const TempDir &) = delete;
  TempDir &operator=(const TempDir &) = delete;
};

[[nodiscard]] constexpr bool test_under_sanitizer() noexcept {
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
  return true;
#elifdef __has_feature
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer) || __has_feature(memory_sanitizer)
  return true;
#else
  return false;
#endif
#else
  return false;
#endif
}

[[nodiscard]] bool host_supports_landlock() noexcept {
#ifdef SYS_landlock_create_ruleset
  return ::syscall(SYS_landlock_create_ruleset, nullptr, std::size_t{0}, LANDLOCK_CREATE_RULESET_VERSION) >= 1;
#else
  return false;
#endif
}

[[nodiscard]] bool host_supports_seccomp() noexcept {
#if defined(__x86_64__) || defined(__aarch64__) || defined(__arm__) || defined(__i386__) ||                            \
    (defined(__riscv) && defined(__riscv_xlen) && (__riscv_xlen == 64)) || defined(__mips__)
  return ::prctl(PR_GET_SECCOMP, 0, 0, 0, 0) >= 0;
#else
  return false;
#endif
}

const LandlockRule *find_rule(const SandboxPlan &plan, std::string_view path) {
  for (const LandlockRule &rule : plan.fs_rules) {
    if (rule.path == path) {
      return &rule;
    }
  }
  return nullptr;
}

bool read_all_fd(int fd, void *buf, std::size_t len) {
  auto *p = static_cast<std::byte *>(buf);
  std::size_t done = 0;
  while (done < len) {
    const ssize_t n = ::read(fd, p + done, len - done);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    if (n == 0) {
      return false;
    }
    done += static_cast<std::size_t>(n);
  }
  return true;
}

bool write_all_fd(int fd, const void *buf, std::size_t len) {
  const auto *p = static_cast<const std::byte *>(buf);
  std::size_t done = 0;
  while (done < len) {
    const ssize_t n = ::write(fd, p + done, len - done);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    done += static_cast<std::size_t>(n);
  }
  return true;
}

std::string read_proc_status_from_fd(int fd) {
  std::string out;
  std::array<char, 4096> buf{};
  off_t off = 0;
  for (;;) {
    const ssize_t n = ::pread(fd, buf.data(), buf.size(), off);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
    if (n == 0) {
      break;
    }
    out.append(buf.data(), static_cast<std::size_t>(n));
    off += n;
  }
  return out;
}

std::string extract_status_field(std::string_view status_text, std::string_view key) {
  std::size_t pos = 0;
  while (pos < status_text.size()) {
    const std::size_t nl = status_text.find('\n', pos);
    const std::string_view line =
        (nl == std::string_view::npos) ? status_text.substr(pos) : status_text.substr(pos, nl - pos);
    if (line.starts_with(key)) {
      std::string_view val = line.substr(key.size());
      while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) {
        val.remove_prefix(1);
      }
      return std::string(val);
    }
    if (nl == std::string_view::npos) {
      break;
    }
    pos = nl + 1U;
  }
  return {};
}

Task<Result<DnsResponse>> dummy_resolve(void * /*ctx*/, DnsQueryView /*query*/) {
  co_return std::unexpected(Error{.code = ErrorCode::NotFound, .sys_errno = 0, .message = "unused in test"});
}

std::vector<std::byte> build_query_packet(std::uint16_t id, std::string_view domain) {
  std::vector<std::byte> pkt;
  pkt.push_back(static_cast<std::byte>((static_cast<unsigned int>(id) >> 8U) & 0xFFU));
  pkt.push_back(static_cast<std::byte>(static_cast<unsigned int>(id) & 0xFFU));
  pkt.push_back(std::byte{0x01}); // RD=1
  pkt.push_back(std::byte{0x00});
  pkt.push_back(std::byte{0x00});
  pkt.push_back(std::byte{0x01}); // QDCOUNT=1
  pkt.insert(pkt.end(), 6, std::byte{0x00});
  std::size_t pos = 0;
  while (pos < domain.size()) {
    const std::size_t dot = domain.find('.', pos);
    const std::string_view label = (dot == std::string_view::npos) ? domain.substr(pos) : domain.substr(pos, dot - pos);
    pkt.push_back(static_cast<std::byte>(label.size()));
    for (const char c : label) {
      pkt.push_back(static_cast<std::byte>(c));
    }
    if (dot == std::string_view::npos) {
      break;
    }
    pos = dot + 1U;
  }
  pkt.push_back(std::byte{0x00});
  pkt.push_back(std::byte{0x00});
  pkt.push_back(std::byte{0x01}); // QTYPE=A
  pkt.push_back(std::byte{0x00});
  pkt.push_back(std::byte{0x01}); // QCLASS=IN
  return pkt;
}

template <typename Pod> bool run_forked_pod(Pod &out, void (*fn)(int write_fd, const void *ctx), const void *ctx) {
  std::array<int, 2> pipe_fds{-1, -1};
  REQUIRE(::pipe2(pipe_fds.data(), O_CLOEXEC) == 0);
  const pid_t pid = ::fork();
  REQUIRE(pid >= 0);
  if (pid == 0) {
    (void)::close(pipe_fds[0]);
    fn(pipe_fds[1], ctx);
    (void)::close(pipe_fds[1]);
    ::_exit(0);
  }
  (void)::close(pipe_fds[1]);
  const bool got = read_all_fd(pipe_fds[0], &out, sizeof(out));
  (void)::close(pipe_fds[0]);
  int status = 0;
  while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {
  }
  return got && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

struct EnforcementResult {
  bool apply_ok{false};
  bool dumpable_cleared{false};
  bool caps_dropped{false};
  bool no_new_privs_set{false};
  bool landlock_applied{false};
  int landlock_abi{0};
  bool seccomp_applied{false};

  int get_dumpable{-1};
  int get_no_new_privs{-1};
  bool caps_all_zero{false};

  bool rw_write_rename_ok{false};
  bool ro_read_ok{false};

  int ro_write_errno{0};
  int forbidden_read_errno{0};
  int forbidden_write_errno{0};

  int execve_errno{0};
  int sys_fork_errno{0};
  int libc_fork_errno{0};
  int clone_newuser_errno{0};
  int x32_syscall_errno{0};
  int ptrace_errno{0};

  bool thread_ok{false};
  bool udp_ok{false};
  bool tcp_ok{false};
  bool epoll_ok{false};
};

struct EnforcementPaths {
  std::string allowed_rw;
  std::string allowed_ro;
  std::string forbidden;
};

void run_enforcement_child(int write_fd, const void *raw_ctx) {
  const auto *paths = static_cast<const EnforcementPaths *>(raw_ctx);
  EnforcementResult res{};

  // Open /proc/self/status before applying Landlock so we can inspect caps afterwards.
  const int status_fd = ::open("/proc/self/status", O_RDONLY | O_CLOEXEC);

  SandboxInputs in{};
  in.lists_dir = paths->allowed_rw;
  in.extra_ro_list_paths = {(std::filesystem::path(paths->allowed_ro) / "readable.txt").string()};
  const auto applied = apply_sandbox(build_sandbox_plan(in));
  res.apply_ok = applied.has_value();
  if (applied) {
    res.dumpable_cleared = applied->dumpable_cleared;
    res.caps_dropped = applied->caps_dropped;
    res.no_new_privs_set = applied->no_new_privs_set;
    res.landlock_applied = applied->landlock_applied;
    res.landlock_abi = applied->landlock_abi;
    res.seccomp_applied = applied->seccomp_applied;
  }

  res.get_dumpable = ::prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);
  res.get_no_new_privs = ::prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);

  if (status_fd >= 0) {
    const std::string status_text = read_proc_status_from_fd(status_fd);
    (void)::close(status_fd);
    const std::string cap_eff = extract_status_field(status_text, "CapEff:");
    const std::string cap_prm = extract_status_field(status_text, "CapPrm:");
    const std::string cap_inh = extract_status_field(status_text, "CapInh:");
    const std::string cap_amb = extract_status_field(status_text, "CapAmb:");
    const std::string zero = "0000000000000000";
    res.caps_all_zero = (cap_eff == zero && cap_prm == zero && cap_inh == zero && cap_amb == zero);
  }

  // Allowed RW write + atomic rename.
  const std::string tmp_path = (std::filesystem::path(paths->allowed_rw) / "item.tmp").string();
  const std::string dst_path = (std::filesystem::path(paths->allowed_rw) / "item.txt").string();
  const int rw_fd = ::open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600U);
  if (rw_fd >= 0) {
    const std::string_view payload = "ok";
    const ssize_t w = ::write(rw_fd, payload.data(), payload.size());
    (void)::close(rw_fd);
    if (std::cmp_equal(w, payload.size()) && ::rename(tmp_path.c_str(), dst_path.c_str()) == 0) {
      res.rw_write_rename_ok = true;
    }
  }

  // Allowed RO read.
  const std::string ro_file = (std::filesystem::path(paths->allowed_ro) / "readable.txt").string();
  const int ro_fd = ::open(ro_file.c_str(), O_RDONLY | O_CLOEXEC);
  if (ro_fd >= 0) {
    std::array<char, 16> buf{};
    res.ro_read_ok = (::read(ro_fd, buf.data(), buf.size()) > 0);
    (void)::close(ro_fd);
  }

  // Denied writes/reads under Landlock.
  const std::string ro_blocked = (std::filesystem::path(paths->allowed_ro) / "blocked.txt").string();
  if (const int fd = ::open(ro_blocked.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0600U); fd >= 0) {
    (void)::close(fd);
  } else {
    res.ro_write_errno = errno;
  }

  const std::string forb_secret = (std::filesystem::path(paths->forbidden) / "secret.txt").string();
  if (const int fd = ::open(forb_secret.c_str(), O_RDONLY | O_CLOEXEC); fd >= 0) {
    (void)::close(fd);
  } else {
    res.forbidden_read_errno = errno;
  }

  const std::string forb_blocked = (std::filesystem::path(paths->forbidden) / "blocked.txt").string();
  if (const int fd = ::open(forb_blocked.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0600U); fd >= 0) {
    (void)::close(fd);
  } else {
    res.forbidden_write_errno = errno;
  }

  // Denied syscalls under seccomp.
  if (res.seccomp_applied) {
    std::array<char *, 2> argv = {const_cast<char *>("/bin/true"), nullptr};
    std::array<char *, 1> envp = {nullptr};
    if (::execve("/bin/true", argv.data(), envp.data()) < 0) {
      res.execve_errno = errno;
    }

#ifdef SYS_fork
    const long fork_rc = ::syscall(SYS_fork);
    if (fork_rc == 0) {
      ::_exit(0);
    }
    if (fork_rc < 0) {
      res.sys_fork_errno = errno;
    }
#endif

    const pid_t libc_fork_rc = ::fork();
    if (libc_fork_rc == 0) {
      ::_exit(0);
    }
    if (libc_fork_rc < 0) {
      res.libc_fork_errno = errno;
    }

#ifdef SYS_clone
    const long clone_rc = ::syscall(SYS_clone, CLONE_NEWUSER | SIGCHLD, 0, 0, 0, 0);
    if (clone_rc == 0) {
      ::_exit(0);
    }
    if (clone_rc < 0) {
      res.clone_newuser_errno = errno;
    }
#endif

#ifdef __x86_64__
    if (::syscall(0x40000000U | 514U, 0, 0, 0, 0, 0) < 0) {
      res.x32_syscall_errno = errno;
    }
#endif

    if (::ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) < 0) {
      res.ptrace_errno = errno;
    }
  }

  // Allowed operations under seccomp + Landlock.
  std::atomic<bool> thread_ran{false};
  std::thread t([&thread_ran] { thread_ran.store(true, std::memory_order_release); });
  t.join();
  res.thread_ok = thread_ran.load(std::memory_order_acquire);

  const int udp_rx = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  const int udp_tx = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (udp_rx >= 0 && udp_tx >= 0) {
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    socklen_t alen = sizeof(addr);
    if (::bind(udp_rx, reinterpret_cast<const sockaddr *>(&addr), alen) == 0 &&
        ::getsockname(udp_rx, reinterpret_cast<sockaddr *>(&addr), &alen) == 0) {
      const char msg = 'x';
      char rx = 0;
      if (::sendto(udp_tx, &msg, 1, 0, reinterpret_cast<const sockaddr *>(&addr), alen) == 1 &&
          ::recvfrom(udp_rx, &rx, 1, 0, nullptr, nullptr) == 1 && rx == 'x') {
        res.udp_ok = true;
      }
    }
  }
  if (udp_rx >= 0) {
    (void)::close(udp_rx);
  }
  if (udp_tx >= 0) {
    (void)::close(udp_tx);
  }

  const int tcp_listen = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  const int tcp_client = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (tcp_listen >= 0 && tcp_client >= 0) {
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    socklen_t alen = sizeof(addr);
    if (::bind(tcp_listen, reinterpret_cast<const sockaddr *>(&addr), alen) == 0 && ::listen(tcp_listen, 1) == 0 &&
        ::getsockname(tcp_listen, reinterpret_cast<sockaddr *>(&addr), &alen) == 0 &&
        ::connect(tcp_client, reinterpret_cast<const sockaddr *>(&addr), alen) == 0) {
      const int accepted = ::accept(tcp_listen, nullptr, nullptr);
      if (accepted >= 0) {
        res.tcp_ok = true;
        (void)::close(accepted);
      }
    }
  }
  if (tcp_listen >= 0) {
    (void)::close(tcp_listen);
  }
  if (tcp_client >= 0) {
    (void)::close(tcp_client);
  }

  const int ep_fd = ::epoll_create1(EPOLL_CLOEXEC);
  if (ep_fd >= 0) {
    res.epoll_ok = true;
    (void)::close(ep_fd);
  }

  (void)write_all_fd(write_fd, &res, sizeof(res));
}

struct DaemonIntegrationResult {
  bool setup_ok{false};
  int threads_before_sandbox{0};
  bool apply_ok{false};
  bool landlock_applied{false};
  int landlock_abi{0};
  bool seccomp_applied{false};
  int http_status{0};
  bool dns_blocked_ok{false};
  int forbidden_open_errno{0};
};

void run_daemon_integration_child(int write_fd, const void *raw_ctx) {
  const auto *paths = static_cast<const EnforcementPaths *>(raw_ctx);
  DaemonIntegrationResult res{};

  Metrics metrics(1);
  QueryLog query_log(64, 1);
  StatsCollector stats(64, 1);
  RuleStore rule_store;
  RuleCompiler compiler;
  compiler.add_list("||blocked.example^\n", 0, false);
  rule_store.publish(compiler.build(1));

  auto admin_res = AdminServer::create(AdminServerConfig{
      .listen_host = "127.0.0.1",
      .listen_port = 0,
      .metrics = &metrics,
      .query_log = &query_log,
      .stats_collector = &stats,
      .rule_store = &rule_store,
  });
  if (!admin_res || !(*admin_res)->bind()) {
    (void)write_all_fd(write_fd, &res, sizeof(res));
    return;
  }
  std::unique_ptr<AdminServer> admin = std::move(*admin_res);

  const auto bind_addr = SocketAddr::from_ipv4("127.0.0.1", 0);
  if (!bind_addr) {
    (void)write_all_fd(write_fd, &res, sizeof(res));
    return;
  }
  DnsServerConfig dcfg{};
  dcfg.bind_addr = *bind_addr;
  dcfg.reuse_port = false;
  dcfg.io_config.preference = IoBackendPreference::Epoll;
  dcfg.io_config.prefer_io_uring = false;
  dcfg.metrics = &metrics;
  dcfg.query_log = &query_log;
  dcfg.stats_collector = &stats;
  dcfg.worker_id = 0;

  const ResolverBackend resolver{.resolve = &dummy_resolve, .destroy = nullptr, .ctx = nullptr};
  auto dns_res = DnsServer::create(dcfg, resolver, &rule_store);
  if (!dns_res) {
    (void)write_all_fd(write_fd, &res, sizeof(res));
    return;
  }
  std::unique_ptr<DnsServer> dns = std::move(*dns_res);
  res.setup_ok = true;

  const int status_fd = ::open("/proc/self/status", O_RDONLY | O_CLOEXEC);
  if (status_fd >= 0) {
    const std::string status_text = read_proc_status_from_fd(status_fd);
    (void)::close(status_fd);
    const std::string threads_str = extract_status_field(status_text, "Threads:");
    int parsed_threads = 0;
    const auto [ptr, ec] = std::from_chars(threads_str.data(), threads_str.data() + threads_str.size(), parsed_threads);
    if (ec == std::errc{} && ptr == threads_str.data() + threads_str.size()) {
      res.threads_before_sandbox = parsed_threads;
    }
  }

  SandboxInputs in{};
  in.lists_dir = paths->allowed_rw;
  const auto applied = apply_sandbox(build_sandbox_plan(in));
  res.apply_ok = applied.has_value();
  if (applied) {
    res.landlock_applied = applied->landlock_applied;
    res.landlock_abi = applied->landlock_abi;
    res.seccomp_applied = applied->seccomp_applied;
  }

  if (admin->start()) {
    std::thread dns_thread([&dns] { dns->run(); });

    httplib::Client client("127.0.0.1", admin->bound_port());
    client.set_connection_timeout(2, 0);
    client.set_read_timeout(2, 0);
    if (const auto http_res = client.Get("/api/stats")) {
      res.http_status = http_res->status;
    }

    const int qsock = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (qsock >= 0) {
      timeval tv{.tv_sec = 2, .tv_usec = 0};
      (void)::setsockopt(qsock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
      const auto qpkt = build_query_packet(0x4242, "blocked.example");
      if (::sendto(qsock, qpkt.data(), qpkt.size(), 0, dns->bound_addr().raw(), dns->bound_addr().len) ==
          static_cast<ssize_t>(qpkt.size())) {
        std::array<std::byte, 512> resp{};
        const ssize_t n = ::recvfrom(qsock, resp.data(), resp.size(), 0, nullptr, nullptr);
        if (n >= 12) {
          const auto id =
              static_cast<std::uint16_t>((static_cast<unsigned>(resp[0]) << 8U) | static_cast<unsigned>(resp[1]));
          const bool is_response = (static_cast<unsigned>(resp[2]) & 0x80U) != 0U;
          res.dns_blocked_ok = (id == 0x4242 && is_response);
        }
      }
      (void)::close(qsock);
    }

    const std::string forb_secret = (std::filesystem::path(paths->forbidden) / "secret.txt").string();
    if (const int fd = ::open(forb_secret.c_str(), O_RDONLY | O_CLOEXEC); fd >= 0) {
      (void)::close(fd);
    } else {
      res.forbidden_open_errno = errno;
    }

    dns->stop();
    dns_thread.join();
    admin->stop();
  }

  (void)write_all_fd(write_fd, &res, sizeof(res));
}

struct OverlapCheckResult {
  bool apply_ok{false};
  bool saw_overlap_warning{false};
};

void run_overlap_warning_child(int write_fd, const void *raw_ctx) {
  const auto *bin_dir = static_cast<const std::string *>(raw_ctx);
  OverlapCheckResult res{};
  const std::filesystem::path parent = std::filesystem::path(*bin_dir).parent_path();
  SandboxPlan plan{};
  plan.enable_landlock = true;
  plan.drop_all_caps = false;
  plan.set_no_dumpable = false;
  plan.set_no_new_privs = false;
  plan.enable_seccomp = false;
  plan.require_sandbox = false;
  plan.protected_bin_dir = *bin_dir;
  plan.fs_rules = {
      LandlockRule{.path = parent.string(), .access = LandlockAccess::ReadWrite, .allow_mkdir = true},
  };
  const auto applied = apply_sandbox(plan);
  res.apply_ok = applied.has_value();
  if (applied) {
    res.saw_overlap_warning = std::ranges::any_of(
        applied->warnings, [](const std::string &w) { return w.contains("overlaps protected update_bin_dir"); });
  }
  (void)write_all_fd(write_fd, &res, sizeof(res));
}

void run_non_overlap_child(int write_fd, const void *raw_ctx) {
  const auto *bin_dir = static_cast<const std::string *>(raw_ctx);
  OverlapCheckResult res{};
  const std::filesystem::path data_dir = std::filesystem::path(*bin_dir).parent_path() / "data";
  SandboxPlan plan{};
  plan.enable_landlock = true;
  plan.drop_all_caps = false;
  plan.set_no_dumpable = false;
  plan.set_no_new_privs = false;
  plan.enable_seccomp = false;
  plan.require_sandbox = false;
  plan.protected_bin_dir = *bin_dir;
  plan.fs_rules = {
      LandlockRule{.path = data_dir.string(), .access = LandlockAccess::ReadWrite, .allow_mkdir = true},
  };
  const auto applied = apply_sandbox(plan);
  res.apply_ok = applied.has_value();
  if (applied) {
    res.saw_overlap_warning = std::ranges::any_of(
        applied->warnings, [](const std::string &w) { return w.contains("overlaps protected update_bin_dir"); });
  }
  (void)write_all_fd(write_fd, &res, sizeof(res));
}

} // namespace

TEST_CASE("build_sandbox_plan builds minimal deduplicated rules without execute", "[sandbox]") {
  SandboxInputs in{};
  in.config_path = "/etc/nxdrop/config.toml";
  in.config_writable = true;
  in.lists_dir = "/var/lib/nxdrop/lists";
  in.extra_ro_list_paths = {"/etc/custom-lists/static.txt", "/var/lib/nxdrop/lists/dup.txt"};
  in.extra_rw_list_paths = {"/var/lib/nxdrop/custom-rw/remote.txt"};
  in.stats_path = "/var/lib/nxdrop/stats.bin";
  in.query_log_path = "/var/lib/nxdrop/logs/querylog.jsonl";
  in.dhcp_leases_path = "/tmp/dhcp.leases";
  in.staging_dir = "/var/lib/nxdrop/staging";
  in.protected_bin_dir = "/var/lib/nxdrop/bin";

  const SandboxPlan plan = build_sandbox_plan(in);
  REQUIRE_FALSE(plan.disabled);
  CHECK(plan.set_no_dumpable);
  CHECK(plan.drop_all_caps);
  CHECK(plan.set_no_new_privs);
  CHECK(plan.enable_landlock);
  CHECK(plan.enable_seccomp);

  const auto *cfg_rule = find_rule(plan, "/etc/nxdrop");
  REQUIRE(cfg_rule != nullptr);
  CHECK(cfg_rule->access == LandlockAccess::ReadWrite);
  CHECK_FALSE(cfg_rule->allow_mkdir);

  // Deduplication keeps ReadWrite and allow_mkdir=true when an RO entry shares lists_dir.
  const auto *lists_rule = find_rule(plan, "/var/lib/nxdrop/lists");
  REQUIRE(lists_rule != nullptr);
  CHECK(lists_rule->access == LandlockAccess::ReadWrite);
  CHECK(lists_rule->allow_mkdir);

  const auto *ro_list_rule = find_rule(plan, "/etc/custom-lists");
  REQUIRE(ro_list_rule != nullptr);
  CHECK(ro_list_rule->access == LandlockAccess::ReadOnly);

  const auto *rw_list_rule = find_rule(plan, "/var/lib/nxdrop/custom-rw");
  REQUIRE(rw_list_rule != nullptr);
  CHECK(rw_list_rule->access == LandlockAccess::ReadWrite);
  CHECK(rw_list_rule->allow_mkdir);

  const auto *stats_rule = find_rule(plan, "/var/lib/nxdrop");
  REQUIRE(stats_rule != nullptr);
  CHECK(stats_rule->access == LandlockAccess::ReadWrite);
  CHECK(stats_rule->allow_mkdir);

  const auto *qlog_rule = find_rule(plan, "/var/lib/nxdrop/logs");
  REQUIRE(qlog_rule != nullptr);
  CHECK(qlog_rule->access == LandlockAccess::ReadWrite);
  CHECK(qlog_rule->allow_mkdir);

  const auto *dhcp_rule = find_rule(plan, "/tmp");
  REQUIRE(dhcp_rule != nullptr);
  CHECK(dhcp_rule->access == LandlockAccess::ReadOnly);

  const auto *staging_rule = find_rule(plan, "/var/lib/nxdrop/staging");
  REQUIRE(staging_rule != nullptr);
  CHECK(staging_rule->access == LandlockAccess::ReadWrite);
  CHECK_FALSE(staging_rule->allow_mkdir);

  // Managed binary directory itself is never granted.
  CHECK(find_rule(plan, "/var/lib/nxdrop/bin") == nullptr);
  CHECK(plan.protected_bin_dir == "/var/lib/nxdrop/bin");

  // System runtime paths.
  CHECK(find_rule(plan, "/dev/null") != nullptr);
  CHECK(find_rule(plan, "/dev/null")->access == LandlockAccess::ReadWrite);
  CHECK(find_rule(plan, "/dev/urandom") != nullptr);
  CHECK(find_rule(plan, "/dev/urandom")->access == LandlockAccess::ReadOnly);
  CHECK(find_rule(plan, "/etc/ssl") != nullptr);
  CHECK(find_rule(plan, "/etc/resolv.conf") != nullptr);
  CHECK(find_rule(plan, "/etc/localtime") != nullptr);
  CHECK(find_rule(plan, "/lib") != nullptr);
  CHECK(find_rule(plan, "/usr/lib") != nullptr);

  // Read-only config and omitted staging dir.
  in.config_writable = false;
  in.staging_dir.clear();
  in.extra_rw_list_paths = {"/etc/nxdrop/extra.txt"};
  const SandboxPlan ro_plan = build_sandbox_plan(in);
  CHECK(find_rule(ro_plan, "/var/lib/nxdrop/staging") == nullptr);
  // Merging RW list path into RO config parent upgrades access to ReadWrite and ORs allow_mkdir.
  const auto *merged_cfg = find_rule(ro_plan, "/etc/nxdrop");
  REQUIRE(merged_cfg != nullptr);
  CHECK(merged_cfg->access == LandlockAccess::ReadWrite);
  CHECK(merged_cfg->allow_mkdir);

  SandboxInputs ro_only{};
  ro_only.config_path = "/etc/nxdrop/config.toml";
  ro_only.config_writable = false;
  ro_only.allow_core_dumps = true;
  const SandboxPlan ro_only_plan = build_sandbox_plan(ro_only);
  CHECK_FALSE(ro_only_plan.set_no_dumpable);
  REQUIRE(find_rule(ro_only_plan, "/etc/nxdrop") != nullptr);
  CHECK(find_rule(ro_only_plan, "/etc/nxdrop")->access == LandlockAccess::ReadOnly);

  // No empty paths ever emitted.
  CHECK(std::ranges::all_of(ro_only_plan.fs_rules, [](const LandlockRule &r) { return !r.path.empty(); }));

  // Disabled plan.
  SandboxInputs disabled_in{};
  disabled_in.disable_sandbox = true;
  disabled_in.require_sandbox = true;
  const SandboxPlan disabled_plan = build_sandbox_plan(disabled_in);
  CHECK(disabled_plan.disabled);
  CHECK_FALSE(disabled_plan.set_no_dumpable);
  CHECK_FALSE(disabled_plan.drop_all_caps);
  CHECK_FALSE(disabled_plan.set_no_new_privs);
  CHECK_FALSE(disabled_plan.enable_landlock);
  CHECK_FALSE(disabled_plan.enable_seccomp);
  CHECK(disabled_plan.fs_rules.empty());

  const auto skipped_report = apply_sandbox(disabled_plan);
  REQUIRE(skipped_report.has_value());
  CHECK(skipped_report->skipped);
  CHECK(format_sandbox_summary(*skipped_report) == "disabled");

  const SandboxReport full_report{
      .skipped = false,
      .dumpable_cleared = true,
      .caps_dropped = true,
      .no_new_privs_set = true,
      .landlock_applied = true,
      .landlock_abi = 5,
      .seccomp_applied = true,
      .warnings = {},
  };
  CHECK(format_sandbox_summary(full_report) == "no_dumpable,caps_dropped,no_new_privs,landlock-abi5,seccomp");
  CHECK(format_sandbox_summary(SandboxReport{}) == "none");
}

TEST_CASE("apply_sandbox enforces dumpable, cap-drop, no_new_privs, Landlock, and seccomp in child", "[sandbox]") {
  const TempDir tmp("nxdrop_sandbox");
  const auto allowed_rw = tmp.path / "allowed_rw";
  const auto allowed_ro = tmp.path / "allowed_ro";
  const auto forbidden = tmp.path / "forbidden";
  std::filesystem::create_directories(allowed_rw);
  std::filesystem::create_directories(allowed_ro);
  std::filesystem::create_directories(forbidden);

  const auto write_seed = [](const std::filesystem::path &p, std::string_view text) {
    const int fd = ::open(p.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600U);
    REQUIRE(fd >= 0);
    REQUIRE(write_all_fd(fd, text.data(), text.size()));
    (void)::close(fd);
  };
  write_seed(allowed_ro / "readable.txt", "hello-ro");
  write_seed(forbidden / "secret.txt", "secret");

  EnforcementPaths ctx{
      .allowed_rw = allowed_rw.string(),
      .allowed_ro = allowed_ro.string(),
      .forbidden = forbidden.string(),
  };
  EnforcementResult res{};
  REQUIRE(run_forked_pod(res, &run_enforcement_child, &ctx));

  REQUIRE(res.apply_ok);
  CHECK(res.caps_dropped);
  CHECK(res.no_new_privs_set);
  CHECK(res.get_no_new_privs == 1);
  CHECK(res.caps_all_zero);

  if constexpr (!test_under_sanitizer()) {
    REQUIRE(res.dumpable_cleared);
    CHECK(res.get_dumpable == 0);
  } else {
    CHECK_FALSE(res.dumpable_cleared);
  }

  CHECK(res.rw_write_rename_ok);
  CHECK(res.ro_read_ok);

  if constexpr (!test_under_sanitizer()) {
    if (host_supports_landlock()) {
      REQUIRE(res.landlock_applied);
      INFO("Landlock ABI: " << res.landlock_abi);
      CHECK(res.landlock_abi >= 1);
      CHECK(res.ro_write_errno == EACCES);
      CHECK(res.forbidden_read_errno == EACCES);
      CHECK(res.forbidden_write_errno == EACCES);
    }

    if (host_supports_seccomp()) {
      REQUIRE(res.seccomp_applied);
      CHECK(res.execve_errno == EPERM);
#ifdef SYS_fork
      CHECK(res.sys_fork_errno == EPERM);
#endif
      CHECK(res.libc_fork_errno == EPERM);
#ifdef SYS_clone
      CHECK(res.clone_newuser_errno == EPERM);
#endif
#ifdef __x86_64__
      CHECK(res.x32_syscall_errno == EPERM);
#endif
      CHECK(res.ptrace_errno == EPERM);
    }
  } else {
    CHECK_FALSE(res.landlock_applied);
    CHECK_FALSE(res.seccomp_applied);
  }

  CHECK(res.thread_ok);
  CHECK(res.udp_ok);
  CHECK(res.tcp_ok);
  CHECK(res.epoll_ok);
}

TEST_CASE("daemon bind-then-sandbox keeps single thread and serves HTTP and DNS after lockdown", "[sandbox]") {
  const TempDir tmp("nxdrop_sandbox_daemon");
  const auto allowed_rw = tmp.path / "allowed_rw";
  const auto forbidden = tmp.path / "forbidden";
  std::filesystem::create_directories(allowed_rw);
  std::filesystem::create_directories(forbidden);

  const auto secret = forbidden / "secret.txt";
  const int fd = ::open(secret.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600U);
  REQUIRE(fd >= 0);
  REQUIRE(write_all_fd(fd, "secret", 6));
  (void)::close(fd);

  EnforcementPaths ctx{
      .allowed_rw = allowed_rw.string(),
      .allowed_ro = {},
      .forbidden = forbidden.string(),
  };
  DaemonIntegrationResult res{};
  REQUIRE(run_forked_pod(res, &run_daemon_integration_child, &ctx));

  REQUIRE(res.setup_ok);
#ifdef __SANITIZE_THREAD__
  constexpr bool kUnderTsan = true;
#elifdef __has_feature
#if __has_feature(thread_sanitizer)
  constexpr bool kUnderTsan = true;
#else
  constexpr bool kUnderTsan = false;
#endif
#else
  constexpr bool kUnderTsan = false;
#endif
  if constexpr (kUnderTsan) {
    // ThreadSanitizer spawns its own background runtime thread before main().
    CHECK(res.threads_before_sandbox >= 1);
  } else {
    CHECK(res.threads_before_sandbox == 1);
  }
  REQUIRE(res.apply_ok);
  CHECK(res.http_status == 200);
  CHECK(res.dns_blocked_ok);
  if constexpr (!test_under_sanitizer()) {
    if (host_supports_landlock()) {
      REQUIRE(res.landlock_applied);
      CHECK(res.forbidden_open_errno == EACCES);
    }
  } else {
    CHECK_FALSE(res.landlock_applied);
  }
}

TEST_CASE("apply_sandbox detects ReadWrite overlap with protected_bin_dir", "[sandbox]") {
  const TempDir tmp("nxdrop_sandbox_overlap");
  const auto bin_dir = tmp.path / "bin";
  const auto data_dir = tmp.path / "data";
  std::filesystem::create_directories(bin_dir);
  std::filesystem::create_directories(data_dir);

  // Overlapping RW ancestor with require_sandbox=true fails closed before applying sandbox.
  SandboxInputs overlap_in{};
  overlap_in.stats_path = (tmp.path / "stats.bin").string();
  overlap_in.protected_bin_dir = bin_dir.string();
  overlap_in.require_sandbox = true;
  const auto fail_res = apply_sandbox(build_sandbox_plan(overlap_in));
  REQUIRE_FALSE(fail_res.has_value());
  CHECK(fail_res.error().code == ErrorCode::InvalidArgument);

  // Overlapping RW ancestor without require_sandbox emits warning.
  const std::string bin_str = bin_dir.string();
  OverlapCheckResult warn_res{};
  REQUIRE(run_forked_pod(warn_res, &run_overlap_warning_child, &bin_str));
  CHECK(warn_res.apply_ok);
  CHECK(warn_res.saw_overlap_warning);

  // Sibling /data directory does NOT overlap /bin.
  OverlapCheckResult ok_res{};
  REQUIRE(run_forked_pod(ok_res, &run_non_overlap_child, &bin_str));
  CHECK(ok_res.apply_ok);
  CHECK_FALSE(ok_res.saw_overlap_warning);
}

TEST_CASE("preflight exec_capture enforces Landlock, seccomp, cap-drop, and minimal envp", "[sandbox][update]") {
  const TempDir tmp("nxdrop_preflight_probe");
  const auto config_path = tmp.path / "config.toml";
  const auto sibling_secret = tmp.path / "sibling_secret.txt";
  const auto forbidden_write = tmp.path / "forbidden_write.txt";

  const auto write_seed = [](const std::filesystem::path &p, std::string_view text) {
    const int fd = ::open(p.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600U);
    REQUIRE(fd >= 0);
    REQUIRE(write_all_fd(fd, text.data(), text.size()));
    (void)::close(fd);
  };
  write_seed(config_path, "[server]\nlisten_udp = \"127.0.0.1:5353\"\n");
  write_seed(sibling_secret, "top-secret");

  REQUIRE(::setenv("NXDROP_TEST_SECRET_ENV", "leaked", 1) == 0);
  const auto res = update_detail::exec_capture(
      NXDROP_TEST_PREFLIGHT_HELPER_PATH,
      {"--probe-sandbox", config_path.string(), sibling_secret.string(), forbidden_write.string()}, 5000,
      config_path.string());
  (void)::unsetenv("NXDROP_TEST_SECRET_ENV");

  REQUIRE(res.has_value());
  REQUIRE_FALSE(res->timed_out);
  REQUIRE(res->exited_ok);

  std::unordered_map<std::string, std::string> kv;
  std::size_t pos = 0;
  while (pos < res->output.size()) {
    const std::size_t nl = res->output.find('\n', pos);
    const std::string_view line = (nl == std::string_view::npos) ? std::string_view(res->output).substr(pos)
                                                                 : std::string_view(res->output).substr(pos, nl - pos);
    if (const std::size_t eq = line.find('='); eq != std::string_view::npos) {
      kv.emplace(std::string(line.substr(0, eq)), std::string(line.substr(eq + 1U)));
    }
    if (nl == std::string_view::npos) {
      break;
    }
    pos = nl + 1U;
  }

  INFO("Probe output:\n" << res->output);
  CHECK(kv["config_read"] == "ok");
  CHECK(kv["secret_env_present"] == "0");
  CHECK(kv["no_new_privs"] == "1");
  CHECK(kv["caps_all_zero"] == "1");

#if !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
  bool sanitizer = false;
#ifdef __has_feature
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
  sanitizer = true;
#endif
#endif
  if (!sanitizer) {
#if defined(SYS_landlock_create_ruleset)
    if (::syscall(SYS_landlock_create_ruleset, nullptr, 0, LANDLOCK_CREATE_RULESET_VERSION) > 0) {
      CHECK(kv["sibling_read_errno"] == "EACCES");
      CHECK(kv["forbidden_write_errno"] == "EACCES");
      CHECK_FALSE(std::filesystem::exists(forbidden_write));
    }
#endif
    CHECK(kv["socket_errno"] == "EPERM");
    CHECK(kv["fork_errno"] == "EPERM");
  }
#endif
}

TEST_CASE("run_preflight succeeds on real nxdrop binary under preflight sandbox", "[sandbox][update]") {
  const TempDir tmp("nxdrop_real_preflight");
  const auto config_path = tmp.path / "config.toml";
  constexpr std::string_view kCfg =
      "[server]\nlisten_udp = \"127.0.0.1:5353\"\n[upstreams]\nservers = [\"udp://1.1.1.1:53\"]\n";
  const int fd = ::open(config_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600U);
  REQUIRE(fd >= 0);
  REQUIRE(write_all_fd(fd, kCfg.data(), kCfg.size()));
  (void)::close(fd);

  const std::optional<SemVer> expected = parse_semver(kVersion);
  REQUIRE(expected.has_value());
  std::optional<SemVer> detected;
  const Status pf = update_detail::run_preflight(NXDROP_BIN_PATH, config_path.string(), expected, &detected);
  INFO("Preflight error: " << (pf ? std::string{} : pf.error().message));
  REQUIRE(pf.has_value());
  REQUIRE(detected.has_value());
  CHECK(*detected == *expected);
}
