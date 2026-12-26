// SPDX-License-Identifier: BSD-3-Clause

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <linux/capability.h>
#include <print>
#include <string>
#include <string_view>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace {

constexpr std::size_t kVersionSlotSize = 48U;
constexpr std::size_t kActionSlotSize = 64U;

// Fixed patchable slots so TestSelfUpdate can stamp distinct ELF binaries with unique SHA-256 digests.
// Keep the prefix strings solely inside these arrays so each marker occurs once in the ELF binary.
alignas(16) std::array<char, kVersionSlotSize> kVersionSlot{"NXDROP_VER_SLOT=0.1.2"};
alignas(16) std::array<char, kActionSlotSize> kActionSlot{"NXDROP_ACT_SLOT=exit0"};

template <std::size_t N> [[nodiscard]] std::string read_slot_value(const std::array<char, N> &slot) {
  const volatile char *bytes = slot.data();
  std::string raw;
  raw.reserve(N);
  for (std::size_t i = 0; i < N; ++i) {
    const char c = bytes[i];
    if (c == '\0') {
      break;
    }
    raw.push_back(c);
  }
  if (const std::size_t eq = raw.find('='); eq != std::string::npos) {
    return raw.substr(eq + 1U);
  }
  return raw;
}

[[nodiscard]] std::string errno_name(int err) {
  switch (err) {
  case 0:
    return "ok";
  case EACCES:
    return "EACCES";
  case EPERM:
    return "EPERM";
  case ENOENT:
    return "ENOENT";
  case ENOSYS:
    return "ENOSYS";
  case EINVAL:
    return "EINVAL";
  default:
    return std::to_string(err);
  }
}

[[nodiscard]] bool check_caps_all_zero() noexcept {
  __user_cap_header_struct hdr{};
  hdr.version = _LINUX_CAPABILITY_VERSION_3;
  hdr.pid = 0;
  std::array<__user_cap_data_struct, _LINUX_CAPABILITY_U32S_3> data{};
  if (::syscall(SYS_capget, &hdr, data.data()) != 0) {
    return false;
  }
  for (const auto &d : data) {
    if (d.effective != 0U || d.permitted != 0U || d.inheritable != 0U) {
      return false;
    }
  }
#ifdef PR_CAP_AMBIENT_IS_SET
  for (unsigned long cap = 0; cap < 64UL; ++cap) {
    const int is_set = ::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, cap, 0, 0);
    if (is_set == 1) {
      return false;
    }
    if (is_set < 0 && errno == EINVAL) {
      break;
    }
  }
#endif
  return true;
}

int run_probe_sandbox(const char *config_path, const char *sibling_secret_path, const char *forbidden_write_path) {
  // 1. config_path read (expected: ok).
  {
    const int fd = ::open(config_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
      std::println("config_read={}", errno_name(errno));
    } else {
      std::array<char, 64> buf{};
      const ssize_t n = ::read(fd, buf.data(), buf.size());
      const int err = (n < 0) ? errno : 0;
      (void)::close(fd);
      std::println("config_read={}", err == 0 ? "ok" : errno_name(err));
    }
  }

  // 2. sibling_secret_path read (expected: EACCES under Landlock).
  {
    const int fd = ::open(sibling_secret_path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
      (void)::close(fd);
      std::println("sibling_read_errno=ok");
    } else {
      std::println("sibling_read_errno={}", errno_name(errno));
    }
  }

  // 3. forbidden_write_path write+create (expected: EACCES under Landlock).
  {
    const int fd = ::open(forbidden_write_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600U);
    if (fd >= 0) {
      (void)::close(fd);
      std::println("forbidden_write_errno=ok");
    } else {
      std::println("forbidden_write_errno={}", errno_name(errno));
    }
  }

  // 4. socket(AF_INET, SOCK_DGRAM, 0) (expected: EPERM under seccomp).
  {
    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd >= 0) {
      (void)::close(fd);
      std::println("socket_errno=ok");
    } else {
      std::println("socket_errno={}", errno_name(errno));
    }
  }

  // 5. fork() (expected: EPERM under seccomp).
  {
    const pid_t pid = ::fork();
    if (pid == 0) {
      ::_exit(0);
    }
    if (pid > 0) {
      int status = 0;
      (void)::waitpid(pid, &status, 0);
      std::println("fork_errno=ok");
    } else {
      std::println("fork_errno={}", errno_name(errno));
    }
  }

  // 6. Secret env var must be stripped by minimal envp.
  const int secret_present =
      (std::getenv("NXDROP_TEST_SECRET_ENV") != nullptr) ? 1 : 0; // NOLINT(concurrency-mt-unsafe)
  std::println("secret_env_present={}", secret_present);

  // 7. no_new_privs and capability sets.
  const int nnp = ::prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
  std::println("no_new_privs={}", nnp);
  std::println("caps_all_zero={}", check_caps_all_zero() ? 1 : 0);
  (void)std::fflush(stdout);
  return 0;
}

[[nodiscard]] bool write_all(int fd, std::string_view data) noexcept {
  std::size_t off = 0;
  while (off < data.size()) {
    const ssize_t n = ::write(fd, data.data() + off, data.size() - off);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    off += static_cast<std::size_t>(n);
  }
  return true;
}

[[nodiscard]] bool write_file(const std::filesystem::path &path, std::string_view content, mode_t mode, bool append) {
  const int flags = O_WRONLY | O_CREAT | (append ? O_APPEND : O_TRUNC) | O_CLOEXEC;
  const int fd = ::open(path.c_str(), flags, mode);
  if (fd < 0) {
    return false;
  }
  const bool ok = write_all(fd, content);
  (void)::close(fd);
  return ok;
}

[[nodiscard]] bool read_file(const std::filesystem::path &path, std::string &out) {
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    return false;
  }
  out.clear();
  std::array<char, 8192> buf{};
  for (;;) {
    const ssize_t n = ::read(fd, buf.data(), buf.size());
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      (void)::close(fd);
      return false;
    }
    if (n == 0) {
      break;
    }
    out.append(buf.data(), static_cast<std::size_t>(n));
  }
  (void)::close(fd);
  return true;
}

[[nodiscard]] bool copy_file_mode(const std::filesystem::path &src, const std::filesystem::path &dst, mode_t mode) {
  std::string data;
  if (!read_file(src, data)) {
    return false;
  }
  if (!write_file(dst, data, mode, false)) {
    return false;
  }
  return ::chmod(dst.c_str(), mode) == 0;
}

[[nodiscard]] bool stage_triplet_from_base(const std::filesystem::path &src_base, const std::filesystem::path &dst_base,
                                           bool tamper_bin = false, bool tamper_manifest = false) {
  std::string bin;
  std::string mf;
  std::string sg;
  if (!read_file(src_base, bin) || !read_file(src_base.string() + ".manifest", mf) ||
      !read_file(src_base.string() + ".sig", sg)) {
    return false;
  }
  if (tamper_bin) {
    bin.append("#tamper\n");
  }
  if (tamper_manifest) {
    mf.push_back(' ');
  }
  return write_file(dst_base, bin, 0600U, false) && write_file(dst_base.string() + ".manifest", mf, 0600U, false) &&
         write_file(dst_base.string() + ".sig", sg, 0600U, false);
}

[[nodiscard]] std::string ipc_rpc(int fd, std::string_view msg) {
  const ssize_t sent = ::send(fd, msg.data(), msg.size(), MSG_NOSIGNAL);
  if (sent < 0 || static_cast<std::size_t>(sent) != msg.size()) {
    return {};
  }
  std::array<char, 9216> buf{};
  const ssize_t n = ::recv(fd, buf.data(), buf.size(), 0);
  if (n <= 0) {
    return {};
  }
  return {buf.data(), static_cast<std::size_t>(n)};
}

[[nodiscard]] std::string parse_boot_info_field(std::string_view resp, std::size_t index) {
  if (!resp.starts_with("OK\n")) {
    return {};
  }
  const std::string_view body = resp.substr(3U);
  std::size_t cur = 0;
  for (std::size_t i = 0; i <= index; ++i) {
    const std::size_t tab = body.find('\t', cur);
    const std::string_view field = (tab == std::string_view::npos) ? body.substr(cur) : body.substr(cur, tab - cur);
    if (i == index) {
      return std::string(field);
    }
    if (tab == std::string_view::npos) {
      return {};
    }
    cur = tab + 1U;
  }
  return {};
}

[[nodiscard]] bool path_lexists(const std::filesystem::path &p) noexcept {
  struct stat st{};
  return ::lstat(p.c_str(), &st) == 0;
}

int run_worker_action(std::string_view action, int sup_fd) {
  const std::string bi = ipc_rpc(sup_fd, "BOOT_INFO");
  if (!bi.starts_with("OK\n")) {
    return 10;
  }
  const std::string staging_str = parse_boot_info_field(bi, 3U);
  const std::string bin_dir_str = parse_boot_info_field(bi, 4U);
  if (bin_dir_str.empty()) {
    return 11;
  }
  const std::filesystem::path bin_dir(bin_dir_str);
  const std::filesystem::path base_dir = bin_dir.parent_path();
  const std::filesystem::path staging_dir(staging_str);

  if (action == "fail_version_touch_prev") {
    return write_file(base_dir / "prev_executed", "1\n", 0644U, false) ? 0 : 12;
  }
  if (action == "fail_version_touch_preflight") {
    return write_file(base_dir / "preflight_ran", "1\n", 0644U, false) ? 0 : 12;
  }

  if (action == "e2e_v020") {
    const auto pending = bin_dir / "pending_update";
    const auto report = base_dir / "sup_report.txt";
    if (!path_lexists(pending)) {
      return 20;
    }
    if (!bi.starts_with("OK\n1\t0.1.2\t")) {
      return 21;
    }
    if (ipc_rpc(sup_fd, "HEALTHY") != "OK") {
      return 22;
    }
    if (path_lexists(pending)) {
      return 23;
    }
    if (ipc_rpc(sup_fd, "ROLLBACK") != "OK") {
      return 24;
    }
    return write_file(report, "GEN2_OK\n", 0644U, true) ? 0 : 25;
  }

  if (action == "e2e_v012") {
    const auto report = base_dir / "sup_report.txt";
    const auto payload = base_dir / "v020_payload";
    if (!path_lexists(report)) {
      if (ipc_rpc(sup_fd, "HEALTHY") != "OK") {
        return 30;
      }
      if (!ipc_rpc(sup_fd, "APPLY\n../evil\n0.2.0").starts_with("ERR\n")) {
        return 31;
      }
      const auto sym = staging_dir / "nxdrop.symlink";
      (void)::unlink(sym.c_str());
      if (::symlink(payload.c_str(), sym.c_str()) != 0) {
        return 32;
      }
      if (!ipc_rpc(sup_fd, "APPLY\nnxdrop.symlink\n0.2.0").starts_with("ERR\n")) {
        return 33;
      }
      if (path_lexists(sym)) {
        return 34;
      }
      const auto staged = staging_dir / "nxdrop.staged.1";
      if (!copy_file_mode(payload, staged, 0600U) ||
          !copy_file_mode(payload.string() + ".manifest", staged.string() + ".manifest", 0600U) ||
          !copy_file_mode(payload.string() + ".sig", staged.string() + ".sig", 0600U)) {
        return 35;
      }
      if (ipc_rpc(sup_fd, "APPLY\nnxdrop.staged.1\n0.2.0") != "OK") {
        return 36;
      }
      const auto pending = bin_dir / "pending_update";
      if (!path_lexists(pending)) {
        return 37;
      }
      if (!ipc_rpc(sup_fd, "HEALTHY").starts_with("ERR\n") || !path_lexists(pending)) {
        return 38;
      }
      return write_file(report, "GEN1_OK\n", 0644U, true) ? 0 : 39;
    }
    if (!bi.contains("1\t0.2.0\t")) {
      return 40;
    }
    return write_file(report, "GEN3_OK\n", 0644U, true) ? 0 : 41;
  }

  if (action == "sec_v020") {
    const auto assert_cleaned = [](const std::filesystem::path &p) {
      return !path_lexists(p) && !path_lexists(p.string() + ".manifest") && !path_lexists(p.string() + ".sig");
    };
    const auto expect_integrity_err = [](const std::string &reply, std::string_view expected_substr) {
      return reply.starts_with("ERR\n") && !reply.contains("--version") && reply.contains(expected_substr);
    };
    const auto t1 = staging_dir / "nxdrop.t1";
    if (!stage_triplet_from_base(base_dir / "case_tampered_bin", t1, true, false) ||
        !expect_integrity_err(ipc_rpc(sup_fd, "APPLY\nnxdrop.t1\n0.2.1"), "staged binary") || !assert_cleaned(t1)) {
      return 41;
    }
    const auto t2 = staging_dir / "nxdrop.t2";
    if (!stage_triplet_from_base(base_dir / "case_valid_021", t2, false, true) ||
        !expect_integrity_err(ipc_rpc(sup_fd, "APPLY\nnxdrop.t2\n0.2.1"), "signature") || !assert_cleaned(t2)) {
      return 42;
    }
    const auto t3 = staging_dir / "nxdrop.t3";
    if (!stage_triplet_from_base(base_dir / "case_wrong_key", t3) ||
        !expect_integrity_err(ipc_rpc(sup_fd, "APPLY\nnxdrop.t3\n0.2.1"), "signature")) {
      return 43;
    }
    const auto t4 = staging_dir / "nxdrop.t4";
    if (!stage_triplet_from_base(base_dir / "case_wrong_target", t4) ||
        !expect_integrity_err(ipc_rpc(sup_fd, "APPLY\nnxdrop.t4\n0.2.1"), "target")) {
      return 44;
    }
    const auto t5 = staging_dir / "nxdrop.t5";
    if (!stage_triplet_from_base(base_dir / "case_downgrade", t5) ||
        !expect_integrity_err(ipc_rpc(sup_fd, "APPLY\nnxdrop.t5\n0.1.5"), "newer")) {
      return 45;
    }
    const auto t6 = staging_dir / "nxdrop.t6";
    if (!stage_triplet_from_base(base_dir / "case_replay", t6) ||
        !expect_integrity_err(ipc_rpc(sup_fd, "APPLY\nnxdrop.t6\n0.2.0"), "newer")) {
      return 46;
    }
    const std::string long_req = "APPLY\n" + std::string(120U, 'a') + "\n0.2.1";
    if (!expect_integrity_err(ipc_rpc(sup_fd, long_req), "filename")) {
      return 47;
    }
    return write_file(base_dir / "sec_results.txt", "ALL_REJECTED\n", 0644U, false) ? 0 : 48;
  }

  if (action == "empty_keys_v012") {
    if (!bi.contains("self-update signing keys are not configured in this build")) {
      return 50;
    }
    const auto staged = staging_dir / "nxdrop.empty.1";
    if (!stage_triplet_from_base(base_dir / "payload_020", staged)) {
      return 51;
    }
    const std::string r = ipc_rpc(sup_fd, "APPLY\nnxdrop.empty.1\n0.2.0");
    return (r.starts_with("ERR\n") && r.contains("signing keys")) ? 0 : 52;
  }

  if (action == "rot_v012") {
    const auto staged = staging_dir / "nxdrop.rot.1";
    if (!stage_triplet_from_base(base_dir / "payload_rot", staged)) {
      return 60;
    }
    return (ipc_rpc(sup_fd, "APPLY\nnxdrop.rot.1\n0.2.0") == "OK") ? 0 : 61;
  }

  if (action == "rot_v020") {
    if (ipc_rpc(sup_fd, "HEALTHY") != "OK") {
      return 62;
    }
    return write_file(base_dir / "rotated_ok", "OK\n", 0644U, false) ? 0 : 63;
  }

  if (action == "rb_tampered_v020") {
    if (!bi.starts_with("OK\n0\t")) {
      return 70;
    }
    const std::string rb_reply = ipc_rpc(sup_fd, "ROLLBACK");
    if (!rb_reply.starts_with("ERR\n")) {
      return 71;
    }
    return write_file(base_dir / "rb_res.txt", rb_reply + "\n", 0644U, false) ? 0 : 72;
  }

  if (action == "rb_swap_v030") {
    if (!bi.starts_with("OK\n1\t0.2.0\t")) {
      return 80;
    }
    if (ipc_rpc(sup_fd, "ROLLBACK") != "OK") {
      return 81;
    }
    return write_file(base_dir / "swap_report.txt", "V030_RB\n", 0644U, true) ? 0 : 82;
  }

  if (action == "rb_swap_v020") {
    if (!bi.starts_with("OK\n1\t0.3.0\t")) {
      return 83;
    }
    return write_file(base_dir / "swap_report.txt", "V020_BOOT\n", 0644U, true) ? 0 : 84;
  }

  return 0;
}

} // namespace

int main(int argc, char **argv) { // NOLINT(misc-const-correctness)
  try {
    if (argc >= 5 && std::string_view(argv[1]) == "--probe-sandbox") {
      return run_probe_sandbox(argv[2], argv[3], argv[4]);
    }

    const std::string ver = read_slot_value(kVersionSlot);
    const std::string action = read_slot_value(kActionSlot);

    for (int i = 1; i < argc; ++i) {
      const std::string_view arg(argv[i]);
      if (arg == "--version") {
        if (action == "fail_version" || action == "fail_version_touch_prev" ||
            action == "fail_version_touch_preflight") {
          return 1;
        }
        std::println("nxdrop {}", ver);
        (void)std::fflush(stdout);
        return 0;
      }
      if (arg == "--validate-config") {
        const char *cfg_path = nullptr;
        for (int j = 1; j + 1 < argc; ++j) {
          if (std::string_view(argv[j]) == "--config") {
            cfg_path = argv[j + 1];
            break;
          }
        }
        if (cfg_path == nullptr) {
          return 1;
        }
        const int fd = ::open(cfg_path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
          return 1;
        }
        std::array<char, 256> buf{};
        const ssize_t n = ::read(fd, buf.data(), buf.size());
        (void)::close(fd);
        return n >= 0 ? 0 : 1;
      }
    }

    const char *fd_env = std::getenv("NXDROP_SUPERVISOR_FD"); // NOLINT(concurrency-mt-unsafe)
    if (fd_env != nullptr && *fd_env != '\0') {
      char *end = nullptr;
      const long fd = std::strtol(fd_env, &end, 10);
      if (end != fd_env && *end == '\0' && fd >= 0) {
        return run_worker_action(action, static_cast<int>(fd));
      }
    }

    return 0;
  } catch (...) {
    return 1;
  }
}
