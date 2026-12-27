// SPDX-License-Identifier: BSD-3-Clause

#include <sandbox/Sandbox.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <format>
#include <limits>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <span>
#include <string>
#include <string_view>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <system_error>
#include <unistd.h>
#include <vector>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

constexpr bool is_sanitizer_build() noexcept {
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
  return true;
#elifdef __has_feature
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
  return true;
#else
  return false;
#endif
#else
  return false;
#endif
}

struct UniqueFd {
  int fd{-1};
  UniqueFd() = default;
  explicit UniqueFd(int f) noexcept : fd(f) {}
  ~UniqueFd() {
    if (fd >= 0) {
      (void)::close(fd);
    }
  }
  UniqueFd(const UniqueFd &) = delete;
  UniqueFd &operator=(const UniqueFd &) = delete;
  UniqueFd(UniqueFd &&other) noexcept : fd(other.fd) { other.fd = -1; }
  UniqueFd &operator=(UniqueFd &&other) noexcept {
    if (this != &other) {
      if (fd >= 0) {
        (void)::close(fd);
      }
      fd = other.fd;
      other.fd = -1;
    }
    return *this;
  }
};

[[nodiscard]] std::string parent_dir_or_dot(std::string_view path) {
  if (path.empty()) {
    return {};
  }
  const std::filesystem::path parent = std::filesystem::path(path).parent_path();
  return parent.empty() ? std::string(".") : parent.string();
}

void merge_rule(std::vector<LandlockRule> &rules, std::string path, LandlockAccess access, bool allow_mkdir) {
  if (path.empty()) {
    return;
  }
  for (LandlockRule &existing : rules) {
    if (existing.path == path) {
      if (access == LandlockAccess::ReadWrite) {
        existing.access = LandlockAccess::ReadWrite;
      }
      existing.allow_mkdir = existing.allow_mkdir || allow_mkdir;
      return;
    }
  }
  rules.push_back(LandlockRule{.path = std::move(path), .access = access, .allow_mkdir = allow_mkdir});
}

void strip_trailing_separators(std::filesystem::path &path) {
  while (path != path.root_path() && path.filename().empty()) {
    path = path.parent_path();
  }
}

[[nodiscard]] std::filesystem::path normalize_for_overlap(std::string_view raw) {
  std::error_code ec;
  std::filesystem::path p = std::filesystem::weakly_canonical(std::filesystem::path(raw), ec);
  if (ec) {
    ec.clear();
    p = std::filesystem::absolute(std::filesystem::path(raw), ec);
    if (ec) {
      p = std::filesystem::path(raw);
    }
    p = p.lexically_normal();
  }
  strip_trailing_separators(p);
  return p;
}

[[nodiscard]] bool is_same_or_ancestor(const std::filesystem::path &ancestor, const std::filesystem::path &target) {
  auto anc_it = ancestor.begin();
  const auto anc_end = ancestor.end();
  auto tgt_it = target.begin();
  const auto tgt_end = target.end();
  for (; anc_it != anc_end; ++anc_it, ++tgt_it) {
    if (tgt_it == tgt_end || *tgt_it != *anc_it) {
      return false;
    }
  }
  return true;
}

[[nodiscard]] Status check_protected_bin_dir_overlap(const SandboxPlan &plan, SandboxReport &report) {
  if (!plan.enable_landlock || plan.protected_bin_dir.empty()) {
    return {};
  }
  const std::filesystem::path bin_dir = normalize_for_overlap(plan.protected_bin_dir);
  for (const LandlockRule &rule : plan.fs_rules) {
    if (rule.access != LandlockAccess::ReadWrite || rule.path.empty()) {
      continue;
    }
    const std::filesystem::path rule_path = normalize_for_overlap(rule.path);
    if (is_same_or_ancestor(rule_path, bin_dir)) {
      if (plan.require_sandbox) {
        return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                     .sys_errno = 0,
                                     .message = "ReadWrite Landlock rule overlaps protected update_bin_dir"});
      }
      report.warnings.push_back(std::format(
          "ReadWrite Landlock rule '{}' overlaps protected update_bin_dir '{}'; move stats_path/query_log_path into "
          "a sibling subdirectory such as /var/lib/nxdrop/data",
          rule.path, plan.protected_bin_dir));
      return {};
    }
  }
  return {};
}

[[nodiscard]] std::string format_errno_msg(std::string_view prefix, int err) {
  const std::string text = std::generic_category().message(err);
  return std::format("{}: {} (errno={})", prefix, text, err);
}

[[nodiscard]] Status clear_dumpable(const SandboxPlan &plan, SandboxReport &report) {
  if (!plan.set_no_dumpable || is_sanitizer_build()) {
    return {};
  }
  if (::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
    const int err = errno;
    if (plan.require_sandbox) {
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "prctl(PR_SET_DUMPABLE, 0) failed"});
    }
    report.warnings.push_back(format_errno_msg("prctl(PR_SET_DUMPABLE, 0) failed", err));
    return {};
  }
  report.dumpable_cleared = true;
  return {};
}

[[nodiscard]] Status drop_capabilities(const SandboxPlan &plan, SandboxReport &report) {
  if (!plan.drop_all_caps) {
    return {};
  }
#ifdef PR_CAP_AMBIENT_CLEAR_ALL
  (void)::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
#endif
  for (unsigned long cap = 0; cap < 64UL; ++cap) {
    if (::prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) != 0) {
      if (errno == EINVAL || errno == EPERM) {
        break;
      }
    }
  }
  __user_cap_header_struct hdr{};
  hdr.version = _LINUX_CAPABILITY_VERSION_3;
  hdr.pid = 0;
  std::array<__user_cap_data_struct, _LINUX_CAPABILITY_U32S_3> data{};
  if (::syscall(SYS_capset, &hdr, data.data()) != 0) {
    const int err = errno;
    if (plan.require_sandbox) {
      return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "capset(0) failed"});
    }
    report.warnings.push_back(format_errno_msg("capset(0) failed", err));
    return {};
  }
  report.caps_dropped = true;
  return {};
}

[[nodiscard]] Status enable_no_new_privs(const SandboxPlan &plan, SandboxReport &report) {
  if (!plan.set_no_new_privs) {
    return {};
  }
  if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
    const int err = errno;
    if (plan.require_sandbox) {
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "prctl(PR_SET_NO_NEW_PRIVS, 1) failed"});
    }
    report.warnings.push_back(format_errno_msg("prctl(PR_SET_NO_NEW_PRIVS, 1) failed", err));
    return {};
  }
  report.no_new_privs_set = true;
  return {};
}

[[nodiscard]] std::uint64_t landlock_handled_fs_rights(int abi) noexcept {
  std::uint64_t rights = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_READ_FILE |
                         LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE |
                         LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_MAKE_REG |
                         LANDLOCK_ACCESS_FS_MAKE_SOCK | LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_BLOCK |
                         LANDLOCK_ACCESS_FS_MAKE_SYM;
#ifdef LANDLOCK_ACCESS_FS_REFER
  if (abi >= 2) {
    rights |= LANDLOCK_ACCESS_FS_REFER;
  }
#endif
#ifdef LANDLOCK_ACCESS_FS_TRUNCATE
  if (abi >= 3) {
    rights |= LANDLOCK_ACCESS_FS_TRUNCATE;
  }
#endif
  return rights;
}

[[nodiscard]] std::uint64_t landlock_rule_access(const LandlockRule &rule, bool is_dir, int abi) noexcept {
  const bool rw = (rule.access == LandlockAccess::ReadWrite);
  if (!is_dir) {
    std::uint64_t acc = LANDLOCK_ACCESS_FS_READ_FILE;
    if (rw) {
      acc |= LANDLOCK_ACCESS_FS_WRITE_FILE;
#ifdef LANDLOCK_ACCESS_FS_TRUNCATE
      if (abi >= 3) {
        acc |= LANDLOCK_ACCESS_FS_TRUNCATE;
      }
#endif
    }
    return acc;
  }

  std::uint64_t acc = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
  if (rw) {
    acc |= LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_MAKE_REG;
    if (rule.allow_mkdir) {
      acc |= LANDLOCK_ACCESS_FS_MAKE_DIR;
    }
#ifdef LANDLOCK_ACCESS_FS_REFER
    if (abi >= 2) {
      acc |= LANDLOCK_ACCESS_FS_REFER;
    }
#endif
#ifdef LANDLOCK_ACCESS_FS_TRUNCATE
    if (abi >= 3) {
      acc |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
#endif
  }
  return acc;
}

[[nodiscard]] Status apply_landlock(const SandboxPlan &plan, SandboxReport &report) {
  if (!plan.enable_landlock || is_sanitizer_build()) {
    return {};
  }
#if !defined(SYS_landlock_create_ruleset) || !defined(SYS_landlock_add_rule) || !defined(SYS_landlock_restrict_self)
  if (plan.require_sandbox) {
    return std::unexpected(
        Error{.code = ErrorCode::NotSupported, .sys_errno = ENOSYS, .message = "Landlock syscalls unavailable"});
  }
  report.warnings.emplace_back("landlock unavailable at compile time; skipping filesystem sandbox");
  return {};
#else
  const long abi_rc = ::syscall(SYS_landlock_create_ruleset, nullptr, 0, LANDLOCK_CREATE_RULESET_VERSION);
  if (abi_rc <= 0) {
    const int err = errno;
    if (err == ENOSYS || err == EOPNOTSUPP) {
      if (plan.require_sandbox) {
        return std::unexpected(Error{.code = ErrorCode::NotSupported,
                                     .sys_errno = err,
                                     .message = "Landlock LSM is not supported by this kernel"});
      }
      report.warnings.push_back(format_errno_msg("landlock unavailable; skipping filesystem sandbox", err));
      return {};
    }
    if (plan.require_sandbox) {
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "landlock ABI probe failed"});
    }
    report.warnings.push_back(format_errno_msg("landlock ABI probe failed; skipping", err));
    return {};
  }

  const int abi = static_cast<int>(abi_rc);
  report.landlock_abi = abi;

  struct landlock_ruleset_attr attr{};
  attr.handled_access_fs = landlock_handled_fs_rights(abi);

  const UniqueFd ruleset_fd(
      static_cast<int>(::syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), std::uint32_t{0})));
  if (ruleset_fd.fd < 0) {
    const int err = errno;
    if (plan.require_sandbox) {
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "landlock_create_ruleset failed"});
    }
    report.warnings.push_back(format_errno_msg("landlock_create_ruleset failed; skipping", err));
    return {};
  }

  for (const LandlockRule &rule : plan.fs_rules) {
    std::error_code ec;
    const std::filesystem::path resolved = std::filesystem::canonical(rule.path, ec);
    if (ec) {
      continue;
    }
    const UniqueFd path_fd(::open(resolved.c_str(), O_PATH | O_CLOEXEC));
    if (path_fd.fd < 0) {
      continue;
    }
    struct stat st{};
    if (::fstat(path_fd.fd, &st) != 0) {
      continue;
    }
    const bool is_dir = S_ISDIR(st.st_mode);
    struct landlock_path_beneath_attr beneath{};
    beneath.allowed_access = landlock_rule_access(rule, is_dir, abi);
    beneath.parent_fd = path_fd.fd;
    if (::syscall(SYS_landlock_add_rule, ruleset_fd.fd, LANDLOCK_RULE_PATH_BENEATH, &beneath, std::uint32_t{0}) != 0) {
      const int err = errno;
      if (plan.require_sandbox) {
        return std::unexpected(
            Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "landlock_add_rule failed"});
      }
      report.warnings.push_back(
          format_errno_msg(std::format("landlock_add_rule('{}') failed", resolved.string()), err));
      return {};
    }
  }

  if (::syscall(SYS_landlock_restrict_self, ruleset_fd.fd, std::uint32_t{0}) != 0) {
    const int err = errno;
    if (plan.require_sandbox) {
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "landlock_restrict_self failed"});
    }
    report.warnings.push_back(format_errno_msg("landlock_restrict_self failed", err));
    return {};
  }
  report.landlock_applied = true;
  return {};
#endif
}

[[nodiscard]] constexpr std::uint32_t current_audit_arch() noexcept {
#ifdef __x86_64__
  return AUDIT_ARCH_X86_64;
#elifdef __aarch64__
  return AUDIT_ARCH_AARCH64;
#elifdef __arm__
#ifdef __ARMEB__
  return AUDIT_ARCH_ARMEB;
#else
  return AUDIT_ARCH_ARM;
#endif
#elifdef __i386__
  return AUDIT_ARCH_I386;
#elif defined(__riscv) && defined(__riscv_xlen) && (__riscv_xlen == 64)
  return AUDIT_ARCH_RISCV64;
#elif defined(__mips__) && defined(__MIPSEL__) && defined(_LP64)
  return AUDIT_ARCH_MIPSEL64;
#elif defined(__mips__) && !defined(__MIPSEL__) && defined(_LP64)
  return AUDIT_ARCH_MIPS64;
#elif defined(__mips__) && defined(__MIPSEL__) && defined(_MIPS_SIM) && defined(_ABIN32) && (_MIPS_SIM == _ABIN32)
  return AUDIT_ARCH_MIPSEL64N32;
#elif defined(__mips__) && !defined(__MIPSEL__) && defined(_MIPS_SIM) && defined(_ABIN32) && (_MIPS_SIM == _ABIN32)
  return AUDIT_ARCH_MIPS64N32;
#elif defined(__mips__) && defined(__MIPSEL__)
  return AUDIT_ARCH_MIPSEL;
#elif defined(__mips__)
  return AUDIT_ARCH_MIPS;
#else
  return 0U;
#endif
}

[[nodiscard]] std::vector<sock_filter> build_seccomp_bpf_filter(std::uint32_t audit_arch,
                                                                std::span<const std::uint32_t> extra_denied_syscalls) {
  static constexpr std::array kCommonDeniedSyscalls = {
#ifdef __NR_fork
      static_cast<std::uint32_t>(__NR_fork),
#endif
#ifdef __NR_vfork
      static_cast<std::uint32_t>(__NR_vfork),
#endif
#ifdef __NR_capset
      static_cast<std::uint32_t>(__NR_capset),
#endif
#ifdef __NR_setuid
      static_cast<std::uint32_t>(__NR_setuid),
#endif
#ifdef __NR_setgid
      static_cast<std::uint32_t>(__NR_setgid),
#endif
#ifdef __NR_setreuid
      static_cast<std::uint32_t>(__NR_setreuid),
#endif
#ifdef __NR_setregid
      static_cast<std::uint32_t>(__NR_setregid),
#endif
#ifdef __NR_setresuid
      static_cast<std::uint32_t>(__NR_setresuid),
#endif
#ifdef __NR_setresgid
      static_cast<std::uint32_t>(__NR_setresgid),
#endif
#ifdef __NR_setgroups
      static_cast<std::uint32_t>(__NR_setgroups),
#endif
#ifdef __NR_setuid32
      static_cast<std::uint32_t>(__NR_setuid32),
#endif
#ifdef __NR_setgid32
      static_cast<std::uint32_t>(__NR_setgid32),
#endif
#ifdef __NR_setreuid32
      static_cast<std::uint32_t>(__NR_setreuid32),
#endif
#ifdef __NR_setregid32
      static_cast<std::uint32_t>(__NR_setregid32),
#endif
#ifdef __NR_setresuid32
      static_cast<std::uint32_t>(__NR_setresuid32),
#endif
#ifdef __NR_setresgid32
      static_cast<std::uint32_t>(__NR_setresgid32),
#endif
#ifdef __NR_setgroups32
      static_cast<std::uint32_t>(__NR_setgroups32),
#endif
#ifdef __NR_ptrace
      static_cast<std::uint32_t>(__NR_ptrace),
#endif
#ifdef __NR_process_vm_readv
      static_cast<std::uint32_t>(__NR_process_vm_readv),
#endif
#ifdef __NR_process_vm_writev
      static_cast<std::uint32_t>(__NR_process_vm_writev),
#endif
#ifdef __NR_bpf
      static_cast<std::uint32_t>(__NR_bpf),
#endif
#ifdef __NR_userfaultfd
      static_cast<std::uint32_t>(__NR_userfaultfd),
#endif
#ifdef __NR_io_uring_setup
      static_cast<std::uint32_t>(__NR_io_uring_setup),
#endif
#ifdef __NR_keyctl
      static_cast<std::uint32_t>(__NR_keyctl),
#endif
#ifdef __NR_add_key
      static_cast<std::uint32_t>(__NR_add_key),
#endif
#ifdef __NR_request_key
      static_cast<std::uint32_t>(__NR_request_key),
#endif
#ifdef __NR_mount
      static_cast<std::uint32_t>(__NR_mount),
#endif
#ifdef __NR_umount
      static_cast<std::uint32_t>(__NR_umount),
#endif
#ifdef __NR_umount2
      static_cast<std::uint32_t>(__NR_umount2),
#endif
#ifdef __NR_fsopen
      static_cast<std::uint32_t>(__NR_fsopen),
#endif
#ifdef __NR_fsconfig
      static_cast<std::uint32_t>(__NR_fsconfig),
#endif
#ifdef __NR_fsmount
      static_cast<std::uint32_t>(__NR_fsmount),
#endif
#ifdef __NR_fspick
      static_cast<std::uint32_t>(__NR_fspick),
#endif
#ifdef __NR_move_mount
      static_cast<std::uint32_t>(__NR_move_mount),
#endif
#ifdef __NR_open_tree
      static_cast<std::uint32_t>(__NR_open_tree),
#endif
#ifdef __NR_mount_setattr
      static_cast<std::uint32_t>(__NR_mount_setattr),
#endif
#ifdef __NR_pivot_root
      static_cast<std::uint32_t>(__NR_pivot_root),
#endif
#ifdef __NR_chroot
      static_cast<std::uint32_t>(__NR_chroot),
#endif
#ifdef __NR_unshare
      static_cast<std::uint32_t>(__NR_unshare),
#endif
#ifdef __NR_setns
      static_cast<std::uint32_t>(__NR_setns),
#endif
#ifdef __NR_kexec_load
      static_cast<std::uint32_t>(__NR_kexec_load),
#endif
#ifdef __NR_kexec_file_load
      static_cast<std::uint32_t>(__NR_kexec_file_load),
#endif
#ifdef __NR_init_module
      static_cast<std::uint32_t>(__NR_init_module),
#endif
#ifdef __NR_finit_module
      static_cast<std::uint32_t>(__NR_finit_module),
#endif
#ifdef __NR_delete_module
      static_cast<std::uint32_t>(__NR_delete_module),
#endif
#ifdef __NR_perf_event_open
      static_cast<std::uint32_t>(__NR_perf_event_open),
#endif
#ifdef __NR_open_by_handle_at
      static_cast<std::uint32_t>(__NR_open_by_handle_at),
#endif
#ifdef __NR_name_to_handle_at
      static_cast<std::uint32_t>(__NR_name_to_handle_at),
#endif
#ifdef __NR_reboot
      static_cast<std::uint32_t>(__NR_reboot),
#endif
#ifdef __NR_swapon
      static_cast<std::uint32_t>(__NR_swapon),
#endif
#ifdef __NR_swapoff
      static_cast<std::uint32_t>(__NR_swapoff),
#endif
#ifdef __NR_syslog
      static_cast<std::uint32_t>(__NR_syslog),
#endif
#ifdef __NR_acct
      static_cast<std::uint32_t>(__NR_acct),
#endif
#ifdef __NR_quotactl
      static_cast<std::uint32_t>(__NR_quotactl),
#endif
#ifdef __NR_personality
      static_cast<std::uint32_t>(__NR_personality),
#endif
#ifdef __NR_settimeofday
      static_cast<std::uint32_t>(__NR_settimeofday),
#endif
#ifdef __NR_clock_settime
      static_cast<std::uint32_t>(__NR_clock_settime),
#endif
#ifdef __NR_clock_settime64
      static_cast<std::uint32_t>(__NR_clock_settime64),
#endif
#ifdef __NR_clock_adjtime
      static_cast<std::uint32_t>(__NR_clock_adjtime),
#endif
#ifdef __NR_clock_adjtime64
      static_cast<std::uint32_t>(__NR_clock_adjtime64),
#endif
#ifdef __NR_adjtimex
      static_cast<std::uint32_t>(__NR_adjtimex),
#endif
  };

  constexpr std::uint32_t kRetEperm = SECCOMP_RET_ERRNO | (static_cast<std::uint32_t>(EPERM) & SECCOMP_RET_DATA);
  constexpr std::uint32_t kRetEnosys = SECCOMP_RET_ERRNO | (static_cast<std::uint32_t>(ENOSYS) & SECCOMP_RET_DATA);

  std::vector<sock_filter> filter;
  filter.reserve(16U + ((kCommonDeniedSyscalls.size() + extra_denied_syscalls.size()) * 2U));

  // Verify architecture matches compile-time target to block compat ABI syscalls.
  filter.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, static_cast<std::uint32_t>(offsetof(seccomp_data, arch))));
  filter.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, audit_arch, 1, 0));
  filter.push_back(BPF_STMT(BPF_RET | BPF_K, kRetEperm));

  // Load syscall number.
  filter.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, static_cast<std::uint32_t>(offsetof(seccomp_data, nr))));
#ifdef __x86_64__
  // Reject x32 ABI syscalls (__X32_SYSCALL_BIT == 0x40000000) to close bypasses.
  filter.push_back(BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000U, 0, 1));
  filter.push_back(BPF_STMT(BPF_RET | BPF_K, kRetEperm));
#endif

  // Deny listed syscalls with EPERM.
  for (const std::uint32_t nr : extra_denied_syscalls) {
    filter.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1));
    filter.push_back(BPF_STMT(BPF_RET | BPF_K, kRetEperm));
  }
  for (const std::uint32_t nr : kCommonDeniedSyscalls) {
    filter.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1));
    filter.push_back(BPF_STMT(BPF_RET | BPF_K, kRetEperm));
  }

#ifdef __NR_clone3
  // Return ENOSYS for clone3 so libc cleanly falls back to clone().
  filter.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<std::uint32_t>(__NR_clone3), 0, 1));
  filter.push_back(BPF_STMT(BPF_RET | BPF_K, kRetEnosys));
#endif

#ifdef __NR_clone
  // Inspect clone(flags, ...): require CLONE_THREAD and deny any CLONE_NEW* bit.
  constexpr std::uint32_t kArgs0LoOffset = static_cast<std::uint32_t>(offsetof(seccomp_data, args[0])) +
#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
                                           4U;
#else
                                           0U;
#endif
  constexpr auto kDeniedCloneFlags = static_cast<std::uint32_t>(
      CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWCGROUP
#ifdef CLONE_NEWTIME
      | CLONE_NEWTIME
#endif
  );
  filter.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<std::uint32_t>(__NR_clone), 0, 4));
  filter.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, kArgs0LoOffset));
  filter.push_back(BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, static_cast<std::uint32_t>(CLONE_THREAD), 0, 1));
  filter.push_back(BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, kDeniedCloneFlags, 0, 1));
  filter.push_back(BPF_STMT(BPF_RET | BPF_K, kRetEperm));
#endif

  // Default action: allow (io_uring_enter and io_uring_register remain allowed).
  filter.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
  return filter;
}

[[nodiscard]] std::vector<sock_filter> build_seccomp_filter(std::uint32_t audit_arch) {
  static constexpr std::array kDaemonExtraDenied = {
#ifdef __NR_execve
      static_cast<std::uint32_t>(__NR_execve),
#endif
#ifdef __NR_execveat
      static_cast<std::uint32_t>(__NR_execveat),
#endif
  };
  return build_seccomp_bpf_filter(audit_arch, kDaemonExtraDenied);
}

[[nodiscard]] std::vector<sock_filter> build_preflight_seccomp_filter(std::uint32_t audit_arch) {
  // Keeps __NR_execve and __NR_execveat allowed so the child can fexecve the pre-opened candidate fd;
  // Landlock restricts EXECUTE solely to the candidate binary and system library dirs.
  static constexpr std::array kNetworkDeniedSyscalls = {
#ifdef __NR_socket
      static_cast<std::uint32_t>(__NR_socket),
#endif
#ifdef __NR_socketpair
      static_cast<std::uint32_t>(__NR_socketpair),
#endif
#ifdef __NR_connect
      static_cast<std::uint32_t>(__NR_connect),
#endif
#ifdef __NR_bind
      static_cast<std::uint32_t>(__NR_bind),
#endif
#ifdef __NR_listen
      static_cast<std::uint32_t>(__NR_listen),
#endif
#ifdef __NR_accept
      static_cast<std::uint32_t>(__NR_accept),
#endif
#ifdef __NR_accept4
      static_cast<std::uint32_t>(__NR_accept4),
#endif
#ifdef __NR_sendto
      static_cast<std::uint32_t>(__NR_sendto),
#endif
#ifdef __NR_recvfrom
      static_cast<std::uint32_t>(__NR_recvfrom),
#endif
#ifdef __NR_sendmsg
      static_cast<std::uint32_t>(__NR_sendmsg),
#endif
#ifdef __NR_recvmsg
      static_cast<std::uint32_t>(__NR_recvmsg),
#endif
#ifdef __NR_sendmmsg
      static_cast<std::uint32_t>(__NR_sendmmsg),
#endif
#ifdef __NR_recvmmsg
      static_cast<std::uint32_t>(__NR_recvmmsg),
#endif
#ifdef __NR_setsockopt
      static_cast<std::uint32_t>(__NR_setsockopt),
#endif
#ifdef __NR_getsockopt
      static_cast<std::uint32_t>(__NR_getsockopt),
#endif
#ifdef __NR_shutdown
      static_cast<std::uint32_t>(__NR_shutdown),
#endif
  };
  return build_seccomp_bpf_filter(audit_arch, kNetworkDeniedSyscalls);
}

struct PreflightLandlockEntry {
  std::string path;
  std::uint64_t rights{0};
};

void merge_preflight_entry(std::vector<PreflightLandlockEntry> &entries, std::string path, std::uint64_t rights) {
  for (PreflightLandlockEntry &entry : entries) {
    if (entry.path == path) {
      entry.rights |= rights;
      return;
    }
  }
  entries.push_back(PreflightLandlockEntry{.path = std::move(path), .rights = rights});
}

[[nodiscard]] Status queue_preflight_path(std::vector<PreflightLandlockEntry> &entries, const std::string &raw_path,
                                          std::uint64_t file_rights, std::uint64_t dir_rights, bool allow_dir,
                                          bool require_path, bool require_sandbox) {
  if (raw_path.empty()) {
    return {};
  }
  std::error_code ec;
  const std::filesystem::path resolved = std::filesystem::canonical(raw_path, ec);
  if (ec) {
    if (require_path && require_sandbox) {
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = ec.value(), .message = "preflight path unavailable"});
    }
    return {};
  }
  struct stat st{};
  if (::stat(resolved.c_str(), &st) != 0) {
    const int err = errno;
    if (require_path && require_sandbox) {
      return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "preflight stat failed"});
    }
    return {};
  }
  const bool is_dir = S_ISDIR(st.st_mode);
  if (is_dir && !allow_dir) {
    if (require_path && require_sandbox) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "preflight file path is a directory"});
    }
    return {};
  }
  merge_preflight_entry(entries, resolved.string(), is_dir ? dir_rights : file_rights);
  return {};
}

[[nodiscard]] Status prepare_preflight_landlock(const PreflightSandboxInputs &in, PreparedPreflightSandbox &prepared) {
#if !defined(SYS_landlock_create_ruleset) || !defined(SYS_landlock_add_rule) || !defined(SYS_landlock_restrict_self)
  if (in.require_sandbox) {
    return std::unexpected(
        Error{.code = ErrorCode::NotSupported, .sys_errno = ENOSYS, .message = "Landlock syscalls unavailable"});
  }
  return {};
#else
  const long abi_rc = ::syscall(SYS_landlock_create_ruleset, nullptr, 0, LANDLOCK_CREATE_RULESET_VERSION);
  if (abi_rc <= 0) {
    const int err = errno;
    if (in.require_sandbox) {
      return std::unexpected(
          Error{.code = (err == ENOSYS || err == EOPNOTSUPP) ? ErrorCode::NotSupported : ErrorCode::IoError,
                .sys_errno = err,
                .message = (err == ENOSYS || err == EOPNOTSUPP) ? "Landlock LSM is not supported by this kernel"
                                                                : "landlock ABI probe failed"});
    }
    return {};
  }

  const int abi = static_cast<int>(abi_rc);
  struct landlock_ruleset_attr attr{};
  attr.handled_access_fs = landlock_handled_fs_rights(abi);

  UniqueFd ruleset_fd(static_cast<int>(::syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), std::uint32_t{0})));
  if (ruleset_fd.fd < 0) {
    const int err = errno;
    if (in.require_sandbox) {
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "landlock_create_ruleset failed"});
    }
    return {};
  }

  // Ensure the ruleset fd survives fork() and closes automatically on execve().
  const int fd_flags = ::fcntl(ruleset_fd.fd, F_GETFD, 0);
  if (fd_flags >= 0 && (static_cast<unsigned int>(fd_flags) & static_cast<unsigned int>(FD_CLOEXEC)) == 0U) {
    (void)::fcntl(ruleset_fd.fd, F_SETFD,
                  static_cast<int>(static_cast<unsigned int>(fd_flags) | static_cast<unsigned int>(FD_CLOEXEC)));
  }

  std::vector<PreflightLandlockEntry> entries;
  constexpr std::uint64_t kBinRights = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_EXECUTE;
  constexpr std::uint64_t kLibFileRights = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_EXECUTE;
  constexpr std::uint64_t kLibDirRights =
      LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_EXECUTE;
  constexpr std::uint64_t kRoFileRights = LANDLOCK_ACCESS_FS_READ_FILE;
  constexpr std::uint64_t kRoDirRights = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
  std::uint64_t dev_null_rights = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE;
#ifdef LANDLOCK_ACCESS_FS_TRUNCATE
  if (abi >= 3) {
    dev_null_rights |= LANDLOCK_ACCESS_FS_TRUNCATE;
  }
#endif

  if (const auto st = queue_preflight_path(entries, in.binary_path, kBinRights, 0, false, !in.binary_path.empty(),
                                           in.require_sandbox);
      !st) {
    return st;
  }

  static constexpr auto kLibDirs = std::to_array<std::string_view>({
      "/lib",
      "/lib64",
      "/usr/lib",
      "/usr/lib64",
      "/usr/local/lib",
  });
  for (const std::string_view dir : kLibDirs) {
    if (const auto st =
            queue_preflight_path(entries, std::string(dir), kLibFileRights, kLibDirRights, true, false, false);
        !st) {
      return st;
    }
  }

  static constexpr auto kRuntimeRoPaths = std::to_array<std::string_view>({
      "/etc/ld.so.cache",
      "/etc/ssl/openssl.cnf",
      "/dev/urandom",
      "/etc/localtime",
      "/usr/share/zoneinfo",
  });
  for (const std::string_view p : kRuntimeRoPaths) {
    if (const auto st = queue_preflight_path(entries, std::string(p), kRoFileRights, kRoDirRights, true, false, false);
        !st) {
      return st;
    }
  }

  if (const auto st = queue_preflight_path(entries, "/dev/null", dev_null_rights, 0, false, false, false); !st) {
    return st;
  }

  if (!in.config_path.empty()) {
    // Single file only, never its parent directory.
    if (const auto st = queue_preflight_path(entries, in.config_path, kRoFileRights, 0, false, false, false); !st) {
      return st;
    }
  }

  for (const PreflightLandlockEntry &entry : entries) {
    const UniqueFd path_fd(::open(entry.path.c_str(), O_PATH | O_CLOEXEC));
    if (path_fd.fd < 0) {
      const int err = errno;
      if (in.require_sandbox) {
        return std::unexpected(
            Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "preflight landlock open failed"});
      }
      return {};
    }
    struct landlock_path_beneath_attr beneath{};
    beneath.allowed_access = entry.rights;
    beneath.parent_fd = path_fd.fd;
    if (::syscall(SYS_landlock_add_rule, ruleset_fd.fd, LANDLOCK_RULE_PATH_BENEATH, &beneath, std::uint32_t{0}) != 0) {
      const int err = errno;
      if (in.require_sandbox) {
        return std::unexpected(
            Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "preflight landlock_add_rule failed"});
      }
      return {};
    }
  }

  prepared.landlock_ruleset_fd = ruleset_fd.fd;
  ruleset_fd.fd = -1;
  prepared.landlock_ready = true;
  return {};
#endif
}

[[nodiscard]] Status apply_seccomp(const SandboxPlan &plan, SandboxReport &report) {
  if (!plan.enable_seccomp || is_sanitizer_build()) {
    return {};
  }
  const std::uint32_t arch = current_audit_arch();
  if (arch == 0U) {
    if (plan.require_sandbox) {
      return std::unexpected(Error{.code = ErrorCode::NotSupported,
                                   .sys_errno = ENOTSUP,
                                   .message = "unsupported CPU architecture for seccomp filter"});
    }
    report.warnings.emplace_back("unknown AUDIT_ARCH; skipping seccomp filter");
    return {};
  }

  std::vector<sock_filter> filter = build_seccomp_filter(arch);
  sock_fprog prog{};
  prog.len = static_cast<unsigned short>(filter.size());
  prog.filter = filter.data();

  long rc = -1;
  int err = 0;
#ifdef SYS_seccomp
  rc = ::syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog);
  err = errno;
  if (rc != 0 && (err == EINVAL || err == ENOSYS)) {
    rc = ::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0);
    err = errno;
  }
#else
  rc = ::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0);
  err = errno;
#endif
  if (rc != 0) {
    if (plan.require_sandbox) {
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "seccomp filter installation failed"});
    }
    report.warnings.push_back(format_errno_msg("seccomp filter installation failed; skipping", err));
    return {};
  }
  report.seccomp_applied = true;
  return {};
}

} // namespace NXDROP_TU
} // namespace

SandboxPlan build_sandbox_plan(const SandboxInputs &in) {
  if (in.disable_sandbox) {
    return SandboxPlan{
        .disabled = true,
        .set_no_dumpable = false,
        .drop_all_caps = false,
        .set_no_new_privs = false,
        .enable_landlock = false,
        .enable_seccomp = false,
        .require_sandbox = false,
        .protected_bin_dir = {},
        .fs_rules = {},
    };
  }

  SandboxPlan plan{};
  plan.disabled = false;
  plan.set_no_dumpable = !in.allow_core_dumps;
  plan.drop_all_caps = true;
  plan.set_no_new_privs = true;
  plan.enable_landlock = true;
  plan.enable_seccomp = true;
  plan.require_sandbox = in.require_sandbox;
  plan.protected_bin_dir = in.protected_bin_dir;

  auto &rules = plan.fs_rules;

  // Application paths.
  if (!in.config_path.empty()) {
    NXDROP_TU::merge_rule(rules, NXDROP_TU::parent_dir_or_dot(in.config_path),
                          in.config_writable ? LandlockAccess::ReadWrite : LandlockAccess::ReadOnly, false);
  }
  NXDROP_TU::merge_rule(rules, in.lists_dir, LandlockAccess::ReadWrite, true);
  for (const std::string &p : in.extra_rw_list_paths) {
    if (!p.empty()) {
      NXDROP_TU::merge_rule(rules, NXDROP_TU::parent_dir_or_dot(p), LandlockAccess::ReadWrite, true);
    }
  }
  for (const std::string &p : in.extra_ro_list_paths) {
    if (!p.empty()) {
      NXDROP_TU::merge_rule(rules, NXDROP_TU::parent_dir_or_dot(p), LandlockAccess::ReadOnly, false);
    }
  }
  if (!in.stats_path.empty()) {
    NXDROP_TU::merge_rule(rules, NXDROP_TU::parent_dir_or_dot(in.stats_path), LandlockAccess::ReadWrite, true);
  }
  if (!in.query_log_path.empty()) {
    NXDROP_TU::merge_rule(rules, NXDROP_TU::parent_dir_or_dot(in.query_log_path), LandlockAccess::ReadWrite, true);
  }
  if (!in.dhcp_leases_path.empty()) {
    NXDROP_TU::merge_rule(rules, NXDROP_TU::parent_dir_or_dot(in.dhcp_leases_path), LandlockAccess::ReadOnly, false);
  }
  if (!in.staging_dir.empty()) {
    NXDROP_TU::merge_rule(rules, in.staging_dir, LandlockAccess::ReadWrite, false);
  }

  // System runtime paths (never grants EXECUTE).
  static constexpr auto kSystemRoPaths = std::to_array<std::string_view>({
      "/etc/ssl",
      "/etc/pki",
      "/usr/share/ca-certificates",
      "/usr/share/pki",
      "/etc/ca-certificates",
      "/var/lib/ca-certificates",
      "/etc/resolv.conf",
      "/run/systemd/resolve",
      "/etc/hosts",
      "/etc/nsswitch.conf",
      "/etc/gai.conf",
      "/etc/ld.so.cache",
      "/tmp/resolv.conf.d",
      "/etc/localtime",
      "/usr/share/zoneinfo",
      "/dev/urandom",
      "/lib",
      "/lib64",
      "/usr/lib",
      "/usr/lib64",
  });
  for (const std::string_view path : kSystemRoPaths) {
    NXDROP_TU::merge_rule(rules, std::string(path), LandlockAccess::ReadOnly, false);
  }
  NXDROP_TU::merge_rule(rules, "/dev/null", LandlockAccess::ReadWrite, false);

  return plan;
}

Result<SandboxReport> apply_sandbox(const SandboxPlan &plan) {
  SandboxReport report{};
  if (plan.disabled) {
    report.skipped = true;
    return report;
  }

  if (const auto st = NXDROP_TU::check_protected_bin_dir_overlap(plan, report); !st) {
    return std::unexpected(st.error());
  }
  if (const auto st = NXDROP_TU::clear_dumpable(plan, report); !st) {
    return std::unexpected(st.error());
  }
  if (const auto st = NXDROP_TU::drop_capabilities(plan, report); !st) {
    return std::unexpected(st.error());
  }
  if (const auto st = NXDROP_TU::enable_no_new_privs(plan, report); !st) {
    return std::unexpected(st.error());
  }
  if (const auto st = NXDROP_TU::apply_landlock(plan, report); !st) {
    return std::unexpected(st.error());
  }
  if (const auto st = NXDROP_TU::apply_seccomp(plan, report); !st) {
    return std::unexpected(st.error());
  }
  return report;
}

std::string format_sandbox_summary(const SandboxReport &report) {
  if (report.skipped) {
    return "disabled";
  }
  std::string out;
  const auto append = [&out](std::string_view token) {
    if (!out.empty()) {
      out.push_back(',');
    }
    out.append(token);
  };
  if (report.dumpable_cleared) {
    append("no_dumpable");
  }
  if (report.caps_dropped) {
    append("caps_dropped");
  }
  if (report.no_new_privs_set) {
    append("no_new_privs");
  }
  if (report.landlock_applied) {
    append(std::format("landlock-abi{}", report.landlock_abi));
  }
  if (report.seccomp_applied) {
    append("seccomp");
  }
  if (out.empty()) {
    return "none";
  }
  return out;
}

PreparedPreflightSandbox::~PreparedPreflightSandbox() {
  if (landlock_ruleset_fd >= 0) {
    (void)::close(landlock_ruleset_fd);
    landlock_ruleset_fd = -1;
  }
}

PreparedPreflightSandbox::PreparedPreflightSandbox(PreparedPreflightSandbox &&other) noexcept
    : disabled(other.disabled), set_no_dumpable(other.set_no_dumpable), drop_all_caps(other.drop_all_caps),
      set_no_new_privs(other.set_no_new_privs), require_sandbox(other.require_sandbox),
      landlock_ruleset_fd(other.landlock_ruleset_fd), seccomp_filter(std::move(other.seccomp_filter)),
      landlock_ready(other.landlock_ready), seccomp_ready(other.seccomp_ready) {
  other.landlock_ruleset_fd = -1;
  other.landlock_ready = false;
}

PreparedPreflightSandbox &PreparedPreflightSandbox::operator=(PreparedPreflightSandbox &&other) noexcept {
  if (this != &other) {
    if (landlock_ruleset_fd >= 0) {
      (void)::close(landlock_ruleset_fd);
    }
    disabled = other.disabled;
    set_no_dumpable = other.set_no_dumpable;
    drop_all_caps = other.drop_all_caps;
    set_no_new_privs = other.set_no_new_privs;
    require_sandbox = other.require_sandbox;
    landlock_ruleset_fd = other.landlock_ruleset_fd;
    seccomp_filter = std::move(other.seccomp_filter);
    landlock_ready = other.landlock_ready;
    seccomp_ready = other.seccomp_ready;
    other.landlock_ruleset_fd = -1;
    other.landlock_ready = false;
  }
  return *this;
}

Result<PreparedPreflightSandbox> prepare_preflight_sandbox(const PreflightSandboxInputs &in) {
  if (in.disable_sandbox) {
    PreparedPreflightSandbox disabled_out{};
    disabled_out.disabled = true;
    disabled_out.set_no_dumpable = false;
    disabled_out.drop_all_caps = false;
    disabled_out.set_no_new_privs = false;
    disabled_out.require_sandbox = false;
    return disabled_out;
  }

  PreparedPreflightSandbox prepared{};
  prepared.disabled = false;
  prepared.set_no_dumpable = !in.allow_core_dumps && !NXDROP_TU::is_sanitizer_build();
  prepared.drop_all_caps = true;
  prepared.set_no_new_privs = true;
  prepared.require_sandbox = in.require_sandbox;

  if (NXDROP_TU::is_sanitizer_build()) {
    return prepared;
  }

  if (const auto st = NXDROP_TU::prepare_preflight_landlock(in, prepared); !st) {
    return std::unexpected(st.error());
  }

  const std::uint32_t arch = NXDROP_TU::current_audit_arch();
  if (arch == 0U) {
    if (in.require_sandbox) {
      return std::unexpected(Error{.code = ErrorCode::NotSupported,
                                   .sys_errno = ENOTSUP,
                                   .message = "unsupported CPU architecture for preflight seccomp filter"});
    }
    return prepared;
  }

  std::vector<sock_filter> filter = NXDROP_TU::build_preflight_seccomp_filter(arch);
  if (filter.size() > static_cast<std::size_t>(std::numeric_limits<unsigned short>::max())) {
    if (in.require_sandbox) {
      return std::unexpected(Error{.code = ErrorCode::ResourceExhausted,
                                   .sys_errno = E2BIG,
                                   .message = "preflight seccomp filter exceeds BPF length limit"});
    }
    return prepared;
  }
  prepared.seccomp_filter = std::move(filter);
  prepared.seccomp_ready = true;
  return prepared;
}

bool apply_prepared_preflight_sandbox_in_child(const PreparedPreflightSandbox &prepared) noexcept {
  if (prepared.disabled) {
    return true;
  }

  bool ok = true;
  if (prepared.set_no_dumpable && ::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
    ok = false;
  }

  if (prepared.drop_all_caps) {
#ifdef PR_CAP_AMBIENT_CLEAR_ALL
    (void)::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
#endif
    for (unsigned long cap = 0; cap < 64UL; ++cap) {
      if (::prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) != 0) {
        if (errno == EINVAL || errno == EPERM) {
          break;
        }
      }
    }
    __user_cap_header_struct hdr{};
    hdr.version = _LINUX_CAPABILITY_VERSION_3;
    hdr.pid = 0;
    std::array<__user_cap_data_struct, _LINUX_CAPABILITY_U32S_3> data{};
    if (::syscall(SYS_capset, &hdr, data.data()) != 0) {
      ok = false;
    }
  }

  if (prepared.set_no_new_privs && ::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
    ok = false;
  }

  if (prepared.landlock_ready) {
#ifdef SYS_landlock_restrict_self
    if (prepared.landlock_ruleset_fd < 0 ||
        ::syscall(SYS_landlock_restrict_self, prepared.landlock_ruleset_fd, std::uint32_t{0}) != 0) {
      ok = false;
    }
#else
    ok = false;
#endif
  }

  if (prepared.seccomp_ready) {
    sock_fprog prog{};
    prog.len = static_cast<unsigned short>(prepared.seccomp_filter.size());
    prog.filter = const_cast<sock_filter *>(prepared.seccomp_filter.data());
    if (::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0) != 0) {
      ok = false;
    }
  }

  return prepared.require_sandbox ? ok : true;
}

} // namespace nxdrop
