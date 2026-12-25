// SPDX-License-Identifier: BSD-3-Clause

#include <common/FileUtil.hpp>

#include <array>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <fcntl.h>
#include <filesystem>
#include <ranges>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

std::atomic<std::uint64_t> g_save_seq{0};

struct FdGuard {
  int fd{-1};

  explicit FdGuard(int f) noexcept : fd(f) {}
  ~FdGuard() {
    if (fd >= 0) {
      (void)::close(fd);
    }
  }

  FdGuard(const FdGuard &) = delete;
  FdGuard &operator=(const FdGuard &) = delete;
  FdGuard(FdGuard &&) = delete;
  FdGuard &operator=(FdGuard &&) = delete;
};

[[nodiscard]] Status write_all(int fd, std::string_view data) noexcept {
  std::size_t written = 0;
  while (written < data.size()) {
    const ssize_t n = ::write(fd, data.data() + written, data.size() - written);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "failed to write temporary file"});
    }
    if (n == 0) {
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = EIO, .message = "zero-byte write to temporary file"});
    }
    written += static_cast<std::size_t>(n);
  }
  return {};
}

void strip_trailing_separators(std::filesystem::path &path) {
  while (path != path.root_path() && path.filename().empty()) {
    path = path.parent_path();
  }
}

[[nodiscard]] Status expand_symlink_step(std::filesystem::path &cur, std::vector<std::filesystem::path> &tail,
                                         int &symlink_hops) {
  constexpr int kMaxSymlinkHops = 40;
  if (++symlink_hops > kMaxSymlinkHops) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = ELOOP, .message = "too many symlink levels"});
  }
  std::error_code ec;
  std::filesystem::path target = std::filesystem::read_symlink(cur, ec);
  if (ec) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = ec.value(), .message = "failed to read symlink"});
  }
  cur = target.is_absolute() ? std::move(target) : (cur.parent_path() / target);
  strip_trailing_separators(cur);
  for (const auto &seg : tail | std::views::reverse) {
    cur /= seg;
  }
  tail.clear();
  strip_trailing_separators(cur);
  return {};
}

[[nodiscard]] Result<std::filesystem::path> canonicalize_with_tail(const std::filesystem::path &cur,
                                                                   const std::vector<std::filesystem::path> &tail,
                                                                   bool &had_dotdot) {
  had_dotdot = false;
  std::error_code ec;
  std::filesystem::path resolved = std::filesystem::canonical(cur, ec);
  if (ec) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = ec.value(), .message = "failed to canonicalize path"});
  }
  strip_trailing_separators(resolved);

  std::int64_t depth = 0;
  for (const auto &seg : tail | std::views::reverse) {
    if (seg == "..") {
      had_dotdot = true;
      if (depth == 0) {
        return std::unexpected(
            Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "path escapes existing directory"});
      }
      --depth;
    } else if (!seg.empty() && seg != ".") {
      ++depth;
    }
    resolved /= seg;
  }

  std::filesystem::path normalized = resolved.lexically_normal();
  strip_trailing_separators(normalized);
  return normalized;
}

[[nodiscard]] bool is_descendant_path(const std::filesystem::path &candidate, const std::filesystem::path &base,
                                      bool allow_equal) {
  auto base_it = base.begin();
  const auto base_end = base.end();
  auto cand_it = candidate.begin();
  const auto cand_end = candidate.end();
  for (; base_it != base_end; ++base_it, ++cand_it) {
    if (cand_it == cand_end || *cand_it != *base_it) {
      return false;
    }
  }
  return allow_equal || cand_it != cand_end;
}

[[nodiscard]] Result<std::filesystem::path> resolve_path_for_containment(std::string_view raw) {
  std::error_code ec;
  std::filesystem::path cur = std::filesystem::absolute(std::filesystem::path(raw), ec);
  if (ec) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = ec.value(), .message = "failed to resolve path"});
  }
  strip_trailing_separators(cur);

  constexpr int kMaxSymlinkHops = 40;
  int symlink_hops = 0;
  std::vector<std::filesystem::path> tail;

  for (;;) {
    ec.clear();
    const std::filesystem::file_status st = std::filesystem::symlink_status(cur, ec);
    if (!ec) {
      if (std::filesystem::is_symlink(st)) {
        if (const auto step = expand_symlink_step(cur, tail, symlink_hops); !step) {
          return std::unexpected(step.error());
        }
        continue;
      }
      bool had_dotdot = false;
      auto normalized = canonicalize_with_tail(cur, tail, had_dotdot);
      if (!normalized || !had_dotdot) {
        return normalized;
      }
      if (++symlink_hops > kMaxSymlinkHops) {
        return std::unexpected(
            Error{.code = ErrorCode::InvalidArgument, .sys_errno = ELOOP, .message = "too many symlink levels"});
      }
      cur = std::move(*normalized);
      tail.clear();
      continue;
    }

    if (ec != std::errc::no_such_file_or_directory) {
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = ec.value(), .message = "failed to inspect path"});
    }

    const std::filesystem::path parent = cur.parent_path();
    if (parent == cur || parent.empty()) {
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = ec.value(), .message = "failed to resolve path ancestor"});
    }
    if (const std::filesystem::path name = cur.filename(); !name.empty()) {
      tail.push_back(name);
    }
    cur = parent;
    strip_trailing_separators(cur);
  }
}

} // namespace NXDROP_TU
} // namespace

Result<std::string> read_file_to_string(std::string_view path, std::size_t max_bytes) {
  const std::string path_str(path);
  const NXDROP_TU::FdGuard guard(::open(path_str.c_str(), O_RDONLY | O_CLOEXEC));
  if (guard.fd < 0) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "failed to open file"});
  }

  std::string out;
  struct stat st{};
  if (::fstat(guard.fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) {
    const auto file_size = static_cast<std::uint64_t>(st.st_size);
    if (file_size > max_bytes) {
      return std::unexpected(
          Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "file exceeds maximum allowed size"});
    }
    out.reserve(static_cast<std::size_t>(file_size));
  }

  std::array<char, 16384> buf{};
  for (;;) {
    const ssize_t n = ::read(guard.fd, buf.data(), buf.size());
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "failed to read file"});
    }
    if (n == 0) {
      break;
    }
    const auto chunk = static_cast<std::size_t>(n);
    if (chunk > max_bytes - out.size()) {
      return std::unexpected(
          Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "file exceeds maximum allowed size"});
    }
    out.append(buf.data(), chunk);
  }
  return out;
}

namespace detail {

std::uint64_t peek_atomic_write_seq() noexcept { return NXDROP_TU::g_save_seq.load(std::memory_order_relaxed); }

} // namespace detail

Status write_file_atomic(std::string_view path, std::string_view data, std::uint32_t mode) {
  if (path.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "output path must not be empty"});
  }

  constexpr int kMaxCreateAttempts = 64;
  const std::string target_path(path);
  const pid_t pid = ::getpid();
  std::string tmp_path;
  NXDROP_TU::FdGuard guard(-1);
  int open_errno = 0;

  for (int attempt = 0; attempt < kMaxCreateAttempts; ++attempt) {
    const std::uint64_t seq = NXDROP_TU::g_save_seq.fetch_add(1, std::memory_order_relaxed);
    tmp_path = target_path + ".tmp." + std::to_string(pid) + "." + std::to_string(seq);
    const int fd = ::open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, static_cast<mode_t>(mode));
    if (fd >= 0) {
      guard.fd = fd;
      break;
    }
    open_errno = errno;
    if (open_errno != EEXIST && open_errno != EINTR) {
      break;
    }
  }

  if (guard.fd < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = open_errno, .message = "failed to open temporary file"});
  }

  if (::fchmod(guard.fd, static_cast<mode_t>(mode)) != 0) {
    const int err = errno;
    (void)::unlink(tmp_path.c_str());
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "failed to set temporary file permissions"});
  }

  if (const auto st = NXDROP_TU::write_all(guard.fd, data); !st) {
    (void)::unlink(tmp_path.c_str());
    return std::unexpected(st.error());
  }

  if (::fsync(guard.fd) != 0) {
    const int err = errno;
    (void)::unlink(tmp_path.c_str());
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "failed to fsync temporary file"});
  }

  const int fd = guard.fd;
  guard.fd = -1;
  if (::close(fd) != 0) {
    const int err = errno;
    (void)::unlink(tmp_path.c_str());
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "failed to close temporary file"});
  }

  if (::rename(tmp_path.c_str(), target_path.c_str()) != 0) {
    const int err = errno;
    (void)::unlink(tmp_path.c_str());
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "failed to atomically replace file"});
  }
  return {};
}

Result<bool> is_path_within_directory(std::string_view candidate_path, std::string_view base_dir) {
  if (candidate_path.empty() || base_dir.empty() || candidate_path.contains('\0') || base_dir.contains('\0')) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "path and base_dir must not be empty"});
  }

  const auto resolved_base = NXDROP_TU::resolve_path_for_containment(base_dir);
  if (!resolved_base) {
    return std::unexpected(resolved_base.error());
  }
  const auto resolved_candidate = NXDROP_TU::resolve_path_for_containment(candidate_path);
  if (!resolved_candidate) {
    return std::unexpected(resolved_candidate.error());
  }
  if (!NXDROP_TU::is_descendant_path(*resolved_candidate, *resolved_base, false)) {
    return false;
  }

  // Also ensure the destination parent directory itself resolves inside (or equal to) base_dir
  // so atomic temp-file + rename over an outside symlink pointing inside base_dir is rejected.
  std::error_code ec;
  std::filesystem::path abs_cand = std::filesystem::absolute(std::filesystem::path(candidate_path), ec);
  if (ec) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = ec.value(), .message = "failed to resolve path"});
  }
  NXDROP_TU::strip_trailing_separators(abs_cand);
  const std::filesystem::path cand_parent = abs_cand.parent_path();
  if (cand_parent.empty() || cand_parent == abs_cand) {
    return false;
  }
  const auto resolved_parent = NXDROP_TU::resolve_path_for_containment(cand_parent.string());
  if (!resolved_parent) {
    return std::unexpected(resolved_parent.error());
  }
  return NXDROP_TU::is_descendant_path(*resolved_parent, *resolved_base, true);
}

} // namespace nxdrop
