// SPDX-License-Identifier: BSD-3-Clause

#include <common/FileUtil.hpp>

#include <array>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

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

Status write_file_atomic(std::string_view path, std::string_view data, std::uint32_t mode) {
  if (path.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "output path must not be empty"});
  }

  const std::string target_path(path);
  const std::uint64_t seq = NXDROP_TU::g_save_seq.fetch_add(1, std::memory_order_relaxed);
  const std::string tmp_path = target_path + ".tmp." + std::to_string(::getpid()) + "." + std::to_string(seq);

  NXDROP_TU::FdGuard guard(
      ::open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, static_cast<mode_t>(mode)));
  if (guard.fd < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "failed to open temporary file"});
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

} // namespace nxdrop
