// SPDX-License-Identifier: BSD-3-Clause

#include <common/FileUtil.hpp>

#include <array>
#include <cerrno>
#include <cstdint>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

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

} // namespace nxdrop
