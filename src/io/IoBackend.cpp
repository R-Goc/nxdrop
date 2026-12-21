// SPDX-License-Identifier: BSD-3-Clause

#include <io/IoBackend.hpp>

#include <io/EpollBackend.hpp>
#include <io/IoUringBackend.hpp>

namespace nxdrop {

Result<IoBackend> select_io_backend(const IoBackendConfig &config) {
  if (config.preference == IoBackendPreference::Epoll) {
    return create_epoll_backend(config);
  }
  if (config.preference == IoBackendPreference::IoUring) {
    return try_create_io_uring_backend(config);
  }
  if (config.prefer_io_uring) {
    if (auto uring = try_create_io_uring_backend(config); uring.has_value()) {
      return uring;
    }
  }
  return create_epoll_backend(config);
}

} // namespace nxdrop
